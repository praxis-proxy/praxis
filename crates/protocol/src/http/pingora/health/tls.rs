// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Pingora transport for TLS and HTTPS health probes.

use std::{net::Ipv6Addr, sync::Arc, time::Duration};

use pingora_core::tls::TlsConnector;
use praxis_core::{
    config::{Cluster, HealthCheckType, UpstreamAuthority, UpstreamHttpVersion},
    connectivity::peer::tls_server_name,
};
use praxis_tls::{CachedCaCerts, CachedClientCert, CachedClusterTls};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::Mutex,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Minimum wait for a server's post-handshake rejection of client credentials.
const MIN_HANDSHAKE_ALERT_GRACE: Duration = Duration::from_millis(100);

/// Configured certificate-verification exception using rustls signature checks.
mod verify;

/// TLS material and application settings for one health-check generation.
pub(super) struct TlsProbe {
    /// HTTP authority policy, independent of certificate verification names.
    authority: Option<UpstreamAuthority>,

    /// Optional HTTPS path and expected status; absent for handshake probes.
    http: Option<(String, u16)>,

    /// Validated cluster certificate material.
    tls: CachedClusterTls,

    /// Runtime trust anchors used when the cluster names no CA of its own.
    runtime_ca: Option<Arc<CachedCaCerts>>,

    /// HTTP version the connector negotiates ALPN for.
    version: UpstreamHttpVersion,

    /// The built connector and the material snapshot it was built from.
    state: Arc<Mutex<ProbeTlsState>>,
}

/// A built probe connector plus the material it was built from.
///
/// When hot-reloaded material rotates, the live values differ from these
/// snapshots and the connector is rebuilt before the next probe.
struct ProbeTlsState {
    /// The connector the current probes dial with.
    connector: Arc<TlsConnector>,

    /// The client identity the connector was built from.
    built_from_cert: Option<Arc<CachedClientCert>>,

    /// The CA bundle the connector was built from.
    built_from_ca: Option<Arc<CachedCaCerts>>,
}

impl TlsProbe {
    /// Cache cluster settings, failing closed if certificate files cannot load.
    pub(super) fn new(cluster: &Cluster, upstream_ca: Option<&CachedCaCerts>) -> Result<Self, String> {
        let tls = cached_tls(cluster)?;
        let http = cluster
            .health_check
            .as_ref()
            .filter(|hc| hc.check_type == HealthCheckType::Http)
            .map(|hc| (hc.path.clone(), hc.expected_status));
        let version = if http.is_some() {
            UpstreamHttpVersion::H1
        } else {
            cluster.http.version
        };
        let runtime_ca = upstream_ca.map(|ca| Arc::new(ca.clone()));
        let state = Self::build_state(&tls, runtime_ca.as_deref(), version)?;
        Ok(Self {
            authority: cluster.http.authority.clone(),
            http,
            tls,
            runtime_ca,
            version,
            state: Arc::new(Mutex::new(state)),
        })
    }

    /// Build a connector state from the material current at this moment.
    fn build_state(
        tls: &CachedClusterTls,
        runtime_ca: Option<&CachedCaCerts>,
        version: UpstreamHttpVersion,
    ) -> Result<ProbeTlsState, String> {
        let built_from_cert = tls.client_cert();
        let built_from_ca = tls.ca();
        let connector = Arc::new(build_connector(
            tls.verify(),
            built_from_cert.as_deref(),
            built_from_ca.as_deref().or(runtime_ca),
            version,
        )?);
        Ok(ProbeTlsState {
            connector,
            built_from_cert,
            built_from_ca,
        })
    }

    /// Reuse the cached connector or rebuild it on the blocking pool.
    ///
    /// Probes share one rebuild at a time. A failed rebuild keeps the
    /// previous connector and retries on the next probe.
    async fn current_connector(&self) -> Result<Arc<TlsConnector>, tokio::task::JoinError> {
        let mut state = Arc::clone(&self.state).lock_owned().await;
        if self.material_unchanged(&state) {
            let connector = Arc::clone(&state.connector);
            drop(state);
            return Ok(connector);
        }
        let tls = self.tls.clone();
        let runtime_ca = self.runtime_ca.clone();
        let version = self.version;
        // Keep the lock through publication even if the probe stops waiting.
        tokio::task::spawn_blocking(move || {
            match Self::build_state(&tls, runtime_ca.as_deref(), version) {
                Ok(new_state) => {
                    tracing::info!("TLS health probe connector rebuilt after upstream material rotation");
                    *state = new_state;
                },
                Err(error) => {
                    tracing::warn!(%error, "TLS health probe rebuild failed; keeping the previous connector");
                },
            }
            Arc::clone(&state.connector)
        })
        .await
    }

    /// Whether the state was built from the material that is current now.
    fn material_unchanged(&self, state: &ProbeTlsState) -> bool {
        let current_cert = self.tls.client_cert();
        let current_ca = self.tls.ca();
        same_material(current_cert.as_ref(), state.built_from_cert.as_ref())
            && same_material(current_ca.as_ref(), state.built_from_ca.as_ref())
    }

    /// Probe under one deadline from connector lookup through connection close.
    pub(super) async fn probe(&self, address: &str, timeout: Duration) -> bool {
        let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
            return false;
        };
        match self.exchange(address, deadline).await {
            Ok(healthy) => healthy,
            Err(error) => {
                tracing::debug!(address, %error, "TLS health probe failed");
                false
            },
        }
    }

    /// Exchange over a new connection with session resumption disabled.
    async fn exchange(&self, address: &str, deadline: tokio::time::Instant) -> Result<bool, String> {
        let connector = tokio::time::timeout_at(deadline, self.current_connector())
            .await
            .map_err(|error| format!("TLS health probe connector wait timed out: {error}"))?
            .map_err(|error| format!("TLS health probe connector task failed: {error}"))?;
        let name = tls_server_name(&self.tls, address).map_err(|error| error.to_string())?;
        let started = tokio::time::Instant::now();
        let mut stream = tokio::time::timeout_at(deadline, self.connect(&connector, address, name.clone()))
            .await
            .map_err(|error| format!("TLS health probe handshake timed out: {error}"))??;
        let grace = MIN_HANDSHAKE_ALERT_GRACE.max(started.elapsed());
        let Some((path, expected)) = &self.http else {
            return finish_handshake(&mut stream, address, grace, deadline).await;
        };
        let host = self.host(address, &name)?;
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tokio::time::timeout_at(deadline, async {
            let healthy = super::probe::http_exchange(&mut stream, address, &request, *expected).await;
            finish_probe(&mut stream, address, healthy).await
        })
        .await
        .map_err(|error| format!("HTTPS health probe timed out: {error}"))
    }

    /// Connect with the upstream resolver and a full, non-resumed handshake.
    async fn connect(
        &self,
        connector: &TlsConnector,
        address: &str,
        name: String,
    ) -> Result<Box<pingora_core::tls::ClientTlsStream<tokio::net::TcpStream>>, String> {
        let socket = praxis_core::connectivity::peer::resolve_address(address)
            .await
            .map_err(|error| error.to_string())?;
        let stream = tokio::net::TcpStream::connect(socket)
            .await
            .map_err(|error| error.to_string())?;
        let name = rustls::pki_types::ServerName::try_from(name).map_err(|error| error.to_string())?;
        connector
            .connect(name, stream)
            .await
            .map(Box::new)
            .map_err(|error| error.to_string())
    }

    /// Select an HTTP Host from configured authority, SNI, or the endpoint.
    fn host(&self, address: &str, name: &str) -> Result<String, String> {
        let host = match &self.authority {
            Some(UpstreamAuthority::Literal(authority)) => authority.to_string(),
            None if self.tls.sni().is_some() => bracket_ipv6(name),
            Some(UpstreamAuthority::Derived { .. }) | None => endpoint_authority(address)?,
        };
        http::header::HeaderValue::from_str(&host).map_err(|error| error.to_string())?;
        Ok(host)
    }
}

/// Observe rejection only within the remaining budget of a completed handshake.
async fn finish_handshake<Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut Stream,
    address: &str,
    grace: Duration,
    deadline: tokio::time::Instant,
) -> Result<bool, String> {
    tokio::time::timeout_at(deadline, async {
        finish_probe(stream, address, true).await;
        handshake_result(stream, grace).await
    })
    .await
    .unwrap_or(Ok(true))
}

/// Reject late TLS alerts without requiring application data or a close reply.
///
/// TLS 1.3 servers can reject client credentials after the client finishes its
/// handshake; see [RFC 8446 Section 4.4.2.4]. A silent peer is not proof of
/// client authorization; use an HTTPS probe when that guarantee is needed.
///
/// [RFC 8446 Section 4.4.2.4]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.4.2.4
async fn handshake_result<Stream: tokio::io::AsyncRead + Unpin>(
    stream: &mut Stream,
    grace: Duration,
) -> Result<bool, String> {
    let mut byte = [0];
    match tokio::time::timeout(grace, stream.read(&mut byte)).await {
        Ok(Ok(_)) | Err(_) => Ok(true),
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(true),
        Ok(Err(error)) => Err(error.to_string()),
    }
}

/// Preserve the probe verdict when the peer already closed its connection.
async fn finish_probe<Stream: tokio::io::AsyncWrite + Unpin>(
    stream: &mut Stream,
    address: &str,
    healthy: bool,
) -> bool {
    if let Err(error) = stream.shutdown().await {
        tracing::trace!(address, %error, "TLS health probe close_notify failed");
    }
    healthy
}

/// Whether two optional material snapshots name the same instance.
fn same_material<T>(current: Option<&Arc<T>>, built_from: Option<&Arc<T>>) -> bool {
    match (current, built_from) {
        (Some(current), Some(built_from)) => Arc::ptr_eq(current, built_from),
        (None, None) => true,
        _ => false,
    }
}

/// Resolve a fixed DNS authority without overriding explicit SNI.
fn cached_tls(cluster: &Cluster) -> Result<CachedClusterTls, String> {
    let config = cluster.tls.as_ref().ok_or("TLS probe requires cluster.tls")?;
    let mut tls = CachedClusterTls::try_from_config(config).map_err(|error| error.to_string())?;
    if tls.sni().is_none()
        && let Some(authority) = cluster.http.authority.as_ref().and_then(UpstreamAuthority::literal)
    {
        let parsed: http::uri::Authority = authority
            .parse()
            .map_err(|error: http::uri::InvalidUri| error.to_string())?;
        let host = parsed.host().strip_suffix('.').unwrap_or_else(|| parsed.host());
        if !praxis_core::connectivity::peer::is_ip_literal(host) {
            tls.set_sni(praxis_core::connectivity::peer::derive_sni(&format!(
                "{}:443",
                parsed.host()
            )));
        }
    }
    Ok(tls)
}

/// Configure rustls with cached replacement trust and no TLS session resumption.
fn build_connector(
    verify: bool,
    client: Option<&CachedClientCert>,
    ca: Option<&CachedCaCerts>,
    version: UpstreamHttpVersion,
) -> Result<TlsConnector, String> {
    let roots = Arc::new(trust_store(ca)?);
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .ok_or("TLS crypto provider is not installed")?;
    let mut config = client_config(verify, client, roots, provider)?;
    config.require_ems = true;
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = match version {
        UpstreamHttpVersion::H1 => vec![b"http/1.1".to_vec()],
        UpstreamHttpVersion::H2 => vec![b"h2".to_vec()],
        UpstreamHttpVersion::Auto => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    };
    if praxis_tls::provider::required() && !config.fips() {
        return Err("TLS health probe configuration does not meet required FIPS policy".to_owned());
    }
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Configure trusted server identities and optional client authentication.
fn client_config(
    verify: bool,
    client: Option<&CachedClientCert>,
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<rustls::ClientConfig, String> {
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_root_certificates(Arc::clone(&roots));
    let mut config = match client {
        Some(client) => builder
            .with_client_auth_cert(
                client
                    .cert_der()
                    .iter()
                    .cloned()
                    .map(rustls::pki_types::CertificateDer::from)
                    .collect(),
                rustls::pki_types::PrivateKeyDer::try_from(client.key_der().to_vec()).map_err(str::to_owned)?,
            )
            .map_err(|error| error.to_string())?,
        None => builder.with_no_client_auth(),
    };
    if !verify {
        skip_identity_verification(&mut config, roots, provider)?;
    }
    Ok(config)
}

/// Apply the explicit verification exception without bypassing signatures.
fn skip_identity_verification(
    config: &mut rustls::ClientConfig,
    roots: Arc<rustls::RootCertStore>,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<(), String> {
    let delegate = rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|error| error.to_string())?;
    config
        .dangerous()
        .set_certificate_verifier(Arc::new(verify::SkipServerIdentity::new(delegate)));
    Ok(())
}

/// Use cluster/runtime roots exclusively, loading system trust only when absent.
fn trust_store(ca: Option<&CachedCaCerts>) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca) = ca {
        for (index, der) in ca.der_certs().iter().enumerate() {
            if let Err(error) = roots.add(rustls::pki_types::CertificateDer::from(der.as_slice())) {
                tracing::warn!(index, %error, "skipping unusable health probe CA certificate");
            }
        }
        if roots.is_empty() {
            return Err("none of the health probe CA certificates is usable".to_owned());
        }
    } else {
        pingora_core::tls::load_platform_certs_incl_env_into_store(&mut roots).map_err(|error| error.to_string())?;
    }
    Ok(roots)
}

/// Format an endpoint authority, omitting HTTPS's default port.
fn endpoint_authority(address: &str) -> Result<String, String> {
    let (host, port) = address.rsplit_once(':').ok_or("health endpoint requires host:port")?;
    let port: u16 = port
        .parse()
        .map_err(|error: std::num::ParseIntError| error.to_string())?;
    let host = bracket_ipv6(host);
    let authority = if port == 443 { host } else { format!("{host}:{port}") };
    authority
        .parse::<http::uri::Authority>()
        .map_err(|error| error.to_string())?;
    Ok(authority)
}

/// Bracket a bare IPv6 address for use in HTTP Host.
fn bracket_ipv6(host: &str) -> String {
    host.parse::<Ipv6Addr>()
        .map_or_else(|_| host.to_owned(), |ip| format!("[{ip}]"))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn concurrent_probes_time_out_waiting_for_connector() -> Result<(), String> {
        praxis_tls::provider::install();
        let cluster = serde_yaml::from_str(
            "name: secure\nendpoints: ['example.com:443']\ntls: { sni: example.com }\nhealth_check: { type: tls }",
        )
        .map_err(|error| error.to_string())?;
        let probe = TlsProbe::new(&cluster, None)?;
        let _rebuild = probe.state.lock().await;
        let timeout = Duration::from_millis(500);
        let started = tokio::time::Instant::now();
        let deadline = started.checked_add(timeout).ok_or("deadline overflow")?;
        let probes = std::iter::repeat_with(|| probe.exchange("example.com:443", deadline)).take(4);
        for result in futures::future::join_all(probes).await {
            assert!(
                matches!(result, Err(error) if error.contains("connector wait timed out")),
                "each probe must time out while the connector is locked"
            );
        }
        assert_eq!(started.elapsed(), timeout);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn silent_completed_handshake_uses_only_remaining_deadline() -> Result<(), String> {
        let (mut stream, _peer) = tokio::io::duplex(1);
        let remaining = Duration::from_millis(300);
        let started = tokio::time::Instant::now();
        let deadline = started.checked_add(remaining).ok_or("deadline overflow")?;
        assert!(
            finish_handshake(&mut stream, "example.com:443", Duration::from_millis(700), deadline).await?,
            "silence at the deadline preserves a completed handshake"
        );
        assert_eq!(started.elapsed(), remaining, "the alert wait must not extend the probe");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn silent_handshake_peer_succeeds_after_bounded_grace() -> Result<(), String> {
        for grace in [MIN_HANDSHAKE_ALERT_GRACE, Duration::from_millis(300)] {
            let (mut stream, _peer) = tokio::io::duplex(1);
            let started = tokio::time::Instant::now();
            assert!(
                handshake_result(&mut stream, grace).await?,
                "a silent peer need not send a close reply"
            );
            assert_eq!(started.elapsed(), grace, "silence has a bounded wait");
        }
        Ok(())
    }

    #[tokio::test]
    async fn handshake_peer_data_and_eof_succeed() -> Result<(), String> {
        for mut response in [&b""[..], &b"ready"[..]] {
            assert!(
                handshake_result(&mut response, MIN_HANDSHAKE_ALERT_GRACE).await?,
                "data and clean EOF are healthy"
            );
        }
        assert!(
            handshake_result(
                &mut FailedRead(std::io::ErrorKind::UnexpectedEof),
                MIN_HANDSHAKE_ALERT_GRACE
            )
            .await?,
            "EOF without close_notify is acceptable for a handshake-only probe"
        );
        Ok(())
    }

    #[tokio::test]
    async fn handshake_peer_tls_alerts_and_transport_errors_fail() {
        for kind in [std::io::ErrorKind::InvalidData, std::io::ErrorKind::ConnectionReset] {
            assert!(
                matches!(handshake_result(&mut FailedRead(kind), MIN_HANDSHAKE_ALERT_GRACE).await, Err(error) if !error.is_empty()),
                "TLS alerts and transport errors must reject the handshake"
            );
        }
    }

    #[tokio::test]
    async fn failed_shutdown_preserves_successful_and_failed_probe_verdicts() {
        for healthy in [true, false] {
            assert_eq!(
                finish_probe(&mut FailedShutdown, "example.com:443", healthy).await,
                healthy,
                "a peer closing the connection must not replace the probe verdict"
            );
        }
    }

    #[test]
    fn tls_config_preserves_ems_and_alpn_policy() -> Result<(), Box<dyn std::error::Error>> {
        praxis_tls::provider::install();
        let tls = CachedClusterTls::try_from_config(&praxis_tls::ClusterTls::default())?;
        for (version, protocols) in [
            (UpstreamHttpVersion::H1, vec![b"http/1.1".to_vec()]),
            (UpstreamHttpVersion::H2, vec![b"h2".to_vec()]),
            (UpstreamHttpVersion::Auto, vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        ] {
            let connector = TlsProbe::build_state(&tls, None, version)?.connector;
            assert!(
                connector.config().require_ems,
                "TLS 1.2 must require Extended Master Secret like upstream connections"
            );
            assert_eq!(
                connector.config().alpn_protocols,
                protocols,
                "ALPN follows the configured HTTP version"
            );
        }
        Ok(())
    }

    #[test]
    fn ipv6_authorities_preserve_brackets_and_nondefault_ports() -> Result<(), String> {
        assert_eq!(
            endpoint_authority("[::1]:443")?,
            "[::1]",
            "HTTPS default port is omitted"
        );
        assert_eq!(
            endpoint_authority("::1:8443")?,
            "[::1]:8443",
            "bare IPv6 endpoint gets brackets"
        );
        assert_eq!(bracket_ipv6("::1"), "[::1]", "IPv6 SNI used as Host must be bracketed");
        Ok(())
    }

    #[test]
    fn empty_server_name_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        praxis_tls::provider::install();
        let cluster: Cluster = serde_yaml::from_str(
            "name: secure\nendpoints: ['example.com:443']\ntls: { sni: example.com }\nhealth_check: { type: tls }",
        )?;
        let mut probe = TlsProbe::new(&cluster, None)?;
        probe.tls.set_sni("");
        assert!(
            tls_server_name(&probe.tls, "example.com:443").is_err(),
            "empty SNI cannot disable certificate verification"
        );
        Ok(())
    }

    #[test]
    fn health_probe_explicit_ca_keeps_valid_roots_and_rejects_empty() -> Result<(), String> {
        let key = rcgen::KeyPair::generate().map_err(|error| error.to_string())?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|error| error.to_string())?;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let valid = params
            .self_signed(&key)
            .map_err(|error| error.to_string())?
            .der()
            .to_vec();

        for material in [Vec::new(), vec![vec![1, 2, 3]]] {
            let ca = CachedCaCerts::new(material);
            assert!(
                trust_store(Some(&ca)).is_err(),
                "explicit unusable roots must fail closed"
            );
        }

        let ca = CachedCaCerts::new(vec![vec![1, 2, 3], valid]);
        let roots = trust_store(Some(&ca))?;
        assert_eq!(
            roots.len(),
            1,
            "the health probe must use the valid root from a mixed bundle"
        );
        Ok(())
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// A peer that fails when the probe reads its handshake result.
    struct FailedRead(std::io::ErrorKind);

    impl tokio::io::AsyncRead for FailedRead {
        fn poll_read(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(self.0.into()))
        }
    }

    /// A peer that accepts writes but has closed before shutdown.
    struct FailedShutdown;

    impl tokio::io::AsyncWrite for FailedShutdown {
        fn poll_write(self: Pin<&mut Self>, _context: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }
    }
}
