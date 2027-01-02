// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The intercepted tunnel's TLS handshake: which certificate it serves, and
//! why it failed.

use std::{
    error::Error,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use rustls::{
    AlertDescription, InvalidMessage,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};

use super::TunnelHost;

/// Serves a tunnel's leaf when the client's SNI names the CONNECT host or
/// rustls reports no SNI.
///
/// Clients send no SNI for an IP address, and rustls treats an IP address
/// sent as SNI as none. Any other DNS name aborts the handshake without
/// minting a certificate for it, and [`classify`](Self::classify) then
/// reports [`HandshakeFailure::SniMismatch`].
///
/// Build one per tunnel. Each `ClientHello` resets what `classify` reports,
/// and `classify` reports an SNI refusal once, so handshakes in turn can
/// share a resolver, but concurrent ones can't be told apart.
#[derive(Debug)]
pub struct TunnelCertResolver {
    /// The CONNECT host.
    host: TunnelHost,

    /// Its leaf.
    cert: Arc<CertifiedKey>,

    /// Set when the last `ClientHello` named another host, until `classify`
    /// reports it.
    refused_sni: AtomicBool,
}

impl TunnelCertResolver {
    /// A resolver serving `cert` for `host`.
    #[must_use]
    pub const fn new(host: TunnelHost, cert: Arc<CertifiedKey>) -> Self {
        Self {
            host,
            cert,
            refused_sni: AtomicBool::new(false),
        }
    }

    /// Why a handshake through this resolver failed; `error` is what the
    /// handshake returned, searched along its source chain. Reporting an SNI
    /// refusal clears it, so a later handshake that fails before its
    /// `ClientHello` isn't blamed on it.
    #[must_use]
    pub fn classify(&self, error: &(dyn Error + 'static)) -> HandshakeFailure {
        if self.refused_sni.swap(false, Ordering::AcqRel) {
            return HandshakeFailure::SniMismatch;
        }
        HandshakeFailure::classify(error)
    }
}

impl ResolvesServerCert for TunnelCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let named = client_hello.server_name().is_none_or(|sni| self.host.matches_sni(sni));
        self.refused_sni.store(!named, Ordering::Release);
        named.then(|| Arc::clone(&self.cert))
    }
}

/// Why an intercepted tunnel's TLS handshake failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeFailure {
    /// The client's SNI named a host other than the CONNECT host.
    SniMismatch,

    /// Rustls reported a record-layer error, as plaintext HTTP causes. Best
    /// effort: a malformed TLS `ClientHello` can report the same error, and
    /// most others are [`HandshakeFailed`](Self::HandshakeFailed).
    NotTls,

    /// The client doesn't trust the interception CA: it sent `unknown_ca`.
    ClientRejectedCa,

    /// The client rejected the minted certificate without saying why: it
    /// sent `bad_certificate` or `certificate_unknown`. Go and Java clients
    /// send these when they don't trust the CA; clients built on OpenSSL
    /// (curl, Python) send `bad_certificate` when the leaf isn't valid yet,
    /// which clock skew causes.
    ClientRejectedCert,

    /// The client sent `certificate_expired`: by its clock, the leaf or a CA
    /// certificate it chains to isn't valid. Usually its clock and the
    /// proxy's disagree by more than the leaf's hour of margin, or it trusts
    /// an expired copy of the CA. rustls clients send it for a leaf that
    /// isn't valid yet too.
    CertExpired,

    /// The client closed the connection mid-handshake, or sent
    /// `close_notify` or `user_canceled` before it ended.
    ClientHungUp,

    /// Any other failure.
    HandshakeFailed,
}

impl HandshakeFailure {
    /// The reason as logged: `sni_mismatch`, `not_tls`, `client_rejected_ca`,
    /// `client_rejected_cert`, `cert_expired`, `client_hung_up` or
    /// `handshake_failed`.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::SniMismatch => "sni_mismatch",
            Self::NotTls => "not_tls",
            Self::ClientRejectedCa => "client_rejected_ca",
            Self::ClientRejectedCert => "client_rejected_cert",
            Self::CertExpired => "cert_expired",
            Self::ClientHungUp => "client_hung_up",
            Self::HandshakeFailed => "handshake_failed",
        }
    }

    /// Classify a handshake error from the first `rustls::Error` or
    /// `io::Error` along its source chain. SNI refusals are told apart only
    /// by [`TunnelCertResolver::classify`].
    #[must_use]
    pub fn classify(error: &(dyn Error + 'static)) -> Self {
        std::iter::successors(Some(error), |current| Error::source(*current))
            .find_map(Self::from_error)
            .unwrap_or(Self::HandshakeFailed)
    }

    /// The failure one error in the chain names, if it is a rustls or I/O
    /// error. An `io::Error`'s own `source()` skips the error it wraps, so
    /// that one is checked here.
    fn from_error(error: &(dyn Error + 'static)) -> Option<Self> {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return Some(Self::from_rustls(tls));
        }
        let io = error.downcast_ref::<io::Error>()?;
        if matches!(
            io.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
        ) {
            return Some(Self::ClientHungUp);
        }
        io.get_ref().and_then(|inner| Self::from_error(inner))
    }

    /// The failure a rustls error names. The record layer's errors are taken
    /// to mean the bytes aren't TLS, though rustls also reports an invalid
    /// content type for an unknown ECH type inside a `ClientHello`.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "rustls::Error is non_exhaustive; only the named cases are classified"
    )]
    const fn from_rustls(error: &rustls::Error) -> Self {
        match error {
            rustls::Error::AlertReceived(AlertDescription::UnknownCA) => Self::ClientRejectedCa,
            rustls::Error::AlertReceived(AlertDescription::BadCertificate | AlertDescription::CertificateUnknown) => {
                Self::ClientRejectedCert
            },
            rustls::Error::AlertReceived(AlertDescription::CertificateExpired) => Self::CertExpired,
            rustls::Error::AlertReceived(AlertDescription::CloseNotify | AlertDescription::UserCanceled) => {
                Self::ClientHungUp
            },
            rustls::Error::InvalidMessage(
                InvalidMessage::InvalidContentType
                | InvalidMessage::UnknownProtocolVersion
                | InvalidMessage::MessageTooLarge,
            ) => Self::NotTls,
            _ => Self::HandshakeFailed,
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use std::{fmt, time::SystemTime};

    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, pki_types::ServerName,
    };

    use super::*;
    use crate::{
        intercept::{InterceptCa, LeafMinter},
        test_utils::intercept::{TestCaFlaw, TestCaKey, TestInterceptCa, gen_intercept_ca},
    };

    /// A CA, and a resolver serving a leaf it minted for `host`.
    fn resolver(host: &str) -> (TestInterceptCa, Arc<TunnelCertResolver>) {
        crate::test_utils::ensure_crypto_provider();
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let loaded = InterceptCa::load(&ca.cert_path, &ca.key_path).expect("valid CA");
        let minter = LeafMinter::new(loaded, std::time::Duration::from_secs(3_600)).expect("minter");
        let host = TunnelHost::parse(host).expect("valid host");
        let leaf = minter.mint(&host, SystemTime::now()).expect("mint");
        (ca, Arc::new(TunnelCertResolver::new(host, leaf.certified)))
    }

    /// A server config that resolves through `resolver`.
    fn server_config(resolver: &Arc<TunnelCertResolver>) -> Arc<ServerConfig> {
        let provider = crate::provider::installed_provider().expect("provider");
        let resolver: Arc<dyn ResolvesServerCert> = Arc::<TunnelCertResolver>::clone(resolver);
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        Arc::new(config)
    }

    /// A client config trusting `ca`, or nothing.
    fn client_config(ca: Option<&TestInterceptCa>) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        if let Some(ca) = ca {
            roots
                .add(ca.cert.to_der().expect("CA DER").into())
                .expect("trust the CA");
        }
        let provider = crate::provider::installed_provider().expect("provider");
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }

    /// Move the client's pending TLS bytes to the server.
    fn client_to_server(client: &mut ClientConnection, server: &mut ServerConnection) {
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).expect("client write");
        let mut reader = bytes.as_slice();
        while !reader.is_empty() {
            server.read_tls(&mut reader).expect("server read");
        }
    }

    /// Move the server's pending TLS bytes to the client.
    fn server_to_client(server: &mut ServerConnection, client: &mut ClientConnection) {
        let mut bytes = Vec::new();
        server.write_tls(&mut bytes).expect("server write");
        let mut reader = bytes.as_slice();
        while !reader.is_empty() {
            client.read_tls(&mut reader).expect("client read");
        }
    }

    /// Run a handshake in memory; the server's error, if it failed.
    fn handshake(resolver: &Arc<TunnelCertResolver>, client: Arc<ClientConfig>, name: &str) -> Option<rustls::Error> {
        let mut server = ServerConnection::new(server_config(resolver)).expect("server");
        let name = ServerName::try_from(name.to_owned()).expect("server name");
        let mut client = ClientConnection::new(client, name).expect("client");
        for _ in 0..16 {
            client_to_server(&mut client, &mut server);
            if let Err(err) = server.process_new_packets() {
                return Some(err);
            }
            server_to_client(&mut server, &mut client);
            if client.process_new_packets().is_err() {
                client_to_server(&mut client, &mut server);
                return server.process_new_packets().err();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return None;
            }
        }
        panic!("the handshake did not finish");
    }

    #[test]
    fn serves_the_leaf_when_sni_names_the_host() {
        let (ca, resolver) = resolver("api.example.com");
        for name in ["api.example.com", "API.Example.com"] {
            let failed = handshake(&resolver, client_config(Some(&ca)), name);
            assert!(failed.is_none(), "{name}: {failed:?}");
        }
    }

    #[test]
    fn serves_the_leaf_without_sni_to_an_ip_host() {
        let (ca, resolver) = resolver("127.0.0.1");
        let failed = handshake(&resolver, client_config(Some(&ca)), "127.0.0.1");
        assert!(failed.is_none(), "an IP host's client sends no SNI: {failed:?}");
    }

    #[test]
    fn refuses_sni_for_another_host() {
        let (ca, resolver) = resolver("api.example.com");
        let failed = handshake(&resolver, client_config(Some(&ca)), "other.example.com").expect("refused");
        assert_eq!(resolver.classify(&failed), HandshakeFailure::SniMismatch);
        assert_eq!(
            HandshakeFailure::classify(&failed),
            HandshakeFailure::HandshakeFailed,
            "only the resolver can tell an SNI refusal apart"
        );
    }

    #[test]
    fn a_later_handshake_is_not_blamed_on_an_earlier_mismatch() {
        let (_ca, resolver) = resolver("api.example.com");
        let mismatched = handshake(&resolver, client_config(None), "other.example.com").expect("refused");
        assert_eq!(resolver.classify(&mismatched), HandshakeFailure::SniMismatch);
        assert_eq!(
            resolver.classify(&io::Error::from(io::ErrorKind::UnexpectedEof)),
            HandshakeFailure::ClientHungUp,
            "a later client that hangs up before its ClientHello"
        );
        let refused_again = handshake(&resolver, client_config(None), "other.example.com").expect("refused");
        assert_eq!(resolver.classify(&refused_again), HandshakeFailure::SniMismatch);
        let untrusted = handshake(&resolver, client_config(None), "api.example.com").expect("rejected");
        assert_eq!(
            resolver.classify(&untrusted),
            HandshakeFailure::ClientRejectedCa,
            "the second client named the host: {untrusted}"
        );
    }

    #[test]
    fn a_client_that_does_not_trust_the_ca_rejects_it() {
        let (_ca, resolver) = resolver("api.example.com");
        let failed = handshake(&resolver, client_config(None), "api.example.com").expect("rejected");
        assert_eq!(
            resolver.classify(&failed),
            HandshakeFailure::ClientRejectedCa,
            "{failed}"
        );
        let wrapped = io::Error::new(io::ErrorKind::InvalidData, failed);
        assert_eq!(
            resolver.classify(&wrapped),
            HandshakeFailure::ClientRejectedCa,
            "inside io::Error"
        );
    }

    #[test]
    fn plaintext_http_is_not_tls() {
        let (_ca, resolver) = resolver("api.example.com");
        let mut server = ServerConnection::new(server_config(&resolver)).expect("server");
        let mut request = b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n".as_slice();
        server.read_tls(&mut request).expect("read");
        let failed = server.process_new_packets().expect_err("not TLS");
        assert_eq!(resolver.classify(&failed), HandshakeFailure::NotTls, "{failed}");
    }

    #[test]
    fn a_client_that_closes_mid_handshake_hung_up() {
        let (ca, resolver) = resolver("api.example.com");
        let mut server = ServerConnection::new(server_config(&resolver)).expect("server");
        let name = ServerName::try_from("api.example.com".to_owned()).expect("server name");
        let mut client = ClientConnection::new(client_config(Some(&ca)), name).expect("client");
        client_to_server(&mut client, &mut server);
        server.process_new_packets().expect("the ClientHello");
        client.send_close_notify();
        client_to_server(&mut client, &mut server);
        let failed = server.process_new_packets().expect_err("closed mid-handshake");
        assert_eq!(resolver.classify(&failed), HandshakeFailure::ClientHungUp, "{failed}");
    }

    #[test]
    fn closed_connections_are_hang_ups() {
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
        ] {
            assert_eq!(
                HandshakeFailure::classify(&io::Error::from(kind)),
                HandshakeFailure::ClientHungUp,
                "{kind:?}"
            );
        }
        assert_eq!(
            HandshakeFailure::classify(&io::Error::other("boom")),
            HandshakeFailure::HandshakeFailed
        );
        for alert in [AlertDescription::CloseNotify, AlertDescription::UserCanceled] {
            assert_eq!(
                HandshakeFailure::classify(&rustls::Error::AlertReceived(alert)),
                HandshakeFailure::ClientHungUp,
                "{alert:?}"
            );
        }
        let nested = io::Error::other(io::Error::from(io::ErrorKind::ConnectionReset));
        assert_eq!(
            HandshakeFailure::classify(&nested),
            HandshakeFailure::ClientHungUp,
            "an io::Error inside an io::Error is checked too"
        );
    }

    #[test]
    fn certificate_alerts_name_the_failure() {
        for (alert, failure) in [
            (AlertDescription::UnknownCA, HandshakeFailure::ClientRejectedCa),
            (AlertDescription::BadCertificate, HandshakeFailure::ClientRejectedCert),
            (
                AlertDescription::CertificateUnknown,
                HandshakeFailure::ClientRejectedCert,
            ),
            (AlertDescription::CertificateExpired, HandshakeFailure::CertExpired),
            (AlertDescription::HandshakeFailure, HandshakeFailure::HandshakeFailed),
        ] {
            let received = rustls::Error::AlertReceived(alert);
            assert_eq!(HandshakeFailure::classify(&received), failure, "{alert:?}");
        }
    }

    /// A handshake record holding a `ClientHello` with an empty body.
    const EMPTY_CLIENT_HELLO: [u8; 9] = [0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00];

    #[test]
    fn a_malformed_client_hello_is_tls_that_failed() {
        let (_ca, resolver) = resolver("api.example.com");
        let mut server = ServerConnection::new(server_config(&resolver)).expect("server");
        let mut record = EMPTY_CLIENT_HELLO.as_slice();
        server.read_tls(&mut record).expect("read");
        let failed = server.process_new_packets().expect_err("malformed");
        assert_eq!(
            resolver.classify(&failed),
            HandshakeFailure::HandshakeFailed,
            "{failed}"
        );
    }

    /// An error whose source is an `io::Error`, as a TLS acceptor wraps one.
    #[derive(Debug)]
    struct Wrapped(io::Error);

    impl fmt::Display for Wrapped {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("handshake failed")
        }
    }

    impl Error for Wrapped {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn classification_follows_the_source_chain() {
        let inner = rustls::Error::InvalidMessage(InvalidMessage::InvalidContentType);
        let wrapped = Wrapped(io::Error::new(io::ErrorKind::InvalidData, inner));
        assert_eq!(HandshakeFailure::classify(&wrapped), HandshakeFailure::NotTls);
    }

    #[test]
    fn reasons_are_distinct() {
        let failures = [
            HandshakeFailure::SniMismatch,
            HandshakeFailure::NotTls,
            HandshakeFailure::ClientRejectedCa,
            HandshakeFailure::ClientRejectedCert,
            HandshakeFailure::CertExpired,
            HandshakeFailure::ClientHungUp,
            HandshakeFailure::HandshakeFailed,
        ];
        let mut reasons: Vec<&str> = failures.iter().map(|failure| failure.reason()).collect();
        reasons.sort_unstable();
        reasons.dedup();
        assert_eq!(reasons.len(), failures.len(), "{reasons:?}");
    }
}
