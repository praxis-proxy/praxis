// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Prepare an outbound upgrade using the same trusted cluster, policy and
//! address selection as a callout. No inbound headers enter this exchange.

use std::{net::SocketAddrV4, sync::Arc, time::Duration};

use http::{HeaderMap, Method, Uri};
use praxis_core::egress::PeerSpec;
use rustls::{ClientConfig, RootCertStore, pki_types::PrivateKeyDer};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{client::IntoClientRequest as _, protocol::WebSocketConfig},
};

use super::{
    FilterAction, FilterError, FilterPipeline, FilteredSubrequestExecutor, StagedCluster, SubrequestRuntimeResources,
    apply_request_header_mutations, build_sub_filter_context, sanitize_subrequest_headers, staged_cluster,
    subrequest_uri,
};
use crate::{ClusterRef, Request};

/// A validated dial target. Keep it alive until the socket closes.
pub(super) struct WebSocketTarget {
    /// Resolved address, TLS trust anchors and verified server name.
    peer: PeerSpec,
    /// Logical provider authority and normalized path.
    pub(super) uri: Uri,
    /// Outbound credentials for this peer only.
    pub(super) headers: HeaderMap,
    /// Own the cluster admission and endpoint leases through disconnect.
    pin: staged_cluster::PinnedCluster,
    /// Report the outcome to the selected endpoint.
    health: Option<super::attempt::PassiveObservation>,
}

/// Use a single deadline for target preparation and one verified upgrade.
pub(super) async fn connect_websocket(
    executor: &FilteredSubrequestExecutor,
    pipeline: &FilterPipeline,
    cluster: &ClusterRef,
    path: Uri,
) -> Result<WebSocketConnection, FilterError> {
    let deadline = tokio::time::Instant::now() + executor.step_timeout;
    let target =
        tokio::time::timeout_at(deadline, Box::pin(prepare_websocket(executor, pipeline, cluster, path))).await??;
    let WebSocketTarget {
        peer,
        uri,
        headers,
        pin,
        health,
    } = target;
    let result = tokio::time::timeout_at(deadline, async {
        let stream = Box::pin(secure_stream(&peer)).await?;
        Box::pin(WebSocketConnection::upgrade(
            uri,
            headers,
            stream,
            executor.max_response_bytes,
            Some(pin),
        ))
        .await
    })
    .await;
    if let Some(observation) = health {
        observation.finish(!matches!(result, Ok(Ok(_))));
    }
    result?
}

/// Prepare one outbound WSS handshake. The caller owns the connect deadline
/// and must use the resolved peer without another lookup or redirects.
///
/// # Errors
/// Fails closed on selection, credential, TLS or private address failure.
#[expect(
    clippy::too_many_lines,
    reason = "one request context borrows the pipeline through selection and injection"
)]
pub(super) async fn prepare_websocket(
    executor: &FilteredSubrequestExecutor,
    pipeline: &FilterPipeline,
    cluster: &ClusterRef,
    path: Uri,
) -> Result<WebSocketTarget, FilterError> {
    if !pipeline.supports_websocket_credentials() || path.authority().is_some() || path.scheme().is_some() {
        return Err("expected relative upgrade path and credential-only pipeline".into());
    }
    let request = Request {
        method: Method::GET,
        uri: path,
        headers: HeaderMap::new(),
    };
    let resources = SubrequestRuntimeResources {
        client_addr: None,
        client_socket_addr: None,
        local_socket_addr: None,
        downstream_tls: false,
        health_registry: pipeline.health_registry(),
        id_generator: pipeline.id_generator(),
        kv_stores: pipeline.kv_stores(),
        session_stores: pipeline.session_stores(),
        peer_identity: None,
        request_start: executor.downstream.request_start,
        subrequest_client: Some(&executor.client),
        time_source: pipeline.time_source(),
    };
    let mut ctx = build_sub_filter_context(pipeline, &request, resources);
    ctx.extensions.insert(StagedCluster::new(cluster));
    let (upstream, pin) = staged_cluster::stage_cluster(&mut ctx, false)?.ok_or("missing WebSocket cluster")?;
    if !matches!(pipeline.execute_http_request(&mut ctx).await?, FilterAction::Continue) {
        return Err("outbound WebSocket request denied".into());
    }
    staged_cluster::ensure_cluster_unchanged(&ctx, Some(&pin))?;
    let mut peer = PeerSpec::from_upstream(&upstream, pipeline.allow_private_upstreams()).await?;
    if !peer.tls
        || peer.sni.is_empty()
        || !peer
            .tls_config
            .as_ref()
            .is_some_and(praxis_tls::CachedClusterTls::verify)
    {
        return Err("WebSocket cluster must verify TLS".into());
    }
    peer.trust_anchors = executor.client.upstream_ca();
    let mut headers = HeaderMap::new();
    apply_request_header_mutations(&mut headers, &ctx);
    sanitize_subrequest_headers(&mut headers);
    if pipeline.contains_filter("credential_injection") && headers.is_empty() {
        return Err("missing cluster credential".into());
    }
    let authority = upstream
        .authority
        .as_ref()
        .map(http::HeaderValue::to_str)
        .transpose()?
        .unwrap_or(&upstream.address);
    let path = subrequest_uri(None, &request.uri, upstream.base_path.as_deref())?;
    let uri = Uri::builder()
        .scheme("wss")
        .authority(authority)
        .path_and_query(path.path_and_query().ok_or("missing path")?.clone())
        .build()?;
    Ok(WebSocketTarget {
        peer,
        uri,
        headers,
        health: super::attempt::PassiveObservation::new(&ctx, cluster),
        pin,
    })
}
/// Erase the concrete TLS stream without exposing network handles to a filter.
trait Wire: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Wire for T {}

/// A framed upstream connection. The endpoint lease lives exactly as long as the socket.
pub struct WebSocketConnection {
    /// Only framed access is exposed to the application.
    wire: WebSocketStream<Box<dyn Wire>>,
    /// Loopback connections have no cluster.
    _pin: Option<staged_cluster::PinnedCluster>,
}

impl WebSocketConnection {
    /// Access the framed stream without transferring the endpoint lease.
    pub fn stream(&mut self) -> &mut WebSocketStream<impl AsyncRead + AsyncWrite + Unpin + Send + use<>> {
        &mut self.wire
    }

    /// Open a cleartext socket to an explicitly configured loopback service.
    ///
    /// # Errors
    /// Reject remote destinations and absolute request targets before dialing.
    pub async fn loopback(
        address: SocketAddrV4,
        path: Uri,
        limit: usize,
        deadline: Duration,
    ) -> Result<Self, FilterError> {
        if !address.ip().is_loopback() || path.authority().is_some() || path.scheme().is_some() {
            return Err("expected loopback address and relative path".into());
        }
        let uri = Uri::builder()
            .scheme("ws")
            .authority(address.to_string())
            .path_and_query(path.path_and_query().ok_or("missing path")?.clone())
            .build()?;
        timeout(deadline, async {
            let stream = TcpStream::connect(address).await?;
            Box::pin(Self::upgrade(uri, HeaderMap::new(), Box::new(stream), limit, None)).await
        })
        .await?
    }

    /// Make exactly one upgrade, with no redirects and no application replay.
    async fn upgrade(
        uri: Uri,
        mut headers: HeaderMap,
        stream: Box<dyn Wire>,
        limit: usize,
        pin: Option<staged_cluster::PinnedCluster>,
    ) -> Result<Self, FilterError> {
        let mut request = uri.into_client_request()?;
        for (name, value) in &mut headers {
            if request.headers().contains_key(name) || name.as_str().starts_with("sec-websocket-") {
                return Err("reserved WebSocket header".into());
            }
            value.set_sensitive(true);
        }
        request.headers_mut().extend(headers);
        let config = WebSocketConfig::default()
            .max_message_size(Some(limit))
            .max_frame_size(Some(limit));
        let (wire, _) = Box::pin(client_async_with_config(request, stream, Some(config)))
            .await
            .map_err(|_error| "WebSocket upgrade failed")?;
        Ok(Self { wire, _pin: pin })
    }
}

/// Use the installed Praxis crypto provider. Require explicit cluster or
/// deployment trust anchors and authenticate the peer before sending headers.
async fn secure_stream(peer: &PeerSpec) -> Result<Box<dyn Wire>, FilterError> {
    let tls = peer.tls_config.as_ref().ok_or("TLS required")?;
    let ca = tls.ca().or(peer.trust_anchors.as_ref()).ok_or("provider CA required")?;
    let mut roots = RootCertStore::empty();
    for der in ca.der_certs() {
        roots.add(der.clone().into())?;
    }
    let builder = ClientConfig::builder().with_root_certificates(roots);
    let config = if let Some(cert) = tls.client_cert() {
        let key = PrivateKeyDer::try_from(cert.key_der().to_vec())?;
        builder.with_client_auth_cert(cert.cert_der().iter().cloned().map(Into::into).collect(), key)?
    } else {
        builder.with_no_client_auth()
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(peer.address).await?;
    tcp.set_nodelay(true)?;
    Ok(Box::new(
        connector.connect(peer.sni.to_string().try_into()?, tcp).await?,
    ))
}
