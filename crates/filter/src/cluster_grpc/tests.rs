// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Cluster-backed RPC policy and real HTTP/2 interoperability tests.

use std::{net::SocketAddr, sync::atomic::AtomicUsize, time::Duration};

use http::{HeaderMap, Method};
use http_body_util::{BodyExt as _, Empty};
use praxis_core::{
    config::{Cluster, UpstreamHttpVersion},
    connectivity::peer::AddressResolutionError,
    egress::{UpstreamPeerError, hyper::DuplexError},
    health::build_health_registry,
    subrequest::{SubRequest, SubRequestClient, SubRequestError},
};
use praxis_tls::{
    CaConfig, ClientCertMode, ListenerTls,
    test_utils::{TestCerts, gen_test_certs},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::mpsc,
    task::JoinHandle,
};
use tokio_stream::wrappers::ReceiverStream;

use super::*;
use crate::test_utils::{make_filter_context, make_request};

#[test]
fn rejects_unsupported_cluster_options_at_construction() -> Result<(), FilterError> {
    for extra in [
        "http: {version: h1}",
        "http: {version: auto}",
        "http: {version: h2, base_path: /prefix}",
        "read_timeout_ms: 100",
        "write_timeout_ms: 100",
        "tls: {verify: false}",
        "retry_policy: {max_retries: 1}",
        "retry_policy: {max_retries: 0, request_timeout_ms: 100}",
    ] {
        let mut cluster = config("127.0.0.1:1", "")?;
        let patch: serde_yaml::Value = serde_yaml::from_str(extra)?;
        let mut value = serde_yaml::to_value(&cluster)?;
        for (key, val) in patch.as_mapping().ok_or("expected mapping")? {
            value
                .as_mapping_mut()
                .ok_or("expected cluster mapping")?
                .insert(key.clone(), val.clone());
        }
        cluster = serde_yaml::from_value(value)?;
        let error = GrpcCluster::new(ClusterRef::resolve(&cluster)?)
            .err()
            .ok_or("unsupported policy was accepted")?;
        assert!(
            error.to_string().contains("cluster gRPC"),
            "must reject {extra}: {error}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn admission_and_endpoint_selection_release_when_an_unused_call_drops() -> Result<(), FilterError> {
    let config = config(
        "127.0.0.1:1",
        "max_connections: 1\nload_balancer_strategy: least_connections",
    )?;
    let cluster = ClusterRef::resolve(&config)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let request = make_request(Method::GET, "/");
    let ctx = make_filter_context(&request);
    let call = client.prepare(&ctx)?;
    assert_eq!(cluster.active_requests(), 1);
    assert_eq!(cluster.entry().least_connections_load("127.0.0.1:1"), 1);
    let error = client.prepare(&ctx).err().ok_or("admission limit was ignored")?;
    assert!(error.to_string().contains("max_connections"));
    drop(call);
    assert_eq!(cluster.active_requests(), 0);
    assert_eq!(cluster.entry().least_connections_load("127.0.0.1:1"), 0);
    Ok(())
}

#[tokio::test]
async fn callout_identity_never_comes_from_the_inference_client() -> Result<(), FilterError> {
    for (http, expected) in [
        ("http: {version: h2}", "rpc.example"),
        ("http: {version: h2, authority: fixed.example:443}", "fixed.example"),
        ("http: {version: h2, authority: {from: endpoint}}", "rpc.example"),
    ] {
        let yaml = format!("name: rpc\nendpoints: [rpc.example:443]\n{http}\ntls: {{}}\n");
        let cluster = GrpcCluster::new(ClusterRef::resolve(&serde_yaml::from_str(&yaml)?)?)?;
        let mut request = make_request(Method::GET, "https://attacker.example/inference");
        request.headers.insert(HOST, "attacker.example".parse()?);
        let call = cluster.prepare(&make_filter_context(&request))?;
        let upstream = call.selected.ok_or("missing selection")?.upstream;
        let tls = upstream.tls.as_ref().ok_or("missing TLS")?;
        assert_eq!(
            praxis_core::connectivity::peer::tls_server_name(tls, &upstream.address)?,
            expected
        );
        assert!(
            !rpc_uri(&upstream, &request.uri)?
                .to_string()
                .contains("attacker.example")
        );
    }
    Ok(())
}

#[tokio::test]
async fn bidirectional_tonic_rpc_responds_before_upload_eof_without_reusing_upload_data() -> Result<(), FilterError> {
    let server = Server::start(None, false).await?;
    let cluster = ClusterRef::resolve(&config(&server.address.to_string(), "max_connections: 1")?)?;
    let client = GrpcCluster::new(cluster.clone())?;
    for _round in 0..2 {
        let (sender, mut replies) = open(&client).await?;
        sender.send("first".to_owned()).await?;
        assert_eq!(
            next(&mut replies).await?,
            Some("first".to_owned()),
            "response must arrive before the second upload"
        );
        assert_eq!(cluster.active_requests(), 1);
        sender.send("second".to_owned()).await?;
        assert_eq!(next(&mut replies).await?, Some("second".to_owned()));
        drop(sender);
        assert_eq!(next(&mut replies).await?, None);
        released(&cluster).await?;
    }
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        2,
        "a DATA-bearing RPC closes because Hyper exposes no final-write drain signal"
    );
    Ok(())
}

/// Trip a shared peer circuit on the first transport failure.
fn breaker_client() -> SubRequestClient {
    breaker_with_recovery(Duration::from_secs(30), 1)
}

/// Use a zero recovery window to make a probe eligible without sleeping.
fn breaker_with_recovery(recovery_window: Duration, slots: usize) -> SubRequestClient {
    use praxis_core::{circuit::CircuitBreakerConfig, subrequest::SubRequestConnectorOptions};

    praxis_tls::provider::install();
    SubRequestClient::new(SubRequestConnector::with_options(SubRequestConnectorOptions {
        keepalive_pool_size: 1,
        max_connections: Some(slots),
        circuit_breaker: Some(CircuitBreakerConfig {
            threshold: 1,
            recovery_window,
            half_open_timeout: Duration::from_secs(30),
        }),
    }))
}

/// Exercise ordinary HTTP admission through the same peer registry as the RPC.
async fn http_status(transport: &SubRequestClient, peer: &PeerSpec) -> Result<u16, SubRequestError> {
    let http = SubRequest {
        method: Method::GET,
        uri: Uri::from_static("/"),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    Box::pin(transport.execute(peer, &http, 1024, Duration::from_secs(1), None))
        .await
        .map(|response| response.status)
}

#[tokio::test]
async fn failed_rpc_opens_the_peer_circuit_for_http_and_grpc() -> Result<(), FilterError> {
    let (_socket, address) = crate::test_support::refusing_addr();
    let client = GrpcCluster::new(ClusterRef::resolve(&config(&address.to_string(), "")?)?)?;
    let transport = breaker_client();
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.subrequest_client = Some(&transport);
    let first = empty_call_error(&client, &ctx).await?;
    assert!(!first.contains("circuit open"), "the initial RPC can dial");
    let peer = PeerSpec::new(address, false, "");
    let result = http_status(&transport, &peer).await;
    assert!(
        matches!(result, Err(SubRequestError::CircuitOpen { .. })),
        "HTTP must see the RPC failure"
    );
    let blocked = empty_call_error(&client, &ctx).await?;
    assert!(blocked.contains("circuit open"), "unexpected RPC error: {blocked}");
    Ok(())
}

#[tokio::test]
async fn local_upload_failure_before_headers_leaves_http_admission_open() -> Result<(), FilterError> {
    let server = Server::start(None, false).await?;
    let transport = breaker_client();
    let client = GrpcCluster::new(ClusterRef::resolve(&config(&server.address.to_string(), "")?)?)?;
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.subrequest_client = Some(&transport);
    let mut call = client.prepare(&ctx)?;
    let stream = tokio_stream::iter([Err::<Frame<Bytes>, _>(std::io::Error::other("upload failed"))]);
    let upload = Request::builder()
        .uri("/test.Echo/WaitForReset")
        .body(http_body_util::StreamBody::new(stream))?;
    let error = tokio::time::timeout(Duration::from_secs(3), call.call(upload))
        .await?
        .err()
        .ok_or("a failed upload must not return response headers")?;
    let failure = error
        .downcast_ref::<DuplexError>()
        .ok_or("expected a transport error")?;
    assert!(!failure.is_peer_failure(), "an upload error came from the caller");
    let mut peer = PeerSpec::plain(server.address);
    Arc::make_mut(&mut peer.connection).http_version = UpstreamHttpVersion::H2;
    assert_eq!(
        http_status(&transport, &peer).await?,
        200,
        "the circuit must stay closed"
    );
    Ok(())
}

/// Give a healthy test admission one second to complete.
fn admission_deadline() -> Result<tokio::time::Instant, FilterError> {
    tokio::time::Instant::now()
        .checked_add(Duration::from_secs(1))
        .ok_or_else(|| "invalid test deadline".into())
}

#[tokio::test]
async fn expired_duplex_setup_preserves_the_next_recovery_probe() -> Result<(), FilterError> {
    let server = Server::start(None, false).await?;
    let transport = breaker_with_recovery(Duration::ZERO, 2);
    let mut peer = PeerSpec::plain(server.address);
    Arc::make_mut(&mut peer.connection).http_version = UpstreamHttpVersion::H2;
    reset_probe(server.address, &transport).await?;
    assert!(
        matches!(
            DuplexAdmission::acquire(Some(transport.connector()), &peer, tokio::time::Instant::now()).await,
            Err(SubRequestError::DeadlineExceeded)
        ),
        "an expired setup must leave the peer probe available"
    );
    recover_via_grpc(server.address, &transport, &peer).await?;
    assert_eq!(
        http_status(&transport, &peer).await?,
        200,
        "successful RPC recovery must immediately admit ordinary HTTP"
    );
    assert_eq!(
        server.requests.load(Ordering::SeqCst),
        4,
        "two RPCs and two HTTP calls reached the peer"
    );
    Ok(())
}

/// Open the shared circuit with a reset from the actual peer.
async fn reset_probe(address: SocketAddr, transport: &SubRequestClient) -> Result<(), FilterError> {
    let client = GrpcCluster::new(ClusterRef::resolve(&config(&address.to_string(), "")?)?)?;
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.subrequest_client = Some(transport);
    let mut call = client.prepare(&ctx)?;
    let reset = Request::builder().uri("/test.Echo/Reset").body(Empty::<Bytes>::new())?;
    let error = tokio::time::timeout(Duration::from_secs(3), call.call(reset))
        .await?
        .err()
        .ok_or("the fixture must reset the first RPC")?;
    assert!(
        error
            .downcast_ref::<DuplexError>()
            .is_some_and(DuplexError::is_peer_failure),
        "expected a peer reset, got {error}"
    );
    Ok(())
}

/// Finish a real half-open probe through Tonic, including its response trailers.
async fn recover_via_grpc(
    address: SocketAddr,
    transport: &SubRequestClient,
    peer: &PeerSpec,
) -> Result<(), FilterError> {
    let cluster = ClusterRef::resolve(&config(&address.to_string(), "")?)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.subrequest_client = Some(transport);
    let (sender, mut replies) = open_with_context(&client, &ctx).await?;
    assert_eq!(
        http_status(transport, peer).await?,
        200,
        "response headers must release the probe while both RPC halves are live"
    );
    sender.send("probe".to_owned()).await?;
    drop(sender);
    assert_eq!(next(&mut replies).await?.as_deref(), Some("probe"));
    assert_eq!(next(&mut replies).await?, None);
    released(&cluster).await
}

#[tokio::test]
async fn abandoned_duplex_probes_release_their_slot_without_a_health_failure() -> Result<(), FilterError> {
    let transport = breaker_client();
    let peer = PeerSpec::new("127.0.0.1:1".parse()?, false, "");
    let runtime = transport.connector();
    let cancelled = DuplexAdmission::acquire(Some(runtime), &peer, admission_deadline()?).await?;
    drop(cancelled);
    let next = DuplexAdmission::acquire(Some(runtime), &peer, admission_deadline()?).await?;
    drop(next);
    assert_eq!(
        transport.evict_idle_circuits(Duration::ZERO),
        1,
        "a healthy idle circuit retains no probe"
    );
    Ok(())
}

#[tokio::test]
async fn rpc_and_http_callouts_share_runtime_admission() -> Result<(), FilterError> {
    let server = Server::start(None, false).await?;
    let cluster = ClusterRef::resolve(&config(&server.address.to_string(), "")?)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let connector = crate::test_support::connector(1, Some(1)).without_admission_wait();
    let transport = SubRequestClient::new(connector.clone());
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.subrequest_client = Some(&transport);

    let occupied = connector.try_acquire_permit(Duration::ZERO).await?;
    let error = empty_call_error(&client, &ctx).await?;
    assert!(error.contains("admission unavailable"), "unexpected error: {error}");
    assert_eq!(server.accepted.load(Ordering::SeqCst), 0, "no dial before admission");
    assert_eq!(cluster.active_requests(), 0, "refusal releases the cluster lease");
    drop(occupied);

    let (sender, replies) = open_with_context(&client, &ctx).await?;
    assert!(
        connector.try_acquire_permit(Duration::ZERO).await.is_err(),
        "an open RPC holds the runtime slot"
    );
    drop((sender, replies));
    released(&cluster).await?;
    assert!(
        connector.try_acquire_permit(Duration::ZERO).await?.is_some(),
        "cancellation releases the runtime slot"
    );
    Ok(())
}

#[tokio::test]
async fn cancelling_a_response_releases_admission_and_allows_a_new_rpc() -> Result<(), FilterError> {
    let server = Server::start(None, false).await?;
    let cluster = ClusterRef::resolve(&config(&server.address.to_string(), "max_connections: 1")?)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let (sender, replies) = open(&client).await?;
    drop(replies);
    released(&cluster).await?;
    assert!(sender.is_closed(), "cancellation must drop the upload source too");
    let (sender, mut replies) = open(&client).await?;
    sender.send("after cancellation".to_owned()).await?;
    assert_eq!(next(&mut replies).await?, Some("after cancellation".to_owned()));
    Ok(())
}

#[tokio::test]
async fn cancelling_one_rpc_does_not_interrupt_another() -> Result<(), FilterError> {
    let server = Server::start(None, false).await?;
    let cluster = ClusterRef::resolve(&config(&server.address.to_string(), "max_connections: 2")?)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let (cancelled_sender, cancelled) = open(&client).await?;
    let (sender, mut replies) = open(&client).await?;
    drop(cancelled);
    sender.send("survived".to_owned()).await?;
    assert_eq!(next(&mut replies).await?, Some("survived".to_owned()));
    drop(sender);
    assert_eq!(next(&mut replies).await?, None);
    released(&cluster).await?;
    assert!(cancelled_sender.is_closed());
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        2,
        "live RPCs have independent connections"
    );
    Ok(())
}

#[tokio::test]
async fn cluster_setup_timeout_bounds_a_stalled_tls_handshake() -> Result<(), FilterError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let peer = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        std::future::pending::<()>().await;
        drop(socket);
        Ok::<(), FilterError>(())
    });
    let cluster = ClusterRef::resolve(&config(
        &address.to_string(),
        "tls: {sni: localhost}\ntotal_connection_timeout_ms: 50",
    )?)?;
    let client = GrpcCluster::new(cluster.clone())?;
    praxis_tls::provider::install();
    let result = open(&client).await;
    peer.abort();
    let error = result.err().ok_or("stalled handshake unexpectedly succeeded")?;
    assert!(
        !error.is::<tokio::time::error::Elapsed>(),
        "the cluster timeout must fire before the test deadline"
    );
    assert!(
        error.to_string().contains("connection"),
        "expected a setup error: {error}"
    );
    released(&cluster).await?;
    Ok(())
}

#[tokio::test]
async fn cancellation_releases_an_upload_blocked_by_http2_flow_control() -> Result<(), FilterError> {
    let server = Server::start_with_window(None, false, 0, false).await?;
    let cluster = ClusterRef::resolve(&config(&server.address.to_string(), "max_connections: 1")?)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let (sender, replies) = open(&client).await?;
    sender.send("blocked frame".to_owned()).await?;
    sender.send("queued frame".to_owned()).await?;
    drop(replies);
    released(&cluster).await?;
    assert!(sender.is_closed());
    Ok(())
}

#[tokio::test]
async fn mtls_accepts_the_configured_identity_and_rejects_missing_or_wrong_identity() -> Result<(), FilterError> {
    let certs = gen_test_certs();
    let other = gen_test_certs();
    let server = Server::start(Some(acceptor(&certs, true, true)?), false).await?;
    let valid = tls_config(&certs, Some(&certs), "localhost");
    let client = GrpcCluster::new(ClusterRef::resolve(&config(&server.address.to_string(), &valid)?)?)?;
    let (sender, mut replies) = open(&client).await?;
    sender.send("authenticated".to_owned()).await?;
    assert_eq!(next(&mut replies).await?, Some("authenticated".to_owned()));
    drop(sender);
    assert_eq!(next(&mut replies).await?, None);
    for identity in [None, Some(&other)] {
        let cluster = ClusterRef::resolve(&config(
            &server.address.to_string(),
            &tls_config(&certs, identity, "localhost"),
        )?)?;
        let client = GrpcCluster::new(cluster.clone())?;
        assert!(
            rpc_fails(&client).await,
            "server must require its trusted client identity"
        );
        released(&cluster).await?;
    }
    Ok(())
}

#[tokio::test]
async fn server_trust_hostname_and_h2_alpn_fail_closed() -> Result<(), FilterError> {
    let certs = gen_test_certs();
    let wrong_ca = gen_test_certs();
    let server = Server::start(Some(acceptor(&certs, false, true)?), false).await?;
    let trusted = tls_config(&certs, None, "localhost");
    let client = GrpcCluster::new(ClusterRef::resolve(&config(&server.address.to_string(), &trusted)?)?)?;
    let (sender, mut replies) = open(&client).await?;
    sender.send("trusted".to_owned()).await?;
    assert_eq!(next(&mut replies).await?, Some("trusted".to_owned()));
    drop((sender, replies));
    for (ca, name, expected) in [
        (&wrong_ca, "localhost", "BadSignature"),
        (&certs, "wrong.example", "not valid for name"),
    ] {
        let client = GrpcCluster::new(ClusterRef::resolve(&config(
            &server.address.to_string(),
            &tls_config(ca, None, name),
        )?)?)?;
        let error = rpc_error(&client).await.ok_or("untrusted server was accepted")?;
        assert!(error.contains(expected), "unexpected trust error: {error}");
    }
    let server = Server::start(Some(acceptor(&certs, false, false)?), false).await?;
    let client = GrpcCluster::new(ClusterRef::resolve(&config(&server.address.to_string(), &trusted)?)?)?;
    let error = rpc_error(&client).await.ok_or("TLS without h2 must not downgrade")?;
    assert!(error.contains("requires TLS ALPN h2"), "unexpected ALPN error: {error}");
    Ok(())
}

#[tokio::test]
async fn runtime_ca_applies_without_overriding_a_cluster_ca() -> Result<(), FilterError> {
    praxis_tls::provider::install();
    let certs = gen_test_certs();
    let stranger = gen_test_certs();
    let server = Server::start(Some(acceptor(&certs, false, true)?), false).await?;
    let runtime_ca = Arc::new(CachedCaCerts::from_pem_file(
        certs.ca_cert_path.to_str().ok_or("CA path")?,
    )?);
    let transport = SubRequestClient::new(crate::test_support::connector(1, None)).with_upstream_ca(runtime_ca);
    let runtime_cluster = GrpcCluster::new(ClusterRef::resolve(&config(
        &server.address.to_string(),
        "tls: {sni: localhost}",
    )?)?)?;
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.subrequest_client = Some(&transport);
    let (sender, mut replies) = open_with_context(&runtime_cluster, &ctx).await?;
    sender.send("runtime CA".to_owned()).await?;
    assert_eq!(next(&mut replies).await?, Some("runtime CA".to_owned()));
    drop(sender);
    assert_eq!(next(&mut replies).await?, None);

    let cluster_ca = GrpcCluster::new(ClusterRef::resolve(&config(
        &server.address.to_string(),
        &tls_config(&stranger, None, "localhost"),
    )?)?)?;
    assert!(
        open_with_context(&cluster_ca, &ctx).await.is_err(),
        "the cluster CA takes precedence over runtime trust"
    );
    Ok(())
}

#[tokio::test]
async fn invalid_tls_name_does_not_report_passive_failure() -> Result<(), FilterError> {
    assert_local_tls_failure("grpc.123", None, "invalid upstream server name").await
}

#[tokio::test]
async fn invalid_runtime_ca_does_not_report_passive_failure() -> Result<(), FilterError> {
    let anchors = Arc::new(CachedCaCerts::new(vec![vec![1, 2, 3]]));
    let transport = SubRequestClient::new(crate::test_support::connector(1, None)).with_upstream_ca(anchors);
    assert_local_tls_failure("localhost", Some(&transport), "CA").await
}

/// Check local TLS failures against an endpoint that would be marked down on one failure.
async fn assert_local_tls_failure(
    sni: &str,
    transport: Option<&SubRequestClient>,
    expected: &str,
) -> Result<(), FilterError> {
    praxis_tls::provider::install();
    let server = Server::start(None, false).await?;
    let config = config(
        &server.address.to_string(),
        &format!("tls: {{sni: {sni}}}\nhealth_check:\n  type: tcp\n  passive_unhealthy_threshold: 1"),
    )?;
    let registry = build_health_registry(std::slice::from_ref(&config));
    let cluster = ClusterRef::resolve(&config)?;
    let client = GrpcCluster::new(cluster)?;
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.health_registry = Some(&registry);
    ctx.subrequest_client = transport;
    let endpoint = registry
        .get("rpc")
        .ok_or("missing health")?
        .endpoints()
        .first()
        .ok_or("missing health endpoint")?;
    let error = empty_call_error(&client, &ctx).await?;

    assert!(error.contains(expected), "unexpected local error: {error}");
    assert!(endpoint.is_healthy(), "local setup errors do not affect passive health");
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        0,
        "local TLS validation does not dial"
    );
    Ok(())
}

/// Return the rejected local-setup error from an otherwise empty RPC.
async fn empty_call_error(client: &GrpcCluster, ctx: &HttpFilterContext<'_>) -> Result<String, FilterError> {
    let mut call = client.prepare(ctx)?;
    match call
        .call(Request::builder().uri("/test.Echo/Chat").body(Empty::<Bytes>::new())?)
        .await
    {
        Ok(_response) => Err("RPC unexpectedly passed local setup".into()),
        Err(error) => Ok(error.to_string()),
    }
}

#[tokio::test]
async fn late_runtime_permit_never_dispatches_on_a_ready_connection() -> Result<(), FilterError> {
    let server = Server::start_trailers_only().await?;
    let config = config(
        &server.address.to_string(),
        "total_connection_timeout_ms: 500\nhealth_check:\n  type: tcp\n  passive_unhealthy_threshold: 1\n  passive_healthy_threshold: 1",
    )?;
    let registry = build_health_registry(std::slice::from_ref(&config));
    let cluster = ClusterRef::resolve(&config)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let transport = breaker_client();
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.health_registry = Some(&registry);
    ctx.subrequest_client = Some(&transport);
    let health = registry.get("rpc").ok_or("missing health")?;
    let endpoint = health.endpoints().first().ok_or("missing health endpoint")?;

    trailers_only_call(&client, &ctx, &cluster, endpoint).await?;
    resume_after_admission_deadline(&client, &ctx, transport.connector()).await?;
    assert!(endpoint.is_healthy(), "a local timeout leaves peer health intact");
    let requests = server.requests.load(Ordering::SeqCst);
    assert_eq!(requests, 1, "the expired RPC never reaches the peer");
    trailers_only_call(&client, &ctx, &cluster, endpoint).await?;
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        1,
        "the warm connection is still usable"
    );
    Ok(())
}

/// Poll once with the only runtime slot occupied, then return it before polling again.
async fn resume_after_admission_deadline(
    client: &GrpcCluster,
    ctx: &HttpFilterContext<'_>,
    connector: &SubRequestConnector,
) -> Result<(), FilterError> {
    let occupied = connector
        .try_acquire_permit(Duration::from_secs(1))
        .await?
        .ok_or("expected one slot")?;
    let mut queued = std::pin::pin!(empty_call_error(client, ctx));
    assert!(
        queued
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending(),
        "admission must wait for the occupied slot"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    drop(occupied);
    let message = tokio::time::timeout(Duration::from_secs(2), queued).await??;
    assert!(
        message.contains("deadline exceeded"),
        "unexpected local error: {message}"
    );
    Ok(())
}

#[tokio::test]
async fn trailers_only_reply_reports_health_and_reuses_an_empty_upload() -> Result<(), FilterError> {
    let server = Server::start_trailers_only().await?;
    let config = config(
        &server.address.to_string(),
        "health_check:\n  type: tcp\n  passive_healthy_threshold: 1",
    )?;
    let registry = build_health_registry(std::slice::from_ref(&config));
    let cluster = ClusterRef::resolve(&config)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.health_registry = Some(&registry);
    let health = registry.get("rpc").ok_or("missing health")?;
    let endpoint = health.endpoints().first().ok_or("missing health endpoint")?;

    for _round in 0..2 {
        trailers_only_call(&client, &ctx, &cluster, endpoint).await?;
    }
    assert_eq!(
        server.accepted.load(Ordering::SeqCst),
        1,
        "empty uploads can reuse a connection"
    );
    Ok(())
}

/// Verify a trailers-only RPC restores passive health before Tonic reads its body.
async fn trailers_only_call(
    client: &GrpcCluster,
    ctx: &HttpFilterContext<'_>,
    cluster: &ClusterRef,
    endpoint: &praxis_core::health::EndpointHealth,
) -> Result<(), FilterError> {
    endpoint.mark_unhealthy();
    let mut call = client.prepare(ctx)?;
    let response = call
        .call(Request::builder().uri("/test.Echo/Chat").body(Empty::<Bytes>::new())?)
        .await?;
    assert!(
        response.body().is_end_stream(),
        "the response ends in its initial headers"
    );
    drop(response);
    released(cluster).await?;
    assert!(endpoint.is_healthy(), "transport success restores passive health");
    Ok(())
}

#[tokio::test]
async fn checked_dns_rejects_rebinding_even_for_a_trusted_private_service() -> Result<(), FilterError> {
    let hostname = "grpc-policy-test.example";
    let config = config(
        &format!("{hostname}:443"),
        &format!("trusted_private_endpoints: [{hostname}]"),
    )?;
    let client = GrpcCluster::new(ClusterRef::resolve(&config)?)?;
    let request = make_request(Method::GET, "/");
    let call = client.prepare(&make_filter_context(&request))?;
    let upstream = call.selected.ok_or("missing selection")?.upstream;
    praxis_core::connectivity::peer::seed_dns(hostname, &["10.20.30.40".parse()?]);
    assert_eq!(
        PeerSpec::from_upstream(&upstream, false).await?.address.ip(),
        "10.20.30.40".parse::<std::net::IpAddr>()?
    );
    for address in ["127.0.0.1", "169.254.169.254", "::1"] {
        assert_dns_refusal(&client, hostname, address).await?;
    }
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "keeps reset, passive health, and no-replay assertions together"
)]
async fn stream_reset_is_not_replayed_and_counts_as_passive_failure() -> Result<(), FilterError> {
    let server = Server::start(None, true).await?;
    let config = config(
        &server.address.to_string(),
        "health_check:\n  type: tcp\n  passive_unhealthy_threshold: 1",
    )?;
    let registry = build_health_registry(std::slice::from_ref(&config));
    let cluster = ClusterRef::resolve(&config)?;
    let client = GrpcCluster::new(cluster.clone())?;
    let request = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&request);
    ctx.health_registry = Some(&registry);
    let mut call = client.prepare(&ctx)?;
    match call
        .call(Request::builder().uri("/test.Echo/Chat").body(Empty::<Bytes>::new())?)
        .await
    {
        Err(_) => {},
        Ok(response) => {
            let Err(_) = response.into_body().collect().await else {
                return Err("reset stream unexpectedly completed".into());
            };
        },
    }
    released(&cluster).await?;
    assert!(
        !registry
            .get("rpc")
            .ok_or("missing health")?
            .endpoints()
            .first()
            .ok_or("missing endpoint")?
            .is_healthy()
    );
    assert_eq!(server.requests.load(Ordering::SeqCst), 1);
    let error = call
        .call(Request::new(Empty::<Bytes>::new()))
        .await
        .err()
        .ok_or("a service sent twice")?;
    assert!(error.to_string().contains("already used"));
    Ok(())
}

#[tokio::test]
async fn reset_reason_reaches_tonic_without_replay() -> Result<(), FilterError> {
    for (reason, expected) in [
        (h2::Reason::REFUSED_STREAM, tonic::Code::Unavailable),
        (h2::Reason::CANCEL, tonic::Code::Cancelled),
        (h2::Reason::INTERNAL_ERROR, tonic::Code::Internal),
    ] {
        let server = Server::start_reset(reason).await?;
        let cluster = ClusterRef::resolve(&config(&server.address.to_string(), "")?)?;
        let client = GrpcCluster::new(cluster.clone())?;

        assert_eq!(
            reset_status(&client).await?,
            expected,
            "unexpected status for {reason:?}"
        );
        assert_eq!(server.requests.load(Ordering::SeqCst), 1, "{reason:?} was replayed");
        released(&cluster).await?;
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Require address-policy rejection, rather than a later connection failure.
async fn assert_dns_refusal(client: &GrpcCluster, hostname: &str, address: &str) -> Result<(), FilterError> {
    let address = address.parse()?;
    praxis_core::connectivity::peer::seed_dns(hostname, &[address]);
    let request = make_request(Method::GET, "/");
    let mut call = client.prepare(&make_filter_context(&request))?;
    let error = tokio::time::timeout(Duration::from_secs(3), call.call(Request::new(Empty::<Bytes>::new())))
        .await?
        .err()
        .ok_or("forbidden DNS answer was accepted")?;
    assert!(
        matches!(
            error.downcast_ref::<UpstreamPeerError>(),
            Some(UpstreamPeerError::Resolve(AddressResolutionError::UntrustedRange { ip, .. })) if *ip == address
        ),
        "expected DNS policy rejection of {address}, got {error}"
    );
    Ok(())
}

/// A validated transport shape with per-test policy overrides.
fn config(address: &str, extra: &str) -> Result<Cluster, FilterError> {
    Ok(serde_yaml::from_str(&format!(
        "name: rpc\nendpoints: ['{address}']\nhttp: {{version: h2}}\n{extra}\n"
    ))?)
}

/// Open a real tonic streaming RPC without sending its first message yet.
async fn open(client: &GrpcCluster) -> Result<(mpsc::Sender<String>, tonic::Streaming<String>), FilterError> {
    let request = make_request(Method::GET, "/");
    open_with_context(client, &make_filter_context(&request)).await
}

/// Open the RPC using the policy captured in an existing filter context.
async fn open_with_context(
    client: &GrpcCluster,
    ctx: &HttpFilterContext<'_>,
) -> Result<(mpsc::Sender<String>, tonic::Streaming<String>), FilterError> {
    let call = client.prepare(ctx)?;
    let mut grpc = tonic::client::Grpc::new(call);
    let (sender, receiver) = mpsc::channel(1);
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        grpc.streaming(
            tonic::Request::new(ReceiverStream::new(receiver)),
            http::uri::PathAndQuery::from_static("/test.Echo/Chat"),
            tonic_prost::ProstCodec::<String, String>::default(),
        ),
    )
    .await??;
    Ok((sender, response.into_inner()))
}

/// Return the status Tonic derives from a reset before response headers.
async fn reset_status(client: &GrpcCluster) -> Result<tonic::Code, FilterError> {
    let request = make_request(Method::GET, "/");
    let call = client.prepare(&make_filter_context(&request))?;
    let mut grpc = tonic::client::Grpc::new(call);
    let (_sender, receiver) = mpsc::channel(1);
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        grpc.streaming(
            tonic::Request::new(ReceiverStream::new(receiver)),
            http::uri::PathAndQuery::from_static("/test.Echo/Chat"),
            tonic_prost::ProstCodec::<String, String>::default(),
        ),
    )
    .await?;
    Ok(result.err().ok_or("reset stream unexpectedly opened")?.code())
}

/// Require incremental delivery without letting a regression hang the suite.
async fn next(stream: &mut tonic::Streaming<String>) -> Result<Option<String>, FilterError> {
    Ok(tokio::time::timeout(Duration::from_secs(3), stream.message()).await??)
}

/// TLS 1.3 failures may surface while opening or reading the RPC.
async fn rpc_fails(client: &GrpcCluster) -> bool {
    rpc_error(client).await.is_some()
}

/// The failure an RPC reports, ignoring a hang so a regression cannot pass as a rejection.
async fn rpc_error(client: &GrpcCluster) -> Option<String> {
    let error = match open(client).await {
        Err(error) => error,
        Ok((sender, mut response)) => {
            drop(sender);
            next(&mut response).await.err()?
        },
    };
    (!error.is::<tokio::time::error::Elapsed>()).then(|| error.to_string())
}

/// Allow the HTTP/2 driver to observe cancellation and drop its request body.
async fn released(cluster: &ClusterRef) -> Result<(), FilterError> {
    tokio::time::timeout(Duration::from_secs(3), async {
        while cluster.active_requests() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    Ok(())
}

/// Cluster TLS policy using generated trust and optional client identity.
fn tls_config(ca: &TestCerts, identity: Option<&TestCerts>, name: &str) -> String {
    let identity = identity.map_or_else(String::new, |identity| {
        format!(
            "  client_cert:\n    cert_path: '{}'\n    key_path: '{}'\n",
            identity.cert_path.display(),
            identity.key_path.display()
        )
    });
    format!(
        "tls:\n  ca: {{ca_path: '{}' }}\n  sni: {name}\n{identity}",
        ca.ca_cert_path.display()
    )
}

/// Real server-side TLS with optional required client authentication.
fn acceptor(certs: &TestCerts, mtls: bool, h2: bool) -> Result<tokio_rustls::TlsAcceptor, FilterError> {
    let mut tls = ListenerTls::new_validated(
        certs.cert_path.to_str().ok_or("cert path")?,
        certs.key_path.to_str().ok_or("key path")?,
    )?;
    if mtls {
        tls.client_ca = Some(CaConfig {
            ca_path: certs.ca_cert_path.to_string_lossy().into_owned(),
            crl_paths: Vec::new(),
        });
        tls.client_cert_mode = ClientCertMode::Require;
    }
    let mut config = praxis_tls::setup::build_server_config(&tls, true)?;
    if !h2 {
        Arc::make_mut(&mut config).alpn_protocols.clear();
    }
    Ok(tokio_rustls::TlsAcceptor::from(config))
}

/// Test server whose tasks are cancelled together when the guard drops.
struct Server {
    /// Bound loopback address.
    address: SocketAddr,
    /// TCP accept count for pooling assertions.
    accepted: Arc<AtomicUsize>,
    /// RPC count for replay assertions.
    requests: Arc<AtomicUsize>,
    /// Owns connection tasks, which own their stream tasks.
    task: JoinHandle<()>,
}

impl Server {
    /// Start an echo/reset service over plaintext or TLS.
    async fn start(tls: Option<tokio_rustls::TlsAcceptor>, reset: bool) -> Result<Self, FilterError> {
        Self::start_with_reset(tls, reset.then_some(h2::Reason::INTERNAL_ERROR), 65_535, false).await
    }

    /// Start a server that resets each RPC with the requested HTTP/2 reason.
    async fn start_reset(reason: h2::Reason) -> Result<Self, FilterError> {
        Self::start_with_reset(None, Some(reason), 65_535, false).await
    }

    /// Start a server that returns gRPC status in its initial terminal headers.
    async fn start_trailers_only() -> Result<Self, FilterError> {
        Self::start_with_window(None, false, 65_535, true).await
    }

    /// A zero receive window leaves the client's upload waiting for H2 capacity.
    async fn start_with_window(
        tls: Option<tokio_rustls::TlsAcceptor>,
        reset: bool,
        window: u32,
        trailers_only: bool,
    ) -> Result<Self, FilterError> {
        Self::start_with_reset(tls, reset.then_some(h2::Reason::INTERNAL_ERROR), window, trailers_only).await
    }

    /// Start a server with the configured reset behavior and receive window.
    #[expect(
        clippy::too_many_lines,
        reason = "test harness keeps listener and connection task ownership together"
    )]
    async fn start_with_reset(
        tls: Option<tokio_rustls::TlsAcceptor>,
        reset: Option<h2::Reason>,
        window: u32,
        trailers_only: bool,
    ) -> Result<Self, FilterError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&accepted);
        let requests_count = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let tls = tls.clone();
                let requests = Arc::clone(&requests_count);
                connections.spawn(async move {
                    if let Some(tls) = tls {
                        if let Ok(stream) = tls.accept(socket).await {
                            let _result = Box::pin(serve(stream, reset, requests, window, trailers_only)).await;
                        }
                    } else {
                        let _result = serve(socket, reset, requests, window, trailers_only).await;
                    }
                });
            }
        });
        Ok(Self {
            address,
            accepted,
            requests,
            task,
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Echo small gRPC wire frames immediately; the tonic client supplies framing.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture keeps request acceptance and the streaming echo together"
)]
async fn serve<T: AsyncRead + AsyncWrite + Unpin>(
    socket: T,
    reset: Option<h2::Reason>,
    requests: Arc<AtomicUsize>,
    window: u32,
    trailers_only: bool,
) -> Result<(), FilterError> {
    let mut connection = h2::server::Builder::new()
        .initial_window_size(window)
        .handshake(socket)
        .await?;
    let mut exchanges = tokio::task::JoinSet::new();
    while let Some(request) = connection.accept().await {
        let (request, mut respond) = request?;
        requests.fetch_add(1, Ordering::SeqCst);
        if request.uri().path() == "/test.Echo/WaitForReset" {
            exchanges.spawn(async move {
                std::future::poll_fn(|cx| respond.poll_reset(cx)).await?;
                drop(request);
                Ok::<(), FilterError>(())
            });
            continue;
        }
        if request.uri().path() == "/test.Echo/Reset" {
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            continue;
        }
        if let Some(reason) = reset {
            respond.send_reset(reason);
            continue;
        }
        if trailers_only {
            let response = Response::builder()
                .header("content-type", "application/grpc")
                .header("grpc-status", "0")
                .body(())?;
            respond.send_response(response, true)?;
            continue;
        }
        let response = Response::builder()
            .header("content-type", "application/grpc")
            .body(())?;
        let mut output = respond.send_response(response, false)?;
        let mut input = request.into_body();
        exchanges.spawn(async move {
            while let Some(chunk) = input.data().await {
                let chunk = chunk?;
                input.flow_control().release_capacity(chunk.len())?;
                output.send_data(chunk, false)?;
            }
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse()?);
            output.send_trailers(trailers)?;
            Ok::<(), FilterError>(())
        });
    }
    Ok(())
}
