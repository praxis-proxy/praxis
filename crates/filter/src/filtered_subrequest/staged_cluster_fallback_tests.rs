// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for [`StagedCluster`] callouts falling back across the addresses
//! their endpoint's name resolves to.
//!
//! [`StagedCluster`]: super::StagedCluster

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use praxis_core::{
    circuit::CircuitBreakerConfig,
    config::Cluster,
    connectivity::peer::seed_dns,
    subrequest::{SubRequestClient, SubRequestConnector, SubRequestConnectorOptions},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
};

use super::{
    DialedEndpoint,
    staged_cluster_tests::{HEALTH_CHECKED, OK, executor, get, retry_policy, run_buffered, staged},
    tests::{callout_registry, drain},
};
use crate::{
    CalloutResponse, ClusterRef, FilterPipeline, FilteredSubrequestExecutor, RequestExtensions, SubRequestResponseMode,
    SubrequestRuntime,
};

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// IPv4 loopback, dialed first, where the port refuses connections.
const REFUSING: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// IPv6 loopback, dialed second, where the backend listens.
const SERVING: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

/// One port that refuses on IPv4 loopback and serves on IPv6 loopback.
struct SplitPort {
    /// Keeps the IPv4 side of the port reserved and refusing.
    refusing: std::net::TcpStream,

    /// The IPv6 listener.
    listener: TcpListener,

    /// The shared port.
    port: u16,
}

/// Whether this host has an IPv6 loopback, saying so when it does not.
async fn ipv6_available() -> bool {
    let available = TcpListener::bind(SocketAddr::new(SERVING, 0)).await.is_ok();
    if !available {
        tracing::warn!("skipping: no IPv6 loopback in this environment");
    }
    available
}

/// Reserve a [`SplitPort`], trying another when IPv6 has the port in use.
/// `None` without an IPv6 loopback.
async fn split_port() -> Option<SplitPort> {
    if !ipv6_available().await {
        return None;
    }
    for _ in 0..20 {
        let (refusing, addr) = crate::test_support::refusing_addr();
        let port = addr.port();
        if let Ok(listener) = TcpListener::bind(SocketAddr::new(SERVING, port)).await {
            return Some(SplitPort {
                refusing,
                listener,
                port,
            });
        }
    }
    panic!("no port was free on both loopback addresses");
}

/// Listeners for one port on both loopback addresses, neither accepting.
/// `None` without an IPv6 loopback.
async fn listening_port() -> Option<(TcpListener, TcpListener)> {
    if !ipv6_available().await {
        return None;
    }
    for _ in 0..20 {
        let first = TcpListener::bind(SocketAddr::new(REFUSING, 0)).await.unwrap();
        let port = first.local_addr().unwrap().port();
        if let Ok(next) = TcpListener::bind(SocketAddr::new(SERVING, port)).await {
            return Some((first, next));
        }
    }
    panic!("no port was free on both loopback addresses");
}

/// Answer every request on `listener` with [`OK`], sending each request head
/// to the returned receiver.
fn serve(listener: TcpListener) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let (heads, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let read = socket.read(&mut buf).await.unwrap();
            drop(heads.send(String::from_utf8_lossy(&buf[..read]).into_owned()));
            socket.write_all(OK.as_bytes()).await.unwrap();
        }
    });
    received
}

/// A cluster whose only endpoint is `host:port`, with extra YAML appended.
fn named(host: &str, port: u16, extra: &str) -> Cluster {
    serde_yaml::from_str(&format!("name: weather-mcp\nendpoints: ['{host}:{port}']\n{extra}")).unwrap()
}

/// An empty outbound pipeline that may dial private addresses.
fn pipeline(declared: &[Cluster]) -> Arc<FilterPipeline> {
    let mut pipeline = FilterPipeline::build(&mut [], &callout_registry()).unwrap();
    pipeline.set_allow_private_upstreams(true);
    pipeline.set_health_registry(praxis_core::health::build_health_registry(declared));
    Arc::new(pipeline)
}

/// An executor whose circuit for an address opens after one failure.
fn breaking_executor() -> FilteredSubrequestExecutor {
    let client = SubRequestClient::new(SubRequestConnector::with_options(SubRequestConnectorOptions {
        circuit_breaker: Some(CircuitBreakerConfig {
            threshold: 1,
            recovery_window: Duration::from_secs(60),
            half_open_timeout: Duration::from_secs(60),
        }),
        keepalive_pool_size: 4,
        max_connections: None,
    }));
    executor_over(client)
}

/// A callout executor sending through `client`.
fn executor_over(client: SubRequestClient) -> FilteredSubrequestExecutor {
    let downstream = SubrequestRuntime::new(None, false, None, Instant::now());
    FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1_048_576, Duration::from_secs(5))
}

/// Extensions staging `cluster` with a report of the dialed endpoint.
fn reported(cluster: &ClusterRef) -> (RequestExtensions, DialedEndpoint) {
    let dialed = DialedEndpoint::default();
    let mut extensions = staged(cluster);
    extensions.insert(dialed.clone());
    (extensions, dialed)
}

// -----------------------------------------------------------------------------
// Fallback
// -----------------------------------------------------------------------------

#[tokio::test]
async fn refused_address_falls_back_to_the_names_next_address() {
    let host = "staged-fallback.invalid";
    let Some(split) = split_port().await else { return };
    seed_dns(host, &[REFUSING, SERVING]);
    let policy = "retry_policy:\n  max_retries: 0\n";
    let declared = named(
        host,
        split.port,
        &format!("{HEALTH_CHECKED}  passive_unhealthy_threshold: 1\n{policy}"),
    );
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline(&[declared]);
    let endpoint = format!("{host}:{}", split.port);
    let mut heads = serve(split.listener);
    let (extensions, dialed) = reported(&target);

    let response = run_buffered(&executor(Duration::from_secs(5)), &pipeline, &get(), extensions)
        .await
        .unwrap();

    assert_eq!(response.status, 200, "the second address answers without a retry");
    let head = heads.recv().await.unwrap().to_ascii_lowercase();
    assert!(
        head.contains(&format!("host: {endpoint}\r\n")),
        "Host stays the configured endpoint: {head}"
    );
    assert_eq!(
        dialed.get().as_deref(),
        Some(endpoint.as_str()),
        "the report names the configured endpoint, so it can be pinned later"
    );
    let health = pipeline.health_registry().unwrap().get("weather-mcp").unwrap();
    assert!(
        health.endpoints()[0].is_healthy(),
        "an endpoint that answered on another address did not fail"
    );
}

#[tokio::test]
async fn buffered_session_pin_keeps_the_socket_that_answered() {
    let host = "staged-buffered-session.invalid";
    let Some(split) = split_port().await else { return };
    seed_dns(host, &[REFUSING, SERVING]);
    let declared = named(host, split.port, "");
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline(&[declared]);
    let mut heads = serve(split.listener);
    let (extensions, dialed) = reported(&target);
    let executor = executor(Duration::from_secs(5));
    let first = run_buffered(&executor, &pipeline, &get(), extensions).await.unwrap();
    assert_eq!(first.status, 200, "the fallback creates the session");
    assert!(dialed.follow_up().is_none(), "no stream admission is shared");
    let session = dialed.session_pin().unwrap();
    drop(split.refusing);
    let listener = TcpListener::bind(SocketAddr::new(REFUSING, split.port)).await.unwrap();
    let mut preferred = serve(listener);
    let mut next = RequestExtensions::default();
    next.insert(session);
    let reply = run_buffered(&executor, &pipeline, &get(), next).await.unwrap();
    assert_eq!(reply.status, 200, "the session remains reachable");
    for _ in 0..2 {
        assert!(heads.try_recv().is_ok(), "both calls reach the original peer");
    }
    assert!(preferred.try_recv().is_err(), "the new peer has no session");
}

#[tokio::test]
async fn streaming_callout_falls_back_to_the_names_next_address() {
    let host = "staged-fallback-streaming.invalid";
    let Some(split) = split_port().await else { return };
    seed_dns(host, &[REFUSING, SERVING]);
    let declared = named(host, split.port, "retry_policy:\n  max_retries: 0\n");
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline(&[declared]);
    let endpoint = format!("{host}:{}", split.port);
    let mut heads = serve(split.listener);
    let (mut extensions, dialed) = reported(&target);
    extensions.insert(super::StagedResponseMode(SubRequestResponseMode::Streaming));

    let deadline = Instant::now() + Duration::from_secs(5);
    let response = executor(Duration::from_secs(5))
        .run(&pipeline, &get(), extensions, deadline)
        .await
        .unwrap();

    let CalloutResponse::Streaming { response, mut body } = response else {
        panic!("expected a streaming response");
    };
    assert_eq!(response.status, 200, "the second address answers");
    let follow_up = dialed.follow_up().unwrap();
    assert_eq!(follow_up.pinned_socket, Some(SocketAddr::new(SERVING, split.port)));
    // Bring up the preferred address after the stream opened on the fallback.
    drop(split.refusing);
    let preferred = TcpListener::bind(SocketAddr::new(REFUSING, split.port)).await.unwrap();
    let mut replies = serve(preferred);
    let mut extensions = RequestExtensions::default();
    extensions.insert(follow_up.clone());
    let reply = run_buffered(&executor(Duration::from_secs(5)), &pipeline, &get(), extensions)
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
    for _ in 0..2 {
        let request = heads.try_recv().unwrap().to_ascii_lowercase();
        assert!(
            request.contains(&format!("host: {endpoint}\r\n")),
            "the stream and its reply keep the endpoint Host"
        );
    }
    seed_dns(host, &[REFUSING]);
    let mut extensions = RequestExtensions::default();
    extensions.insert(follow_up);
    let stale = run_buffered(&executor(Duration::from_secs(5)), &pipeline, &get(), extensions)
        .await
        .unwrap();
    assert_eq!(stale.status, 502, "the stream address is no longer a candidate");
    assert_eq!(drain(&mut body).await.unwrap(), b"ok", "the stream is intact");
    assert!(
        replies.try_recv().is_err(),
        "the preferred address must not take the reply"
    );
    assert_eq!(
        dialed.get().as_deref(),
        Some(endpoint.as_str()),
        "the report names the configured endpoint"
    );
}

#[tokio::test]
async fn open_circuit_on_one_address_does_not_block_the_next() {
    let host = "staged-fallback-circuit.invalid";
    let Some(split) = split_port().await else { return };
    seed_dns(host, &[REFUSING, SERVING]);
    let declared = named(host, split.port, "retry_policy:\n  max_retries: 0\n");
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline(&[declared]);
    let _heads = serve(split.listener);
    praxis_tls::provider::install();

    for mode in [SubRequestResponseMode::Buffered, SubRequestResponseMode::Streaming] {
        let executor = breaking_executor();
        for call in 1..=2 {
            let mut extensions = staged(&target);
            extensions.insert(super::StagedResponseMode(mode));
            let deadline = Instant::now() + Duration::from_secs(5);
            let status = match executor.run(&pipeline, &get(), extensions, deadline).await.unwrap() {
                CalloutResponse::Buffered(response) | CalloutResponse::Streaming { response, .. } => response.status,
            };
            assert_eq!(
                status, 200,
                "{mode:?} call {call}: the refusing address's open circuit is skipped"
            );
        }
    }
}

#[tokio::test]
async fn endpoint_refusing_on_every_address_is_one_failed_attempt() {
    let host = "staged-fallback-refused.invalid";
    let Some(split) = split_port().await else { return };
    drop(split.listener);
    seed_dns(host, &[REFUSING, SERVING]);
    let declared = named(
        host,
        split.port,
        &format!(
            "{HEALTH_CHECKED}  passive_unhealthy_threshold: 2\n{}",
            retry_policy("status_5xx", "")
        ),
    );
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline(&[declared]);
    let health = Arc::clone(pipeline.health_registry().unwrap().get("weather-mcp").unwrap());
    let executor = executor(Duration::from_secs(5));

    for healthy in [true, false] {
        let response = run_buffered(&executor, &pipeline, &get(), staged(&target))
            .await
            .unwrap();
        assert_eq!(response.status, 502, "no address answered");
        assert_eq!(
            health.endpoints()[0].is_healthy(),
            healthy,
            "each callout counts once against the endpoint, not once per address"
        );
    }
}

#[tokio::test]
async fn stalled_address_spends_the_connect_budget_of_the_next() {
    let host = "staged-fallback-budget.invalid";
    let Some((stalled, next)) = listening_port().await else {
        return;
    };
    let port = stalled.local_addr().unwrap().port();
    seed_dns(host, &[REFUSING, SERVING]);
    let declared = named(
        host,
        port,
        "tls: {}\ntotal_connection_timeout_ms: 200\nretry_policy:\n  max_retries: 0\n",
    );
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline(&[declared]);
    let executor = executor(Duration::from_secs(5));

    for mode in [SubRequestResponseMode::Buffered, SubRequestResponseMode::Streaming] {
        let mut extensions = staged(&target);
        extensions.insert(super::StagedResponseMode(mode));
        let deadline = Instant::now() + Duration::from_secs(5);
        let response = executor.run(&pipeline, &get(), extensions, deadline).await.unwrap();
        let CalloutResponse::Buffered(response) = response else {
            panic!("a transport failure has no stream");
        };
        assert_eq!(response.status, 502, "{mode:?}: the handshake never completes");
    }

    let first = tokio::time::timeout(Duration::from_secs(1), stalled.accept()).await;
    assert!(first.is_ok(), "the first address was dialed");
    let second = tokio::time::timeout(Duration::from_millis(100), next.accept()).await;
    assert!(
        second.is_err(),
        "the next address does not get a connect budget of its own"
    );
}

#[tokio::test]
async fn admission_wait_does_not_spend_the_connect_budget() {
    let host = "staged-fallback-admission.invalid";
    let Some(split) = split_port().await else { return };
    seed_dns(host, &[REFUSING, SERVING]);
    let declared = named(
        host,
        split.port,
        "total_connection_timeout_ms: 300\nretry_policy:\n  max_retries: 0\n",
    );
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline(&[declared]);
    let _heads = serve(split.listener);
    let client = SubRequestClient::new(crate::test_support::connector(4, Some(1)));
    let silent = TcpListener::bind(SocketAddr::new(REFUSING, 0)).await.unwrap();
    let occupied = praxis_core::egress::PeerSpec::plain(silent.local_addr().unwrap());
    let holder = client.clone();
    let held = tokio::spawn(async move {
        holder
            .execute(&occupied, &get(), 1024, Duration::from_millis(800), None)
            .await
    });
    let _slot_taken = silent.accept().await.unwrap();
    let started = Instant::now();

    let response = run_buffered(&executor_over(client), &pipeline, &get(), staged(&target))
        .await
        .unwrap();

    held.await.unwrap().expect_err("the slot holder is never answered");
    assert!(
        started.elapsed() > Duration::from_millis(300),
        "the callout queued for longer than its connect budget"
    );
    assert_eq!(
        response.status, 200,
        "queueing for a slot leaves the budget for the next address"
    );
}

#[test]
fn first_peer_gets_the_entire_setup_budget_including_tls() {
    let mut peer = Ok(praxis_core::egress::PeerSpec::new(
        SocketAddr::new(SERVING, 443),
        true,
        "weather.example",
    ));
    let budget = Duration::from_secs(10);
    let mut remaining = Some(budget);
    assert!(
        super::transport::cap_fallback_connect(&mut peer, &mut remaining, None),
        "the first peer has the full budget"
    );
    assert_eq!(remaining, Some(budget));
    assert_eq!(peer.unwrap().connection.total_connection_timeout, Some(budget));
}

#[test]
fn fallback_connect_timeouts_shrink_to_the_remaining_budget() {
    let spec = || Ok(praxis_core::egress::PeerSpec::plain(SocketAddr::new(SERVING, 80)));
    let undialed = praxis_core::subrequest::RequestProgress::default();
    let budget = Duration::from_secs(2);

    for (left, dialed) in [(Some(budget), true), (Some(Duration::ZERO), false), (None, true)] {
        let mut peer = spec();
        let mut remaining = left;
        assert_eq!(
            super::transport::cap_fallback_connect(&mut peer, &mut remaining, Some(&undialed)),
            dialed,
            "a fallback with {left:?} left"
        );
        assert_eq!(remaining, left, "an address that was never dialed costs nothing");
        assert_eq!(
            peer.unwrap().connection.total_connection_timeout,
            left,
            "the dial is bounded by what is left"
        );
    }
}

// -----------------------------------------------------------------------------
// Candidate Checks
// -----------------------------------------------------------------------------

#[tokio::test]
async fn fallback_peers_keep_the_endpoint_tls_name() {
    let host = "staged-fallback-tls.invalid";
    seed_dns(host, &[REFUSING, SERVING]);
    let target = ClusterRef::resolve(&named(host, 8443, "tls: {}\n")).unwrap();
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.extensions = staged(&target);
    let (upstream, _pinned) = super::staged_cluster::stage_cluster(&mut ctx, false).unwrap().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let peers = super::transport::build_cluster_peers(&upstream, true, deadline, None)
        .await
        .unwrap();

    let dials: Vec<_> = peers
        .iter()
        .map(|(endpoint, peer)| {
            let peer = peer.as_ref().unwrap();
            (endpoint.to_string(), peer.address.ip(), peer.sni.to_string(), peer.tls)
        })
        .collect();
    let dial = |ip| (format!("{host}:8443"), ip, host.to_owned(), true);
    assert_eq!(
        dials,
        [dial(REFUSING), dial(SERVING)],
        "only the dialed address differs between peers"
    );
}

#[tokio::test]
async fn pinned_socket_survives_dns_reordering_beyond_the_dial_limit() {
    let host = "staged-reordered-pin.invalid";
    let mut answers: Vec<_> = (1..=5).map(|last| IpAddr::V4(Ipv4Addr::new(127, 0, 0, last))).collect();
    let target = ClusterRef::resolve(&named(host, 8443, "tls: {}\n")).unwrap();
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.extensions = staged(&target);
    let (upstream, _pinned) = super::staged_cluster::stage_cluster(&mut ctx, false).unwrap().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let pin = SocketAddr::new(REFUSING, 8443);

    for _ in 0..2 {
        seed_dns(host, &answers);
        let peers = super::transport::build_cluster_peers(&upstream, true, deadline, Some(pin))
            .await
            .unwrap();
        let [(_, Ok(peer))] = peers.as_slice() else {
            panic!("only the original peer may receive a follow-up");
        };
        assert_eq!(peer.address, pin, "the pin retains the same socket");
        assert_eq!(&*peer.sni, host, "the configured name still supplies SNI");
        answers.rotate_left(1);
    }
}

#[tokio::test]
async fn cloud_metadata_is_never_a_fallback_address() {
    let host = "staged-fallback-metadata.invalid";
    let metadata = ["169.254.169.254", "fd00:ec2::254", "::ffff:169.254.169.254"];
    let mut answers = vec![REFUSING];
    answers.extend(metadata.iter().map(|ip| ip.parse::<IpAddr>().unwrap()));
    seed_dns(host, &answers);
    let target = ClusterRef::resolve(&named(host, 80, "")).unwrap();
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.extensions = staged(&target);
    let (upstream, _pinned) = super::staged_cluster::stage_cluster(&mut ctx, false).unwrap().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let peers = super::transport::build_cluster_peers(&upstream, true, deadline, None)
        .await
        .unwrap();

    let dials: Vec<_> = peers
        .iter()
        .map(|(_, peer)| peer.as_ref().unwrap().address.ip())
        .collect();
    assert_eq!(dials, [REFUSING], "private opt-in never admits a metadata address");

    seed_dns(host, &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), REFUSING]);
    let pin = SocketAddr::new(REFUSING, 80);
    let pinned = super::transport::build_cluster_peers(&upstream, true, deadline, Some(pin))
        .await
        .unwrap();
    assert!(pinned.is_empty(), "a pin must not hide the leading metadata address");
}
