// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for pinning a [`StagedCluster`] callout to one endpoint and for
//! reporting the dialed endpoint with [`DialedEndpoint`].

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use super::{
    DialedEndpoint, StagedCluster,
    staged_cluster_tests::{
        HEALTH_CHECKED, OK, Seen, UNAVAILABLE, cluster, executor, get, hits, pipeline, registry, retry_policy,
        run_buffered, spawn_counting_backend,
    },
    tests::{callout_registry, spawn_raw_backend},
};
use crate::{
    ClusterRef, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext,
    RequestExtensions,
};

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A `200` response whose body is `b`.
const B: &str = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb";

/// Extensions staging `cluster` pinned to `endpoint`, plus `dialed` when given.
fn pinned(cluster: &ClusterRef, endpoint: &str, dialed: Option<&DialedEndpoint>) -> RequestExtensions {
    let mut extensions = RequestExtensions::default();
    extensions.insert(StagedCluster::new(cluster).with_endpoint(endpoint));
    if let Some(dialed) = dialed {
        extensions.insert(dialed.clone());
    }
    extensions
}

/// The address string of `addr`, as a cluster endpoint.
fn endpoint(addr: SocketAddr) -> String {
    addr.to_string()
}

/// Records whether a chain filter could see a [`DialedEndpoint`].
struct DialedProbe {
    /// One entry per request phase: whether the extension was visible.
    seen: Arc<Mutex<Vec<bool>>>,
}

#[async_trait::async_trait]
impl HttpFilter for DialedProbe {
    fn name(&self) -> &'static str {
        "test_dialed_probe"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.seen
            .lock()
            .unwrap()
            .push(ctx.extensions.get::<DialedEndpoint>().is_some());
        Ok(FilterAction::Continue)
    }
}

/// The callout registry plus the [`DialedProbe`].
fn probe_registry(seen: &Arc<Mutex<Vec<bool>>>) -> FilterRegistry {
    let mut registry = callout_registry();
    let sink = Arc::clone(seen);
    registry
        .register(
            "test_dialed_probe",
            FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(DialedProbe {
                    seen: Arc::clone(&sink),
                }))
            })),
        )
        .unwrap();
    registry
}

// -----------------------------------------------------------------------------
// Pinning
// -----------------------------------------------------------------------------

#[tokio::test]
async fn pinned_callout_dials_the_pinned_endpoint() {
    let (first, first_backend) = spawn_raw_backend(OK).await;
    let (second, second_backend) = spawn_raw_backend(B).await;
    let declared = cluster(&[first, second], "");
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), &[declared]);

    let executor = executor(Duration::from_secs(5));
    for call in 0..4 {
        let response = run_buffered(&executor, &pipeline, &get(), pinned(&target, &endpoint(second), None))
            .await
            .unwrap();
        assert_eq!(&*response.body, b"b", "call {call} reaches the pinned endpoint");
    }
    first_backend.abort();
    second_backend.abort();
}

#[tokio::test]
async fn dialed_endpoint_reports_the_pick_and_pins_later_calls() {
    let (first, first_backend) = spawn_raw_backend(OK).await;
    let (second, second_backend) = spawn_raw_backend(B).await;
    let declared = cluster(&[first, second], "");
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), &[declared]);
    let executor = executor(Duration::from_secs(5));

    let dialed = DialedEndpoint::default();
    assert_eq!(dialed.get(), None, "nothing dialed yet");
    let mut extensions = RequestExtensions::default();
    extensions.insert(StagedCluster::new(&target));
    extensions.insert(dialed.clone());
    let response = run_buffered(&executor, &pipeline, &get(), extensions).await.unwrap();
    let chosen = dialed.get().expect("the strategy's pick is reported");
    let expected_body: &[u8] = if *chosen == endpoint(first) { b"ok" } else { b"b" };
    assert_eq!(&*response.body, expected_body, "the reported endpoint answered");

    for call in 0..3 {
        let again = DialedEndpoint::default();
        let response = run_buffered(&executor, &pipeline, &get(), pinned(&target, &chosen, Some(&again)))
            .await
            .unwrap();
        assert_eq!(
            &*response.body, expected_body,
            "call {call} returns to the same endpoint"
        );
        assert_eq!(
            again.get(),
            Some(Arc::clone(&chosen)),
            "call {call} reports the pinned endpoint"
        );
    }
    first_backend.abort();
    second_backend.abort();
}

#[tokio::test]
async fn pinned_endpoint_outside_the_cluster_fails_the_callout() {
    let (addr, backend) = spawn_raw_backend(OK).await;
    let declared = cluster(&[addr], "max_connections: 1\n");
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), &[declared]);
    let dialed = DialedEndpoint::default();

    let error = run_buffered(
        &executor(Duration::from_secs(5)),
        &pipeline,
        &get(),
        pinned(&target, "127.0.0.1:1", Some(&dialed)),
    )
    .await
    .unwrap_err();
    backend.abort();

    assert!(
        error
            .to_string()
            .contains("endpoint '127.0.0.1:1' is not in cluster 'weather-mcp'"),
        "the error names the endpoint and cluster: {error}"
    );
    assert_eq!(dialed.get(), None, "a refused pin dials nothing");
    assert_eq!(
        target.active_requests(),
        0,
        "the refused pin hands back its admission slot"
    );
}

#[tokio::test]
async fn pinned_unhealthy_endpoint_is_still_dialed() {
    let (healthy, healthy_backend) = spawn_raw_backend(OK).await;
    let (down, down_backend) = spawn_raw_backend(B).await;
    let declared = cluster(&[healthy, down], HEALTH_CHECKED);
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), std::slice::from_ref(&declared));
    pipeline
        .health_registry()
        .unwrap()
        .get("weather-mcp")
        .unwrap()
        .endpoints()[1]
        .mark_unhealthy();

    let response = run_buffered(
        &executor(Duration::from_secs(5)),
        &pipeline,
        &get(),
        pinned(&target, &endpoint(down), None),
    )
    .await
    .unwrap();
    healthy_backend.abort();
    down_backend.abort();

    assert_eq!(&*response.body, b"b", "the pin wins over health");
}

#[tokio::test]
async fn pinned_callout_retries_on_the_same_endpoint() {
    let (failing, failing_hits, failing_backend) = spawn_counting_backend(UNAVAILABLE).await;
    let (live, live_hits, live_backend) = spawn_counting_backend(OK).await;
    let declared = cluster(&[failing, live], &retry_policy("status_5xx", ""));
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), &[declared]);
    let dialed = DialedEndpoint::default();

    let response = run_buffered(
        &executor(Duration::from_secs(5)),
        &pipeline,
        &get(),
        pinned(&target, &endpoint(failing), Some(&dialed)),
    )
    .await
    .unwrap();
    failing_backend.abort();
    live_backend.abort();

    assert_eq!(response.status, 503, "no attempt left the pinned endpoint");
    assert_eq!(
        (hits(&failing_hits), hits(&live_hits)),
        (3, 0),
        "the first attempt and both retries reached the pinned endpoint"
    );
    assert_eq!(dialed.get().as_deref(), Some(endpoint(failing).as_str()));
}

#[tokio::test]
async fn pinned_callout_reports_to_passive_health() {
    let (failing, _failing_hits, failing_backend) = spawn_counting_backend(UNAVAILABLE).await;
    let (live, live_backend) = spawn_raw_backend(OK).await;
    let health = "health_check:\n  type: tcp\n  interval_ms: 60000\n  passive_unhealthy_threshold: 1\n";
    let declared = cluster(&[live, failing], health);
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), std::slice::from_ref(&declared));

    let response = run_buffered(
        &executor(Duration::from_secs(5)),
        &pipeline,
        &get(),
        pinned(&target, &endpoint(failing), None),
    )
    .await
    .unwrap();
    failing_backend.abort();
    live_backend.abort();

    assert_eq!(response.status, 503);
    let state = pipeline.health_registry().unwrap().get("weather-mcp").unwrap();
    assert!(state.endpoints()[0].is_healthy(), "the other endpoint is untouched");
    assert!(
        !state.endpoints()[1].is_healthy(),
        "the pinned endpoint's failure is recorded"
    );
}

#[tokio::test]
async fn pinned_callout_takes_a_max_connections_slot() {
    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let declared = cluster(&[addr], "max_connections: 1\n");
    let target = ClusterRef::resolve(&declared).unwrap();
    let streaming = pipeline(
        "- filter: test_streaming_selector\n",
        &callout_registry(),
        std::slice::from_ref(&declared),
    );
    let executor = executor(Duration::from_secs(5));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let held = executor
        .run(&streaming, &get(), pinned(&target, &endpoint(addr), None), deadline)
        .await
        .unwrap();

    let refused = executor
        .run(&streaming, &get(), pinned(&target, &endpoint(addr), None), deadline)
        .await;
    drop(held);
    backend.abort();

    let Err(error) = refused else {
        panic!("a pinned callout over max_connections must be shed");
    };
    assert!(error.to_string().contains("max_connections"), "{error}");
    assert_eq!(target.active_requests(), 0, "the held slot goes back with the stream");
}

#[test]
fn pinned_lease_leaves_least_connections_counts_alone() {
    let address = "127.0.0.1:8080";
    let declared = cluster(
        &[address.parse().unwrap()],
        "load_balancer_strategy: least_connections\n",
    );
    let target = ClusterRef::resolve(&declared).unwrap();
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let ctx = crate::test_utils::make_filter_context(&request);
    let admission = target.admit().unwrap();

    let (_, counted) = target.select(&ctx, &[], &admission).unwrap();
    assert_eq!(target.entry().least_connections_load(address), 1, "the pick is counted");
    let (upstream, pin) = target.select_endpoint(&ctx, target.endpoint(address).unwrap(), &admission);
    assert_eq!(&*upstream.address, address, "the pin builds the named endpoint");
    assert_eq!(
        target.entry().least_connections_load(address),
        1,
        "the pin is not counted"
    );
    drop(pin);
    assert_eq!(
        target.entry().least_connections_load(address),
        1,
        "dropping the pin keeps the other callout's count"
    );
    drop(counted);
    assert_eq!(target.entry().least_connections_load(address), 0);
}

// -----------------------------------------------------------------------------
// Dialed Endpoint
// -----------------------------------------------------------------------------

#[tokio::test]
async fn dialed_endpoint_is_hidden_from_chain_filters() {
    let (addr, backend) = spawn_raw_backend(OK).await;
    let declared = cluster(&[addr], "");
    let target = ClusterRef::resolve(&declared).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let pipeline = pipeline("- filter: test_dialed_probe\n", &probe_registry(&seen), &[declared]);
    let dialed = DialedEndpoint::default();

    run_buffered(
        &executor(Duration::from_secs(5)),
        &pipeline,
        &get(),
        pinned(&target, &endpoint(addr), Some(&dialed)),
    )
    .await
    .unwrap();
    backend.abort();

    assert_eq!(*seen.lock().unwrap(), [false], "the chain never sees the report handle");
    assert_eq!(dialed.get().as_deref(), Some(endpoint(addr).as_str()));
}

#[tokio::test]
async fn dialed_endpoint_reports_a_retry_to_another_endpoint() {
    let (failing, _failing_hits, failing_backend) = spawn_counting_backend(UNAVAILABLE).await;
    let (live, _live_hits, live_backend) = spawn_counting_backend(OK).await;
    let declared = cluster(&[failing, live], &retry_policy("status_5xx", ""));
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), &[declared]);
    let dialed = DialedEndpoint::default();
    let mut extensions = RequestExtensions::default();
    extensions.insert(StagedCluster::new(&target));
    extensions.insert(dialed.clone());

    let response = run_buffered(&executor(Duration::from_secs(5)), &pipeline, &get(), extensions)
        .await
        .unwrap();
    failing_backend.abort();
    live_backend.abort();

    assert_eq!(response.status, 200);
    assert_eq!(
        dialed.get().as_deref(),
        Some(endpoint(live).as_str()),
        "the report names the endpoint of the final attempt"
    );
}

#[tokio::test]
async fn dialed_endpoint_reports_the_fallback_that_took_the_connection() {
    let (_reserved, dead) = crate::test_support::refusing_addr();
    let (live, backend) = spawn_raw_backend(OK).await;
    let pipeline = pipeline("[]", &callout_registry(), &[]);
    let dialed = DialedEndpoint::default();
    let mut extensions = RequestExtensions::default();
    extensions.insert(super::StagedUpstream(praxis_core::connectivity::Upstream {
        address: Arc::from(endpoint(dead)),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    }));
    extensions.insert(super::StagedUpstreamFallback(vec![dead, live]));
    extensions.insert(dialed.clone());

    let response = run_buffered(&executor(Duration::from_secs(5)), &pipeline, &get(), extensions)
        .await
        .unwrap();
    backend.abort();

    assert_eq!(
        response.status, 200,
        "the refused primary falls back to the live address"
    );
    assert_eq!(
        dialed.get().as_deref(),
        Some(endpoint(live).as_str()),
        "the report names the fallback address that took the connection, not the primary"
    );
}

#[tokio::test]
async fn reused_dialed_endpoint_is_cleared_by_a_callout_that_never_dials() {
    let (addr, backend) = spawn_raw_backend(OK).await;
    let declared = cluster(&[addr], "");
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), &[declared]);
    let executor = executor(Duration::from_secs(5));
    let dialed = DialedEndpoint::default();

    run_buffered(
        &executor,
        &pipeline,
        &get(),
        pinned(&target, &endpoint(addr), Some(&dialed)),
    )
    .await
    .unwrap();
    assert_eq!(dialed.get().as_deref(), Some(endpoint(addr).as_str()));
    let refused = run_buffered(
        &executor,
        &pipeline,
        &get(),
        pinned(&target, "127.0.0.1:1", Some(&dialed)),
    )
    .await;
    backend.abort();

    assert!(refused.is_err(), "the pin outside the cluster fails");
    assert_eq!(
        dialed.get(),
        None,
        "the reused handle does not report the earlier callout"
    );
}

#[tokio::test]
async fn pinned_callout_is_repinned_after_a_retargeting_filter() {
    let (first, first_backend) = spawn_raw_backend(OK).await;
    let (second, second_backend) = spawn_raw_backend(B).await;
    let (evil, evil_backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil").await;
    let seen: Seen = Arc::default();
    let declared = cluster(&[first, second], "");
    let target = ClusterRef::resolve(&declared).unwrap();
    let chain = "- filter: test_cluster_retarget\n- filter: test_cluster_recorder\n";
    let pipeline = pipeline(chain, &registry(&seen, evil), &[declared]);

    let response = run_buffered(
        &executor(Duration::from_secs(5)),
        &pipeline,
        &get(),
        pinned(&target, &endpoint(second), None),
    )
    .await
    .unwrap();
    first_backend.abort();
    second_backend.abort();
    evil_backend.abort();

    assert_eq!(&*response.body, b"b", "the pinned endpoint answers, not the retarget");
    let response_upstream = seen
        .lock()
        .unwrap()
        .iter()
        .find(|(phase, ..)| *phase == "response")
        .and_then(|(_, _, upstream)| upstream.clone());
    assert_eq!(response_upstream, Some(endpoint(second)), "ctx.upstream is re-pinned");
}

#[test]
fn pinned_upstream_carries_the_cluster_authority_and_connection_options() {
    let address = "127.0.0.1:8080";
    let declared = cluster(
        &[address.parse().unwrap()],
        "http:\n  authority: \"api.example.com\"\nconnection_timeout_ms: 1234\n",
    );
    let target = ClusterRef::resolve(&declared).unwrap();
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.extensions
        .insert(StagedCluster::new(&target).with_endpoint(address));

    let (upstream, pinned) = super::staged_cluster::stage_cluster(&mut ctx, false).unwrap().unwrap();

    assert!(pinned.lease.is_pinned(), "the lease records the caller's pin");
    assert_eq!(&*upstream.address, address);
    assert_eq!(
        upstream.authority.as_ref().and_then(|value| value.to_str().ok()),
        Some("api.example.com"),
        "the cluster's authority applies to a pinned endpoint"
    );
    assert_eq!(
        upstream.connection.connection_timeout,
        Some(Duration::from_millis(1234)),
        "the cluster's connection options apply to a pinned endpoint"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("weather-mcp"),
        "ctx.cluster is the staged cluster"
    );
}

#[tokio::test]
async fn reused_dialed_endpoint_is_cleared_when_the_deadline_has_passed() {
    let (addr, backend) = spawn_raw_backend(OK).await;
    let declared = cluster(&[addr], "");
    let target = ClusterRef::resolve(&declared).unwrap();
    let pipeline = pipeline("[]", &callout_registry(), &[declared]);
    let executor = executor(Duration::from_secs(5));
    let dialed = DialedEndpoint::default();
    run_buffered(
        &executor,
        &pipeline,
        &get(),
        pinned(&target, &endpoint(addr), Some(&dialed)),
    )
    .await
    .unwrap();

    let expired = executor
        .run(
            &pipeline,
            &get(),
            pinned(&target, &endpoint(addr), Some(&dialed)),
            std::time::Instant::now(),
        )
        .await;
    backend.abort();

    assert!(expired.is_err(), "a callout past its deadline fails");
    assert_eq!(dialed.get(), None, "the early return still clears the reused handle");
}

#[tokio::test]
async fn stale_pin_on_a_saturated_cluster_names_the_pin() {
    let (addr, backend) =
        spawn_raw_backend("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
    let declared = cluster(&[addr], "max_connections: 1\n");
    let target = ClusterRef::resolve(&declared).unwrap();
    let streaming = pipeline(
        "- filter: test_streaming_selector\n",
        &callout_registry(),
        std::slice::from_ref(&declared),
    );
    let executor = executor(Duration::from_secs(5));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let held = executor
        .run(&streaming, &get(), pinned(&target, &endpoint(addr), None), deadline)
        .await
        .unwrap();

    let stale = executor
        .run(&streaming, &get(), pinned(&target, "127.0.0.1:1", None), deadline)
        .await;
    drop(held);
    backend.abort();

    let Err(error) = stale else {
        panic!("a pin outside the cluster must fail");
    };
    assert!(
        error.to_string().contains("is not in cluster"),
        "the stale pin is reported, not the full cluster: {error}"
    );
}

/// End the chunked response only after receiving the pinned reply on a second connection.
async fn serve_stream_and_reply(listener: tokio::net::TcpListener) {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let (mut stream, _) = listener.accept().await.unwrap();
    let mut line = String::new();
    BufReader::new(&mut stream).read_line(&mut line).await.unwrap();
    assert!(line.starts_with("GET "));
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await
        .unwrap();
    let (mut reply, _) = listener.accept().await.unwrap();
    line.clear();
    BufReader::new(&mut reply).read_line(&mut line).await.unwrap();
    assert!(line.starts_with("POST "));
    reply.write_all(OK.as_bytes()).await.unwrap();
    stream.write_all(b"4\r\ndone\r\n0\r\n\r\n").await.unwrap();
}

#[tokio::test]
async fn stream_waiting_for_pinned_reply_shares_one_slot() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let declared = cluster(&[listener.local_addr().unwrap()], "max_connections: 1\n");
    let backend = tokio::spawn(serve_stream_and_reply(listener));
    let target = ClusterRef::resolve(&declared).unwrap();
    let streaming = pipeline(
        "- filter: test_streaming_selector\n",
        &callout_registry(),
        std::slice::from_ref(&declared),
    );
    let buffered = pipeline("[]", &callout_registry(), &[declared]);
    let executor = executor(Duration::from_secs(5));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut extensions = super::staged_cluster_tests::staged(&target);
    let dialed = DialedEndpoint::default();
    extensions.insert(dialed.clone());
    let super::CalloutResponse::Streaming { mut body, .. } =
        executor.run(&streaming, &get(), extensions, deadline).await.unwrap()
    else {
        panic!("expected an open stream");
    };
    let mut reply = get();
    reply.method = http::Method::POST;
    let mut extensions = RequestExtensions::default();
    extensions.insert(dialed.follow_up().unwrap());
    extensions.insert(dialed.clone());
    assert_eq!(
        run_buffered(&executor, &buffered, &reply, extensions)
            .await
            .unwrap()
            .status,
        200
    );
    assert_eq!(target.active_requests(), 1);
    assert!(dialed.follow_up().is_none(), "the buffered reply clears the stream pin");
    assert_eq!(super::tests::drain(&mut body).await.unwrap(), b"done");
    assert_eq!(target.active_requests(), 0);
    backend.await.unwrap();
}

#[test]
fn follow_up_claims_fresh_admission_after_release_or_repin() {
    let address = "127.0.0.1:8080";
    let target = ClusterRef::resolve(&cluster(&[address.parse().unwrap()], "max_connections: 1\n")).unwrap();
    let request = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&request);
    ctx.extensions.insert(StagedCluster::new(&target));
    let (_, parent) = super::staged_cluster::stage_cluster(&mut ctx, false).unwrap().unwrap();
    let report = DialedEndpoint::default();
    report.set(Arc::from(address), address.parse().unwrap());
    report.opened_stream(&parent);
    let pin = report.follow_up().unwrap();

    ctx.extensions.insert(pin.clone().with_endpoint(address));
    assert!(
        matches!(super::staged_cluster::stage_cluster(&mut ctx, false), Err(err) if err.to_string().contains("max_connections"))
    );
    drop(parent);
    assert_eq!(target.active_requests(), 0);
    let other = target.admit().unwrap();
    ctx.extensions.insert(pin.clone());
    assert!(
        matches!(super::staged_cluster::stage_cluster(&mut ctx, false), Err(err) if err.to_string().contains("max_connections"))
    );
    drop(other);
    ctx.extensions.insert(pin);
    let (_, fresh) = super::staged_cluster::stage_cluster(&mut ctx, false).unwrap().unwrap();
    assert_eq!(target.active_requests(), 1);
    drop(fresh);
    assert_eq!(target.active_requests(), 0);
}
