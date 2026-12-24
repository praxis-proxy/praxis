// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! End-to-end tests for callouts staged at a named cluster with
//! `StagedCluster`.
//!
//! A test chain-binding filter binds a top-level cluster and an outbound chain
//! at construction, runs one `GET /callout` callout staged at that cluster on
//! every request, and answers the client with the callout's status and body.

use std::{
    collections::HashMap,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use praxis_core::config::{ChainRef, Config, InsecureOptions};
use praxis_filter::{
    CalloutResponse, ChainBindingContext, ClusterRef, DialedEndpoint, FilterAction, FilterError, FilterPipeline,
    FilterRegistry, FilteredSubrequestExecutor, HttpFilter, HttpFilterContext, Rejection, RequestExtensions,
    StagedCluster, StreamingTerminalResponse, SubRequest, SubRequestResponseMode, SubrequestRuntime,
};
use praxis_test_utils::{
    BackendGuard, free_port, http_get, start_full_proxy_with_registry, start_header_echo_backend,
    start_recording_backend,
};

// -----------------------------------------------------------------------------
// Test Filters
// -----------------------------------------------------------------------------

/// Runs one callout staged at its bound cluster and answers with the result.
struct ClusterCalloutFilter {
    /// The cluster every callout is staged at.
    cluster: ClusterRef,

    /// The bound outbound chain.
    outbound: Arc<FilterPipeline>,

    /// Whether the executor must return a streaming response; the callout
    /// fails when it returns the other variant.
    expect_streaming: bool,

    /// With `sticky: true`, the endpoint the first callout dialed; every
    /// later callout is pinned to it.
    sticky: Option<std::sync::Mutex<Option<Arc<str>>>>,
}

impl ClusterCalloutFilter {
    /// Stage the cluster, pinned to the remembered endpoint when sticky, and
    /// a report of the endpoint the callout dials.
    fn stage(&self, extensions: &mut RequestExtensions) -> DialedEndpoint {
        let remembered = self.sticky.as_ref().and_then(|sticky| sticky.lock().unwrap().clone());
        let staged = StagedCluster::new(&self.cluster);
        extensions.insert(match remembered {
            Some(endpoint) => staged.with_endpoint(endpoint),
            None => staged,
        });
        let dialed = DialedEndpoint::default();
        extensions.insert(dialed.clone());
        dialed
    }

    /// Remember the endpoint the first callout dialed, when sticky.
    fn remember(&self, dialed: &DialedEndpoint) {
        if let Some(sticky) = &self.sticky {
            let mut remembered = sticky.lock().unwrap();
            if remembered.is_none() {
                *remembered = dialed.get();
            }
        }
    }

    /// Open the callout and verify the expected response framing.
    #[expect(
        clippy::large_stack_frames,
        reason = "opens a filtered subrequest using a stack-owned executor"
    )]
    async fn call(&self, ctx: &HttpFilterContext<'_>) -> Result<CalloutResponse, FilterError> {
        let client = ctx.subrequest_client.ok_or("no sub-request client")?.clone();
        let downstream = SubrequestRuntime::from_context(ctx);
        let executor = FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1 << 20, Duration::from_secs(5));
        let mut extensions = RequestExtensions::default();
        let dialed = self.stage(&mut extensions);
        let request = SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/callout"),
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let response = Box::pin(executor.run(&self.outbound, &request, extensions, deadline)).await?;
        self.remember(&dialed);
        match response {
            CalloutResponse::Buffered(_) if self.expect_streaming => {
                Err("expected a streaming callout response, got a buffered one".into())
            },
            CalloutResponse::Streaming { .. } if !self.expect_streaming => {
                Err("expected a buffered callout response, got a streaming one".into())
            },
            response @ (CalloutResponse::Buffered(_) | CalloutResponse::Streaming { .. }) => Ok(response),
        }
    }
}

#[async_trait]
impl HttpFilter for ClusterCalloutFilter {
    fn name(&self) -> &'static str {
        "test_cluster_callout"
    }

    fn visit_nested_pipelines(&mut self, visitor: &mut dyn FnMut(&mut FilterPipeline)) {
        if let Some(pipeline) = Arc::get_mut(&mut self.outbound) {
            visitor(pipeline);
        }
    }

    fn apply_insecure_options(&self, options: &InsecureOptions) {
        self.outbound.apply_insecure_options(options);
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(match Box::pin(self.call(ctx)).await? {
            CalloutResponse::Buffered(response) => {
                FilterAction::Reject(Rejection::status(response.status).with_body(response.body))
            },
            CalloutResponse::Streaming { response, body } => FilterAction::StreamingTerminalResponse(Box::new(
                StreamingTerminalResponse::new(response.status, body).with_headers(response.headers),
            )),
        })
    }
}

/// Selects a streaming sub-request response for the callout.
struct StreamingSelector;

#[async_trait]
impl HttpFilter for StreamingSelector {
    fn name(&self) -> &'static str {
        "test_streaming_selector"
    }

    fn may_select_streaming_subrequest_response(&self) -> bool {
        true
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.set_subrequest_response_mode(SubRequestResponseMode::Streaming);
        Ok(FilterAction::Continue)
    }
}

/// Records which HTTP exchange a request-completion invocation belongs to.
struct CompletionProbe(mpsc::Sender<(String, u16)>);

#[async_trait]
impl HttpFilter for CompletionProbe {
    fn name(&self) -> &'static str {
        "test_callout_completion"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.insert_filter_state(ctx.request.uri.path().to_owned());
        Ok(FilterAction::Continue)
    }

    fn observes_request_completion(&self) -> bool {
        true
    }

    fn on_request_complete(&self, ctx: &mut HttpFilterContext<'_>, status: u16) {
        let path = ctx
            .remove_filter_state::<String>()
            .expect("completion retains per-invocation state");
        if path == "/callout" {
            assert_eq!(
                ctx.cluster_name(),
                Some("weather-mcp"),
                "completion retains the staged cluster"
            );
        }
        self.0.send((path, status)).unwrap();
    }
}

/// A registry with the cluster callout and streaming selector registered.
fn registry() -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register_chain_binding(
            "test_cluster_callout",
            Arc::new(|config: &serde_yaml::Value, binding: &ChainBindingContext<'_>| {
                let name = config
                    .get("cluster")
                    .and_then(serde_yaml::Value::as_str)
                    .ok_or("missing cluster")?;
                let chain_ref: ChainRef =
                    serde_yaml::from_value(config.get("outbound_chain").cloned().ok_or("missing outbound_chain")?)
                        .map_err(|error| FilterError::from(error.to_string()))?;
                let expect_streaming =
                    config.get("response_mode").and_then(serde_yaml::Value::as_str) == Some("streaming");
                let filter: Box<dyn HttpFilter> = Box::new(ClusterCalloutFilter {
                    cluster: binding.cluster(name)?,
                    outbound: Arc::new(binding.bind_chain(&chain_ref)?),
                    expect_streaming,
                    sticky: (config.get("sticky").and_then(serde_yaml::Value::as_bool) == Some(true))
                        .then(std::sync::Mutex::default),
                });
                Ok(filter)
            }),
        )
        .unwrap();
    registry
        .register(
            "test_streaming_selector",
            praxis_filter::FilterFactory::Http(Arc::new(|_| Ok(Box::new(StreamingSelector)))),
        )
        .unwrap();
    registry
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The callout response variant a test expects from the executor.
#[derive(Clone, Copy)]
enum Mode {
    /// `CalloutResponse::Buffered`.
    Buffered,
    /// `CalloutResponse::Streaming`.
    Streaming,
    /// `CalloutResponse::Buffered`, every callout after the first pinned to
    /// the endpoint the first one dialed.
    Sticky,
}

/// Proxy config with one listener whose chain is the cluster callout.
///
/// `outbound` is the YAML list of outbound-chain filters (already indented
/// for the `filters:` key), `cluster` the top-level cluster YAML, and `mode`
/// the response variant the callout must get.
fn config(proxy_port: u16, outbound: &str, cluster: &str, mode: Mode) -> Config {
    let mode = match mode {
        Mode::Buffered => "buffered",
        Mode::Streaming => "streaming",
        Mode::Sticky => "buffered\n        sticky: true",
    };
    Config::from_yaml(&format!(
        "insecure_options:\n  allow_private_endpoints: true\n\
         listeners:\n  - name: default\n    address: \"127.0.0.1:{proxy_port}\"\n    filter_chains: [main]\n\
         clusters:\n{cluster}\
         filter_chains:\n  - name: main\n    filters:\n      - filter: test_cluster_callout\n        \
         cluster: weather-mcp\n        response_mode: {mode}\n        outbound_chain:\n          name: outbound\n          filters: {outbound}\n"
    ))
    .unwrap()
}

/// Top-level `weather-mcp` cluster YAML over `endpoints`, plus `extra` lines.
fn cluster_yaml(endpoints: &[u16], extra: &str) -> String {
    let list: Vec<String> = endpoints.iter().map(|port| format!("\"127.0.0.1:{port}\"")).collect();
    format!("  - name: weather-mcp\n    endpoints: [{}]\n{extra}", list.join(", "))
}

/// A managed raw backend answering every request with `response`.
fn start_raw_backend(response: &'static str) -> BackendGuard {
    start_recording_backend(move |_| response.as_bytes().to_vec()).0
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn cluster_callout_and_listener_complete_their_own_filters() {
    let backend = start_raw_backend("HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nok");
    let mut config = config(
        free_port(),
        "[{filter: test_callout_completion}]",
        &cluster_yaml(&[backend.port()], ""),
        Mode::Buffered,
    );
    let observer = serde_yaml::from_str("filter: test_callout_completion").unwrap();
    config.filter_chains.first_mut().unwrap().filters.insert(0, observer);
    let (sender, receiver) = mpsc::channel();
    let mut registry = registry();
    registry
        .register(
            "test_callout_completion",
            praxis_filter::FilterFactory::Http(Arc::new(move |_| Ok(Box::new(CompletionProbe(sender.clone()))))),
        )
        .unwrap();
    let proxy = start_full_proxy_with_registry(&config, &registry);

    assert_eq!(http_get(proxy.addr(), "/", None), (202, "ok".to_owned()));
    let child = receiver.recv_timeout(Duration::from_secs(2)).unwrap();
    let listener = receiver.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(child, ("/callout".to_owned(), 202));
    assert_eq!(listener, ("/".to_owned(), 202));
    assert_eq!(receiver.try_recv(), Err(mpsc::TryRecvError::Empty));
}

#[test]
fn cluster_callout_reaches_cluster_backend() {
    let backend = start_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nforecast");
    let proxy_port = free_port();
    let config = config(proxy_port, "[]", &cluster_yaml(&[backend.port()], ""), Mode::Buffered);
    let proxy = start_full_proxy_with_registry(&config, &registry());

    let (status, body) = http_get(proxy.addr(), "/", None);

    assert_eq!(status, 200, "the callout reached the staged cluster: {body}");
    assert_eq!(body, "forecast", "the body comes from the cluster's endpoint");
}

#[test]
fn cluster_callout_injects_credential_for_staged_cluster() {
    let echo = start_header_echo_backend();
    let proxy_port = free_port();
    let outbound = "\n            - filter: credential_injection\n              clusters:\n                \
                    - name: weather-mcp\n                  header: Authorization\n                  \
                    value: \"Bearer staged-secret\"\n";
    let config = config(proxy_port, outbound, &cluster_yaml(&[echo.port()], ""), Mode::Buffered);
    let proxy = start_full_proxy_with_registry(&config, &registry());

    let (status, body) = http_get(proxy.addr(), "/", None);

    assert_eq!(status, 200, "the echo backend answered");
    assert!(
        body.to_ascii_lowercase()
            .contains("authorization: bearer staged-secret"),
        "credential_injection keyed on the staged cluster must add the header: {body}"
    );
}

#[test]
fn cluster_callout_runs_the_request_head_phase() {
    let echo = start_header_echo_backend();
    let outbound = "\n            - filter: head_classifier\n              rules:\n                \
                    - path_prefix: /callout\n                  class: lookup\n            \
                    - filter: headers\n              conditions:\n                - when:\n                    \
                    headers:\n                      x-praxis-head-class: lookup\n              request_set:\n                \
                    - name: X-Callout-Class\n                  value: lookup\n";
    let config = config(free_port(), outbound, &cluster_yaml(&[echo.port()], ""), Mode::Buffered);
    let proxy = start_full_proxy_with_registry(&config, &registry());

    let (status, body) = http_get(proxy.addr(), "/", None);

    let body = body.to_ascii_lowercase();
    assert_eq!(status, 200, "the echo backend answered: {body}");
    assert!(
        body.contains("x-callout-class: lookup"),
        "a request filter must see the class the head hook published: {body}"
    );
    assert!(
        !body.contains("x-praxis-head-class"),
        "the reserved class header must not reach the backend: {body}"
    );
}

#[test]
fn cluster_callout_retries_with_the_pre_head_hash_key() {
    // With equal weights, /callout starts at the second endpoint and
    // advances to the third. Rehashing "inference" would pick the first.
    let unavailable = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    let first = start_raw_backend(unavailable);
    let second = start_raw_backend(unavailable);
    let third = start_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlive");
    let outbound = "\n            - filter: head_classifier\n              rules:\n                \
                    - path_prefix: /callout\n                  class: inference\n";
    let policy = "    load_balancer_strategy:\n      consistent_hash:\n        header: x-praxis-head-class\n    \
                  retry_policy:\n      max_retries: 1\n      retriable_conditions: [status_5xx]\n";
    let cluster = cluster_yaml(&[first.port(), second.port(), third.port()], policy);
    let config = config(free_port(), outbound, &cluster, Mode::Buffered);
    let proxy = start_full_proxy_with_registry(&config, &registry());

    let (status, body) = http_get(proxy.addr(), "/", None);

    assert_eq!(status, 200, "the retry must follow the original hash key");
    assert_eq!(body, "live", "the third endpoint answered the retry");
}

#[test]
fn cluster_callout_fails_over_to_second_endpoint() {
    let dead = free_port();
    let live = start_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlive");
    let proxy_port = free_port();
    let retry = "    retry_policy:\n      max_retries: 1\n      retriable_conditions: [connect_failure]\n";
    let config = config(
        proxy_port,
        "[]",
        &cluster_yaml(&[dead, live.port()], retry),
        Mode::Buffered,
    );
    let proxy = start_full_proxy_with_registry(&config, &registry());

    let (status, body) = http_get(proxy.addr(), "/", None);

    assert_eq!(status, 200, "the refused endpoint was retried on the live one");
    assert_eq!(body, "live", "the body comes from the second endpoint");
}

#[test]
fn cluster_callout_streams_sse() {
    let backend = start_raw_backend(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n\
         b\r\ndata: one\n\n\r\nb\r\ndata: two\n\n\r\n0\r\n\r\n",
    );
    let proxy_port = free_port();
    let outbound = "\n            - filter: test_streaming_selector\n";
    let config = config(
        proxy_port,
        outbound,
        &cluster_yaml(&[backend.port()], ""),
        Mode::Streaming,
    );
    let proxy = start_full_proxy_with_registry(&config, &registry());

    let (status, body) = http_get(proxy.addr(), "/", None);

    assert_eq!(status, 200, "the streaming callout opened against the cluster");
    assert_eq!(body, "data: one\n\ndata: two\n\n", "every event arrived");
}

#[cfg(feature = "cloud-events-filter")]
#[tokio::test]
async fn cancelling_a_terminal_callout_publishes_a_cloud_event() {
    let backend = praxis_test_utils::start_payload_response_backend(
        praxis_test_utils::PayloadSpec::binary(4096, 42),
        praxis_test_utils::PayloadResponseFraming::Chunked,
        Some(8),
    );
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    let (event_sink, _) = start_recording_backend(move |request| {
        let _sent = sender.send((Instant::now(), request.body.clone()));
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec()
    });
    let outbound = format!(
        "\n            - filter: test_streaming_selector\n            - filter: test_callout_completion\n            - filter: cloud_events\n              on: request_complete\n              destination: http://127.0.0.1:{}/events\n              source: urn:praxis:test\n              type: test.callout.complete\n              context_fields: [cluster]\n              data:\n                cluster: {{value: context.cluster, type: string, required: true}}\n                status: {{value: response.status, type: integer, required: true}}",
        event_sink.port(),
    );
    let config = config(
        free_port(),
        &outbound,
        &cluster_yaml(&[backend.port], ""),
        Mode::Streaming,
    );
    let (probe_sender, probe_receiver) = mpsc::channel();
    let mut registry = registry();
    registry
        .register(
            "test_callout_completion",
            praxis_filter::FilterFactory::Http(Arc::new(move |_| Ok(Box::new(CompletionProbe(probe_sender.clone()))))),
        )
        .unwrap();
    let proxy = start_full_proxy_with_registry(&config, &registry);
    praxis_test_utils::wait_for_tcp(proxy.addr());
    let socket = tokio::net::TcpStream::connect(proxy.addr()).await.unwrap();
    let (mut client, connection) = h2::client::handshake(socket).await.unwrap();
    let driver = tokio::spawn(async move { drop(connection.await) });
    let request = http::Request::get("/").header("host", "localhost").body(()).unwrap();
    let cutoff = Instant::now() + Duration::from_secs(4);
    let reset = tokio::time::timeout_at(cutoff.into(), async {
        let (response, mut send_stream) = client.send_request(request, true)?;
        let response = response.await?;
        let status = response.status();
        let mut body = response.into_body();
        let mut prefix_bytes = 0_usize;
        while prefix_bytes < 8 {
            let data = body.data().await.ok_or("stream ended before the prefix arrived")??;
            prefix_bytes = prefix_bytes.saturating_add(data.len());
        }
        let before_reset = receiver.try_recv();
        assert!(matches!(probe_receiver.try_recv(), Err(mpsc::TryRecvError::Empty)));
        send_stream.send_reset(h2::Reason::CANCEL);
        Ok::<_, Box<dyn std::error::Error>>((status, prefix_bytes, before_reset))
    })
    .await;
    let received = if matches!(reset, Ok(Ok(_))) {
        match tokio::time::timeout_at(cutoff.into(), receiver.recv()).await {
            Ok(event) => event,
            Err(_elapsed) => receiver.try_recv().ok(),
        }
    } else {
        None
    };
    driver.abort();
    let _driver_result = driver.await;

    let (status, prefix_bytes, before_reset) = reset.expect("headers and prefix must arrive before cutoff").unwrap();
    assert_eq!(status, 200, "the callout's upstream status is already committed");
    assert_eq!(prefix_bytes, 8, "the client consumed the paused prefix");
    assert_eq!(before_reset, Err(tokio::sync::mpsc::error::TryRecvError::Empty));
    let (received_at, raw_event) = received.expect("reset must publish an event before the four-second cutoff");
    assert!(
        received_at < cutoff,
        "the event must arrive before the cutoff, which precedes the five-second callout deadline"
    );
    assert_eq!(receiver.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty));
    let event: serde_json::Value = serde_json::from_slice(&raw_event).unwrap();
    assert_eq!(event["data"]["cluster"], "weather-mcp");
    assert_eq!(event["data"]["status"], 200);
}

#[test]
fn unknown_cluster_fails_config_load() {
    let registry = registry();
    let mut entries: Vec<praxis_core::config::FilterEntry> = serde_yaml::from_str(
        "- filter: test_cluster_callout\n  cluster: missing\n  outbound_chain:\n    name: outbound\n    filters: []\n",
    )
    .unwrap();
    let declared: Vec<praxis_core::config::Cluster> =
        serde_yaml::from_str("- name: weather-mcp\n  endpoints: [\"127.0.0.1:9\"]\n").unwrap();

    let Err(error) = FilterPipeline::build_with_chains(
        &mut entries,
        &registry,
        &HashMap::new(),
        &InsecureOptions::default(),
        &declared,
    ) else {
        panic!("binding an undeclared cluster must fail the build");
    };

    assert!(
        error.to_string().contains("unknown cluster 'missing'"),
        "the error names the missing cluster: {error}"
    );
}

#[test]
fn cluster_callout_pinned_to_the_first_dialed_endpoint_stays_there() {
    let first = start_raw_backend("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nfirst");
    let second = start_raw_backend("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\nsecond");
    let cluster = cluster_yaml(&[first.port(), second.port()], "");
    let unpinned = start_full_proxy_with_registry(&config(free_port(), "[]", &cluster, Mode::Buffered), &registry());
    let mut replies = [
        http_get(unpinned.addr(), "/", None),
        http_get(unpinned.addr(), "/", None),
    ];
    replies.sort();
    assert_eq!(
        replies,
        [(200, "first".to_owned()), (200, "second".to_owned())],
        "without a pin both endpoints must answer"
    );

    let proxy = start_full_proxy_with_registry(&config(free_port(), "[]", &cluster, Mode::Sticky), &registry());
    let (status, chosen) = http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200, "the first callout reached the cluster: {chosen}");
    for call in 1..5 {
        assert_eq!(
            http_get(proxy.addr(), "/", None),
            (200, chosen.clone()),
            "pinned callout {call} returns to the endpoint the first one dialed"
        );
    }
}

#[tokio::test]
async fn resolved_cluster_callout_runs_outside_a_pipeline_build() {
    praxis_test_utils::ensure_crypto_provider();
    let (backend, log) = start_recording_backend(|_| b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok".to_vec());
    let declared: praxis_core::config::Cluster =
        serde_yaml::from_str(&format!("name: store\nendpoints: [\"127.0.0.1:{}\"]", backend.port())).unwrap();
    let target = ClusterRef::resolve(&declared).unwrap();
    let mut extensions = RequestExtensions::default();
    extensions.insert(StagedCluster::new(&target));
    let outbound = FilterPipeline::build(&mut [], &FilterRegistry::with_builtins()).unwrap();
    let client =
        praxis_core::subrequest::SubRequestClient::new(praxis_core::subrequest::SubRequestConnector::new(1, None));
    let downstream = SubrequestRuntime::new(None, false, None, Instant::now());
    let executor = FilteredSubrequestExecutor::for_callout(client, downstream, 0, 1 << 20, Duration::from_secs(5));
    let request = SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/object"),
        headers: http::HeaderMap::new(),
        body: bytes::Bytes::new(),
    };

    let response = Box::pin(executor.run(
        &Arc::new(outbound),
        &request,
        extensions,
        Instant::now() + Duration::from_secs(5),
    ))
    .await
    .unwrap();

    let CalloutResponse::Buffered(response) = response else {
        panic!("expected a buffered response");
    };
    assert_eq!(response.status, 201, "the callout reached the resolved cluster");
    let seen = log.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "the backend received exactly one request");
    let line = &seen.first().unwrap().request_line;
    assert!(line.starts_with("GET /object "), "the backend saw the callout: {line}");
}
