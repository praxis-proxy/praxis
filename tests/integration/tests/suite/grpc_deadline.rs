// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Deadline cancellation while the proxy owns a live upstream exchange.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use bytes::Bytes;
use praxis_core::config::Config;
use praxis_filter::{
    BodyAccess, BodyRequirement, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter,
    HttpFilterContext,
};
use praxis_test_utils::{
    GrpcBackend, free_port, http_send, parse_status, start_full_proxy_with_registry, start_grpc_backend,
};

/// Hold the first matching hook open until its caller cancels it.
struct Pause {
    calls: Arc<AtomicUsize>,
    completion: mpsc::Sender<(bool, Option<u32>)>,
}

impl Pause {
    /// Suspend the first invocation so an unexpected retry can finish.
    async fn first_call(&self) {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            std::future::pending::<()>().await;
        }
    }
}

#[async_trait::async_trait]
impl HttpFilter for Pause {
    fn name(&self) -> &'static str {
        "pause"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Optional)
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        _end: bool,
    ) -> Result<FilterAction, FilterError> {
        if ctx.request.uri.path() == "/upload" && body.as_ref().is_some_and(|chunk| !chunk.is_empty()) {
            self.first_call().await;
        }
        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if ctx.request.uri.path() == "/head" && ctx.response_header.is_some() {
            self.first_call().await;
        }
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Optional)
    }

    fn response_trailer_access(&self) -> bool {
        true
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        _body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if end_of_stream
            && ctx.request.uri.path() == "/trailers"
            && ctx.extensions.get::<praxis_filter::ResponseTrailersPending>().is_some()
        {
            self.first_call().await;
        }
        Ok(FilterAction::Continue)
    }

    fn observes_request_completion(&self) -> bool {
        true
    }

    fn on_request_complete(&self, ctx: &mut HttpFilterContext<'_>, _status: u16) {
        if ctx.request.uri.path() != "/" {
            let healthy = ctx
                .health_registry
                .and_then(|registry| registry.get("rpc"))
                .and_then(|cluster| cluster.endpoints().first())
                .is_some_and(praxis_core::health::EndpointHealth::is_healthy);
            let code = ctx.grpc_completion().map(praxis_core::grpc::GrpcCompletion::raw_code);
            let _sent = self.completion.send((healthy, code));
        }
    }
}

/// Keep endpoint ejection independent when testing the cluster breaker.
fn config(port: u16, retries: u32, breaker: Option<u16>) -> Config {
    let threshold = if breaker.is_some() { 10 } else { 1 };
    let circuit = breaker.map_or_else(String::new, |status| {
        format!(
            r#"
      - filter: circuit_breaker
        response_conditions:
          - when:
              status: [{status}]
        clusters:
          - name: rpc
            consecutive_failures: 1
            recovery_window_secs: 60"#
        )
    });
    let proxy = free_port();
    Config::from_yaml(&format!(
        r#"
listeners:
  - name: grpc
    address: "127.0.0.1:{proxy}"
    filter_chains: [main]
clusters:
  - name: rpc
    endpoints: ["127.0.0.1:{port}"]
    health_check:
      type: tcp
      interval_ms: 60000
      timeout_ms: 1000
      passive_unhealthy_threshold: {threshold}
filter_chains:
  - name: main
    filters:
      - filter: grpc_timeout
        max_timeout_ms: 5000
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: rpc{circuit}
      - filter: pause
      - filter: load_balancer
        clusters:
          - name: rpc
            http:
              version: h2
            retry_policy:
              max_retries: {retries}
              retriable_conditions: [reset]
              allow_non_idempotent: true
insecure_options:
  allow_private_endpoints: true
  allow_private_health_checks: true
"#
    ))
    .unwrap()
}

/// Run one RPC and observe the endpoint after passive health accounting.
fn cancelled_call(path: &str, retries: u32, response: GrpcBackend) -> (String, bool) {
    observe_call(path, retries, response, None)
}

/// When a breaker is configured, make a successful health RPC after cancellation.
fn observe_call(path: &str, retries: u32, response: GrpcBackend, breaker: Option<(u16, bool)>) -> (String, bool) {
    let backend = start_grpc_backend(response);
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let (completion, completed) = mpsc::channel();
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "pause",
            FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(Pause {
                    calls: Arc::clone(&count),
                    completion: completion.clone(),
                }))
            })),
        )
        .unwrap();
    let config = config(backend.port(), retries, breaker.map(|(status, _)| status));
    let proxy = start_full_proxy_with_registry(&config, &registry);
    if breaker.is_some() {
        praxis_test_utils::wait_for_tcp(proxy.addr());
    } else {
        praxis_test_utils::wait_for_http(proxy.addr());
        assert!(
            !backend.drain_seen_timeouts().is_empty(),
            "the HTTP/2 readiness probe must reach the backend"
        );
    }
    let raw = http_send(
        proxy.addr(),
        &format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/grpc\r\n\
         grpc-timeout: 400m\r\nContent-Length: 5\r\nConnection: close\r\n\r\n\0\0\0\0\0"
        ),
    );
    let attempts = backend.seen_timeouts();
    assert_eq!(attempts.len(), 1, "expected a single RPC, saw {attempts:?}: {raw}");
    if path != "/stream" {
        assert_eq!(calls.load(Ordering::SeqCst), 1, "{raw}");
    }
    assert_eq!(parse_status(&raw), 200, "{raw}");
    let (healthy, code) = completed
        .recv_timeout(Duration::from_secs(3))
        .expect("completion after passive health observation");
    if path == "/trailers" {
        assert_eq!(code, Some(4), "trailer completion must report DEADLINE_EXCEEDED");
    } else if path == "/stream" {
        assert_ne!(code, Some(0), "a cancelled stream cannot complete successfully");
    }
    if let Some((_, open)) = breaker {
        let probe = http_send(
            proxy.addr(),
            "GET /grpc.health.v1.Health/Check HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(parse_status(&probe), if open { 503 } else { 200 }, "{probe}");
        assert_eq!(
            backend.seen_timeouts().len(),
            if open { 1 } else { 2 },
            "only an open breaker should block the probe"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "the pending response hook ran once");
    }
    (raw, healthy)
}

/// Check the client status and endpoint health before response commitment.
fn expect_deadline(path: &str, retries: u32) {
    let (raw, healthy) = cancelled_call(path, retries, GrpcBackend::ok());
    assert!(healthy, "local expiry during {path} must not eject the endpoint");
    assert!(raw.to_ascii_lowercase().contains("\r\ngrpc-status: 4\r\n"), "{raw}");
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn pending_upload_preserves_deadline_status() {
    expect_deadline("/upload", 0);
}

#[test]
fn pending_upload_expiry_never_retries_a_reset() {
    expect_deadline("/upload", 1);
}

#[test]
fn pending_response_head_preserves_deadline_status() {
    expect_deadline("/head", 0);
}

#[test]
fn cancelled_response_hook_settles_only_an_eligible_server_error() {
    for (status, condition, open) in [(503, 503, true), (200, 200, false), (503, 200, false)] {
        let backend = GrpcBackend::ok().http_status(status).serving();
        let (raw, healthy) = observe_call("/head", 0, backend, Some((condition, open)));
        assert!(raw.to_ascii_lowercase().contains("\r\ngrpc-status: 4\r\n"), "{raw}");
        assert!(healthy, "the breaker must act independently of endpoint ejection");
    }
}

#[test]
fn local_expiry_keeps_a_progressing_endpoint_healthy() {
    let (raw, healthy) = cancelled_call("/stream", 0, GrpcBackend::ok().repeat(50, Duration::from_millis(40)));
    let frames = raw.matches("\0\0\0\0\0").count();
    assert!(
        (1..=20).contains(&frames),
        "400ms timeout allowed {frames} frames at 40ms intervals"
    );
    assert!(healthy, "locally cancelled after {frames} frames");
}

#[test]
fn deadline_cancels_the_final_body_hook_before_trailers() {
    let (raw, healthy) = cancelled_call("/trailers", 0, GrpcBackend::ok());
    assert!(!raw.to_ascii_lowercase().contains("grpc-status: 0"), "{raw}");
    assert!(healthy, "trailer cancellation must not eject the endpoint");
}
