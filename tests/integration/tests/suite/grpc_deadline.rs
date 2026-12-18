// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Deadline cancellation while the proxy owns a live upstream exchange.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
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
}

impl Pause {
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
}

fn config(port: u16, retries: u32) -> Config {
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
filter_chains:
  - name: main
    filters:
      - filter: grpc_timeout
        max_timeout_ms: 5000
      - filter: pause
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: rpc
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
"#
    ))
    .unwrap()
}

fn expect_deadline(path: &str, retries: u32) {
    let backend = start_grpc_backend(GrpcBackend::ok());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "pause",
            FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(Pause {
                    calls: Arc::clone(&count),
                }))
            })),
        )
        .unwrap();
    let proxy = start_full_proxy_with_registry(&config(backend.port(), retries), &registry);
    praxis_test_utils::wait_for_http(proxy.addr());
    assert!(
        !backend.drain_seen_timeouts().is_empty(),
        "the HTTP/2 readiness probe must reach the backend"
    );
    let raw = http_send(
        proxy.addr(),
        &format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/grpc\r\n\
         grpc-timeout: 400m\r\nContent-Length: 5\r\nConnection: close\r\n\r\n\0\0\0\0\0"
        ),
    );
    let attempts = backend.seen_timeouts();
    assert_eq!(attempts.len(), 1, "expected a single RPC, saw {attempts:?}: {raw}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "{raw}");
    assert_eq!(parse_status(&raw), 200, "{raw}");
    assert!(raw.to_ascii_lowercase().contains("\r\ngrpc-status: 4\r\n"), "{raw}");
}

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
