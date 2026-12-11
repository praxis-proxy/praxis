// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests that an `on_response_body` hook can suspend at end of stream and
//! still change the response the client receives.

use std::time::Duration;

use bytes::Bytes;
use praxis_core::config::Config;
use praxis_filter::{BodyAccess, BodyMode, BodyRequirement, FilterAction, FilterError, HttpFilter, HttpFilterContext};
use praxis_test_utils::{
    custom_filter_yaml, free_port, h2c_get, http_get, registry_with, start_backend_with_shutdown,
    start_proxy_with_registry,
};

// -----------------------------------------------------------------------------
// Test Filter
// -----------------------------------------------------------------------------

/// At end of stream, hands the buffered body to another task and replaces it
/// with the uppercased copy that task sends back.
///
/// The task sleeps first, so the hook returns `Pending` at least once and
/// resumes only when the runtime wakes it. Uppercasing keeps the length, so
/// the upstream `Content-Length` stays valid.
struct AwaitAtEndOfStream;

#[async_trait::async_trait]
impl HttpFilter for AwaitAtEndOfStream {
    fn name(&self) -> &'static str {
        "await_at_end_of_stream"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(BodyRequirement::Optional)
    }

    fn response_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(1024) }
    }

    async fn on_response_body(
        &self,
        _ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }
        let original = body.take().unwrap_or_default();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        drop(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(sender.send(Bytes::from(original.to_ascii_uppercase())));
        }));
        *body = Some(receiver.await?);
        Ok(FilterAction::Continue)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn awaited_end_of_stream_hook_changes_the_http1_response() {
    assert_awaited_rewrite(|addr| http_get(addr, "/", None));
}

#[test]
fn awaited_end_of_stream_hook_changes_the_http2_response() {
    assert_awaited_rewrite(|addr| h2c_get(addr, "/", None));
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Proxy a fixed body through [`AwaitAtEndOfStream`] and check that `get`
/// receives the bytes the hook awaited.
fn assert_awaited_rewrite(get: impl FnOnce(&str) -> (u16, String)) {
    let backend = start_backend_with_shutdown("hello");
    let proxy_port = free_port();
    let config = Config::from_yaml(&custom_filter_yaml(
        proxy_port,
        backend.port(),
        "await_at_end_of_stream",
    ))
    .expect("config should parse");
    let registry = registry_with("await_at_end_of_stream", || Box::new(AwaitAtEndOfStream));
    let proxy = start_proxy_with_registry(&config, &registry);

    let (status, body) = get(proxy.addr());

    assert_eq!(status, 200, "the response should pass through");
    assert_eq!(
        body, "HELLO",
        "bytes the hook set after it resumed must reach the client"
    );
}
