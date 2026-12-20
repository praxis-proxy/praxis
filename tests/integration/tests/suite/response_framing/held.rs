// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A capped response whose size is known only after several upstream chunks.

use std::{
    sync::{Arc, mpsc},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use http::HeaderValue;
use praxis_core::config::Config;
use praxis_filter::{
    BodyAccess, BodyMode, BodyRequirement, ErrorResponseContext, ErrorResponseFormatter, ErrorResponseFormatterHandle,
    FilterAction, FilterError, FilterFactory, FilterRegistry, FormattedErrorResponse, HttpFilter, HttpFilterContext,
};
use praxis_test_utils::{
    Backend, custom_filter_yaml, free_port, h2c_get, http_get, start_full_proxy_with_registry, wait_for_tcp,
};
use tokio::sync::oneshot;

/// Stand in for an external filter that formats errors for its own API.
struct RouteError;

impl ErrorResponseFormatter for RouteError {
    fn format(&self, context: &ErrorResponseContext<'_>) -> FormattedErrorResponse {
        FormattedErrorResponse::new(
            format!(r#"{{"error":{{"status":{}}}}}"#, context.status),
            HeaderValue::from_static("application/json"),
        )
    }
}

/// Park a request after its first chunk has entered the real response buffer.
struct HoldPrefix {
    parked: mpsc::Sender<oneshot::Sender<()>>,
}

#[async_trait]
impl HttpFilter for HoldPrefix {
    fn name(&self) -> &'static str {
        "hold_prefix"
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Optional)
    }

    fn response_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(16) }
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.extensions.insert(ErrorResponseFormatterHandle::new(RouteError));
        Ok(FilterAction::Continue)
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if ctx.request.uri.path() == "/hold"
            && !end_of_stream
            && body.as_ref().is_some_and(|chunk| chunk.starts_with(b"{"))
        {
            assert_eq!(
                ctx.response_body_mode,
                BodyMode::StreamBuffer { max_bytes: Some(8) },
                "the global cap tightens the filter budget"
            );
            let (resume, wait) = oneshot::channel();
            self.parked.send(resume).unwrap();
            tokio::time::timeout(Duration::from_secs(5), wait)
                .await
                .unwrap()
                .unwrap();
        }
        Ok(FilterAction::Continue)
    }
}

#[test]
fn chunked_json_at_the_limit_or_a_complete_error_over_http1_and_http2() {
    for suffix in ["1}", "12}", "123}"] {
        let prefix = r#"{"n":"#;
        let expected = format!("{prefix}{suffix}");
        let backend = Backend::chunked(vec![prefix.into(), suffix.into()])
            .header("Content-Type", "application/json")
            .start_with_shutdown();
        let mut config = Config::from_yaml(&custom_filter_yaml(free_port(), backend.port(), "hold_prefix")).unwrap();
        config.listeners[0].max_connections = Some(2);
        config.body_limits.max_response_bytes = Some(8);
        let (parked, receiver) = mpsc::channel();
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "hold_prefix",
                FilterFactory::Http(Arc::new(move |_| Ok(Box::new(HoldPrefix { parked: parked.clone() })))),
            )
            .unwrap();
        let proxy = start_full_proxy_with_registry(&config, &registry);
        let addr = proxy.addr();
        wait_for_tcp(addr);

        std::thread::scope(|scope| {
            let h1 = scope.spawn(|| http_get(addr, "/hold", None));
            let h2 = scope.spawn(|| h2c_get(addr, "/hold", None));
            let first = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            let second = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(http_get(addr, "/third", None).0, 503, "both slots are held");
            first.send(()).unwrap();
            second.send(()).unwrap();
            assert_response(h1.join().unwrap(), &expected);
            assert_response(h2.join().unwrap(), &expected);
        });
        assert_response(http_get(addr, "/again", None), &expected);
    }
}

/// Require exactly the upstream document or the route's complete error.
fn assert_response((status, body): (u16, String), expected: &str) {
    if expected.len() <= 8 {
        assert_eq!(status, 200, "{body}");
        assert_eq!(body, expected, "the complete JSON document reaches the client");
    } else {
        assert!(
            matches!(status, 500 | 502),
            "expected a proxy error, got {status} {body}"
        );
        let problem: serde_json::Value = serde_json::from_str(&body).expect("complete error document");
        assert_eq!(
            problem,
            serde_json::json!({"error": {"status": status}}),
            "only the route error reaches the client"
        );
    }
}
