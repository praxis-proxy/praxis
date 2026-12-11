// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A filter reads the request headers earlier filters changed during the body
//! pre-read through [`HttpFilterContext::request_header_change`].

use std::sync::{Arc, Mutex};

use http::{HeaderName, HeaderValue};
use praxis_core::config::Config;
use praxis_filter::{
    BodyAccess, BodyMode, BodyRequirement, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter,
    HttpFilterContext, PendingHeaderResult,
};
use praxis_test_utils::{free_port, http_send, parse_status, start_header_echo_backend, start_proxy_with_registry};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_later_body_hook_reads_headers_changed_on_an_earlier_pre_read_pass() {
    let backend = start_header_echo_backend();
    let seen = Seen::default();
    let proxy = start_proxy_with_registry(&config(free_port(), backend.port()), &registry(&seen));
    let body = r#"{"op":"read"}"#;
    let raw = http_send(
        proxy.addr(),
        &format!(
            "POST /items HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer inbound\r\nX-User: spoofed\r\n\
             X-Kept: original\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: \
             close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(parse_status(&raw), 200, "{raw}");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen.as_slice(),
        [
            ("authorization", Ok(PendingHeaderResult::Removed)),
            ("x-user", Ok(PendingHeaderResult::Value("alice".to_owned()))),
            ("x-added", Ok(PendingHeaderResult::Value("yes".to_owned()))),
            ("x-kept", Ok(PendingHeaderResult::Absent)),
            ("x-late", Ok(PendingHeaderResult::Absent)),
        ],
        "the reader's end-of-stream body hook; `x-late` is set only in on_request, which runs later"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// What the reader observed, per header.
type Seen = Arc<Mutex<Vec<(&'static str, Result<PendingHeaderResult, String>)>>>;

/// Headers the reader looks up.
const READ: [&str; 5] = ["authorization", "x-user", "x-added", "x-kept", "x-late"];

/// Changes headers on the first body chunk, before the body has ended.
struct Mutator;

#[async_trait::async_trait]
impl HttpFilter for Mutator {
    fn name(&self) -> &'static str {
        "mutator"
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer {
            max_bytes: Some(65_536),
        } // 64 KiB
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.request_headers_to_set
            .push((HeaderName::from_static("x-late"), HeaderValue::from_static("set")));
        Ok(FilterAction::Continue)
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !end_of_stream && body.as_ref().is_some_and(|chunk| !chunk.is_empty()) {
            ctx.request_headers_to_remove
                .push(HeaderName::from_static("authorization"));
            ctx.request_headers_to_set
                .push((HeaderName::from_static("x-user"), HeaderValue::from_static("alice")));
            ctx.extra_request_headers.push(("x-added".into(), "yes".to_owned()));
        }
        Ok(FilterAction::Continue)
    }
}

/// Records [`READ`] at the end of the body.
struct Reader(Seen);

#[async_trait::async_trait]
impl HttpFilter for Reader {
    fn name(&self) -> &'static str {
        "reader"
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer {
            max_bytes: Some(65_536),
        } // 64 KiB
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if end_of_stream {
            let mut seen = self.0.lock().unwrap();
            seen.clear();
            for name in READ {
                seen.push((name, ctx.request_header_change(&HeaderName::from_static(name))));
            }
        }
        Ok(FilterAction::Continue)
    }
}

/// The builtins plus `mutator` and a `reader` recording into `seen`.
fn registry(seen: &Seen) -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register("mutator", FilterFactory::Http(Arc::new(|_| Ok(Box::new(Mutator)))))
        .unwrap();
    let seen = Arc::clone(seen);
    registry
        .register(
            "reader",
            FilterFactory::Http(Arc::new(move |_| Ok(Box::new(Reader(Arc::clone(&seen)))))),
        )
        .unwrap();
    registry
}

/// `mutator`, then `reader`, in front of `backend_port`.
fn config(proxy_port: u16, backend_port: u16) -> Config {
    Config::from_yaml(&format!(
        "listeners:
  - name: default
    address: \"127.0.0.1:{proxy_port}\"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: mutator
      - filter: reader
      - filter: router
        routes:
          - path_prefix: \"/\"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: [\"127.0.0.1:{backend_port}\"]
insecure_options:
  allow_private_endpoints: true
"
    ))
    .unwrap()
}
