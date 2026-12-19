// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Later body hooks see pre-read changes through bulk and single-header reads.

use std::sync::{Arc, Mutex};

use http::{HeaderMap, HeaderName, HeaderValue};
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
fn later_body_hooks_and_upstream_see_each_pre_read_header_mutation_once() {
    let backend = start_header_echo_backend();
    let seen = Seen::default();
    let proxy = start_proxy_with_registry(&config(free_port(), backend.port()), &registry(&seen));
    let body = r#"{"op":"read"}"#;
    let raw = http_send(
        proxy.addr(),
        &format!(
            "POST /items HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer inbound\r\nX-User: spoofed\r\n\
             X-Kept: original\r\nX-List: original\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: \
             close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(parse_status(&raw), 200, "{raw}");
    let echoed = raw.to_ascii_lowercase();
    assert!(!echoed.contains("authorization:"), "{raw}");
    assert!(echoed.contains("x-user: alice"), "{raw}");
    assert_eq!(echoed.matches("x-list: extra").count(), 1, "{raw}");
    let observed = std::mem::take(&mut *seen.lock().unwrap());
    for end_of_stream in [false, true] {
        let read = observed
            .iter()
            .find(|read| read.end_of_stream == end_of_stream)
            .unwrap();
        assert_eq!(
            read.changes,
            [
                Ok(PendingHeaderResult::Removed),
                Ok(PendingHeaderResult::Value("alice".to_owned())),
                Ok(PendingHeaderResult::Value("yes".to_owned())),
                Ok(PendingHeaderResult::Absent),
                Ok(PendingHeaderResult::Absent),
            ],
            "end of stream = {end_of_stream}"
        );
        assert!(!read.headers.contains_key("authorization"));
        assert_eq!(read.headers.get("x-user").unwrap(), "alice");
        assert_eq!(read.headers.get("x-kept").unwrap(), "original");
        let values = read.headers.get_all("x-list").iter().collect::<Vec<_>>();
        assert_eq!(values, ["original", "extra"]);
        assert!(
            read.replay_queues_empty,
            "callout helpers must not replay committed changes"
        );
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// What the reader observed, per header.
type Seen = Arc<Mutex<Vec<Observation>>>;

/// Request headers a local reader or bulk callout can copy during pre-read.
struct Observation {
    /// Whether this follows a previous chunk.
    end_of_stream: bool,
    /// The results of reading each changed header individually.
    changes: [Result<PendingHeaderResult, String>; READ.len()],
    /// The same headers read as a single map.
    headers: HeaderMap,
    /// Whether an overlay caller would replay any previously applied changes.
    replay_queues_empty: bool,
}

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
            ctx.extra_request_headers.push(("x-list".into(), "extra".to_owned()));
            return Ok(FilterAction::BodyDone);
        }
        Ok(FilterAction::Continue)
    }
}

/// Records [`READ`] and a bulk copy on every body pass.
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
        if ctx.request.method != http::Method::POST || !ctx.executed_filter_indices.is_empty() {
            return Ok(FilterAction::Continue);
        }
        let read = Observation {
            end_of_stream,
            changes: READ.map(|name| ctx.request_header_change(&HeaderName::from_static(name))),
            headers: ctx.request.headers.clone(),
            replay_queues_empty: ctx.prior_pre_read_mutations.is_empty()
                && ctx.pre_read_mutations.is_empty()
                && ctx.extra_request_headers.is_empty(),
        };
        self.0.lock().unwrap().push(read);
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
