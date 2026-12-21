// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests that a response body filter gets exactly one end-of-stream call,
//! including when the upstream ends the response at its head.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use bytes::Bytes;
use praxis_core::config::Config;
use praxis_filter::{
    BodyAccess, BodyRequirement, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter,
    HttpFilterContext,
};
use praxis_test_utils::{Backend, bind_unique_port, free_port, http_get, start_full_proxy_with_registry, wait_for_tcp};

/// How long a backend serves before it stops, so a proxy that never connects
/// cannot hang a test.
const BACKEND_DEADLINE: Duration = Duration::from_secs(10);

// -----------------------------------------------------------------------------
// Test Filter
// -----------------------------------------------------------------------------

/// One `on_response_body` call: the chunk it saw and its `end_of_stream`.
type BodyCall = (Vec<u8>, bool);

/// Records every response body call.
struct RecordBodyCalls(mpsc::Sender<Vec<BodyCall>>);

#[async_trait::async_trait]
impl HttpFilter for RecordBodyCalls {
    fn name(&self) -> &'static str {
        "test_record_body_calls"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.insert_filter_state(Vec::<BodyCall>::new());
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        let chunk = body.as_deref().unwrap_or_default().to_vec();
        ctx.get_filter_state_mut::<Vec<BodyCall>>()
            .expect("request recorder")
            .push((chunk, end_of_stream));
        Ok(FilterAction::Continue)
    }

    fn observes_request_completion(&self) -> bool {
        true
    }

    fn on_request_complete(&self, ctx: &mut HttpFilterContext<'_>, _status: u16) {
        let calls = ctx.remove_filter_state::<Vec<BodyCall>>().expect("request recorder");
        self.0.send(calls).expect("report completed request");
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// How the HTTP/2 backend ends a response.
#[derive(Clone, Copy, Debug)]
enum Ending {
    /// HEADERS with `END_STREAM` and no `Content-Length`.
    Head,
    /// Event stream ending in the HEADERS frame without a length field.
    #[cfg(feature = "policy-builtins")]
    EventStream,
    /// HEADERS without `Content-Length`, then DATA with `END_STREAM`.
    Data,
}

/// Serve an empty event stream whose EOF is visible only through HTTP/2 framing.
#[cfg(feature = "policy-builtins")]
pub(super) fn empty_event_stream_backend() -> u16 {
    start_h2_backend(vec![(200, Ending::EventStream)])
}

/// Serve prior-knowledge HTTP/2 requests with real frames, answering each
/// with the next scripted `(status, ending)`, until [`BACKEND_DEADLINE`].
fn start_h2_backend(script: Vec<(u16, Ending)>) -> u16 {
    let (listener, port) = bind_unique_port();
    listener.set_nonblocking(true).expect("nonblocking backend");
    let script = Arc::new(Mutex::new(VecDeque::from(script)));
    drop(std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("backend runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
            let _deadline = tokio::time::timeout(BACKEND_DEADLINE, serve(listener, script)).await;
        });
    }));
    port
}

/// Accept connections and answer their streams from `script`.
async fn serve(listener: tokio::net::TcpListener, script: Arc<Mutex<VecDeque<(u16, Ending)>>>) {
    while let Ok((socket, _)) = listener.accept().await {
        let script = Arc::clone(&script);
        drop(tokio::spawn(async move {
            let Ok(mut connection) = h2::server::handshake(socket).await else {
                return;
            };
            while let Some(Ok((_request, mut respond))) = connection.accept().await {
                let Some((status, ending)) = script.lock().expect("script lock").pop_front() else {
                    return;
                };
                let head = http::Response::builder()
                    .status(status)
                    .body(())
                    .expect("response head");
                match ending {
                    Ending::Head => drop(respond.send_response(head, true)),
                    #[cfg(feature = "policy-builtins")]
                    Ending::EventStream => {
                        let mut head = head;
                        head.headers_mut().insert(
                            http::header::CONTENT_TYPE,
                            http::HeaderValue::from_static("text/event-stream"),
                        );
                        drop(respond.send_response(head, true));
                    },
                    Ending::Data => {
                        if let Ok(mut stream) = respond.send_response(head, false) {
                            drop(stream.send_data(Bytes::from_static(b"body"), true));
                        }
                    },
                }
            }
        }));
    }
}

/// Proxy config with the recorder ahead of a load balancer at `version`,
/// retrying once on a `503`.
fn config(proxy_port: u16, backend_port: u16, version: &str) -> Config {
    Config::from_yaml(&format!(
        r#"
listeners:
  - name: web
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
insecure_options:
  allow_private_endpoints: true
filter_chains:
  - name: main
    filters:
      - filter: test_record_body_calls
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{backend_port}"
            http:
              version: {version}
            retry_policy:
              max_retries: 1
              retriable_status_codes: [503]
"#
    ))
    .expect("config should parse")
}

/// Send one request through a proxy with the recorder and return the
/// status, body, and the body calls the recorder saw.
fn observe(backend_port: u16, version: &str) -> (u16, String, Vec<BodyCall>) {
    let (recorder, completed) = mpsc::channel();
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "test_record_body_calls",
            FilterFactory::Http(Arc::new(move |_| Ok(Box::new(RecordBodyCalls(recorder.clone()))))),
        )
        .expect("register recorder");
    let proxy_port = free_port();
    let proxy = start_full_proxy_with_registry(&config(proxy_port, backend_port, version), &registry);
    wait_for_tcp(proxy.addr());
    let (status, body) = http_get(proxy.addr(), "/", None);
    // The client can finish a zero-length response before the relay processes EOF.
    let calls = completed.recv_timeout(BACKEND_DEADLINE).expect("request completion");
    (status, body, calls)
}

/// Assert exactly one end-of-stream call, made last, and return the bytes
/// the filter saw across all calls.
fn single_end_of_stream(calls: &[BodyCall]) -> Vec<u8> {
    let ends = calls.iter().filter(|(_, end)| *end).count();
    assert_eq!(ends, 1, "exactly one end-of-stream call: {calls:?}");
    assert!(
        calls.last().is_some_and(|(_, end)| *end),
        "the end-of-stream call comes last: {calls:?}"
    );
    calls.iter().flat_map(|(chunk, _)| chunk.iter().copied()).collect()
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn h2_response_ending_at_its_head_gets_one_end_of_stream_call() {
    let port = start_h2_backend(vec![(200, Ending::Head)]);
    let (status, body, calls) = observe(port, "h2");

    assert_eq!(status, 200, "the response should pass through");
    assert_eq!(body, "", "the response has no body");
    assert!(single_end_of_stream(&calls).is_empty(), "no body bytes: {calls:?}");
}

#[test]
fn h2_response_with_data_ends_once_after_its_data() {
    let port = start_h2_backend(vec![(200, Ending::Data)]);
    let (status, body, calls) = observe(port, "h2");

    assert_eq!(status, 200, "the response should pass through");
    assert_eq!(body, "body", "the DATA frame should reach the client");
    assert_eq!(
        single_end_of_stream(&calls),
        b"body",
        "the filter sees the body: {calls:?}"
    );
}

#[test]
fn h1_response_with_zero_length_gets_one_end_of_stream_call() {
    let backend = Backend::fixed("").start_with_shutdown();
    let (status, body, calls) = observe(backend.port(), "h1");

    assert_eq!(status, 200, "the response should pass through");
    assert_eq!(body, "", "the response has no body");
    assert!(single_end_of_stream(&calls).is_empty(), "no body bytes: {calls:?}");
}

#[test]
fn response_that_cannot_carry_a_body_gets_no_body_call() {
    let port = start_h2_backend(vec![(204, Ending::Head)]);
    let (status, _body, calls) = observe(port, "h2");

    assert_eq!(status, 204, "the response should pass through");
    assert!(calls.is_empty(), "a 204 gets no body call: {calls:?}");
}

#[test]
fn retried_response_ending_at_its_head_does_not_end_the_next_attempt() {
    let port = start_h2_backend(vec![(503, Ending::Head), (200, Ending::Data)]);
    let (status, body, calls) = observe(port, "h2");

    assert_eq!(status, 200, "the retry should succeed");
    assert_eq!(body, "body", "the retried body should reach the client");
    assert_eq!(
        single_end_of_stream(&calls),
        b"body",
        "only the delivered attempt ends: {calls:?}"
    );
}
