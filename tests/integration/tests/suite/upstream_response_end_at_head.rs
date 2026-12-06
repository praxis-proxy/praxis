// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for the marker that an upstream ended its response at the head.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use praxis_core::config::Config;
use praxis_filter::{
    FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext,
    UpstreamResponseEndedAtHead,
};
use praxis_test_utils::{Backend, free_port, http_get, start_full_proxy_with_registry, wait_for_tcp};

// -----------------------------------------------------------------------------
// Test Filter
// -----------------------------------------------------------------------------

/// Records, for each response head, whether the upstream ended there.
struct RecordEndAtHead(Arc<Mutex<Vec<bool>>>);

#[async_trait::async_trait]
impl HttpFilter for RecordEndAtHead {
    fn name(&self) -> &'static str {
        "test_record_end_at_head"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let ended = ctx.extensions.get::<UpstreamResponseEndedAtHead>().is_some();
        self.0.lock().expect("record lock").push(ended);
        Ok(FilterAction::Continue)
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// How the HTTP/2 backend ends its `200` response.
#[derive(Clone, Copy, Debug)]
enum Ending {
    /// HEADERS with `END_STREAM` and no `Content-Length`.
    Head,
    /// HEADERS without `Content-Length`, then DATA with `END_STREAM`.
    Data,
}

/// Serve one prior-knowledge HTTP/2 request with real frames.
fn start_h2_backend(ending: Ending) -> (u16, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind HTTP/2 backend");
    let port = listener.local_addr().expect("backend address").port();
    listener.set_nonblocking(true).expect("nonblocking backend");
    let worker = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("backend runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
            let (socket, _) = listener.accept().await.expect("accept proxy");
            let mut connection = h2::server::handshake(socket).await.expect("HTTP/2 handshake");
            let (_request, mut respond) = connection.accept().await.expect("a request").expect("a valid request");
            let response = http::Response::builder().status(200).body(()).expect("response head");
            match ending {
                Ending::Head => {
                    respond
                        .send_response(response, true)
                        .expect("send head with END_STREAM");
                },
                Ending::Data => {
                    let mut stream = respond.send_response(response, false).expect("send head");
                    stream
                        .send_data(Bytes::from_static(b"body"), true)
                        .expect("send DATA with END_STREAM");
                },
            }
            while connection.accept().await.is_some() {}
        });
    });
    (port, worker)
}

/// Proxy config with the recorder ahead of a load balancer at `version`.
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
      - filter: test_record_end_at_head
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
"#
    ))
    .expect("config should parse")
}

/// Send one request through a proxy with the recorder and return the
/// status, body, and what the recorder saw.
fn observe(backend_port: u16, version: &str) -> (u16, String, Vec<bool>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&seen);
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "test_record_end_at_head",
            FilterFactory::Http(Arc::new(move |_| Ok(Box::new(RecordEndAtHead(Arc::clone(&recorder)))))),
        )
        .expect("register recorder");
    let proxy_port = free_port();
    let proxy = start_full_proxy_with_registry(&config(proxy_port, backend_port, version), &registry);
    wait_for_tcp(proxy.addr());
    let (status, body) = http_get(proxy.addr(), "/", None);
    let seen = seen.lock().expect("record lock").clone();
    (status, body, seen)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn h2_head_with_end_stream_marks_the_response_ended_at_head() {
    let (port, worker) = start_h2_backend(Ending::Head);
    let (status, body, seen) = observe(port, "h2");
    worker.join().expect("backend thread");

    assert_eq!(status, 200, "the response should pass through");
    assert_eq!(body, "", "the response has no body");
    assert_eq!(seen, [true], "the final head ended the upstream stream");
}

#[test]
fn h2_head_followed_by_data_is_not_marked_ended_at_head() {
    let (port, worker) = start_h2_backend(Ending::Data);
    let (_status, body, seen) = observe(port, "h2");
    worker.join().expect("backend thread");

    assert_eq!(body, "body", "the DATA frame should reach the client");
    assert_eq!(seen, [false], "a head without END_STREAM leaves the body to follow");
}

#[test]
fn h1_response_with_a_body_is_not_marked_ended_at_head() {
    let backend = Backend::fixed("body").start_with_shutdown();
    let (_status, body, seen) = observe(backend.port(), "h1");

    assert_eq!(body, "body", "the body should reach the client");
    assert_eq!(
        seen,
        [false],
        "an HTTP/1.1 response with a body does not end at its head"
    );
}
