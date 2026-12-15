// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests that a client leaving cancels a response body hook while it waits,
//! and that request state set before the wait still reaches completion
//! observers.
//!
//! The hook parks far longer than any assertion waits and reports whether
//! it was dropped or resumed, so a missing cancellation fails instead of
//! hanging.
//!
//! The hyper listener allows HTTP/1.1 half-close, so it cannot tell a client
//! that closed from one that only finished sending; the HTTP/1.1 case runs on
//! Pingora only.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use praxis_core::config::Config;
use praxis_filter::{
    BodyAccess, BodyRequirement, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter,
    HttpFilterContext, StreamingResponseBody, StreamingTerminalResponse, TerminalResponse,
};
use praxis_test_utils::{ProxyGuard, free_port, start_proxy_with_registry};
use tokio::sync::{Notify, mpsc};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// How long a parked hook waits before resuming on its own.
const PARK: Duration = Duration::from_secs(20);

/// Bound on each wait for something the proxy should do promptly.
const PROMPT: Duration = Duration::from_secs(5);

/// The bytes every response carries before the hook parks.
const EARLY: &[u8] = b"early";

/// The chunk a gated upstream sends once released, after the response head
/// is committed.
const LATE: &[u8] = b"late";

/// The only path the filter parks on and the upstream gates; the harness's
/// readiness probe uses another.
const PARK_PATH: &str = "/park";

// -----------------------------------------------------------------------------
// Test Filters
// -----------------------------------------------------------------------------

/// What the parking filter reports.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    /// The hook started waiting.
    Parked,

    /// The hook was dropped while waiting.
    Dropped,

    /// The hook waited out [`PARK`]; nothing cancelled it.
    Resumed,

    /// The request completed with this state.
    Completed {
        /// Whether the request extension set before the wait survived.
        marked: bool,

        /// The filter metadata set before the wait.
        metadata: Option<String>,
    },
}

/// Request extension the filter sets before parking.
struct Marked;

/// Where the parking filter's response body hook waits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Park {
    /// On the [`LATE`] chunk.
    LateChunk,

    /// At end of stream.
    EndOfStream,

    /// At end of stream, failing after its own timeout instead of parking.
    FailAtEndOfStream,
}

/// Parks its response body hook and reports what ended the wait.
struct ParkingFilter {
    /// Where the hook parks.
    park: Park,

    /// Where events go.
    events: mpsc::UnboundedSender<Event>,
}

#[async_trait::async_trait]
impl HttpFilter for ParkingFilter {
    fn name(&self) -> &'static str {
        "parking"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if ctx.request.uri.path() == PARK_PATH {
            ctx.extensions.insert(Marked);
            ctx.filter_metadata.insert("test.cancel", "kept")?;
        }
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        let parks = ctx.request.uri.path() == PARK_PATH
            && match self.park {
                Park::LateChunk => body.as_deref() == Some(LATE),
                Park::EndOfStream | Park::FailAtEndOfStream => end_of_stream,
            };
        if !parks {
            return Ok(FilterAction::Continue);
        }
        if self.park == Park::FailAtEndOfStream {
            tokio::time::timeout(Duration::from_millis(20), std::future::pending::<()>()).await?;
        }
        let mut guard = ParkGuard {
            events: self.events.clone(),
            resumed: false,
        };
        drop(self.events.send(Event::Parked));
        tokio::time::sleep(PARK).await;
        guard.resumed = true;
        Ok(FilterAction::Continue)
    }

    fn observes_request_completion(&self) -> bool {
        true
    }

    fn on_request_complete(&self, ctx: &mut HttpFilterContext<'_>, _status: u16) {
        if ctx.request.uri.path() != PARK_PATH {
            return;
        }
        drop(self.events.send(Event::Completed {
            marked: ctx.extensions.get::<Marked>().is_some(),
            metadata: ctx.filter_metadata.get("test.cancel").map(str::to_owned),
        }));
    }
}

/// Reports, when the parked hook goes away, whether it resumed or was dropped.
struct ParkGuard {
    /// Where the report goes.
    events: mpsc::UnboundedSender<Event>,

    /// Whether the wait ran to its end.
    resumed: bool,
}

impl Drop for ParkGuard {
    fn drop(&mut self) {
        let event = if self.resumed { Event::Resumed } else { Event::Dropped };
        drop(self.events.send(event));
    }
}

/// Answers the request itself with [`EARLY`] as its body.
struct TerminalSource {
    /// Whether the body streams from a source rather than being buffered.
    streaming: bool,
}

#[async_trait::async_trait]
impl HttpFilter for TerminalSource {
    fn name(&self) -> &'static str {
        "terminal_source"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if self.streaming {
            let source = EarlyBody { sent: false };
            return Ok(FilterAction::StreamingTerminalResponse(Box::new(
                StreamingTerminalResponse::new(200, Box::new(source)),
            )));
        }
        let mut response = TerminalResponse::new(200);
        response.body = Some(Bytes::from_static(EARLY));
        Ok(FilterAction::TerminalResponse(Box::new(response)))
    }
}

/// A streaming body of one [`EARLY`] chunk.
struct EarlyBody {
    /// Whether the chunk was pulled.
    sent: bool,
}

#[async_trait::async_trait]
impl StreamingResponseBody for EarlyBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, FilterError> {
        let first = !std::mem::replace(&mut self.sent, true);
        Ok(first.then(|| Bytes::from_static(EARLY)))
    }

    async fn suppress(&mut self) -> Result<(), FilterError> {
        Ok(())
    }

    async fn cancel(&mut self) {}
}

// -----------------------------------------------------------------------------
// Scenarios
// -----------------------------------------------------------------------------

/// How the upstream answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Upstream {
    /// [`EARLY`], then [`LATE`] and the end of the body once released.
    Gated,

    /// A head that ends the stream.
    HeadOnly,

    /// [`EARLY`], then trailers.
    Trailers,

    /// [`EARLY`] as the whole body, for requests that do not park.
    Plain,

    /// Nothing: a filter answers the request.
    None {
        /// Whether that answer streams.
        streaming: bool,
    },
}

/// One cancellation scenario.
#[derive(Clone, Copy)]
struct Scenario {
    /// How the upstream answers.
    upstream: Upstream,

    /// Where the hook parks.
    park: Park,

    /// Whether the client receives [`EARLY`] before the hook parks.
    early: bool,

    /// Whether the client keeps its request body open.
    upload_open: bool,
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn h2_reset_cancels_an_end_of_stream_hook_after_earlier_bytes_arrive() {
    assert_h2_reset_cancels(Scenario {
        upstream: Upstream::Gated,
        park: Park::EndOfStream,
        early: true,
        upload_open: false,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_reset_cancels_a_mid_stream_hook() {
    assert_h2_reset_cancels(Scenario {
        upstream: Upstream::Gated,
        park: Park::LateChunk,
        early: true,
        upload_open: false,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_reset_cancels_a_mid_stream_hook_while_the_upload_is_open() {
    assert_h2_reset_cancels(Scenario {
        upstream: Upstream::Gated,
        park: Park::LateChunk,
        early: true,
        upload_open: true,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_reset_cancels_the_end_of_stream_hook_of_a_head_only_response() {
    assert_h2_reset_cancels(Scenario {
        upstream: Upstream::HeadOnly,
        park: Park::EndOfStream,
        early: false,
        upload_open: false,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_reset_cancels_the_synthetic_end_of_stream_before_trailers() {
    assert_h2_reset_cancels(Scenario {
        upstream: Upstream::Trailers,
        park: Park::EndOfStream,
        early: false,
        upload_open: false,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_reset_cancels_the_end_of_stream_hook_of_a_streaming_terminal_response() {
    assert_h2_reset_cancels(Scenario {
        upstream: Upstream::None { streaming: true },
        park: Park::EndOfStream,
        early: true,
        upload_open: false,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_reset_cancels_the_end_of_stream_hook_of_a_buffered_terminal_response() {
    assert_h2_reset_cancels(Scenario {
        upstream: Upstream::None { streaming: false },
        park: Park::EndOfStream,
        early: false,
        upload_open: false,
    })
    .await;
}

#[cfg(feature = "pingora")]
#[tokio::test(flavor = "multi_thread")]
async fn http1_disconnect_cancels_an_end_of_stream_hook() {
    use tokio::io::AsyncWriteExt as _;

    let release = Arc::new(Notify::new());
    let backend_port = start_h2_backend(Upstream::Gated, Arc::clone(&release)).await;
    let (proxy, mut events) = start_proxy(Park::EndOfStream, "closed", Upstream::Gated, backend_port);
    let mut client = tokio::net::TcpStream::connect(proxy.addr()).await.unwrap();
    client
        .write_all(b"GET /park HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();

    let received = tokio::time::timeout(PROMPT, read_until_early(&mut client)).await;
    assert!(
        received.is_ok_and(|seen| seen),
        "the client receives the earlier chunk before the end-of-stream hook runs"
    );
    release.notify_one();
    assert_eq!(
        next_event(&mut events).await,
        Event::Parked,
        "the hook parks at end of stream"
    );
    drop(client);

    assert_cancelled_with_state(&mut events).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn async_hook_failure_under_failure_mode_open_delivers_the_response() {
    let (status, body, ended) = run_failing_hook("open").await;

    assert_eq!(status, 200, "the response passes through");
    assert_eq!(body, [EARLY, LATE].concat(), "the client receives the whole body");
    assert!(ended.is_ok(), "an open failure does not abort the response: {ended:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn async_hook_failure_under_failure_mode_closed_aborts_the_committed_response() {
    let (status, body, ended) = run_failing_hook("closed").await;

    assert_eq!(status, 200, "the status was committed before the failure");
    assert!(
        body.starts_with(EARLY),
        "bytes before the failure were already delivered"
    );
    assert!(
        ended.is_err(),
        "a closed failure aborts the stream instead of ending it cleanly"
    );
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Run `scenario` over HTTP/2, reset the stream once the hook parks, and
/// check that the hook was dropped and request state reached completion.
async fn assert_h2_reset_cancels(scenario: Scenario) {
    let release = Arc::new(Notify::new());
    let backend_port = start_h2_backend(scenario.upstream, Arc::clone(&release)).await;
    let (proxy, mut events) = start_proxy(scenario.park, "closed", scenario.upstream, backend_port);
    let mut client = h2_client(proxy.addr()).await;
    let request = http::Request::post(PARK_PATH)
        .header("host", "localhost")
        .body(())
        .unwrap();
    let (response, mut upload) = client.send_request(request, !scenario.upload_open).unwrap();
    if scenario.upload_open {
        upload.send_data(Bytes::from_static(b"upload"), false).unwrap();
    }

    if scenario.early {
        let response = tokio::time::timeout(PROMPT, response).await.unwrap().unwrap();
        let mut body = response.into_body();
        let chunk = tokio::time::timeout(PROMPT, body.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(chunk, EARLY, "earlier bytes reach the client while the hook is pending");
        release.notify_one();
    }
    assert_eq!(next_event(&mut events).await, Event::Parked, "the hook parks");
    upload.send_reset(h2::Reason::CANCEL);

    assert_cancelled_with_state(&mut events).await;
}

/// Check that the parked hook was dropped, not resumed, and that state set
/// before it parked reached the completion observer.
async fn assert_cancelled_with_state(events: &mut mpsc::UnboundedReceiver<Event>) {
    assert_eq!(
        next_event(events).await,
        Event::Dropped,
        "the client leaving drops the waiting hook"
    );
    assert_eq!(
        next_event(events).await,
        Event::Completed {
            marked: true,
            metadata: Some("kept".to_owned()),
        },
        "state set before the hook parked reaches completion observers"
    );
}

/// Proxy a gated upstream through a hook that fails at end of stream, and
/// return the status, the bytes received, and how the body ended.
async fn run_failing_hook(failure_mode: &str) -> (u16, Vec<u8>, Result<(), h2::Error>) {
    let release = Arc::new(Notify::new());
    let backend_port = start_h2_backend(Upstream::Gated, Arc::clone(&release)).await;
    let (proxy, _events) = start_proxy(Park::FailAtEndOfStream, failure_mode, Upstream::Gated, backend_port);
    let mut client = h2_client(proxy.addr()).await;
    let request = http::Request::get(PARK_PATH)
        .header("host", "localhost")
        .body(())
        .unwrap();
    let (response, _upload) = client.send_request(request, true).unwrap();
    let response = tokio::time::timeout(PROMPT, response).await.unwrap().unwrap();
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut received = tokio::time::timeout(PROMPT, body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .to_vec();
    release.notify_one();
    let ended = tokio::time::timeout(PROMPT, async {
        while let Some(chunk) = body.data().await {
            let chunk = chunk?;
            received.extend_from_slice(&chunk);
            drop(body.flow_control().release_capacity(chunk.len()));
        }
        Ok(())
    })
    .await
    .unwrap();
    (status, received, ended)
}

/// The next event, within [`PROMPT`].
async fn next_event(events: &mut mpsc::UnboundedReceiver<Event>) -> Event {
    tokio::time::timeout(PROMPT, events.recv())
        .await
        .expect("the proxy reports the next event promptly")
        .expect("the filter keeps its event sender")
}

/// Read an HTTP/1.1 response until [`EARLY`] shows up; `false` at EOF.
#[cfg(feature = "pingora")]
async fn read_until_early(client: &mut tokio::net::TcpStream) -> bool {
    use tokio::io::AsyncReadExt as _;

    let mut seen = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = client.read(&mut buffer).await.unwrap_or(0);
        let Some(bytes) = buffer.get(..read).filter(|bytes| !bytes.is_empty()) else {
            return false;
        };
        seen.extend_from_slice(bytes);
        if seen.windows(EARLY.len()).any(|window| window == EARLY) {
            return true;
        }
    }
}

/// Open an HTTP/2 connection, driving it on a background task.
async fn h2_client(addr: &str) -> h2::client::SendRequest<Bytes> {
    let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (client, connection) = h2::client::handshake(socket).await.unwrap();
    drop(tokio::spawn(async move { drop(connection.await) }));
    client.ready().await.unwrap()
}

/// Start the proxy with the parking filter, and a terminal source when
/// `upstream` is [`Upstream::None`].
fn start_proxy(
    park: Park,
    failure_mode: &str,
    upstream: Upstream,
    backend_port: u16,
) -> (ProxyGuard, mpsc::UnboundedReceiver<Event>) {
    let (sender, events) = mpsc::unbounded_channel();
    let mut registry = FilterRegistry::with_builtins();
    let factory = move |_: &_| -> Result<Box<dyn HttpFilter>, _> {
        Ok(Box::new(ParkingFilter {
            park,
            events: sender.clone(),
        }))
    };
    registry
        .register("parking", FilterFactory::Http(Arc::new(factory)))
        .unwrap();
    let terminal = match upstream {
        Upstream::None { streaming } => {
            registry
                .register(
                    "terminal_source",
                    FilterFactory::Http(Arc::new(move |_| Ok(Box::new(TerminalSource { streaming })))),
                )
                .unwrap();
            "      - filter: terminal_source\n"
        },
        Upstream::Gated | Upstream::HeadOnly | Upstream::Trailers | Upstream::Plain => "",
    };
    let yaml = proxy_yaml(free_port(), backend_port, failure_mode, terminal);
    let config = Config::from_yaml(&yaml).expect("config should parse");
    (start_proxy_with_registry(&config, &registry), events)
}

/// A chain of the parking filter, `terminal`, and an HTTP/2 upstream.
fn proxy_yaml(proxy_port: u16, backend_port: u16, failure_mode: &str, terminal: &str) -> String {
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: parking
        failure_mode: {failure_mode}
{terminal}      - filter: router
        routes:
          - path_prefix: "/"
            cluster: "backend"
      - filter: load_balancer
        clusters:
          - name: "backend"
            endpoints:
              - "127.0.0.1:{backend_port}"
            http:
              version: h2
insecure_options:
  allow_private_endpoints: true
"#
    )
}

/// Start an HTTP/2 upstream that answers every request as `upstream` says.
async fn start_h2_backend(upstream: Upstream, release: Arc<Notify>) -> u16 {
    let port = free_port();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    drop(tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            drop(tokio::spawn(serve_h2(socket, upstream, Arc::clone(&release))));
        }
    }));
    port
}

/// Serve one HTTP/2 connection.
async fn serve_h2(socket: tokio::net::TcpStream, upstream: Upstream, release: Arc<Notify>) {
    let Ok(mut connection) = h2::server::handshake(socket).await else {
        return;
    };
    while let Some(Ok((request, respond))) = connection.accept().await {
        let upstream = if request.uri().path() == PARK_PATH {
            upstream
        } else {
            Upstream::Plain
        };
        drop(tokio::spawn(respond_h2(respond, upstream, Arc::clone(&release))));
    }
}

/// Answer one request as `upstream` says.
async fn respond_h2(mut respond: h2::server::SendResponse<Bytes>, upstream: Upstream, release: Arc<Notify>) {
    let head = http::Response::builder().status(200).body(()).unwrap();
    if upstream == Upstream::HeadOnly {
        drop(respond.send_response(head, true));
        return;
    }
    let Ok(mut send) = respond.send_response(head, false) else {
        return;
    };
    drop(send.send_data(Bytes::from_static(EARLY), upstream == Upstream::Plain));
    if upstream == Upstream::Plain {
        return;
    }
    if upstream == Upstream::Trailers {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-checksum", http::HeaderValue::from_static("1"));
        drop(send.send_trailers(trailers));
        return;
    }
    drop(tokio::time::timeout(PARK, release.notified()).await);
    drop(send.send_data(Bytes::from_static(LATE), false));
    drop(send.send_data(Bytes::new(), true));
}
