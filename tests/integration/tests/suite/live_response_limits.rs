// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Verify live response limits at the downstream HTTP framing boundary.

use std::{
    io::{self, BufReader, Read as _, Write as _},
    net::TcpStream,
    sync::mpsc,
    thread::JoinHandle,
    time::Duration,
};

use bytes::Bytes;
use pingora_core::protocols::http::compression::Algorithm;
use praxis_core::config::Config;
use praxis_test_utils::{
    H1Completion, free_port, read_h1_response, read_http_request, simple_proxy_yaml, spawn_raw_http_backend,
    start_full_proxy, wait_for_tcp,
};

/// Bound synchronization and distinguish an actual abort from a stalled transfer.
const DEADLINE: Duration = Duration::from_secs(15);
/// Leave room to detect leaked bytes or a synthetic event after the expected prefix.
const OBSERVATION_LIMIT: u64 = 4096;

/// Two chunks to acknowledge, with an optional third chunk beyond the cap.
#[derive(Debug, Clone)]
struct LiveResponse {
    /// Upstream media type.
    media_type: &'static str,
    /// Whether the SSE payload is encoded as gzip members.
    gzip: bool,
    /// Chunks that must be delivered before the backend advances.
    prefix: [Bytes; 2],
    /// Extra data to send after the allowed prefix.
    overflow: Option<Bytes>,
    /// Maximum cumulative bytes of upstream content.
    limit: usize,
}

/// Exercise just below, exactly at and above the cap, then opaque and encoded overflow.
fn responses() -> [LiveResponse; 5] {
    let sse = [
        Bytes::from_static(b"data: first\n\n"),
        Bytes::from_static(b"data: second\n\n"),
        Bytes::from_static(b"d"), // The first byte of the next event.
    ];
    let opaque = [
        Bytes::from_static(b"\x00\xfe"),
        Bytes::from_static(b"\xff\x01"),
        Bytes::from_static(b"\x02"),
    ];
    let gzip = sse.each_ref().map(|chunk| {
        Algorithm::Gzip
            .compressor(1)
            .unwrap()
            .encode(chunk, true)
            .expect("encode one gzip member")
    });

    [
        response("text/event-stream", false, sse.clone(), 1, false),
        response("text/event-stream", false, sse.clone(), 0, false),
        response("text/event-stream", false, sse, 0, true),
        response("application/octet-stream", false, opaque, 0, true),
        response("text/event-stream", true, gzip, 0, true),
    ]
}

/// Use the two acknowledged chunks to derive the limit in upstream bytes.
fn response(
    media_type: &'static str,
    gzip: bool,
    [first, second, third]: [Bytes; 3],
    spare: usize,
    over: bool,
) -> LiveResponse {
    let limit = first.len() + second.len() + spare;
    LiveResponse {
        media_type,
        gzip,
        prefix: [first, second],
        overflow: over.then_some(third),
        limit,
    }
}

/// Start an unknown-length response that waits for receipt of each allowed chunk.
fn backend(case: LiveResponse) -> (u16, JoinHandle<()>, mpsc::Sender<()>) {
    let (advance, received) = mpsc::channel();
    let (port, task) = spawn_raw_http_backend(move |mut stream| {
        stream.set_read_timeout(Some(DEADLINE)).unwrap();
        stream.set_write_timeout(Some(DEADLINE)).unwrap();
        read_http_request(&mut stream);
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\n",
            case.media_type
        )
        .unwrap();
        if case.gzip {
            stream.write_all(b"Content-Encoding: gzip\r\n").unwrap();
        }
        stream.write_all(b"\r\n").unwrap();

        for chunk in &case.prefix {
            send_chunk(&mut stream, chunk);
            received
                .recv_timeout(DEADLINE)
                .expect("client must receive the chunk before upstream continues");
        }

        if let Some(chunk) = case.overflow {
            send_chunk(&mut stream, &chunk);
            assert_upstream_canceled(&mut stream);
        } else {
            stream.write_all(b"0\r\n\r\n").unwrap();
        }
    });
    (port, task, advance)
}

/// Write one chunk using HTTP/1.1 framing.
fn send_chunk(stream: &mut TcpStream, chunk: &[u8]) {
    let mut frame = format!("{:x}\r\n", chunk.len()).into_bytes();
    frame.extend_from_slice(chunk);
    frame.extend_from_slice(b"\r\n");
    stream.write_all(&frame).unwrap();
}

/// Overflow must close the upstream connection even when it has more body to send.
fn assert_upstream_canceled(stream: &mut TcpStream) {
    let result = stream.read(&mut [0_u8; 1]);
    assert!(
        matches!(&result, Ok(0))
            || result
                .as_ref()
                .is_err_and(|err| err.kind() == io::ErrorKind::ConnectionReset),
        "proxy must cancel the unfinished upstream response: {result:?}"
    );
}

/// Observe body bytes after HTTP framing is removed, preserving content encoding.
struct Delivery {
    /// Exactly the expected content up to the limit.
    expected: Vec<u8>,
    /// Body bytes observed downstream.
    received: usize,
    /// Client offsets at which the upstream can send its next chunk.
    boundaries: std::iter::Peekable<std::array::IntoIter<usize, 2>>,
    /// Release the upstream when it has delivered a complete expected prefix.
    advance: mpsc::Sender<()>,
}

impl Delivery {
    /// Collect and acknowledge the two prefixes without assuming transport read boundaries.
    fn new(case: &LiveResponse, advance: mpsc::Sender<()>) -> Self {
        let expected = case.prefix.concat();
        let boundaries = [case.prefix[0].len(), expected.len()].into_iter().peekable();
        Self {
            expected,
            received: 0,
            boundaries,
            advance,
        }
    }

    /// Acknowledge each allowed chunk only after all its bytes reached the client.
    fn record(&mut self, chunk: &[u8]) {
        let end = self.received + chunk.len();
        assert_eq!(
            self.expected.get(self.received..end),
            Some(chunk),
            "client received changed bytes or data beyond the admitted prefix"
        );
        self.received = end;
        while self.boundaries.next_if(|offset| self.received >= *offset).is_some() {
            self.advance.send(()).expect("upstream is waiting for this prefix");
        }
    }

    /// Require delivery of both complete chunks, even when the stream is aborted.
    fn assert_complete_prefix(&self) {
        assert_eq!(
            self.received,
            self.expected.len(),
            "all allowed bytes must reach the client"
        );
    }
}

/// Run a case through the real listener without an HTTP readiness request.
fn run_cases<Verify>(verify: Verify)
where
    Verify: Fn(&str, &LiveResponse, Delivery, JoinHandle<()>),
{
    for case in responses() {
        let (port, source, advance) = backend(case.clone());
        let yaml = format!(
            "body_limits:\n  max_response_bytes: {}\n{}",
            case.limit,
            simple_proxy_yaml(free_port(), port)
        );
        let config = Config::from_yaml(&yaml).unwrap();
        let proxy = start_full_proxy(&config);
        wait_for_tcp(proxy.addr());
        let delivery = Delivery::new(&case, advance);
        verify(proxy.addr(), &case, delivery, source);
    }
}

#[test]
fn http11_live_delivery_preserves_prefix_and_reports_overflow_as_incomplete() {
    run_cases(|addr, case, mut delivery, source| {
        let mut socket = TcpStream::connect(addr).unwrap();
        socket.set_read_timeout(Some(DEADLINE)).unwrap();
        socket.set_write_timeout(Some(DEADLINE)).unwrap();
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(socket);
        let observed = read_h1_response(&mut reader, false, OBSERVATION_LIMIT, |part| {
            delivery.record(part);
            Ok(())
        });
        assert_eq!(observed.status, Some(200), "{case:?}: {observed:?}");
        let header = |key| {
            observed
                .headers
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(
            header("transfer-encoding"),
            Some("chunked"),
            "the client needs explicit framing to detect an incomplete response: {observed:?}"
        );
        assert_eq!(header("content-type"), Some(case.media_type), "{case:?}: {observed:?}");
        assert_eq!(
            header("content-encoding"),
            case.gzip.then_some("gzip"),
            "{case:?}: {observed:?}"
        );
        delivery.assert_complete_prefix();
        if case.overflow.is_some() {
            assert_eq!(observed.completion, None, "{case:?}: {observed:?}");
            assert!(
                observed.abort.as_ref().is_some_and(|(kind, _)| matches!(
                    kind,
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                )),
                "{case:?}: expected a peer abort, got {observed:?}"
            );
        } else {
            assert_eq!(
                observed.completion,
                Some(H1Completion::Chunked),
                "{case:?}: {observed:?}"
            );
            assert_eq!(observed.abort, None, "{case:?}: {observed:?}");
        }
        source.join().expect("upstream observed the expected client outcome");
    });
}

#[test]
fn http2_live_delivery_preserves_prefix_and_resets_on_overflow() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    run_cases(|addr, case, mut delivery, source| {
        runtime.block_on(async {
            tokio::time::timeout(DEADLINE, async {
                let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
                let (mut client, mut connection) = h2::client::handshake(socket).await.unwrap();
                let mut ping = connection.ping_pong().expect("HTTP/2 ping handle");
                let driver = tokio::spawn(connection);
                let request = http::Request::get("/")
                    .header("host", "localhost")
                    .header("accept-encoding", "gzip")
                    .body(())
                    .unwrap();
                let (response, _) = client.send_request(request, true).unwrap();
                let response = response.await.expect("HTTP/2 response headers");
                assert_eq!(response.status(), http::StatusCode::OK, "{case:?}");
                assert_eq!(
                    response
                        .headers()
                        .get(http::header::CONTENT_TYPE)
                        .map(|value| value.to_str().unwrap()),
                    Some(case.media_type),
                    "{case:?}"
                );
                assert_eq!(
                    response
                        .headers()
                        .get(http::header::CONTENT_ENCODING)
                        .map(|value| value.to_str().unwrap()),
                    case.gzip.then_some("gzip"),
                    "{case:?}"
                );
                let end = read_h2_body(response.into_body(), &mut delivery).await;
                delivery.assert_complete_prefix();
                match end {
                    Ok(()) => assert!(case.overflow.is_none(), "overflow completed successfully: {case:?}"),
                    Err(err) => assert!(
                        case.overflow.is_some() && err.is_reset() && err.is_remote(),
                        "expected a peer stream reset on overflow: {case:?}: {err:?}"
                    ),
                }
                // Keep the HTTP/2 connection alive while the backend observes cancellation.
                tokio::task::spawn_blocking(move || {
                    source.join().expect("upstream observed the expected client outcome");
                })
                .await
                .unwrap();
                ping.ping(h2::Ping::opaque())
                    .await
                    .expect("HTTP/2 connection must stay open");
                driver.abort();
            })
            .await
            .expect("HTTP/2 response deadline");
        });
    });
}

/// Read to a clean `END_STREAM` or return the actual HTTP/2 termination error.
async fn read_h2_body(mut body: h2::RecvStream, delivery: &mut Delivery) -> Result<(), h2::Error> {
    while let Some(frame) = body.data().await {
        let bytes = frame?;
        delivery.record(&bytes);
        body.flow_control().release_capacity(bytes.len())?;
    }
    assert!(body.trailers().await?.is_none(), "unexpected trailers");
    assert!(body.is_end_stream(), "response must reach END_STREAM");
    Ok(())
}
