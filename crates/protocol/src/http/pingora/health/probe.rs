// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Health check probe functions for HTTP, HTTP/2, and TCP endpoints.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
};
use tracing::trace;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// HTTP/2 connection preface ([RFC 9113 Section 3.4]).
///
/// [RFC 9113 Section 3.4]: https://datatracker.ietf.org/doc/html/rfc9113#section-3.4
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Empty SETTINGS frame: length=0, type=0x04, flags=0, stream=0.
const H2_SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

/// SETTINGS ACK frame: length=0, type=0x04, flags=0x01 (ACK), stream=0.
const H2_SETTINGS_ACK: &[u8] = &[0, 0, 0, 4, 1, 0, 0, 0, 0];

/// GOAWAY frame: `length=8`, `type=0x07`, `flags=0`, `stream=0`,
/// `last_stream_id=0`, `error_code=0` (`NO_ERROR`).
const H2_GOAWAY: &[u8] = &[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// H2 frame type for SETTINGS frames.
const H2_FRAME_TYPE_SETTINGS: u8 = 0x04;

/// Minimum H2 frame header size (9 bytes).
const H2_FRAME_HEADER_LEN: usize = 9;

/// Maximum frame payload before either endpoint has changed the default.
const H2_INITIAL_MAX_FRAME: usize = 16_384; // 16 KiB

/// How long a healthy HTTP/2 probe waits for the server to close after GOAWAY.
///
/// Long enough for a same-datacenter peer to drain and FIN (so our close is
/// a FIN, not a RST on unread bytes), short enough that a peer that never
/// closes cannot delay the next probe tick.
const H2_CLOSE_GRACE: Duration = Duration::from_millis(100);

// -----------------------------------------------------------------------------
// TCP Probe
// -----------------------------------------------------------------------------

/// Probe an endpoint by attempting a TCP connection.
///
/// Returns `true` if the connection succeeds within the timeout.
/// The connection is immediately closed on success.
///
/// ```ignore
/// # async fn example() {
/// use std::time::Duration;
///
/// use praxis_protocol::http::pingora::health::probe::tcp_probe;
///
/// let healthy = tcp_probe("127.0.0.1:5432", Duration::from_secs(2)).await;
/// assert!(healthy);
/// # }
/// ```
pub async fn tcp_probe(addr: &str, timeout: Duration) -> bool {
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => {
            trace!(addr, "tcp health check succeeded");
            true
        },
        Ok(Err(e)) => {
            trace!(addr, error = %e, "tcp health check connect failed");
            false
        },
        Err(_) => {
            trace!(addr, "tcp health check timed out");
            false
        },
    }
}

// -----------------------------------------------------------------------------
// HTTP Probe
// -----------------------------------------------------------------------------

/// Probe an endpoint with a raw HTTP/1.1 GET request.
///
/// ```ignore
/// # async fn example() {
/// use std::time::Duration;
///
/// use praxis_protocol::http::pingora::health::probe::http_probe;
///
/// let healthy = http_probe("127.0.0.1:8080", "/healthz", 200, Duration::from_secs(2)).await;
/// assert!(healthy);
/// # }
/// ```
pub async fn http_probe(addr: &str, path: &str, expected_status: u16, timeout: Duration) -> bool {
    http_probe_with_request(addr, &build_http_probe_request(path), expected_status, timeout).await
}

/// Build the raw HTTP request line for probing `path`.
///
/// The request is constant per configured path; the health runner
/// builds it once per task instead of once per probe.
pub(crate) fn build_http_probe_request(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: health-check\r\nConnection: close\r\n\r\n")
}

/// [`http_probe`] over pre-built request bytes.
pub(crate) async fn http_probe_with_request(
    addr: &str,
    request: &str,
    expected_status: u16,
    timeout: Duration,
) -> bool {
    let result = tokio::time::timeout(timeout, http_probe_inner(addr, request, expected_status)).await;
    if let Ok(ok) = result {
        ok
    } else {
        trace!(addr, "health check timed out");
        false
    }
}

/// Extract the HTTP status code from a response status line.
///
/// ```ignore
/// use praxis_protocol::http::pingora::health::probe::parse_status_code;
///
/// assert_eq!(parse_status_code("HTTP/1.1 200 OK\r\n"), Some(200));
/// assert_eq!(
///     parse_status_code("HTTP/1.1 503 Service Unavailable\r\n"),
///     Some(503)
/// );
/// assert_eq!(parse_status_code("garbage"), None);
/// assert_eq!(parse_status_code("SMTP 200 ready\r\n"), None);
/// assert_eq!(parse_status_code("HTTP/nope 200 ready\r\n"), None);
/// assert_eq!(parse_status_code("HTTP/1.1 0200 weird\r\n"), None);
/// ```
pub(crate) fn parse_status_code(response: &str) -> Option<u16> {
    let mut parts = response.lines().next()?.splitn(3, ' ');
    // Only a well-formed HTTP status line counts (RFC 9112 §4): the version
    // must be `HTTP/` DIGIT `.` DIGIT and the status exactly three digits.
    // Any other greeting whose second token happens to carry the expected
    // number must not.
    parts.next().filter(|version| is_http_version(version))?;
    parts
        .next()
        .filter(|status| status.len() == 3 && status.bytes().all(|byte| byte.is_ascii_digit()))?
        .parse()
        .ok()
}

/// `HTTP-version = HTTP-name "/" DIGIT "." DIGIT` (RFC 9112 §2.3).
fn is_http_version(version: &str) -> bool {
    matches!(
        version.strip_prefix("HTTP/").map(str::as_bytes),
        Some([major, b'.', minor]) if major.is_ascii_digit() && minor.is_ascii_digit()
    )
}

// -----------------------------------------------------------------------------
// HTTP/2 Probe
// -----------------------------------------------------------------------------

/// Probe an endpoint with an HTTP/2 connection preface and SETTINGS exchange.
///
/// Sends the h2c connection preface followed by an empty SETTINGS frame,
/// then verifies the server responds with a SETTINGS frame. This confirms
/// the HTTP/2 code path is functional without sending any application data.
///
/// A clean GOAWAY is sent after the handshake to close the connection
/// gracefully.
///
/// ```ignore
/// # async fn example() {
/// use std::time::Duration;
///
/// use praxis_protocol::http::pingora::health::probe::h2_probe;
///
/// let healthy = h2_probe("127.0.0.1:8080", Duration::from_secs(2)).await;
/// assert!(healthy);
/// # }
/// ```
pub async fn h2_probe(addr: &str, timeout: Duration) -> bool {
    let result = tokio::time::timeout(timeout, h2_probe_inner(addr)).await;
    if let Ok(ok) = result {
        ok
    } else {
        trace!(addr, "h2 health check timed out");
        false
    }
}

/// Check whether a buffer starts with an H2 SETTINGS frame.
///
/// ```ignore
/// use praxis_protocol::http::pingora::health::probe::is_settings_frame;
///
/// let settings = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
/// assert!(is_settings_frame(settings));
///
/// let not_settings = &[0, 0, 0, 1, 0, 0, 0, 0, 0];
/// assert!(!is_settings_frame(not_settings));
/// ```
pub(crate) fn is_settings_frame(buf: &[u8]) -> bool {
    buf.len() >= H2_FRAME_HEADER_LEN && buf.get(3) == Some(&H2_FRAME_TYPE_SETTINGS)
}

// -----------------------------------------------------------------------------
// HTTP Utilities
// -----------------------------------------------------------------------------

/// Inner HTTP probe logic (no timeout wrapper).
async fn http_probe_inner(addr: &str, request: &str, expected_status: u16) -> bool {
    let mut stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) => {
            trace!(addr, error = %e, "health check connect failed");
            return false;
        },
    };

    http_exchange(&mut stream, addr, request, expected_status).await
}

/// Write a probe request and check its bounded response status line.
pub(super) async fn http_exchange<Stream>(stream: &mut Stream, addr: &str, request: &str, expected_status: u16) -> bool
where
    Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if let Err(e) = stream.write_all(request.as_bytes()).await {
        trace!(addr, error = %e, "health check write failed");
        return false;
    }

    if let Err(error) = stream.flush().await {
        trace!(addr, %error, "health check flush failed");
        return false;
    }

    match read_status_line(stream, addr).await {
        Some(data) => parse_status_code(&data) == Some(expected_status),
        None => false,
    }
}

/// Read from `stream` until the first `\r\n` (end of status line) or buffer full.
///
/// Returns `None` on empty response or I/O error.
#[expect(clippy::indexing_slicing, reason = "bounded by filled counter")]
async fn read_status_line<Stream: tokio::io::AsyncRead + Unpin>(stream: &mut Stream, addr: &str) -> Option<String> {
    let mut buf = [0_u8; 256];
    let mut filled = 0;
    loop {
        match stream.read(&mut buf[filled..]).await {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                if buf[..filled].windows(2).any(|w| w == b"\r\n") || filled >= buf.len() {
                    break;
                }
            },
            Err(e) => {
                trace!(addr, error = %e, "health check read failed");
                return None;
            },
        }
    }
    if filled == 0 {
        trace!(addr, "health check received empty response");
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..filled]).into_owned())
}

// -----------------------------------------------------------------------------
// HTTP2 Utilities
// -----------------------------------------------------------------------------

/// Inner HTTP/2 probe logic (no timeout wrapper).
async fn h2_probe_inner(addr: &str) -> bool {
    let mut stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(e) => {
            trace!(addr, error = %e, "h2 health check connect failed");
            return false;
        },
    };

    if !h2_send_preface(&mut stream, addr).await {
        return false;
    }

    if !h2_read_settings(&mut stream, addr).await {
        return false;
    }

    // The verdict is already healthy; a server that keeps the connection
    // open after our GOAWAY must not turn it into a timeout.
    drop(tokio::time::timeout(H2_CLOSE_GRACE, h2_close_gracefully(&mut stream)).await);
    true
}

/// Send the HTTP/2 connection preface and initial SETTINGS frame.
async fn h2_send_preface(stream: &mut TcpStream, addr: &str) -> bool {
    if let Err(e) = stream.write_all(H2_PREFACE).await {
        trace!(addr, error = %e, "h2 health check preface write failed");
        return false;
    }
    if let Err(e) = stream.write_all(H2_SETTINGS).await {
        trace!(addr, error = %e, "h2 health check settings write failed");
        return false;
    }
    true
}

/// Read the server's response and verify it starts with a SETTINGS frame.
///
/// TCP preserves neither write nor frame boundaries, so the nine-byte frame
/// header is read exactly rather than judged from a single short read.
async fn h2_read_settings(stream: &mut TcpStream, addr: &str) -> bool {
    let mut header = [0_u8; H2_FRAME_HEADER_LEN];
    if let Err(e) = stream.read_exact(&mut header).await {
        trace!(addr, error = %e, "h2 health check read failed");
        return false;
    }

    let Some(length) = initial_settings_length(&header) else {
        trace!(addr, "h2 health check received invalid initial SETTINGS header");
        return false;
    };

    let mut payload = vec![0_u8; length];
    if let Err(error) = stream.read_exact(&mut payload).await {
        trace!(addr, %error, "h2 health check received incomplete SETTINGS payload");
        return false;
    }

    settings_values_valid(&payload)
}

/// Validate a server's initial non-ACK SETTINGS header per RFC 9113 §6.5.
fn initial_settings_length(header: &[u8; H2_FRAME_HEADER_LEN]) -> Option<usize> {
    let [
        length_hi,
        length_mid,
        length_lo,
        _,
        flags,
        stream_hi,
        stream_mid,
        stream_lo,
        stream_end,
    ] = *header;
    let stream_id = u32::from_be_bytes([stream_hi & 0x7F, stream_mid, stream_lo, stream_end]);
    let length = (usize::from(length_hi) << 16) | (usize::from(length_mid) << 8) | usize::from(length_lo);
    (is_settings_frame(header)
        && flags & 0x01 == 0
        && stream_id == 0
        && length <= H2_INITIAL_MAX_FRAME
        && length.is_multiple_of(6))
    .then_some(length)
}

/// Validate the constrained server setting values while accepting extensions.
fn settings_values_valid(payload: &[u8]) -> bool {
    let (settings, _) = payload.as_chunks::<6>();
    settings
        .iter()
        .all(|[id_hi, id_lo, value_a, value_b, value_c, value_d]| {
            let id = u16::from_be_bytes([*id_hi, *id_lo]);
            let value = u32::from_be_bytes([*value_a, *value_b, *value_c, *value_d]);
            match id {
                2 => value == 0,
                4 => value <= 2_147_483_647,
                5 => (16_384..=16_777_215).contains(&value),
                _ => true,
            }
        })
}

/// Send SETTINGS ACK and GOAWAY, then drain remaining data.
async fn h2_close_gracefully(stream: &mut TcpStream) {
    drop(stream.write_all(H2_SETTINGS_ACK).await);
    drop(stream.write_all(H2_GOAWAY).await);

    let mut drain = [0_u8; 256];
    while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_exchange_flushes_a_buffered_transport() {
        let (client, mut server) = tokio::io::duplex(1024);
        let response = tokio::spawn(async move {
            let mut request = [0; 256];
            let count = server.read(&mut request).await.unwrap();
            assert!(
                request[..count].starts_with(b"GET /health HTTP/1.1"),
                "flushed request reaches the backend"
            );
            server.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        });
        let mut buffered = tokio::io::BufStream::new(client);
        let healthy = tokio::time::timeout(
            Duration::from_secs(1),
            http_exchange(
                &mut buffered,
                "buffered-test",
                &build_http_probe_request("/health"),
                200,
            ),
        )
        .await
        .expect("HTTP exchange must flush before waiting for a response");
        response.await.unwrap();
        assert!(healthy, "status check succeeds over a buffered transport");
    }

    #[test]
    fn parse_status_200() {
        assert_eq!(
            parse_status_code("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"),
            Some(200),
            "should parse 200 from status line"
        );
    }

    #[test]
    fn parse_status_503() {
        assert_eq!(
            parse_status_code("HTTP/1.1 503 Service Unavailable\r\n"),
            Some(503),
            "should parse 503 from status line"
        );
    }

    #[test]
    fn parse_status_204() {
        assert_eq!(
            parse_status_code("HTTP/1.1 204 No Content\r\n"),
            Some(204),
            "should parse 204 from status line"
        );
    }

    #[test]
    fn parse_status_garbage() {
        assert_eq!(
            parse_status_code("not a valid http response"),
            None,
            "should return None for garbage input"
        );
    }

    #[test]
    fn parse_status_empty() {
        assert_eq!(parse_status_code(""), None, "should return None for empty input");
    }

    #[test]
    fn parse_status_partial() {
        assert_eq!(
            parse_status_code("HTTP/1.1"),
            None,
            "should return None for incomplete status line"
        );
    }

    #[test]
    fn parse_status_rejects_non_http_status_lines() {
        for line in ["SMTP 200 ready\r\n", "garbage 200 anything"] {
            assert_eq!(
                parse_status_code(line),
                None,
                "a non-HTTP greeting must not be read as status 200: {line:?}"
            );
        }
    }

    #[test]
    fn parse_status_http10() {
        assert_eq!(
            parse_status_code("HTTP/1.0 301 Moved Permanently\r\n"),
            Some(301),
            "should parse HTTP/1.0 status lines"
        );
    }

    #[test]
    fn parse_status_rejects_malformed_http_version() {
        for line in ["HTTP/nope 200 ready\r\n", "HTTP/ 200 OK\r\n", "HTTP/11 200 OK\r\n"] {
            assert_eq!(
                parse_status_code(line),
                None,
                "HTTP-version must be HTTP/ DIGIT . DIGIT (RFC 9112 §4): {line:?}"
            );
        }
    }

    #[test]
    fn parse_status_rejects_non_three_digit_status() {
        for line in ["HTTP/1.1 0200 weird\r\n", "HTTP/1.1 20 OK\r\n", "HTTP/1.1 2000 OK\r\n"] {
            assert_eq!(
                parse_status_code(line),
                None,
                "status-code must be exactly 3DIGIT (RFC 9112 §4): {line:?}"
            );
        }
    }

    #[tokio::test]
    async fn tcp_probe_refuses_nonexistent() {
        let result = tcp_probe("127.0.0.1:1", Duration::from_millis(100)).await;
        assert!(!result, "should fail for non-listening port");
    }

    #[tokio::test]
    async fn http_probe_refuses_nonexistent() {
        let result = http_probe("127.0.0.1:1", "/", 200, Duration::from_millis(100)).await;
        assert!(!result, "should fail for non-listening port");
    }

    #[tokio::test]
    async fn tcp_probe_succeeds_on_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe = tokio::spawn(async move { tcp_probe(&addr, Duration::from_secs(1)).await });

        let (_socket, _peer) = listener.accept().await.unwrap();
        let result = probe.await.unwrap();
        assert!(result, "should succeed when endpoint is listening");
    }

    #[tokio::test]
    async fn http_probe_succeeds_with_matching_status() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe = tokio::spawn(async move { http_probe(&probe_addr, "/health", 200, Duration::from_secs(1)).await });

        let (mut socket, _peer) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 512];
        let _ = socket.read(&mut buf).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        socket.shutdown().await.unwrap();

        let result = probe.await.unwrap();
        assert!(result, "should succeed with matching 200 status");
    }

    #[test]
    fn is_settings_frame_valid() {
        assert!(
            is_settings_frame(&[0, 0, 0, 4, 0, 0, 0, 0, 0]),
            "valid SETTINGS frame should be recognized"
        );
    }

    #[test]
    fn is_settings_frame_with_ack() {
        assert!(
            is_settings_frame(&[0, 0, 0, 4, 1, 0, 0, 0, 0]),
            "SETTINGS ACK frame should be recognized"
        );
    }

    #[test]
    fn is_settings_frame_wrong_type() {
        assert!(
            !is_settings_frame(&[0, 0, 0, 1, 0, 0, 0, 0, 0]),
            "non-SETTINGS frame type should be rejected"
        );
    }

    #[test]
    fn is_settings_frame_too_short() {
        assert!(
            !is_settings_frame(&[0, 0, 0, 4]),
            "buffer shorter than frame header should be rejected"
        );
    }

    #[test]
    fn is_settings_frame_empty() {
        assert!(!is_settings_frame(&[]), "empty buffer should be rejected");
    }

    #[tokio::test]
    async fn h2_probe_refuses_nonexistent() {
        let result = h2_probe("127.0.0.1:1", Duration::from_millis(100)).await;
        assert!(!result, "should fail for non-listening port");
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "table covers initial SETTINGS frame variants")]
    async fn initial_settings_exchange_validation() {
        let empty = settings_frame(&[], 0, [0, 0, 0, 0]);
        let mut truncated = settings_frame(&[0, 5, 0, 0, 0x40, 0], 0, [0; 4]);
        truncated.truncate(12);
        let cases = [
            ("empty", empty.clone(), true),
            ("unknown flags", settings_frame(&[], 0x80, [0, 0, 0, 0]), true),
            ("reserved stream bit", settings_frame(&[], 0, [0x80, 0, 0, 0]), true),
            (
                "extension setting",
                settings_frame(&[0xFF, 0xFF, 0, 0, 0, 1], 0, [0; 4]),
                true,
            ),
            (
                "server disables push",
                settings_frame(&[0, 2, 0, 0, 0, 0], 0, [0; 4]),
                true,
            ),
            (
                "server enables push",
                settings_frame(&[0, 2, 0, 0, 0, 1], 0, [0; 4]),
                false,
            ),
            (
                "maximum initial window",
                settings_frame(&[0, 4, 0x7F, 0xFF, 0xFF, 0xFF], 0, [0; 4]),
                true,
            ),
            (
                "oversize initial window",
                settings_frame(&[0, 4, 0x80, 0, 0, 0], 0, [0; 4]),
                false,
            ),
            (
                "minimum frame setting",
                settings_frame(&[0, 5, 0, 0, 0x40, 0], 0, [0; 4]),
                true,
            ),
            (
                "undersize frame setting",
                settings_frame(&[0, 5, 0, 0, 0, 1], 0, [0; 4]),
                false,
            ),
            ("initial ACK", settings_frame(&[], 1, [0; 4]), false),
            ("nonzero stream", settings_frame(&[], 0, [0, 0, 0, 1]), false),
            ("incomplete setting", settings_frame(&[0], 0, [0; 4]), false),
            ("truncated payload", truncated, false),
            ("oversize payload", vec![0, 0x40, 2, 4, 0, 0, 0, 0, 0], false),
        ];
        for (name, frame, expected) in cases {
            let actual = probe_settings_response(&frame).await;
            assert_eq!(actual, expected, "RFC 9113 initial SETTINGS: {name}");
        }
        assert!(
            !probe_stalled_settings_payload().await,
            "incomplete live payload must time out"
        );
    }

    #[tokio::test]
    async fn h2_probe_succeeds_with_settings_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe = tokio::spawn(async move { h2_probe(&probe_addr, Duration::from_secs(2)).await });

        let (mut socket, _peer) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 512];
        let _ = socket.read(&mut buf).await.unwrap();
        socket.write_all(H2_SETTINGS).await.unwrap();
        socket.write_all(H2_SETTINGS_ACK).await.unwrap();
        socket.shutdown().await.unwrap();

        let result = probe.await.unwrap();
        assert!(result, "should succeed when server responds with SETTINGS");
    }

    #[tokio::test]
    async fn h2_probe_accepts_settings_header_split_across_reads() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe = tokio::spawn(async move { h2_probe(&probe_addr, Duration::from_secs(2)).await });

        let (mut socket, _peer) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 512];
        let _ = socket.read(&mut buf).await.unwrap();
        socket.write_all(&H2_SETTINGS[..4]).await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        socket.write_all(&H2_SETTINGS[4..]).await.unwrap();
        socket.shutdown().await.unwrap();

        let result = probe.await.unwrap();
        assert!(
            result,
            "a SETTINGS header delivered in two segments is still a valid handshake"
        );
    }

    #[tokio::test]
    async fn h2_probe_succeeds_when_server_keeps_connection_open() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe = tokio::spawn(async move { h2_probe(&probe_addr, Duration::from_secs(2)).await });

        let (mut socket, _peer) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 512];
        let _ = socket.read(&mut buf).await.unwrap();
        socket.write_all(H2_SETTINGS).await.unwrap();

        let result = probe.await.unwrap();
        assert!(
            result,
            "a server that answers SETTINGS but never closes is still healthy"
        );
        drop(socket);
    }

    #[tokio::test]
    async fn h2_probe_fails_with_non_settings_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe = tokio::spawn(async move { h2_probe(&probe_addr, Duration::from_secs(2)).await });

        let (mut socket, _peer) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 512];
        let _ = socket.read(&mut buf).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        socket.shutdown().await.unwrap();

        let result = probe.await.unwrap();
        assert!(
            !result,
            "should fail when server responds with HTTP/1.1 instead of SETTINGS"
        );
    }

    #[tokio::test]
    async fn h2_probe_times_out_on_no_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe = tokio::spawn(async move { h2_probe(&probe_addr, Duration::from_millis(100)).await });

        let (_socket, _peer) = listener.accept().await.unwrap();

        let result = probe.await.unwrap();
        assert!(!result, "should fail when server does not respond within timeout");
    }

    #[tokio::test]
    async fn http_probe_fails_with_wrong_status() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe = tokio::spawn(async move { http_probe(&probe_addr, "/", 200, Duration::from_secs(1)).await });

        let (mut socket, _peer) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 512];
        let _ = socket.read(&mut buf).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        socket.shutdown().await.unwrap();

        let result = probe.await.unwrap();
        assert!(!result, "should fail when status code does not match");
    }

    #[tokio::test]
    async fn http_probe_times_out_on_silent_backend() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe =
            tokio::spawn(async move { http_probe(&probe_addr, "/healthz", 200, Duration::from_millis(200)).await });

        let (_socket, _peer) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;

        let result = probe.await.unwrap();
        assert!(!result, "a silent backend must fail the probe via timeout");
    }

    #[tokio::test]
    async fn http_probe_fails_on_empty_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();

        let probe_addr = addr.clone();
        let probe = tokio::spawn(async move { http_probe(&probe_addr, "/healthz", 200, Duration::from_secs(2)).await });

        let (mut socket, _peer) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 512];
        let _bytes_read = socket.read(&mut buf).await.unwrap();
        socket.shutdown().await.unwrap();

        let result = probe.await.unwrap();
        assert!(!result, "an empty response must fail the probe");
        drop(socket);
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Frame an initial SETTINGS response with a chosen payload and flags.
    fn settings_frame(payload: &[u8], flags: u8, stream: [u8; 4]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
        let mut frame = vec![length[1], length[2], length[3], 4, flags];
        frame.extend_from_slice(&stream);
        frame.extend_from_slice(payload);
        frame
    }

    /// Probe one peer that sends a response in split network writes.
    async fn probe_settings_response(frame: &[u8]) -> bool {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let probe = tokio::spawn(async move { h2_probe(&addr, Duration::from_millis(300)).await });
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut preface = [0_u8; 33];
        socket.read_exact(&mut preface).await.unwrap();
        for chunk in frame.chunks(4) {
            if socket.write_all(chunk).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        drop(socket);
        probe.await.unwrap()
    }

    /// Keep a truncated SETTINGS payload open until the probe timeout.
    async fn probe_stalled_settings_payload() -> bool {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let probe = tokio::spawn(async move { h2_probe(&addr, Duration::from_millis(80)).await });
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut preface = [0_u8; 33];
        socket.read_exact(&mut preface).await.unwrap();
        let frame = settings_frame(&[0, 5, 0, 0, 0x40, 0], 0, [0; 4]);
        socket.write_all(&frame[..12]).await.unwrap();
        let result = probe.await.unwrap();
        drop(socket);
        result
    }
}
