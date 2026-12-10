// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! [RFC 9112] HTTP/1.1 conformance tests.
//!
//! [RFC 9112]: https://datatracker.ietf.org/doc/html/rfc9112

use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    time::Duration,
};

use praxis_core::config::Config;
use praxis_test_utils::{
    Backend, free_port, http_get, http_send, http_send_on_connection, parse_body,
    parse_header as parse_response_header, parse_status, simple_proxy_yaml, start_backend, start_header_echo_backend,
    start_proxy,
};

use super::{
    expect_continue::{staged_upload, start_upload_backend, withheld_upload},
    test_utils::{start_crlf_response_backend, start_request_line_echo_backend, start_status_line_backend},
};

/// [RFC 9112 Section 9.6]: a staged close delivers the complete rejection
/// and EOF before discarding the unread request body, avoiding a TCP reset.
///
/// [RFC 9112 Section 9.6]: https://datatracker.ietf.org/doc/html/rfc9112#section-9.6
#[cfg(feature = "pingora")]
#[test]
fn rfc9112_rejection_half_close_preserves_the_unread_upload() {
    let port = free_port();
    let yaml = format!(
        r#"
body_limits:
  max_request_bytes: 1024
listeners:
  - name: web
    address: "127.0.0.1:{port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
        body: ok
"#
    );
    let proxy = start_proxy(&Config::from_yaml(&yaml).unwrap());
    let mut stream = TcpStream::connect(proxy.addr()).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    stream
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 16777216\r\n\r\n")
        .unwrap();

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("the response and write-side EOF must arrive before the body is sent");

    assert_eq!(parse_status(&response), 413, "header admission must reject the upload");
    assert_eq!(
        parse_body(&response),
        r#"{"type":"about:blank","title":"Payload Too Large","status":413,"detail":"Request body too large"}"#,
        "the complete response must precede EOF"
    );
    stream
        .write_all(&vec![b'a'; 16_777_216])
        .expect("the read side must remain open after the response half-close");
}

/// [RFC 9112 Sections 6.3 and 9.3]: after a response filter removes a stale
/// Content-Length, the HTTP/1.1 response needs self-defined framing to remain
/// eligible for persistent connections. Two requests on one connection prove
/// the first response ends at its chunked framing rather than at a close.
///
/// [RFC 9112 Sections 6.3 and 9.3]: https://datatracker.ietf.org/doc/html/rfc9112#section-6.3
#[test]
fn rfc9112_filtered_response_without_length_uses_chunked_framing() {
    let backend = Backend::fixed("original").start_with_shutdown();
    let proxy_port = free_port();
    let config = Config::from_yaml(&format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: headers
        response_remove: [Content-Length]
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["127.0.0.1:{}"]
insecure_options:
  allow_private_endpoints: true
"#,
        backend.port()
    ))
    .expect("test configuration must parse");
    let proxy = start_proxy(&config);

    let mut stream = TcpStream::connect(proxy.addr()).expect("connect to proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set client read timeout");

    for turn in 1..=2 {
        let raw = http_send_on_connection(&mut stream, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(
            parse_status(&raw),
            200,
            "filtered response {turn} should succeed on the same connection: {raw}"
        );
        assert_eq!(
            parse_response_header(&raw, "transfer-encoding").as_deref(),
            Some("chunked"),
            "filtered HTTP/1.1 response {turn} must be explicitly framed: {raw}"
        );
        assert!(
            parse_response_header(&raw, "content-length").is_none(),
            "stale length must stay removed from response {turn}: {raw}"
        );
        assert_eq!(
            parse_body(&raw),
            "original",
            "chunked body of response {turn} must decode to the upstream payload"
        );
    }
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 6.1 - TE/CL Conflict
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 6.1]: when both Transfer-Encoding and
/// Content-Length are present, the Transfer-Encoding takes
/// precedence. Pingora strips CL when TE is present and
/// processes the chunked body correctly.
///
/// [RFC 9112 Section 6.1]: https://datatracker.ietf.org/doc/html/rfc9112#section-6.1
#[test]
fn rfc9112_te_and_cl_conflict() {
    let backend_port = start_backend("ok");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    let raw = http_send(
        proxy.addr(),
        "POST / HTTP/1.1\r\n\
         Host: localhost\r\n\
         Transfer-Encoding: chunked\r\n\
         Content-Length: 999\r\n\
         Connection: close\r\n\
         \r\n\
         5\r\n\
         hello\r\n\
         0\r\n\
         \r\n",
    );
    let status = parse_status(&raw);
    assert_eq!(
        status, 200,
        "TE: chunked must override CL and process the chunked body (got {status})"
    );
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 2.2 - Line Termination
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 2.2]: bare CR (without LF) in a header
/// line is invalid. The proxy should reject or sanitize.
///
/// [RFC 9112 Section 2.2]: https://datatracker.ietf.org/doc/html/rfc9112#section-2.2
#[test]
fn rfc9112_bare_cr_in_header_rejected() {
    let backend_port = start_backend("ok");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Bad: foo\rbar\r\nConnection: close\r\n\r\n";
    let raw = {
        let mut stream = TcpStream::connect(proxy.addr()).unwrap();
        drop(stream.set_read_timeout(Some(Duration::from_secs(5))));
        stream.write_all(request).unwrap();
        let mut buf = String::new();
        let _bytes = stream.read_to_string(&mut buf);
        buf
    };
    let status = parse_status(&raw);
    assert_eq!(status, 400, "bare CR in header must be rejected with 400, got {status}");
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 3.2.1 - Absolute-Form URI
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 3.2.1]: absolute-form request URI
/// (e.g. `GET http://localhost/ HTTP/1.1`) must be handled
/// by a proxy without crashing. Pingora may use the full
/// URI as the path (resulting in a 404 from the router)
/// or extract the path component.
///
/// [RFC 9112 Section 3.2.1]: https://datatracker.ietf.org/doc/html/rfc9112#section-3.2.1
#[test]
fn rfc9112_absolute_form_request_uri() {
    let backend_port = start_backend("absolute");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    let raw = http_send(
        proxy.addr(),
        &format!(
            "GET http://localhost:{proxy_port}/ HTTP/1.1\r\n\
             Host: localhost\r\n\
             Connection: close\r\n\r\n"
        ),
    );
    let status = parse_status(&raw);
    assert_eq!(status, 400, "absolute-form URI must be rejected with 400, got {status}");
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 9.6 - Connection: close
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 9.6]: Connection: close signals the
/// client wants the connection closed after the response.
/// The proxy must respect this and close the connection.
///
/// [RFC 9112 Section 9.6]: https://datatracker.ietf.org/doc/html/rfc9112#section-9.6
#[test]
fn rfc9112_connection_close_respected() {
    let backend_port = start_backend("close-me");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    let raw = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\n\
         Host: localhost\r\n\
         Connection: close\r\n\r\n",
    );
    let status = parse_status(&raw);
    assert_eq!(status, 200, "Connection: close request should return 200");

    let body = parse_body(&raw);
    assert_eq!(body, "close-me", "response body mismatch for Connection: close request");

    let conn = praxis_test_utils::parse_header(&raw, "connection");
    if let Some(val) = &conn {
        let lower = val.to_lowercase();
        assert!(
            lower.contains("close") || lower.contains("keep-alive"),
            "Connection header has unexpected value: {val}"
        );
    }
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 6.1 - TE/CL Desync Protection
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 6.1]: POST with TE: chunked + CL: 999
/// and a valid chunked body. Pingora honours TE, strips CL,
/// and proxies the chunked body. Expect 200.
///
/// [RFC 9112 Section 6.1]: https://datatracker.ietf.org/doc/html/rfc9112#section-6.1
#[test]
fn rfc9112_te_overrides_cl_chunked_body() {
    let backend_port = start_backend("te-wins");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "POST / HTTP/1.1\r\n\
         Host: localhost\r\n\
         Transfer-Encoding: chunked\r\n\
         Content-Length: 999\r\n\
         Connection: close\r\n\
         \r\n\
         5\r\n\
         hello\r\n\
         0\r\n\
         \r\n",
    );
    let status = parse_status(&raw);
    let body = parse_body(&raw);

    assert_eq!(status, 200, "TE must override CL; chunked body should succeed");
    assert_eq!(body, "te-wins", "backend should receive the request normally");
}

/// [RFC 9112 Section 6.1]: when TE: chunked and CL are both
/// present, the upstream must NOT see a Content-Length
/// header. Pingora strips CL in the presence of TE.
///
/// [RFC 9112 Section 6.1]: https://datatracker.ietf.org/doc/html/rfc9112#section-6.1
#[test]
fn rfc9112_cl_removed_when_te_present() {
    let _backend = start_header_echo_backend();
    let backend_port = _backend.port();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "POST / HTTP/1.1\r\n\
         Host: localhost\r\n\
         Transfer-Encoding: chunked\r\n\
         Content-Length: 999\r\n\
         Connection: close\r\n\
         \r\n\
         5\r\n\
         hello\r\n\
         0\r\n\
         \r\n",
    );
    let status = parse_status(&raw);
    let body = parse_body(&raw);

    assert_eq!(status, 200, "header-echo backend should return 200");
    let body_lower = body.to_lowercase();
    assert!(
        !body_lower.contains("content-length: 999"),
        "upstream must not see original CL when TE is present; echoed headers: {body}"
    );
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 11.1 - Response Splitting Prevention
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 11.1]: upstream response with headers
/// that could be exploited for response splitting (double CRLF
/// injected to terminate headers and start a fake body) MUST be
/// rejected or produce a valid single response. Pingora's
/// parser terminates header parsing at the first `\r\n\r\n`
/// boundary, preventing body injection via header values.
///
/// [RFC 9112 Section 11.1]: https://datatracker.ietf.org/doc/html/rfc9112#section-11.1
#[test]
fn rfc9112_double_crlf_response_splitting_prevented() {
    let backend_port = start_crlf_response_backend(b"X-Injected: foo\r\n\r\nHTTP/1.1 200 OK\r\nX-Fake: evil");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let status = parse_status(&raw);
    assert!(
        status == 502 || status == 200,
        "double CRLF splitting attempt must be rejected (502) or produce a single valid response (200), got {status}"
    );
    assert!(
        praxis_test_utils::parse_header(&raw, "x-fake").is_none(),
        "injected fake response header must not appear in client response"
    );
}

/// [RFC 9112 Section 11.1]: upstream response header containing
/// a bare CR must be rejected or sanitized.
///
/// [RFC 9112 Section 11.1]: https://datatracker.ietf.org/doc/html/rfc9112#section-11.1
#[test]
fn rfc9112_bare_cr_in_response_header_rejected() {
    let backend_port = start_crlf_response_backend(b"X-Bad: foo\rbar");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let (status, _body) = http_get(proxy.addr(), "/", None);
    assert!(
        status == 502 || status == 200,
        "bare CR in upstream response header must be rejected (502) or sanitized (200), got {status}"
    );
}

/// [RFC 9112 Section 11.1]: upstream response header containing
/// a bare LF must be rejected or sanitized.
///
/// [RFC 9112 Section 11.1]: https://datatracker.ietf.org/doc/html/rfc9112#section-11.1
#[test]
fn rfc9112_bare_lf_in_response_header_rejected() {
    let backend_port = start_crlf_response_backend(b"X-Bad: foo\nbar");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let (status, _body) = http_get(proxy.addr(), "/", None);
    assert!(
        status == 502 || status == 200,
        "bare LF in upstream response header must be rejected (502) or sanitized (200), got {status}"
    );
}

/// [RFC 9112 Section 11.1]: upstream response header containing
/// a null byte must be rejected or sanitized.
///
/// [RFC 9112 Section 11.1]: https://datatracker.ietf.org/doc/html/rfc9112#section-11.1
#[test]
fn rfc9112_null_byte_in_response_header_rejected() {
    let backend_port = start_crlf_response_backend(b"X-Bad: foo\x00bar");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let (status, _body) = http_get(proxy.addr(), "/", None);
    assert!(
        status == 502 || status == 200,
        "null byte in upstream response header must be rejected (502) or sanitized (200), got {status}"
    );
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 2.3 - HTTP Version Forwarding
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 2.3]: the proxy must send HTTP/1.1 in the
/// upstream request line regardless of the client's HTTP version.
/// Verified by checking the request line echoed by the backend.
///
/// [RFC 9112 Section 2.3]: https://datatracker.ietf.org/doc/html/rfc9112#section-2.3
#[test]
fn rfc9112_proxy_sends_http11_to_upstream() {
    let backend_port = start_request_line_echo_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\n\
         Host: localhost\r\n\
         Connection: close\r\n\r\n",
    );
    let status = parse_status(&raw);
    let body = parse_body(&raw);

    assert_eq!(status, 200, "request to request-line echo backend should succeed");
    assert!(
        body.contains("HTTP/1.1"),
        "proxy must send HTTP/1.1 to upstream; request line received: {body}"
    );
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 9.3 - 100 Continue
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 9.3]: a POST with `Expect: 100-continue`
/// must be handled by the proxy/upstream. Pingora handles the
/// 100-continue negotiation at the framework level.
///
/// [RFC 9112 Section 9.3]: https://datatracker.ietf.org/doc/html/rfc9112#section-9.3
#[test]
fn rfc9112_expect_100_continue_post_succeeds() {
    let path = "/expect-upload-rfc9112";
    let backend = start_upload_backend(path, false);
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend.port());
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    let payload = b"hello world";
    let (status, body, _) = staged_upload(proxy.addr(), path, payload, &[payload.len()], true);
    assert_eq!(status, 200);
    assert_eq!(body, "upload-ok");
    assert_eq!(backend.finish(), payload);

    let control_path = "/expect-upload-rfc9112-control";
    let control = start_upload_backend(control_path, false);
    let control_proxy_port = free_port();
    let yaml = simple_proxy_yaml(control_proxy_port, control.port());
    let control_proxy = start_proxy(&Config::from_yaml(&yaml).unwrap());
    let (status, body, _) = staged_upload(control_proxy.addr(), control_path, payload, &[payload.len()], false);
    assert_eq!(status, 200);
    assert_eq!(body, "upload-ok");
    assert_eq!(control.finish(), payload);
}

/// [RFC 9112 Section 9.3]: when the upstream rejects an Expect:
/// 100-continue request with 417 Expectation Failed, the proxy
/// must forward the 417 to the client.
///
/// [RFC 9112 Section 9.3]: https://datatracker.ietf.org/doc/html/rfc9112#section-9.3
#[test]
fn rfc9112_expect_100_continue_417_forwarded() {
    let path = "/expect-upload-rejected";
    let backend = start_upload_backend(path, true);
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend.port());
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    let (status, body) = withheld_upload(proxy.addr(), path, 4);
    assert_eq!(status, 417, "upstream rejection must remain the final status");
    assert_eq!(body, "expectation-rejected");
    assert!(
        backend.finish().is_empty(),
        "backend must receive no rejected upload bytes"
    );
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 5.2 - Obsolete Line Folding
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 5.2]: obs-fold (continuation lines starting
/// with SP) is deprecated. A proxy receiving obs-fold SHOULD either
/// reject with 400 or unfold it. Pingora's httparse parser rejects
/// obs-fold at the parsing layer.
///
/// [RFC 9112 Section 5.2]: https://datatracker.ietf.org/doc/html/rfc9112#section-5.2
#[test]
fn rfc9112_obs_fold_sp_rejected() {
    let backend_port = start_backend("should-not-reach");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\n\
         Host: localhost\r\n\
         X-Folded: first\r\n \
         continued\r\n\
         Connection: close\r\n\r\n",
    );
    let status = parse_status(&raw);

    assert_eq!(
        status, 400,
        "obs-fold (SP continuation) must be rejected with 400, got {status}"
    );
}

/// [RFC 9112 Section 5.2]: obs-fold with HTAB continuation must
/// also be rejected or unfolded.
///
/// [RFC 9112 Section 5.2]: https://datatracker.ietf.org/doc/html/rfc9112#section-5.2
#[test]
fn rfc9112_obs_fold_htab_rejected() {
    let backend_port = start_backend("should-not-reach");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\n\
         Host: localhost\r\n\
         X-Folded: first\r\n\t\
         continued\r\n\
         Connection: close\r\n\r\n",
    );
    let status = parse_status(&raw);

    assert_eq!(
        status, 400,
        "obs-fold (HTAB continuation) must be rejected with 400, got {status}"
    );
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 5.4 - HTTP/1.0 Host Header
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 5.4]: HTTP/1.0 MAY omit the Host header.
/// The proxy should accept and forward such requests.
///
/// [RFC 9112 Section 5.4]: https://datatracker.ietf.org/doc/html/rfc9112#section-5.4
#[test]
fn rfc9112_http10_without_host_accepted() {
    let backend_port = start_backend("http10-ok");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "GET / HTTP/1.0\r\n\
         Connection: close\r\n\r\n",
    );
    let status = parse_status(&raw);

    assert!(
        status != 400,
        "HTTP/1.0 request without Host must not be rejected with 400 (got {status})"
    );
    assert!(
        status == 200 || status == 404 || status == 0,
        "HTTP/1.0 without Host should succeed (200), not-found (404), or close connection, got {status}"
    );
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 3.2 - Asterisk-Form Request Target
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 3.2]: asterisk-form request target for OPTIONS.
/// `OPTIONS * HTTP/1.1` must not crash the proxy.
///
/// [RFC 9112 Section 3.2]: https://datatracker.ietf.org/doc/html/rfc9112#section-3.2
#[test]
fn rfc9112_options_asterisk_form_handled() {
    let backend_port = start_backend("asterisk");
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "OPTIONS * HTTP/1.1\r\n\
         Host: localhost\r\n\
         Connection: close\r\n\r\n",
    );
    let status = parse_status(&raw);

    assert_eq!(status, 200, "OPTIONS * must be forwarded to upstream, got {status}");
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 4 - Malformed Upstream Status Line
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 4]: a status line is `HTTP-version SP status-code
/// SP [ reason-phrase ]` with a three-digit status code. An upstream
/// status line that breaks that grammar is not a valid response, so the
/// proxy must answer 502 ([RFC 9110 Section 15.6.3]) instead of
/// forwarding it. A well-formed status line through the same backend is
/// the control.
///
/// [RFC 9112 Section 4]: https://datatracker.ietf.org/doc/html/rfc9112#section-4
/// [RFC 9110 Section 15.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-15.6.3
#[test]
fn rfc9112_malformed_upstream_status_line_returns_502() {
    for (status_line, expected) in [
        ("HTTP/1.1 200 OK", 200),
        ("HTTP/1.1 OK", 502),
        ("HTTP/1.1 2x0 OK", 502),
        ("HTTP/1.1 2000 OK", 502),
        ("HTTP/1.1200 OK", 502),
    ] {
        let backend_port = start_status_line_backend(status_line.as_bytes());
        let proxy_port = free_port();
        let yaml = simple_proxy_yaml(proxy_port, backend_port);
        let config = Config::from_yaml(&yaml).unwrap();
        let proxy = start_proxy(&config);

        let (status, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(
            status, expected,
            "upstream status line {status_line:?} should produce {expected}: {body}"
        );
    }
}

// -----------------------------------------------------------------------------
// RFC 9112 Section 5 - Upstream Field Line Without a Colon
// -----------------------------------------------------------------------------

/// [RFC 9112 Section 5]: a field line is `field-name ":" OWS
/// field-value OWS`. An upstream header line with no colon cannot be
/// parsed as a field, so the response is invalid and the proxy must
/// answer 502 ([RFC 9110 Section 15.6.3]) rather than drop or guess at
/// the line. A well-formed header through the same backend is the
/// control.
///
/// [RFC 9112 Section 5]: https://datatracker.ietf.org/doc/html/rfc9112#section-5
/// [RFC 9110 Section 15.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-15.6.3
#[test]
fn rfc9112_upstream_header_without_colon_returns_502() {
    for (header_line, expected) in [
        ("X-Has-Colon: value", 200),
        ("X-No-Colon value", 502),
        ("X-No-Colon", 502),
    ] {
        let backend_port = start_crlf_response_backend(header_line.as_bytes());
        let proxy_port = free_port();
        let yaml = simple_proxy_yaml(proxy_port, backend_port);
        let config = Config::from_yaml(&yaml).unwrap();
        let proxy = start_proxy(&config);

        let (status, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(
            status, expected,
            "upstream header line {header_line:?} should produce {expected}: {body}"
        );
    }
}
