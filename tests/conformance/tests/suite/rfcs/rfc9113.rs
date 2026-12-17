// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! [RFC 9113] HTTP/2 conformance tests.
//!
//! [RFC 9113]: https://datatracker.ietf.org/doc/html/rfc9113

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue};
use praxis_core::{
    config::{Config, UpstreamHttpVersion},
    egress::PeerSpec,
    subrequest::{StreamLimits, StreamingSubResponse, SubRequest, SubRequestClient, SubRequestConnector},
};
use praxis_test_utils::{free_port, simple_proxy_yaml, start_proxy, wait_for_http2};

use super::test_utils::{
    h2c_get, start_417_backend, start_custom_response_header_backend, start_hop_by_hop_backend, start_redirect_backend,
    start_request_line_echo_backend, start_te_backend, start_uppercase_header_backend,
};

// -----------------------------------------------------------------------------
// RFC 9113 Section 8.1 - HTTP Message Framing (DATA then trailers)
// -----------------------------------------------------------------------------

/// [RFC 9113 Section 8.1]: a response may end with a HEADERS frame carrying
/// trailers after DATA. The sub-request client must drain that trailer block
/// before treating the stream as complete, expose the trailers on a buffered
/// response, and finish a streaming read without `upstream closed without
/// clean EOF`.
///
/// [RFC 9113 Section 8.1]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.1
#[tokio::test]
async fn rfc9113_subrequest_h2_body_then_trailers_completes_cleanly() {
    praxis_tls::provider::install();
    let (addr, backend) = spawn_h2_backend_body_then_trailers(b"payload", "0").await;
    let client = SubRequestClient::new(SubRequestConnector::new(1, None));
    let peer = h2_peer(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/rfc9113-trailers".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };

    let buffered = Box::pin(client.execute(&peer, &request, 1024, Duration::from_secs(5), None))
        .await
        .expect("buffered DATA then trailers must complete cleanly");
    assert_eq!(buffered.status, 200, "final :status remains 200");
    assert_eq!(buffered.body.as_ref(), b"payload", "DATA octets are preserved");
    let trailers = buffered.trailers.expect("trailer HEADERS block must be exposed");
    assert_eq!(
        trailers.get("grpc-status").map(HeaderValue::as_bytes),
        Some(b"0".as_slice()),
        "terminal trailers survive after body DATA"
    );

    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };
    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .expect("streaming header exchange must succeed");
    let mut collected = Vec::new();
    while let Some(chunk) = body.next_chunk().await.expect("streaming body read") {
        collected.extend_from_slice(&chunk);
    }
    assert_eq!(collected, b"payload", "streaming path drains DATA then trailers");
    assert!(body.is_done(), "streaming EOF is clean after trailer drain");
    drop(body);
    backend.abort();
}

fn h2_peer(addr: std::net::SocketAddr) -> PeerSpec {
    let mut peer = PeerSpec::plain(addr);
    Arc::make_mut(&mut peer.connection).http_version = UpstreamHttpVersion::H2;
    peer
}

async fn spawn_h2_backend_body_then_trailers(
    body: &'static [u8],
    grpc_status: &'static str,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let (std_listener, port) = praxis_test_utils::net::port::bind_unique_port();
    std_listener.set_nonblocking(true).expect("set non-blocking");
    let listener = tokio::net::TcpListener::from_std(std_listener).expect("tokio listener");
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(result) = connection.accept().await {
                    let (_, mut respond) = result.unwrap();
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let mut send_stream = respond.send_response(response, false).unwrap();
                    send_stream.send_data(Bytes::from_static(body), false).unwrap();
                    let mut trailers = HeaderMap::new();
                    trailers.insert("grpc-status", HeaderValue::from_static(grpc_status));
                    send_stream.send_trailers(trailers).unwrap();
                }
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    (addr, handle)
}

// -----------------------------------------------------------------------------
// RFC 9113 Section 8.2.2 - H2 Connection-Specific Header Rejection
// -----------------------------------------------------------------------------

/// [RFC 9113 Section 8.2.2]: Connection header from an H1
/// upstream MUST NOT appear in an H2 response. Praxis strips
/// hop-by-hop headers unconditionally in `response_filter`.
///
/// [RFC 9113 Section 8.2.2]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.2.2
#[test]
fn rfc9113_h2_connection_header_stripped() {
    let backend_port = start_hop_by_hop_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (response, _body) = h2c_get(proxy.addr(), "/");
    assert!(
        response.headers().get("connection").is_none(),
        "H2 response must not contain Connection header"
    );
}

/// [RFC 9113 Section 8.2.2]: Keep-Alive header from an H1
/// upstream MUST NOT appear in an H2 response.
///
/// [RFC 9113 Section 8.2.2]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.2.2
#[test]
fn rfc9113_h2_keep_alive_header_stripped() {
    let backend_port = start_hop_by_hop_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (response, _body) = h2c_get(proxy.addr(), "/");
    assert!(
        response.headers().get("keep-alive").is_none(),
        "H2 response must not contain Keep-Alive header"
    );
}

/// [RFC 9113 Section 8.2.2]: Transfer-Encoding header from an
/// H1 upstream MUST NOT appear in an H2 response.
///
/// [RFC 9113 Section 8.2.2]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.2.2
#[test]
fn rfc9113_h2_transfer_encoding_header_stripped() {
    let backend_port = start_te_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (response, _body) = h2c_get(proxy.addr(), "/");
    assert!(
        response.headers().get("transfer-encoding").is_none(),
        "H2 response must not contain Transfer-Encoding header"
    );
}

/// [RFC 9113 Section 8.2.2]: Upgrade header from an H1
/// upstream MUST NOT appear in an H2 response.
///
/// [RFC 9113 Section 8.2.2]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.2.2
#[test]
fn rfc9113_h2_upgrade_header_stripped() {
    let backend_port = start_hop_by_hop_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (response, _body) = h2c_get(proxy.addr(), "/");
    assert!(
        response.headers().get("upgrade").is_none(),
        "H2 response must not contain Upgrade header"
    );
}

// -----------------------------------------------------------------------------
// RFC 9113 Section 8.3.1 - Request Pseudo-Header Fields
// -----------------------------------------------------------------------------

/// [RFC 9113 Section 8.3.1]: the `:method` and `:path` request
/// pseudo-header fields MUST be correctly translated into the
/// HTTP/1.1 request line when proxying an H2 client to an H1
/// upstream.
///
/// [RFC 9113 Section 8.3.1]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.3.1
#[test]
fn rfc9113_h2_pseudo_header_method_and_path_forwarded() {
    let backend_port = start_request_line_echo_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (_response, body) = h2c_get(proxy.addr(), "/api/v1/resource");
    assert_eq!(
        body, "GET /api/v1/resource HTTP/1.1",
        ":method and :path pseudo-headers must translate to the correct H1 request line"
    );
}

/// [RFC 9113 Section 8.3.1]: the `:path` request pseudo-header
/// field MUST preserve query string components through
/// H2-to-H1 translation.
///
/// [RFC 9113 Section 8.3.1]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.3.1
#[test]
fn rfc9113_h2_pseudo_header_path_query_preserved() {
    let backend_port = start_request_line_echo_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (_response, body) = h2c_get(proxy.addr(), "/search?q=hello&page=2");
    assert_eq!(
        body, "GET /search?q=hello&page=2 HTTP/1.1",
        ":path pseudo-header must preserve query parameters through H2-to-H1 translation"
    );
}

// -----------------------------------------------------------------------------
// RFC 9113 Section 8.3.2 - Response Pseudo-Header Fields
// -----------------------------------------------------------------------------

/// [RFC 9113 Section 8.3.2]: the `:status` response pseudo-header
/// field MUST correctly convey redirect status codes from an H1
/// upstream to the H2 client, along with associated headers.
///
/// [RFC 9113 Section 8.3.2]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.3.2
#[test]
fn rfc9113_h2_status_pseudo_header_redirect() {
    let backend_port = start_redirect_backend(301);
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (response, _body) = h2c_get(proxy.addr(), "/old-path");
    assert_eq!(
        response.status(),
        http::StatusCode::MOVED_PERMANENTLY,
        ":status pseudo-header must convey 301 redirect from H1 upstream"
    );
    assert_eq!(
        response.headers().get("location").map(|v| v.to_str().unwrap()),
        Some("https://example.com/new"),
        "Location header must be forwarded alongside :status redirect"
    );
}

/// [RFC 9113 Section 8.3.2]: the `:status` response pseudo-header
/// field MUST correctly convey error status codes from an H1
/// upstream to the H2 client.
///
/// [RFC 9113 Section 8.3.2]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.3.2
#[test]
fn rfc9113_h2_status_pseudo_header_error() {
    let backend_port = start_417_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (response, body) = h2c_get(proxy.addr(), "/");
    assert_eq!(
        response.status(),
        http::StatusCode::EXPECTATION_FAILED,
        ":status pseudo-header must convey 417 error from H1 upstream"
    );
    assert_eq!(
        body, "expectation failed",
        "error response body must be forwarded through H2-to-H1 path"
    );
}

// -----------------------------------------------------------------------------
// RFC 9113 Section 8.2.1 - Field Validity
// -----------------------------------------------------------------------------

/// [RFC 9113 Section 8.2.1]: HTTP/2 field names MUST NOT include
/// uppercase characters. When proxying H1 upstream responses to
/// an H2 client, the intermediary MUST lowercase all field names
/// to produce a valid H2 message.
///
/// [RFC 9113 Section 8.2.1]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.2.1
#[test]
fn rfc9113_h2_response_header_names_lowercased() {
    let backend_port = start_uppercase_header_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (response, _body) = h2c_get(proxy.addr(), "/");
    assert_eq!(
        response.headers().get("x-allcaps-header").map(|v| v.to_str().unwrap()),
        Some("allcaps-value"),
        "uppercase H1 header name must be lowercased and value preserved in H2 response"
    );
    assert_eq!(
        response
            .headers()
            .get("x-mixedcase-header")
            .map(|v| v.to_str().unwrap()),
        Some("mixed-value"),
        "mixed-case H1 header name must be lowercased and value preserved in H2 response"
    );
}

// -----------------------------------------------------------------------------
// RFC 9113 Section 8.3.1 - H2-to-H1 Header Translation
// -----------------------------------------------------------------------------

/// [RFC 9113 Section 8.3.1]: when proxying from an H2 client to
/// an H1 upstream, response headers from the upstream must be
/// correctly forwarded. Custom response headers must survive
/// the H2-to-H1 translation path.
///
/// [RFC 9113 Section 8.3.1]: https://datatracker.ietf.org/doc/html/rfc9113#section-8.3.1
#[test]
fn rfc9113_h2_client_receives_upstream_custom_headers() {
    let backend_port = start_custom_response_header_backend();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);
    wait_for_http2(proxy.addr());

    let (response, body) = h2c_get(proxy.addr(), "/");
    assert_eq!(
        response.status(),
        http::StatusCode::OK,
        "H2 client should receive 200 from H1 upstream"
    );
    assert_eq!(
        response.headers().get("x-custom-response").map(|v| v.to_str().unwrap()),
        Some("backend-value-99"),
        "custom response header must survive H2-to-H1 translation"
    );
    assert_eq!(body, "ok", "body must be forwarded correctly through H2-to-H1 path");
}
