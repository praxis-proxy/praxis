// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A client waits for the interim response before sending any inspected body.

use std::{
    io::{BufReader, Read as _, Write as _},
    net::TcpStream,
    sync::mpsc,
    time::Duration,
};

use super::{Config, free_port, parse_status, start_backend_with_shutdown, stream_buffer_routing_yaml};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// A complete body that selects the non-default pre-read route.
const BODY: &str = r#"{"model":"model-alpha-1","user_id":"u-1","prompt":"hi"}"#;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn pre_read_sends_continue_before_waiting_for_fixed_or_chunked_body() {
    for chunked in [false, true] {
        for expectation in [
            "Expect: 100-CONTINUE\r\n",
            "Expect: 100-continue, 100-continue\r\n",
            "Expect:\t100-continue ,\t100-CONTINUE\t\r\n",
            "Expect: 100-continue\r\nExpect: 100-CONTINUE\r\n",
            "Expect: , 100-continue,, 100-CONTINUE,\r\n",
        ] {
            let selected = start_backend_with_shutdown("selected");
            let other = start_backend_with_shutdown("other");
            let config =
                Config::from_yaml(&stream_buffer_routing_yaml(free_port(), selected.port(), other.port())).unwrap();
            let proxy = praxis_test_utils::start_proxy(&config);
            let body = r#"{"model":"model-alpha-1","user_id":"u-1","prompt":"hi"}"#;
            let framing = if chunked {
                "Transfer-Encoding: chunked".to_owned()
            } else {
                format!("Content-Length: {}", body.len())
            };
            let mut client = TcpStream::connect(proxy.addr()).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            write!(
                client,
                "POST /v1/chat HTTP/1.1\r\nHost: localhost\r\n{framing}\r\n{expectation}Connection: close\r\n\r\n"
            )
            .unwrap();
            assert_eq!(parse_status(&read_head(&mut client)), 100);
            if chunked {
                write!(client, "{:x}\r\n{body}\r\n0\r\n\r\n", body.len()).unwrap();
            } else {
                client.write_all(body.as_bytes()).unwrap();
            }
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert_eq!(parse_status(&response), 200, "{response}");
            assert!(
                response.ends_with("selected"),
                "pre-read must still determine the route: {response}"
            );
            assert!(
                !response.contains("100 Continue"),
                "interim response must not be repeated"
            );
        }
    }
}

#[test]
fn http10_pre_read_ignores_expect_without_an_interim_response() {
    let selected = start_backend_with_shutdown("selected");
    let other = start_backend_with_shutdown("other");
    let config = Config::from_yaml(&stream_buffer_routing_yaml(free_port(), selected.port(), other.port())).unwrap();
    let proxy = praxis_test_utils::start_proxy(&config);
    let mut client = TcpStream::connect(proxy.addr()).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.write_all(b"POST /v1/chat HTTP/1.0\r\nHost: localhost\r\nContent-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n{}").unwrap();
    assert_eq!(
        parse_status(&read_head(&mut client)),
        200,
        "HTTP/1.0 must receive the final response first"
    );
}

#[test]
fn local_continue_consumes_expect_but_passthrough_preserves_it() {
    for pre_read in [true, false] {
        let (observed_tx, observed_rx) = mpsc::channel();
        let (port, backend) = praxis_test_utils::spawn_raw_http_backend(move |mut stream| {
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let head = read_head(&mut stream);
            let expects = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .any(|(name, value)| {
                    name.eq_ignore_ascii_case("expect") && value.trim().eq_ignore_ascii_case("100-continue")
                });
            if expects {
                stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
            }
            let mut body = vec![0; BODY.len()];
            stream.read_exact(&mut body).unwrap();
            assert_eq!(body, BODY.as_bytes());
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            observed_tx.send(expects).unwrap();
        });
        let mut yaml: serde_yaml::Value =
            serde_yaml::from_str(&stream_buffer_routing_yaml(free_port(), port, port)).unwrap();
        if !pre_read {
            yaml["filter_chains"][0]["filters"].as_sequence_mut().unwrap().remove(0);
        }
        // The harness readiness GET must not consume the one-shot upstream.
        yaml["filter_chains"][0]["filters"].as_sequence_mut().unwrap().insert(
            0,
            serde_yaml::from_str(
                "filter: static_response\nconditions:\n  - when:\n      methods: [GET]\nstatus: 200\nbody: ready\n",
            )
            .unwrap(),
        );
        let config = Config::from_yaml(&serde_yaml::to_string(&yaml).unwrap()).unwrap();
        let proxy = praxis_test_utils::start_proxy(&config);
        let mut client = TcpStream::connect(proxy.addr()).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(client, "POST /v1/chat HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n", BODY.len()).unwrap();
        assert_eq!(parse_status(&read_head(&mut client)), 100);
        client.write_all(BODY.as_bytes()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert_eq!(
            parse_status(&response),
            200,
            "no duplicate interim response: {response}"
        );
        assert!(response.ends_with("ok"));
        assert_eq!(observed_rx.recv_timeout(Duration::from_secs(5)).unwrap(), !pre_read);
        backend.join().unwrap();
    }
}

#[test]
fn declared_oversize_is_rejected_without_inviting_the_body() {
    let selected = start_backend_with_shutdown("selected");
    let other = start_backend_with_shutdown("other");
    let yaml = format!(
        "{}\nbody_limits:\n  max_request_bytes: 16\n",
        stream_buffer_routing_yaml(free_port(), selected.port(), other.port())
    );
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = praxis_test_utils::start_proxy(&config);
    let mut client = TcpStream::connect(proxy.addr()).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(client, "POST /v1/chat HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").unwrap();
    assert_eq!(parse_status(&read_head(&mut client)), 413);
}

/// RFC 9110 section 10.1.1: reject unsupported expectations without waiting for content.
#[test]
fn unsupported_expectations_reject_before_pre_read_waits() {
    let (selected, selected_log) = praxis_test_utils::start_recording_backend(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    });
    let (other, other_log) = praxis_test_utils::start_recording_backend(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    });
    let config = Config::from_yaml(&stream_buffer_routing_yaml(free_port(), selected.port(), other.port())).unwrap();
    let proxy = praxis_test_utils::start_full_proxy(&config);
    praxis_test_utils::wait_for_tcp(proxy.addr());
    assert_unsupported_expectations_rejected(proxy.addr(), "POST", "/v1/chat");
    assert!(selected_log.lock().unwrap().is_empty());
    assert!(other_log.lock().unwrap().is_empty());
}

/// RFC 9110 section 10.1.1: hedge capture must reject before waiting for an upload.
#[cfg(feature = "hedged-requests")]
#[test]
fn unsupported_expectations_reject_before_hedge_capture_waits() {
    let (primary, primary_log) = praxis_test_utils::start_recording_backend(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    });
    let (copy, copy_log) = praxis_test_utils::start_recording_backend(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    });
    let config = praxis_test_utils::load_example_config(
        "traffic-management/hedged-requests.yaml",
        free_port(),
        std::collections::HashMap::from([("127.0.0.1:3001", primary.port()), ("127.0.0.1:3002", copy.port())]),
    );
    let proxy = praxis_test_utils::start_full_proxy(&config);
    praxis_test_utils::wait_for_tcp(proxy.addr());
    assert_unsupported_expectations_rejected(proxy.addr(), "QUERY", "/");
    assert!(primary_log.lock().unwrap().is_empty());
    assert!(copy_log.lock().unwrap().is_empty());
    let mut client = TcpStream::connect(proxy.addr()).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    client.write_all(b"QUERY / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").unwrap();
    assert_eq!(parse_status(&read_head(&mut client)), 100);
    client.write_all(b"{}").unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert_eq!(parse_status(&response), 200, "{response}");
    assert!(response.ends_with("ok"));
    assert!(!primary_log.lock().unwrap().is_empty() || !copy_log.lock().unwrap().is_empty());
}

/// An interim response must preserve reuse and the client's explicit close policy.
#[test]
fn continue_preserves_keepalive_after_pre_read() {
    let selected = start_backend_with_shutdown("selected");
    let other = start_backend_with_shutdown("other");
    let scenario = ContinueScenario {
        expected_first: "selected",
        expected_next: "other",
        method: "POST",
        path: "/v1/chat",
    };
    for chunked in [false, true] {
        for close in [false, true] {
            let config =
                Config::from_yaml(&stream_buffer_routing_yaml(free_port(), selected.port(), other.port())).unwrap();
            assert_continue_connection_policy(&config, &scenario, chunked, close);
        }
    }
}

/// Hedge capture must retain the connection for a second request after upload.
#[cfg(feature = "hedged-requests")]
#[test]
fn continue_preserves_keepalive_after_hedge_capture() {
    let primary = start_backend_with_shutdown("hedged");
    let copy = start_backend_with_shutdown("hedged");
    let scenario = ContinueScenario {
        expected_first: "hedged",
        expected_next: "hedged",
        method: "QUERY",
        path: "/",
    };
    for chunked in [false, true] {
        for close in [false, true] {
            let config = praxis_test_utils::load_example_config(
                "traffic-management/hedged-requests.yaml",
                free_port(),
                std::collections::HashMap::from([("127.0.0.1:3001", primary.port()), ("127.0.0.1:3002", copy.port())]),
            );
            assert_continue_connection_policy(&config, &scenario, chunked, close);
        }
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Request and expected backend responses for one continue-handshake scenario.
struct ContinueScenario {
    /// Backend response expected after the upload.
    expected_first: &'static str,
    /// Backend response expected for the next request on the connection.
    expected_next: &'static str,
    /// Method that triggers local body capture.
    method: &'static str,
    /// Path used by the upload request.
    path: &'static str,
}

/// Upload after 100, then verify either same-socket reuse or the requested close.
fn assert_continue_connection_policy(config: &Config, scenario: &ContinueScenario, chunked: bool, close: bool) {
    let proxy = praxis_test_utils::start_full_proxy(config);
    praxis_test_utils::wait_for_tcp(proxy.addr());
    let mut client = TcpStream::connect(proxy.addr()).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let framing = if chunked {
        "Transfer-Encoding: chunked".to_owned()
    } else {
        format!("Content-Length: {}", BODY.len())
    };
    let connection = if close { "Connection: close\r\n" } else { "" };
    let (method, path) = (scenario.method, scenario.path);
    write!(
        client,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{framing}\r\nExpect: 100-continue\r\n{connection}\r\n"
    )
    .unwrap();
    assert_eq!(
        parse_status(&read_head(&mut client)),
        100,
        "the client must receive permission before sending the upload"
    );
    if chunked {
        write!(client, "{:x}\r\n{BODY}\r\n0\r\n\r\n", BODY.len()).unwrap();
    } else {
        client.write_all(BODY.as_bytes()).unwrap();
    }
    let mut reader = BufReader::new(client);
    let mut body = Vec::new();
    let response = praxis_test_utils::read_h1_response(&mut reader, false, 1024, |chunk| {
        body.extend_from_slice(chunk);
        Ok(())
    });
    assert_eq!(response.status, Some(200), "{response:?}");
    assert_eq!(response.abort, None, "{response:?}");
    assert!(
        response.interim_statuses.is_empty(),
        "duplicate interim response: {response:?}"
    );
    assert_eq!(
        body,
        scenario.expected_first.as_bytes(),
        "the upload must reach its expected backend"
    );
    let closes = response.headers.iter().any(|(name, value)| {
        name == "connection" && value.split(',').any(|token| token.trim().eq_ignore_ascii_case("close"))
    });
    assert_eq!(
        closes, close,
        "100 Continue must preserve the existing connection policy: {response:?}"
    );
    if close {
        assert_eq!(
            reader.read(&mut [0]).unwrap(),
            0,
            "explicit close must still close the connection"
        );
        return;
    }
    reader
        .get_mut()
        .write_all(b"GET /after-upload HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    body.clear();
    let response = praxis_test_utils::read_h1_response(&mut reader, false, 1024, |chunk| {
        body.extend_from_slice(chunk);
        Ok(())
    });
    assert_eq!(
        response.status,
        Some(200),
        "second request on the same connection: {response:?}"
    );
    assert_eq!(response.abort, None, "{response:?}");
    assert!(
        response.interim_statuses.is_empty(),
        "expectation must not leak into the next request"
    );
    assert_eq!(
        body,
        scenario.expected_next.as_bytes(),
        "second request must be processed independently"
    );
}

/// Read only the response head, without consuming a subsequent response.
fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 4096, "unexpectedly large interim head");
        let mut byte = [0];
        stream
            .read_exact(&mut byte)
            .expect("response must arrive before the body is sent");
        head.extend_from_slice(&byte);
    }
    String::from_utf8(head).unwrap()
}

/// Check the final status without sending a fixed-length or chunked upload.
fn assert_unsupported_expectations_rejected(address: &str, method: &str, path: &str) {
    for expectation in [
        "Expect: 100-continue\r\nExpect: extension\r\n",
        "Expect: extension\r\nExpect: 100-continue\r\n",
        "Expect: 100-continue, extension\r\n",
        "Expect: extension, 100-continue\r\n",
        "Expect: 100-continue; parameter=value\r\n",
        "Expect: extension\r\n",
    ] {
        for framing in ["Content-Length: 2", "Transfer-Encoding: chunked"] {
            let mut client = TcpStream::connect(address).unwrap();
            client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            write!(
                client,
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{framing}\r\n{expectation}Connection: close\r\n\r\n"
            )
            .unwrap();
            assert_eq!(
                parse_status(&read_head(&mut client)),
                417,
                "unsupported expectations must get a final response before upload: {expectation:?}"
            );
        }
    }
}
