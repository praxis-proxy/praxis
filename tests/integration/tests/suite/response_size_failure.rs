// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Response-limit attribution after the client has received a successful head.

use std::{
    io::{BufReader, Write as _},
    net::TcpStream,
    sync::mpsc,
    time::{Duration, Instant},
};

use praxis_test_utils::{
    PraxisProcess, free_port, http_get, read_h1_response, read_http_request, simple_proxy_yaml, spawn_raw_http_backend,
    wait_for_tcp,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
#[cfg_attr(coverage, ignore = "spawns the proxy binary for isolated logs and metrics")]
fn late_overflow_reports_the_limit_alongside_the_committed_status() {
    let (release, received) = mpsc::channel();
    let (backend, server) = spawn_raw_http_backend(move |mut stream| {
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        read_http_request(&mut stream);
        stream
            .write_all(b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n")
            .unwrap();
        received
            .recv_timeout(Duration::from_secs(5))
            .expect("client received the prefix");
        stream.write_all(b"1\r\nx\r\n0\r\n\r\n").unwrap();
    });
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let admin = format!("127.0.0.1:{}", free_port());
    let config = format!(
        "shutdown_timeout_secs: 1\nruntime:\n  threads: 2\nadmin:\n  metrics_address: '{admin}'\nbody_limits:\n  max_response_bytes: 2\n{}",
        simple_proxy_yaml(port, backend)
    );
    let mut proxy = PraxisProcess::spawn_with_env(&config, &addr, &[("RUST_LOG", "warn")]);
    wait_for_tcp(&admin);
    let mut client = TcpStream::connect(addr).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut prefix = Vec::new();
    let response = read_h1_response(&mut BufReader::new(client), false, 32, |chunk| {
        prefix.extend_from_slice(chunk);
        if prefix == b"ok" {
            release.send(()).expect("release the crossing chunk");
        }
        Ok(())
    });
    server.join().unwrap();
    assert_eq!(response.status, Some(201));
    assert_eq!(prefix, b"ok");
    assert!(response.completion.is_none(), "overflow must interrupt delivery");

    assert!(
        response.abort.as_ref().is_some_and(|(kind, _)| matches!(
            kind,
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
        )),
        "the peer must abort before the read timeout"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    let metrics = loop {
        let (status, metrics) = http_get(&admin, "/metrics", None);
        assert_eq!(status, 200);
        if metrics.lines().any(|line| {
            line.starts_with("praxis_http_requests_total{")
                && line.contains(r#"status_class="2xx""#)
                && line.ends_with(" 1")
        }) {
            break metrics;
        }
        assert!(
            Instant::now() < deadline,
            "request metrics must retain the committed success status"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let errors: Vec<_> = metrics
        .lines()
        .filter(|line| line.starts_with("praxis_errors_total{"))
        .collect();
    assert_eq!(errors, [r#"praxis_errors_total{type="response_size_limit"} 1"#]);

    let _status = proxy.terminate();
    let logs = proxy.logs();
    let mut causes = logs.lines().filter(|line| line.contains("response_size_limit"));
    let warning = causes.next().expect("one response limit diagnostic");
    assert!(warning.contains("status=201"), "record the status already on the wire");
    assert!(causes.next().is_none(), "the limit must be reported only once");
}
