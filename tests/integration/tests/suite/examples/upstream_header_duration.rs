// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Final upstream headers and whole-request latency in the header timing example.

use std::{
    collections::HashMap,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::TcpStream,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use praxis_core::config::Config;
use praxis_test_utils::{
    Backend, PayloadResponseFraming, PayloadSpec, ProxyGuard, example_config_path, free_port, http_get, http_send,
    patch_yaml, read_http_request, spawn_raw_http_backend, start_full_proxy, start_payload_response_backend,
    start_recording_backend, wait_for_tcp,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Time held back by the backend before the final headers or the response body.
const DELAY: Duration = Duration::from_millis(150);

/// Number of upstream attempts with final headers.
const HEADER_COUNT: &str = "praxis_upstream_header_duration_seconds_count";

/// Seconds spent waiting for final headers.
const HEADER_SUM: &str = "praxis_upstream_header_duration_seconds_sum";

/// Seconds spent on the whole HTTP request.
const REQUEST_SUM: &str = "praxis_http_request_duration_seconds_sum";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn delayed_final_headers_include_the_wait_after_continue() {
    let (port, backend) = spawn_raw_http_backend(|mut stream| {
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        read_http_request(&mut stream);
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        thread::sleep(DELAY);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });
    let (proxy, admin) = example("delayed_headers", port, free_port());

    let response = http_send(
        proxy.addr(),
        "GET /api/hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(response.contains("HTTP/1.1 200") && response.ends_with("ok"));
    backend.join().unwrap();

    let metrics = scrape_until(&admin, "delayed_headers", REQUEST_SUM);
    assert_eq!(sample(&metrics, HEADER_COUNT), Some("1"), "100 is interim");
    assert!(seconds(&metrics, HEADER_SUM) >= DELAY.as_secs_f64());
    assert!(seconds(&metrics, REQUEST_SUM) >= seconds(&metrics, HEADER_SUM));
}

#[test]
fn header_duration_includes_the_streaming_upload() {
    let (started, uploading) = mpsc::channel();
    let (port, backend) = spawn_raw_http_backend(move |stream| reply_after_upload(stream, &started));
    let (proxy, admin) = example("slow_upload", port, free_port());
    let mut client = TcpStream::connect(proxy.addr()).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client
        .write_all(b"POST /api/hello HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\na")
        .unwrap();
    uploading.recv_timeout(Duration::from_secs(5)).unwrap();
    thread::sleep(DELAY);
    client.write_all(b"b").unwrap();
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 204"));
    backend.join().unwrap();

    let metrics = scrape_until(&admin, "slow_upload", REQUEST_SUM);
    assert_eq!(sample(&metrics, HEADER_COUNT), Some("1"));
    assert!(seconds(&metrics, HEADER_SUM) >= DELAY.as_secs_f64());
}

#[test]
fn waiting_for_the_response_body_only_increases_total_duration() {
    let body = PayloadSpec::padded(2, b"ok", b"", b' ').unwrap();
    let mut backend = start_payload_response_backend(body, PayloadResponseFraming::Fixed, Some(0));
    let (proxy, admin) = example("delayed_body", backend.port, free_port());
    let addr = proxy.addr().to_owned();
    let client = thread::spawn(move || http_get(&addr, "/api/hello", None));

    assert_eq!(backend.prefix_written.recv_timeout(Duration::from_secs(5)).unwrap(), 0);
    let paused = scrape_until(&admin, "delayed_body", HEADER_SUM);
    assert_eq!(sample(&paused, HEADER_COUNT), Some("1"), "headers already arrived");
    assert_eq!(sample(&paused, REQUEST_SUM), None, "the request is still live");

    thread::sleep(DELAY);
    backend.resume();
    assert_eq!(client.join().unwrap(), (200, "ok".to_owned()));
    let done = scrape_until(&admin, "delayed_body", REQUEST_SUM);
    assert_eq!(sample(&done, HEADER_COUNT), Some("1"));
    assert_eq!(sample(&done, HEADER_SUM), sample(&paused, HEADER_SUM));
    assert!(seconds(&done, REQUEST_SUM) >= seconds(&done, HEADER_SUM) + DELAY.as_secs_f64());
}

#[test]
fn a_retried_503_and_a_success_each_add_a_sample() {
    let primary = Backend::status(503, "unavailable").start_with_shutdown();
    let alternate = Backend::fixed("recovered").start_with_shutdown();
    let (proxy, admin) = example("retried_headers", primary.port(), alternate.port());

    let response = http_get(proxy.addr(), "/api/hello", None);
    assert_eq!(response, (200, "recovered".to_owned()));
    let metrics = scrape_until(&admin, "retried_headers", REQUEST_SUM);
    assert_eq!(sample(&metrics, HEADER_COUNT), Some("2"));
    assert_eq!(
        sample(&metrics, "praxis_http_request_duration_seconds_count"),
        Some("1")
    );
}

#[test]
fn disconnect_before_headers_adds_no_sample() {
    let (backend, requests) = start_recording_backend(|_| Vec::new());
    let (proxy, admin) = example("missing_headers", backend.port(), free_port());

    let (status, _) = http_get(proxy.addr(), "/api/hello", None);
    assert_eq!(status, 502, "the proxy answers the disconnected request");
    assert_eq!(requests.lock().unwrap().len(), 1);
    let metrics = scrape_until(&admin, "missing_headers", REQUEST_SUM);
    assert_eq!(sample(&metrics, HEADER_COUNT), None);
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Signal when the first request byte reaches the backend and reply immediately after the second.
fn reply_after_upload(mut stream: TcpStream, started: &mpsc::Sender<()>) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    while line != "\r\n" {
        line.clear();
        assert_ne!(
            reader.read_line(&mut line).unwrap(),
            0,
            "upload closed before its headers"
        );
    }
    let mut byte = [0];
    reader.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"a", "expected the first upload byte before the hold");
    started.send(()).unwrap();
    reader.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"b", "expected the final upload byte after the hold");
    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .unwrap();
}

/// Run the example with a distinct cluster per test in the process-wide recorder.
fn example(cluster: &str, primary: u16, alternate: u16) -> (ProxyGuard, String) {
    let admin = free_port();
    let ports = HashMap::from([
        ("127.0.0.1:3000", primary),
        ("127.0.0.1:3001", alternate),
        ("127.0.0.1:9902", admin),
    ]);
    let yaml = std::fs::read_to_string(example_config_path("observability/upstream-header-duration.yaml")).unwrap();
    let patched = patch_yaml(&yaml, free_port(), &ports).replace("header_timing", cluster);
    let Ok(config) = Config::from_yaml(&patched) else {
        panic!("invalid header duration example")
    };
    let proxy = start_full_proxy(&config);
    let admin = format!("127.0.0.1:{admin}");
    wait_for_tcp(proxy.addr());
    wait_for_tcp(&admin);
    (proxy, admin)
}

/// Poll for a sample because request completion can follow the client's last read.
fn scrape_until(admin: &str, cluster: &str, name: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let label = format!("cluster=\"{cluster}\"");
    loop {
        let (status, body) = http_get(admin, "/metrics", None);
        assert_eq!(status, 200, "scrape");
        let metrics = body
            .lines()
            .filter(|line| line.contains(&label))
            .collect::<Vec<_>>()
            .join("\n");
        if sample(&metrics, name).is_some() {
            return metrics;
        }
        assert!(Instant::now() < deadline, "missing {name} for {cluster}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Value of a labeled series in one cluster's scrape.
fn sample<'scrape>(metrics: &'scrape str, name: &str) -> Option<&'scrape str> {
    metrics.lines().find_map(|line| {
        let (metric, labels) = line.split_once('{')?;
        (metric == name).then(|| labels.rsplit_once(' ').unwrap().1)
    })
}

/// Read the sum of a duration summary.
fn seconds(metrics: &str, name: &str) -> f64 {
    sample(metrics, name).unwrap().parse().unwrap()
}
