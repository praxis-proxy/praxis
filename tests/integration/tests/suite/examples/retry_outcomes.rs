// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Upstream attempts and the final client status in the retry-outcomes example.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use praxis_core::{config::Config, connectivity::peer::seed_dns};
use praxis_test_utils::{
    BackendGuard, RequestLog, example_config_path, free_port, http_get, patch_yaml, start_full_proxy,
    start_recording_backend, wait_for_tcp,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn first_attempt_success_has_no_retry_outcome() {
    check_request("first_success", Some(200), 503, 200, 1);
}

#[test]
fn retry_recovers_from_a_503() {
    check_request("retry_recovery", Some(503), 200, 200, 2);
}

#[test]
fn three_503s_produce_one_failed_request_despite_two_successful_connections() {
    check_request("retry_exhaustion", Some(503), 503, 503, 3);
}

#[test]
fn a_refused_connection_counts_even_when_only_the_retry_reaches_a_backend() {
    check_request("retry_refusal", None, 200, 200, 1);
}

#[test]
fn a_retry_stopped_during_peer_selection_counts_only_the_first_attempt() {
    let (primary, first_log) = backend(503);
    let (alternate, second_log) = backend(200);
    let host = "undialed.retry.test";
    seed_dns(host, &[std::net::Ipv4Addr::LOCALHOST.into()]);

    let (status, metrics) = send_request("undialed_retry", primary.port(), host, alternate.port());

    assert_eq!(status, 502, "the resolved loopback address is refused before dialing");
    assert_eq!(first_log.lock().unwrap().len(), 1);
    assert!(second_log.lock().unwrap().is_empty());
    assert_eq!(count(&metrics, "praxis_upstream_attempts_total", ""), 1);
    assert_eq!(count(&metrics, "praxis_http_retried_requests_total", ""), 0);
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Send one GET with a distinct cluster in the process-wide recorder.
/// An absent first backend refuses its connection.
fn check_request(cluster: &str, first: Option<u16>, second: u16, expected_status: u16, expected_deliveries: usize) {
    let primary = first.map(backend);
    let (alternate, alternate_log) = backend(second);
    let first_port = primary.as_ref().map_or_else(free_port, |(guard, _)| guard.port());
    let (status, metrics) = send_request(cluster, first_port, "127.0.0.1", alternate.port());

    assert_eq!(status, expected_status, "client response");
    let deliveries =
        primary.as_ref().map_or(0, |(_, log)| log.lock().unwrap().len()) + alternate_log.lock().unwrap().len();
    assert_eq!(
        deliveries, expected_deliveries,
        "HTTP requests received by both backends"
    );
    let refusals = usize::from(primary.is_none());
    let retries = deliveries + refusals - 1;

    assert_eq!(
        count(&metrics, "praxis_upstream_connect_failures_total", ""),
        refusals,
        "refused connections"
    );
    assert_eq!(
        count(&metrics, "praxis_upstream_attempts_total", "attempt=\"initial\""),
        1,
        "one initial attempt per client request"
    );
    assert_eq!(
        count(&metrics, "praxis_upstream_attempts_total", "attempt=\"retry\""),
        retries,
        "retry attempts include refused connections"
    );
    assert_eq!(
        count(&metrics, "praxis_upstream_requests_total", ""),
        1,
        "the endpoint counter counts the answered request once"
    );
    assert_eq!(
        count(&metrics, "praxis_upstream_retries_total", "result=\"success\""),
        retries,
        "a retry connection succeeds even if the upstream returns 503"
    );
    let outcomes = usize::from(retries > 0);
    let client_class = format!("status_class=\"{}xx\"", status / 100);
    assert_eq!(
        count(&metrics, "praxis_http_retried_requests_total", ""),
        outcomes,
        "only a retried request adds an outcome"
    );
    assert_eq!(
        count(&metrics, "praxis_http_retried_requests_total", &client_class),
        outcomes,
        "the final outcome must match the client's status"
    );
}

/// Run the example on loopback ports with the chosen second host.
fn send_request(cluster: &str, first: u16, host: &str, second: u16) -> (u16, String) {
    let admin_port = free_port();
    let ports = HashMap::from([
        ("127.0.0.1:3001", first),
        ("127.0.0.1:3002", second),
        ("127.0.0.1:9902", admin_port),
    ]);
    let yaml = std::fs::read_to_string(example_config_path("observability/retry-outcomes.yaml")).unwrap();
    let patched = patch_yaml(&yaml, free_port(), &ports)
        .replace("retry_backend", cluster)
        .replace(&format!(r#""127.0.0.1:{second}""#), &format!(r#""{host}:{second}""#));
    let proxy = start_full_proxy(&Config::from_yaml(&patched).unwrap());
    let admin = format!("127.0.0.1:{admin_port}");
    wait_for_tcp(proxy.addr());
    wait_for_tcp(&admin);

    let (status, _) = http_get(proxy.addr(), "/", None);
    (status, completed_metrics(&admin, cluster))
}

/// Record each complete HTTP request before returning a fixed status.
fn backend(status: u16) -> (BackendGuard, RequestLog) {
    start_recording_backend(move |_| {
        format!("HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
    })
}

/// Wait for the completion hook, which can run after the client sees its status.
fn completed_metrics(admin: &str, cluster: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let label = format!("cluster=\"{cluster}\"");
    let scrape = || {
        let (status, body) = http_get(admin, "/metrics", None);
        assert_eq!(status, 200, "scrape");
        body.lines()
            .filter(|line| line.contains(&label))
            .collect::<Vec<_>>()
            .join("\n")
    };
    loop {
        if count(&scrape(), "praxis_http_requests_total", "") > 0 {
            // The first scrape can span updates to different counter shards.
            return scrape();
        }
        assert!(Instant::now() < deadline, "missing request completion for {cluster}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Sum the matching counter samples for this request's cluster.
fn count(samples: &str, name: &str, label: &str) -> usize {
    samples
        .lines()
        .filter(|line| line.starts_with(name) && line.contains(label))
        .map(|line| line.rsplit_once(' ').unwrap().1.parse::<usize>().unwrap())
        .sum()
}
