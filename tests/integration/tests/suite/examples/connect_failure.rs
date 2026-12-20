// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional coverage of the embedded connection-failure routing example.

#[path = "../../../../../crates/server/examples/connect_failure/router.rs"]
mod router;

use std::{
    io::{Read as _, Write as _},
    sync::atomic::Ordering,
    thread,
    time::Duration,
};

use praxis_core::config::Config;
use praxis_test_utils::{
    free_port, http_send, parse_body, parse_header, parse_status, start_echo_backend, start_header_echo_backend,
    start_proxy_with_registry,
};

#[test]
fn example_replays_a_post_body_on_the_compatible_backup() {
    let backend = start_echo_backend();
    let config = configuration(free_port(), backend.port());
    let proxy = start_proxy_with_registry(&config, &router::registry().unwrap());
    let request =
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    let response = http_send(proxy.addr(), request);
    assert_eq!(
        parse_status(&response),
        200,
        "backup should serve the failed primary's POST"
    );
    assert_eq!(parse_body(&response), "hello", "the retained body must be complete");
    assert_eq!(parse_header(&response, "x-example-cluster").as_deref(), Some("backup"));
}

#[test]
fn backup_response_does_not_inherit_the_failed_clusters_provider() {
    let backend = start_echo_backend();
    let (_reservation, primary) = praxis_test_utils::refusing_addr();
    let mut config = configuration(primary.port(), backend.port());
    let lb = format!(
        "filter: load_balancer\nclusters:\n  - name: primary\n    endpoints: ['{primary}']\n    http: {{application_provider: east}}"
    );
    config.filter_chains[0].filters.push(serde_yaml::from_str(&lb).unwrap());
    let proxy = start_proxy_with_registry(&config, &router::registry().unwrap());
    let response = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&response), 200);
    assert_eq!(parse_header(&response, "x-example-cluster").as_deref(), Some("backup"));
    assert_eq!(parse_header(&response, "x-example-provider"), None);
}

#[test]
fn example_replaces_destination_headers_before_forwarding() {
    let backend = start_header_echo_backend();
    let config = configuration(free_port(), backend.port());
    let proxy = start_proxy_with_registry(&config, &router::registry().unwrap());
    let response = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer primary-only\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&response), 200);
    let body = parse_body(&response).to_ascii_lowercase();
    assert!(
        !body.contains("authorization"),
        "the primary's credential must not reach the backup: {body}"
    );
    assert!(
        body.contains("x-example-destination: backup"),
        "the backup must receive its own routing header: {body}"
    );
}

#[test]
fn example_client_nominations_cannot_remove_the_backups_routing_header() {
    let backend = start_header_echo_backend();
    let config = configuration(free_port(), backend.port());
    let proxy = start_proxy_with_registry(&config, &router::registry().unwrap());
    let response = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close, x-example-destination\r\n\r\n",
    );
    assert_eq!(parse_status(&response), 200);
    assert!(
        parse_body(&response)
            .to_ascii_lowercase()
            .contains("x-example-destination: backup")
    );
}

#[test]
fn example_does_not_retry_an_http_error_on_the_backup() {
    let backend = praxis_test_utils::Backend::status(503, "busy").start();
    let config = configuration(backend, free_port());
    let proxy = start_proxy_with_registry(&config, &router::registry().unwrap());
    let response = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&response), 503, "the primary's response must survive");
    assert_eq!(parse_header(&response, "x-example-cluster").as_deref(), Some("primary"));
}

#[test]
fn example_never_replays_a_post_that_the_primary_already_received() {
    let (listener, primary) = praxis_test_utils::bind_unique_port();
    let worker = thread::spawn(move || {
        loop {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                head.extend_from_slice(&byte);
            }
            if !head.starts_with(b"POST ") {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .unwrap();
                continue;
            }
            let mut body = [0; 5];
            stream.read_exact(&mut body).unwrap();
            return body;
        }
    });
    let (backup, hits) = praxis_test_utils::start_request_counting_backend("must not be reached");
    let config = configuration(primary, backup.port());
    let proxy = start_proxy_with_registry(&config, &router::registry().unwrap());
    let response = http_send(
        proxy.addr(),
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    assert_eq!(parse_status(&response), 502);
    assert_eq!(
        worker.join().unwrap(),
        *b"hello",
        "the primary received the entire POST"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the request must never be replayed at the backup"
    );
}

#[test]
fn example_exhausts_its_original_retry_limit_when_both_destinations_are_down() {
    let (_primary_reservation, primary) = praxis_test_utils::refusing_addr();
    let (_backup_reservation, backup) = praxis_test_utils::refusing_addr();
    let config = configuration(primary.port(), backup.port());
    let proxy = start_proxy_with_registry(&config, &router::registry().unwrap());
    let response = http_send(
        proxy.addr(),
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&response), 502, "a failed backup must end the request");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Load the checked-in example with isolated primary, backup and listener ports.
fn configuration(primary: u16, backup: u16) -> Config {
    praxis_test_utils::load_example_config(
        "traffic-management/connect-failure-reselection.yaml",
        free_port(),
        [("127.0.0.1:8081", primary), ("127.0.0.1:8082", backup)].into(),
    )
}
