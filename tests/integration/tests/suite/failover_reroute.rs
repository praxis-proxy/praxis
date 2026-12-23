// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A request that failed over keeps the backup's address, so routing it to
//! another cluster afterwards must not send that cluster's credential there.

use std::time::{Duration, Instant};

use praxis_core::config::Config;
#[cfg(all(feature = "hyper", feature = "bandwidth"))]
use praxis_test_utils::http_post;
use praxis_test_utils::{
    free_port, http_get,
    net::backend::{start_health_toggle_backend, start_tagged_header_echo_backend},
    start_backend_with_shutdown, start_full_proxy,
};

#[test]
fn rerouting_after_failover_refuses_to_reach_the_backup_with_another_credential() {
    let primary = start_health_toggle_backend("/healthz", "primary");
    let backup = start_tagged_header_echo_backend("backup");
    let other = start_backend_with_shutdown("other");
    primary.set_healthy(false);
    let yaml = reroute_yaml(free_port(), primary.port(), backup.port(), other.port());
    let proxy = start_full_proxy(&Config::from_yaml(&yaml).expect("the config is valid"));

    let deadline = Instant::now() + Duration::from_secs(10);
    let body = loop {
        let (status, body) = http_get(proxy.addr(), "/stay", None);
        if status == 200 && body.starts_with("backup") {
            break body;
        }
        assert!(Instant::now() < deadline, "failover never happened: {status} {body}");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        !body.contains("other-secret"),
        "re-entering the same route keeps the backup and queues no credential: {body}"
    );

    let (status, body) = http_get(proxy.addr(), "/move", None);
    assert!(
        !body.contains("other-secret"),
        "the backup must not receive another cluster's credential: {body}"
    );
    assert_eq!(
        status, 503,
        "a failed-over request must not move to another cluster: {body}"
    );
}

#[cfg(all(feature = "hyper", feature = "bandwidth"))]
#[test]
fn a_failed_over_upload_survives_a_retry_on_another_backup_endpoint() {
    let primary = start_health_toggle_backend("/healthz", "primary");
    let backup = start_health_toggle_backend("/healthz", "backup");
    primary.set_healthy(false);
    let yaml = retry_yaml(free_port(), primary.port(), free_port(), backup.port());
    let proxy = start_full_proxy(&Config::from_yaml(&yaml).expect("the config is valid"));

    let deadline = Instant::now() + Duration::from_secs(10);
    while http_get(proxy.addr(), "/", None).1 != "backup" {
        assert!(Instant::now() < deadline, "failover never happened");
        std::thread::sleep(Duration::from_millis(50));
    }
    for attempt in 0..6 {
        assert_eq!(
            http_post(proxy.addr(), "/", "upload"),
            (200, "backup".to_owned()),
            "upload {attempt}: a retry within the backup must not be refused"
        );
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// `/move` is rewritten to `/other` after load balancing, and every request
/// then passes the router and load balancer a second time.
fn reroute_yaml(proxy_port: u16, primary: u16, backup: u16, other: u16) -> String {
    let health_check = r#"
    health_check: { type: http, path: "/healthz", interval_ms: 200, timeout_ms: 150, healthy_threshold: 1, unhealthy_threshold: 1 }"#;
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
insecure_options:
  allow_private_endpoints: true
  allow_private_health_checks: true
clusters:
  - name: primary
    endpoints: ["127.0.0.1:{primary}"]{health_check}
  - name: backup
    endpoints: ["127.0.0.1:{backup}"]{health_check}
filter_chains:
  - name: main
    filters:
      - filter: router
        name: routing
        routes:
          - path_prefix: "/"
            cluster: primary
          - path_prefix: "/other"
            cluster: other
      - filter: load_balancer
        clusters:
          - name: primary
            endpoints: ["127.0.0.1:{primary}"]
            fallback_cluster: backup
          - name: backup
            endpoints: ["127.0.0.1:{backup}"]
          - name: other
            endpoints: ["127.0.0.1:{other}"]
      - filter: path_rewrite
        replace:
          pattern: "^/move"
          replacement: "/other"
      - filter: request_id
        branch_chains:
          - name: again
            rejoin: routing
            max_iterations: 1
            chains:
              - name: again-filters
                filters:
                  - filter: request_id
      - filter: credential_injection
        clusters:
          - name: other
            header: x-api-key
            value: other-secret
"#
    )
}

/// Uploads are paced, so a body hook runs on them. The backup's first endpoint
/// refuses connections but its probes never mark it down, so round robin keeps
/// selecting it and the request is retried on the second.
#[cfg(all(feature = "hyper", feature = "bandwidth"))]
fn retry_yaml(proxy_port: u16, primary: u16, refusing: u16, backup: u16) -> String {
    let health_check = r#"type: http, path: "/healthz", interval_ms: 200, timeout_ms: 150, healthy_threshold: 1"#;
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
insecure_options:
  allow_private_endpoints: true
  allow_private_health_checks: true
clusters:
  - name: primary
    endpoints: ["127.0.0.1:{primary}"]
    health_check: {{ {health_check}, unhealthy_threshold: 1 }}
  - name: backup
    endpoints: ["127.0.0.1:{refusing}", "127.0.0.1:{backup}"]
    health_check: {{ {health_check}, unhealthy_threshold: 1000 }}
filter_chains:
  - name: main
    filters:
      - filter: bandwidth_limit
        mode: per_connection
        upload_bytes_per_sec: 1000000
        burst_bytes: 1000000
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: primary
      - filter: load_balancer
        clusters:
          - name: primary
            endpoints: ["127.0.0.1:{primary}"]
            fallback_cluster: backup
          - name: backup
            endpoints: ["127.0.0.1:{refusing}", "127.0.0.1:{backup}"]
            retry_policy:
              max_retries: 2
              allow_non_idempotent: true
              retriable_conditions: [connect_failure]
              backoff: {{ base_interval_ms: 1, max_interval_ms: 1 }}
"#
    )
}
