// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A mixed listener must attribute only reverse-proxied traffic to its cluster.

use std::{path::Path, sync::mpsc, time::Duration};

use praxis_core::config::Config;
use praxis_test_utils::{
    ProxyGuard, free_port, http_get, http_send, http_send_on_connection, parse_header, parse_status, start_full_proxy,
    start_recording_backend, wait_for_tcp,
};
use serde_json::{Value, json};

use super::fixtures::{ok_response, recorded, send_connect_head, wait_for_records};

#[test]
fn connect_outcomes_leave_the_routed_cluster_uncredited() {
    let (backend, requests) = start_recording_backend(|_| ok_response());
    let (destination, tunneled) = start_recording_backend(|_| ok_response());
    let (sender, events) = mpsc::sync_channel(4);
    let (receiver, _) = start_recording_backend(move |request| {
        sender
            .try_send(serde_json::from_slice::<Value>(&request.body).unwrap())
            .unwrap();
        ok_response()
    });
    let refused = tokio::net::TcpSocket::new_v4().unwrap();
    refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let closed_port = refused.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("requests.ndjson");
    let admin = format!("127.0.0.1:{}", free_port());
    let destinations = [destination.port(), closed_port];
    let proxy = mixed_listener(&log, &admin, backend.port(), receiver.port(), destinations);
    let before = http_get(&admin, "/metrics", None).1;

    for (port, status) in [(destination.port(), 200), (backend.port(), 403), (closed_port, 502)] {
        let (mut stream, response) = send_connect_head(proxy.addr(), &format!("127.0.0.1:{port}"));
        assert_eq!(response.status, Some(status), "CONNECT to port {port}");
        assert!(
            response.headers.iter().all(|(name, _)| name != "set-cookie"),
            "CONNECT {status} must not set a session cookie"
        );
        if status == 200 {
            let reply = http_send_on_connection(
                &mut stream,
                "GET /tunnel HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            assert_eq!(parse_status(&reply), 200);
        }
        drop(stream);
        let event = events.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(event["data"], json!({"status": status}));
    }

    assert_eq!(recorded(&tunneled).len(), 1);
    assert!(recorded(&requests).is_empty(), "no CONNECT should reach the cluster");
    let reply = http_send(
        proxy.addr(),
        "GET /app HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&reply), 200, "the cluster's only slot must be free");
    assert!(parse_header(&reply, "set-cookie").is_some_and(|cookie| cookie.starts_with("app_route=")));
    assert_eq!(recorded(&requests).len(), 1);
    let event = events.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(event["data"], json!({"cluster": "mixed-app", "status": 200}));

    assert_access_records(&log, backend.port());
    assert_metrics(&before, &http_get(&admin, "/metrics", None).1);
}

// ---------------------------------------------------------------------------
// Test Utilities
// ---------------------------------------------------------------------------

/// The router and load balancer select a cluster on every request.
fn mixed_listener(log: &Path, admin: &str, app: u16, events: u16, [open, closed]: [u16; 2]) -> ProxyGuard {
    let config = Config::from_yaml(&format!(
        r#"
admin:
  metrics_address: "{admin}"
listeners:
  - name: mixed
    address: "127.0.0.1:{listener}"
    filter_chains: [main]
    forward_proxy:
      enabled: true
      allow_destinations:
        - {{host: 127.0.0.1, port: {open}}}
        - {{host: 127.0.0.1, port: {closed}}}
filter_chains:
  - name: main
    filters:
      - filter: cloud_events
        on: request_complete
        destination: http://127.0.0.1:{events}/events
        source: urn:praxis:mixed
        type: request.completed
        context_fields: [cluster]
        data:
          status: {{ value: response.status, type: integer, required: true }}
          cluster: {{ value: context.cluster, type: string }}
      - filter: access_log
        fields: [method, status, cluster, upstream]
        sink: {{ type: file, path: "{log}" }}
      - filter: router
        routes: [{{path_prefix: "/", cluster: mixed-app}}]
      - filter: sticky_sessions
        clusters:
          - {{name: mixed-app, type: cookie, cookie_name: app_route, storage: local}}
      - filter: load_balancer
        clusters:
          - name: mixed-app
            endpoints: ["127.0.0.1:{app}"]
            max_connections: 1
insecure_options:
  allow_private_endpoints: true
  allow_private_upstreams: true
"#,
        listener = free_port(),
        log = log.display()
    ))
    .unwrap();
    let proxy = start_full_proxy(&config);
    wait_for_tcp(proxy.addr());
    wait_for_tcp(admin);
    proxy
}

/// Verify both completed and fallback access records against the real endpoint.
fn assert_access_records(log: &Path, app: u16) {
    let records = wait_for_records(log, 4);
    assert_eq!(records.len(), 4, "each request should emit one access record");
    for status in ["200", "403", "502"] {
        let record = records
            .iter()
            .find(|record| record["method"] == "CONNECT" && record["status"] == status)
            .unwrap_or_else(|| panic!("missing CONNECT {status} access record"));
        assert_eq!(record["cluster"], "-", "CONNECT {status} must omit the cluster");
        assert_eq!(record["upstream"], "-", "CONNECT {status} must omit the selected peer");
    }
    let get = records.iter().find(|record| record["method"] == "GET").unwrap();
    assert_eq!(get["cluster"], "mixed-app", "the GET should identify its cluster");
    assert_eq!(
        get["upstream"],
        format!("127.0.0.1:{app}"),
        "the GET should identify its peer"
    );
}

/// This binary owns the process-wide recorder. Each outcome adds exactly one sample.
fn assert_metrics(before: &str, after: &str) {
    let cluster = "cluster=\"mixed-app\"";
    assert!(
        !after
            .lines()
            .any(|line| line.contains("method=\"CONNECT\"") && line.contains(cluster)),
        "no CONNECT series should be attributed to the routed cluster"
    );
    assert!(
        after.lines().any(|line| {
            line.starts_with("praxis_http_requests_total{")
                && line.contains("method=\"GET\"")
                && line.contains(cluster)
                && line.contains("route=\"/*\"")
        }),
        "the GET should retain the cluster and route labels"
    );
    for metric in [
        "praxis_http_requests_total{",
        "praxis_http_request_duration_seconds_count{",
        "praxis_http_request_body_bytes_count{",
        "praxis_http_response_body_bytes_count{",
    ] {
        for class in ["2xx", "4xx", "5xx"] {
            let status = format!("status_class=\"{class}\"");
            let count = |scrape: &str| -> u64 {
                scrape
                    .lines()
                    .filter(|line| {
                        line.starts_with(metric)
                            && line.contains("method=\"CONNECT\"")
                            && line.contains(&status)
                            && line.contains("cluster=\"none\"")
                            && (metric.contains("body") || line.contains("route=\"unknown\""))
                    })
                    .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
                    .sum()
            };
            assert_eq!(
                count(after).checked_sub(count(before)),
                Some(1),
                "expected one CONNECT {class} sample for {metric}"
            );
        }
    }
}
