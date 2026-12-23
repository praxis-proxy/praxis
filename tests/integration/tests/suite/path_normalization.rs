// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Request-path canonicalization as seen by the readers after admission:
//! HTTP/2 absolute URIs, retries, hedges, path and URL rewrites, cluster base
//! paths, redirects and the access log.

use std::{error::Error, time::Duration};

use praxis_core::config::Config;
use praxis_test_utils::{
    ProxyGuard, RequestLog, free_port, h2c_get_absolute, http_get, http_send, start_full_proxy,
    start_recording_backend, start_uri_echo_backend, wait_for_tcp,
};

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Result type for these tests.
type TestResult = Result<(), Box<dyn Error>>;

/// A canonical listener running `filters` ahead of a load balancer whose
/// `backend` cluster holds `endpoints`; `cluster_extra` follows the endpoint
/// list in the cluster entry.
fn canonical_yaml(filters: &str, endpoints: &[u16], cluster_extra: &str) -> String {
    let endpoints = endpoints
        .iter()
        .map(|port| format!("              - \"127.0.0.1:{port}\"\n"))
        .collect::<String>();
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
    path_normalization: canonical
filter_chains:
  - name: main
    filters:
{filters}      - filter: load_balancer
        clusters:
          - name: backend
            load_balancer_strategy: round_robin
            endpoints:
{endpoints}{cluster_extra}
insecure_options:
  allow_private_endpoints: true
"#,
        proxy_port = free_port(),
    )
}

/// The router lines sending every path to the `backend` cluster.
const ROUTE_ALL: &str =
    "      - filter: router\n        routes:\n          - path_prefix: /\n            cluster: backend\n";

/// Start a proxy with no HTTP readiness probe, so the first request each
/// endpoint records is the test's own.
fn start(yaml: &str) -> Result<ProxyGuard, Box<dyn Error>> {
    let proxy = start_full_proxy(&Config::from_yaml(yaml)?);
    wait_for_tcp(proxy.addr());
    Ok(proxy)
}

/// A raw HTTP/1.1 response with `status` and `body`.
fn response(status: u16, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The request targets a recording backend received, in order.
fn targets(log: &RequestLog) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(log
        .lock()
        .map_err(|poisoned| format!("request log poisoned: {poisoned}"))?
        .iter()
        .filter_map(|request| request.request_line.split_whitespace().nth(1).map(str::to_owned))
        .collect())
}

/// Read the access log file, waiting briefly until it holds `lines` lines.
fn read_access_log(path: &std::path::Path, lines: usize) -> String {
    for _ in 0..50 {
        let contents = std::fs::read_to_string(path).unwrap_or_default();
        if contents.lines().count() >= lines {
            return contents;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    std::fs::read_to_string(path).unwrap_or_default()
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn h2_absolute_uri_routes_by_authority_with_its_canonical_path() -> TestResult {
    let backend = start_uri_echo_backend();
    let router = "      - filter: router\n        routes:\n          - path_prefix: /\n            \
                  host: a.example\n            cluster: backend\n";
    let proxy = start(&canonical_yaml(router, &[backend.port()], ""))?;

    assert_eq!(
        h2c_get_absolute(proxy.addr(), "http://a.example//x/./%79?q=//"),
        (200, "/x/y?q=//".to_owned()),
        "the :authority still routes and the upstream sees the canonical path with the query as received"
    );
    assert_eq!(
        h2c_get_absolute(proxy.addr(), "http://b.example//x").0,
        404,
        "another authority finds no route"
    );
    Ok(())
}

#[test]
fn every_retry_attempt_carries_the_canonical_path() -> TestResult {
    let (failing, failing_log) = start_recording_backend(|_| response(503, "unavailable"));
    let (healthy, healthy_log) = start_recording_backend(|_| response(200, "ok"));
    let retry = "            retry_policy:\n              max_retries: 1\n              \
                 retriable_conditions: [status_5xx]\n";
    let proxy = start(&canonical_yaml(ROUTE_ALL, &[failing.port(), healthy.port()], retry))?;

    let raw = http_send(
        proxy.addr(),
        "GET //api/./%761 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );

    assert!(
        raw.starts_with("HTTP/1.1 200"),
        "the retry reaches the healthy endpoint: {raw}"
    );
    assert_eq!(targets(&failing_log)?, ["/api/v1"], "the first attempt is canonical");
    assert_eq!(targets(&healthy_log)?, ["/api/v1"], "the retried attempt is canonical");
    Ok(())
}

#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
#[test]
fn every_hedged_attempt_carries_the_canonical_path() -> TestResult {
    let (primary, primary_log) = start_recording_backend(|_| {
        std::thread::sleep(Duration::from_millis(500));
        response(200, "primary")
    });
    let copy = start_uri_echo_backend();
    let router = format!(
        "{ROUTE_ALL}            hedge_policy:\n              initial_requests: 1\n              \
         max_attempts: 2\n              per_try_timeout_ms: 30\n              budget_percent: 100\n"
    );
    let proxy = start(&canonical_yaml(&router, &[primary.port(), copy.port()], ""))?;

    assert_eq!(
        http_get(proxy.addr(), "//api/./%761", None),
        (200, "/api/v1".to_owned()),
        "the hedged copy answers while the primary stalls, and it carries the canonical path"
    );
    assert_eq!(targets(&primary_log)?, ["/api/v1"], "the primary attempt is canonical");
    Ok(())
}

#[test]
fn path_rewrite_strips_its_prefix_from_the_canonical_path() -> TestResult {
    let backend = start_uri_echo_backend();
    let rewrite = format!(
        "{ROUTE_ALL}      - filter: path_rewrite\n        strip_prefix: /api/v1\n        conditions:\n          \
         - when:\n              path_prefix: /api/v1\n"
    );
    let proxy = start(&canonical_yaml(&rewrite, &[backend.port()], ""))?;

    assert_eq!(
        http_get(proxy.addr(), "//api/./%761/users", None),
        (200, "/users".to_owned()),
        "path_rewrite matches and strips the canonical prefix"
    );
    Ok(())
}

#[test]
fn url_rewrite_rewrites_the_canonical_path() -> TestResult {
    let backend = start_uri_echo_backend();
    let rewrite = format!(
        "      - filter: url_rewrite\n        operations:\n          - regex_replace:\n              \
         pattern: \"^/old/(.*)\"\n              replacement: \"/new/$1\"\n{ROUTE_ALL}"
    );
    let proxy = start(&canonical_yaml(&rewrite, &[backend.port()], ""))?;

    assert_eq!(
        http_get(proxy.addr(), "/%6Fld//items/./1?q=//", None),
        (200, "/new/items/1?q=//".to_owned()),
        "url_rewrite matches and rewrites the canonical path"
    );
    Ok(())
}

#[test]
fn a_cluster_base_path_prefixes_the_canonical_path() -> TestResult {
    let backend = start_uri_echo_backend();
    let base = "            http:\n              base_path: /base\n";
    let proxy = start(&canonical_yaml(ROUTE_ALL, &[backend.port()], base))?;

    assert_eq!(
        http_get(proxy.addr(), "//a/./%62?q=1", None),
        (200, "/base/a/b?q=1".to_owned()),
        "the upstream gets the base path followed by the canonical path"
    );
    Ok(())
}

#[test]
fn a_redirect_location_uses_the_canonical_path() -> TestResult {
    let yaml = format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{port}"
    filter_chains: [main]
    path_normalization: canonical
filter_chains:
  - name: main
    filters:
      - filter: redirect
        status: 308
        location: "https://example.com${{path}}${{query}}"
"#,
        port = free_port(),
    );
    let proxy = start(&yaml)?;

    let raw = http_send(
        proxy.addr(),
        "GET //a/./%62?q=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );

    assert!(raw.starts_with("HTTP/1.1 308"), "the redirect answers: {raw}");
    assert!(
        raw.to_ascii_lowercase()
            .contains("location: https://example.com/a/b?q=1\r\n"),
        "the Location carries the canonical path: {raw}"
    );
    Ok(())
}

#[test]
fn the_access_log_records_the_canonical_path_or_the_refused_one_as_received() -> TestResult {
    let backend = start_uri_echo_backend();
    let dir = tempfile::tempdir()?;
    let log_path = dir.path().join("access.log");
    let access_log = format!(
        "      - filter: access_log\n        fields: [path, status]\n        sink:\n          type: file\n          \
         path: \"{}\"\n{ROUTE_ALL}",
        log_path.display()
    );
    let proxy = start(&canonical_yaml(&access_log, &[backend.port()], ""))?;

    assert_eq!(
        http_get(proxy.addr(), "//a/./%62", None).0,
        200,
        "the request is proxied"
    );
    assert_eq!(
        http_get(proxy.addr(), "//a%2Fb", None).0,
        400,
        "the escaped slash is refused"
    );
    let records = read_access_log(&log_path, 2)
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<serde_json::Value>, _>>()?;
    let logged: Vec<_> = records
        .iter()
        .map(|record| (record["path"].as_str(), record["status"].as_str()))
        .collect();
    assert_eq!(
        logged,
        [(Some("/a/b"), Some("200")), (Some("//a%2Fb"), Some("400"))],
        "a proxied request logs its canonical path and a refused one the path it was sent with"
    );
    Ok(())
}
