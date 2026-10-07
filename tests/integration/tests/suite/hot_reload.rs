// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Integration tests for hot config reload.

use std::{
    io::{BufRead as _, BufReader, Write as _},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use praxis_test_utils::{
    PraxisProcess,
    net::{
        backend::{start_backend_with_shutdown, start_slow_backend},
        http_client::{http_get, http_post},
        port::free_port,
    },
    start_reloadable_proxy,
};
#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
use praxis_test_utils::{
    TestCertificates,
    net::http_client::{http_send, parse_body, parse_header, parse_status},
    start_counting_tls_backend,
};

/// Poll `GET path` until `pred(status, body)` holds, returning the last
/// observed response (after ~15s if the predicate never holds, so the
/// caller's assertion produces a clear diff).
///
/// Hot reload is applied asynchronously by the file watcher (500ms debounce
/// then pipeline rebuild). Under coverage instrumentation the apply can exceed
/// any fixed settle window, so a post-reload assertion must poll for the new
/// behavior rather than race a single request. This does not mask failures:
/// if the reload never takes effect the poll times out and the last (wrong)
/// response is returned for the assertion to reject.
fn get_eventually(addr: &str, path: &str, pred: impl Fn(u16, &str) -> bool) -> (u16, String) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (status, body) = http_get(addr, path, None);
        if pred(status, &body) || Instant::now() >= deadline {
            return (status, body);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---------------------------------------------------------------------------
// Core Reload
// ---------------------------------------------------------------------------

#[test]
fn reload_route_change_shifts_traffic() {
    let backend1 = start_backend_with_shutdown("backend1");
    let backend2 = start_backend_with_shutdown("backend2");
    let proxy_port = free_port();

    let yaml = proxy_yaml(proxy_port, backend1.port());
    let proxy = start_reloadable_proxy(&yaml);

    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200, "initial request should succeed");
    assert_eq!(body, "backend1", "should route to backend1 initially");

    proxy.write_config(&proxy_yaml(proxy_port, backend2.port()));

    let (status, body) = get_eventually(proxy.addr(), "/", |_, b| b == "backend2");
    assert_eq!(status, 200, "reloaded request should succeed");
    assert_eq!(body, "backend2", "should route to backend2 after reload");
}

#[test]
fn reload_adding_health_checks_restarts_health_tasks() {
    let (backend, probe_events) = ProbeBackend::start();
    let proxy_port = free_port();
    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, backend.port()));
    let addr = format!("127.0.0.1:{proxy_port}");

    let (status, body) = http_get(&addr, "/", None);
    assert_eq!(status, 200, "initial request should succeed");
    assert_eq!(body, "healthy-backend", "initial route should hit the backend");
    assert!(
        probe_events.try_recv().is_err(),
        "no health probes should run before reload"
    );

    proxy.write_config(&health_checked_yaml(proxy_port, backend.port()));
    probe_events
        .recv_timeout(Duration::from_secs(15))
        .expect("reload must start the dedicated HTTP health probe");

    let (status, body) = get_eventually(&addr, "/", |code, b| code == 200 && b == "healthy-backend");
    assert_eq!(
        status, 200,
        "requests should keep succeeding after the health-check reload"
    );
    assert_eq!(
        body, "healthy-backend",
        "the health-checked cluster should keep serving"
    );
}

#[test]
fn reload_endpoint_swap_shifts_traffic() {
    let backend1 = start_backend_with_shutdown("endpoint-a");
    let backend2 = start_backend_with_shutdown("endpoint-b");
    let proxy_port = free_port();

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, backend1.port()));

    let (_, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(body, "endpoint-a", "should hit endpoint-a initially");

    proxy.write_config(&proxy_yaml(proxy_port, backend2.port()));

    let (_, body) = get_eventually(proxy.addr(), "/", |_, b| b == "endpoint-b");
    assert_eq!(body, "endpoint-b", "should hit endpoint-b after reload");
}

#[test]
fn reload_adds_filter() {
    let backend = start_backend_with_shutdown("proxied");
    let proxy_port = free_port();

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, backend.port()));

    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200);
    assert_eq!(body, "proxied", "should proxy to backend initially");

    proxy.write_config(&static_yaml(proxy_port, "intercepted"));

    let (status, body) = get_eventually(proxy.addr(), "/", |_, b| b == "intercepted");
    assert_eq!(status, 200);
    assert_eq!(
        body, "intercepted",
        "static_response filter should intercept after reload"
    );
}

#[cfg(feature = "basic-auth-filter")]
#[test]
fn reload_with_deprecated_filter_warns_and_applies() {
    let proxy_port = free_port();
    let address = format!("127.0.0.1:{proxy_port}");
    let proxy = PraxisProcess::spawn_with_env(&static_yaml(proxy_port, "before"), &address, &[("RUST_LOG", "info")]);
    wait_for_process_log(&proxy, "config file watcher started");

    proxy.write_config(&deprecated_basic_auth_yaml(proxy_port));
    let logs = wait_for_process_log(&proxy, "candidate configuration contains deprecated settings");
    assert!(
        logs.contains("basic_auth"),
        "warning should name the deprecated filter: {logs}"
    );
    assert!(
        logs.contains("listener=\"default\""),
        "warning should name its listener: {logs}"
    );

    let (status, _) = get_eventually(&address, "/", |code, _| code == 401);
    assert_eq!(
        status, 401,
        "reload should apply basic_auth without rejecting the config"
    );
}

#[test]
fn reload_removes_filter() {
    let backend = start_backend_with_shutdown("backend-response");
    let proxy_port = free_port();

    let proxy = start_reloadable_proxy(&static_yaml(proxy_port, "static-body"));

    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200);
    assert_eq!(body, "static-body", "static_response should serve initially");

    proxy.write_config(&proxy_yaml(proxy_port, backend.port()));

    let (status, body) = get_eventually(proxy.addr(), "/", |_, b| b == "backend-response");
    assert_eq!(status, 200);
    assert_eq!(
        body, "backend-response",
        "should proxy to backend after removing static_response"
    );
}

// ---------------------------------------------------------------------------
// Error Resilience
// ---------------------------------------------------------------------------

#[test]
fn reload_invalid_yaml_keeps_old_config() {
    let backend = start_backend_with_shutdown("original");
    let proxy_port = free_port();

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, backend.port()));

    let (_, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(body, "original", "initial request works");

    proxy.reload("invalid: [[[yaml syntax");

    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200, "should still serve after invalid config");
    assert_eq!(body, "original", "should use old pipeline after invalid config");
}

#[test]
#[cfg_attr(coverage, ignore = "spawns the proxy binary")]
fn reload_incompatible_buffered_request_limits_keeps_old_config_then_recovers() {
    let original = start_backend_with_shutdown("original");
    let replacement = start_backend_with_shutdown("replacement");
    let proxy_port = free_port();
    let addr = format!("127.0.0.1:{proxy_port}");
    let proxy = PraxisProcess::spawn_with_env(
        &buffered_request_yaml(proxy_port, original.port(), 8192),
        &addr,
        &[("RUST_LOG", "info")],
    );
    wait_for_process_log(&proxy, "config file watcher started");
    let payload = format!(r#"{{"model":"test","padding":"{}"}}"#, "x".repeat(6000));
    assert_eq!(http_post(&addr, "/", &payload), (200, "original".to_owned()));

    proxy.write_config(&buffered_request_yaml(proxy_port, replacement.port(), 4096));
    let logs = wait_for_process_log(&proxy, "config reload failed: pipeline build error");
    assert!(logs.contains("body_limits.max_request_bytes (8192)"), "{logs}");
    assert!(logs.contains("body_limits.max_buffer_bytes (4096)"), "{logs}");
    assert_eq!(
        http_post(&addr, "/", &payload),
        (200, "original".to_owned()),
        "rejected reload must retain both the old route and the old request limit"
    );

    proxy.write_config(&buffered_request_yaml(proxy_port, replacement.port(), 8192));
    assert_eq!(
        get_eventually(&addr, "/", |status, body| status == 200 && body == "replacement"),
        (200, "replacement".to_owned())
    );
    assert_eq!(http_post(&addr, "/", &payload), (200, "replacement".to_owned()));
}

#[test]
fn reload_unknown_filter_keeps_old_config() {
    let backend = start_backend_with_shutdown("still-here");
    let proxy_port = free_port();

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, backend.port()));

    let bad_yaml = format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: nonexistent_filter_xyz
"#
    );

    proxy.reload(&bad_yaml);

    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200, "should still serve after bad filter config");
    assert_eq!(body, "still-here", "old pipeline preserved");
}

#[test]
fn reload_recovers_after_invalid_then_valid() {
    let backend1 = start_backend_with_shutdown("v1");
    let backend2 = start_backend_with_shutdown("v2");
    let proxy_port = free_port();

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, backend1.port()));

    let (_, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(body, "v1");

    proxy.reload("garbage");

    let (_, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(body, "v1", "still serving v1 after garbage config");

    proxy.write_config(&proxy_yaml(proxy_port, backend2.port()));

    let (_, body) = get_eventually(proxy.addr(), "/", |_, b| b == "v2");
    assert_eq!(body, "v2", "should recover and serve v2 after valid config");
}

#[cfg(feature = "fallback-cluster")]
#[test]
#[cfg_attr(coverage, ignore = "spawns the proxy binary")]
fn reload_invalid_fallback_cluster_keeps_old_failover() {
    use praxis_test_utils::net::backend::start_health_toggle_backend;

    let primary = start_health_toggle_backend("/healthz", "primary");
    let backup = start_health_toggle_backend("/healthz", "backup");
    let proxy_port = free_port();
    let addr = format!("127.0.0.1:{proxy_port}");
    let proxy = PraxisProcess::spawn_with_env(
        &failover_yaml(proxy_port, primary.port(), backup.port(), "backup"),
        &addr,
        &[("RUST_LOG", "info")],
    );
    wait_for_process_log(&proxy, "config file watcher started");

    let (status, body) = get_eventually(&addr, "/", |code, b| code == 200 && b == "primary");
    assert_eq!((status, body.as_str()), (200, "primary"), "the healthy primary serves");

    proxy.write_config(&failover_yaml(proxy_port, backup.port(), primary.port(), "missing"));
    let logs = wait_for_process_log(&proxy, "fallback_cluster 'missing' is not defined");
    assert!(logs.contains("config reload failed"), "{logs}");

    let (status, body) = http_get(&addr, "/", None);
    assert_eq!(status, 200, "should still serve after the invalid fallback config");
    assert_eq!(
        body, "primary",
        "swapped endpoints would move traffic to the backup backend if the reload applied; the undefined fallback target must reject it, so the old pipeline keeps serving"
    );

    primary.set_healthy(false);
    let (status, body) = get_eventually(&addr, "/", |code, b| code == 200 && b == "backup");
    assert_eq!(
        (status, body.as_str()),
        (200, "backup"),
        "the old pipeline still fails over once its primary is down"
    );
}

// ---------------------------------------------------------------------------
// In-Flight Safety
// ---------------------------------------------------------------------------

#[test]
fn reload_mid_flight_old_request_completes_with_old_pipeline() {
    let slow_port = start_slow_backend("slow-response", Duration::from_secs(2));
    let fast_backend = start_backend_with_shutdown("fast-response");
    let proxy_port = free_port();

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, slow_port));
    let proxy_addr = proxy.addr().to_owned();

    let in_flight = std::thread::spawn(move || http_get(&proxy_addr, "/", None));

    std::thread::sleep(Duration::from_millis(200));

    proxy.write_config(&proxy_yaml(proxy_port, fast_backend.port()));

    let (status, body) = get_eventually(proxy.addr(), "/", |_, b| b == "fast-response");
    assert_eq!(status, 200);
    assert_eq!(body, "fast-response", "new request should use new pipeline");

    let (old_status, old_body) = in_flight.join().expect("in-flight thread panicked");
    assert_eq!(old_status, 200);
    assert_eq!(
        old_body, "slow-response",
        "in-flight request should complete with old pipeline"
    );
}

// ---------------------------------------------------------------------------
// Stateful Filter Reset
// ---------------------------------------------------------------------------

#[test]
fn reload_resets_rate_limit_bucket() {
    let backend = start_backend_with_shutdown("before-reload");
    let reloaded_backend = start_backend_with_shutdown("after-reload");
    let proxy_port = free_port();

    let yaml = rate_limit_yaml(proxy_port, backend.port(), 0.001, 5);
    let proxy = start_reloadable_proxy(&yaml);

    for i in 0..4 {
        let (s, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(s, 200, "request {i} should be within burst");
        assert_eq!(body, "before-reload", "initial burst must use the original backend");
    }

    let (s_limited, _) = http_get(proxy.addr(), "/", None);
    assert_eq!(s_limited, 429, "should be rate limited after burst exhausted");

    proxy.write_config(&rate_limit_yaml(proxy_port, reloaded_backend.port(), 0.001, 5));

    let (s_after, body_after) = get_eventually(proxy.addr(), "/", |s, body| s == 200 && body == "after-reload");
    assert_eq!(s_after, 200, "after reload, rate limit bucket should be fresh");
    assert_eq!(
        body_after, "after-reload",
        "fresh token must come from the reloaded pipeline"
    );

    for i in 0..4 {
        let (status, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(status, 200, "fresh bucket must have four remaining tokens: request {i}");
        assert_eq!(body, "after-reload", "remaining burst must use the reloaded backend");
    }
    let (s_limited_after, _) = http_get(proxy.addr(), "/", None);
    assert_eq!(
        s_limited_after, 429,
        "fresh bucket must still enforce its five-token burst"
    );
}

#[test]
fn reload_swaps_backend_with_circuit_breaker() {
    let backend1 = start_backend_with_shutdown("cb-v1");
    let backend2 = start_backend_with_shutdown("cb-v2");
    let proxy_port = free_port();

    let cb_yaml = |endpoint_port: u16| {
        format!(
            r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: circuit_breaker
        clusters:
          - name: backend
            consecutive_failures: 3
            recovery_window_secs: 300
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{endpoint_port}"
insecure_options:
  allow_private_endpoints: true
"#
        )
    };

    let proxy = start_reloadable_proxy(&cb_yaml(backend1.port()));

    let (s1, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(s1, 200, "initial request should succeed");
    assert_eq!(body, "cb-v1");

    proxy.write_config(&cb_yaml(backend2.port()));

    let (s2, body) = get_eventually(proxy.addr(), "/", |_, b| b == "cb-v2");
    assert_eq!(s2, 200, "reloaded circuit breaker should be closed (fresh state)");
    assert_eq!(body, "cb-v2", "should route to new backend after reload");
}

// ---------------------------------------------------------------------------
// Restart-Required Detection
// ---------------------------------------------------------------------------

#[test]
fn reload_listener_address_change_keeps_old_address() {
    let backend = start_backend_with_shutdown("served");
    let proxy_port = free_port();
    let new_port = free_port();

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, backend.port()));

    let (_, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(body, "served");

    proxy.reload(&proxy_yaml(new_port, backend.port()));

    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200, "old address should still serve after address change");
    assert_eq!(body, "served", "old pipeline still active on old address");
}

// ---------------------------------------------------------------------------
// Operational Scenarios
// ---------------------------------------------------------------------------

#[test]
fn reload_rolling_deploy_v1_to_v2() {
    let v1 = start_backend_with_shutdown("v1");
    let v2 = start_backend_with_shutdown("v2");
    let proxy_port = free_port();

    let both_yaml = |p1: u16, p2: u16| {
        format!(
            r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{p1}"
              - "127.0.0.1:{p2}"
insecure_options:
  allow_private_endpoints: true
"#
        )
    };

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, v1.port()));

    for _ in 0..3 {
        let (s, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(s, 200);
        assert_eq!(body, "v1", "all traffic should go to v1 initially");
    }

    proxy.write_config(&both_yaml(v1.port(), v2.port()));

    // Wait for the canary config to take effect (v2 becomes reachable), then
    // confirm both backends receive traffic during the canary phase.
    get_eventually(proxy.addr(), "/", |_, b| b == "v2");
    let mut saw_v1 = false;
    let mut saw_v2 = false;
    for _ in 0..20 {
        let (s, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(s, 200);
        match body.as_str() {
            "v1" => saw_v1 = true,
            "v2" => saw_v2 = true,
            other => panic!("unexpected response: {other}"),
        }
    }
    assert!(
        saw_v1 && saw_v2,
        "both v1 and v2 should receive traffic during canary phase"
    );

    proxy.write_config(&proxy_yaml(proxy_port, v2.port()));

    // Wait for the rollout to complete: v1 must leave the rotation. Poll until a
    // run of consecutive responses is all v2, so a lingering canary hit does not
    // race the assertion.
    let deadline = Instant::now() + Duration::from_secs(15);
    let converged = loop {
        let all_v2 = (0..5).all(|_| {
            let (s, body) = http_get(proxy.addr(), "/", None);
            assert_eq!(s, 200);
            body == "v2"
        });
        if all_v2 || Instant::now() >= deadline {
            break all_v2;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(converged, "all traffic should go to v2 after completing rollout");
}

#[test]
fn reload_multiple_successive_changes() {
    let b1 = start_backend_with_shutdown("iteration-1");
    let b2 = start_backend_with_shutdown("iteration-2");
    let b3 = start_backend_with_shutdown("iteration-3");
    let b4 = start_backend_with_shutdown("iteration-4");
    let proxy_port = free_port();

    let proxy = start_reloadable_proxy(&proxy_yaml(proxy_port, b1.port()));

    let (_, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(body, "iteration-1");

    proxy.write_config(&proxy_yaml(proxy_port, b2.port()));
    let (_, body) = get_eventually(proxy.addr(), "/", |_, b| b == "iteration-2");
    assert_eq!(body, "iteration-2", "second config should take effect");

    proxy.write_config(&proxy_yaml(proxy_port, b3.port()));
    let (_, body) = get_eventually(proxy.addr(), "/", |_, b| b == "iteration-3");
    assert_eq!(body, "iteration-3", "third config should take effect");

    proxy.reload("broken yaml [[[");
    let (_, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(body, "iteration-3", "invalid reload should keep iteration-3");

    proxy.write_config(&proxy_yaml(proxy_port, b4.port()));
    let (_, body) = get_eventually(proxy.addr(), "/", |_, b| b == "iteration-4");
    assert_eq!(body, "iteration-4", "fourth config should take effect after recovery");
}

#[test]
fn reload_adds_new_route() {
    let api_backend = start_backend_with_shutdown("api-response");
    let health_backend = start_backend_with_shutdown("health-ok");
    let proxy_port = free_port();

    let single_route = format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/api/"
            cluster: api
      - filter: load_balancer
        clusters:
          - name: api
            endpoints:
              - "127.0.0.1:{api_port}"
insecure_options:
  allow_private_endpoints: true
"#,
        api_port = api_backend.port()
    );

    let proxy = start_reloadable_proxy(&single_route);

    let (s, body) = http_get(proxy.addr(), "/api/data", None);
    assert_eq!(s, 200);
    assert_eq!(body, "api-response", "api route should work");

    let (s, _) = http_get(proxy.addr(), "/health/check", None);
    assert!(s == 404 || s == 502, "health route should not exist yet: {s}");

    let two_routes = format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/api/"
            cluster: api
          - path_prefix: "/health/"
            cluster: health
      - filter: load_balancer
        clusters:
          - name: api
            endpoints:
              - "127.0.0.1:{api_port}"
          - name: health
            endpoints:
              - "127.0.0.1:{health_port}"
insecure_options:
  allow_private_endpoints: true
"#,
        api_port = api_backend.port(),
        health_port = health_backend.port()
    );

    proxy.write_config(&two_routes);

    let (s, body) = http_get(proxy.addr(), "/api/data", None);
    assert_eq!(s, 200);
    assert_eq!(
        body, "api-response",
        "api route should still work after adding health route"
    );

    let (s, body) = get_eventually(proxy.addr(), "/health/check", |s, _| s == 200);
    assert_eq!(s, 200);
    assert_eq!(body, "health-ok", "new health route should work after reload");
}

#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
#[test]
fn hedged_private_ca_survives_reload() {
    use std::sync::atomic::Ordering;

    let certs = TestCertificates::generate();
    let other = TestCertificates::generate();
    let (first_port, first_accepts) = start_counting_tls_backend(&certs, "private-ca-ok");
    let (second_port, second_accepts) = start_counting_tls_backend(&certs, "private-ca-ok");
    let proxy_port = free_port();
    let proxy_addr = format!("127.0.0.1:{proxy_port}");
    let yaml = |generation: &str, global_ca: &std::path::Path, cluster_ca: Option<&std::path::Path>| {
        hedged_tls_yaml(proxy_port, first_port, second_port, global_ca, cluster_ca, generation)
    };
    let proxy = start_reloadable_proxy(&yaml("first", &certs.ca_cert_path, None));
    let (status, body) = http_get(&proxy_addr, "/", None);
    assert_eq!(
        (status, body.as_str()),
        (200, "private-ca-ok"),
        "startup hedge trusts global CA"
    );

    for (generation, path) in [
        ("second", certs.ca_cert_path.as_path()),
        ("third", other.ca_cert_path.as_path()),
    ] {
        let before = first_accepts.load(Ordering::Relaxed) + second_accepts.load(Ordering::Relaxed);
        let response = proxy.reload_until(
            &yaml(generation, path, None),
            || hedged_response(&proxy_addr),
            |raw| parse_header(raw, "x-test-generation").as_deref() == Some(generation),
        );
        assert_eq!(
            parse_header(&response, "x-test-generation").as_deref(),
            Some(generation),
            "the hedged response itself must carry the applied generation: {response}"
        );
        assert_eq!(
            (parse_status(&response), parse_body(&response)),
            (200, "private-ca-ok".to_owned()),
            "fresh hedged HTTPS requests retain startup global CA after {generation} reload"
        );
        let after = first_accepts.load(Ordering::Relaxed) + second_accepts.load(Ordering::Relaxed);
        assert!(
            after > before,
            "{generation} request must open a fresh backend TLS connection"
        );
    }

    let override_proxy_port = free_port();
    let override_addr = format!("127.0.0.1:{override_proxy_port}");
    let override_yaml = |generation: &str| {
        hedged_tls_yaml(
            override_proxy_port,
            first_port,
            second_port,
            &other.ca_cert_path,
            Some(&certs.ca_cert_path),
            generation,
        )
    };
    let override_proxy = start_reloadable_proxy(&override_yaml("first"));
    let response = override_proxy.reload_until(
        &override_yaml("second"),
        || hedged_response(&override_addr),
        |raw| parse_header(raw, "x-test-generation").as_deref() == Some("second"),
    );
    assert_eq!(
        parse_header(&response, "x-test-generation").as_deref(),
        Some("second"),
        "cluster override must be exercised on the reloaded hedged pipeline: {response}"
    );
    assert_eq!(
        (parse_status(&response), parse_body(&response)),
        (200, "private-ca-ok".to_owned()),
        "cluster CA must override the wrong global CA after reload"
    );
}

// ---------------------------------------------------------------------------
// Test Utilities
// ---------------------------------------------------------------------------

/// Wait for evidence that the process handled the configuration change.
fn wait_for_process_log(proxy: &PraxisProcess, message: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let logs = proxy.logs();
        if logs.contains(message) {
            return logs;
        }
        assert!(Instant::now() < deadline, "missing {message:?}: {logs}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A valid pipeline containing the deprecated authentication filter.
#[cfg(feature = "basic-auth-filter")]
fn deprecated_basic_auth_yaml(proxy_port: u16) -> String {
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: basic_auth
        credentials:
          - username: operator
            password: secret
      - filter: static_response
        status: 200
        body: "after"
"#
    )
}

/// A buffered request pipeline with independently configurable storage capacity.
fn buffered_request_yaml(proxy_port: u16, backend_port: u16, cap: usize) -> String {
    format!(
        r#"
runtime:
  threads: 2
body_limits:
  max_buffer_bytes: {cap}
  max_request_bytes: 8192
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: json_body_field
        field: model
        header: x-praxis-model
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["127.0.0.1:{backend_port}"]
insecure_options:
  allow_private_endpoints: true
"#
    )
}

fn proxy_yaml(proxy_port: u16, backend_port: u16) -> String {
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{backend_port}"
insecure_options:
  allow_private_endpoints: true
"#
    )
}

/// Proxy YAML whose cluster carries an observable HTTP health check.
fn health_checked_yaml(proxy_port: u16, backend_port: u16) -> String {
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
  - name: backend
    endpoints:
      - "127.0.0.1:{backend_port}"
    health_check:
      type: http
      path: /_praxis_health_probe
      interval_ms: 1000
      timeout_ms: 500
      healthy_threshold: 1
      unhealthy_threshold: 2
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{backend_port}"
"#
    )
}

struct ProbeBackend {
    port: u16,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl ProbeBackend {
    fn start() -> (Self, Receiver<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind probe backend");
        let port = listener.local_addr().expect("backend address").port();
        listener.set_nonblocking(true).expect("nonblocking backend listener");
        let (probe_tx, probe_rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            while !worker_stop.load(Ordering::Relaxed) {
                match praxis_test_utils::accept_blocking(&listener) {
                    Ok((stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .expect("backend read timeout");
                        stream
                            .set_write_timeout(Some(Duration::from_secs(2)))
                            .expect("backend write timeout");
                        let mut reader = BufReader::new(stream);
                        let mut request_line = String::new();
                        if reader.read_line(&mut request_line).is_err() {
                            continue;
                        }
                        if request_line.split_whitespace().nth(1) == Some("/_praxis_health_probe") {
                            let _probe_sent = probe_tx.send(());
                        }
                        let response =
                            b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nhealthy-backend";
                        reader.get_mut().write_all(response).expect("backend response");
                    },
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    },
                    Err(error) => panic!("probe backend accept: {error}"),
                }
            }
        });
        (
            Self {
                port,
                stop,
                worker: Some(worker),
            },
            probe_rx,
        )
    }

    fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for ProbeBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !std::thread::panicking() {
                result.expect("probe backend worker");
            }
        }
    }
}

/// Proxy YAML routing to `primary`, which falls back to `fallback_cluster`;
/// both clusters carry a fast HTTP health check.
#[cfg(feature = "fallback-cluster")]
fn failover_yaml(proxy_port: u16, primary_port: u16, backup_port: u16, fallback_cluster: &str) -> String {
    let health_check = r#"
    health_check:
      type: http
      path: "/healthz"
      interval_ms: 200
      timeout_ms: 150
      healthy_threshold: 1
      unhealthy_threshold: 2"#;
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
    endpoints:
      - "127.0.0.1:{primary_port}"{health_check}
  - name: backup
    endpoints:
      - "127.0.0.1:{backup_port}"{health_check}
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: primary
      - filter: load_balancer
        clusters:
          - name: primary
            endpoints:
              - "127.0.0.1:{primary_port}"
            fallback_cluster: {fallback_cluster}
          - name: backup
            endpoints:
              - "127.0.0.1:{backup_port}"
"#
    )
}

fn static_yaml(proxy_port: u16, body: &str) -> String {
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
        body: "{body}"
"#
    )
}

fn rate_limit_yaml(proxy_port: u16, backend_port: u16, rate: f64, burst: u32) -> String {
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: rate_limit
        scope: local
        rate: {rate}
        burst: {burst}
        mode: global
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{backend_port}"
insecure_options:
  allow_private_endpoints: true
"#
    )
}

/// Keep the generation header and private-CA backend body from the same request.
#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
fn hedged_response(addr: &str) -> String {
    http_send(addr, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
}

#[cfg(all(feature = "pingora", feature = "hedged-requests"))]
#[expect(
    clippy::too_many_arguments,
    reason = "listener and two backend ports plus TLS fixture paths and generation"
)]
fn hedged_tls_yaml(
    proxy_port: u16,
    first_port: u16,
    second_port: u16,
    global_ca: &std::path::Path,
    cluster_ca: Option<&std::path::Path>,
    generation: &str,
) -> String {
    let tls = cluster_ca.map_or_else(
        || "sni: localhost".to_owned(),
        |path| format!("sni: localhost, ca: {{ca_path: '{}'}}", path.display()),
    );
    format!(
        r#"
insecure_options:
  allow_private_endpoints: true
runtime:
  upstream_ca_file: "{global_ca}"
listeners:
  - name: hedged
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [hedged]
filter_chains:
  - name: hedged
    filters:
      - filter: headers
        response_set:
          - name: X-Test-Generation
            value: "{generation}"
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
            hedge_policy:
              initial_requests: 2
              max_attempts: 2
              budget_percent: 100
      - filter: load_balancer
        clusters:
          - name: backend
            tls: {{{tls}}}
            endpoints:
              - "127.0.0.1:{first_port}"
              - "127.0.0.1:{second_port}"
"#,
        global_ca = global_ca.display(),
    )
}
