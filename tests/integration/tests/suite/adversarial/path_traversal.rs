// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Adversarial tests for path traversal attack vectors.

use praxis_core::config::Config;
use praxis_test_utils::{
    free_port, http_get, http_send, parse_body, parse_status, simple_proxy_yaml, start_backend, start_proxy,
    start_uri_echo_backend,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn bare_dotdot_path_normalized_or_rejected() {
    let backend_port_guard = start_uri_echo_backend();
    let backend_port = backend_port_guard.port();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let request = "GET /../etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let raw = http_send(proxy.addr(), request);
    let status = parse_status(&raw);

    assert!(
        status == 200 || status == 400,
        "bare /../ should be forwarded or rejected, not cause a server error (got {status})"
    );
}

#[test]
fn nested_dotdot_path_normalized_or_rejected() {
    let backend_port_guard = start_uri_echo_backend();
    let backend_port = backend_port_guard.port();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let request = "GET /safe/../../etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let raw = http_send(proxy.addr(), request);
    let status = parse_status(&raw);

    assert!(
        status == 200 || status == 400,
        "nested /../ should be forwarded or rejected, not cause a server error (got {status})"
    );
}

#[test]
fn percent_encoded_dots_preserved_not_decoded() {
    let backend_port_guard = start_uri_echo_backend();
    let backend_port = backend_port_guard.port();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let request = "GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let raw = http_send(proxy.addr(), request);
    let status = parse_status(&raw);
    let body = parse_body(&raw);

    assert!(
        status == 200 || status == 400,
        "percent-encoded dot path should be passed through or rejected (got {status})"
    );
    if status == 200 {
        assert!(
            !body.contains("/../"),
            "proxy must not decode percent-encoded dots into literal traversal (body: {body})"
        );
    }
}

#[test]
fn mixed_encoding_traversal_handled_safely() {
    let backend_port_guard = start_uri_echo_backend();
    let backend_port = backend_port_guard.port();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let request = "GET /..%2f..%2fetc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let raw = http_send(proxy.addr(), request);
    let status = parse_status(&raw);
    let body = parse_body(&raw);

    assert!(
        status == 200 || status == 400,
        "mixed-encoding traversal should be passed through or rejected (got {status})"
    );
    if status == 200 {
        assert!(
            !body.contains("/../"),
            "mixed-encoding must not be decoded into literal traversal (body: {body})"
        );
    }
}

#[test]
fn path_with_null_byte_rejected_or_sanitized() {
    let backend_port_guard = start_uri_echo_backend();
    let backend_port = backend_port_guard.port();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let request = "GET /file%00.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let raw = http_send(proxy.addr(), request);
    let status = parse_status(&raw);

    assert!(
        status == 200 || status == 400,
        "path with null byte should be handled safely (got {status})"
    );
}

#[test]
fn double_slash_path_forwarded_intact() {
    let backend_port_guard = start_uri_echo_backend();
    let backend_port = backend_port_guard.port();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml).unwrap();
    let proxy = start_proxy(&config);

    let (status, body) = http_get(proxy.addr(), "//etc/passwd", None);
    assert_eq!(status, 200, "double-slash path should not crash the proxy");
    assert!(
        !body.contains("/../"),
        "double-slash should not introduce traversal (body: {body})"
    );
}

#[test]
fn dotdot_segment_rejected_with_400() -> Result<(), Box<dyn std::error::Error>> {
    let backend_port_guard = start_uri_echo_backend();
    let backend_port = backend_port_guard.port();
    let proxy_port = free_port();
    let yaml = simple_proxy_yaml(proxy_port, backend_port);
    let config = Config::from_yaml(&yaml)?;
    let proxy = start_proxy(&config);

    for path in ["/a/../b", "/a/%2e%2e/b"] {
        let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let raw = http_send(proxy.addr(), &request);
        assert_eq!(
            parse_status(&raw),
            400,
            "dot-dot path {path} should be rejected with 400"
        );
    }
    Ok(())
}

#[test]
fn dotdot_cannot_escape_prefix_route() -> Result<(), Box<dyn std::error::Error>> {
    let public_port = start_backend("public");
    let admin_port = start_backend("admin");
    let proxy_port = free_port();
    let yaml = format!(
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
          - path_prefix: "/public"
            cluster: "public"
          - path_prefix: "/admin"
            cluster: "admin"
      - filter: load_balancer
        clusters:
          - name: "public"
            endpoints:
              - "127.0.0.1:{public_port}"
          - name: "admin"
            endpoints:
              - "127.0.0.1:{admin_port}"
insecure_options:
  allow_private_endpoints: true
"#
    );
    let config = Config::from_yaml(&yaml)?;
    let proxy = start_proxy(&config);

    let request = "GET /public/../admin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let raw = http_send(proxy.addr(), request);
    assert_eq!(parse_status(&raw), 400, "/public/../admin should be rejected with 400");
    let body = parse_body(&raw);
    assert!(
        !body.contains("public") && !body.contains("admin"),
        "rejected traversal must not reach any backend (body: {body})"
    );
    Ok(())
}

#[cfg(all(feature = "path-normalization", feature = "policy-engine"))]
#[test]
fn non_canonical_spellings_meet_the_policy_for_their_canonical_path() -> Result<(), Box<dyn std::error::Error>> {
    let backend = start_uri_echo_backend();
    let dir = tempfile::TempDir::new()?;
    let policy = dir.path().join("policy.yaml");
    std::fs::write(
        &policy,
        r#"
routes:
  - http:
      path_prefix: /admin
    authorization:
      pre_invocation:
        - "deny('admin only', 'admin_only')"
"#,
    )?;
    let proxy_port = free_port();
    let yaml = format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
    path_normalization: canonical
filter_chains:
  - name: main
    filters:
      - filter: policy
        config_path: "{policy}"
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: "backend"
      - filter: load_balancer
        clusters:
          - name: "backend"
            endpoints:
              - "127.0.0.1:{backend_port}"
insecure_options:
  allow_private_endpoints: true
"#,
        policy = policy.display(),
        backend_port = backend.port(),
    );
    let proxy = start_proxy(&Config::from_yaml(&yaml)?);

    for target in ["/admin/users", "//admin/users", "/./admin/users", "/%61dmin/users"] {
        let (status, _) = http_get(proxy.addr(), target, None);
        assert_eq!(status, 403, "{target} is denied by the /admin route");
    }
    let (status, _) = http_get(proxy.addr(), "/admin%2Fusers", None);
    assert_eq!(status, 400, "an escaped slash is refused under the default reject");
    let (status, body) = http_get(proxy.addr(), "/ADMIN/users", None);
    assert_eq!(
        (status, body.as_str()),
        (200, "/ADMIN/users"),
        "/ADMIN is a distinct path"
    );
    Ok(())
}

#[cfg(all(feature = "path-normalization", feature = "policy-engine"))]
#[test]
#[should_panic(expected = "filter 'policy', routes[0].http.path_prefix: rule path '/%61dmin' is not canonical")]
fn harness_refuses_a_policy_route_a_canonical_listener_never_delivers() {
    let dir = tempfile::TempDir::new().unwrap();
    let policy = dir.path().join("policy.yaml");
    std::fs::write(&policy, "routes:\n  - http: { path_prefix: /%61dmin }\n").unwrap();
    let yaml = format!(
        "listeners:\n  - name: default\n    address: \"127.0.0.1:{}\"\n    filter_chains: [main]\n    \
         path_normalization: canonical\nfilter_chains:\n  - name: main\n    filters:\n      - filter: policy\n        \
         config_path: \"{}\"\n      - filter: static_response\n        status: 200\n",
        free_port(),
        policy.display()
    );
    drop(start_proxy(&Config::from_yaml(&yaml).unwrap()));
}

#[cfg(feature = "path-normalization")]
#[test]
fn path_parameters_are_refused_under_reject_and_kept_under_keep() -> Result<(), Box<dyn std::error::Error>> {
    let backend = start_uri_echo_backend();
    let canonical_yaml = |parameters: &str| {
        format!(
            r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
    path_normalization: canonical
{parameters}filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: "backend"
      - filter: load_balancer
        clusters:
          - name: "backend"
            endpoints:
              - "127.0.0.1:{backend_port}"
insecure_options:
  allow_private_endpoints: true
"#,
            proxy_port = free_port(),
            backend_port = backend.port(),
        )
    };

    let strict = start_proxy(&Config::from_yaml(&canonical_yaml(""))?);
    for target in ["/admin;x/users", "/admin/users;jsessionid=1", "/;"] {
        let (status, _) = http_get(strict.addr(), target, None);
        assert_eq!(status, 400, "{target} is refused under the default reject");
    }
    for target in ["/admin%3Bx/users", "/admin/users?a=1;b=2"] {
        let (status, body) = http_get(strict.addr(), target, None);
        assert_eq!(
            (status, body.as_str()),
            (200, target),
            "an escaped ; or a ; in the query passes unchanged"
        );
    }

    let kept = start_proxy(&Config::from_yaml(&canonical_yaml("    path_parameters: keep\n"))?);
    let (status, body) = http_get(kept.addr(), "/admin;x/users", None);
    assert_eq!(
        (status, body.as_str()),
        (200, "/admin;x/users"),
        "keep passes the parameter to the upstream unchanged"
    );
    let (status, _) = http_get(kept.addr(), "/public/..;/admin", None);
    assert_eq!(status, 400, "a dot segment with parameters is refused under keep too");
    Ok(())
}
