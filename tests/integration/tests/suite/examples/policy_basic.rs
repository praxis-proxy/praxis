// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional integration test for the HTTP Basic authentication example
//! (`examples/configs/security/policy-basic.yaml`).
//!
//! Drives the `policy` filter end to end with `identity/basic` as its only
//! identity resolver, backed by the `basic.htpasswd` fixture. Valid credentials
//! reach the backend without the `Authorization` header; a wrong password is rejected with HTTP 401 and a Basic
//! challenge, and repeated failures lock out only the client that sent them.

use std::collections::HashMap;

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_header, parse_status, patch_yaml, start_backend_with_shutdown,
    start_header_echo_backend, start_proxy,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// `Basic` credentials for `alice:example-password`, the fixture's example user.
const VALID: &str = "Basic YWxpY2U6ZXhhbXBsZS1wYXNzd29yZA==";

/// `Basic` credentials for `alice:wrong-password`.
const WRONG_PASSWORD: &str = "Basic YWxpY2U6d3JvbmctcGFzc3dvcmQ=";

/// The challenge the fixture's realm produces.
const CHALLENGE: &str = r#"Basic realm="praxis-example""#;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn policy_basic_valid_credentials_reach_the_backend() {
    let backend = start_backend_with_shutdown("ok");
    let policy_dir = tempfile::TempDir::new().expect("create tempdir");
    let proxy = start_proxy(&load_example(&policy_dir, free_port(), backend.port()));
    let raw = send(proxy.addr(), Some(VALID), None);
    assert_eq!(parse_status(&raw), 200, "valid credentials should reach the backend");
    assert!(raw.contains("ok"), "backend body should reach the client");
}

#[test]
fn policy_basic_password_does_not_reach_the_backend() {
    let backend = start_header_echo_backend();
    let policy_dir = tempfile::TempDir::new().expect("create tempdir");
    let proxy = start_proxy(&load_example(&policy_dir, free_port(), backend.port()));
    let raw = send(proxy.addr(), Some(VALID), None);
    assert_eq!(parse_status(&raw), 200, "valid credentials should reach the backend");
    let seen = upstream_headers(&raw);
    assert!(
        seen.contains_key("host"),
        "the echo backend should report the forwarded headers"
    );
    assert!(
        !seen.contains_key("authorization"),
        "the policy strips the Basic credential before forwarding"
    );
}

#[test]
fn policy_basic_wrong_password_is_challenged() {
    let backend = start_backend_with_shutdown("ok");
    let policy_dir = tempfile::TempDir::new().expect("create tempdir");
    let proxy = start_proxy(&load_example(&policy_dir, free_port(), backend.port()));
    let raw = send(proxy.addr(), Some(WRONG_PASSWORD), None);
    assert_eq!(parse_status(&raw), 401, "a wrong password should be rejected");
    assert_eq!(
        parse_header(&raw, "WWW-Authenticate").as_deref(),
        Some(CHALLENGE),
        "the denial asks for Basic credentials in the configured realm: {raw}"
    );
    assert_eq!(
        parse_header(&raw, "X-Policy-Violation").as_deref(),
        Some("auth.invalid_credentials"),
        "{raw}"
    );
    assert!(!raw.contains("ok"), "a rejected request must not reach the backend");
}

#[test]
fn policy_basic_missing_credentials_are_challenged() {
    let backend = start_backend_with_shutdown("ok");
    let policy_dir = tempfile::TempDir::new().expect("create tempdir");
    let proxy = start_proxy(&load_example(&policy_dir, free_port(), backend.port()));
    let raw = send(proxy.addr(), None, None);
    assert_eq!(
        parse_status(&raw),
        401,
        "a request with no credentials should be rejected"
    );
    assert_eq!(
        parse_header(&raw, "WWW-Authenticate").as_deref(),
        Some(CHALLENGE),
        "{raw}"
    );
}

#[test]
fn policy_basic_failure_limit_is_per_client() {
    let backend = start_backend_with_shutdown("ok");
    let policy_dir = tempfile::TempDir::new().expect("create tempdir");
    let mut config = load_example(&policy_dir, free_port(), backend.port());
    let policy = config
        .filter_chains
        .iter_mut()
        .flat_map(|chain| chain.filters.iter_mut())
        .find(|entry| entry.filter_type == "policy")
        .expect("the example's policy filter");
    policy.config.as_mapping_mut().expect("policy config mapping").insert(
        "trusted_proxies".into(),
        serde_yaml::Value::Sequence(vec!["127.0.0.0/8".into()]),
    );
    let proxy = start_proxy(&config);

    let violation = |forwarded: &str| {
        let raw = send(proxy.addr(), Some(WRONG_PASSWORD), Some(forwarded));
        assert_eq!(parse_status(&raw), 401, "{forwarded}: a wrong password is a 401: {raw}");
        parse_header(&raw, "X-Policy-Violation")
    };
    for _ in 0..3 {
        assert_eq!(
            violation("198.51.100.7").as_deref(),
            Some("auth.invalid_credentials"),
            "failures within the budget are plain denials"
        );
    }
    assert_eq!(
        violation("198.51.100.7").as_deref(),
        Some("auth.too_many_failures"),
        "the guessing client is locked out"
    );
    assert_eq!(
        violation("198.51.100.8").as_deref(),
        Some("auth.invalid_credentials"),
        "another client keeps its own budget for the same user"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Load the example with its `config_path` pointed at a copy of the fixture
/// policy whose `.htpasswd` path points at the fixture file.
fn load_example(policy_dir: &tempfile::TempDir, proxy_port: u16, backend_port: u16) -> Config {
    let fixtures = format!("{}/fixtures", env!("CARGO_MANIFEST_DIR"));
    let policy = std::fs::read_to_string(format!("{fixtures}/basic-policy.yaml")).expect("read fixture policy");
    let policy = policy.replace("/etc/praxis/htpasswd", &format!("{fixtures}/basic.htpasswd"));
    let policy_path = policy_dir.path().join("basic-policy.yaml");
    std::fs::write(&policy_path, policy).expect("write policy");

    let example_path = example_config_path("security/policy-basic.yaml");
    let raw = std::fs::read_to_string(&example_path).unwrap_or_else(|e| panic!("read {example_path}: {e}"));
    let with_policy = raw.replace(
        "/etc/praxis/basic-policy.yaml",
        policy_path.to_str().expect("utf8 path"),
    );
    let patched = patch_yaml(
        &with_policy,
        proxy_port,
        &HashMap::from([("127.0.0.1:3000", backend_port)]),
    );
    Config::from_yaml(&patched).unwrap_or_else(|e| panic!("parse security/policy-basic.yaml: {e}"))
}

/// Parse the request headers the echo backend reports in its body.
fn upstream_headers(raw: &str) -> HashMap<String, String> {
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    body.lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect()
}

/// Send `GET /widgets` with optional `Authorization` and `X-Forwarded-For`.
fn send(addr: &str, authorization: Option<&str>, forwarded_for: Option<&str>) -> String {
    let auth = authorization.map_or_else(String::new, |value| format!("Authorization: {value}\r\n"));
    let xff = forwarded_for.map_or_else(String::new, |value| format!("X-Forwarded-For: {value}\r\n"));
    http_send(
        addr,
        &format!("GET /widgets HTTP/1.1\r\nHost: localhost\r\n{auth}{xff}Connection: close\r\n\r\n"),
    )
}
