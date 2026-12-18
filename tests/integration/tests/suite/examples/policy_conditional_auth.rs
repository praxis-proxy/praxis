// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional integration test for the conditional authentication example
//! (`examples/configs/security/policy-conditional-auth.yaml`).
//!
//! An exclusive `first_applicable:` group picks the `Authorization` or the
//! `X-Api-Key` resolver per request. Either credential alone reaches the
//! backend; both together, or neither, are rejected with HTTP 401.

use std::collections::HashMap;

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_status, patch_yaml, start_backend_with_shutdown, start_proxy,
};

/// Key the fixture directory maps to subject `alice`.
const KNOWN_KEY: &str = "sk-test-alice";

/// Load the example with its `config_path` pointed at a copy of the fixture
/// policy whose directory paths point at the fixture key file.
fn load_example(policy_dir: &tempfile::TempDir, proxy_port: u16, backend_port: u16) -> Config {
    let fixtures = format!("{}/fixtures", env!("CARGO_MANIFEST_DIR"));
    let policy =
        std::fs::read_to_string(format!("{fixtures}/conditional-auth-policy.yaml")).expect("read fixture policy");
    let policy = policy.replace("/etc/praxis/api-keys.yaml", &format!("{fixtures}/api-keys.yaml"));
    let policy_path = policy_dir.path().join("conditional-auth-policy.yaml");
    std::fs::write(&policy_path, policy).expect("write policy");

    let example_path = example_config_path("security/policy-conditional-auth.yaml");
    let raw = std::fs::read_to_string(&example_path).unwrap_or_else(|e| panic!("read {example_path}: {e}"));
    let with_policy = raw.replace(
        "/etc/praxis/conditional-auth-policy.yaml",
        policy_path.to_str().expect("utf8 path"),
    );
    let patched = patch_yaml(
        &with_policy,
        proxy_port,
        &HashMap::from([("127.0.0.1:3000", backend_port)]),
    );
    Config::from_yaml(&patched).unwrap_or_else(|e| panic!("parse security/policy-conditional-auth.yaml: {e}"))
}

/// Send `GET /widgets` through a proxy built from the example with `headers`.
fn send(headers: &[(&str, &str)]) -> String {
    let backend = start_backend_with_shutdown("ok");
    let policy_dir = tempfile::TempDir::new().expect("create tempdir");
    let config = load_example(&policy_dir, free_port(), backend.port());
    let proxy = start_proxy(&config);
    let headers: String = headers
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    http_send(
        proxy.addr(),
        &format!("GET /widgets HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n"),
    )
}

/// Assert `raw` is a 401 naming `violation`.
fn assert_denied(raw: &str, violation: &str) {
    assert_eq!(parse_status(raw), 401, "got: {raw}");
    assert!(
        raw.to_ascii_lowercase()
            .contains(&format!("x-policy-violation: {violation}")),
        "expected {violation}, got: {raw}"
    );
}

#[test]
fn policy_conditional_auth_bearer_key_passes_through() {
    let raw = send(&[("Authorization", &format!("Bearer {KNOWN_KEY}"))]);
    assert_eq!(parse_status(&raw), 200, "a bearer key should reach the backend: {raw}");
    assert!(raw.contains("ok"), "backend body should reach the client");
}

#[test]
fn policy_conditional_auth_header_key_passes_through() {
    let raw = send(&[("X-Api-Key", KNOWN_KEY)]);
    assert_eq!(parse_status(&raw), 200, "an X-Api-Key should reach the backend: {raw}");
}

#[test]
fn policy_conditional_auth_two_credentials_are_rejected() {
    let bearer = format!("Bearer {KNOWN_KEY}");
    let raw = send(&[("Authorization", &bearer), ("X-Api-Key", KNOWN_KEY)]);
    assert_denied(&raw, "auth.ambiguous_credential");
    assert!(!raw.contains(KNOWN_KEY), "the denial must not echo the key");
}

#[test]
fn policy_conditional_auth_missing_credential_is_rejected() {
    let raw = send(&[]);
    assert_eq!(
        parse_status(&raw),
        401,
        "a request with no key should be rejected: {raw}"
    );
}
