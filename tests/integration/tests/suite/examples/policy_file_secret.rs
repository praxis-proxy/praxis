// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional integration test for the file secret example
//! (`examples/configs/security/policy-file-secret.yaml`).
//!
//! The policy declares a `file` secret provider confined to `base_dir` and
//! asserts the secret into `x-api-key`; the backend must receive the file's
//! value in place of anything the caller sent.

use std::collections::HashMap;

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_status, patch_yaml, start_header_echo_backend, start_proxy,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The test-only key written to the secret file.
const SECRET: &str = "example-upstream-key";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn policy_file_secret_reaches_the_upstream_request() {
    let backend = start_header_echo_backend();
    let dirs = Dirs::new();
    let proxy = start_proxy(&load_example(&dirs, free_port(), backend.port()));
    let raw = http_send(
        proxy.addr(),
        "GET /widgets HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: forged\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&raw), 200, "the request reaches the backend");
    assert_eq!(
        upstream_header(&raw, "x-api-key").as_deref(),
        Some(SECRET),
        "the backend receives the file's value, less its trailing newline"
    );
    assert!(!raw.contains("forged"), "the caller's value must not be forwarded");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The policy copy and the secret directory a test proxy reads.
struct Dirs {
    /// Holds the rewritten policy document.
    policy: tempfile::TempDir,
    /// The provider's `base_dir`, holding the secret file.
    secrets: tempfile::TempDir,
}

impl Dirs {
    /// Fresh directories, with the secret file written as a mounted secret
    /// usually is, newline-terminated.
    fn new() -> Self {
        let secrets = tempfile::TempDir::new().expect("create secrets dir");
        std::fs::write(secrets.path().join("upstream-api-key"), format!("{SECRET}\n")).expect("write secret");
        Self {
            policy: tempfile::TempDir::new().expect("create policy dir"),
            secrets,
        }
    }
}

/// Load the example with its `config_path` pointed at a copy of the fixture
/// policy whose `base_dir` points at the test's secret directory.
fn load_example(dirs: &Dirs, proxy_port: u16, backend_port: u16) -> Config {
    let fixtures = format!("{}/fixtures", env!("CARGO_MANIFEST_DIR"));
    let policy = std::fs::read_to_string(format!("{fixtures}/file-secret-policy.yaml")).expect("read fixture policy");
    let policy = policy.replace(
        "/etc/praxis/secrets",
        dirs.secrets.path().to_str().expect("utf8 secrets path"),
    );
    let policy_path = dirs.policy.path().join("file-secret-policy.yaml");
    std::fs::write(&policy_path, policy).expect("write policy");

    let example_path = example_config_path("security/policy-file-secret.yaml");
    let raw = std::fs::read_to_string(&example_path).expect("read the example");
    let with_policy = raw.replace(
        "/etc/praxis/file-secret-policy.yaml",
        policy_path.to_str().expect("utf8 path"),
    );
    let patched = patch_yaml(
        &with_policy,
        proxy_port,
        &HashMap::from([("127.0.0.1:3000", backend_port)]),
    );
    Config::from_yaml(&patched).expect("parse security/policy-file-secret.yaml")
}

/// A header the echo backend reports it received.
fn upstream_header(raw: &str, name: &str) -> Option<String> {
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    body.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_owned())
}
