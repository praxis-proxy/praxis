// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! End-to-end coverage for the policy secret refresh example.
//!
//! The example's policy asserts a declared secret as an upstream header. The
//! rotation test reads that secret through a `file` provider from a nested
//! directory of a Kubernetes-style secret mount, stages each new generation,
//! lets the watcher settle, then swaps the mount's `..data` link in one rename
//! and watches the next requests pick the new value up with no restart or
//! reload.

#[cfg(unix)]
use std::time::{Duration, Instant};
use std::{collections::HashMap, path::Path};

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_status, patch_yaml, start_header_echo_backend,
};

#[test]
fn the_declared_secret_reaches_the_upstream() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let secrets = dir.path().join("secrets");
    std::fs::create_dir(&secrets).expect("create base_dir");
    std::fs::write(secrets.join("upstream-api-key"), "seeded\n").expect("write the secret");
    let policy = dir.path().join("policy.yaml");
    write_file_policy(&policy, &secrets, "upstream-api-key");
    let backend = start_header_echo_backend();
    let proxy_port = free_port();
    let proxy = praxis_test_utils::start_proxy(&load_example(proxy_port, backend.port(), &policy, 30));

    assert_eq!(
        upstream_api_key(proxy.addr()).as_deref(),
        Some("seeded"),
        "the declared `file` secret is asserted upstream"
    );
}

#[cfg(unix)]
#[test]
fn each_swap_of_a_nested_secret_mount_reaches_the_upstream_without_a_restart() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let mount = dir.path().join("mount");
    std::fs::create_dir(&mount).expect("create the mount");
    stage_generation(&mount, 1, "first");
    std::fs::rename(mount.join("..data_tmp"), mount.join("..data")).expect("link the first generation");
    std::os::unix::fs::symlink("..data/llm", mount.join("llm")).expect("link llm");
    let policy = dir.path().join("policy.yaml");
    write_file_policy(&policy, &mount, "llm/token");
    let backend = start_header_echo_backend();
    let proxy_port = free_port();
    // An hour-long timer, so within the test only the watch can adopt a swap.
    let proxy = praxis_test_utils::start_proxy(&load_example(proxy_port, backend.port(), &policy, 3600));
    assert_eq!(
        upstream_api_key(proxy.addr()).as_deref(),
        Some("first"),
        "the mounted value is read at startup"
    );

    for (generation, previous, value) in [(2_u32, "first", "second"), (3, "second", "third")] {
        stage_generation(&mount, generation, value);
        std::thread::sleep(QUIET);
        assert_eq!(
            upstream_api_key(proxy.addr()).as_deref(),
            Some(previous),
            "staging a generation beside `..data` changes no value"
        );

        std::fs::rename(mount.join("..data_tmp"), mount.join("..data")).expect("swap ..data");

        assert_eq!(
            poll_until_seen(proxy.addr(), value).as_deref(),
            Some(value),
            "the directory watch adopts the swapped `..data` generation"
        );
        let retired = mount.join(format!("..gen_{}", generation.saturating_sub(1)));
        std::fs::remove_dir_all(retired).expect("delete the old generation");
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The fixture policy the example's `config_path` is rewritten to a copy of.
fn fixture_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/secret-refresh-policy.yaml")
}

/// Load the example with test ports, `policy` as the policy document and a
/// refresh interval of `interval_secs`.
fn load_example(proxy_port: u16, backend_port: u16, policy: &Path, interval_secs: u64) -> Config {
    let path = example_config_path("security/policy-secret-refresh.yaml");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let with_policy = raw
        .replace(
            "/etc/praxis/secret-refresh-policy.yaml",
            policy.to_str().expect("utf8 path"),
        )
        .replace(
            "refresh_interval_secs: 30",
            &format!("refresh_interval_secs: {interval_secs}"),
        );
    let patched = patch_yaml(
        &with_policy,
        proxy_port,
        &HashMap::from([("127.0.0.1:3000", backend_port)]),
    );
    Config::from_yaml(&patched).unwrap_or_else(|e| panic!("parse security/policy-secret-refresh.yaml: {e}"))
}

/// Write the fixture policy with its secret read from `reference` beneath
/// `base_dir`.
fn write_file_policy(policy: &Path, base_dir: &Path, reference: &str) {
    let fixture = std::fs::read_to_string(fixture_path()).expect("read the fixture policy");
    let rebased = fixture
        .replace(
            "base_dir: /etc/praxis/secrets",
            &format!("base_dir: {:?}", base_dir.to_str().expect("utf8 path")),
        )
        .replace("ref: upstream-api-key", &format!("ref: {reference}"));
    std::fs::write(policy, rebased).expect("write the policy");
}

/// Longer than the 500 ms watch debounce plus the 5 s minimum gap between
/// refreshes, so a refresh that staging or an earlier delete triggered has
/// finished before the swap.
#[cfg(unix)]
const QUIET: Duration = Duration::from_secs(7);

/// Poll requests, changing nothing on disk, until one carries `value`. The
/// last value seen.
#[cfg(unix)]
fn poll_until_seen(proxy: &str, value: &str) -> Option<String> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = upstream_api_key(proxy);
    while seen.as_deref() != Some(value) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        seen = upstream_api_key(proxy);
    }
    seen
}

/// Write generation `generation`, a directory holding `llm/token`, into
/// `mount`, and stage a `..data_tmp` link to it, the way the kubelet prepares
/// a swap.
#[cfg(unix)]
fn stage_generation(mount: &Path, generation: u32, value: &str) {
    let name = format!("..gen_{generation}");
    std::fs::create_dir_all(mount.join(&name).join("llm")).expect("create the generation");
    std::fs::write(mount.join(&name).join("llm/token"), value).expect("write the token");
    std::os::unix::fs::symlink(&name, mount.join("..data_tmp")).expect("stage the new link");
}

/// The `x-api-key` the echo backend received for one request.
fn upstream_api_key(proxy: &str) -> Option<String> {
    let raw = http_send(
        proxy,
        "GET /widgets HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&raw), 200, "the request is admitted;\n{raw}");
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    body.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("x-api-key"))
        .map(|(_, value)| value.trim().to_owned())
}
