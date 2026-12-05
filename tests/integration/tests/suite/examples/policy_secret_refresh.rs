// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! End-to-end coverage for the policy secret refresh example.
//!
//! The example's policy asserts a declared secret as an upstream header. The
//! rotation test reads that secret through a `file` provider from a nested
//! directory of a Kubernetes-style secret mount, swaps the mount's `..data`
//! link to a new generation twice, and watches the next requests pick each new
//! value up with no restart or reload.

#[cfg(unix)]
use std::time::{Duration, Instant};
use std::{collections::HashMap, path::Path};

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_status, patch_yaml, start_header_echo_backend,
};

#[test]
fn the_declared_secret_reaches_the_upstream() {
    let secret = std::env::var("CARGO_PKG_NAME").expect("cargo sets CARGO_PKG_NAME for test processes");
    let backend = start_header_echo_backend();
    let proxy_port = free_port();
    let policy = fixture_path();
    let proxy = praxis_test_utils::start_proxy(&load_example(proxy_port, backend.port(), &policy, 30));

    assert_eq!(
        upstream_api_key(proxy.addr()).as_deref(),
        Some(secret.as_str()),
        "the declared `env` secret is asserted upstream"
    );
}

#[cfg(unix)]
#[test]
fn each_swap_of_a_nested_secret_mount_reaches_the_upstream_without_a_restart() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let mount = dir.path().join("mount");
    std::fs::create_dir(&mount).expect("create the mount");
    let mut generation = 0_u32;
    swap_generation(&mount, &mut generation, "first");
    std::os::unix::fs::symlink("..data/llm", mount.join("llm")).expect("link llm");
    let policy = dir.path().join("policy.yaml");
    write_file_policy(&policy, &mount);
    let backend = start_header_echo_backend();
    let proxy_port = free_port();
    let proxy = praxis_test_utils::start_proxy(&load_example(proxy_port, backend.port(), &policy, 0));
    assert_eq!(
        upstream_api_key(proxy.addr()).as_deref(),
        Some("first"),
        "the mounted value is read at startup"
    );

    for value in ["second", "third"] {
        assert_eq!(
            swap_until_seen(proxy.addr(), &mount, &mut generation, value).as_deref(),
            Some(value),
            "with the timer off, the directory watch alone adopts the swapped `..data` generation"
        );
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The fixture policy the example's `config_path` is rewritten to.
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

/// Write the fixture policy with its secret read from `llm/token` through a
/// `file` provider confined to `mount`.
#[cfg(unix)]
fn write_file_policy(policy: &Path, mount: &Path) {
    let fixture = std::fs::read_to_string(fixture_path()).expect("read the fixture policy");
    let from_file = fixture
        .replace(
            "{ kind: env }",
            &format!("{{ kind: file, base_dir: {:?} }}", mount.to_str().expect("utf8 path")),
        )
        .replace("ref: CARGO_PKG_NAME", "ref: llm/token");
    std::fs::write(policy, from_file).expect("write the file-backed policy");
}

/// Swap `mount`'s `..data` to a new generation holding `value` at
/// `llm/token`, the way the kubelet does, until a request carries `value`.
/// Each attempt swaps again, so a watch attached late still sees a change.
/// The last value seen.
#[cfg(unix)]
fn swap_until_seen(proxy: &str, mount: &Path, generation: &mut u32, value: &str) -> Option<String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut seen = None;
    while seen.as_deref() != Some(value) && Instant::now() < deadline {
        swap_generation(mount, generation, value);
        let settle = Instant::now() + Duration::from_secs(1);
        while seen.as_deref() != Some(value) && Instant::now() < settle {
            std::thread::sleep(Duration::from_millis(100));
            seen = upstream_api_key(proxy);
        }
    }
    seen
}

/// Write the next generation, a directory holding `llm/token`, into `mount`,
/// rename a new `..data` link over the old one, and delete the old generation.
#[cfg(unix)]
fn swap_generation(mount: &Path, generation: &mut u32, value: &str) {
    let previous = mount.join(format!("..gen_{generation}"));
    *generation = generation.saturating_add(1);
    let name = format!("..gen_{generation}");
    std::fs::create_dir_all(mount.join(&name).join("llm")).expect("create the generation");
    std::fs::write(mount.join(&name).join("llm/token"), value).expect("write the token");
    std::os::unix::fs::symlink(&name, mount.join("..data_tmp")).expect("link the new generation");
    std::fs::rename(mount.join("..data_tmp"), mount.join("..data")).expect("swap ..data");
    if previous.exists() {
        std::fs::remove_dir_all(previous).expect("delete the old generation");
    }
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
