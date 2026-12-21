// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Integration tests for the process's own logs: `runtime.logging` file
//! output, and the startup line naming the network backend.

use std::{
    fs, io,
    net::TcpStream,
    process::{Command, Stdio},
};

use praxis_test_utils::{PraxisProcess, free_port, praxis_bin, wait_for_tcp};

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

fn terminate_gracefully(mut child: std::process::Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(child.id().to_string())
            .status()
            .expect("send SIGTERM");
        let status = child.wait().expect("wait child");
        assert!(status.success(), "graceful shutdown should exit zero");
    }
    #[cfg(not(unix))]
    {
        child.kill().expect("kill child");
        let _ = child.wait().expect("wait child");
    }
}

fn ping_proxy(port: u16) {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
    io::Write::write_all(
        &mut stream,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .expect("write request");
    let mut buf = Vec::new();
    let _read = io::Read::read_to_end(&mut stream, &mut buf);
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
// Spawns the `praxis` binary and waits for it to exit. Under cargo-llvm-cov the
// spawned binary is instrumented and can deadlock on exit (coverage flush) on
// constrained runners, hanging child.wait(). The logging paths are covered by
// unit and schema tests, so skip this end-to-end spawn test under coverage; it
// still runs in `make test`.
#[cfg_attr(
    coverage,
    ignore = "spawns the praxis binary; deadlocks on exit under llvm-cov instrumentation"
)]
fn process_log_non_blocking_flushes_on_shutdown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log_path = dir.path().join("proxy.log");
    let port = free_port();
    let config = format!(
        r#"
runtime:
  logging:
    output: file
    file_path: {{log}}
    non_blocking: true
    buffer_size: 128

shutdown_timeout_secs: 1

listeners:
  - name: web
    address: "127.0.0.1:{{port}}"
    filter_chains: [main]

filter_chains:
  - name: main
    filters:
      - filter: credential_injection
        clusters:
          - name: example
            header: Authorization
            value: example
            strip_client_credential: true
      - filter: static_response
        status: 200
        body: "ok"
"#
    )
    .replace("{log}", &log_path.display().to_string());

    let config_path = dir.path().join("praxis.yaml");
    fs::write(&config_path, config.replace("{port}", &port.to_string())).expect("write config");
    let child = Command::new(praxis_bin())
        .arg("-c")
        .arg(&config_path)
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn praxis");
    wait_for_tcp(&format!("127.0.0.1:{port}"));
    ping_proxy(port);
    terminate_gracefully(child);

    let active = fs::read_to_string(&log_path).unwrap_or_default();
    assert_eq!(
        active.matches("remove strip_client_credential").count(),
        1,
        "the configured file should receive the startup deprecation warning once: {active:?}"
    );
    assert!(
        active.contains("INFO"),
        "non-blocking logs should flush to disk on graceful shutdown: {active:?}"
    );
}

#[test]
#[cfg_attr(
    coverage,
    ignore = "spawns the praxis binary; deadlocks on exit under llvm-cov instrumentation"
)]
fn startup_log_names_the_network_backend() {
    let port = free_port();
    let config = format!(
        r#"
shutdown_timeout_secs: 1
listeners:
  - name: web
    address: "127.0.0.1:{port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
        body: "ok"
"#
    );
    let mut proxy = PraxisProcess::spawn(&config, &format!("127.0.0.1:{port}"));

    let status = proxy.terminate();

    let logs = proxy.logs();
    let backend = if cfg!(feature = "hyper") { "hyper" } else { "pingora" };
    let startup = logs.lines().find(|line| line.contains("initializing server"));
    assert!(status.success(), "graceful shutdown should exit zero:\n{logs}");
    assert!(
        startup.is_some_and(|line| line.contains(&format!("backend=\"{backend}\""))),
        "the startup line must name the {backend} backend this suite runs on:\n{logs}"
    );
}

#[cfg(feature = "policy-builtins")]
#[test]
fn policy_validation_warns_with_only_the_credential_header_name() {
    let warning = credential_warning("global:\n  authentication: [jwt-user]");
    assert!(warning.contains("global.assertions.request.strip"));
    assert!(warning.contains("delegated token"));
}

#[cfg(feature = "policy-builtins")]
#[test]
fn hooks_validation_recommends_removal_after_policy() {
    let warning = credential_warning("engine_settings: {dispatch: hooks}");
    assert!(warning.contains("`request_remove` in a `headers` filter after `policy`"));
    assert!(!warning.contains("global.assertions.request.strip"));
}

/// Validate the same resolver under each supported dispatch mode.
#[cfg(feature = "policy-builtins")]
fn credential_warning(settings: &str) -> String {
    let dir = tempfile::tempdir().expect("tempdir");
    let policy = dir.path().join("policy.yaml");
    let config = dir.path().join("praxis.yaml");
    let marker = "synthetic-fixture-value-for-redaction";
    fs::write(
        &policy,
        format!(
            "plugins:\n  - name: jwt-user\n    kind: identity/jwt\n    hooks: [identity.resolve]\n    config:\n      trusted_issuers:\n        - issuer: https://idp.example.com\n          audiences: [example]\n          algorithms: [HS256]\n          decoding_key: {{kind: secret, secret: {marker}}}\n{settings}\n"
        ),
    )
    .expect("write policy fixture");
    fs::write(
        &config,
        format!(
            "listeners:\n  - name: web\n    address: 127.0.0.1:8080\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: policy\n        config_path: {}\n      - filter: static_response\n        status: 200\n        body: ok\n",
            policy.display(),
        ),
    )
    .expect("write proxy fixture");

    let output = Command::new(praxis_bin())
        .arg("--validate")
        .arg("--config")
        .arg(config)
        .env("RUST_LOG", "warn")
        .output()
        .expect("run offline validation");
    assert!(output.status.success(), "the policy fixture must validate");
    let logs = String::from_utf8_lossy(&output.stderr);
    assert!(!logs.contains(marker), "diagnostics must omit credential values");
    let diagnostic = logs
        .lines()
        .find(|line| line.contains("may be forwarded upstream"))
        .expect("JWT validation must warn about the inbound credential");
    assert!(
        diagnostic.contains("authorization"),
        "the warning must name the credential header"
    );
    diagnostic.to_owned()
}
