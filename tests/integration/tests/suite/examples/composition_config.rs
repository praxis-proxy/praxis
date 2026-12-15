// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Exercise distribution fallback selection through the effective dump.

use std::{path::Path, process::Command};

use praxis_test_utils::example_config_path;

/// Run the shipped example with its own working directory.
fn example(directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_composition-config-example"));
    command.current_dir(directory);
    command
}

/// Assert the selected source and the actual resolved listener.
fn check_dump(command: &mut Command, source: &str, listener: &str) {
    let output = command.output().expect("run composition example");
    assert!(output.status.success(), "{output:?}");
    let dump: serde_yaml::Value = serde_yaml::from_slice(&output.stdout).expect("effective YAML");
    assert_eq!(dump["config_source"], source, "wrong configuration source");
    assert_eq!(
        dump["configuration"]["listeners"][0]["name"], listener,
        "unexpected configured listener"
    );
    assert_eq!(
        dump["resolved_listeners"][0]["name"], listener,
        "unexpected resolved listener"
    );
    assert_eq!(
        dump["resolved_listeners"][0]["filters"][0]["filter"], "static_response",
        "expected the static response pipeline"
    );
}

/// The distribution supplies YAML only when the operator file is absent.
#[test]
fn operator_source_precedence() {
    let dir = tempfile::tempdir().expect("isolated working directory");
    check_dump(&mut example(dir.path()), "<built-in default>", "embedded");
    let local = dir.path().join("praxis.yaml");
    std::fs::copy(example_config_path("operations/runtime-services.yaml"), local).expect("install config");
    check_dump(&mut example(dir.path()), "praxis.yaml", "http");
    let explicit = example_config_path("operations/composition-config.yaml");
    check_dump(example(dir.path()).args(["-c", &explicit]), &explicit, "embedded");
}

/// A broken operator link must fail before any fallback YAML is printed.
#[cfg(unix)]
#[test]
fn broken_local_link_rejects_dump() {
    let dir = tempfile::tempdir().expect("isolated working directory");
    std::os::unix::fs::symlink("missing.yaml", dir.path().join("praxis.yaml")).expect("link missing config");
    let output = example(dir.path()).output().expect("run composition example");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("praxis.yaml"),
        "{output:?}"
    );
    assert!(output.stdout.is_empty());
}

/// Resolve the bundled YAML in an empty directory, then serve a real request.
#[test]
fn fallback_serves_welcome() {
    const CHILD: &str = "PRAXIS_TEST_BUNDLED_CONFIG";
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir().expect("isolated working directory");
        let output = Command::new(std::env::current_exe().expect("suite binary"))
            .current_dir(dir.path())
            .env(CHILD, "1")
            .args(["--exact", "examples::composition_config::fallback_serves_welcome"])
            .output()
            .expect("run isolated listener");
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return;
    }
    let (mut config, file, _) = praxis::ServerComposition::standard()
        .with_fallback_config(include_str!(
            "../../../../../crates/server/examples/composition-config.yaml"
        ))
        .load_config(None)
        .expect("load bundled configuration");
    assert!(file.is_none(), "expected no operator file");
    config.listeners[0].address = format!("127.0.0.1:{}", praxis_test_utils::free_port());
    let proxy = praxis_test_utils::start_proxy(&config);
    let (status, body) = praxis_test_utils::http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200, "bundled listener should respond successfully");
    assert_eq!(body, "Welcome", "bundled listener should serve its configured body");
}
