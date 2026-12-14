// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Differential check of the X.509-SVID conformance corpus against go-spiffe.
//!
//! Builds the image under `tests/integration/svid-differential` and runs it over
//! `crates/tls/tests/fixtures/svid`. The check is one-way: go-spiffe must not
//! reject a case the corpus accepts, and every case where the corpus is
//! stricter must be listed in `go-spiffe-divergences.tsv` with a reason.
//!
//! Needs `docker` or `podman`, and network access for the first build.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use praxis_test_utils::detect_container_engine;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Local tag of the image the test builds.
const IMAGE: &str = "localhost/praxis-svid-differential:test";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn go_spiffe_agrees_with_the_svid_corpus() {
    let engine = detect_container_engine();
    let context = repo_root().join("tests/integration/svid-differential");
    run(
        Command::new(&engine)
            .args(["build", "--quiet", "--tag", IMAGE, "--file"])
            .arg(context.join("Containerfile"))
            .arg(&context),
        "build the differential image",
    );

    let fixtures = repo_root().join("crates/tls/tests/fixtures/svid");
    let mount = format!("{}:/fixtures:ro", fixtures.display());
    // The fixtures are source files, so skip SELinux relabeling rather than
    // change their labels.
    run(
        Command::new(&engine).args([
            "run",
            "--rm",
            "--security-opt",
            "label=disable",
            "--volume",
            &mount,
            IMAGE,
        ]),
        "go-spiffe verdicts match the corpus",
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The workspace root.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Run `command` and panic with its output unless it succeeds.
fn run(command: &mut Command, what: &str) {
    let output = command
        .output()
        .unwrap_or_else(|err| panic!("{what}: failed to run {command:?}: {err}"));
    assert!(
        output.status.success(),
        "{what}: {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
