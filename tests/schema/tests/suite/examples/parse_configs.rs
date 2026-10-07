// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Tests that all example configs parse successfully.

use praxis_core::config::Config;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn all_example_configs_parse() {
    let root = format!("{}/../../examples/configs", env!("CARGO_MANIFEST_DIR"));
    let mut count = 0;
    for entry in walkdir(&root) {
        #[cfg(not(feature = "tls-health-check"))]
        if entry.file_name().is_some_and(|name| name == "tls-health-check.yaml") {
            continue;
        }
        #[cfg(not(feature = "spiffe"))]
        if entry.file_name().is_some_and(|n| n == "tls-mtls-spiffe.yaml") {
            continue;
        }
        #[cfg(not(feature = "upstream-binding"))]
        if entry
            .file_name()
            .is_some_and(|n| n == "bound-upstream-condition.yaml" || n == "bound-upstream-dispatch.yaml")
        {
            continue;
        }
        #[cfg(not(feature = "fallback-cluster"))]
        if entry
            .file_name()
            .is_some_and(|name| name == "health-based-failover.yaml")
        {
            continue;
        }
        #[cfg(not(feature = "slow-start"))]
        if entry.file_name().is_some_and(|n| n == "slow-start.yaml") {
            continue;
        }
        #[cfg(not(feature = "forward-proxy"))]
        if entry.file_name().is_some_and(|n| {
            n == "forward-proxy.yaml" || n == "forward-proxy-ip-acl.yaml" || n == "forward-proxy-local-service.yaml"
        }) {
            continue;
        }
        Config::from_file(&entry).unwrap_or_else(|e| panic!("{}: {e}", entry.display()));
        count += 1;
    }
    assert!(count > 0, "no YAML files found in {root}");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Recursively collect all `.yaml` files under `root`.
fn walkdir(root: &str) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    let mut dirs = vec![std::path::PathBuf::from(root)];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "yaml") {
                files.push(path);
            }
        }
    }
    files
}
