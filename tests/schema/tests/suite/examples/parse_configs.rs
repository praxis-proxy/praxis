// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Tests that all example configs parse successfully.

use praxis_core::{ProxyError, config::Config};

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
        #[cfg(not(feature = "udp-proxy"))]
        if matches!(
            entry.file_name().and_then(|name| name.to_str()),
            Some("udp-proxy.yaml" | "udp-session-affinity.yaml" | "udp-per-packet.yaml" | "udp-dns.yaml")
        ) {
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
        #[cfg(not(feature = "jobs-config"))]
        if entry.file_name().is_some_and(|n| n == "background-jobs.yaml") {
            continue;
        }
        Config::from_file(&entry).unwrap_or_else(|e| panic!("{}: {e}", entry.display()));
        count += 1;
    }
    assert!(count > 0, "no YAML files found in {root}");
}

#[test]
fn udp_example_requires_the_core_udp_protocol() -> Result<(), Box<dyn std::error::Error>> {
    let yaml = include_str!("../../../../../examples/configs/protocols/udp-proxy.yaml");
    if let Ok(protocol) = serde_yaml::from_str::<praxis_core::config::ProtocolKind>("udp") {
        let config = Config::from_yaml(yaml)?;
        let listener = config.listeners.first().ok_or("fixed-target example has no listener")?;
        assert_eq!(listener.protocol, protocol, "the example must select the UDP adapter");
    } else {
        let result = Config::from_yaml(yaml);
        assert!(
            matches!(&result, Err(ProxyError::Config(message)) if message.contains("unknown variant `udp`")),
            "a build without UDP must diagnose the disabled protocol: {result:?}"
        );
    }

    Ok(())
}

#[cfg(feature = "udp-proxy")]
#[test]
fn udp_examples_roundtrip_both_modes_and_shared_dns_port() -> Result<(), Box<dyn std::error::Error>> {
    for yaml in [
        include_str!("../../../../../examples/configs/protocols/udp-proxy.yaml"),
        include_str!("../../../../../examples/configs/protocols/udp-session-affinity.yaml"),
        include_str!("../../../../../examples/configs/protocols/udp-per-packet.yaml"),
        include_str!("../../../../../examples/configs/protocols/udp-dns.yaml"),
    ] {
        let config = Config::from_yaml(yaml)?;
        let dump = serde_yaml::to_string(&config)?;
        let restored = Config::from_yaml(&dump)?;

        assert_eq!(
            serde_yaml::to_value(restored.listeners)?,
            serde_yaml::to_value(config.listeners)?,
            "UDP listener settings must survive a config dump"
        );
    }

    Ok(())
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
