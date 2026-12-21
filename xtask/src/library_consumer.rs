// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Compile standalone Rust callers with the default and unified UDP dependency graphs.

use std::{error::Error, process::Command};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// A default-feature consumer can still construct a complete stream-listener literal.
const CONSUMER_SOURCE: &str = r#"use praxis_core::config::{Listener, ProtocolKind};

fn main() {
    let _listener = Listener {
        name: "web".to_owned(),
        address: "127.0.0.1:8080".to_owned(),
        cluster: None,
        downstream_keepalive_timeout_ms: None,
        downstream_read_timeout_ms: None,
        filter_chains: vec!["main".to_owned()],
        forward_proxy: None,
        http1_only: false,
        job_queue: None,
        max_connections: None,
        protocol: ProtocolKind::Http,
        tcp_idle_timeout_ms: None,
        tcp_max_duration_secs: None,
        tcp_session_timeout_ms: None,
        tls: None,
        upgrade_policy: None,
        upstream: None,
    };
}
"#;

/// A consumer can override listener defaults when a sibling enables UDP on Praxis core.
const UNIFIED_CONSUMER_SOURCE: &str = r#"use praxis_core::config::{Listener, ProtocolKind};

fn main() {
    let listener = Listener {
        protocol: ProtocolKind::Tcp,
        ..Listener::new("db", "127.0.0.1:5432")
    };
    udp_feature_peer::check(&listener);
}
"#;

/// Report a failed check without leaving a temporary consumer behind.
pub(crate) fn run() {
    if let Err(error) = check() {
        eprintln!("standalone library consumer failed: {error}");
        std::process::exit(1);
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Compile a source consumer that cannot inherit root workspace patches.
fn check() -> Result<(), Box<dyn Error>> {
    let consumer = tempfile::tempdir()?;
    prepare(consumer.path())?;
    for args in [
        &["--bin", "praxis-library-consumer-check"][..],
        &["--features", "udp-feature-peer", "--bin", "unified"],
    ] {
        let status = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .arg("check")
            .args(args)
            .arg("--manifest-path")
            .arg(consumer.path().join("Cargo.toml"))
            .current_dir(consumer.path())
            .status()?;
        if !status.success() {
            return Err(format!("cargo check {} exited with {status}", args.join(" ")).into());
        }
    }
    Ok(())
}

/// Write an isolated Cargo workspace with a source dependency on Praxis core.
fn prepare(consumer: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let core = crate::paths::workspace_root().join("crates/core");
    let core = serde_json::to_string(&core.to_string_lossy().replace('\\', "/"))?;
    let manifest = format!(
        r#"[package]
name = "praxis-library-consumer-check"
version = "0.0.0"
edition = "2024"

[workspace]

[[bin]]
name = "unified"
path = "src/bin/unified.rs"
required-features = ["udp-feature-peer"]

[dependencies]
praxis-core = {{ package = "praxis-proxy-core", path = {core} }}
udp-feature-peer = {{ path = "udp-feature-peer", optional = true }}
"#
    );
    prepare_udp_peer(consumer, &core)?;
    std::fs::create_dir_all(consumer.join("src/bin"))?;
    std::fs::write(consumer.join("Cargo.toml"), manifest)?;
    std::fs::write(consumer.join("src/main.rs"), CONSUMER_SOURCE)?;
    std::fs::write(consumer.join("src/bin/unified.rs"), UNIFIED_CONSUMER_SOURCE)?;
    Ok(())
}


/// Enable UDP through a sibling dependency and read its feature-gated field.
fn prepare_udp_peer(consumer: &std::path::Path, core: &str) -> Result<(), Box<dyn Error>> {
    let peer = consumer.join("udp-feature-peer");
    let manifest = format!(
        r#"[package]
name = "udp-feature-peer"
version = "0.0.0"
edition = "2024"

[dependencies]
praxis-core = {{ package = "praxis-proxy-core", path = {core}, features = ["udp-proxy"] }}
"#
    );
    std::fs::create_dir_all(peer.join("src"))?;
    std::fs::write(peer.join("Cargo.toml"), manifest)?;
    std::fs::write(
        peer.join("src/lib.rs"),
        "pub fn check(listener: &praxis_core::config::Listener) { let _settings = listener.udp; }\n",
    )?;
    Ok(())
}
