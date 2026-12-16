// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Embed a direct router with one connection-failure alternative.

#[path = "connect_failure/router.rs"]
mod router;

/// Start the example distribution with its custom routing extension.
fn main() -> Result<(), praxis::StartupError> {
    let config = praxis_core::config::Config::from_yaml(include_str!(
        "../../../examples/configs/traffic-management/connect-failure-reselection.yaml"
    ))?;
    praxis::try_run_server_with_registry(config, router::registry()?, None, None)
}
