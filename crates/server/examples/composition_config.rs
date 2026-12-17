// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Dump the operator configuration or the distribution's bundled fallback.

use clap::Parser;
use praxis::ServerComposition;

/// Operator configuration selection.
#[derive(Parser)]
struct Args {
    /// Path to the operator's configuration.
    #[arg(short, long)]
    config: Option<String>,
}

/// Inspect the selected configuration without starting the proxy.
fn main() -> Result<(), praxis::StartupError> {
    let args = Args::parse();
    praxis::with_bootstrap_logging(|| {
        ServerComposition::standard()
            .with_fallback_config(include_str!("composition-config.yaml"))
            .dump_config(args.config.as_deref(), &mut std::io::stdout())
    })
}
