// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

#![deny(unsafe_code)]
#![cfg_attr(not(all(unix, feature = "overload-actions")), forbid(unsafe_code))]

//! Server bootstrap for the Praxis proxy.
//!
//! `praxis` is the top of the crate dependency flow
//! `server -> protocol -> filter -> core -> tls` and the library behind
//! the `praxis-proxy` binary. It wires the other crates together into a
//! running proxy: loading configuration, building the filter registry,
//! resolving named filter chains into concrete pipelines, and starting
//! the network backend's runtime ([`praxis_core::backend`]).
//!
//! Responsibilities:
//! - Configuration loading and config-path resolution ([`load_config`], [`resolve_config_path`]).
//! - Registry assembly with built-in and auto-discovered external filters ([`build_full_registry`]); external filter
//!   crates are discovered at build time via `[package.metadata.praxis-filters]`.
//! - Pipeline resolution: named chains are concatenated into per-listener [`FilterPipeline`]s at startup
//!   ([`resolve_pipelines`]).
//! - Validation of an unpublished configuration candidate ([`validate_config_with_composition`]).
//! - Running the server ([`try_run_server`], [`try_run_server_with_registry`], or the never-returning [`run_server`]
//!   and [`run_server_with_registry`]) and the file-watching hot-reload path that rebuilds and atomically swaps
//!   pipelines when the config file changes.
//!
//! [`FilterPipeline`]: praxis_filter::FilterPipeline

// A proxy with no network backend has nothing to bind a listener with, and
// one with two has no way to choose. Each backend is a Cargo feature;
// `pingora` is on by default, and a `--no-default-features` build names the
// one it wants.
#[cfg(not(any(feature = "pingora", feature = "hyper")))]
compile_error!(
    "praxis-proxy needs a network backend: enable the `pingora` feature (on by default) or build with \
     `--no-default-features --features hyper`"
);
#[cfg(all(feature = "pingora", feature = "hyper"))]
compile_error!(
    "the `pingora` and `hyper` network backends are mutually exclusive: build the hyper backend with \
     `--no-default-features --features hyper`"
);

/// Jemalloc integration for the opt-in overload manager.
#[cfg(all(unix, feature = "overload-actions"))]
pub mod allocator;
mod composition;
mod dump;
mod fd_limit;
#[cfg(test)]
mod host_checks;
#[cfg(feature = "jobs-config")]
pub(crate) mod jobs;
pub(crate) mod pipelines;
#[cfg(feature = "config-reload")]
pub(crate) mod reload;
#[cfg(feature = "config-reload")]
pub(crate) mod reload_diagnostics;
mod server;
pub(crate) mod startup_checks;
#[cfg(feature = "admin-api")]
mod version;
#[cfg(feature = "config-reload")]
pub(crate) mod watcher;
pub use composition::{CompositionError, ExtensionContext, RegistryContext, ServerComposition, ValidatorContext};
pub use dump::dump_with_composition;
pub use pipelines::{build_full_registry, build_subrequest_client, resolve_pipelines};
#[cfg(feature = "runtime-services")]
pub use praxis_core::server::{
    RuntimeReady, RuntimeService, RuntimeServiceContext, RuntimeServiceFuture, RuntimeShutdown,
};
pub use praxis_core::{
    config::load_config,
    logging::{TracingGuard, init_tracing, with_bootstrap_logging},
};
pub use praxis_filter::{PipelineExtension, RequestExtensions};
pub use server::{
    StartupError, check_root_privilege, fatal, install_crypto_provider, report_fatal, resolve_config_path, run_server,
    run_server_with_composition, run_server_with_registry, try_run_server, try_run_server_with_composition,
    try_run_server_with_registry, validate_config, validate_config_with_composition, validate_parsed_config_pipelines,
    validate_with_composition,
};
pub use startup_checks::fips_blocker;
#[cfg(feature = "admin-api")]
pub use version::process_version_info;

/// Test-only helpers.
#[cfg(test)]
pub(crate) mod test_support {
    use praxis_core::subrequest::SubRequestConnector;

    /// Build a `SubRequestConnector`, installing the crypto provider first.
    ///
    /// Unit tests construct connectors directly, bypassing the server
    /// bootstrap that normally installs the provider. Pingora builds a TLS
    /// client config while the connector is created, and rustls has no
    /// implicit fallback — the Pingora fork enables `custom-provider` — so
    /// without this the constructor panics.
    ///
    /// Production is unaffected: `run_server_*` installs during bootstrap,
    /// well before any connector exists.
    pub(crate) fn connector(peers: usize) -> SubRequestConnector {
        praxis_tls::provider::install();
        SubRequestConnector::new(peers, None)
    }
}
