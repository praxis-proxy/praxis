// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

#![forbid(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::disallowed_methods,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::min_ident_chars,
    clippy::missing_assert_message,
    clippy::panic,
    clippy::partial_pub_fields,
    clippy::shadow_unrelated,
    clippy::unwrap_used,
    clippy::wildcard_enum_match_arm,
    reason = "test utility code"
)]
#![allow(let_underscore_drop, reason = "test utility code")]

//! Shared test utilities for the Praxis workspace.

pub mod example_config;
pub mod filters;
pub mod fips;
// Run the same advisory in the integration harness, which skips server unit tests.
#[cfg(test)]
#[path = "../../../crates/server/src/host_checks.rs"]
mod host_checks;
pub mod load;
pub mod net;
pub mod payload;
pub mod process;
pub mod process_metrics;
pub mod proxy;
pub mod tls_probe;
#[cfg(feature = "udp-proxy")]
pub mod udp;

pub use example_config::{allow_loopback_endpoints, example_config_path, load_example_config, patch_yaml};
pub use fips::{FIPS_HOST_ENV, approved_mode, assert_fips_host_if_declared, expect_approved_mode, fips_host};
pub use load::{
    ContinuousLoadDriver, ContinuousLoadReport, ContinuousLoadSnapshot, LoadReport, collect_responses, concurrent_gets,
    idle_keepalive_connections, is_closed_by_peer, open_requests, read_raw_responses,
};
pub use net::*;
pub use payload::PayloadSpec;
pub use process::{PraxisProcess, ProcessLogChunk, ProcessLogCursor, READY_TIMEOUT};
#[cfg(target_os = "linux")]
pub use process::{own_open_file_limits, raise_own_open_file_limit};
pub use process_metrics::{ProcessSample, sample_process};
pub use proxy::{
    PRAXIS_BIN_ENV, ProxyGuard, ReloadableProxyGuard, build_pipeline, custom_filter_yaml, praxis_bin, registry_with,
    simple_proxy_yaml, start_full_proxy, start_full_proxy_with_kv_stores, start_full_proxy_with_overload,
    start_full_proxy_with_registry, start_proxy, start_proxy_with_overload, start_proxy_with_registry,
    start_reloadable_proxy, start_reloadable_proxy_with_registry, start_tls_proxy, start_tls_proxy_no_wait,
    start_tls_proxy_no_wait_with_registry,
};
