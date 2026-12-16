// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

#![forbid(unsafe_code)]

//! Resilience, fault-tolerance, and throughput test suite for Praxis.

#![allow(
    clippy::allow_attributes_without_reason,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::clone_on_ref_ptr,
    clippy::cognitive_complexity,
    clippy::default_trait_access,
    clippy::disallowed_methods,
    clippy::doc_markdown,
    clippy::doc_nested_refdefs,
    clippy::expect_used,
    clippy::format_push_string,
    clippy::indexing_slicing,
    clippy::iter_over_hash_type,
    clippy::items_after_statements,
    clippy::len_zero,
    clippy::manual_is_multiple_of,
    clippy::manual_let_else,
    clippy::map_unwrap_or,
    clippy::map_with_unused_argument_over_ranges,
    clippy::min_ident_chars,
    clippy::needless_raw_string_hashes,
    clippy::needless_raw_strings,
    clippy::panic,
    clippy::print_stderr,
    clippy::redundant_closure_for_method_calls,
    clippy::shadow_unrelated,
    clippy::single_char_lifetime_names,
    clippy::string_add,
    clippy::struct_field_names,
    clippy::tests_outside_test_module,
    clippy::too_many_lines,
    clippy::unwrap_used,
    clippy::used_underscore_binding,
    clippy::useless_format,
    clippy::wildcard_enum_match_arm,
    reason = "test code"
)]

mod backend_failure;
mod backend_recovery;
mod circuit_breaker_resilience;
mod concurrent_load;
mod dns_failure;
mod health_check_recovery;
mod large_payload;
mod multi_listener_isolation;
mod payload_fanout;
#[cfg(target_os = "linux")]
mod payload_lifecycle;
#[cfg(target_os = "linux")]
mod payload_metadata;
#[cfg(target_os = "linux")]
mod payload_resources;
mod rate_limit_burst;
mod reload_under_load;
mod retry;
mod slow_client;
mod throughput_body;
mod throughput_filter_chain;
mod throughput_production;
mod throughput_simple;
mod throughput_tcp;
mod throughput_utils;
#[cfg(feature = "udp-proxy")]
mod udp;
mod upstream_tls_failure;
