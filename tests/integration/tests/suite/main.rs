// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

#![forbid(unsafe_code)]

//! Integration test suite for Praxis.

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

#[cfg(any(feature = "pingora", feature = "hyper"))]
mod address_fallback;
mod adversarial;
mod async_response_body;
#[cfg(feature = "bandwidth")]
mod bandwidth_limit;
mod body;
mod body_filter_failures;
mod body_pipeline;
mod body_release;
#[cfg(feature = "bound-upstream-request-body")]
mod bound_upstream_body;
mod branch_chains;
mod compression;
mod conditions;
mod cors;
mod credential_store_parity;
mod csrf;
mod downstream_addrs;
mod downstream_keepalive;
mod downstream_read_timeout;
mod drain_handoff;
mod error_response;
mod examples;
mod failure_mode;
#[cfg(target_os = "linux")]
mod fd_limits;
mod filter_composition;
mod filter_metadata;
mod fips;
#[cfg(feature = "forward-proxy")]
mod forward_proxy;
mod grpc_access_log;
mod guardrails;
mod health_check;
mod hot_reload;
mod http_active_requests;
#[cfg(feature = "hyper")]
mod hyper_backend;
mod ip_acl;
#[cfg(feature = "iterative-request-router")]
mod iterative_request_router;
mod json_body_field;
mod json_rpc;
mod kv_admin;
mod metric_labels;
mod path_rewrite;
mod payload_processing;
mod payload_transport;
mod per_listener_pipeline;
#[cfg(any(feature = "pingora", feature = "hyper"))]
mod pingora_response_trailers;
mod pipelines_admin;
#[cfg(feature = "policy-builtins")]
mod policy_boundary;
#[cfg(all(feature = "candidate-constraints", feature = "policy-builtins"))]
mod policy_candidate_constraints;
#[cfg(feature = "policy-engine")]
mod policy_limit_headers;
#[cfg(feature = "policy-engine")]
mod policy_llm_denial_status;
#[cfg(feature = "policy-builtins")]
mod policy_response_hook;
mod process_logging;
mod prometheus_metrics;
mod query;
mod rate_limit;
#[cfg(feature = "pingora")]
mod rejection_lifecycle;
mod request_header_change;
mod response_body_cancellation;
mod response_body_end_of_stream;
mod response_framing;
mod retry;
mod route_decision;
mod route_templates;
mod routing;
mod security;
mod selected_upstream_body;
#[cfg(feature = "iterative-request-router")]
mod selected_upstream_body_subrequests;
mod selected_upstream_preset_endpoint;
mod sni_router;
#[cfg(feature = "chain-binding")]
mod staged_cluster_callout;
mod stats_admin;
mod stdout_sink;
mod stream_buffer_adapter;
mod stream_buffer_disconnect;
mod streaming_terminal_response;
#[cfg(feature = "spiffe")]
mod svid_differential;
mod tcp_access_log;
mod tcp_active_connections;
mod tcp_byte_counters;
mod tcp_connection_metrics;
mod tcp_connections_total;
mod tcp_edge_cases;
mod tcp_load_balancer;
mod tls;
mod tls_handshake_logging;
mod trace_context_propagation;
#[cfg(feature = "udp-proxy")]
mod udp;
mod upstream_http2;
mod upstream_requests_total;
mod url_rewrite;
mod url_target_tls;
mod via;
mod websocket;
#[cfg(feature = "pingora")]
mod websocket_admission;
mod wildcard_routing;

#[cfg(feature = "tls-health-check")]
mod tls_health_check;
