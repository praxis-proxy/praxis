// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Integration tests for example configurations.

mod test_utils;
#[expect(unreachable_pub)]
pub use test_utils::load_example_config;

mod access_log_fields;
mod access_log_file_sink;
#[cfg(feature = "access-log-syslog")]
mod access_log_syslog;
mod access_log_template;
mod access_logging;
mod admin_interface;
mod admin_kv_store;
mod all_examples_validate;
mod api_key_filter;
mod authority_from_endpoint;
mod authority_override;
#[cfg(feature = "jobs-config")]
mod background_job_outcomes;
mod background_jobs;
#[cfg(feature = "bandwidth")]
mod bandwidth_limiting;
mod basic_reverse_proxy;
#[cfg(feature = "iterative-request-router")]
mod bound_upstream_dispatch;
mod branching;
mod canary_routing;
mod circuit_breaker;
#[cfg(feature = "cloud-events-filter")]
mod cloud_events;
mod cluster_base_path;
#[cfg(feature = "cluster-grpc")]
mod cluster_grpc;
mod cluster_max_connections;
mod cluster_references;
#[cfg(feature = "composition-config")]
mod composition_config;
mod conditional_filters;
#[cfg(feature = "connect-failure-reselection")]
mod connect_failure;
mod credential_injection;
mod credential_injection_env_vars;
mod csrf;
mod default_config;
mod endpoint_selector;
mod errors_total;
#[cfg(target_os = "linux")]
mod file_descriptor_limits;
mod filter_resource_metrics;
#[cfg(feature = "forward-proxy")]
mod forward_proxy;
mod grpc_access_log;
mod grpc_condition;
mod grpc_detection;
mod grpc_health_check;
mod grpc_http2_upstream;
mod grpc_status_errors;
mod grpc_timeout;
mod grpc_web;
mod guardrails;
mod guardrails_per_model;
mod head_classifier;
mod header_manipulation;
mod header_presence_condition;
mod health_checks;
#[cfg(feature = "hedged-requests")]
mod hedged_requests;
mod hostname_upstream;
mod http_active_requests;
mod http_query;
#[cfg(feature = "iterative-request-router")]
mod iterative_request_router_circuit_breaker;
#[cfg(feature = "iterative-request-router")]
mod iterative_request_router_failover;
#[cfg(feature = "iterative-request-router")]
mod iterative_request_router_origin_failover;
#[cfg(feature = "iterative-request-router")]
mod iterative_request_router_sequence;
mod json_rpc;
#[cfg(any(feature = "policy-builtins", feature = "policy-jwt-openssl-fips"))]
pub(crate) mod jwt;
mod least_connections;
mod logging;
mod maglev;
mod max_body_guard;
mod max_connections;
mod metric_label_sets;
mod multi_listener;
mod operations;
#[cfg(unix)]
mod overload_actions;
#[cfg(unix)]
mod overload_gauges;
mod p2c;
mod path_based_routing;
mod path_rewriting;
mod payload_examples;
mod payload_processing;
#[cfg(feature = "spiffe")]
mod peer_identity_trust;
mod pipeline;
#[cfg(feature = "policy-builtins")]
mod policy;
#[cfg(feature = "policy-builtins")]
mod policy_admission;
#[cfg(any(
    feature = "policy-builtins",
    feature = "policy-api-key-fips",
    all(feature = "policy-api-key", feature = "policy-crypto-default"),
    all(feature = "policy-api-key", feature = "policy-crypto-fips")
))]
mod policy_api_key;
#[cfg(feature = "policy-builtins")]
mod policy_assertions;
#[cfg(feature = "policy-builtins")]
mod policy_basic;
#[cfg(feature = "policy-builtins")]
mod policy_conditional_auth;
#[cfg(feature = "policy-builtins")]
mod policy_context;
#[cfg(feature = "policy-builtins")]
mod policy_dpop;
#[cfg(feature = "policy-builtins")]
mod policy_file_secret;
#[cfg(feature = "policy-builtins")]
mod policy_http;
#[cfg(feature = "policy-builtins")]
mod policy_jwks;
#[cfg(feature = "policy-jwt-fips")]
mod policy_jwt_fips;
#[cfg(feature = "policy-builtins")]
mod policy_llm;
#[cfg(feature = "policy-builtins")]
mod policy_llm_input;
#[cfg(feature = "policy-builtins")]
mod policy_llm_rate_limit;
#[cfg(feature = "policy-builtins")]
mod policy_llm_request;
#[cfg(feature = "policy-builtins")]
mod policy_llm_token_rate_limit;
#[cfg(feature = "policy-builtins")]
mod policy_mcp_request;
#[cfg(feature = "policy-builtins")]
mod policy_mcp_response;
#[cfg(feature = "policy-builtins")]
mod policy_mcp_routed_credential;
#[cfg(feature = "policy-builtins")]
mod policy_query_credential;
#[cfg(feature = "policy-builtins")]
mod policy_rate_limit;
#[cfg(feature = "policy-builtins")]
mod policy_request_context;
#[cfg(feature = "policy-builtins")]
mod policy_routed_credential;
#[cfg(feature = "policy-builtins")]
mod policy_secret_refresh;
#[cfg(feature = "policy-builtins")]
mod policy_session_header;
mod priority_lb;
mod process_logging;
mod protocol_examples;
mod protocols;
mod random;
mod rate_limit_shadow;
mod redirect;
mod retry_outcomes;
mod retry_policy;
mod ring_hash;
mod round_robin;
mod route_on_promoted_header;
mod route_templates;
mod routing_health;
#[cfg(all(feature = "runtime-services", unix))]
mod runtime_services;
mod security_examples;
mod selected_upstream_conditions;
mod session_affinity;
mod slow_start;
mod static_response;
mod status_code_label;
mod sticky_sessions;
mod stream_buffer;
mod subset_lb;
mod tcp_active_connections;
mod tcp_byte_counters;
mod tcp_connection_metrics;
mod tcp_connections_total;
mod timeout;
mod tls_examples;
mod trace_context;
#[cfg(feature = "otel")]
mod tracing_otlp;
mod traffic_management_examples;
mod trusted_private_endpoints;
#[cfg(feature = "udp-proxy")]
mod udp_dns;
#[cfg(feature = "udp-proxy")]
mod udp_per_packet;
#[cfg(feature = "udp-proxy")]
mod udp_proxy;
#[cfg(feature = "udp-proxy")]
mod udp_session_affinity;
mod upstream_requests_total;
mod url_rewriting;
mod virtual_hosts;
mod websocket;
mod weighted_load_balancing;
mod zone_aware;

#[cfg(feature = "tls-health-check")]
mod tls_health_check;
