// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Shared utility functions for Criterion benchmarks.

#![expect(clippy::unwrap_used, clippy::expect_used, reason = "benchmarks")]

use std::sync::LazyLock;

use http::{HeaderMap, Method, Uri};
use praxis_core::id::IdGenerator;
use praxis_filter::{HttpFilterContext, Request};

/// Deterministic ID generator for benchmarks.
static BENCH_ID_GENERATOR: LazyLock<IdGenerator> = LazyLock::new(|| IdGenerator::with_seed(0));

// -----------------------------------------------------------------------------
// Tokio Runtime
// -----------------------------------------------------------------------------

/// Build a single-threaded tokio runtime for async benchmarks.
pub(crate) fn bench_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

// -----------------------------------------------------------------------------
// Filter Context
// -----------------------------------------------------------------------------

/// Build an [`HttpFilterContext`] with no cluster, upstream,
/// or response header set.
pub(crate) fn make_ctx(req: &Request) -> HttpFilterContext<'_> {
    HttpFilterContext {
        buffered_request_body: None,
        body_done_indices: Vec::new(),
        branch_iterations: std::collections::HashMap::new(),
        client_addr: None,
        client_socket_addr: None,
        local_socket_addr: None,
        cluster: None,
        current_filter_id: None,
        downstream_tls: false,
        metrics_route: None,
        peer_identity: None,
        extensions: praxis_filter::RequestExtensions::default(),
        executed_branch_filters: Vec::new(),
        executed_filter_indices: Vec::new(),
        extra_request_headers: Vec::new(),
        request_headers_to_remove: Vec::new(),
        request_headers_to_set: Vec::new(),
        request_header_mutations: Vec::new(),
        filter_metadata: praxis_filter::FilterMetadata::default(),
        prior_pre_read_mutations: Vec::new(),
        grpc_completion: None,
        pre_read_mutations: Vec::new(),
        structured_metadata: std::collections::HashMap::new(),
        filter_results: std::collections::HashMap::new(),
        filter_state: std::collections::HashMap::new(),
        health_registry: None,
        id_generator: &BENCH_ID_GENERATOR,
        kv_stores: None,
        session_stores: None,
        subrequest_client: None,
        job_handle: None,
        subrequest_response_mode: praxis_filter::SubRequestResponseMode::Buffered,
        request: req,
        request_body_bytes: 0,
        request_body_mode: praxis_filter::BodyMode::Stream,
        request_start: std::time::Instant::now(),
        response_body_bytes: 0,
        response_delivery_complete: None,
        response_body_mode: praxis_filter::BodyMode::Stream,
        response_header: None,
        upstream_head_ended_stream: false,
        response_headers_modified: false,
        rewritten_path: None,
        selected_endpoint_index: None,
        attempted_endpoints: Vec::new(),
        retry_policy: None,
        route_retry_policy: None,
        hedge_policy: None,
        cluster_admission: None,
        endpoint_lease: None,
        endpoint_reselector: None,
        pinned_endpoint_address: None,
        time_source: &praxis_core::time::SystemTimeSource,
        upstream: None,
        upstream_reached: false,
    }
}

// -----------------------------------------------------------------------------
// HTTP Requests
// -----------------------------------------------------------------------------

/// Build a GET request targeting the given path.
pub(crate) fn make_request(path: &str) -> Request {
    Request {
        method: Method::GET,
        uri: path.parse::<Uri>().expect("invalid URI"),
        headers: HeaderMap::new(),
    }
}
