// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! HTTP backends for integration testing.

mod counting;
mod echo;
mod grpc;
mod payload_response;
mod raw;
mod recording;
mod simple;
mod specialized;
mod websocket;

pub use counting::{BackendReceipt, CountingBackend, start_counting_backend, start_counting_backend_with_read_timeout};
pub use echo::{
    start_echo_backend, start_header_echo_backend, start_tagged_header_echo_backend, start_uri_echo_backend,
};
pub use grpc::{GrpcBackend, GrpcBackendGuard, start_grpc_backend};
pub use payload_response::{
    PayloadResponseBackend, PayloadResponseFraming, PayloadResponseReceipt, start_payload_response_backend,
};
pub use raw::{read_http_request, spawn_raw_http_backend};
pub use recording::{RecordedRequest, RequestLog, start_recording_backend};
pub use simple::{
    Backend, ChunkedBackend, RoutedBackend, start_backend, start_backend_v6, start_backend_with_shutdown,
};
pub use specialized::{
    BackendGuard, HealthToggleBackend, ReusedConnectionLog, start_gzip_encoded_backend, start_health_toggle_backend,
    start_hop_by_hop_response_backend, start_keepalive_backend, start_keepalive_poison_backend,
    start_malicious_response_header_backend, start_request_counting_backend, start_reserved_header_response_backend,
    start_response_header_backend, start_reused_connection_kill_backend, start_slow_backend, start_stateful_backend,
};
pub use websocket::{WsBackendGuard, start_websocket_echo_backend};
