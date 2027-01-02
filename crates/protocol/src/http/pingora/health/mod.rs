// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Health check infrastructure: admin endpoints, probes, and background runner.

/// DNS rebinding defense (`Host` check) for loopback-bound management listeners.
#[cfg(feature = "admin-api")]
pub(crate) mod admin_host;
/// The backend-neutral view of a management request.
#[cfg(feature = "admin-api")]
mod admin_request;
/// Cluster endpoint metadata for `/api/stats`. Kept ungated for reload.
pub mod cluster_meta;
/// gRPC health check probe (`grpc.health.v1.Health/Check`).
pub mod grpc;
/// `grpc.health.v1` message framing and protobuf codec.
pub(crate) mod grpc_wire;
/// Listener metadata for `GET /api/pipelines`. Kept ungated: the reload
/// path maintains this store even when the admin API is not compiled in.
pub mod listener_meta;
/// `/api/log-level` admin dispatch.
#[cfg(feature = "admin-api")]
mod log_level_admin;
/// Pingora's listeners and request view for the management surface.
#[cfg(all(feature = "admin-api", feature = "pingora"))]
mod pingora_glue;
#[cfg(feature = "admin-api")]
mod pipelines_admin;
/// Health check probe functions (HTTP and TCP).
pub mod probe;
/// Background health check runner.
pub mod runner;
/// Admin API and health/metrics HTTP services.
#[cfg(feature = "admin-api")]
mod service;
/// `GET /api/services` admin dispatch.
#[cfg(feature = "admin-api")]
mod services_admin;
#[cfg(feature = "admin-api")]
mod stats_admin;
/// TLS transport adapter for active probes.
#[cfg(feature = "tls-health-check")]
mod tls;

#[cfg(feature = "admin-api")]
pub use admin_request::{AdminRequest, BodyReadError};
pub use cluster_meta::{ClusterMeta, ClusterMetaStore, cluster_meta_from_config, new_cluster_meta_store};
pub use listener_meta::{ListenerMeta, ListenerMetaStore, listener_meta_from_config, new_listener_meta_store};
#[cfg(all(feature = "admin-api", feature = "pingora"))]
pub use pingora_glue::{
    add_admin_api, add_admin_api_to_pingora_server, add_health_endpoint, add_health_endpoint_to_pingora_server,
    add_health_endpoint_to_pingora_server_with_pipelines, add_health_endpoint_to_pingora_server_with_policy,
    add_health_endpoint_with_pipelines, add_health_endpoint_with_pipelines_and_policy, add_prometheus_upkeep,
    add_prometheus_upkeep_to_pingora_server,
};
#[cfg(feature = "admin-api")]
pub(in crate::http::pingora) use service::escape_json_string;
#[cfg(feature = "admin-api")]
pub use service::{
    AdminEndpointOptions, PingoraAdminService, PingoraHealthService, PrometheusAdminRecorder,
    install_prometheus_admin_recorder,
};
#[cfg(all(feature = "admin-api", feature = "hyper"))]
pub(crate) use service::{PROMETHEUS_UPKEEP_INTERVAL, run_prometheus_upkeep};
#[cfg(feature = "admin-api")]
pub use stats_admin::{ProcessVersionInfo, StatsAdminState};
