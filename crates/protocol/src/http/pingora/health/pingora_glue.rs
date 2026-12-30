// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Pingora glue for the admin, health and metrics listeners.
//!
//! Everything here is what a backend supplies for the management surface:
//! an [`AdminRequest`] view of its parsed request, a service per listener
//! that hands requests to the backend-neutral handlers in [`service`], and
//! the registration of those listeners and the recorder upkeep task on its
//! runtime.
//!
//! [`service`]: crate::http::pingora::health::service

use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderMap, Method, Response, Uri};
use pingora_core::{
    apps::http_app::ServeHttp,
    protocols::http::ServerSession,
    server::{Server, ShutdownWatch},
    services::{
        background::{BackgroundService, background_service},
        listening::Service,
    },
};
use praxis_core::{
    PingoraServerRuntime,
    config::ReadinessMode,
    health::HealthRegistry,
    server::{LifecycleHandle, ServerRuntime as _},
};
use tracing::info;

use super::{
    admin_host,
    admin_request::{AdminRequest, BodyReadError},
    listener_meta::ListenerMetaStore,
    service::{
        AdminEndpointOptions, PROMETHEUS_UPKEEP_INTERVAL, PingoraAdminService, PingoraHealthService,
        PrometheusAdminRecorder, install_prometheus_admin_recorder, run_prometheus_upkeep,
    },
};

// -----------------------------------------------------------------------------
// AdminRequest
// -----------------------------------------------------------------------------

impl AdminRequest for ServerSession {
    /// Return the request method.
    fn method(&self) -> &Method {
        &self.req_header().method
    }

    /// Return the request target.
    fn uri(&self) -> &Uri {
        &self.req_header().uri
    }

    /// Return the request headers.
    fn headers(&self) -> &HeaderMap {
        &self.req_header().headers
    }

    /// Read the request body up to `limit` bytes.
    async fn read_body(&mut self, limit: usize) -> Result<Vec<u8>, BodyReadError> {
        let mut buf = Vec::new();

        loop {
            match self.read_request_body().await {
                Ok(Some(chunk)) => {
                    if buf.len().saturating_add(chunk.len()) > limit {
                        return Err(BodyReadError::TooLarge);
                    }
                    buf.extend_from_slice(&chunk);
                },
                Ok(None) => break,
                Err(error) => return Err(BodyReadError::Io(error.to_string())),
            }
        }

        Ok(buf)
    }
}

// -----------------------------------------------------------------------------
// Services
// -----------------------------------------------------------------------------

/// Pingora drops the request header after writing this response, before
/// waiting for another request on a keep-alive connection.
fn track_management_request(session: &mut ServerSession, lifecycle: Option<&LifecycleHandle>) {
    if let Some(lifecycle) = lifecycle {
        session.req_header_mut().extensions_mut().insert(lifecycle.track_work());
    }
}

#[async_trait]
impl ServeHttp for PingoraHealthService {
    /// Serve one request on the health and metrics listener.
    async fn response(&self, http_session: &mut ServerSession) -> Response<Vec<u8>> {
        track_management_request(http_session, self.lifecycle.as_ref());
        self.respond(http_session)
    }
}

#[async_trait]
impl ServeHttp for PingoraAdminService {
    /// Serve one request on the admin listener.
    async fn response(&self, http_session: &mut ServerSession) -> Response<Vec<u8>> {
        track_management_request(http_session, self.lifecycle.as_ref());
        self.respond(http_session).await
    }
}

// -----------------------------------------------------------------------------
// Runtime Registration
// -----------------------------------------------------------------------------

/// Bind the `/api/*` admin listener on the runtime.
///
/// When `admin_addr` is loopback, requests with a non-loopback `Host` are
/// rejected. Register recorder upkeep separately if `/api/stats` is enabled.
pub fn add_admin_api(runtime: &mut PingoraServerRuntime, admin_addr: &str, options: AdminEndpointOptions) {
    let lifecycle = runtime.lifecycle();
    register_admin(runtime.server_mut(), admin_addr, options, Some(lifecycle));
}

/// Add the health and metrics listener on the runtime, installing the
/// Prometheus recorder and its upkeep.
pub fn add_health_endpoint(
    runtime: &mut PingoraServerRuntime,
    metrics_addr: &str,
    registry: Option<HealthRegistry>,
    verbose: bool,
) {
    let recorder = install_prometheus_admin_recorder();
    add_prometheus_upkeep(runtime, recorder);
    let lifecycle = runtime.lifecycle();
    add_health_endpoint_to_pingora_server_with_policy(
        runtime.server_mut(),
        metrics_addr,
        registry,
        verbose,
        None,
        ReadinessMode::Serving,
        Some(lifecycle),
    );
}

/// Add the health and metrics listener on the runtime with live pipeline
/// readiness, leaving the recorder lifecycle to the caller.
pub fn add_health_endpoint_with_pipelines(
    runtime: &mut PingoraServerRuntime,
    metrics_addr: &str,
    registry: Option<HealthRegistry>,
    verbose: bool,
    pipelines: Option<(Arc<crate::ListenerPipelines>, ListenerMetaStore)>,
) {
    let lifecycle = runtime.lifecycle();
    add_health_endpoint_with_pipelines_and_policy(
        runtime,
        metrics_addr,
        registry,
        verbose,
        pipelines,
        ReadinessMode::Serving,
        Some(lifecycle),
    );
}

/// Add health and metrics endpoints with readiness policy and lifecycle state.
#[expect(clippy::too_many_arguments, reason = "endpoint wiring mirrors its configuration")]
pub fn add_health_endpoint_with_pipelines_and_policy(
    runtime: &mut PingoraServerRuntime,
    metrics_addr: &str,
    registry: Option<HealthRegistry>,
    verbose: bool,
    pipelines: Option<(Arc<crate::ListenerPipelines>, ListenerMetaStore)>,
    readiness: ReadinessMode,
    lifecycle: Option<LifecycleHandle>,
) {
    add_health_endpoint_to_pingora_server_with_policy(
        runtime.server_mut(),
        metrics_addr,
        registry,
        verbose,
        pipelines,
        readiness,
        lifecycle,
    );
}

/// Register recorder upkeep on the runtime.
pub fn add_prometheus_upkeep(runtime: &mut PingoraServerRuntime, recorder: PrometheusAdminRecorder) {
    add_prometheus_upkeep_to_pingora_server(runtime.server_mut(), recorder);
}

// -----------------------------------------------------------------------------
// Pingora Server Registration
// -----------------------------------------------------------------------------

/// Bind only the `/api/*` admin listener without installing a metrics recorder.
///
/// When `admin_addr` is loopback, requests with a non-loopback `Host` are
/// rejected. Register recorder upkeep separately if `/api/stats` is enabled.
pub fn add_admin_api_to_pingora_server(server: &mut Server, admin_addr: &str, options: AdminEndpointOptions) {
    register_admin(server, admin_addr, options, None);
}

/// Register the runtime's lifecycle only on listeners owned by that runtime.
fn register_admin(
    server: &mut Server,
    admin_addr: &str,
    options: AdminEndpointOptions,
    lifecycle: Option<LifecycleHandle>,
) {
    let verbose = options.verbose;
    let require_loopback_host = admin_host::is_loopback_host(admin_addr);
    let mut admin = PingoraAdminService::from_options(admin_addr, options);
    admin.lifecycle = lifecycle;
    let mut service = Service::new("admin".to_owned(), admin);
    service.add_tcp(admin_addr);
    info!(
        address = %admin_addr,
        verbose,
        require_loopback_host,
        "admin endpoints enabled (kv + pipelines + log-level + stats)"
    );
    server.add_service(service);
}

/// Add the health and metrics listener to a Pingora server.
///
/// Installs the Prometheus recorder and registers its upkeep service. Use
/// [`add_health_endpoint_to_pingora_server_with_pipelines`] when the caller
/// already owns that lifecycle.
pub fn add_health_endpoint_to_pingora_server(
    server: &mut Server,
    metrics_addr: &str,
    registry: Option<HealthRegistry>,
    verbose: bool,
) {
    let recorder = install_prometheus_admin_recorder();
    add_prometheus_upkeep_to_pingora_server(server, recorder);
    add_health_endpoint_to_pingora_server_with_pipelines(server, metrics_addr, registry, verbose, None);
}

/// Add the health and metrics listener with live pipeline readiness.
///
/// This does not install the Prometheus recorder or its upkeep service; use it
/// when the caller already manages that lifecycle.
pub fn add_health_endpoint_to_pingora_server_with_pipelines(
    server: &mut Server,
    metrics_addr: &str,
    registry: Option<HealthRegistry>,
    verbose: bool,
    pipelines: Option<(Arc<crate::ListenerPipelines>, ListenerMetaStore)>,
) {
    add_health_endpoint_to_pingora_server_with_policy(
        server,
        metrics_addr,
        registry,
        verbose,
        pipelines,
        ReadinessMode::Serving,
        None,
    );
}

/// Add health and metrics endpoints to a Pingora server with a readiness
/// policy and optional lifecycle gate.
///
/// This does not install the Prometheus recorder or its upkeep service; use
/// [`add_health_endpoint_to_pingora_server`] when the caller wants both.
#[expect(clippy::too_many_arguments, reason = "endpoint wiring mirrors its configuration")]
pub fn add_health_endpoint_to_pingora_server_with_policy(
    server: &mut Server,
    metrics_addr: &str,
    registry: Option<HealthRegistry>,
    verbose: bool,
    pipelines: Option<(Arc<crate::ListenerPipelines>, ListenerMetaStore)>,
    readiness: ReadinessMode,
    lifecycle: Option<LifecycleHandle>,
) {
    let require_loopback_host = admin_host::is_loopback_host(metrics_addr);
    let health = PingoraHealthService::new(registry, verbose)
        .with_readiness(readiness)
        .require_loopback_host(require_loopback_host);
    let health = match lifecycle {
        Some(lifecycle) => health.with_lifecycle(lifecycle),
        None => health,
    };
    let health = match pipelines {
        Some((pipelines, meta)) => health.with_live_pipelines(pipelines, meta),
        None => health,
    };

    let mut service = Service::new("metrics".to_owned(), health);
    service.add_tcp(metrics_addr);
    info!(address = %metrics_addr, verbose, "metrics endpoints enabled (health + metrics)");
    server.add_service(service);
}

/// Register recorder upkeep after installing the recorder before startup
/// instrumentation begins.
pub fn add_prometheus_upkeep_to_pingora_server(server: &mut Server, recorder: PrometheusAdminRecorder) {
    let handle = recorder.handle;
    let upkeep = PrometheusUpkeepService { handle };
    server.add_service(background_service("Prometheus upkeep", upkeep));
}

// -----------------------------------------------------------------------------
// PrometheusUpkeepService
// -----------------------------------------------------------------------------

/// Pingora-managed recorder maintenance service.
struct PrometheusUpkeepService {
    /// Exporter handle used by each recorder maintenance pass.
    handle: metrics_exporter_prometheus::PrometheusHandle,
}

#[async_trait]
impl BackgroundService for PrometheusUpkeepService {
    /// Run recorder upkeep until shutdown.
    async fn start(&self, shutdown: ShutdownWatch) {
        let handle = self.handle.clone();
        run_prometheus_upkeep(
            shutdown,
            PROMETHEUS_UPKEEP_INTERVAL,
            Arc::new(move || handle.run_upkeep()),
        )
        .await;
    }
}
