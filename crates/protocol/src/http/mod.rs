// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! HTTP protocol implementation.
//!
//! The backend-neutral parts (health probes and metadata, Prometheus
//! metrics, the admin and KV handlers) are reachable at [`health`],
//! [`metrics`] and `kv`; the Pingora adapter around them lives in
//! [`pingora`] and the hyper adapter in the `hyper` module, each behind
//! the feature of the same name.
//!
//! [`health`]: crate::http::health
//! [`metrics`]: crate::http::metrics
//! [`pingora`]: crate::http::pingora

/// Shared request-body size admission and rejection diagnostics.
#[cfg(any(feature = "pingora", feature = "hyper"))]
mod body_limit;
/// hyper-backed HTTP implementation: listeners, the proxy service and the
/// admin glue.
#[cfg(feature = "hyper")]
pub mod hyper;
/// Adapter-neutral local lifecycle and transport contract.
#[cfg(feature = "local-http")]
pub mod local;
/// Pingora-backed HTTP implementation, plus the backend-neutral health,
/// metrics and admin modules it grew up around.
pub mod pingora;
#[cfg(any(feature = "hyper", feature = "pingora"))]
pub(crate) mod upgrade;

#[cfg(feature = "hyper")]
pub use hyper::HyperHttp;
#[cfg(feature = "admin-api")]
pub use pingora::health::PingoraHealthService;
#[cfg(feature = "admin-api")]
pub use pingora::kv;
#[cfg(feature = "pingora")]
pub use pingora::{
    PingoraHttp,
    handler::{HttpHandlerOptions, load_http_handler, load_http_handler_with_options},
};
pub use pingora::{health, metrics};

/// Validate a single pipeline generation before registration or replacement.
/// The filter crate can enable route declarations independently of this crate.
///
/// # Errors
/// Returns a configuration error if the adapter cannot serve the declared routes.
pub fn validate_pipeline_support(
    listener_name: &str,
    protocol: Option<praxis_core::config::ProtocolKind>,
    pipeline: &praxis_filter::FilterPipeline,
) -> Result<(), praxis_core::ProxyError> {
    validate_managed_websocket_support(listener_name, protocol, pipeline)?;
    validate_local_http_support(pipeline)
        .map_err(|error| praxis_core::ProxyError::Config(format!("listener '{listener_name}': {error}")))
}

/// Live adapters currently cannot install local-handler pipelines.
///
/// # Errors
/// Returns an error until the adapter implements all local transport duties.
pub fn validate_local_http_support(pipeline: &praxis_filter::FilterPipeline) -> Result<(), praxis_filter::FilterError> {
    if pipeline.has_local_http_routes() {
        return Err("local HTTP serving is unsupported by this adapter; see praxis-proxy/praxis#854".into());
    }
    Ok(())
}

/// Check that the selected adapter can enforce the pipeline's reserved GET paths.
/// Called before registering a listener or installing its replacement pipeline.
///
/// # Errors
/// Returns a configuration error for reservations on an unsupported listener.
pub fn validate_managed_websocket_support(
    listener_name: &str,
    protocol: Option<praxis_core::config::ProtocolKind>,
    pipeline: &praxis_filter::FilterPipeline,
) -> Result<(), praxis_core::ProxyError> {
    if pipeline.requires_managed_websocket()
        && (!cfg!(feature = "managed-websocket") || protocol != Some(praxis_core::config::ProtocolKind::Http))
    {
        return Err(praxis_core::ProxyError::Config(format!(
            "listener '{listener_name}' requires an HTTP adapter built with managed-websocket for its reserved routes"
        )));
    }
    Ok(())
}
