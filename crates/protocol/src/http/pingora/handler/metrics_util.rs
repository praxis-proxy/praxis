// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request metrics emission utilities.
//!
//! Aggregates and emits Prometheus metrics for completed HTTP requests,
//! including duration, body sizes, status classes, and upstream request
//! attribution. Extracted from `mod.rs` to keep the handler module
//! focused on lifecycle hooks.

#[cfg(feature = "pingora")]
use pingora_proxy::Session;

use super::metrics;
use crate::http::pingora::context::PingoraRequestCtx;

/// Count an attempt once the peer is ready, before connecting or reusing
/// a connection. A retry decision alone can still end during peer selection.
pub(in crate::http) fn start_upstream_attempt(ctx: &mut PingoraRequestCtx) {
    // Pingora calls upstream_peer again for each address fallback without
    // authorizing another retry. Hyper selects only one address per attempt.
    #[cfg(feature = "pingora")]
    if ctx.started_attempts > ctx.retried_attempts {
        return;
    }

    let retry = ctx.started_attempts > 0;
    ctx.started_attempts = ctx.started_attempts.saturating_add(1);
    metrics::record_upstream_attempt(ctx.metrics_cluster_shared.as_ref(), retry);
}

/// Emit Prometheus metrics for a completed HTTP request.
///
/// No-op when the Prometheus recorder has not been installed.
#[cfg(feature = "pingora")]
pub(super) fn emit_request_metrics(session: &Session, ctx: &PingoraRequestCtx) {
    let status_code = session.response_written().map_or(0, |resp| resp.status.as_u16());
    emit_request_metrics_for(status_code, session.req_header().method.as_str(), ctx);
}

/// Emit Prometheus metrics for a completed HTTP request that was answered
/// with `status_code` (0 when nothing was written) for a request whose
/// method reads `request_method` (empty when it is no longer known); the
/// backend-neutral core of `emit_request_metrics`.
///
/// No-op when the Prometheus recorder has not been installed.
pub(in crate::http) fn emit_request_metrics_for(status_code: u16, request_method: &str, ctx: &PingoraRequestCtx) {
    if !metrics::is_recorder_installed() {
        return;
    }

    let status_class = metrics::status_class(status_code);

    let method = request_method_label(request_method, ctx);

    let cluster = ctx.metrics_cluster_shared.clone().unwrap_or_else(metrics::cluster_none);

    let route = ctx.metrics_route.clone().unwrap_or_else(metrics::route_unknown);

    let labels = metrics::RequestMetricLabels {
        cluster: cluster.clone(),
        method,
        route,
        status_class,
        status_code: metrics::status_code_label(status_code),
    };

    emit_upstream_request_metric(ctx, &cluster);
    if ctx.started_attempts > 1 {
        metrics::record_retried_request(cluster.clone(), status_class);
    }

    if let Some(error_type) = ctx.error_type {
        metrics::record_error(error_type);
    }

    let duration_secs = ctx.request_start.elapsed().as_secs_f64();
    metrics::record_request_metrics(labels, duration_secs);
    metrics::record_body_size_metrics(
        method,
        status_class,
        cluster,
        ctx.request_body_bytes,
        ctx.response_body_bytes,
    );
}

/// Resolve the bounded `method` label for a request.
///
/// Falls back to the request snapshot when the session header has already
/// been consumed, and to `"UNKNOWN"` when neither carries a method.
fn request_method_label(request_method: &str, ctx: &PingoraRequestCtx) -> &'static str {
    let raw_method = if request_method.is_empty() {
        ctx.request_snapshot.as_ref().map_or("UNKNOWN", |r| r.method.as_str())
    } else {
        request_method
    };
    metrics::method_label(raw_method)
}

/// Count a request that reached an upstream endpoint.
///
/// Only requests that actually reached an upstream carry an upstream
/// response status; filter rejections and connect failures never do, and
/// must not inflate the upstream denominator.
fn emit_upstream_request_metric(ctx: &PingoraRequestCtx, cluster: &::metrics::SharedString) {
    if let Some(upstream_status) = ctx.upstream_response_status
        && let Some(upstream) = ctx.upstream_for_retry.as_ref()
    {
        metrics::record_upstream_request(
            cluster.clone(),
            endpoint_label(ctx, upstream),
            metrics::status_class(upstream_status),
        );
    }
}

/// Fixed `endpoint` label for every client-chosen forward-proxy destination.
const FORWARD_PROXY_ENDPOINT: &str = "forward_proxy";

/// The `endpoint` label for the upstream a request reached.
///
/// A configured endpoint is labeled with its address. A forward-proxy
/// destination is chosen by the client, and the recorder never drops a
/// series, so labeling it by address would grow one series per destination
/// without bound; it carries [`FORWARD_PROXY_ENDPOINT`] instead.
fn endpoint_label(ctx: &PingoraRequestCtx, upstream: &praxis_core::connectivity::Upstream) -> ::metrics::SharedString {
    if ctx.upstream_is_forward_destination {
        ::metrics::SharedString::const_str(FORWARD_PROXY_ENDPOINT)
    } else {
        ::metrics::SharedString::from(std::sync::Arc::clone(&upstream.address))
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use praxis_core::connectivity::{ConnectionOptions, Upstream};

    use super::{FORWARD_PROXY_ENDPOINT, emit_request_metrics_for, endpoint_label, start_upstream_attempt};
    use crate::http::pingora::{context::PingoraRequestCtx, metrics};

    #[test]
    fn a_scheduled_retry_without_a_peer_adds_no_attempt_or_outcome() {
        let recorder = metrics::install_prometheus_recorder();
        let mut ctx = PingoraRequestCtx {
            metrics_cluster_shared: Some("scheduled_retry".into()),
            ..PingoraRequestCtx::default()
        };
        start_upstream_attempt(&mut ctx);
        ctx.retries = 1;
        #[cfg(feature = "pingora")]
        {
            ctx.retried_attempts = 1;
        }
        emit_request_metrics_for(502, "GET", &ctx);
        drop(ctx);

        let scrape = recorder.render();
        assert!(scrape.contains(r#"praxis_upstream_attempts_total{cluster="scheduled_retry",attempt="initial"} 1"#));
        assert!(!scrape.contains(r#"praxis_upstream_attempts_total{cluster="scheduled_retry",attempt="retry"}"#));
        assert!(!scrape.contains(r#"praxis_http_retried_requests_total{cluster="scheduled_retry""#));
    }

    #[test]
    fn retry_outcomes_use_the_written_status_including_no_response() {
        let recorder = metrics::install_prometheus_recorder();
        for (cluster, written, class) in [("unwritten_retry", 0, "unknown"), ("rewritten_retry", 429, "4xx")] {
            let ctx = PingoraRequestCtx {
                metrics_cluster_shared: Some(cluster.into()),
                started_attempts: 2,
                upstream_response_status: Some(503),
                ..PingoraRequestCtx::default()
            };
            emit_request_metrics_for(written, "GET", &ctx);
            drop(ctx);

            let outcome =
                format!(r#"praxis_http_retried_requests_total{{cluster="{cluster}",status_class="{class}"}} 1"#);
            assert!(
                recorder.render().lines().any(|line| line == outcome),
                "expected {outcome}"
            );
        }
    }

    #[cfg(feature = "pingora")]
    #[test]
    fn address_fallback_does_not_start_another_attempt() {
        let mut ctx = PingoraRequestCtx::default();
        start_upstream_attempt(&mut ctx);
        start_upstream_attempt(&mut ctx);
        assert_eq!(ctx.started_attempts, 1, "both dials belong to the first attempt");

        ctx.retried_attempts = 1;
        start_upstream_attempt(&mut ctx);
        start_upstream_attempt(&mut ctx);
        assert_eq!(ctx.started_attempts, 2, "only a new retry starts another attempt");
        drop(ctx);
    }

    /// An upstream dialing `address`.
    fn upstream(address: &str) -> Upstream {
        Upstream {
            address: Arc::from(address),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: None,
        }
    }

    #[test]
    fn configured_endpoints_are_labeled_by_address() {
        let ctx = PingoraRequestCtx::default();
        assert_eq!(&*endpoint_label(&ctx, &upstream("10.0.0.7:8080")), "10.0.0.7:8080");
    }

    #[test]
    fn forward_destinations_share_one_endpoint_label() {
        // Each destination a client names would otherwise add a series the
        // recorder never removes.
        let ctx = PingoraRequestCtx {
            upstream_is_forward_destination: true,
            ..PingoraRequestCtx::default()
        };
        for address in ["93.184.216.34:80", "[2001:db8::1]:443"] {
            assert_eq!(&*endpoint_label(&ctx, &upstream(address)), FORWARD_PROXY_ENDPOINT);
        }
    }
}
