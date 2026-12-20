// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Application destination replacement within an admitted connection retry.

use std::sync::Arc;

use pingora_proxy::Session;
use praxis_core::{
    connectivity::Upstream,
    next_hop_headers::HopByHopTarget,
    reserved_headers::{connection_tokens, is_connection_token_protected},
};
use praxis_filter::{ConnectFailureContext, ConnectFailureHandlerHandle, ConnectFailureTarget};

use super::{retry, retry_util};
use crate::http::pingora::context::PingoraRequestCtx;

/// The replacement transport remains available after configured retry admission clears the attempt.
#[derive(Clone)]
struct RetainedDestination {
    /// The selected replacement transport.
    upstream: Upstream,
    /// The effective path before response processing borrows it.
    path: Option<String>,
}

/// Recover the replacement for an admitted transport retry without another application choice.
pub(super) fn retry_target(ctx: &mut PingoraRequestCtx) -> Option<Upstream> {
    if ctx.endpoint_reselector.is_some() {
        return None;
    }
    let target = ctx.extensions.get::<RetainedDestination>()?;
    // Legacy policies keep the transport, but response hooks can still take
    // the path when the backup sends an informational response.
    if ctx.reselect_on_retry
        || ctx
            .upstream_for_retry
            .as_ref()
            .is_some_and(|peer| peer.address == target.upstream.address)
    {
        ctx.rewritten_path.clone_from(&target.path);
    }
    ctx.reselect_on_retry.then(|| target.upstream.clone())
}

/// Admit the existing transport retry before consulting a request's optional handler.
pub(super) fn handle(
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    error: Box<pingora_core::Error>,
) -> Box<pingora_core::Error> {
    let (error, target) = admit_reselection(ctx, error);
    if let Some(target) = target {
        if let Err(mut error) = reserve_capacity(ctx, &target.cluster) {
            error.set_retry(false);
            return error;
        }
        if let Err(mut error) = apply_headers(session.req_header_mut(), &target) {
            error.set_retry(false);
            return error;
        }
        install(ctx, target);
    }
    error
}

/// Request cleanup and cancellation release both backup reservations.
#[derive(Default)]
pub(super) struct BackupAdmission {
    /// A capped backup can require its own cluster slot.
    _lease: Option<Arc<praxis_core::retry::AdmissionLease>>,
    /// Uncapped clusters can also track active requests per endpoint.
    endpoints: Vec<praxis_filter::EndpointLease>,
}

/// Apply the backup's own ceiling before changing either request copy.
fn reserve_capacity(ctx: &mut PingoraRequestCtx, cluster: &str) -> pingora_core::Result<()> {
    if let Some(pipeline) = &ctx.pinned_pipeline
        && let Some(lease) = pipeline
            .reserve_replacement(cluster, ctx.cluster_admission.as_deref())
            .map_err(|error| {
                if matches!(error, praxis_filter::ReplacementAdmissionError::Full) {
                    ctx.pending_rejection = Some(praxis_filter::LoadBalancerFilter::cluster_overloaded(&Arc::from(
                        cluster,
                    )));
                }
                pingora_core::Error::explain(pingora_core::ErrorType::HTTPStatus(503), error.to_string())
            })?
    {
        ctx.extensions.insert(BackupAdmission {
            _lease: Some(lease),
            endpoints: Vec::new(),
        });
    }
    Ok(())
}

/// Consult the handler only after the existing retry engine admits the failure.
fn admit_reselection(
    ctx: &mut PingoraRequestCtx,
    error: Box<pingora_core::Error>,
) -> (Box<pingora_core::Error>, Option<ConnectFailureTarget>) {
    let eligible = retry::classify_error(&error) == retry::RetryOutcome::ConnectFailure;
    let failed = ctx.upstream_for_retry.clone();
    let error = retry_util::handle_connect_failure(ctx, error);
    if !eligible || !matches!(error.retry, pingora_core::RetryType::Decided(true)) {
        return (error, None);
    }
    match reselect(ctx, failed.as_ref()) {
        Ok(target) => (error, target),
        Err(error) => {
            let mut error = pingora_core::Error::explain(pingora_core::ErrorType::InternalError, error);
            error.set_retry(false);
            (error, None)
        },
    }
}

/// Ask once for an alternative; adapted bodies and parallel attempts cannot change application.
fn reselect(ctx: &mut PingoraRequestCtx, failed: Option<&Upstream>) -> Result<Option<ConnectFailureTarget>, String> {
    if ctx.adapted_request_body_len.is_some() || ctx.hedge_policy.is_some() || ctx.ended_by_client {
        return Ok(None);
    }
    let Some(handler) = ConnectFailureHandlerHandle::take_from(&mut ctx.extensions) else {
        return Ok(None);
    };
    let (Some(upstream), Some(request)) = (failed, ctx.request_snapshot.as_ref()) else {
        return Err("connect-failure handler requires a selected upstream and request".to_owned());
    };
    let failure = ConnectFailureContext {
        request,
        cluster: ctx.cluster.as_deref(),
        upstream,
        retry: ctx.retries,
    };
    let target = handler.reselect(&failure).map_err(|error| error.to_string())?;
    if let Some(target) = &target {
        validate(target)?;
        // Direct routers need not have run the load balancer. Resolve the
        // failed address while it is still available to the adapter.
        if ctx.selected_endpoint_index.is_none()
            && let Some(cluster) = &ctx.cluster
        {
            ctx.selected_endpoint_index = registered_endpoint(ctx, cluster, &upstream.address);
        }
    }
    Ok(target)
}

/// Refuse a replacement that could corrupt framing of the retained request body.
fn validate(target: &ConnectFailureTarget) -> Result<(), String> {
    if target.cluster.is_empty() || target.upstream.address.is_empty() {
        return Err("connect-failure replacement requires a cluster and upstream address".to_owned());
    }
    for name in [http::header::CONTENT_LENGTH, http::header::TRANSFER_ENCODING] {
        if target.headers_to_remove.contains(&name) || target.headers_to_set.contains_key(&name) {
            return Err("connect-failure replacement cannot change request body framing".to_owned());
        }
    }
    Ok(())
}

/// Look up a direct destination in the request's pinned health registry.
fn registered_endpoint(ctx: &PingoraRequestCtx, cluster: &str, address: &str) -> Option<usize> {
    ctx.pinned_pipeline
        .as_ref()?
        .health_registry()?
        .get(cluster)?
        .endpoint_index(address)
}

/// Transfer load to the backup without running endpoint selection a second time.
fn replace_endpoint(ctx: &mut PingoraRequestCtx, target: &ConnectFailureTarget) {
    ctx.selected_endpoint_index = registered_endpoint(ctx, &target.cluster, &target.upstream.address);
    if let Some(lease) = ctx.endpoint_lease.take() {
        lease.release();
    } else if let (Some(selector), Some(upstream)) = (&ctx.endpoint_reselector, &ctx.upstream_for_retry) {
        selector.release(&upstream.address);
    }
    if let Some(pipeline) = &ctx.pinned_pipeline {
        let leases = pipeline.reserve_replacement_endpoints(&target.cluster, &target.upstream.address);
        if !leases.is_empty() {
            ctx.extensions.get_or_insert_with(BackupAdmission::default).endpoints = leases;
        }
    }
}

/// Replace routing and transport state while retaining the original retry policy and admission budget.
fn install(ctx: &mut PingoraRequestCtx, mut target: ConnectFailureTarget) {
    replace_cluster_state(ctx, &mut target);
    // Release the failed endpoint below. Keep the original cluster
    // admission with the retry budget until request cleanup, even when
    // the replacement shares that slot and starts streaming its response.
    drop(ctx.filter_metadata.remove("lb.selected"));
    drop(ctx.filter_metadata.remove("lb.admitted"));
    replace_endpoint(ctx, &target);
    if let Some(request) = ctx.request_snapshot.as_mut() {
        replace_snapshot_headers(&mut request.headers, &target.headers_to_remove, target.headers_to_set);
    }
    ctx.metrics_cluster_shared = Some(::metrics::SharedString::from(Arc::clone(&target.cluster)));
    ctx.metrics_cluster = Some(Arc::clone(&target.cluster));
    ctx.cluster = Some(target.cluster);
    if target.rewritten_path.is_some() {
        ctx.rewritten_path = target.rewritten_path;
    }
    ctx.extensions.insert(RetainedDestination {
        upstream: target.upstream.clone(),
        path: ctx.rewritten_path.clone(),
    });
    ctx.upstream = Some(target.upstream);
    ctx.upstream_for_retry = None;
    ctx.upstream_contacted = false;
    ctx.endpoint_reselector = None;
    ctx.reselect_on_retry = false;
    ctx.prior_attempt_sni = None;
    ctx.dial_plan = None;
}

/// Settle admission for the failed cluster and publish the new selection.
fn replace_cluster_state(ctx: &mut PingoraRequestCtx, target: &mut ConnectFailureTarget) {
    if let Some(pipeline) = &ctx.pinned_pipeline {
        super::health_util::record_passive_health_outcome(pipeline, Some(super::health_util::ErrorOrigin::Other), ctx);
    }
    ctx.upstream_response_status = None;
    target.publish_application(&mut ctx.extensions);
    if let Some(primary) = ctx.cluster.as_deref().filter(|name| *name != target.cluster.as_ref()) {
        praxis_filter::CircuitBreakerFilter::record_reselection_failure(&mut ctx.filter_state, primary);
    }
}

/// Apply the same credential and hop-header replacement to Pingora's replay source.
fn apply_headers(request: &mut pingora_http::RequestHeader, target: &ConnectFailureTarget) -> pingora_core::Result<()> {
    if let Some(connection) = consume_client_nominations(&mut super::hop_by_hop::RequestHop(request)) {
        request.insert_header(http::header::CONNECTION, connection)?;
    }
    for name in &target.headers_to_remove {
        request.remove_header(name);
    }
    for name in target.headers_to_set.keys() {
        request.remove_header(name);
        for value in target.headers_to_set.get_all(name) {
            request.append_header(name.clone(), value.clone())?;
        }
    }
    Ok(())
}

/// Keep the response snapshot consistent with credential and hop-header changes in the replay source.
fn replace_snapshot_headers(headers: &mut http::HeaderMap, remove: &[http::HeaderName], replacement: http::HeaderMap) {
    if let Some(connection) = consume_client_nominations(headers) {
        headers.insert(http::header::CONNECTION, connection);
    }
    for name in remove {
        headers.remove(name);
    }
    headers.extend(replacement);
}

/// Consume caller nominations before trusted headers, retaining replay framing and clean upgrade/close semantics.
fn consume_client_nominations<T: HopByHopTarget>(target: &mut T) -> Option<http::HeaderValue> {
    let values: Vec<_> = target
        .headers()
        .get_all(http::header::CONNECTION)
        .iter()
        .cloned()
        .collect();
    let connection = replay_connection(&values, target.headers());
    for value in &values {
        for name in connection_tokens(value) {
            if super::hop_by_hop::REQUEST_HOP_BY_HOP
                .iter()
                .any(|static_name| name.eq_ignore_ascii_case(static_name))
                || is_connection_token_protected(name)
            {
                continue;
            }
            target.remove_by_name(name);
        }
    }
    target.remove_by_name("connection");
    connection
}

/// Preserve downstream close behavior or a clean WebSocket upgrade without caller extension nominations.
fn replay_connection(values: &[http::HeaderValue], headers: &http::HeaderMap) -> Option<http::HeaderValue> {
    let has_token = |token: &str| {
        values
            .iter()
            .any(|value| connection_tokens(value).any(|name| name.eq_ignore_ascii_case(token)))
    };
    if has_token("upgrade") && praxis_core::next_hop_headers::has_websocket_upgrade(headers) {
        Some(http::HeaderValue::from_static("upgrade"))
    } else if has_token("close") {
        Some(http::HeaderValue::from_static("close"))
    } else {
        None
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test setup and assertions require valid fixtures")]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::{Duration, Instant},
    };

    use praxis_core::{config::RetryPolicy, connectivity::ConnectionOptions};
    use praxis_filter::{ConnectFailureHandler, FilterError, Request, UpstreamForwardedEndpoint};

    use super::*;

    #[test]
    fn only_an_admitted_connect_failure_invokes_the_handler() {
        for (kind, retries, forwarded, expect_calls) in [
            (pingora_core::ErrorType::ConnectRefused, 1, false, 1),
            (pingora_core::ErrorType::ConnectRefused, 0, false, 0),
            (pingora_core::ErrorType::ConnectRefused, 1, true, 0),
            (pingora_core::ErrorType::ReadTimedout, 1, false, 0),
            (pingora_core::ErrorType::HTTPStatus(503), 1, false, 0),
        ] {
            let (mut ctx, calls) = context(retries);
            if forwarded {
                ctx.extensions.insert(UpstreamForwardedEndpoint(Arc::from("east:443")));
            }
            let (_, target) = admit_reselection(&mut ctx, pingora_core::Error::new(kind));
            assert_eq!(calls.load(Ordering::Relaxed), expect_calls);
            assert_eq!(target.is_some(), expect_calls > 0);
        }
    }

    #[test]
    fn body_method_deadline_and_attempt_guards_precede_reselection() {
        for guard in 0..4 {
            let (mut ctx, calls) = context(1);
            match guard {
                0 => ctx.request_body_bytes = u64::MAX,
                1 => ctx.request_is_idempotent = false,
                2 => {
                    ctx.request_start = Instant::now().checked_sub(Duration::from_secs(5)).expect("clock");
                    ctx.retry_policy = Some(Arc::new(RetryPolicy {
                        request_timeout_ms: Some(1),
                        ..RetryPolicy::legacy_default()
                    }));
                },
                _ => ctx.retried_attempts = praxis_core::connectivity::dial::MAX_ATTEMPTS_PER_REQUEST,
            }
            let (_, target) = admit_reselection(
                &mut ctx,
                pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
            );
            assert!(target.is_none(), "guard {guard}");
            assert_eq!(calls.load(Ordering::Relaxed), 0, "guard {guard}");
        }
    }

    #[test]
    fn replacement_consumes_the_handler_and_preserves_the_retry_count() {
        let (mut ctx, calls) = context(3);
        let (_, target) = admit_reselection(
            &mut ctx,
            pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
        );
        install(&mut ctx, target.expect("replacement"));
        assert_eq!(ctx.cluster.as_deref(), Some("west"));
        assert!(
            ctx.prior_attempt_sni.is_none(),
            "the failed site's SNI cannot survive reselection"
        );
        assert_eq!(ctx.retries, 1);
        ctx.upstream_for_retry = ctx.upstream.take();
        let (_, target) = admit_reselection(
            &mut ctx,
            pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
        );
        assert!(target.is_none(), "no second application fallback");
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.retries, 2, "transport retries retain their original budget");
    }

    /// Verify both the destination and the retained request target of this retry.
    async fn assert_backup_attempt(ctx: &mut PingoraRequestCtx) {
        let attempt = super::super::upstream_peer::prepare_attempt(ctx)
            .await
            .expect("backup attempt");
        assert_eq!(&*attempt.upstream.address, "west:443");
        assert_eq!(ctx.rewritten_path.as_deref(), Some("/backup?model=public"));
    }

    #[tokio::test]
    async fn retries_keep_the_backup_for_connect_and_status_failures() {
        for (configured, status_failure) in [(true, false), (true, true), (false, true)] {
            let (mut ctx, calls) = retry_context(configured);
            let (_, target) = admit_reselection(
                &mut ctx,
                pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
            );
            let mut replacement = target.expect("backup");
            replacement.rewritten_path = Some("/backup?model=public".into());
            install(&mut ctx, replacement);
            assert_backup_attempt(&mut ctx).await;
            let admitted = if status_failure {
                // Response filtering borrows the path on 103 Early Hints.
                drop(ctx.rewritten_path.take());
                retry_util::response_status_retry(&mut ctx, 503)
            } else {
                retry_util::connect_failure_retry(&mut ctx, retry::RetryOutcome::ConnectFailure)
            };
            assert!(admitted);
            assert_backup_attempt(&mut ctx).await;
            assert_eq!(calls.load(Ordering::Relaxed), 1, "application selection runs once");
            assert_eq!(ctx.retries, 2);
            assert!(
                ctx.endpoint_reselector.is_none(),
                "the original cluster cannot regain selection"
            );
        }
    }

    #[test]
    fn client_connection_nominations_cannot_strip_replacement_credentials() {
        for nominated in [false, true] {
            let (mut ctx, _) = context(1);
            let mut wire = pingora_http::RequestHeader::build("GET", b"/", None).expect("request head");
            wire.insert_header("authorization", "primary-only").expect("credential");
            wire.insert_header("connection", if nominated { "authorization" } else { "close" })
                .expect("connection");
            ctx.request_snapshot.as_mut().expect("snapshot").headers = wire.headers.clone();
            let mut target = ConnectFailureTarget::new("west", upstream("west:443"));
            target.headers_to_set.insert(
                http::header::AUTHORIZATION,
                http::HeaderValue::from_static("Bearer backup-only"),
            );
            apply_headers(&mut wire, &target).expect("trusted replacement credential");
            install(&mut ctx, target);
            super::super::upstream_request::strip_hop_by_hop(&mut wire, false);
            assert_eq!(
                wire.headers.get(http::header::AUTHORIZATION),
                Some(&http::HeaderValue::from_static("Bearer backup-only"))
            );
            assert_eq!(
                wire.headers.get(http::header::AUTHORIZATION),
                ctx.request_snapshot
                    .as_ref()
                    .expect("snapshot")
                    .headers
                    .get(http::header::AUTHORIZATION)
            );
        }
    }

    #[test]
    fn consuming_nominations_preserves_replay_framing() {
        let mut wire = nominated_request(false);
        apply_headers(&mut wire, &credential_target()).expect("replacement");
        assert_eq!(
            wire.headers.get(http::header::CONNECTION).expect("clean connection"),
            "close"
        );
        assert_eq!(
            wire.headers.get(http::header::TE).expect("trailer capability"),
            "trailers"
        );
        assert_eq!(
            wire.headers.get(http::header::TRANSFER_ENCODING).expect("framing"),
            "chunked"
        );
        super::super::upstream_request::strip_hop_by_hop(&mut wire, false);
        assert_eq!(
            wire.headers
                .get(http::header::AUTHORIZATION)
                .expect("trusted credential"),
            "backup-only"
        );
    }

    #[test]
    fn consuming_nominations_preserves_websocket_upgrade() {
        let mut wire = nominated_request(true);
        apply_headers(&mut wire, &credential_target()).expect("replacement");
        assert_eq!(
            wire.headers.get(http::header::CONNECTION).expect("clean connection"),
            "upgrade"
        );
        super::super::upstream_request::strip_hop_by_hop(&mut wire, true);
        assert_eq!(
            wire.headers
                .get(http::header::AUTHORIZATION)
                .expect("trusted credential"),
            "backup-only"
        );
        assert_eq!(
            wire.headers.get(http::header::UPGRADE).expect("websocket upgrade"),
            "websocket"
        );
    }

    #[tokio::test]
    async fn same_cluster_handoff_holds_admission_through_final_headers() {
        let pipeline = praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())
            .expect("pipeline");
        let state = Arc::new(praxis_core::retry::ClusterRetryState::new(None).with_max_concurrent(Some(1)));
        for marker in ["lb.selected", "lb.admitted"] {
            let (mut ctx, _) = context(1);
            ctx.cluster_admission = praxis_core::retry::AdmissionLease::claim(&state);
            drop(ctx.filter_metadata.insert(marker, "true").expect("marker"));
            install(&mut ctx, ConnectFailureTarget::new("east", upstream("other:443")));
            let mut head = praxis_filter::Response {
                status: http::StatusCode::OK,
                headers: http::HeaderMap::new(),
            };
            {
                let mut filters = ctx.filter_context_for(&pipeline, Some(&mut head)).expect("snapshot");
                drop(pipeline.execute_http_response(&mut filters).await.expect("response"));
            }
            assert!(praxis_core::retry::AdmissionLease::claim(&state).is_none());
            retry_util::release_retry_state(&mut ctx);
            assert!(praxis_core::retry::AdmissionLease::claim(&state).is_some());
        }
    }

    /// Pin a pipeline whose backup cluster has exactly one shared slot.
    fn single_slot_backup() -> Arc<praxis_filter::FilterPipeline> {
        let mut filters = serde_yaml::from_str::<Vec<praxis_filter::FilterEntry>>(
            "
- filter: router
  routes: [{path_prefix: '/', cluster: west}]
- filter: load_balancer
  clusters: [{name: west, endpoints: ['west:443'], max_connections: 1, load_balancer_strategy: least_connections}]
",
        )
        .expect("filters");
        Arc::new(
            praxis_filter::FilterPipeline::build(&mut filters, &praxis_filter::FilterRegistry::with_builtins())
                .expect("pipeline"),
        )
    }

    #[test]
    fn installation_tracks_the_backup_endpoint_until_request_cleanup() {
        let (mut ctx, _) = context(1);
        ctx.pinned_pipeline = Some(single_slot_backup());
        reserve_capacity(&mut ctx, "west").expect("backup slot");
        install(&mut ctx, credential_target());
        let admission = ctx.extensions.get::<BackupAdmission>().expect("backup admission");
        assert_eq!(admission.endpoints.len(), 1);
        retry_util::release_retry_state(&mut ctx);
        assert!(ctx.extensions.get::<BackupAdmission>().is_none());
    }

    #[test]
    fn backup_capacity_is_shared_and_returned_on_completion_or_abort() {
        let pipeline = single_slot_backup();
        let (mut ctx, _) = context(1);
        ctx.pinned_pipeline = Some(Arc::clone(&pipeline));
        let occupied = pipeline
            .reserve_replacement("west", None)
            .expect("first slot")
            .expect("capped");
        let error = reserve_capacity(&mut ctx, "west").expect_err("full backup");
        let rejection = ctx.pending_rejection.take().expect("overload response");
        assert_eq!(rejection.status, 503);
        assert!(
            rejection
                .headers
                .iter()
                .any(|(name, value)| name.eq_ignore_ascii_case("retry-after") && value == "1")
        );
        assert_eq!(error.etype(), &pingora_core::ErrorType::HTTPStatus(503));
        drop(occupied);
        reserve_capacity(&mut ctx, "west").expect("backup admitted");
        let (mut competing, _) = context(1);
        competing.pinned_pipeline = Some(pipeline);
        reserve_capacity(&mut competing, "west").expect_err("the slot belongs to the first retry");
        retry_util::release_retry_state(&mut ctx);
        reserve_capacity(&mut ctx, "west").expect("completion returned the slot");
        drop(ctx);
        reserve_capacity(&mut competing, "west").expect("cancellation returned the slot");
    }

    #[test]
    fn direct_router_failure_uses_the_registered_primary_address() {
        let (mut ctx, _, registry) = monitored_context();
        ctx.selected_endpoint_index = None;
        let (_, target) = admit_reselection(
            &mut ctx,
            pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
        );
        install(&mut ctx, target.expect("backup selected"));
        let primary = registry.get("east").expect("registered primary");
        assert!(!primary.endpoints().first().expect("east endpoint").is_healthy());
    }

    #[test]
    fn replacement_records_the_failed_primary_before_installing_the_backup() {
        let (mut ctx, pipeline, registry) = monitored_context();
        let primary = registry.get("east").expect("primary cluster");
        let endpoint = primary.endpoints().first().expect("east endpoint");
        assert!(endpoint.is_healthy());
        install(&mut ctx, ConnectFailureTarget::new("west", upstream("west:443")));
        assert!(!endpoint.is_healthy());
        assert!(ctx.upstream_response_status.is_none());
        ctx.upstream_contacted = true;
        ctx.upstream_response_status = Some(200);
        super::super::health_util::record_passive_health_outcome(&pipeline, None, &ctx);
        assert!(!endpoint.is_healthy(), "backup success cannot recover east");
    }

    #[test]
    fn replacement_feedback_names_only_the_registered_backup_endpoint() {
        for address in ["west:443", "unregistered:443"] {
            let (mut ctx, pipeline, registry) = monitored_context();
            install(&mut ctx, ConnectFailureTarget::new("west", upstream(address)));
            assert!(
                !ctx.upstream_contacted,
                "the first site's attempt cannot count as contacting the backup"
            );
            super::super::health_util::record_passive_health_outcome(&pipeline, None, &ctx);
            assert!(
                registry
                    .get("west")
                    .expect("backup cluster")
                    .endpoints()
                    .iter()
                    .all(praxis_core::health::EndpointHealth::is_healthy)
            );
            ctx.upstream_contacted = true;
            ctx.upstream_response_status = Some(503);
            super::super::health_util::record_passive_health_outcome(&pipeline, None, &ctx);
            let health = registry.get("west").expect("backup cluster");
            assert!(health.endpoints().first().expect("other endpoint").is_healthy());
            assert_eq!(
                health.endpoints().get(1).expect("backup endpoint").is_healthy(),
                address != "west:443"
            );
            ctx.upstream_response_status = Some(200);
            super::super::health_util::record_passive_health_outcome(&pipeline, None, &ctx);
            assert!(health.endpoints().get(1).expect("backup endpoint").is_healthy());
        }
    }

    #[test]
    fn adapted_requests_never_change_application_destination() {
        let (mut ctx, calls) = context(1);
        ctx.adapted_request_body_len = Some(12);
        let (_, target) = admit_reselection(
            &mut ctx,
            pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
        );
        assert!(target.is_none());
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn replacement_cannot_override_body_framing() {
        let mut target = ConnectFailureTarget::new("west", upstream("west:443"));
        target
            .headers_to_set
            .insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("0"));
        assert!(validate(&target).is_err());
        target.headers_to_set.clear();
        target.headers_to_remove.push(http::header::TRANSFER_ENCODING);
        assert!(validate(&target).is_err());
    }

    #[test]
    fn an_incomplete_failure_context_aborts_without_calling_the_handler() {
        for missing_request in [false, true] {
            let (mut ctx, calls) = context(1);
            if missing_request {
                ctx.request_snapshot = None;
            } else {
                ctx.upstream_for_retry = None;
            }
            let (error, target) = admit_reselection(
                &mut ctx,
                pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
            );
            assert!(target.is_none());
            assert!(matches!(error.retry, pingora_core::RetryType::Decided(false)));
            assert_eq!(error.etype(), &pingora_core::ErrorType::InternalError);
            assert_eq!(calls.load(Ordering::Relaxed), 0);
            assert_eq!(ctx.cluster.as_deref(), Some("east"));
        }
    }

    #[test]
    fn a_replacement_requires_both_cluster_identity_and_transport_address() {
        for (cluster, address) in [("", "west:443"), ("west", "")] {
            assert!(validate(&ConnectFailureTarget::new(cluster, upstream(address))).is_err());
        }
    }

    #[test]
    fn replacement_headers_and_explicit_path_rewrite_agree_in_replay_and_snapshot() {
        let (mut ctx, _) = context(1);
        let mut wire = pingora_http::RequestHeader::build("GET", b"/", None).expect("request head");
        wire.insert_header("authorization", "primary-only")
            .expect("primary credential");
        ctx.request_snapshot.as_mut().expect("snapshot").headers = wire.headers.clone();
        let mut target = ConnectFailureTarget::new("west", upstream("west:443"));
        target.headers_to_remove.push(http::header::AUTHORIZATION);
        target
            .headers_to_set
            .append("x-destination", http::HeaderValue::from_static("west"));
        target
            .headers_to_set
            .append("x-destination", http::HeaderValue::from_static("backup"));
        target.rewritten_path = Some("/backup?model=public".to_owned());
        apply_headers(&mut wire, &target).expect("replacement headers");
        install(&mut ctx, target);
        let snapshot = ctx.request_snapshot.as_ref().expect("request snapshot");
        assert!(!wire.headers.contains_key(http::header::AUTHORIZATION));
        assert!(!snapshot.headers.contains_key(http::header::AUTHORIZATION));
        assert_eq!(
            wire.headers.get_all("x-destination"),
            snapshot.headers.get_all("x-destination")
        );
        assert_eq!(wire.headers.get_all("x-destination").iter().count(), 2);
        assert_eq!(ctx.rewritten_path.as_deref(), Some("/backup?model=public"));
    }

    #[tokio::test]
    async fn replacement_returns_the_failed_endpoints_reservation_exactly_once() {
        let config =
            serde_yaml::from_str("clusters: [{name: east, endpoints: ['127.0.0.1:8081']}]").expect("load balancer");
        let filter = praxis_filter::LoadBalancerFilter::from_config(&config).expect("load balancer filter");
        let pipeline = praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())
            .expect("pipeline");
        let (mut ctx, _) = context(1);
        let request = ctx.request_snapshot.clone().expect("request");
        let mut filter_ctx = ctx.build_filter_context(&pipeline, &request, None);
        filter_ctx.upstream = None;
        drop(filter.on_request(&mut filter_ctx).await.expect("primary selection"));
        let lease = filter_ctx.endpoint_lease.take().expect("endpoint lease");
        ctx.endpoint_lease = Some(Arc::clone(&lease));
        install(&mut ctx, ConnectFailureTarget::new("west", upstream("west:443")));
        assert!(
            !lease.release(),
            "install already returned the failed endpoint's reservation"
        );
        assert!(ctx.endpoint_lease.is_none());
        assert!(ctx.endpoint_reselector.is_none());
    }

    #[test]
    fn a_declined_reselection_keeps_transport_retry_but_an_error_aborts_it() {
        for abort in [false, true] {
            let (mut ctx, _) = context(1);
            ctx.extensions
                .insert(ConnectFailureHandlerHandle::new(DeclineOrAbort(abort)));
            let (error, target) = admit_reselection(
                &mut ctx,
                pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
            );
            assert!(target.is_none());
            assert_eq!(matches!(error.retry, pingora_core::RetryType::Decided(true)), !abort);
            assert_eq!(ctx.retries, 1, "the callback cannot create additional retry budget");
            assert_eq!(ctx.cluster.as_deref(), Some("east"));
        }
    }

    #[test]
    fn an_exhausted_budget_never_invokes_the_application_handler() {
        let (mut ctx, calls) = context(3);
        let budget = praxis_core::config::RetryBudgetConfig {
            percent: 0.0.try_into().expect("zero budget percent"),
            min_retries_per_second: 0,
        };
        let state = Arc::new(praxis_core::retry::ClusterRetryState::new(Some(&budget)));
        ctx.cluster_admission = praxis_core::retry::AdmissionLease::claim(&state);
        let (_, target) = admit_reselection(
            &mut ctx,
            pingora_core::Error::new(pingora_core::ErrorType::ConnectRefused),
        );
        assert!(target.is_none());
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn replacement_uses_its_own_tls_and_preserves_sanitized_path_and_origin_budget() {
        let (mut ctx, _) = context(3);
        let policy = ctx.retry_policy.clone();
        let state = Arc::new(praxis_core::retry::ClusterRetryState::new(None));
        ctx.cluster_admission = praxis_core::retry::AdmissionLease::claim(&state);
        let lease = ctx.cluster_admission.clone();
        ctx.prior_attempt_sni = Some(Arc::from("east.example"));
        ctx.rewritten_path = Some("/v1/chat?model=public".to_owned());
        let mut transport = upstream("west:443");
        transport.tls = Some(
            praxis_tls::CachedClusterTls::try_from_config(&praxis_core::config::ClusterTls {
                sni: Some("west.example".to_owned()),
                ..praxis_core::config::ClusterTls::default()
            })
            .expect("TLS settings"),
        );
        transport.base_path = Some(Arc::from("/backup"));
        install(&mut ctx, ConnectFailureTarget::new("west", transport));
        let selected = ctx.upstream.as_ref().expect("replacement transport");
        assert_eq!(selected.tls.as_ref().and_then(|tls| tls.sni()), Some("west.example"));
        assert_eq!(selected.base_path.as_deref(), Some("/backup"));
        assert!(ctx.prior_attempt_sni.is_none());
        assert_eq!(ctx.rewritten_path.as_deref(), Some("/v1/chat?model=public"));
        assert!(Arc::ptr_eq(
            ctx.retry_policy.as_ref().expect("policy"),
            policy.as_ref().expect("original policy")
        ));
        assert!(Arc::ptr_eq(
            ctx.cluster_admission.as_ref().expect("admission"),
            lease.as_ref().expect("original admission")
        ));
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Exercise both ways a handler can refuse to select a replacement.
    struct DeclineOrAbort(bool);

    impl ConnectFailureHandler for DeclineOrAbort {
        fn reselect(&self, _failure: &ConnectFailureContext<'_>) -> Result<Option<ConnectFailureTarget>, FilterError> {
            if self.0 {
                Err("replacement policy failed".into())
            } else {
                Ok(None)
            }
        }
    }

    /// Exercise both configured reselection and legacy same-endpoint retries.
    fn retry_context(configured: bool) -> (PingoraRequestCtx, Arc<AtomicUsize>) {
        let (mut ctx, calls) = context(3);
        ctx.retry_policy = Some(Arc::new(RetryPolicy {
            configured,
            max_retries: Some(3),
            retriable_conditions: vec![
                praxis_core::config::RetriableCondition::ConnectFailure,
                praxis_core::config::RetriableCondition::Status5xx,
            ],
            ..RetryPolicy::legacy_default()
        }));
        (ctx, calls)
    }

    /// Client nominations alongside framing or WebSocket upgrade metadata.
    fn nominated_request(upgrade: bool) -> pingora_http::RequestHeader {
        let mut wire = pingora_http::RequestHeader::build("GET", b"/", None).expect("request head");
        let connection = if upgrade {
            "upgrade, authorization"
        } else {
            "close, authorization, te, transfer-encoding"
        };
        wire.insert_header("connection", connection).expect("connection");
        if upgrade {
            wire.insert_header("upgrade", "websocket").expect("upgrade");
        }
        wire.insert_header("te", "trailers").expect("trailers");
        if !upgrade {
            wire.insert_header("transfer-encoding", "chunked").expect("framing");
        }
        wire
    }

    /// A replacement that provides its own upstream credential.
    fn credential_target() -> ConnectFailureTarget {
        let mut target = ConnectFailureTarget::new("west", upstream("west:443"));
        target.headers_to_set.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("backup-only"),
        );
        target
    }

    /// A failed primary and a backup registry whose endpoints have independent passive health.
    fn monitored_context() -> (
        PingoraRequestCtx,
        Arc<praxis_filter::FilterPipeline>,
        praxis_core::health::HealthRegistry,
    ) {
        let clusters: Vec<praxis_core::config::Cluster> = serde_yaml::from_str(
            "
- name: east
  endpoints: ['east:443']
  health_check: {type: tcp, passive_unhealthy_threshold: 1, passive_healthy_threshold: 1}
- name: west
  endpoints: ['other:443', 'west:443']
  health_check: {type: tcp, passive_unhealthy_threshold: 1, passive_healthy_threshold: 1}
",
        )
        .expect("health config");
        let registry = praxis_core::health::build_health_registry(&clusters);
        let mut pipeline =
            praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())
                .expect("pipeline");
        pipeline.set_health_registry(Arc::clone(&registry));
        let pipeline = Arc::new(pipeline);
        let (mut ctx, _) = context(1);
        ctx.pinned_pipeline = Some(Arc::clone(&pipeline));
        ctx.selected_endpoint_index = Some(0);
        ctx.upstream_contacted = true;
        ctx.upstream_response_status = Some(503);
        (ctx, pipeline, registry)
    }

    /// Count calls and supply a deterministic alternative.
    struct Handler(Arc<AtomicUsize>);

    impl ConnectFailureHandler for Handler {
        fn reselect(&self, failure: &ConnectFailureContext<'_>) -> Result<Option<ConnectFailureTarget>, FilterError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            assert_eq!(failure.cluster, Some("east"));
            Ok(Some(ConnectFailureTarget::new("west", upstream("west:443"))))
        }
    }

    /// A direct upstream with independent connection settings.
    fn upstream(address: &str) -> Upstream {
        Upstream {
            address: Arc::from(address),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: None,
        }
    }

    /// A request whose first connection failed, with a bounded retry policy.
    fn context(retries: u32) -> (PingoraRequestCtx, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut ctx = PingoraRequestCtx {
            cluster: Some(Arc::from("east")),
            request_is_idempotent: true,
            request_snapshot: Some(Request {
                method: http::Method::GET,
                uri: http::Uri::from_static("/"),
                headers: http::HeaderMap::new(),
            }),
            upstream_for_retry: Some(upstream("east:443")),
            retry_policy: Some(Arc::new(RetryPolicy {
                max_retries: Some(retries),
                ..RetryPolicy::legacy_default()
            })),
            ..PingoraRequestCtx::default()
        };
        ctx.extensions
            .insert(ConnectFailureHandlerHandle::new(Handler(Arc::clone(&calls))));
        (ctx, calls)
    }
}
