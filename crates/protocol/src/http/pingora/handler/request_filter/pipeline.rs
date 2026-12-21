// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request-phase pipeline orchestration.
//!
//! Houses the request-phase entry point (`execute`) and the pipeline
//! runner (`run_pipeline`). Validation, pre-read, header mutation, body
//! handling, request utilities, and terminal response delivery are
//! delegated to the sibling theme modules.

use std::{borrow::Cow, sync::Arc};

use bytes::Bytes;
#[cfg(feature = "pingora")]
use pingora_proxy::Session;
#[cfg(feature = "pingora")]
use praxis_filter::Rejection;
use praxis_filter::{BodyMode, FilterAction, FilterError, FilterPipeline, Request, TrustedHeaderMutation};
#[cfg(feature = "pingora")]
use tracing::{Instrument as _, error, warn};

#[cfg(feature = "pingora")]
use super::{
    super::super::convert::{request_header_from_session, send_rejection_for},
    error_handling::handle_pre_read_io_error,
    header_mutations::{apply_pre_read_mutations, apply_request_mutations_to_session},
    request_utils::{create_request_span, record_exported_trace_id, record_session_addrs, snapshot_for_early_exit},
    stream_buffer::PreReadError,
    terminal_responses::{run_streaming_terminal_response, run_terminal_response},
};
use super::{
    super::{super::context::PingoraRequestCtx, body_util::clamp_body_mode_to_ceiling},
    body_handling::{
        body_storage_changed, selected_upstream_body_limit, store_adapted_request_body, store_canonical_request_body,
    },
    header_mutations::apply_pending_header_mutations,
    request_utils::templated_route,
};
use crate::http::body_limit::{BodyLimitPhase, body_limit_rejection};

// -----------------------------------------------------------------------------
// PipelineResult
// -----------------------------------------------------------------------------

/// Results from running the request-phase filter pipeline.
///
/// The header lists were already applied to the request snapshot; the
/// Pingora handler applies them to its session's forwarded head as well.
#[cfg_attr(
    not(feature = "pingora"),
    expect(
        dead_code,
        reason = "the hyper backend forwards the snapshot the lists were applied to"
    )
)]
pub(in crate::http) struct PipelineResult {
    /// Final filter action.
    pub(in crate::http) action: FilterAction,

    /// Extra headers to add to the upstream request.
    pub(in crate::http) extra_headers: Vec<(Cow<'static, str>, String)>,

    /// Headers to remove from the upstream request.
    pub(in crate::http) headers_to_remove: Vec<http::header::HeaderName>,

    /// Headers to set (overwrite) on the upstream request.
    pub(in crate::http) headers_to_set: Vec<(http::header::HeaderName, http::header::HeaderValue)>,

    /// Ordered headers-filter mutations applied after generic remove/set.
    pub(in crate::http) header_mutations: Vec<TrustedHeaderMutation>,
}

// -----------------------------------------------------------------------------
// AdaptedRequestBody
// -----------------------------------------------------------------------------

/// Adapted selected-upstream request body captured for storage after a
/// successful adaptation with a body writer (#1139).
///
/// `Some(_)` signals the Continue writeback to store the adapted representation;
/// the inner `Option<Bytes>` is the frozen adapted body (`None`/empty = empty
/// body forwarded under `Content-Length: 0`).
struct AdaptedRequestBody(Option<Bytes>);

/// Canonical request body after the once-per-request bound-upstream phase.
///
/// Kept distinct from [`AdaptedRequestBody`]: this representation is replayed
/// for direct dispatch and is also the input to exchange-local selected-upstream
/// adaptation.
struct CanonicalRequestBody(Bytes);

// -----------------------------------------------------------------------------
// Request Filters
// -----------------------------------------------------------------------------

/// Run the request-phase pipeline, capture client info, and inject headers.
///
/// Host header validation runs first (before the pipeline) to reject
/// ambiguous requests early.
///
/// `Ok(false)` means the filters let the request through and nothing has
/// contacted an upstream yet: the caller still gates forward-proxy egress
/// and starts any hedged attempts.
#[cfg(feature = "pingora")]
#[expect(clippy::too_many_lines, reason = "orchestration function")]
#[expect(
    clippy::large_stack_frames,
    reason = "primary request handler with multiple filter stages"
)]
pub(in crate::http) async fn execute(
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<bool> {
    ctx.admitted_websocket = None;
    // Stale upstream-contact state from a prior keep-alive request is cleared in
    // early_request_filter (the first per-request hook), before any rejection
    // path, so it cannot leak into this request's passive-health attribution.
    if run_early_http_admission(session, ctx).await? {
        return Ok(true);
    }

    ctx.client_http_version = Some(session.req_header().version);

    let mut request = request_header_from_session(session);
    if admit_websocket_upgrade(pipeline, session, &request, ctx).await? {
        return Ok(true);
    }
    #[cfg(feature = "managed-websocket")]
    let managed_offer =
        match super::managed_websocket::prepare(pipeline, &request, session, ctx.admitted_websocket.is_some()) {
            Ok(offer) => offer,
            Err(rejection) => {
                ctx.stamp_error_type("managed_websocket_admission");
                ctx.request_snapshot.get_or_insert(request);
                snapshot_for_early_exit(session, ctx);
                send_rejection_for(session, rejection, ctx).await;
                return Ok(true);
            },
        };
    record_session_addrs(session, ctx);
    let ssl_digest = session.digest().and_then(|d| d.ssl_digest.as_ref());
    ctx.downstream_tls = ssl_digest.is_some();
    ctx.peer_identity = ssl_digest
        .and_then(|d| {
            if d.cert_digest.is_empty() {
                return None;
            }
            Some(praxis_tls::TlsPeerIdentity {
                cert_digest: d.cert_digest.clone(),
                organization: d.organization.clone(),
                serial_number: d.serial_number.clone(),
            })
        })
        .map(Arc::new);
    ctx.request_is_idempotent = praxis_core::retry::replays_without_opt_in(&session.req_header().method);

    ctx.request_span = create_request_span(session, ctx);
    record_exported_trace_id(&ctx.request_span, &mut ctx.extensions);

    let caps = pipeline.body_capabilities();
    ctx.request_body_mode = pipeline.request_body_mode_for(&request);
    ctx.response_body_mode = caps.response_body_mode;

    let span = ctx.request_span.clone();
    if super::request_head::prepare(pipeline, session, &mut request, ctx)
        .instrument(span)
        .await
    {
        return Ok(true);
    }

    if matches!(ctx.request_body_mode, BodyMode::StreamBuffer { .. }) {
        tracing::debug!("pre-reading request body for StreamBuffer inspection");
        let span = ctx.request_span.clone();
        match super::stream_buffer::pre_read_body(pipeline, session, ctx, &request)
            .instrument(span)
            .await
        {
            Ok(pre_read) => {
                apply_pre_read_mutations(session, &mut request, &pre_read.mutations);
                ctx.pre_read_mutations = pre_read.mutations;
            },
            Err(PreReadError::Rejected(rejection)) => {
                // A body-size (or filter) rejection raised while pre-reading a
                // buffered body is the same proxy error as its streaming
                // counterpart in request_body_filter::execute, which stamps
                // FILTER_REJECT. Stamp it here too so buffered filters do not
                // silently drop the request from praxis_errors_total.
                stamp_body_rejection(ctx);
                ctx.request_snapshot = Some(request);
                if let Some(reason) = praxis_filter::connection_close_reason(&ctx.extensions) {
                    ctx.pending_rejection = Some(rejection);
                    return Err(super::super::bandwidth::close_error(reason));
                }
                send_rejection_for(session, rejection, ctx).await;
                return Ok(true);
            },
            Err(PreReadError::Filter(e)) => {
                error!(error = %e, "body filter error during pre-read");
                ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_INTERNAL);
                ctx.request_snapshot = Some(request);
                send_rejection_for(session, Rejection::status(500), ctx).await;
                return Ok(true);
            },
            Err(PreReadError::Io(e)) => {
                ctx.request_snapshot = Some(request);
                return handle_pre_read_io_error(session, ctx, e).await;
            },
        }
    }

    let span = ctx.request_span.clone();
    let pipeline_result = match Box::pin(super::run_until_downstream_closes(
        session,
        run_pipeline(pipeline, request, ctx).instrument(span),
    ))
    .await
    {
        Ok(result) => result,
        Err(closed) => {
            let error = super::downstream_close_error(closed);
            // `run_pipeline` owns the request while it is pending, so its
            // write-back cannot populate the snapshot after cancellation.
            // Preserve the ingress request for completion observers and
            // fallback access logging before handing the error to Pingora.
            snapshot_for_early_exit(session, ctx);
            ctx.ended_by_client = true;
            ctx.stamp_error_type(crate::http::pingora::metrics::error_type_for(
                error.etype(),
                error.esource(),
            ));
            return Err(error);
        },
    };

    match pipeline_result {
        Ok(PipelineResult {
            action: FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone,
            extra_headers,
            headers_to_remove,
            headers_to_set,
            header_mutations,
        }) => {
            if ctx.admitted_websocket.is_some() && FilterPipeline::required_body_processing(&ctx.extensions).is_some() {
                stamp_body_rejection(ctx);
                let rejection = Rejection::status(403)
                    .with_body(b"requested upgrade conflicts with required HTTP body processing".as_slice());
                send_rejection_for(session, rejection, ctx).await;
                return Ok(true);
            }
            // Mirror `apply_pending_header_mutations` on the request snapshot:
            // generic removals and sets, ordered header-filter mutations,
            // then extra headers. Keep the two in step.
            let req_headers = session.req_header_mut();
            for name in &headers_to_remove {
                let _remove = req_headers.remove_header(name);
            }
            for (name, value) in &headers_to_set {
                let _insert = req_headers.insert_header(name.clone(), value.clone());
            }
            apply_request_mutations_to_session(session, &header_mutations);
            apply_promoted_headers(session.req_header_mut(), extra_headers);
            if reject_mutated_websocket(session, ctx).await {
                return Ok(true);
            }
            #[cfg(feature = "managed-websocket")]
            if let Some(offer) = managed_offer {
                return super::managed_websocket::dispatch(pipeline, session, ctx, offer).await;
            }
            Ok(false)
        },
        Ok(PipelineResult {
            action: FilterAction::Reject(rejection),
            ..
        }) => {
            stamp_body_rejection(ctx);
            if let Some(reason) = praxis_filter::connection_close_reason(&ctx.extensions) {
                ctx.pending_rejection = Some(rejection);
                return Err(super::super::bandwidth::close_error(reason));
            }
            send_rejection_for(session, rejection, ctx).await;
            Ok(true)
        },
        Ok(PipelineResult {
            action: FilterAction::TerminalResponse(terminal),
            ..
        }) => {
            run_terminal_response(pipeline, session, ctx, *terminal).await;
            Ok(true)
        },
        Ok(PipelineResult {
            action: FilterAction::StreamingTerminalResponse(terminal),
            ..
        }) => {
            run_streaming_terminal_response(pipeline, session, ctx, *terminal).await;
            Ok(true)
        },
        Err(e) => {
            error!(error = %e, "filter pipeline error");
            ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_INTERNAL);
            send_rejection_for(session, Rejection::status(500), ctx).await;
            Ok(true)
        },
    }
}

/// Refuse filter-mutated handshakes before either normal or hedged dispatch.
#[cfg(feature = "pingora")]
async fn reject_mutated_websocket(session: &mut Session, ctx: &mut PingoraRequestCtx) -> bool {
    let Some(offer) = &ctx.admitted_websocket else {
        return false;
    };
    let request = session.req_header();
    let Err(reason) =
        crate::http::upgrade::validate_forwarded_request(offer, &request.method, &request.headers, request.version)
    else {
        return false;
    };
    warn!(listener = %ctx.listener_name, reason, "HTTP upgrade refused after request filters changed the offer");
    ctx.stamp_error_type("upgrade_request_mutated");
    send_rejection_for(session, Rejection::status(502).with_body(reason.as_bytes()), ctx).await;
    true
}

/// Handle session-wide refusals and `Max-Forwards` before request processing.
#[cfg(feature = "pingora")]
async fn run_early_http_admission(session: &mut Session, ctx: &mut PingoraRequestCtx) -> pingora_core::Result<bool> {
    if let Some(rejection) = super::super::inbound_admission::admit_inbound_session(session) {
        snapshot_for_early_exit(session, ctx);
        send_rejection_for(session, rejection, ctx).await;
        return Ok(true);
    }
    if let Some(handled) = super::validation::handle_max_forwards(session, ctx).await {
        if handled {
            snapshot_for_early_exit(session, ctx);
        }
        return Ok(handled);
    }
    Ok(false)
}

/// Stamp the specialized upgrade diagnostic when pre-read selects required body work.
#[cfg(feature = "pingora")]
pub(super) fn stamp_body_rejection(ctx: &mut PingoraRequestCtx) {
    if let Some(required) = FilterPipeline::required_body_processing(&ctx.extensions)
        && ctx.admitted_websocket.is_some()
    {
        warn!(
            listener = %ctx.listener_name,
            filter = required.filter_name(),
            filter_id = required.filter_id(),
            phase = required.phase(),
            "HTTP upgrade refused because selected filter requires body processing"
        );
        ctx.stamp_error_type("upgrade_requires_body_processing");
    } else {
        ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
    }
}

/// Apply listener and adapter admission before any filter or upstream runs.
#[cfg(feature = "pingora")]
async fn admit_websocket_upgrade(
    pipeline: &FilterPipeline,
    session: &mut Session,
    request: &Request,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<bool> {
    match crate::http::upgrade::classify_request(
        &request.headers,
        &request.method,
        session.req_header().version,
        pipeline.permits_upgrade("websocket"),
    ) {
        Ok(offer) => {
            ctx.admitted_websocket = offer.map(Box::new);
            if ctx.admitted_websocket.is_some() {
                FilterPipeline::mark_opaque_upgrade_requested(&mut ctx.extensions);
            }
            Ok(false)
        },
        Err(refusal) => {
            warn!(listener = %ctx.listener_name, error_code = refusal.code, "HTTP upgrade refused before filter execution");
            ctx.stamp_error_type(refusal.code);
            snapshot_for_early_exit(session, ctx);
            let rejection = Rejection::status(refusal.status).with_body(refusal.message.as_bytes());
            send_rejection_for(session, rejection, ctx).await;
            Ok(true)
        },
    }
}

// -----------------------------------------------------------------------------
// Connection Identity
// -----------------------------------------------------------------------------

/// Watch the socket digest so a per-connection budget ends with the connection.
#[cfg(feature = "pingora")]
pub(in crate::http::pingora::handler) fn remember_downstream_connection(
    session: &Session,
    ctx: &mut PingoraRequestCtx,
) {
    if let Some(id) = socket_connection_id(session) {
        super::super::bandwidth::remember_connection(&mut ctx.extensions, id, connection_watch(session));
    }
}

/// Watch the socket digest while the connection stays open.
#[cfg(feature = "pingora")]
fn connection_watch(session: &Session) -> Option<praxis_filter::ConnectionAlive> {
    session
        .digest()
        .and_then(|digest| digest.socket_digest.as_ref())
        .map(praxis_filter::ConnectionAlive::watch)
}

/// Pointer identity of the connection digest, shared by HTTP/2 streams.
#[cfg(feature = "pingora")]
fn socket_connection_id(session: &Session) -> Option<u64> {
    session
        .digest()
        .and_then(|digest| digest.socket_digest.as_ref())
        .map(|socket| super::super::bandwidth::pointer_key(Arc::as_ptr(socket).addr()))
}

// -----------------------------------------------------------------------------
// Request-Phase Pipeline
// -----------------------------------------------------------------------------

/// Run the request-phase filter pipeline and snapshot the request for later phases.
///
/// Returns the final action and any extra headers promoted by filters.
#[expect(clippy::too_many_lines, reason = "writeback destructuring")]
pub(in crate::http) async fn run_pipeline(
    pipeline: &FilterPipeline,
    mut request: Request,
    ctx: &mut PingoraRequestCtx,
) -> Result<PipelineResult, FilterError> {
    // A streaming child can keep the listener extensions until its body
    // finishes. Attribution belongs to the outer request throughout the loan.
    let cluster_not_contacted = ctx.extensions.get::<praxis_filter::ClusterNotContacted>().is_some();
    let baseline_request_body_mode = ctx.request_body_mode;
    let baseline_response_body_mode = ctx.response_body_mode;
    let (
        action,
        extra_headers,
        headers_to_remove,
        headers_to_set,
        header_mutations,
        cluster,
        upstream,
        rewritten_path,
        request_body_mode,
        response_body_mode,
        selected_endpoint_index,
        metrics_route,
        attempted_endpoints,
        retry_policy,
        route_retry_policy,
        hedge_policy,
        cluster_admission,
        endpoint_lease,
        endpoint_reselector,
        extensions,
        filter_metadata,
        filter_state,
        executed_branch_filters,
        executed_indices,
        body_done,
        // Pre-read mutations were consumed by endpoint_selector during
        // on_request. Cleared below to prevent stale provenance reuse.
        _pre_read_mutations,
        structured_metadata,
        canonical_body,
        adapted_body,
    ) = {
        let selected_upstream_participates = matches!(ctx.request_body_mode, BodyMode::StreamBuffer { .. });
        // Canonical pre-read body for the selected-upstream phase. Read before
        // building the filter context, which borrows nothing from `ctx`.
        let pre_read_body = if selected_upstream_participates {
            ctx.pre_read_body.as_ref().and_then(|chunks| {
                // `StreamBuffer` accumulation freezes the whole pre-read body into
                // a single chunk (mirrored by `store_adapted_request_body`), so the
                // phase only ever consumes the front chunk. Assert the invariant so
                // a future multi-chunk representation cannot silently truncate the
                // body handed to the selected-upstream phase.
                debug_assert!(
                    chunks.len() <= 1,
                    "pre_read_body should be a single frozen chunk, found {}",
                    chunks.len()
                );
                chunks.front().cloned()
            })
        } else {
            None
        };

        let mut filter_ctx = ctx.build_filter_context(pipeline, &request, None);

        let mut action = pipeline.execute_http_request(&mut filter_ctx).await;
        let canonical_body = filter_ctx.take_bound_request_body_rewrite().map(CanonicalRequestBody);
        // A bound rewrite is the body this request forwards, so adaptation
        // starts from it; an emptied rewrite reads as no body, like an empty
        // pre-read.
        let mut working_body = match &canonical_body {
            Some(CanonicalRequestBody(rewritten)) if selected_upstream_participates => {
                Some(rewritten.clone()).filter(|body| !body.is_empty())
            },
            _ => pre_read_body,
        };

        // #1139: selected-upstream request-body phase. Runs on the SAME live
        // filter_ctx after upstream selection, before the fields are extracted.
        // Gated on a successful request action plus a selected upstream, so it
        // runs for every successful selection (pinned/affinity, panic, normal)
        // and never before an upstream exists.
        //
        // The `Continue | Release | BodyDone` set mirrors the proceed-action
        // family matched at the outer writeback (see the `match action` below)
        // and in `execute`. In practice `execute_http_request` collapses a
        // filter's `Release`/`BodyDone` into `Continue` (run_request_filter,
        // crates/filter/src/pipeline/http_utils.rs), so only `Continue` is
        // reachable here; the full set keeps the three gates in lockstep.
        // Retain an immutable handle so a replaced body is distinguished from
        // skipped/read-only/no-op selected filters without copying payload bytes.
        let original_body = working_body.clone();
        let mut adapted_body: Option<AdaptedRequestBody> = None;
        if selected_upstream_participates
            && matches!(
                &action,
                Ok(FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone)
            )
            && filter_ctx.upstream.is_some()
        {
            match pipeline
                .execute_http_selected_upstream_request_body(&mut filter_ctx, &mut working_body)
                .await
            {
                Ok(FilterAction::Reject(rejection)) => {
                    action = Ok(FilterAction::Reject(rejection));
                },
                // Pre-read enrichment is not selected-upstream output. Validate
                // this phase's limit only when it replaced the immutable body.
                Ok(_) if body_storage_changed(original_body.as_ref(), working_body.as_ref()) => {
                    let adapted_len = working_body.as_ref().map_or(0, Bytes::len);
                    let limit = selected_upstream_body_limit(pipeline, baseline_request_body_mode);
                    if adapted_len > limit {
                        action = Ok(FilterAction::Reject(body_limit_rejection(
                            limit,
                            u64::try_from(adapted_len).unwrap_or(u64::MAX),
                            BodyLimitPhase::SelectedUpstream,
                        )));
                    } else {
                        adapted_body = Some(AdaptedRequestBody(working_body));
                    }
                },
                Ok(_) => {},
                Err(e) => {
                    action = Err(e);
                },
            }
        }

        (
            action,
            filter_ctx.extra_request_headers,
            filter_ctx.request_headers_to_remove,
            filter_ctx.request_headers_to_set,
            filter_ctx.request_header_mutations,
            filter_ctx.cluster,
            filter_ctx.upstream,
            filter_ctx.rewritten_path,
            filter_ctx.request_body_mode,
            filter_ctx.response_body_mode,
            filter_ctx.selected_endpoint_index,
            filter_ctx.metrics_route,
            filter_ctx.attempted_endpoints,
            filter_ctx.retry_policy,
            filter_ctx.route_retry_policy,
            filter_ctx.hedge_policy,
            filter_ctx.cluster_admission,
            filter_ctx.endpoint_lease,
            filter_ctx.endpoint_reselector,
            filter_ctx.extensions,
            filter_ctx.filter_metadata,
            filter_ctx.filter_state,
            filter_ctx.executed_branch_filters,
            filter_ctx.executed_filter_indices,
            filter_ctx.body_done_indices,
            filter_ctx.pre_read_mutations,
            filter_ctx.structured_metadata,
            canonical_body,
            adapted_body,
        )
    };

    // Mirror every pending header mutation into request_snapshot so that
    // later phases (body, response) read the same headers the upstream
    // will receive. The same remove -> set -> add order is applied to the
    // Pingora session by the caller; the two must not diverge, or a
    // response-phase filter reads a request that was never sent.
    apply_pending_header_mutations(
        &mut request.headers,
        &headers_to_remove,
        &headers_to_set,
        &header_mutations,
        &extra_headers,
    );
    ctx.request_snapshot = Some(request);
    ctx.extensions = extensions;
    ctx.filter_metadata = filter_metadata;
    ctx.filter_state = filter_state;
    ctx.cached_executed_branch_filters = executed_branch_filters;
    ctx.cached_executed_filter_indices = executed_indices;
    ctx.cached_body_done_indices = body_done;

    // Pre-read mutations were consumed by the request pipeline (e.g.
    // endpoint_selector). Clear them so later phases cannot reuse stale
    // routing authority from a previous request phase.
    ctx.pre_read_mutations = Vec::new();
    ctx.structured_metadata = structured_metadata;

    // A CONNECT dials its own destination. Keep the selected peer for
    // cleanup below, but omit the route and cluster from metrics and spans.
    if cluster_not_contacted {
        ctx.extensions.insert(praxis_filter::ClusterNotContacted);
        ctx.metrics_cluster_shared = None;
        ctx.metrics_cluster = None;
        ctx.metrics_route = None;
    } else {
        ctx.metrics_cluster_shared = cluster.as_ref().map(|c| ::metrics::SharedString::from(Arc::clone(c)));
        ctx.metrics_cluster.clone_from(&cluster);
        ctx.metrics_route = templated_route(pipeline, ctx, metrics_route);
    }

    ctx.response_body_mode =
        clamp_body_mode_to_ceiling(response_body_mode, baseline_response_body_mode, pipeline.buffer_cap());

    // Write back the request-scoped upstream and retry lifecycle on EVERY
    // outcome, not just Continue. A filter ordered after the load_balancer
    // that returns Reject/TerminalResponse still took the cluster retry
    // lease and the strategy in-flight slot in on_request; the response
    // phase (always run via the logging hook) can only release them if the
    // cluster, upstream, endpoint index and retry state are visible on ctx.
    ctx.cluster = cluster;
    ctx.upstream = upstream;
    ctx.selected_endpoint_index = selected_endpoint_index;
    ctx.cluster_admission = cluster_admission;
    ctx.endpoint_lease = endpoint_lease;
    ctx.endpoint_reselector = endpoint_reselector;

    match action {
        Ok(FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone) => {
            ctx.rewritten_path = rewritten_path;
            ctx.request_body_mode =
                clamp_body_mode_to_ceiling(request_body_mode, baseline_request_body_mode, pipeline.buffer_cap());
            ctx.attempted_endpoints = attempted_endpoints;
            ctx.retry_policy = retry_policy;
            ctx.route_retry_policy = route_retry_policy;
            ctx.hedge_policy = hedge_policy;
            if let Some(CanonicalRequestBody(body)) = canonical_body {
                store_canonical_request_body(ctx, body);
            }
            if let Some(AdaptedRequestBody(body)) = adapted_body {
                store_adapted_request_body(ctx, body);
            }
            Ok(PipelineResult {
                action: FilterAction::Continue,
                extra_headers,
                headers_to_remove,
                headers_to_set,
                header_mutations,
            })
        },
        Ok(FilterAction::Reject(rejection)) => Ok(PipelineResult {
            action: FilterAction::Reject(rejection),
            extra_headers: Vec::new(),
            headers_to_remove: Vec::new(),
            headers_to_set: Vec::new(),
            header_mutations: Vec::new(),
        }),
        Ok(FilterAction::TerminalResponse(terminal)) => Ok(PipelineResult {
            action: FilterAction::TerminalResponse(terminal),
            extra_headers: Vec::new(),
            headers_to_remove: Vec::new(),
            headers_to_set: Vec::new(),
            header_mutations: Vec::new(),
        }),
        Ok(FilterAction::StreamingTerminalResponse(terminal)) => Ok(PipelineResult {
            action: FilterAction::StreamingTerminalResponse(terminal),
            extra_headers: Vec::new(),
            headers_to_remove: Vec::new(),
            headers_to_set: Vec::new(),
            header_mutations: Vec::new(),
        }),
        Err(e) => Err(e),
    }
}

/// Insert promoted request headers using byte validation for UTF-8 values.
#[cfg(feature = "pingora")]
fn apply_promoted_headers(
    req_headers: &mut pingora_http::RequestHeader,
    extra_headers: Vec<(Cow<'static, str>, String)>,
) {
    for (name, value) in extra_headers {
        let Ok(value) = http::HeaderValue::try_from(value.into_bytes()) else {
            warn!(header = %name, "skipping invalid promoted header");
            continue;
        };
        // Most promoted names are `Cow::Borrowed` statics
        // ("X-Forwarded-For", …): Pingora converts a &'static
        // str zero-copy, while `into_owned` heap-copied every
        // one per request.
        let _insert = match name {
            Cow::Borrowed(name) => req_headers.insert_header(name, value),
            Cow::Owned(name) => req_headers.insert_header(name, value),
        };
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::significant_drop_tightening,
    reason = "tests"
)]
mod tests {
    use std::{collections::VecDeque, net::IpAddr, sync::atomic::Ordering as AtomicOrdering, time::Duration};

    use http::{HeaderMap, Method, Uri};
    use praxis_core::{config::FailureMode, connectivity::normalize_mapped_ipv4};
    use praxis_filter::FilterRegistry;
    #[cfg(not(feature = "pingora"))]
    use praxis_filter::Rejection;

    use super::*;
    use crate::http::pingora::handler::{response_filter::run_response_filters, retry_util::release_retry_state};

    /// Header mutation queued by the pre-read test.
    type TrustedHeaderMutation = praxis_filter::TrustedHeaderMutation;

    #[tokio::test]
    async fn empty_pipeline_continues() {
        let result = run_pipeline(&empty_pipeline(), make_request(), &mut make_ctx())
            .await
            .unwrap();

        assert!(
            matches!(result.action, FilterAction::Continue),
            "empty pipeline should continue"
        );
        assert!(
            result.extra_headers.is_empty(),
            "empty pipeline should produce no extra headers"
        );
    }

    #[tokio::test]
    async fn connect_attribution_survives_a_streaming_child_extension_loan() {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "loan_extensions",
                praxis_filter::FilterFactory::Http(Arc::new(|_| Ok(Box::new(LoanExtensions)))),
            )
            .unwrap();
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
            r#"
- filter: router
  routes: [{path_prefix: "/", cluster: app}]
- filter: load_balancer
  clusters: [{name: app, endpoints: ["127.0.0.1:8080"]}]
- filter: loan_extensions
"#,
        )
        .unwrap();
        let pipeline = FilterPipeline::build(&mut entries, &registry).unwrap();
        let mut ctx = make_ctx();
        ctx.extensions.insert(praxis_filter::ClusterNotContacted);
        let mut request = make_request();
        request.method = Method::CONNECT;
        request.uri = Uri::from_static("localhost:443");
        drop(run_pipeline(&pipeline, request, &mut ctx).await.unwrap());
        assert_eq!(ctx.cluster.as_deref(), Some("app"));
        assert!(ctx.metrics_cluster_shared.is_none() && ctx.metrics_cluster.is_none());
        assert!(ctx.metrics_route.is_none());
        assert!(ctx.extensions.get::<praxis_filter::ClusterNotContacted>().is_some());
    }

    #[tokio::test]
    async fn snapshot_always_stored() {
        let mut ctx = make_ctx();

        drop(run_pipeline(&empty_pipeline(), make_request(), &mut ctx).await.unwrap());

        assert!(
            ctx.request_snapshot.is_some(),
            "request snapshot should be stored after pipeline run"
        );
    }

    #[tokio::test]
    async fn cluster_and_upstream_propagated_on_continue() {
        let mut ctx = make_ctx();

        drop(run_pipeline(&empty_pipeline(), make_request(), &mut ctx).await.unwrap());

        assert!(ctx.cluster.is_none(), "empty pipeline should leave cluster unset");
        assert!(ctx.upstream.is_none(), "empty pipeline should leave upstream unset");
    }

    #[tokio::test]
    async fn rejection_propagated_from_pipeline() {
        let pipeline = rejecting_pipeline(403);
        let mut ctx = make_ctx();

        let result = run_pipeline(&pipeline, make_request(), &mut ctx).await.unwrap();

        assert!(matches!(result.action, FilterAction::Reject(r) if r.status == 403));
    }

    #[tokio::test]
    async fn rejection_does_not_set_cluster() {
        let pipeline = rejecting_pipeline(429);
        let mut ctx = make_ctx();

        drop(run_pipeline(&pipeline, make_request(), &mut ctx).await.unwrap());

        assert!(ctx.cluster.is_none(), "rejection should not set cluster");
        assert!(ctx.upstream.is_none(), "rejection should not set upstream");
    }

    #[tokio::test]
    async fn extra_headers_returned_from_pipeline() {
        let pipeline = empty_pipeline();
        let mut ctx = make_ctx();

        let result = run_pipeline(&pipeline, make_request(), &mut ctx).await.unwrap();

        assert!(
            result.extra_headers.is_empty(),
            "empty pipeline should produce no extra headers"
        );
    }

    #[test]
    fn normalize_mapped_ipv4_converts_mapped_to_v4() {
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let expected: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(
            normalize_mapped_ipv4(mapped),
            expected,
            "::ffff:10.0.0.1 should normalize to 10.0.0.1"
        );
    }

    #[test]
    fn normalize_mapped_ipv4_preserves_native_v4() {
        let native: IpAddr = "192.168.1.1".parse().unwrap();
        assert_eq!(normalize_mapped_ipv4(native), native, "native IPv4 should be unchanged");
    }

    #[test]
    fn normalize_mapped_ipv4_preserves_native_v6() {
        let native: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(normalize_mapped_ipv4(native), native, "native IPv6 should be unchanged");
    }

    #[test]
    fn normalize_mapped_ipv4_preserves_loopback_v6() {
        let loopback: IpAddr = "::1".parse().unwrap();
        assert_eq!(
            normalize_mapped_ipv4(loopback),
            loopback,
            "IPv6 loopback should be unchanged"
        );
    }

    #[test]
    fn normalize_mapped_ipv4_converts_mapped_loopback() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let expected: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            normalize_mapped_ipv4(mapped),
            expected,
            "::ffff:127.0.0.1 should normalize to 127.0.0.1"
        );
    }

    #[test]
    fn clamp_body_mode_to_ceiling_caps_stream_buffer_limit() {
        let clamped = clamp_body_mode_to_ceiling(
            BodyMode::StreamBuffer { max_bytes: Some(4096) },
            BodyMode::StreamBuffer { max_bytes: Some(1024) },
            praxis_core::config::DEFAULT_MAX_BUFFER_BYTES,
        );
        assert_eq!(
            clamped,
            BodyMode::StreamBuffer { max_bytes: Some(1024) },
            "runtime StreamBuffer widening should be clamped to baseline ceiling"
        );
    }

    #[test]
    fn clamp_body_mode_to_ceiling_caps_unbounded_stream_buffer() {
        let clamped = clamp_body_mode_to_ceiling(
            BodyMode::StreamBuffer { max_bytes: None },
            BodyMode::SizeLimit { max_bytes: 512 },
            praxis_core::config::DEFAULT_MAX_BUFFER_BYTES,
        );
        assert_eq!(
            clamped,
            BodyMode::StreamBuffer { max_bytes: Some(512) },
            "runtime unbounded StreamBuffer should be clamped to baseline ceiling"
        );
    }

    #[test]
    fn clamp_body_mode_to_ceiling_stream_passes_through_with_ceiling() {
        let clamped = clamp_body_mode_to_ceiling(
            BodyMode::Stream,
            BodyMode::StreamBuffer { max_bytes: Some(1024) },
            praxis_core::config::DEFAULT_MAX_BUFFER_BYTES,
        );
        assert_eq!(
            clamped,
            BodyMode::Stream,
            "Stream has no buffer to clamp and should pass through unchanged"
        );
    }

    #[test]
    fn clamp_body_mode_to_ceiling_stream_passes_through_without_ceiling() {
        let clamped = clamp_body_mode_to_ceiling(
            BodyMode::Stream,
            BodyMode::Stream,
            praxis_core::config::DEFAULT_MAX_BUFFER_BYTES,
        );
        assert_eq!(
            clamped,
            BodyMode::Stream,
            "Stream baseline imposes no ceiling; Stream mode passes through"
        );
    }

    #[test]
    fn clamp_body_mode_to_ceiling_size_limit_clamped_to_baseline() {
        let clamped = clamp_body_mode_to_ceiling(
            BodyMode::SizeLimit { max_bytes: 8192 },
            BodyMode::SizeLimit { max_bytes: 2048 },
            praxis_core::config::DEFAULT_MAX_BUFFER_BYTES,
        );
        assert_eq!(
            clamped,
            BodyMode::SizeLimit { max_bytes: 2048 },
            "runtime SizeLimit should be clamped to baseline ceiling"
        );
    }

    #[test]
    fn clamp_body_mode_to_ceiling_no_ceiling_passes_through() {
        let clamped = clamp_body_mode_to_ceiling(
            BodyMode::StreamBuffer { max_bytes: Some(4096) },
            BodyMode::StreamBuffer { max_bytes: None },
            praxis_core::config::DEFAULT_MAX_BUFFER_BYTES,
        );
        assert_eq!(
            clamped,
            BodyMode::StreamBuffer { max_bytes: Some(4096) },
            "unbounded baseline imposes no ceiling; runtime mode passes through"
        );
    }

    #[test]
    fn clamp_body_mode_to_ceiling_within_limit_unchanged() {
        let clamped = clamp_body_mode_to_ceiling(
            BodyMode::StreamBuffer { max_bytes: Some(512) },
            BodyMode::StreamBuffer { max_bytes: Some(1024) },
            praxis_core::config::DEFAULT_MAX_BUFFER_BYTES,
        );
        assert_eq!(
            clamped,
            BodyMode::StreamBuffer { max_bytes: Some(512) },
            "runtime limit within baseline ceiling should be unchanged"
        );
    }

    #[test]
    fn runtime_modes_obey_configured_caps_without_capping_stream_totals() {
        for cap in [1, 65_537, 67_108_865, 1_073_741_824] {
            for baseline in [
                BodyMode::Stream,
                BodyMode::SizeLimit { max_bytes: usize::MAX },
                BodyMode::StreamBuffer { max_bytes: None },
            ] {
                for requested in [None, Some(1), Some(cap), Some(usize::MAX)] {
                    assert_eq!(
                        clamp_body_mode_to_ceiling(BodyMode::StreamBuffer { max_bytes: requested }, baseline, cap),
                        BodyMode::StreamBuffer {
                            max_bytes: Some(cap.min(requested.unwrap_or(cap)))
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn configured_buffer_caps_preserve_streaming_and_zero_transfer_limits() {
        for cap in [1, 65_537, 67_108_865, 1_073_741_824] {
            assert_eq!(
                clamp_body_mode_to_ceiling(BodyMode::Stream, BodyMode::Stream, cap),
                BodyMode::Stream
            );
            assert_eq!(
                clamp_body_mode_to_ceiling(BodyMode::SizeLimit { max_bytes: usize::MAX }, BodyMode::Stream, cap),
                BodyMode::SizeLimit { max_bytes: usize::MAX }
            );
            assert_eq!(
                clamp_body_mode_to_ceiling(
                    BodyMode::StreamBuffer { max_bytes: None },
                    BodyMode::SizeLimit { max_bytes: 0 },
                    cap
                ),
                BodyMode::StreamBuffer { max_bytes: Some(0) }
            );
        }
    }

    #[test]
    fn runtime_buffer_modes_cannot_override_the_hard_ceiling() {
        let hard = praxis_core::config::DEFAULT_MAX_BUFFER_BYTES;
        for baseline in [
            BodyMode::Stream,
            BodyMode::SizeLimit { max_bytes: usize::MAX },
            BodyMode::StreamBuffer { max_bytes: None },
            BodyMode::StreamBuffer {
                max_bytes: Some(usize::MAX),
            },
        ] {
            for requested in [None, Some(hard), Some(hard + 1), Some(usize::MAX)] {
                assert_eq!(
                    clamp_body_mode_to_ceiling(
                        BodyMode::StreamBuffer { max_bytes: requested },
                        baseline,
                        praxis_core::config::DEFAULT_MAX_BUFFER_BYTES
                    ),
                    BodyMode::StreamBuffer { max_bytes: Some(hard) },
                    "runtime buffering remains bounded with baseline {baseline:?}"
                );
            }
        }
        assert_eq!(
            clamp_body_mode_to_ceiling(
                BodyMode::SizeLimit { max_bytes: usize::MAX },
                BodyMode::Stream,
                praxis_core::config::DEFAULT_MAX_BUFFER_BYTES
            ),
            BodyMode::SizeLimit { max_bytes: usize::MAX },
            "a non-buffering cumulative limit is independent of the buffer ceiling"
        );
    }

    #[tokio::test]
    async fn pre_read_mutations_cleared_after_pipeline() {
        let mut ctx = make_ctx();
        ctx.pre_read_mutations = vec![TrustedHeaderMutation::Add(
            http::header::HeaderName::from_static("x-routed-by"),
            "pre-read-filter".to_owned(),
        )];

        drop(run_pipeline(&empty_pipeline(), make_request(), &mut ctx).await.unwrap());

        assert!(
            ctx.pre_read_mutations.is_empty(),
            "pre_read_mutations should be cleared after run_pipeline to prevent stale provenance reuse"
        );
    }

    #[tokio::test]
    async fn snapshot_preserves_headers_without_removals() {
        let mut ctx = make_ctx();
        let mut request = make_request();
        request.headers.insert(
            http::header::HeaderName::from_static("x-internal-debug"),
            http::header::HeaderValue::from_static("true"),
        );

        drop(run_pipeline(&empty_pipeline(), request, &mut ctx).await.unwrap());

        let snapshot = ctx.request_snapshot.as_ref().expect("snapshot should exist");
        assert!(
            snapshot.headers.contains_key("x-internal-debug"),
            "empty pipeline should not strip x-internal-debug"
        );
    }

    #[test]
    fn header_removal_strips_from_snapshot() {
        let mut request = make_request();
        request.headers.insert(
            http::header::HeaderName::from_static("x-strip"),
            http::header::HeaderValue::from_static("val"),
        );
        request.headers.insert(
            http::header::HeaderName::from_static("x-keep"),
            http::header::HeaderValue::from_static("val"),
        );

        let to_remove = vec![http::header::HeaderName::from_static("x-strip")];
        for name in &to_remove {
            request.headers.remove(name);
        }

        assert!(!request.headers.contains_key("x-strip"));
        assert!(request.headers.contains_key("x-keep"));
    }

    #[tokio::test]
    async fn request_span_created_after_pipeline() {
        let mut ctx = make_ctx();
        assert!(
            ctx.request_span.is_disabled(),
            "span should be disabled before pipeline runs"
        );
        drop(run_pipeline(&empty_pipeline(), make_request(), &mut ctx).await.unwrap());
        assert!(
            ctx.request_span.is_disabled(),
            "run_pipeline alone should not create the request span"
        );
    }

    #[tokio::test]
    async fn request_id_recorded_from_extra_headers() {
        let mut ctx = make_ctx();
        let span = tracing::info_span!("test_span", request_id = tracing::field::Empty,);
        ctx.request_span = span;

        let result = run_pipeline(&empty_pipeline(), make_request(), &mut ctx).await.unwrap();
        assert!(
            result
                .extra_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("x-request-id"))
                .is_none(),
            "empty pipeline should not produce x-request-id header"
        );
    }

    #[tokio::test]
    async fn structured_metadata_persists_through_pipeline() {
        let mut ctx = make_ctx();
        ctx.structured_metadata.insert(
            "test_filter".to_owned(),
            serde_json::json!({"model": "test-model", "score": 0.95}),
        );

        drop(run_pipeline(&empty_pipeline(), make_request(), &mut ctx).await.unwrap());

        let md = ctx.structured_metadata.get("test_filter");
        assert!(
            md.is_some(),
            "structured_metadata set before pipeline should survive after run_pipeline"
        );
        let obj = md.unwrap().as_object().expect("metadata should be an object");
        assert_eq!(
            obj.get("model"),
            Some(&serde_json::json!("test-model")),
            "model field should be preserved"
        );
        assert_eq!(
            obj.get("score"),
            Some(&serde_json::json!(0.95)),
            "score field should be preserved"
        );
    }

    #[tokio::test]
    async fn reject_after_selection_writes_back_cluster_for_release() {
        let mut ctx = make_ctx();
        ctx.cluster = Some(Arc::from("backend"));

        let result = run_pipeline(&rejecting_pipeline(503), make_request(), &mut ctx)
            .await
            .unwrap();

        assert!(
            matches!(result.action, FilterAction::Reject(_)),
            "the static_response pipeline must reject"
        );
        assert_eq!(
            ctx.cluster.as_deref(),
            Some("backend"),
            "a rejected request must retain its selected cluster so the response phase can release the lease"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Create a minimal GET request for tests.
    fn make_request() -> Request {
        Request {
            method: Method::GET,
            uri: Uri::from_static("/"),
            headers: HeaderMap::new(),
        }
    }

    /// Create a default request context for tests.
    fn make_ctx() -> PingoraRequestCtx {
        PingoraRequestCtx::default()
    }

    /// Build an empty filter pipeline for tests.
    fn empty_pipeline() -> FilterPipeline {
        let registry = FilterRegistry::with_builtins();
        FilterPipeline::build(&mut [], &registry).unwrap()
    }

    /// Build a pipeline with a single `static_response` filter that rejects.
    fn rejecting_pipeline(status: u16) -> FilterPipeline {
        let registry = FilterRegistry::with_builtins();
        let yaml = format!("status: {status}");
        let config: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        let mut entries = vec![praxis_filter::FilterEntry {
            branch_chains: None,
            filter_type: "static_response".into(),
            config,
            conditions: vec![],
            name: None,
            response_conditions: vec![],
            failure_mode: FailureMode::default(),
        }];
        FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    // -------------------------------------------------------------------------
    // Selected-Upstream Request-Body Phase (#1139)
    // -------------------------------------------------------------------------

    struct SelectedUpstreamUppercaseFilter;

    /// Expands or empties the selected-upstream body to test its final limit.
    struct SelectedUpstreamResizeFilter;

    /// Attempts unbounded runtime upgrades during both header phases.
    struct WidenBodyModesFilter;

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for WidenBodyModesFilter {
        fn name(&self) -> &'static str {
            "widen_body_modes"
        }

        async fn on_request(
            &self,
            ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            ctx.set_request_body_mode(BodyMode::StreamBuffer { max_bytes: None });
            ctx.set_response_body_mode(BodyMode::StreamBuffer { max_bytes: None });
            Ok(FilterAction::Continue)
        }

        async fn on_response(
            &self,
            ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            ctx.set_response_body_mode(BodyMode::StreamBuffer { max_bytes: None });
            Ok(FilterAction::Continue)
        }
    }

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for SelectedUpstreamResizeFilter {
        fn name(&self) -> &'static str {
            "selected_upstream_resize"
        }

        async fn on_request(&self, _: &mut praxis_filter::HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn selected_upstream_request_body_access(&self) -> praxis_filter::BodyAccess {
            praxis_filter::BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional)
        }

        fn request_body_mode(&self) -> BodyMode {
            BodyMode::StreamBuffer { max_bytes: Some(4) }
        }

        async fn on_selected_upstream_request_body(
            &self,
            _: &mut praxis_filter::HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
        ) -> Result<praxis_filter::SelectedUpstreamBodyOutcome, FilterError> {
            *body = body.as_ref().and_then(|bytes| {
                (bytes.as_ref() != b"-").then(|| Bytes::from([bytes.as_ref(), bytes.as_ref()].concat()))
            });
            Ok(praxis_filter::SelectedUpstreamBodyOutcome::Continue)
        }
    }

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for SelectedUpstreamUppercaseFilter {
        fn name(&self) -> &'static str {
            "selected_upstream_uppercase"
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn selected_upstream_request_body_access(&self) -> praxis_filter::BodyAccess {
            praxis_filter::BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional)
        }

        fn request_body_mode(&self) -> BodyMode {
            BodyMode::StreamBuffer { max_bytes: Some(4096) }
        }

        async fn on_selected_upstream_request_body(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
        ) -> Result<praxis_filter::SelectedUpstreamBodyOutcome, FilterError> {
            if let Some(b) = body {
                let upper: Vec<u8> = b.iter().map(u8::to_ascii_uppercase).collect();
                *b = Bytes::from(upper);
            }
            Ok(praxis_filter::SelectedUpstreamBodyOutcome::Continue)
        }
    }

    struct SelectedUpstreamReject413Filter;

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for SelectedUpstreamReject413Filter {
        fn name(&self) -> &'static str {
            "selected_upstream_reject_413"
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn selected_upstream_request_body_access(&self) -> praxis_filter::BodyAccess {
            praxis_filter::BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional)
        }

        fn request_body_mode(&self) -> BodyMode {
            BodyMode::StreamBuffer { max_bytes: Some(4096) }
        }

        async fn on_selected_upstream_request_body(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
        ) -> Result<praxis_filter::SelectedUpstreamBodyOutcome, FilterError> {
            Ok(praxis_filter::SelectedUpstreamBodyOutcome::Reject(Rejection::status(
                413,
            )))
        }
    }

    struct SelectedUpstreamErrorFilter;

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for SelectedUpstreamErrorFilter {
        fn name(&self) -> &'static str {
            "selected_upstream_error"
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn selected_upstream_request_body_access(&self) -> praxis_filter::BodyAccess {
            praxis_filter::BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional)
        }

        fn request_body_mode(&self) -> BodyMode {
            BodyMode::StreamBuffer { max_bytes: Some(4096) }
        }

        async fn on_selected_upstream_request_body(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
        ) -> Result<praxis_filter::SelectedUpstreamBodyOutcome, FilterError> {
            Err(FilterError::from("selected-upstream body hook failed"))
        }
    }

    /// Build a single-filter pipeline from a named factory (participant filters).
    fn participant_pipeline(name: &'static str, make: fn() -> Box<dyn praxis_filter::HttpFilter>) -> FilterPipeline {
        use std::sync::Arc as StdArc;
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                name,
                praxis_filter::FilterFactory::Http(StdArc::new(move |_| Ok(make()))),
            )
            .unwrap();
        let config: serde_yaml::Value = serde_yaml::from_str("{}").unwrap();
        let mut entries = vec![praxis_filter::FilterEntry {
            branch_chains: None,
            filter_type: name.into(),
            config,
            conditions: vec![],
            name: None,
            response_conditions: vec![],
            failure_mode: FailureMode::default(),
        }];
        FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    #[cfg(feature = "managed-websocket")]
    mod managed_claim {
        use praxis_filter::{
            HttpFilter, HttpFilterContext,
            managed_websocket::{
                ManagedWebSocketApplication, ManagedWebSocketContext, ManagedWebSocketDecision, ManagedWebSocketIo,
                ManagedWebSocketMessage,
            },
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        use super::*;

        /// Peer-close fixture releases application cleanup only after observing transport EOF.
        static CLIENT_SAW_EOF: tokio::sync::Notify = tokio::sync::Notify::const_new();

        /// A filter which claims an upgrade after the HTTP request phase.
        struct Claim;

        #[async_trait::async_trait]
        impl HttpFilter for Claim {
            fn name(&self) -> &'static str {
                "managed_claim"
            }

            async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
                Ok(FilterAction::Continue)
            }

            fn can_claim_managed_websocket(&self) -> bool {
                true
            }

            async fn on_managed_websocket(&self, context: &ManagedWebSocketContext) -> ManagedWebSocketDecision {
                match context.target().path() {
                    "/pass" => ManagedWebSocketDecision::Pass,
                    "/reject" => ManagedWebSocketDecision::Reject(Rejection::status(403)),
                    "/stuck-claim" => std::future::pending().await,
                    "/slow-pass" => {
                        tokio::time::sleep_until(context.session_deadline().into()).await;
                        ManagedWebSocketDecision::Pass
                    },
                    "/slow-claim" => {
                        tokio::time::sleep_until(context.session_deadline().into()).await;
                        ManagedWebSocketDecision::Claim(Box::new(Self))
                    },
                    _ => ManagedWebSocketDecision::Claim(Box::new(Self)),
                }
            }

            async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
                if ctx.request.uri.path() == "/stuck-response" {
                    ctx.extensions.insert(503_u16);
                    return std::future::pending().await;
                }
                if ctx.request.uri.path() == "/response-reject" {
                    return Ok(FilterAction::Reject(Rejection::status(403)));
                }
                if let Some(response) = ctx.response_header.as_mut() {
                    response.headers.insert(
                        http::header::CONNECTION,
                        http::HeaderValue::from_static("Upgrade, X-Hop"),
                    );
                    response
                        .headers
                        .insert("x-hop", http::HeaderValue::from_static("remove-me"));
                }
                Ok(FilterAction::Continue)
            }
        }

        #[async_trait::async_trait]
        impl ManagedWebSocketApplication for Claim {
            async fn run(
                self: Box<Self>,
                context: ManagedWebSocketContext,
                io: &mut dyn ManagedWebSocketIo,
            ) -> Result<(), FilterError> {
                if context.target().path() == "/pending" {
                    context.closed().await;
                    return Ok(());
                }
                if context.target().path() == "/peer-close" {
                    assert!(io.receive().await?.is_none());
                    CLIENT_SAW_EOF.notified().await;
                    return Ok(io
                        .send(ManagedWebSocketMessage::Text("late reply".into()))
                        .await
                        .map_err(std::io::Error::other)?);
                }
                assert_eq!(context.target().path(), "/ws");
                assert!(matches!(io.receive().await?, Some(ManagedWebSocketMessage::Text(text)) if text.is_empty()));
                io.send(ManagedWebSocketMessage::Text("ok".into())).await
            }
        }

        /// A configured application can claim or decline its reserved path.
        struct Reserved;

        #[async_trait::async_trait]
        impl HttpFilter for Reserved {
            fn name(&self) -> &'static str {
                "reserved"
            }

            async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
                Ok(FilterAction::Continue)
            }

            fn can_claim_managed_websocket(&self) -> bool {
                true
            }

            fn managed_websocket_path(&self) -> Option<&str> {
                Some("/ws")
            }

            async fn on_managed_websocket(&self, context: &ManagedWebSocketContext) -> ManagedWebSocketDecision {
                assert_eq!(context.target().path(), "/ws");
                if context.target().query() == Some("claim") {
                    return ManagedWebSocketDecision::Claim(Box::new(Claim));
                }
                ManagedWebSocketDecision::Pass
            }
        }

        /// Build a listener with a reserved and a legacy claimant from normal filter entries.
        fn build_claimants(yaml: &str) -> Result<FilterPipeline, FilterError> {
            let mut registry = FilterRegistry::with_builtins();
            registry.register(
                "reserved",
                praxis_filter::FilterFactory::Http(Arc::new(|_| Ok(Box::new(Reserved)))),
            )?;
            registry.register(
                "managed_claim",
                praxis_filter::FilterFactory::Http(Arc::new(|_| Ok(Box::new(Claim)))),
            )?;
            let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(yaml)?;
            FilterPipeline::build_with_chains(
                &mut entries,
                &registry,
                &std::collections::HashMap::new(),
                &praxis_core::config::InsecureOptions::default(),
                &[],
            )
        }

        #[test]
        fn rejects_ambiguous_or_fail_open_reservations_at_build() {
            for (yaml, message) in [
                (
                    "- filter: reserved\n- filter: reserved",
                    "duplicate managed WebSocket reservation",
                ),
                (
                    "- filter: reserved\n  failure_mode: open",
                    "requires failure_mode: closed",
                ),
                (
                    "- filter: managed_claim\n  branch_chains: [{name: nested, rejoin: next, chains: [{name: nested_chain, filters: [{filter: reserved}]}]}]",
                    "must reserve paths at the top level",
                ),
            ] {
                assert!(build_claimants(yaml).err().unwrap().to_string().contains(message));
            }
        }

        #[test]
        fn managed_reservation_swap_requires_a_known_http_listener() {
            use praxis_core::config::ProtocolKind;
            let reserved = Arc::new(build_claimants("- filter: reserved").unwrap());
            for protocol in [None, Some(ProtocolKind::Tcp), Some(ProtocolKind::Http)] {
                let old = Arc::new(build_claimants("[]").unwrap());
                let pipelines = crate::ListenerPipelines::with_protocols(
                    std::collections::HashMap::from([("web".into(), Arc::clone(&old))]),
                    protocol.into_iter().map(|kind| ("web".into(), kind)).collect(),
                );
                pipelines.swap("web", Arc::clone(&reserved));
                let installed = pipelines.get("web").unwrap().load_full();
                let expected = if protocol == Some(ProtocolKind::Http) {
                    &reserved
                } else {
                    &old
                };
                assert!(Arc::ptr_eq(&installed, expected));
            }
        }

        #[tokio::test]
        async fn skipped_or_rewritten_owner_refuses_the_reserved_get() {
            for yaml in [
                "- filter: managed_claim\n- filter: reserved\n  conditions: [{when: {methods: [POST]}}]",
                "- filter: path_rewrite\n  strip_prefix: /ws\n- filter: reserved",
            ] {
                let pipeline = build_claimants(yaml).unwrap();
                let (mut client, server) = tokio::io::duplex(2048);
                client.write_all(b"GET /ws?claim HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
                let mut session = Session::new_h1(Box::new(server));
                assert!(session.read_request().await.unwrap());
                let mut ctx = make_ctx();
                assert!(Box::pin(execute(&pipeline, &mut session, &mut ctx)).await.unwrap());
                assert_eq!(session.response_written().unwrap().status, http::StatusCode::FORBIDDEN);
                assert_eq!(
                    ctx.error_type,
                    Some(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT)
                );
            }
        }

        #[tokio::test]
        async fn reserved_get_fails_locally_while_post_and_other_paths_continue() {
            let pipeline = participant_pipeline("reserved", || Box::new(Reserved));
            let upgrade = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
            for (method, path, headers, status) in [
                ("GET", "/ws", "", Some(http::StatusCode::BAD_REQUEST)),
                ("GET", "/ws?lane=1", upgrade, Some(http::StatusCode::FORBIDDEN)),
                ("GET", "/another", upgrade, None),
                ("POST", "/ws", "Content-Length: 0\r\n", None),
            ] {
                let (mut client, server) = tokio::io::duplex(2048);
                let head = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n");
                client.write_all(head.as_bytes()).await.unwrap();
                let mut session = Session::new_h1(Box::new(server));
                assert!(session.read_request().await.unwrap());
                assert_eq!(
                    Box::pin(execute(&pipeline, &mut session, &mut make_ctx()))
                        .await
                        .unwrap(),
                    status.is_some()
                );
                assert_eq!(session.response_written().map(|response| response.status), status);
            }
        }

        #[tokio::test]
        async fn request_pipeline_handles_managed_websocket_decisions() {
            let pipeline = participant_pipeline("managed_claim", || Box::new(Claim));
            for (path, framing, status) in [
                ("/pass", "Content-Length: 0\r\n", None),
                ("/reject", "", Some(http::StatusCode::FORBIDDEN)),
                ("/response-reject", "", Some(http::StatusCode::FORBIDDEN)),
            ] {
                let (mut client, server) = tokio::io::duplex(2048);
                let head = format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{framing}\r\n"
                );
                client.write_all(head.as_bytes()).await.unwrap();
                let mut session = Session::new_h1(Box::new(server));
                assert!(session.read_request().await.unwrap());
                assert_eq!(
                    Box::pin(execute(&pipeline, &mut session, &mut make_ctx()))
                        .await
                        .unwrap(),
                    status.is_some()
                );
                assert_eq!(session.response_written().map(|response| response.status), status);
            }
        }

        #[tokio::test]
        async fn websocket_claim_is_rejected_during_shutdown() {
            let (mut client, server) = tokio::io::duplex(2048);
            client.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
            let mut session = Session::new_h1(Box::new(server));
            assert!(session.read_request().await.unwrap());
            let pipeline = participant_pipeline("managed_claim", || Box::new(Claim));
            let mut ctx = make_ctx();
            let lifecycle = praxis_core::server::LifecycleHandle::new();
            assert!(lifecycle.begin_drain());
            ctx.lifecycle = Some(lifecycle);
            assert!(Box::pin(execute(&pipeline, &mut session, &mut ctx)).await.unwrap());
            assert_eq!(
                session.response_written().unwrap().status,
                http::StatusCode::SERVICE_UNAVAILABLE
            );
        }

        #[tokio::test(start_paused = true)]
        async fn claim_that_outlasts_the_session_is_rejected() {
            let pipeline = participant_pipeline("managed_claim", || Box::new(Claim));
            for path in ["/slow-claim", "/stuck-claim", "/slow-pass", "/stuck-response"] {
                let (mut client, server) = tokio::io::duplex(2048);
                let head = format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                );
                client.write_all(head.as_bytes()).await.unwrap();
                let mut session = Session::new_h1(Box::new(server));
                assert!(session.read_request().await.unwrap());
                let started = tokio::time::Instant::now();
                let mut ctx = make_ctx();
                assert!(Box::pin(execute(&pipeline, &mut session, &mut ctx)).await.unwrap());
                if path == "/stuck-response" {
                    assert_eq!(ctx.extensions.get::<u16>(), Some(&503));
                }
                assert_eq!(started.elapsed().as_secs(), 3600, "{path}");
                assert_eq!(
                    session.response_written().unwrap().status,
                    http::StatusCode::SERVICE_UNAVAILABLE,
                    "{path}"
                );
            }
        }

        #[tokio::test]
        async fn disconnect_cancels_waiting_websocket_application() {
            let (mut client, server) = tokio::io::duplex(2048);
            client.write_all(b"GET /pending HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
            let mut session = Session::new_h1(Box::new(server));
            assert!(session.read_request().await.unwrap());
            let pipeline = participant_pipeline("managed_claim", || Box::new(Claim));
            let mut context = make_ctx();
            let close_peer = async move {
                let mut status = [0; 12];
                client.read_exact(&mut status).await.unwrap();
                assert_eq!(&status, b"HTTP/1.1 101");
            };
            let server = Box::pin(execute(&pipeline, &mut session, &mut context));
            let (handled, ()) =
                tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(server, close_peer) })
                    .await
                    .unwrap();
            assert!(handled.unwrap());
        }

        #[tokio::test]
        async fn request_pipeline_runs_claimed_websocket() {
            let (mut client, server) = tokio::io::duplex(2048);
            client.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\x81\x80abcd").await.unwrap();
            let mut session = Session::new_h1(Box::new(server));
            assert!(session.read_request().await.unwrap());
            let pipeline = participant_pipeline("managed_claim", || Box::new(Claim));
            let mut context = make_ctx();
            let mut server = Box::pin(execute(&pipeline, &mut session, &mut context));
            tokio::time::timeout(Duration::from_secs(2), async {
                let peer = async {
                    let mut wire = Vec::new();
                    while !wire.ends_with(b"\x81\x02ok\x88\x02\x03\xe8") {
                        wire.push(client.read_u8().await.unwrap());
                    }
                    assert!(wire.starts_with(b"HTTP/1.1 101 "));
                    let head = String::from_utf8_lossy(&wire).to_ascii_lowercase();
                    assert!(head.lines().any(|line| line == "connection: upgrade"));
                    assert!(!head.contains("x-hop"));
                };
                tokio::select! {
                    biased;
                    result = &mut server => panic!("server finished before the peer replied: {result:?}"),
                    () = peer => {},
                }
                client.write_all(b"\x88\x80abcd").await.unwrap();
                assert!(server.await.unwrap());
            })
            .await
            .unwrap();
        }

        #[tokio::test(start_paused = true)]
        async fn server_close_times_out_when_peer_stays_silent() {
            let (mut client, server) = tokio::io::duplex(2048);
            client.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\x81\x80abcd").await.unwrap();
            let mut session = Session::new_h1(Box::new(server));
            assert!(session.read_request().await.unwrap());
            let pipeline = participant_pipeline("managed_claim", || Box::new(Claim));
            let started = tokio::time::Instant::now();
            let handled = tokio::time::timeout(
                Duration::from_secs(6),
                Box::pin(execute(&pipeline, &mut session, &mut make_ctx())),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(handled);
            assert_eq!(started.elapsed(), Duration::from_secs(5));
            drop(session);
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).await.unwrap();
            assert!(wire.ends_with(b"\x88\x02\x03\xe8"));
        }

        #[tokio::test]
        async fn peer_close_notifies_managed_application() {
            let (mut client, server) = tokio::io::duplex(2048);
            client.write_all(b"GET /peer-close HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\x88\x80abcd").await.unwrap();
            let mut session = Session::new_h1(Box::new(server));
            assert!(session.read_request().await.unwrap());
            let pipeline = participant_pipeline("managed_claim", || Box::new(Claim));
            let mut context = make_ctx();
            let peer = async {
                let mut wire = Vec::new();
                client.read_to_end(&mut wire).await.unwrap();
                assert!(wire.ends_with(b"\x88\x00"));
                CLIENT_SAW_EOF.notify_one();
            };
            let server = Box::pin(execute(&pipeline, &mut session, &mut context));
            let (handled, ()) = tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(server, peer) })
                .await
                .unwrap();
            assert!(handled.unwrap());
            assert!(context.error_type.is_none());
        }
    }

    /// Minimal selected upstream for gating the phase in unit tests.
    fn make_test_upstream() -> praxis_core::connectivity::Upstream {
        praxis_core::connectivity::Upstream {
            address: Arc::from("127.0.0.1:8080"),
            authority: None,
            base_path: None,
            connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        }
    }

    #[tokio::test]
    async fn selected_upstream_phase_captures_adapted_body() {
        let pipeline = participant_pipeline("selected_upstream_uppercase", || {
            Box::new(SelectedUpstreamUppercaseFilter)
        });
        let mut ctx = make_ctx();
        ctx.request_body_mode = pipeline.request_body_mode_for(&make_request());
        // Simulate pre-read having buffered the canonical body, and an upstream
        // having been selected during the request phase.
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"original")]));
        ctx.upstream = Some(make_test_upstream());

        let result = run_pipeline(&pipeline, make_request(), &mut ctx).await.unwrap();

        assert!(matches!(result.action, FilterAction::Continue));
        assert_eq!(
            ctx.adapted_request_body,
            Some(VecDeque::from([Bytes::from_static(b"ORIGINAL")])),
            "adapted (uppercased) body is stored, not the canonical body"
        );
        assert_eq!(ctx.adapted_request_body_len, Some(8));
        assert_eq!(
            ctx.pre_read_body,
            Some(VecDeque::from([Bytes::from_static(b"original")])),
            "canonical pre-read body is left intact and untouched"
        );
    }

    #[tokio::test]
    async fn selected_upstream_final_output_respects_effective_limit() {
        let mut pipeline = participant_pipeline("selected_upstream_resize", || Box::new(SelectedUpstreamResizeFilter));
        pipeline.apply_body_limits(Some(4), None, false).unwrap();
        for (original, expected) in [
            (b"x".as_slice(), Some(b"xx".as_slice())),
            (b"xy", Some(b"xyxy")),
            (b"xyz", None),
            (b"-", Some(b"")),
        ] {
            let mut ctx = make_ctx();
            ctx.request_body_mode = pipeline.request_body_mode_for(&make_request());
            ctx.pre_read_body = Some(VecDeque::from([Bytes::copy_from_slice(original)]));
            ctx.upstream = Some(make_test_upstream());
            let result = run_pipeline(&pipeline, make_request(), &mut ctx).await.unwrap();
            if let Some(expected) = expected {
                assert!(matches!(result.action, FilterAction::Continue));
                assert_eq!(ctx.adapted_request_body_len, Some(expected.len()));
                let actual: Vec<u8> = ctx
                    .adapted_request_body
                    .as_ref()
                    .unwrap()
                    .iter()
                    .flat_map(|chunk| chunk.iter().copied())
                    .collect();
                assert_eq!(actual, expected);
            } else {
                assert!(matches!(result.action, FilterAction::Reject(rejection) if rejection.status == 413));
                assert!(ctx.adapted_request_body.is_none());
            }
            assert_eq!(ctx.pre_read_body.unwrap().front().unwrap().as_ref(), original);
        }
    }

    #[tokio::test]
    async fn header_phase_runtime_upgrades_preserve_independent_ceilings() {
        let mut pipeline = participant_pipeline("widen_body_modes", || Box::new(WidenBodyModesFilter));
        pipeline.apply_body_limits(Some(4), Some(7), false).unwrap();
        let mut ctx = make_ctx();
        ctx.request_body_mode = pipeline.request_body_mode_for(&make_request());
        ctx.response_body_mode = pipeline.body_capabilities().response_body_mode;
        let result = run_pipeline(&pipeline, make_request(), &mut ctx).await.unwrap();
        assert!(matches!(result.action, FilterAction::Continue));
        assert_eq!(ctx.request_body_mode, BodyMode::StreamBuffer { max_bytes: Some(4) });
        assert_eq!(ctx.response_body_mode, BodyMode::StreamBuffer { max_bytes: Some(7) });
        let mut response = praxis_filter::Response {
            status: http::StatusCode::OK,
            headers: HeaderMap::new(),
        };
        let (action, _) = run_response_filters(&pipeline, &mut ctx, &mut response).await.unwrap();
        assert!(matches!(action.unwrap(), FilterAction::Continue));
        assert_eq!(ctx.response_body_mode, BodyMode::StreamBuffer { max_bytes: Some(7) });
    }

    #[tokio::test]
    async fn selected_upstream_phase_reject_becomes_local_response() {
        let pipeline = participant_pipeline("selected_upstream_reject_413", || {
            Box::new(SelectedUpstreamReject413Filter)
        });
        let mut ctx = make_ctx();
        ctx.request_body_mode = pipeline.request_body_mode_for(&make_request());
        ctx.cluster = Some(Arc::from("backend"));
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"body")]));
        ctx.upstream = Some(make_test_upstream());

        let result = run_pipeline(&pipeline, make_request(), &mut ctx).await.unwrap();

        assert!(
            matches!(result.action, FilterAction::Reject(_)),
            "a selected-upstream reject becomes a Reject action (local response, no transport)"
        );
        assert_eq!(
            ctx.cluster.as_deref(),
            Some("backend"),
            "the selected cluster is retained so the response phase can release the retry lease"
        );
        assert!(
            ctx.adapted_request_body.is_none(),
            "a rejected request stores no adapted body"
        );
    }

    #[tokio::test]
    async fn selected_upstream_phase_error_propagates() {
        let pipeline = participant_pipeline("selected_upstream_error", || Box::new(SelectedUpstreamErrorFilter));
        let mut ctx = make_ctx();
        ctx.request_body_mode = pipeline.request_body_mode_for(&make_request());
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"body")]));
        ctx.upstream = Some(make_test_upstream());

        let result = run_pipeline(&pipeline, make_request(), &mut ctx).await;

        assert!(
            result.is_err(),
            "an Err from the selected-upstream body hook propagates out of run_pipeline"
        );
        assert!(
            ctx.adapted_request_body.is_none(),
            "a failed selected-upstream phase stores no adapted body"
        );
    }

    #[tokio::test]
    async fn selected_upstream_phase_skipped_without_upstream() {
        let pipeline = participant_pipeline("selected_upstream_uppercase", || {
            Box::new(SelectedUpstreamUppercaseFilter)
        });
        let mut ctx = make_ctx();
        ctx.request_body_mode = pipeline.request_body_mode_for(&make_request());
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"original")]));
        // No upstream selected -> phase must not run.

        let result = run_pipeline(&pipeline, make_request(), &mut ctx).await.unwrap();

        assert!(matches!(result.action, FilterAction::Continue));
        assert!(
            ctx.adapted_request_body.is_none(),
            "phase is gated on a selected upstream"
        );
    }

    /// Leave the listener without its extensions at request writeback,
    /// as a streamed iterative-router response does while it holds the loan.
    struct LoanExtensions;

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for LoanExtensions {
        fn name(&self) -> &'static str {
            "loan_extensions"
        }

        async fn on_request(
            &self,
            ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            let loan = std::mem::take(&mut ctx.extensions);
            assert!(loan.get::<praxis_filter::ClusterNotContacted>().is_some());
            Ok(FilterAction::TerminalResponse(Box::new(
                praxis_filter::TerminalResponse::new(403),
            )))
        }
    }

    // -------------------------------------------------------------------------
    // Cancelled Phases and the Admission Lease
    // -------------------------------------------------------------------------

    /// A filter whose request hook never finishes, standing in for one
    /// awaiting a slow dependency when the client goes away.
    struct StallingRequestFilter;

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for StallingRequestFilter {
        fn name(&self) -> &'static str {
            "stalling_request"
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            std::future::pending::<()>().await;
            Ok(FilterAction::Continue)
        }
    }

    /// A filter whose response hook never finishes.
    struct StallingResponseFilter;

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for StallingResponseFilter {
        fn name(&self) -> &'static str {
            "stalling_response"
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        async fn on_response(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            std::future::pending::<()>().await;
            Ok(FilterAction::Continue)
        }
    }

    /// A `load_balancer` capped at one connection, paired with a stalling
    /// filter.
    ///
    /// `stall_first` puts the stall ahead of the load balancer, which is what
    /// makes it run *after* the load balancer on the way out, since the
    /// response phase unwinds in reverse.
    fn capped_lb_with_stall(
        stall: &'static str,
        make: fn() -> Box<dyn praxis_filter::HttpFilter>,
        stall_first: bool,
    ) -> FilterPipeline {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(stall, praxis_filter::FilterFactory::Http(Arc::new(move |_| Ok(make()))))
            .unwrap();
        let entry = |filter_type: String, config: serde_yaml::Value| praxis_filter::FilterEntry {
            branch_chains: None,
            filter_type,
            config,
            conditions: vec![],
            name: None,
            response_conditions: vec![],
            failure_mode: FailureMode::default(),
        };
        let lb = entry(
            "load_balancer".into(),
            serde_yaml::from_str(
                "clusters:\n  - name: web\n    endpoints: [\"127.0.0.1:8080\"]\n    max_connections: 1\n",
            )
            .unwrap(),
        );
        let stalling = entry(stall.into(), serde_yaml::from_str("{}").unwrap());
        let mut entries = if stall_first {
            vec![stalling, lb]
        } else {
            vec![lb, stalling]
        };
        FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    /// A context routed to the capped cluster.
    fn ctx_for_web() -> PingoraRequestCtx {
        let mut ctx = make_ctx();
        ctx.cluster = Some(Arc::from("web"));
        ctx
    }

    /// Exercise the streaming request-body context writeback without changing the body.
    struct AdmissionBodyObserver;

    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for AdmissionBodyObserver {
        fn name(&self) -> &'static str {
            "admission_body_observer"
        }

        async fn on_request(
            &self,
            _ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn request_body_access(&self) -> praxis_filter::BodyAccess {
            praxis_filter::BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional)
        }
    }

    /// Prefer the first endpoint on equal load so counter leaks and double releases affect selection.
    fn admission_cleanup_pipeline() -> FilterPipeline {
        let mut entries = serde_yaml::from_str::<Vec<praxis_filter::FilterEntry>>(
            r#"
- filter: load_balancer
  response_conditions:
    - when:
        status: [201]
  clusters:
    - name: web
      max_connections: 3
      load_balancer_strategy: least_connections
      endpoints:
        - { address: "127.0.0.1:8080", weight: 2 }
        - { address: "127.0.0.1:8081", weight: 1 }
      retry_policy:
        max_retries: 1
        retriable_conditions: [status_5xx]
        backoff: { base_interval_ms: 1, max_interval_ms: 1 }
- filter: admission_body_observer
"#,
        )
        .unwrap();
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "admission_body_observer",
                praxis_filter::FilterFactory::Http(Arc::new(|_| Ok(Box::new(AdmissionBodyObserver)))),
            )
            .unwrap();
        FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    /// An active attempt whose request-body hook restored a copy of the selected upstream.
    async fn body_filtered_attempt(pipeline: &FilterPipeline) -> PingoraRequestCtx {
        let mut ctx = ctx_for_web();
        drop(run_pipeline(pipeline, make_request(), &mut ctx).await.unwrap());
        ctx.request_is_idempotent = true;
        let _target = super::super::super::upstream_peer::prepare_attempt(&mut ctx)
            .await
            .unwrap();
        let mut body = Some(Bytes::from_static(b"body"));
        assert!(
            super::super::super::request_body_filter::run_request_body(pipeline, &mut body, true, &mut ctx)
                .await
                .is_ok()
        );
        assert_eq!(ctx.upstream.as_ref().unwrap().address.as_ref(), "127.0.0.1:8080");
        assert_eq!(
            ctx.upstream_for_retry.as_ref().unwrap().address,
            ctx.upstream.as_ref().unwrap().address
        );
        ctx
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "keeps the fallback and repeated-cleanup scenario together"
    )]
    async fn fallback_cleanup_returns_the_selected_endpoint_once() {
        for contacted in [false, true] {
            let pipeline = admission_cleanup_pipeline();
            let mut first = ctx_for_web();
            drop(run_pipeline(&pipeline, make_request(), &mut first).await.unwrap());
            assert_eq!(first.upstream.as_ref().unwrap().address.as_ref(), "127.0.0.1:8080");
            if contacted {
                first.upstream_for_retry = first.upstream.take();
            }
            let lease = Arc::clone(first.cluster_admission.as_ref().unwrap());
            release_retry_state(&mut first);
            assert!(lease.is_released());

            let mut second = ctx_for_web();
            drop(run_pipeline(&pipeline, make_request(), &mut second).await.unwrap());
            assert_eq!(
                second.upstream.as_ref().unwrap().address.as_ref(),
                "127.0.0.1:8080",
                "fallback must return the first endpoint's counter before response hooks run"
            );
            super::super::super::logging_util::logging_cleanup(&pipeline, &mut first).await;
            release_retry_state(&mut first);

            let mut third = ctx_for_web();
            drop(run_pipeline(&pipeline, make_request(), &mut third).await.unwrap());
            assert_eq!(
                third.upstream.as_ref().unwrap().address.as_ref(),
                "127.0.0.1:8081",
                "repeated cleanup must leave the second request's endpoint counter alone"
            );
            assert_eq!(lease.state().active_requests.load(AtomicOrdering::Relaxed), 2);
            release_retry_state(&mut second);
            release_retry_state(&mut third);
        }
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "follows admission and both endpoint counters across a retry"
    )]
    async fn final_header_cleanup_waits_for_the_retry_decision() {
        let pipeline = admission_cleanup_pipeline();
        let mut ctx = Box::pin(body_filtered_attempt(&pipeline)).await;
        let lease = Arc::clone(ctx.cluster_admission.as_ref().unwrap());
        let mut retryable = pingora_http::ResponseHeader::build(503, None).unwrap();
        let error = super::super::super::response_filter::execute(&pipeline, &mut retryable, &mut ctx)
            .await
            .expect_err("the 503 should be retried before final-header cleanup");
        assert!(error.retry());
        assert!(!lease.is_released(), "admission must span all retry attempts");
        assert_eq!(lease.state().active_requests.load(AtomicOrdering::Relaxed), 1);

        let _target = super::super::super::upstream_peer::prepare_attempt(&mut ctx)
            .await
            .unwrap();
        let mut final_response = pingora_http::ResponseHeader::build(200, None).unwrap();
        super::super::super::response_filter::execute(&pipeline, &mut final_response, &mut ctx)
            .await
            .unwrap();
        assert!(lease.is_released(), "the accepted final response must return admission");
        assert_eq!(lease.state().active_requests.load(AtomicOrdering::Relaxed), 0);
        let mut next = ctx_for_web();
        drop(run_pipeline(&pipeline, make_request(), &mut next).await.unwrap());
        assert_eq!(next.upstream.as_ref().unwrap().address.as_ref(), "127.0.0.1:8080");
        let mut other = ctx_for_web();
        drop(run_pipeline(&pipeline, make_request(), &mut other).await.unwrap());
        assert_eq!(
            other.upstream.as_ref().unwrap().address.as_ref(),
            "127.0.0.1:8081",
            "final cleanup must return the reselected endpoint, not the original attempt"
        );
        release_retry_state(&mut next);
        release_retry_state(&mut other);
    }

    #[tokio::test]
    async fn fallback_cleanup_during_retry_backoff_keeps_another_requests_endpoint() {
        let pipeline = admission_cleanup_pipeline();
        let mut abandoned = Box::pin(body_filtered_attempt(&pipeline)).await;
        let lease = Arc::clone(abandoned.cluster_admission.as_ref().unwrap());
        assert!(super::super::super::retry_util::response_status_retry(
            &mut abandoned,
            503
        ));
        assert!(
            abandoned.upstream_for_retry.is_none(),
            "the failed attempt is already released"
        );

        let mut active = ctx_for_web();
        drop(run_pipeline(&pipeline, make_request(), &mut active).await.unwrap());
        assert_eq!(active.upstream.as_ref().unwrap().address.as_ref(), "127.0.0.1:8080");
        release_retry_state(&mut abandoned);
        super::super::super::logging_util::logging_cleanup(&pipeline, &mut abandoned).await;
        assert!(lease.is_released());
        assert_eq!(lease.state().active_requests.load(AtomicOrdering::Relaxed), 1);

        let mut next = ctx_for_web();
        drop(run_pipeline(&pipeline, make_request(), &mut next).await.unwrap());
        assert_eq!(
            next.upstream.as_ref().unwrap().address.as_ref(),
            "127.0.0.1:8081",
            "cancellation before reselection must not release the old endpoint a second time"
        );
        release_retry_state(&mut active);
        release_retry_state(&mut next);
    }

    /// A context as the response phase finds it: request answered by the
    /// upstream the load balancer picked, holding `lease`.
    fn answered_ctx(lease: Arc<praxis_core::retry::AdmissionLease>) -> PingoraRequestCtx {
        let mut ctx = ctx_for_web();
        ctx.request_snapshot = Some(make_request());
        ctx.upstream = Some(make_test_upstream());
        ctx.cluster_admission = Some(lease);
        let _old = ctx.filter_metadata.insert("lb.selected".to_owned(), "true".to_owned());
        ctx
    }

    /// Covers the cluster admission slot only. The per-endpoint in-flight
    /// count `strategy.select` takes in the same `on_request` is not owned by
    /// the lease, and a cancelled phase still strands it; that is a separate
    /// pre-existing leak, reachable with `least_connections` and no
    /// `max_connections` set at all.
    #[tokio::test]
    async fn a_cancelled_request_phase_returns_the_admission_slot() {
        let pipeline = capped_lb_with_stall("stalling_request", || Box::new(StallingRequestFilter), false);

        // The client goes away while the filter after the load balancer is
        // still awaiting, so the phase never reaches its writeback.
        let mut abandoned = ctx_for_web();
        let ran = tokio::time::timeout(
            Duration::from_millis(50),
            run_pipeline(&pipeline, make_request(), &mut abandoned),
        )
        .await;
        assert!(ran.is_err(), "the stalling filter keeps the request phase pending");
        release_retry_state(&mut abandoned);

        // The cap is one, so the next request proves whether the slot came back.
        let mut next = ctx_for_web();
        let ran = tokio::time::timeout(
            Duration::from_millis(50),
            run_pipeline(&pipeline, make_request(), &mut next),
        )
        .await;
        assert!(
            ran.is_err(),
            "the abandoned request's slot must come back, letting the next request through to the stall"
        );
    }

    #[tokio::test]
    async fn a_cancelled_response_phase_keeps_another_requests_slot() {
        use praxis_core::retry::{AdmissionLease, ClusterRetryState};

        let pipeline = capped_lb_with_stall("stalling_response", || Box::new(StallingResponseFilter), true);
        let state = Arc::new(ClusterRetryState::new(None).with_max_concurrent(Some(2)));
        let lease = AdmissionLease::claim(&state).expect("the first request is admitted");
        let other = AdmissionLease::claim(&state).expect("a second request is admitted");

        // The first request's response phase releases its slot and is then
        // cancelled before its state is written back.
        let mut ctx = answered_ctx(lease);
        let mut response = praxis_filter::Response {
            status: http::StatusCode::OK,
            headers: HeaderMap::new(),
        };
        let ran = tokio::time::timeout(
            Duration::from_millis(50),
            run_response_filters(&pipeline, &mut ctx, &mut response),
        )
        .await;
        assert!(ran.is_err(), "the stalling filter keeps the response phase pending");
        assert_eq!(
            state.active_requests.load(AtomicOrdering::Relaxed),
            1,
            "the load balancer released the first request's slot"
        );

        // Completion runs anyway, and must not take the slot the other
        // request is still holding.
        release_retry_state(&mut ctx);

        assert_eq!(
            state.active_requests.load(AtomicOrdering::Relaxed),
            1,
            "the second request must keep its slot"
        );
        assert!(!other.is_released(), "and its lease is untouched");
    }
}
