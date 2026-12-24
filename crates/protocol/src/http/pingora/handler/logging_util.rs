// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Terminal filter observers and response filter cleanup.
//!
//! Finish response filters skipped by an early failure and notify
//! observers with the final delivery outcome.

use praxis_filter::FilterPipeline;

use crate::http::pingora::context::PingoraRequestCtx;

/// Notify completion observers and dispatch deferred records on interrupted delivery.
pub(in crate::http) fn emit_completion_observers(pipeline: &FilterPipeline, status: u16, ctx: &mut PingoraRequestCtx) {
    let deferred =
        !ctx.response_delivery_complete && !ctx.connection_upgraded && pipeline.has_deferred_record_producer();
    let pending_bodyless = FilterPipeline::has_pending_bodyless_access_log(&ctx.extensions);
    if !pipeline.has_request_completion_observer() && !deferred && !pending_bodyless {
        return;
    }
    if let Some(mut filter_ctx) = ctx.filter_context_for(pipeline, None) {
        pipeline.emit_request_completion(&mut filter_ctx, status);
        pipeline.finish_bodyless_access_logs(&mut filter_ctx, status);
        if deferred {
            pipeline.emit_deferred_records(&mut filter_ctx, status);
        }
    }
}

/// Log an accepted handshake when the HTTP response ends, before tunnel traffic.
#[cfg(feature = "pingora")]
pub(super) fn log_accepted_upgrade(pipeline: &FilterPipeline, ctx: &mut PingoraRequestCtx) {
    if !FilterPipeline::has_pending_bodyless_access_log(&ctx.extensions) {
        return;
    }
    if let Some(mut filter_ctx) = ctx.filter_context_for(pipeline, None) {
        pipeline.finish_bodyless_access_logs(&mut filter_ctx, 101);
        let output = super::body_util::BodyFilterOutput::take_from(&mut filter_ctx);
        let mutations = filter_ctx.pre_read_mutations;
        let metadata = filter_ctx.structured_metadata;
        let results = filter_ctx.filter_results;
        let path = filter_ctx.rewritten_path;
        output.write_back(ctx);
        ctx.pre_read_mutations = mutations;
        ctx.structured_metadata = metadata;
        ctx.filter_results = results;
        ctx.rewritten_path = path;
    }
}

/// Run response filters during the logging phase if the
/// response phase never executed (upstream error, filter
/// rejection, etc.).
pub(in crate::http) async fn logging_cleanup(pipeline: &FilterPipeline, ctx: &mut PingoraRequestCtx) {
    if !ctx.response_phase_done
        && let Some(mut filter_ctx) = ctx.filter_context_for(pipeline, None)
    {
        let _result = pipeline.execute_http_response(&mut filter_ctx).await;
        let extensions = filter_ctx.extensions;
        let metadata = filter_ctx.filter_metadata;
        let state = filter_ctx.filter_state;
        let branch_idx = filter_ctx.executed_branch_filters;
        let exec_idx = filter_ctx.executed_filter_indices;
        let body_idx = filter_ctx.body_done_indices;
        // The context macro takes cluster/upstream out of ctx; restore them
        // so deferred records can attribute the
        // failure to the routed cluster and selected endpoint.
        let cluster = filter_ctx.cluster;
        let upstream = filter_ctx.upstream;
        ctx.extensions = extensions;
        ctx.filter_metadata = metadata;
        ctx.filter_state = state;
        ctx.cached_executed_branch_filters = branch_idx;
        ctx.cached_executed_filter_indices = exec_idx;
        ctx.cached_body_done_indices = body_idx;
        ctx.cluster = cluster;
        ctx.upstream = upstream;
    }
}
