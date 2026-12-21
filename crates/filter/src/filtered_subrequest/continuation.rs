// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Owned response-lifecycle continuation for a filtered sub-request.
//!
//! [`FilteredSubrequestContinuation`] holds all state needed to run
//! response-body filters after the executor's `execute()` returns: the
//! step pipeline, request and response snapshots, filter extensions,
//! filter state, metadata, and a completion guard. The continuation owns
//! an `Arc<FilterPipeline>` so the pipeline outlives the executor's caller.

use std::{
    any::Any,
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use bytes::Bytes;

use super::{
    context::{CalloutCompletion, CompletionContext},
    restore_parent_upstream_scope,
};
use crate::{
    FilterPipeline, StreamTermination,
    context::{PendingStreamChunks, StreamDeadlineCap, StreamReadTimeoutCap},
    extensions::RequestExtensions,
    results::{FilterResultSet, RetainedFilterResults},
};

/// Generic state made available after a sub-request's completion hook has run.
///
/// The executor extracts only the executor-owned mechanisms
/// (`RetainedFilterResults`, `PendingStreamChunks`, `StreamTermination`) into
/// typed fields. Any caller-injected extension types remain inside
/// [`extensions`](Self::extensions) for the caller to recover.
pub(crate) struct SubrequestCompletion {
    /// Request extensions after completion, still holding caller-owned types.
    pub(crate) extensions: RequestExtensions,
    /// Results retained across all sub-request phases.
    #[cfg_attr(
        not(feature = "iterative-request-router"),
        expect(dead_code, reason = "read only by the iterative_request_router continuation path")
    )]
    pub(crate) filter_results: HashMap<&'static str, FilterResultSet>,
    /// Bounded locally emitted chunks.
    pub(crate) pending_chunks: VecDeque<Bytes>,
    /// Typed abnormal source termination, when present.
    pub(crate) termination: Option<StreamTermination>,
}

/// State continuation for streaming a sub-request's response body.
///
/// Owns the step pipeline, request/response snapshots, and all per-filter
/// state needed to run response-body filters after `execute()` returns. The
/// `Arc<FilterPipeline>` outlives the executor's caller, enabling body hooks
/// to run while the caller's request-phase hook has already completed.
pub(crate) struct FilteredSubrequestContinuation {
    /// Arc-wrapped step pipeline for executing response-body filters.
    pub(super) pipeline: Arc<FilterPipeline>,
    /// Snapshot of the request for filter context reconstruction.
    pub(super) request_snapshot: crate::Request,
    /// Request body mode selected once for the retained pipeline and snapshot.
    pub(super) request_body_mode: crate::body::BodyMode,
    /// Snapshot of the response headers for filter context reconstruction.
    pub(super) response_snapshot: crate::Response,
    /// Request extensions that persist across body chunks.
    pub(super) extensions: RequestExtensions,
    /// Per-filter state that persists across body chunks.
    pub(super) filter_state: HashMap<usize, Box<dyn Any + Send + Sync>>,
    /// Filter results that persist across body chunks.
    pub(super) filter_results: HashMap<&'static str, FilterResultSet>,
    /// Filter metadata that persists across body chunks.
    pub(super) filter_metadata: crate::FilterMetadata,
    /// Structured metadata that persists across body chunks.
    pub(super) structured_metadata: HashMap<String, serde_json::Value>,
    /// Tracks which filters executed during request phase.
    pub(super) executed_filter_indices: Vec<bool>,
    /// Tracks which branch filters executed during request phase.
    pub(super) executed_branch_filters: Vec<bool>,
    /// Tracks which filters completed their body hooks.
    pub(super) body_done_indices: Vec<bool>,
    /// Accumulated response body bytes seen so far.
    pub(super) response_body_bytes: u64,
    /// Response body mode from pipeline capabilities.
    pub(super) response_body_mode: crate::body::BodyMode,
    /// Whether the completion lifecycle has run.
    pub(super) completed: bool,
    /// Terminal request-completion dispatch pending for this callout.
    pub(super) completion: Option<CalloutCompletion>,
    /// Original downstream client address for body filter context.
    pub(super) client_addr: Option<std::net::IpAddr>,
    /// Original downstream client address and port.
    pub(super) client_socket_addr: Option<std::net::SocketAddr>,
    /// Local address and port the original downstream connection arrived on.
    pub(super) local_socket_addr: Option<std::net::SocketAddr>,
    /// Whether the original downstream connection uses TLS.
    pub(super) downstream_tls: bool,
    /// Start time of the containing client request.
    pub(super) request_start: std::time::Instant,
    /// Absolute deadline shared by header and body processing for this step.
    pub(super) step_deadline: std::time::Instant,
    /// Verified downstream mTLS identity.
    pub(super) peer_identity: Option<Arc<praxis_tls::TlsPeerIdentity>>,
    /// Child depth while response-body and completion hooks run.
    #[cfg(feature = "chain-binding")]
    pub(super) outbound_depth: u8,
    /// Passive observation pending upstream EOF or stream failure.
    #[cfg(feature = "chain-binding")]
    pub(super) stream_health: Option<super::attempt::PassiveObservation>,
    /// Endpoint held for a cluster-staged callout, released when the
    /// continuation (and so a streaming body) is finished or dropped.
    #[cfg(feature = "chain-binding")]
    pub(super) lease: Option<crate::cluster_ref::ClusterLease>,
}

impl FilteredSubrequestContinuation {
    /// Capture all owned step context after response headers have run.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "capture owns the complete response continuation boundary in one initializer"
    )]
    pub(super) fn capture(
        pipeline: Arc<FilterPipeline>,
        request_snapshot: crate::Request,
        response_snapshot: crate::Response,
        ctx: &mut crate::filter::HttpFilterContext<'_>,
        completed: bool,
        step_deadline: std::time::Instant,
    ) -> Self {
        let request_body_mode = pipeline.request_body_mode_for(&request_snapshot);
        Self {
            pipeline,
            request_snapshot,
            request_body_mode,
            response_snapshot,
            #[cfg(feature = "chain-binding")]
            outbound_depth: ctx.extensions.outbound.depth,
            extensions: std::mem::take(&mut ctx.extensions),
            filter_state: std::mem::take(&mut ctx.filter_state),
            filter_results: std::mem::take(&mut ctx.filter_results),
            filter_metadata: std::mem::take(&mut ctx.filter_metadata),
            structured_metadata: std::mem::take(&mut ctx.structured_metadata),
            executed_filter_indices: std::mem::take(&mut ctx.executed_filter_indices),
            executed_branch_filters: std::mem::take(&mut ctx.executed_branch_filters),
            body_done_indices: std::mem::take(&mut ctx.body_done_indices),
            response_body_bytes: ctx.response_body_bytes,
            response_body_mode: ctx.response_body_mode,
            completed,
            completion: None,
            client_addr: ctx.client_addr,
            client_socket_addr: ctx.client_socket_addr,
            local_socket_addr: ctx.local_socket_addr,
            downstream_tls: ctx.downstream_tls,
            request_start: ctx.request_start,
            step_deadline,
            peer_identity: ctx.peer_identity.clone(),
            #[cfg(feature = "chain-binding")]
            stream_health: None,
            #[cfg(feature = "chain-binding")]
            lease: None,
        }
    }

    /// Run a synchronous response phase with the retained child context.
    ///
    /// Keep the response snapshot separate from the context so callbacks can
    /// use response evidence without exposing headers to completion observers.
    #[cfg(test)]
    pub(super) fn with_response_context<T>(
        &mut self,
        run: impl FnOnce(&FilterPipeline, &mut crate::HttpFilterContext<'_>, &crate::Response) -> T,
    ) -> T {
        self.with_retained_context(None, run)
    }

    /// Lend the retained child context, with the pipeline and response
    /// snapshot beside it, until the loan drops.
    ///
    /// The loan may be held across an `.await`: dropping it on return,
    /// unwind, or cancellation returns every field to the continuation.
    pub(super) fn lend_response_context(&mut self) -> RetainedLoan<'_> {
        self.lend_retained_context(None)
    }

    /// Run `run` with the retained context and optional completion resources.
    fn with_retained_context<T>(
        &mut self,
        completion: Option<&CompletionContext>,
        run: impl FnOnce(&FilterPipeline, &mut crate::HttpFilterContext<'_>, &crate::Response) -> T,
    ) -> T {
        let mut loan = self.lend_retained_context(completion);
        run(loan.pipeline, &mut loan.context, loan.response)
    }

    /// Rebuild the context with optional resources retained for completion.
    #[expect(
        clippy::too_many_lines,
        reason = "the response context borrows snapshots and moves the retained state in and out"
    )]
    fn lend_retained_context<'a>(&'a mut self, completion: Option<&'a CompletionContext>) -> RetainedLoan<'a> {
        #[cfg(feature = "chain-binding")]
        let caller_scope = self.extensions.outbound.enter(self.outbound_depth);
        let context = crate::filter::HttpFilterContext {
            grpc_completion: None,
            buffered_request_body: None,
            body_done_indices: std::mem::take(&mut self.body_done_indices),
            branch_iterations: HashMap::new(),
            client_addr: self.client_addr,
            client_socket_addr: self.client_socket_addr,
            local_socket_addr: self.local_socket_addr,
            cluster: completion.and_then(|snapshot| snapshot.cluster.clone()),
            current_filter_id: None,
            downstream_tls: self.downstream_tls,
            extensions: std::mem::take(&mut self.extensions),
            executed_branch_filters: std::mem::take(&mut self.executed_branch_filters),
            executed_filter_indices: std::mem::take(&mut self.executed_filter_indices),
            extra_request_headers: Vec::new(),
            filter_metadata: std::mem::take(&mut self.filter_metadata),
            filter_results: std::mem::take(&mut self.filter_results),
            filter_state: std::mem::take(&mut self.filter_state),
            health_registry: self.pipeline.health_registry(),
            id_generator: self.pipeline.id_generator(),
            kv_stores: self.pipeline.kv_stores(),
            metrics_route: None,
            peer_identity: self.peer_identity.clone(),
            prior_pre_read_mutations: Vec::new(),
            pre_read_mutations: Vec::new(),
            request: &self.request_snapshot,
            request_body_bytes: completion.map_or(0, |snapshot| snapshot.request_body_bytes),
            request_body_mode: self.request_body_mode,
            request_headers_to_remove: Vec::new(),
            request_headers_to_set: Vec::new(),
            request_header_mutations: Vec::new(),
            request_start: self.request_start,
            response_body_bytes: self.response_body_bytes,
            response_delivery_complete: None,
            response_body_mode: self.response_body_mode,
            response_header: None,
            upstream_head_ended_stream: false,
            response_headers_modified: false,
            upstream_reached: completion.is_some_and(|snapshot| snapshot.upstream_reached),
            rewritten_path: None,
            selected_endpoint_index: completion.and_then(|snapshot| snapshot.selected_endpoint_index),
            attempted_endpoints: Vec::new(),
            retry_policy: None,
            route_retry_policy: None,
            hedge_policy: None,
            cluster_admission: None,
            endpoint_lease: None,
            endpoint_reselector: None,
            pinned_endpoint_address: None,
            session_stores: self.pipeline.session_stores(),
            structured_metadata: std::mem::take(&mut self.structured_metadata),
            subrequest_client: completion
                .and_then(|snapshot| snapshot.client.as_ref())
                .or_else(|| self.pipeline.subrequest_client()),
            job_handle: self.pipeline.job_handle(),
            subrequest_response_mode: completion.map_or(crate::SubRequestResponseMode::Streaming, |snapshot| {
                snapshot.response_mode
            }),
            time_source: self.pipeline.time_source(),
            upstream: completion.and_then(|snapshot| snapshot.upstream.clone()),
        };

        RetainedLoan {
            pipeline: &self.pipeline,
            response: &self.response_snapshot,
            context,
            #[cfg(feature = "chain-binding")]
            caller_scope,
            body_done_indices: &mut self.body_done_indices,
            executed_branch_filters: &mut self.executed_branch_filters,
            executed_filter_indices: &mut self.executed_filter_indices,
            extensions: &mut self.extensions,
            filter_metadata: &mut self.filter_metadata,
            filter_results: &mut self.filter_results,
            filter_state: &mut self.filter_state,
            response_body_bytes: &mut self.response_body_bytes,
            structured_metadata: &mut self.structured_metadata,
        }
    }

    /// Settle the logical callout while the continuation still owns its state.
    pub(super) fn finish_request_completion(&mut self) {
        if let Some(mut completion) = self.completion.take() {
            let context = completion.context.take();
            self.with_retained_context(context.as_ref(), |pipeline, ctx, _| {
                completion.emit_from_continuation(pipeline, ctx);
            });
            self.filter_state.clear();
        }
    }

    /// Recover caller-owned extensions, dropping executor-owned mechanisms.
    ///
    /// Restores the parent's upstream scope, then removes the executor's own
    /// transient extension types (`RetainedFilterResults`,
    /// `PendingStreamChunks`, `StreamTermination`, `StreamReadTimeoutCap`,
    /// `StreamDeadlineCap`). Caller-injected extension types remain for the
    /// caller to strip before returning them to the
    /// parent request context.
    pub(crate) fn into_parent_extensions(mut self) -> RequestExtensions {
        self.finish_request_completion();
        restore_parent_upstream_scope(&mut self.extensions);
        self.extensions.remove::<PendingStreamChunks>();
        self.extensions.remove::<RetainedFilterResults>();
        self.extensions.remove::<StreamTermination>();
        self.extensions.remove::<super::StreamBodySuppressed>();
        self.extensions.remove::<StreamReadTimeoutCap>();
        self.extensions.remove::<StreamDeadlineCap>();
        std::mem::take(&mut self.extensions)
    }

    /// Consume the completed continuation into generic completion state.
    ///
    /// Restores the parent's upstream scope, then lifts executor-owned
    /// mechanisms into typed fields; caller-injected extension types remain
    /// inside [`SubrequestCompletion::extensions`].
    pub(crate) fn into_completion(mut self) -> SubrequestCompletion {
        self.finish_request_completion();
        restore_parent_upstream_scope(&mut self.extensions);
        let pending_chunks = self
            .extensions
            .remove::<PendingStreamChunks>()
            .map_or_else(VecDeque::new, PendingStreamChunks::into_chunks);
        let termination = self.extensions.remove::<StreamTermination>();
        self.extensions.remove::<super::StreamBodySuppressed>();
        self.extensions.remove::<StreamReadTimeoutCap>();
        self.extensions.remove::<StreamDeadlineCap>();
        let mut filter_results = self.extensions.remove::<RetainedFilterResults>().unwrap_or_default().0;
        filter_results.extend(std::mem::take(&mut self.filter_results));
        SubrequestCompletion {
            extensions: std::mem::take(&mut self.extensions),
            filter_results,
            pending_chunks,
            termination,
        }
    }

    /// Capture emitted charges before restoring the parent's bandwidth scope.
    /// Their caller owns the deadline for output retained beyond this exchange.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn take_pending_output(&mut self, deadline: std::time::Instant) -> VecDeque<super::CompletionOutput> {
        self.extensions
            .remove::<PendingStreamChunks>()
            .map_or_else(VecDeque::new, PendingStreamChunks::into_chunks)
            .into_iter()
            .map(|body| super::CompletionOutput::generated(body, &self.extensions, deadline))
            .collect()
    }

    /// Borrow the retained request extensions.
    ///
    /// The caller reads its own injected extension types (for example an
    /// iteration-state marker) without consuming the continuation.
    #[cfg_attr(
        not(feature = "iterative-request-router"),
        expect(dead_code, reason = "used only by the iterative_request_router filter")
    )]
    pub(crate) fn extensions(&self) -> &RequestExtensions {
        &self.extensions
    }
}

impl Drop for FilteredSubrequestContinuation {
    fn drop(&mut self) {
        self.finish_request_completion();
    }
}

/// Retained continuation state lent to one rebuilt filter context.
///
/// The context borrows the continuation's request snapshot, so the
/// retained fields are borrowed one by one beside it. `Drop` is the only
/// write-back: a callback that unwinds or a cancelled body hook still
/// returns every field to the continuation, so the completion that
/// `Drop for FilteredSubrequestContinuation` runs sees it.
pub(super) struct RetainedLoan<'a> {
    /// The step pipeline whose hooks run against `context`.
    pub(super) pipeline: &'a FilterPipeline,
    /// The response snapshot, kept out of `context` for completion observers.
    pub(super) response: &'a crate::Response,
    /// The rebuilt context holding the retained state while hooks run.
    pub(super) context: crate::HttpFilterContext<'a>,
    /// The caller's outbound scope, reinstated before `extensions` return.
    #[cfg(feature = "chain-binding")]
    caller_scope: crate::extensions::OutboundScope,
    /// Home of the filters whose body hooks are done.
    body_done_indices: &'a mut Vec<bool>,
    /// Home of the branch filters that ran during the request phase.
    executed_branch_filters: &'a mut Vec<bool>,
    /// Home of the filters that ran during the request phase.
    executed_filter_indices: &'a mut Vec<bool>,
    /// Home of the request extensions.
    extensions: &'a mut RequestExtensions,
    /// Home of the filter metadata.
    filter_metadata: &'a mut crate::FilterMetadata,
    /// Home of the filter results.
    filter_results: &'a mut HashMap<&'static str, FilterResultSet>,
    /// Home of the per-filter state.
    filter_state: &'a mut HashMap<usize, Box<dyn Any + Send + Sync>>,
    /// Home of the response body byte count.
    response_body_bytes: &'a mut u64,
    /// Home of the structured metadata.
    structured_metadata: &'a mut HashMap<String, serde_json::Value>,
}

impl Drop for RetainedLoan<'_> {
    fn drop(&mut self) {
        let context = &mut self.context;
        #[cfg(feature = "chain-binding")]
        {
            context.extensions.outbound = std::mem::take(&mut self.caller_scope);
        }
        *self.body_done_indices = std::mem::take(&mut context.body_done_indices);
        *self.executed_branch_filters = std::mem::take(&mut context.executed_branch_filters);
        *self.executed_filter_indices = std::mem::take(&mut context.executed_filter_indices);
        *self.extensions = std::mem::take(&mut context.extensions);
        *self.filter_metadata = std::mem::take(&mut context.filter_metadata);
        *self.filter_results = std::mem::take(&mut context.filter_results);
        *self.filter_state = std::mem::take(&mut context.filter_state);
        *self.response_body_bytes = context.response_body_bytes;
        *self.structured_metadata = std::mem::take(&mut context.structured_metadata);
    }
}
