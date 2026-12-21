// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! HTTP pipeline execution: request, response, and body filter phases.
//!
//! Implements the three async execution loops on [`FilterPipeline`]:
//! request filters run forward with branch evaluation and index
//! tracking, response filters run in reverse over the subset that
//! executed during the request phase, and body filters stream chunks
//! through filters that declared non-`None` [`BodyAccess`].
//!
//! Delegates per-filter dispatch and metrics to [`http_utils`].
//!
//! [`FilterPipeline`]: super::FilterPipeline
//! [`BodyAccess`]: crate::body::BodyAccess
//! [`http_utils`]: super::http_utils

use std::{
    collections::{BTreeSet, HashMap},
    pin::Pin,
    sync::Arc,
};

use bytes::Bytes;
use tracing::{debug, trace, warn};

use super::{
    FilterPipeline,
    branch::{BranchOutcome, ResolvedBranch, branch_filter_executed},
    filter::PipelineFilter,
    http_utils::{
        BodyFilterOutcome, HeaderFilterOutcome, accumulate_body_bytes, as_request_body_filter, as_response_body_filter,
        released_or_continue, run_request_body_filter, run_request_filter, run_request_head_filter,
        run_response_body_filter, run_response_filter, run_selected_upstream_request_body_filter,
        skip_by_response_conditions,
    },
    pre_read_headers::{PreReadHeaderMode, PreReadHeaderPass, PreReadHeaders, PreReadRequestHeaders},
};
use crate::{
    FilterError, FilterResultSet,
    actions::{FilterAction, Rejection, SelectedUpstreamBodyOutcome},
    any_filter::AnyFilter,
    condition::should_execute_bound_selected,
    context::{EffectiveHeaders, HttpFilterContext},
    trace_context::{TraceContext, ensure_trace_context},
};
#[cfg(feature = "bound-upstream-request-body")]
use crate::{actions::BoundUpstreamBodyOutcome, condition::SelectedUpstream, extensions::BoundRequestBodyRewrite};

// -----------------------------------------------------------------------------
// FilterPipeline HTTP
// -----------------------------------------------------------------------------

/// A body denial deferred to preserve earlier request filters' precedence.
struct HeldRejection {
    /// Pipeline index of the rejecting filter.
    index: usize,
    /// The rejection to send.
    rejection: Rejection,
}

/// Pre-request results and participation owned by resolved filter instances.
#[derive(Default)]
struct PreRequestResults {
    /// Captured result set, including no-publication owners, by filter ID.
    by_id: HashMap<usize, Option<FilterResultSet>>,
    /// Types that must not use the legacy type-keyed request fallback.
    owned_types: BTreeSet<&'static str>,
}

/// Record that this head or pre-read body filter owns its type's staged results.
fn mark_pre_request_owner(ctx: &mut HttpFilterContext<'_>, pf: &PipelineFilter) {
    let staged = ctx.extensions.get_or_insert_with(PreRequestResults::default);
    staged.owned_types.insert(pf.filter.name());
    staged.by_id.entry(pf.filter_id).or_insert(None);
}

/// Restore only this instance's previous results before a pre-request hook.
fn restore_pre_request_results(ctx: &mut HttpFilterContext<'_>, pf: &PipelineFilter) {
    let previous = ctx
        .extensions
        .get_mut::<PreRequestResults>()
        .and_then(|staged| staged.by_id.get_mut(&pf.filter_id))
        .and_then(Option::take);
    ctx.filter_results.remove(pf.filter.name());
    if let Some(results) = previous {
        ctx.filter_results.insert(pf.filter.name(), results);
    }
}

/// Snapshot writes and removals while leaving public results visible to other types.
fn capture_pre_request_results(ctx: &mut HttpFilterContext<'_>, pf: &PipelineFilter) {
    let results = ctx.filter_results.get(pf.filter.name()).cloned();
    if let Some(staged) = ctx.extensions.get_mut::<PreRequestResults>() {
        staged.by_id.insert(pf.filter_id, results);
    }
}

/// Remove staged ownership and drop legacy type keys claimed by any owner.
fn take_pre_request_results(
    ctx: &mut HttpFilterContext<'_>,
) -> (PreRequestResults, HashMap<&'static str, FilterResultSet>) {
    let staged = ctx.extensions.remove::<PreRequestResults>().unwrap_or_default();
    let mut direct_results = std::mem::take(&mut ctx.filter_results);
    for name in &staged.owned_types {
        direct_results.remove(name);
    }
    (staged, direct_results)
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "pipeline concerns are split across modules"
)]
impl FilterPipeline {
    /// Visit claim-capable top-level HTTP filters in pipeline order.
    #[cfg(feature = "managed-websocket")]
    #[doc(hidden)]
    pub fn managed_websocket_claimants(&self) -> impl Iterator<Item = (usize, &(dyn crate::HttpFilter + 'static))> {
        self.filters
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| match &entry.filter {
                AnyFilter::Http(filter) if filter.can_claim_managed_websocket() => Some((index, filter.as_ref())),
                AnyFilter::Http(_) | AnyFilter::Tcp(_) => None,
                #[cfg(feature = "udp-proxy")]
                AnyFilter::Udp(_) => None,
            })
    }

    /// Whether a main-path request-body writer can run in this body phase.
    ///
    /// Request-phase execution indices already encode conditions and branch
    /// skips. An untracked request phase is treated conservatively. Writers
    /// confined to selected or bound phases are excluded by the body index.
    #[must_use]
    pub fn has_eligible_request_body_writer(&self, executed: &[bool], done: &[bool]) -> bool {
        let tracked = executed.len() == self.filters.len();
        self.request_body_filter_indices.iter().any(|&index| {
            if (tracked && executed.get(index) != Some(&true)) || done.get(index) == Some(&true) {
                return false;
            }
            self.filters.get(index).is_some_and(
                |filter| matches!(&filter.filter, AnyFilter::Http(http) if http.request_body_access().is_writable()),
            )
        })
    }

    /// Run the request-head phase: every opted-in filter's `on_request_head`
    /// hook, in pipeline order, before any `StreamBuffer` request-body pre-read
    /// and before the main request phase.
    ///
    /// Walks only `request_head_filter_indices`, evaluating each filter's
    /// request conditions against the request head exactly as the request phase
    /// does and honoring each filter's `failure_mode`. The head phase selects no
    /// upstream and runs no branches, so it never touches
    /// `executed_filter_indices`: the later request phase runs every filter's
    /// `on_request` and owns response-phase pairing.
    ///
    /// Only `Continue` and `Reject` are honored (see [`on_request_head`]); any
    /// other action is dropped with a warning and treated as `Continue`.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when a filter fails with a closed `failure_mode`.
    ///
    /// [`on_request_head`]: crate::HttpFilter::on_request_head
    #[expect(clippy::too_many_lines, reason = "per-filter condition eval and head dispatch")]
    pub async fn execute_http_request_head(
        &self,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<FilterAction, FilterError> {
        for &idx in &self.request_head_filter_indices {
            let Some(pf) = self.filters.get(idx) else {
                continue;
            };
            let AnyFilter::Http(http_filter) = &pf.filter else {
                continue;
            };
            mark_pre_request_owner(ctx, pf);
            if !pf.conditions.is_empty()
                && !should_execute_bound_selected(
                    &pf.conditions,
                    ctx.request,
                    ctx.bound_upstream_view(),
                    super::http_utils::ctx_selected_upstream(ctx),
                )
            {
                trace!(filter = http_filter.name(), "request-head hook skipped by conditions");
                continue;
            }
            restore_pre_request_results(ctx, pf);
            if let Some(rejection) = super::upgrade::select_filter_requirements(ctx, pf) {
                return Ok(FilterAction::Reject(rejection));
            }
            let mut invocation = pf.enter(ctx);
            self.ensure_matching_trace_context(&mut invocation);
            let outcome = run_request_head_filter(
                http_filter.as_ref(),
                &mut invocation,
                pf.failure_mode,
                self.record_filter_duration_metrics,
            )
            .await;
            drop(invocation);
            capture_pre_request_results(ctx, pf);
            if let Some(rejection) = outcome? {
                return Ok(FilterAction::Reject(rejection));
            }
        }
        Ok(FilterAction::Continue)
    }

    /// Run all HTTP request filters in order.
    ///
    /// Tracks which filter indices actually executed so the
    /// response phase can skip filters that were bypassed
    /// (e.g. by `SkipTo`).
    ///
    /// A `terminal`/`client` branch rejoin whose sub-chain produced no
    /// response fails closed with a 500 rather than forwarding
    /// upstream.
    ///
    /// Earlier request filters retain precedence over deferred body denials.
    /// Skipping a rejecting filter does not bypass its denial.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any filter fails.
    ///
    /// [`FilterError`]: crate::FilterError
    pub async fn execute_http_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let mut held = ctx.extensions.remove::<HeldRejection>();
        let action = self.run_request_filters(ctx, &mut held).await?;
        // A branch that skipped past the holder must not admit the request.
        Ok(match held {
            Some(held) if matches!(action, FilterAction::Continue) => {
                if let Some(executed) = ctx.executed_filter_indices.get_mut(held.index) {
                    *executed = true;
                }
                FilterAction::Reject(held.rejection)
            },
            _ => action,
        })
    }

    /// Run request filters in order, enforcing any deferred body denial.
    #[expect(clippy::indexing_slicing, reason = "while loop bounds idx")]
    #[expect(clippy::too_many_lines, reason = "filter identity tracking adds lines per branch")]
    async fn run_request_filters(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        held: &mut Option<HeldRejection>,
    ) -> Result<FilterAction, FilterError> {
        if self.enables_trace_propagation(ctx.request) {
            ensure_trace_context(ctx);
        }
        ctx.executed_filter_indices.clear();
        ctx.executed_filter_indices.resize(self.filters.len(), false);
        ctx.executed_branch_filters.clear();
        ctx.body_done_indices.clear();
        ctx.body_done_indices.resize(self.filters.len(), false);
        // Head and pre-read body results belong to their producer's filter ID.
        // Preserve type-keyed direct seeds only where no staged owner exists.
        let (mut staged_results, mut pre_read_results) = take_pre_request_results(ctx);
        let track_started = self.has_request_completion_observer && super::CompletionResponseHooks::tracks_started(ctx);
        let mut idx = 0;
        while idx < self.filters.len() {
            if let Some(held) = held.take_if(|held| held.index <= idx) {
                ctx.executed_filter_indices[held.index] = true;
                return Ok(FilterAction::Reject(held.rejection));
            }
            let pf = &self.filters[idx];
            let AnyFilter::Http(http_filter) = &pf.filter else {
                idx += 1;
                continue;
            };
            let http_filter = http_filter.as_ref();
            // Unconditioned filters skip the binding and selection lookups
            // entirely; this is the common hot path.
            if !pf.conditions.is_empty()
                && !should_execute_bound_selected(
                    &pf.conditions,
                    ctx.request,
                    ctx.bound_upstream_view(),
                    super::http_utils::ctx_selected_upstream(ctx),
                )
            {
                trace!(filter = http_filter.name(), "skipped by conditions");
                idx += 1;
                continue;
            }
            if let Some(results) = staged_results.by_id.remove(&pf.filter_id) {
                ctx.filter_results.remove(http_filter.name());
                if let Some(results) = results {
                    ctx.filter_results.insert(http_filter.name(), results);
                }
            } else if let Some(results) = pre_read_results.remove(http_filter.name()) {
                ctx.filter_results.insert(http_filter.name(), results);
            }
            if let Some(rejection) = super::upgrade::select_filter_requirements(ctx, pf) {
                return Ok(FilterAction::Reject(rejection));
            }
            if track_started && http_filter.observes_request_completion() {
                super::CompletionResponseHooks::record_started(ctx, pf.filter_id);
            }
            let mut invocation = pf.enter(ctx);
            let outcome = run_request_filter(
                http_filter,
                &mut invocation,
                pf.failure_mode,
                self.record_filter_duration_metrics,
            )
            .await;
            drop(invocation);
            match outcome? {
                HeaderFilterOutcome::Rejected(r) => {
                    ctx.executed_filter_indices[idx] = true;
                    return Ok(FilterAction::Reject(r));
                },
                HeaderFilterOutcome::TerminalResponse(terminal) => {
                    ctx.executed_filter_indices[idx] = true;
                    return Ok(FilterAction::TerminalResponse(terminal));
                },
                HeaderFilterOutcome::StreamingTerminalResponse(terminal) => {
                    ctx.executed_filter_indices[idx] = true;
                    return Ok(FilterAction::StreamingTerminalResponse(terminal));
                },
                HeaderFilterOutcome::Continue => {},
            }
            ctx.executed_filter_indices[idx] = true;
            // Freeze before this filter's branches run so they, every later
            // filter, and any ReEnter pass all see the one binding.
            #[cfg(feature = "upstream-binding")]
            if published_first_binding(http_filter, ctx) {
                ctx.freeze_bound_upstream();
                #[cfg(feature = "bound-upstream-request-body")]
                if let FilterAction::Reject(r) = self.run_bound_upstream_request_body(ctx).await? {
                    return Ok(FilterAction::Reject(r));
                }
            }
            let upstream_before = ctx.upstream.as_ref().map(|upstream| Arc::clone(&upstream.address));
            match super::evaluate::evaluate_branches(&pf.branches, ctx, track_started).await? {
                BranchOutcome::Continue => idx += 1,
                BranchOutcome::Terminal => {
                    if branch_selected_upstream(upstream_before.as_ref(), ctx) {
                        // The branch itself selected an upstream (e.g. via
                        // `load_balancer`), so upstream forwarding is intended.
                        // Stop the pipeline and let the proxy forward to it.
                        return Ok(FilterAction::Continue);
                    }
                    // A `terminal`/`client` rejoin whose sub-chain produced no
                    // response and selected no upstream of its own. A cluster
                    // or upstream chosen before the branch does not count.
                    // Fail closed with a 500 rather than proxying upstream
                    // with the remaining filters (cors, csrf, auth, ...)
                    // skipped.
                    warn!(
                        filter = http_filter.name(),
                        "terminal branch produced no response and selected no upstream; \
                         stopping the pipeline with 500 instead of forwarding upstream"
                    );
                    return Ok(FilterAction::Reject(Rejection::status(500)));
                },
                BranchOutcome::SkipTo(t) => idx = t,
                BranchOutcome::ReEnter(t) => {
                    // Do not clear executed_filter_indices for the re-entered
                    // span: once a filter's on_request has run in any pass it
                    // must keep its on_response paired, and re-execution re-marks
                    // it idempotently. Clearing here dropped on_response for
                    // filters that ran on the first pass but were short-circuited
                    // (rejected, or skipped by conditions) on the second.
                    idx = t;
                },
                BranchOutcome::Reject(r) => return Ok(FilterAction::Reject(r)),
                BranchOutcome::TerminalResponse(t) => return Ok(FilterAction::TerminalResponse(t)),
                BranchOutcome::StreamingTerminalResponse(t) => {
                    return Ok(FilterAction::StreamingTerminalResponse(t));
                },
            }
        }
        Ok(FilterAction::Continue)
    }

    /// Run all HTTP response filters in reverse order.
    ///
    /// Skips filters that did not execute during the request
    /// phase (tracked by [`executed_filter_indices`]). Branch filters
    /// that ran `on_request` unwind in reverse just before their host
    /// filter.
    ///
    /// Final responses return cluster admission and the selected endpoint
    /// before any conditional hooks run. Callers must decide against retrying
    /// an upstream response before passing it to this phase.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any filter fails.
    ///
    /// [`executed_filter_indices`]: HttpFilterContext::executed_filter_indices
    pub async fn execute_http_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        // Admission cleanup must not depend on conditions or a preceding hook completing.
        ctx.finish_upstream_response();
        // Reset body-done tracking at the request -> response boundary. The
        // request-body and response-body loops share body_done_indices, so a
        // filter with both request- and response-body access that returned
        // BodyDone during the request-body phase would otherwise be skipped
        // in the response-body phase. This hook runs once before any response
        // body chunk, and its result is written back to the protocol cache.
        ctx.body_done_indices.clear();
        ctx.body_done_indices.resize(self.filters.len(), false);
        for (idx, pf) in self.filters.iter().enumerate().rev() {
            if ctx.executed_filter_indices.get(idx) == Some(&false) {
                trace!(
                    filter = pf.filter.name(),
                    "skipped on_response (not executed in request phase)"
                );
                continue;
            }
            // Any future precomputed list of response-hook filters must keep
            // every top-level host whose branch subtree holds a filter with a
            // real on_response, or this unwind silently disappears.
            if !pf.branches.is_empty()
                && let Some(rejection) = self.unwind_branches(&pf.branches, ctx).await?
            {
                return Ok(FilterAction::Reject(rejection));
            }
            if let Some(rejection) = self.run_response_hook(pf, ctx).await? {
                return Ok(FilterAction::Reject(rejection));
            }
        }
        Ok(FilterAction::Continue)
    }

    /// Run `on_response` for the filters of `branches` that ran `on_request`.
    ///
    /// Walks the branches, and each branch's filters, in reverse so the
    /// unwind mirrors request order; a filter's nested branches unwind
    /// just before the filter itself. Re-entrance does not repeat the
    /// hook: each branch filter runs `on_response` at most once per
    /// request, at its pipeline position, like a top-level filter.
    ///
    /// Returns the first rejection a hook produced, if any.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if a branch filter fails with a closed
    /// `failure_mode`.
    async fn unwind_branches(
        &self,
        branches: &[ResolvedBranch],
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<Option<Rejection>, FilterError> {
        for pf in branches.iter().rev().flat_map(|branch| branch.filters.iter().rev()) {
            if !branch_filter_executed(&ctx.executed_branch_filters, pf.filter_id) {
                trace!(
                    filter = pf.filter.name(),
                    "skipped branch on_response (not executed in request phase)"
                );
                continue;
            }
            if !pf.branches.is_empty()
                && let Some(rejection) = self.unwind_branches_boxed(&pf.branches, ctx).await?
            {
                return Ok(Some(rejection));
            }
            if let Some(rejection) = self.run_response_hook(pf, ctx).await? {
                return Ok(Some(rejection));
            }
        }
        Ok(None)
    }

    /// Boxed entry point breaking the async recursion cycle for nested
    /// branches (branches within branches).
    fn unwind_branches_boxed<'a>(
        &'a self,
        branches: &'a [ResolvedBranch],
        ctx: &'a mut HttpFilterContext<'_>,
    ) -> UnwindFuture<'a> {
        Box::pin(self.unwind_branches(branches, ctx))
    }

    /// Run one filter's `on_response`, honouring its response conditions
    /// and `failure_mode`.
    ///
    /// Returns the rejection the hook produced, if any.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the filter fails with a closed
    /// `failure_mode`.
    #[expect(
        clippy::too_many_lines,
        reason = "response hook execution also records terminal observer eligibility"
    )]
    async fn run_response_hook(
        &self,
        pf: &PipelineFilter,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<Option<Rejection>, FilterError> {
        let AnyFilter::Http(http_filter) = &pf.filter else {
            return Ok(None);
        };
        let interim = ctx.response_header.as_ref().is_some_and(|response| {
            response.status.is_informational() && response.status != http::StatusCode::SWITCHING_PROTOCOLS
        });
        let track_completion = self.has_request_completion_observer
            && ctx.response_header.is_some()
            && !interim
            && http_filter.observes_request_completion();
        if skip_by_response_conditions(http_filter.as_ref(), &pf.response_conditions, ctx) {
            if track_completion {
                ctx.extensions
                    .get_or_insert_with(super::CompletionResponseHooks::default)
                    .mark(pf.filter_id, false);
            }
            return Ok(None);
        }
        let mut invocation = pf.enter(ctx);
        let outcome = run_response_filter(
            http_filter.as_ref(),
            &mut invocation,
            pf.failure_mode,
            self.record_filter_duration_metrics,
        )
        .await;
        drop(invocation);
        let outcome = outcome?;
        if track_completion {
            ctx.extensions
                .get_or_insert_with(super::CompletionResponseHooks::default)
                .mark(pf.filter_id, true);
        }
        match outcome {
            HeaderFilterOutcome::Continue
            | HeaderFilterOutcome::TerminalResponse(_)
            | HeaderFilterOutcome::StreamingTerminalResponse(_) => Ok(None),
            HeaderFilterOutcome::Rejected(rejection) => Ok(Some(rejection)),
        }
    }

    /// Run all HTTP request body filters in order.
    ///
    /// Skips filters that previously returned [`BodyDone`]. Body denials preserve
    /// earlier request filters' precedence and prevent later body hooks from running.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any body filter fails.
    ///
    /// [`BodyDone`]: FilterAction::BodyDone
    /// [`FilterError`]: crate::FilterError
    pub async fn execute_http_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if request_phase_tracked(ctx, self.filters.len()) {
            return self.run_request_body_hooks(ctx, body, end_of_stream, None).await;
        }
        self.execute_http_proxy_pre_read(ctx, body, end_of_stream, &mut PreReadRequestHeaders::default())
            .await
    }

    /// Read a buffered body chunk, reusing the header snapshot from the previous chunk.
    ///
    /// Use one `headers` instance for one request. Apply the returned context's
    /// mutation log to the original request after pre-read completes.
    ///
    /// # Errors
    ///
    /// Returns a [`FilterError`] if a body hook fails.
    #[doc(hidden)]
    pub async fn execute_http_proxy_pre_read(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        headers: &mut PreReadRequestHeaders,
    ) -> Result<FilterAction, FilterError> {
        let mut pass = PreReadHeaderPass::new(ctx, PreReadHeaderMode::Proxy, headers);
        self.run_request_body_hooks(pass.ctx, body, end_of_stream, Some(&mut pass.headers))
            .await
    }

    /// Pre-read a filtered subrequest before selecting its upstream.
    pub(crate) async fn execute_http_subrequest_pre_read(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<FilterAction, FilterError> {
        let mut headers = PreReadRequestHeaders::default();
        let mut pass = PreReadHeaderPass::new(ctx, PreReadHeaderMode::FilteredSubrequest, &mut headers);
        self.run_request_body_hooks(pass.ctx, body, true, Some(&mut pass.headers))
            .await
    }

    /// Run one body pass, publishing pre-read changes between hooks.
    #[expect(clippy::too_many_lines, reason = "body hook loop with metrics dispatch")]
    async fn run_request_body_hooks(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        mut pre_read: Option<&mut PreReadHeaders>,
    ) -> Result<FilterAction, FilterError> {
        ensure_body_done_indices(ctx, self.filters.len());
        accumulate_body_bytes(&mut ctx.request_body_bytes, body.as_ref());
        let request_phase_tracked = pre_read.is_none();
        if !request_phase_tracked && ctx.extensions.get::<HeldRejection>().is_some() {
            return Ok(FilterAction::Continue);
        }
        let mut released = false;
        // Walk only filters that declared request-body access; declared
        // access is a per-filter constant, so non-body filters cost
        // nothing per chunk.
        for &idx in &self.request_body_filter_indices {
            if !request_phase_tracked {
                self.ensure_matching_trace_context(ctx);
            }
            let Some(pf) = self.filters.get(idx) else {
                continue;
            };
            if !request_phase_tracked {
                mark_pre_request_owner(ctx, pf);
            }
            if ctx.body_done_indices.get(idx) == Some(&true) {
                trace!(filter = pf.filter.name(), "skipped body (body_done)");
                continue;
            }
            if skipped_in_request_phase(ctx, request_phase_tracked, idx) {
                trace!(
                    filter = pf.filter.name(),
                    "skipped request body (not executed in request phase)"
                );
                continue;
            }
            let Some(http_filter) = as_request_body_filter(pf, ctx, request_phase_tracked)? else {
                continue;
            };
            if !request_phase_tracked {
                restore_pre_request_results(ctx, pf);
            }
            if let Some(rejection) = super::upgrade::select_request_body_requirement(ctx, pf.filter_id, http_filter) {
                return Ok(FilterAction::Reject(rejection));
            }
            if !request_phase_tracked
                && self.has_request_completion_observer
                && http_filter.observes_request_completion()
            {
                super::CompletionResponseHooks::record_started(ctx, pf.filter_id);
            }
            let mut run = async |ctx: &mut HttpFilterContext<'_>| {
                let mut invocation = pf.enter(ctx);
                run_request_body_filter(
                    http_filter,
                    &mut invocation,
                    body,
                    end_of_stream,
                    pf.failure_mode,
                    self.record_filter_duration_metrics,
                )
                .await
            };
            let outcome = match pre_read.as_deref().and_then(PreReadHeaders::request) {
                // Keep the loan out of the common request-body future's stack frame.
                Some(request) => {
                    Box::pin(async {
                        let mut scoped = ctx.lend_pre_read_request(request);
                        run(scoped.as_mut()).await
                    })
                    .await
                },
                None => run(ctx).await,
            };
            if let Some(pre_read) = pre_read.as_deref_mut() {
                capture_pre_request_results(ctx, pf);
                pre_read.commit_hook(ctx);
            }
            match outcome? {
                BodyFilterOutcome::Continue => {},
                BodyFilterOutcome::Released => released = true,
                BodyFilterOutcome::BodyDone => {
                    if let Some(done) = ctx.body_done_indices.get_mut(idx) {
                        *done = true;
                    }
                },
                BodyFilterOutcome::Rejected(rejection)
                    if !request_phase_tracked && self.shielded_admitter_indices.contains(&idx) =>
                {
                    ctx.extensions.insert(HeldRejection { index: idx, rejection });
                    return Ok(FilterAction::Continue);
                },
                BodyFilterOutcome::Rejected(r) => return Ok(FilterAction::Reject(r)),
            }
        }
        if !request_phase_tracked {
            self.ensure_matching_trace_context(ctx);
        }
        Ok(released_or_continue(released))
    }

    /// Initialize correlation when a trace filter matches the evolving pre-read headers.
    ///
    /// Used during head admission and a `StreamBuffer` pre-read, before the request phase.
    /// Once the request phase has run, it decided whether `trace_context` ran,
    /// and re-matching against the rewritten request would start a context for
    /// a request whose trace filter was skipped.
    ///
    /// A header the pre-read filters left ambiguous counts as no match: early
    /// correlation is best-effort and must not fail the request.
    fn ensure_matching_trace_context(&self, ctx: &mut HttpFilterContext<'_>) {
        if ctx.extensions.get::<TraceContext>().is_some() {
            return;
        }
        match self.enables_trace_propagation_from(ctx.request, &EffectiveHeaders(ctx)) {
            Ok(true) => ensure_trace_context(ctx),
            Ok(false) => {},
            Err(error) => debug!(%error, "trace_context: pre-read headers are ambiguous; not starting early"),
        }
    }

    /// Whether an actual request-phase participant can adapt a selected body.
    pub(crate) fn selected_body_writer_for(&self, ctx: &HttpFilterContext<'_>) -> bool {
        let tracked = request_phase_tracked(ctx, self.filters.len());
        self.selected_upstream_request_body_filter_indices.iter().any(|&index| {
            self.filters.get(index).is_some_and(|pf| {
                !skipped_in_request_phase(ctx, tracked, index)
                    && crate::condition::may_execute_before_body(&pf.conditions, ctx.request)
                    && matches!(&pf.filter, AnyFilter::Http(filter) if filter.selected_upstream_request_body_access().is_writable())
            })
        })
    }

    /// Run all selected-upstream request body filters in pipeline order.
    ///
    /// Runs after the request phase has selected an upstream cluster, over
    /// the fully buffered request body (`body`). Only filters that
    /// executed during the request phase participate: one that branch
    /// control flow skipped over (via `SkipTo` or a terminal branch) is
    /// skipped here too, mirroring the request- and response-body phases.
    /// Conditions are not re-evaluated; this phase reuses the request
    /// phase's [`executed_filter_indices`] gating. Short-circuits on the
    /// first [`SelectedUpstreamBodyOutcome::Reject`].
    ///
    /// Unlike [`execute_http_request_body`], `body` is a working value
    /// distinct from the pipeline's canonical request body: participants
    /// may rewrite it for the selected upstream without disturbing the
    /// buffered body the request phase produced.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if a selected-upstream body filter fails
    /// with a closed `failure_mode`.
    ///
    /// [`executed_filter_indices`]: HttpFilterContext::executed_filter_indices
    /// [`execute_http_request_body`]: FilterPipeline::execute_http_request_body
    /// [`SelectedUpstreamBodyOutcome::Reject`]: crate::SelectedUpstreamBodyOutcome::Reject
    #[expect(clippy::too_many_lines, reason = "body hook loop with per-filter skip checks")]
    pub async fn execute_http_selected_upstream_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<FilterAction, FilterError> {
        let request_phase_tracked = request_phase_tracked(ctx, self.filters.len());
        // Walk only filters that declared selected-upstream request-body
        // access; declared access is a per-filter constant, so other
        // filters cost nothing.
        for &idx in &self.selected_upstream_request_body_filter_indices {
            let Some(pf) = self.filters.get(idx) else {
                continue;
            };
            if skipped_in_request_phase(ctx, request_phase_tracked, idx)
                || !crate::condition::may_execute_before_body(&pf.conditions, ctx.request)
            {
                trace!(
                    filter = pf.filter.name(),
                    "skipped selected-upstream request body (not executed in request phase)"
                );
                continue;
            }
            let AnyFilter::Http(http_filter) = &pf.filter else {
                continue;
            };
            if let Some(rejection) =
                super::upgrade::select_selected_upstream_requirement(ctx, pf.filter_id, http_filter.as_ref())
            {
                return Ok(FilterAction::Reject(rejection));
            }
            let mut invocation = pf.enter(ctx);
            let outcome = run_selected_upstream_request_body_filter(
                http_filter.as_ref(),
                &mut invocation,
                body,
                pf.failure_mode,
                self.record_filter_duration_metrics,
            )
            .await;
            drop(invocation);
            match outcome? {
                SelectedUpstreamBodyOutcome::Continue => {},
                SelectedUpstreamBodyOutcome::Reject(rejection) => return Ok(FilterAction::Reject(rejection)),
            }
        }
        Ok(FilterAction::Continue)
    }

    /// Run the bound-upstream request-body participants once, right after the
    /// first binding froze.
    ///
    /// Called from [`execute_http_request`] after the binding filter's
    /// `on_request` and before its branch chains evaluate. The freeze doubles
    /// as the once-per-request marker, so a `ReEnter` pass or IRR continuation
    /// never reaches here again. A writer's output is size-checked and recorded
    /// as the body to forward.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if a participant fails with a closed
    /// `failure_mode`.
    ///
    /// [`execute_http_request`]: FilterPipeline::execute_http_request
    #[cfg(feature = "bound-upstream-request-body")]
    async fn run_bound_upstream_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<FilterAction, FilterError> {
        if self.bound_upstream_request_body_filter_indices.is_empty() {
            return Ok(FilterAction::Continue);
        }
        let limit = self.request_body_limit(self.request_body_mode_for(ctx.request));
        let (action, rewrote) = self.execute_http_bound_upstream_request_body(ctx).await?;
        if rewrote && matches!(action, FilterAction::Continue) {
            let rewritten = ctx.buffered_request_body.clone().unwrap_or_default();
            if rewritten.len() > limit {
                return Ok(FilterAction::Reject(Rejection::status(413)));
            }
            ctx.extensions.insert(BoundRequestBodyRewrite(rewritten));
        }
        Ok(action)
    }

    /// Drain the bound-upstream request-body participants over the buffered
    /// request body.
    ///
    /// Unlike [`execute_http_selected_upstream_request_body`], which the
    /// protocol layer drives over a caller-owned working body after upstream
    /// selection, this barrier runs inside the request phase and mutates
    /// [`buffered_request_body`] in place with a take/commit pattern: the body
    /// is moved out, threaded through each participant as a borrow distinct
    /// from `&mut ctx`, and committed back even when a participant rejects.
    /// Participants see `None` for an empty body, as the hook documents.
    ///
    /// Each participant is gated by its own request conditions against the
    /// frozen binding view rather than [`executed_filter_indices`], which is
    /// not yet set for participants ordered after the binding filter when the
    /// barrier fires. The returned flag is `true` when a read-write participant
    /// ran, so the caller records a rewrite only when one can exist.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if a participant fails with a closed
    /// `failure_mode`.
    ///
    /// [`buffered_request_body`]: HttpFilterContext::buffered_request_body
    /// [`executed_filter_indices`]: HttpFilterContext::executed_filter_indices
    /// [`execute_http_selected_upstream_request_body`]: FilterPipeline::execute_http_selected_upstream_request_body
    #[cfg(feature = "bound-upstream-request-body")]
    #[expect(
        clippy::too_many_lines,
        reason = "body hook loop with take/commit and per-filter skip checks"
    )]
    async fn execute_http_bound_upstream_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<(FilterAction, bool), FilterError> {
        let had_buffer = ctx.buffered_request_body.is_some();
        let mut body = ctx.buffered_request_body.take();
        let mut result = Ok(FilterAction::Continue);
        let mut rewrote = false;
        for &idx in &self.bound_upstream_request_body_filter_indices {
            let Some(pf) = self.filters.get(idx) else {
                continue;
            };
            // This barrier fires inside the request phase, before the load
            // balancer publishes an upstream selection, so any `selected_upstream`
            // predicate on a participant fails closed (`SelectedUpstream::none`).
            if !pf.conditions.is_empty()
                && !should_execute_bound_selected(
                    &pf.conditions,
                    ctx.request,
                    ctx.bound_upstream_view(),
                    SelectedUpstream::none(),
                )
            {
                trace!(
                    filter = pf.filter.name(),
                    "skipped bound-upstream request body (conditions)"
                );
                continue;
            }
            let AnyFilter::Http(http_filter) = &pf.filter else {
                continue;
            };
            if let Some(rejection) =
                super::upgrade::select_bound_upstream_requirement(ctx, pf.filter_id, http_filter.as_ref())
            {
                result = Ok(FilterAction::Reject(rejection));
                break;
            }
            let mut invocation = pf.enter(ctx);
            if self.has_request_completion_observer && http_filter.observes_request_completion() {
                super::CompletionResponseHooks::record_started(&mut invocation, pf.filter_id);
            }
            body = body.filter(|bytes| !bytes.is_empty());
            let outcome = super::http_utils::run_bound_upstream_request_body_filter(
                http_filter.as_ref(),
                &mut invocation,
                &mut body,
                pf.failure_mode,
                self.record_filter_duration_metrics,
            )
            .await;
            drop(invocation);
            match outcome {
                Ok((BoundUpstreamBodyOutcome::Continue, wrote)) => rewrote |= wrote,
                Ok((BoundUpstreamBodyOutcome::Reject(rejection), _)) => {
                    result = Ok(FilterAction::Reject(rejection));
                    break;
                },
                Err(e) => {
                    result = Err(e);
                    break;
                },
            }
        }
        // Later request filters (the IRR) expect a buffer whenever the
        // pre-read produced one, even if a participant removed the body.
        ctx.buffered_request_body = body.or_else(|| had_buffer.then(Bytes::new));
        result.map(|action| (action, rewrote))
    }

    /// Run all HTTP response body filters in reverse order.
    ///
    /// Filters that previously returned [`BodyDone`] are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any body filter fails.
    ///
    /// [`BodyDone`]: FilterAction::BodyDone
    pub async fn execute_http_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !self.body_capabilities.any_response_body_condition {
            return self
                .execute_http_response_body_with_response_header(ctx, body, end_of_stream, None)
                .await;
        }
        // Lend the exclusive header borrow out of the context so a shared
        // view can be passed alongside `&mut ctx` — no header map clone per
        // body chunk. The loan puts it back when dropped, even mid-hook.
        let loan = ResponseHeaderLoan::new(ctx);
        let response_header = loan.header.as_deref();
        self.execute_http_response_body_with_response_header(loan.context, body, end_of_stream, response_header)
            .await
    }

    /// Run all HTTP response body filters in reverse order, using `response_header`
    /// to evaluate `response_conditions` after the protocol layer has left the
    /// response-header phase.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any body filter fails.
    #[expect(clippy::too_many_lines, reason = "body hook loop with per-filter skip checks")]
    pub async fn execute_http_response_body_with_response_header(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        response_header: Option<&crate::context::Response>,
    ) -> Result<FilterAction, FilterError> {
        self.begin_response_body(ctx, body.as_ref());
        let request_phase_tracked = request_phase_tracked(ctx, self.filters.len());
        let mut released = false;
        // Walk only filters that declared response-body access (in
        // reverse); non-body filters cost nothing per chunk.
        for &idx in self.response_body_filter_indices.iter().rev() {
            let Some(pf) = self.filters.get(idx) else {
                continue;
            };
            if ctx.body_done_indices.get(idx) == Some(&true) {
                trace!(filter = pf.filter.name(), "skipped body (body_done)");
                continue;
            }
            if skipped_in_request_phase(ctx, request_phase_tracked, idx) {
                trace!(
                    filter = pf.filter.name(),
                    "skipped response body (not executed in request phase)"
                );
                continue;
            }
            let Some(http_filter) = as_response_body_filter(&pf.filter, &pf.response_conditions, response_header)
            else {
                continue;
            };
            let mut invocation = pf.enter(ctx);
            let outcome = run_response_body_filter(
                http_filter,
                &mut invocation,
                body,
                end_of_stream,
                pf.failure_mode,
                self.record_filter_duration_metrics,
            )
            .await;
            drop(invocation);
            match outcome? {
                BodyFilterOutcome::Continue => {},
                BodyFilterOutcome::Released => released = true,
                BodyFilterOutcome::BodyDone => {
                    if let Some(done) = ctx.body_done_indices.get_mut(idx) {
                        *done = true;
                    }
                },
                BodyFilterOutcome::Rejected(r) => return Ok(FilterAction::Reject(r)),
            }
        }
        Ok(released_or_continue(released))
    }

    /// Whether any filter declared response-body access.
    ///
    /// Without one, [`Self::record_response_body`] does the whole pass
    /// synchronously, so a caller can skip building the hook future.
    pub(crate) fn has_response_body_hooks(&self) -> bool {
        !self.response_body_filter_indices.is_empty()
    }

    /// The response-body pass of a pipeline with no body hooks.
    ///
    /// Equivalent to [`Self::execute_http_response_body_with_response_header`]
    /// when [`Self::has_response_body_hooks`] is false.
    pub(crate) fn record_response_body(&self, ctx: &mut HttpFilterContext<'_>, body: Option<&Bytes>) -> FilterAction {
        self.begin_response_body(ctx, body);
        released_or_continue(false)
    }

    /// Bookkeeping every response-body pass does before any hook runs.
    fn begin_response_body(&self, ctx: &mut HttpFilterContext<'_>, body: Option<&Bytes>) {
        ensure_body_done_indices(ctx, self.filters.len());
        accumulate_body_bytes(&mut ctx.response_body_bytes, body);
    }

    /// Run response-trailer filters over the upstream trailers.
    ///
    /// Returns the bytes the first filter produced, if any. Those bytes
    /// replace the downstream trailers entirely, appended to the body as
    /// its last chunk — which is how a gRPC status reaches a client that
    /// cannot read HTTP trailers.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if a filter fails to process the trailers.
    pub fn execute_http_response_trailers(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        trailers: &mut http::HeaderMap,
    ) -> Result<Option<Bytes>, FilterError> {
        let request_phase_tracked = request_phase_tracked(ctx, self.filters.len());
        for &idx in self.response_trailer_filter_indices.iter().rev() {
            let Some(pf) = self.filters.get(idx) else {
                continue;
            };
            if skipped_in_request_phase(ctx, request_phase_tracked, idx) {
                trace!(
                    filter = pf.filter.name(),
                    "skipped response trailers (not executed in request phase)"
                );
                continue;
            }
            let AnyFilter::Http(http_filter) = &pf.filter else {
                continue;
            };
            let mut invocation = pf.enter(ctx);
            let _activity = crate::metrics::FilterActivity::new(http_filter.name());
            let produced = http_filter.on_response_trailers(&mut invocation, trailers);
            drop(invocation);
            if let Some(bytes) = produced? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }
}

// -----------------------------------------------------------------------------
// Branch Unwinding
// -----------------------------------------------------------------------------

/// Future returned by [`FilterPipeline::unwind_branches_boxed`].
type UnwindFuture<'a> = Pin<Box<dyn Future<Output = Result<Option<Rejection>, FilterError>> + Send + 'a>>;

// -----------------------------------------------------------------------------
// Branch Utilities
// -----------------------------------------------------------------------------

/// Whether a branch set `ctx.upstream` itself, given the address that was
/// selected before it ran.
///
/// A terminal branch only forwards upstream when it did the selecting, so a
/// cluster or upstream chosen earlier in the pipeline does not count. The
/// address is compared by [`Arc`] identity, so a branch that re-selects an
/// upstream over an earlier one still counts.
fn branch_selected_upstream(before: Option<&Arc<str>>, ctx: &HttpFilterContext<'_>) -> bool {
    ctx.upstream
        .as_ref()
        .is_some_and(|upstream| before.is_none_or(|prior| !Arc::ptr_eq(prior, &upstream.address)))
}

// -----------------------------------------------------------------------------
// Binding Utilities
// -----------------------------------------------------------------------------

/// Whether `filter` just published the request's first logical binding.
#[cfg(feature = "upstream-binding")]
fn published_first_binding(filter: &dyn crate::filter::HttpFilter, ctx: &HttpFilterContext<'_>) -> bool {
    filter.binds_upstream() && !ctx.bound_upstream_frozen() && ctx.bound_cluster().is_some()
}

// -----------------------------------------------------------------------------
// Body Done Utilities
// -----------------------------------------------------------------------------

/// Ensure `body_done_indices` is sized to match the filter count.
fn ensure_body_done_indices(ctx: &mut HttpFilterContext<'_>, filter_count: usize) {
    if ctx.body_done_indices.len() != filter_count {
        ctx.body_done_indices.resize(filter_count, false);
    }
}

/// Whether the request phase has populated [`executed_filter_indices`].
///
/// [`execute_http_request`] clears and resizes the vector to the filter
/// count, so a matching length means the request phase has run and the
/// entries are meaningful. Any other length means it has not, which is
/// the normal state during a `StreamBuffer` pre-read: that runs the
/// request-body hooks *before* the request phase, so there is nothing to
/// gate on and every eligible filter must run.
///
/// [`executed_filter_indices`]: HttpFilterContext::executed_filter_indices
/// [`execute_http_request`]: FilterPipeline::execute_http_request
fn request_phase_tracked(ctx: &HttpFilterContext<'_>, filter_count: usize) -> bool {
    ctx.executed_filter_indices.len() == filter_count
}

/// Whether a filter was bypassed during the request phase and so must
/// also be bypassed for body hooks.
///
/// Mirrors the rule [`execute_http_response`] applies to response
/// headers: a filter that branch control flow skipped over (via
/// `SkipTo` or a terminal branch) has not seen the request, so handing
/// it the body would run half a filter's lifecycle.
///
/// [`execute_http_response`]: FilterPipeline::execute_http_response
fn skipped_in_request_phase(ctx: &HttpFilterContext<'_>, tracked: bool, idx: usize) -> bool {
    tracked && ctx.executed_filter_indices.get(idx) == Some(&false)
}

// -----------------------------------------------------------------------------
// Response Header Loan
// -----------------------------------------------------------------------------

/// The context's response header, lent out while body hooks read it shared.
///
/// Body hooks take `&mut` context while `response_conditions` read the
/// header, so the header leaves the context for the call. Holding the
/// context and the header in separate fields lets both borrows coexist;
/// `Drop` puts the header back, so a hook that unwinds or a cancelled call
/// cannot leave the context without it.
struct ResponseHeaderLoan<'borrow, 'ctx> {
    /// The context the header was taken from.
    context: &'borrow mut HttpFilterContext<'ctx>,
    /// The header, returned to `context` on drop.
    header: Option<&'ctx mut crate::context::Response>,
}

impl<'borrow, 'ctx> ResponseHeaderLoan<'borrow, 'ctx> {
    /// Take the header out of `context` until the loan drops.
    fn new(context: &'borrow mut HttpFilterContext<'ctx>) -> Self {
        let header = context.response_header.take();
        Self { context, header }
    }
}

impl Drop for ResponseHeaderLoan<'_, '_> {
    fn drop(&mut self) {
        self.context.response_header = self.header.take();
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "test setup")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines, reason = "tests")]
mod replay_writer_tests {
    use std::sync::Arc;

    use crate::{BodyAccess, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext};

    /// Distinguish a main-path writer from a selected-only writer.
    struct Writer {
        selected_only: bool,
    }

    #[async_trait::async_trait]
    impl HttpFilter for Writer {
        fn name(&self) -> &'static str {
            "replay_test_writer"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn request_body_access(&self) -> BodyAccess {
            if self.selected_only {
                BodyAccess::None
            } else {
                BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
            }
        }

        fn selected_upstream_request_body_access(&self) -> BodyAccess {
            if self.selected_only {
                BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
            } else {
                BodyAccess::None
            }
        }
    }

    fn pipeline(selected_only: bool) -> crate::FilterPipeline {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "replay_test_writer",
                FilterFactory::Http(Arc::new(move |_| Ok(Box::new(Writer { selected_only })))),
            )
            .unwrap();
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(
            "- filter: replay_test_writer\n  conditions:\n    - when:\n        headers:\n          x-enable-writer: yes\n"
        ).unwrap();
        crate::FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    #[tokio::test]
    async fn writer_query_uses_executed_indices_and_body_done() {
        let pipeline = pipeline(false);
        let mut request = crate::test_utils::make_request(http::Method::POST, "/");
        let mut skipped = crate::test_utils::make_filter_context(&request);
        assert!(matches!(
            pipeline.execute_http_request(&mut skipped).await.unwrap(),
            FilterAction::Continue
        ));
        assert!(
            !pipeline.has_eligible_request_body_writer(&skipped.executed_filter_indices, &skipped.body_done_indices),
            "a conditionally skipped writer cannot run"
        );
        drop(skipped);
        request.headers.insert("x-enable-writer", "yes".parse().unwrap());
        let mut enabled = crate::test_utils::make_filter_context(&request);
        assert!(matches!(
            pipeline.execute_http_request(&mut enabled).await.unwrap(),
            FilterAction::Continue
        ));
        assert!(
            pipeline.has_eligible_request_body_writer(&enabled.executed_filter_indices, &enabled.body_done_indices),
            "the enabled writer can run"
        );
        assert!(
            !pipeline.has_eligible_request_body_writer(&enabled.executed_filter_indices, &[true]),
            "a completed writer cannot run again"
        );
        assert!(
            pipeline.has_eligible_request_body_writer(&[], &[]),
            "untracked execution is conservative"
        );
    }

    #[test]
    fn selected_only_writer_is_not_a_main_body_writer() {
        let pipeline = pipeline(true);
        assert!(!pipeline.has_eligible_request_body_writer(&[true], &[]));
    }
}
