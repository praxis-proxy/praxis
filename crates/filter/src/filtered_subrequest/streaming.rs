// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Pull-based streaming body for a filtered sub-request's response.
//!
//! Pulls upstream chunks through the sub-request pipeline's response-body
//! filters, accumulates state in the owned [`FilteredSubrequestContinuation`],
//! and runs the completion lifecycle exactly once after upstream EOF.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use bytes::Bytes;
use praxis_core::subrequest::SubResponseBody;
use tracing::warn;

use super::{
    continuation::FilteredSubrequestContinuation,
    transport::{is_step_deadline, termination_cause},
};
use crate::{
    FilterError, StreamTermination, StreamTerminationCause, actions::StreamingResponseBody,
    context::PendingStreamChunks, extensions::RequestExtensions,
};

/// Present only while a cancelled streaming sub-request runs its completion
/// body hooks. Their output is discarded, but earlier chunks or response
/// headers may already have been delivered. Filters that remember stream
/// delivery must ignore this synthetic completion pass while preserving any
/// delivery evidence recorded before suppression.
#[derive(Clone, Copy, Debug)]
pub struct StreamBodySuppressed;

/// The streaming callout's response exceeded its configured byte ceiling.
///
/// Callers can downcast a [`FilterError`] to this type to distinguish a body
/// limit from an upstream stream failure.
#[derive(Debug, thiserror::Error)]
#[error("filtered_subrequest: streaming response exceeds configured body limit ({limit} bytes)")]
pub struct CalloutResponseTooLarge {
    /// Configured cumulative response byte ceiling.
    pub limit: usize,
}

/// One logical callback output, paired with its own independent byte charges.
struct PendingOutput {
    /// Remaining bytes of this logical output chunk.
    body: Bytes,
    /// Unsent bytes remain prepared rather than committed.
    #[cfg(feature = "bandwidth")]
    plan: Option<crate::PaceReservation>,
}

impl PendingOutput {
    /// Generated output has its own charge, independent of the callback body.
    fn generated(
        body: Bytes,
        #[cfg_attr(
            not(feature = "bandwidth"),
            expect(unused_variables, reason = "only bandwidth uses schedules")
        )]
        extensions: &RequestExtensions,
    ) -> Self {
        #[cfg(feature = "bandwidth")]
        let plan = crate::bandwidth::generated_download_plan(extensions, u64::try_from(body.len()).unwrap_or(u64::MAX));
        Self {
            body,
            #[cfg(feature = "bandwidth")]
            plan,
        }
    }

    /// Settle only the bounded prefix being returned to the streaming consumer.
    #[cfg_attr(
        not(feature = "bandwidth"),
        expect(clippy::unused_async, reason = "only bandwidth admission waits")
    )]
    async fn next_prefix(
        &mut self,
        #[cfg_attr(
            not(feature = "bandwidth"),
            expect(unused_variables, reason = "only bandwidth admission has a deadline")
        )]
        deadline: Instant,
    ) -> Result<Bytes, FilterError> {
        #[cfg(feature = "bandwidth")]
        if self.body.is_empty() {
            super::pace::finish_plan(self.plan.take(), deadline).await?;
            return Ok(Bytes::new());
        }
        #[cfg(feature = "bandwidth")]
        if let Some(plan) = self.plan.as_mut() {
            let (bytes, permit) = plan.acquire_prefix(self.body.len(), Some(deadline)).await?;
            let prefix = self.body.split_to(bytes);
            permit.commit_bytes(bytes);
            return Ok(prefix);
        }
        Ok(std::mem::take(&mut self.body))
    }
}

/// Completion output remains refundable until its caller selects and pulls it.
pub(crate) struct CompletionOutput {
    /// Separate logical chunks with their original limiter-position charges.
    chunks: VecDeque<PendingOutput>,
    /// Deadline of the exchange or logical response owning these bytes.
    deadline: Instant,
    /// Dropping a release future must not silently skip its output.
    releasing: bool,
}

impl CompletionOutput {
    /// Buffered-step emissions keep their originating schedules until delivery.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn generated(body: Bytes, extensions: &RequestExtensions, deadline: Instant) -> Self {
        Self {
            chunks: VecDeque::from([PendingOutput::generated(body, extensions)]),
            deadline,
            releasing: false,
        }
    }

    /// Preserve a buffered result whose executor already settled its byte charges.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn buffered(body: Bytes) -> Self {
        Self {
            chunks: VecDeque::from([PendingOutput {
                body,
                #[cfg(feature = "bandwidth")]
                plan: None,
            }]),
            deadline: Instant::now(),
            releasing: false,
        }
    }

    /// Remaining logical output for caller-owned byte and retained-state ceilings.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn len_bytes(&self) -> usize {
        self.chunks
            .iter()
            .map(|chunk| chunk.body.len())
            .fold(0, usize::saturating_add)
    }

    /// Copy all output for a buffered hand-off, admitting its charges into `held`.
    #[cfg(feature = "iterative-request-router")]
    #[cfg_attr(
        not(feature = "bandwidth"),
        expect(
            clippy::unused_async,
            clippy::needless_pass_by_ref_mut,
            reason = "only bandwidth output carries charges and waits for admission"
        )
    )]
    pub(crate) async fn collect_into(
        self,
        target: &mut Vec<u8>,
        #[cfg_attr(
            not(feature = "bandwidth"),
            expect(unused_variables, reason = "only bandwidth output carries charges")
        )]
        held: &mut crate::HeldOutput,
    ) -> Result<(), FilterError> {
        for output in self.chunks {
            #[cfg(feature = "bandwidth")]
            if let Some(plan) = output.plan {
                held.admit(plan, self.deadline).await?;
            }
            target.extend_from_slice(&output.body);
        }
        Ok(())
    }

    /// Return one admitted prefix, refunding all unreturned output on abandonment.
    pub(crate) async fn next_chunk(
        &mut self,
        check: impl Fn(usize) -> Result<(), FilterError>,
    ) -> Result<Option<Bytes>, FilterError> {
        if self.releasing {
            self.chunks.clear();
            self.releasing = false;
            return Err("filtered_subrequest: output release was cancelled".into());
        }
        release_output(&mut self.chunks, &mut self.releasing, self.deadline, check).await
    }
}

/// Own queued output on the future so an interrupted wait immediately refunds it.
async fn release_output(
    chunks: &mut VecDeque<PendingOutput>,
    releasing: &mut bool,
    deadline: Instant,
    check: impl Fn(usize) -> Result<(), FilterError>,
) -> Result<Option<Bytes>, FilterError> {
    let mut pending = std::mem::take(chunks);
    while let Some(mut output) = pending.pop_front() {
        check(output.body.len())?;
        *releasing = true;
        let result = output.next_prefix(deadline).await;
        *releasing = false;
        let prefix = result?;
        if !output.body.is_empty() {
            pending.push_front(output);
        }
        if !prefix.is_empty() {
            *chunks = pending;
            return Ok(Some(prefix));
        }
    }
    Ok(None)
}

/// Check the logical output before it can spend a prefix's allowance.
fn check_response_limit(remaining_limit: Option<(usize, usize)>, bytes: usize) -> Result<(), FilterError> {
    if let Some((remaining, limit)) = remaining_limit
        && bytes > remaining
    {
        return Err(Box::new(CalloutResponseTooLarge { limit }));
    }
    Ok(())
}

/// Completion is checked by either the callout or the IRR transition owner.
enum OutputLimitScope {
    /// A callout's remaining bound also applies to its completion hooks.
    IncludingCompletion,
    /// IRR selects completion output before applying its own ceiling.
    #[cfg(feature = "iterative-request-router")]
    ActiveBody,
}

/// Streaming body implementation for a filtered sub-request's response.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each in-progress marker guards a different await a dropped pull can interrupt"
)]
pub(crate) struct FilteredStreamingBody {
    /// Upstream streaming body handle. `None` after cancellation.
    upstream: Option<Box<SubResponseBody>>,
    /// Owned state for running the sub-request's response-body filters.
    continuation: FilteredSubrequestContinuation,
    /// Raw body held when the response-header hooks requested bounded buffering.
    buffer: Option<crate::BodyBuffer>,
    /// Whether the stream has finished (EOF or error).
    finished: bool,
    /// Completion-hook body output held until the caller selects a transition.
    deferred_completion_output: Option<CompletionOutput>,
    /// Per-callback local output waiting to be pulled downstream.
    pending_chunks: VecDeque<PendingOutput>,
    /// Callout admission ceiling checked before waiting on any logical output.
    remaining_limit: Option<(usize, usize)>,
    /// Application callouts bound completion here; IRR checks it after transitions.
    limit_scope: OutputLimitScope,
    /// Transport byte ceiling that ended this stream, when it overflowed.
    transport_overflow_limit: Option<usize>,
    /// A cancelled release must not let a later pull skip missing output.
    release_in_progress: bool,
    /// A pull dropped mid-hook must not let a later pull resume a torn pass.
    filter_in_progress: bool,
}

impl FilteredStreamingBody {
    /// Create a new streaming body for a sub-request's response.
    pub(crate) fn new(mut upstream: Box<SubResponseBody>, continuation: FilteredSubrequestContinuation) -> Self {
        // Attach the deadline before the caller can cancel or drop an unread body.
        upstream.cap_stream_deadline(std_instant_to_tokio(continuation.step_deadline));
        let buffer = match continuation.response_body_mode {
            crate::BodyMode::StreamBuffer { max_bytes } => Some(crate::BodyBuffer::new(
                max_bytes.unwrap_or_else(|| continuation.pipeline.response_buffer_limit()),
            )),
            _ => None,
        };
        Self {
            upstream: Some(upstream),
            buffer,
            continuation,
            finished: false,
            deferred_completion_output: None,
            pending_chunks: VecDeque::new(),
            remaining_limit: None,
            limit_scope: OutputLimitScope::IncludingCompletion,
            transport_overflow_limit: None,
            release_in_progress: false,
            filter_in_progress: false,
        }
    }

    /// Consume the body wrapper after EOF and recover its owned step state.
    pub(crate) fn into_continuation(self) -> FilteredSubrequestContinuation {
        self.continuation
    }

    /// Consume a finished body into its continuation and deferred output.
    pub(crate) fn into_finished_parts(self) -> (FilteredSubrequestContinuation, Option<CompletionOutput>) {
        (self.continuation, self.deferred_completion_output)
    }

    /// Exchange extensions with the outer protocol lifecycle.
    fn exchange_extensions(&mut self, extensions: &mut RequestExtensions) {
        std::mem::swap(&mut self.continuation.extensions, extensions);
    }

    /// Run body hooks and report an explicit request to release buffered input.
    ///
    /// A `bounded` pass ends at the step deadline. Recovery from the deadline
    /// itself is not bounded, so terminal emitters can still format it.
    async fn run_step_body_filters(
        &mut self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        bounded: bool,
    ) -> Result<bool, FilterError> {
        // A header-only chain finishes the pass without a hook future, so
        // only chains with body hooks pay for boxing one per chunk.
        let (result, remaining_read_timeout, stream_deadline) = if self.continuation.pipeline.has_response_body_hooks()
        {
            Box::pin(self.run_marked_body_hooks(body, end_of_stream, bounded)).await
        } else {
            self.record_step_body(body.as_ref())
        };

        let action = result?;
        if let crate::actions::FilterAction::Reject(_) = action {
            return Err("filtered_subrequest: step body filter rejected during stream"
                .to_owned()
                .into());
        }
        apply_leftover_read_timeout(&mut self.upstream, remaining_read_timeout);
        apply_leftover_stream_deadline(&mut self.upstream, stream_deadline);
        Ok(matches!(action, crate::FilterAction::Release))
    }

    /// Run one hook pass, marked so a pull dropped mid-hook cancels the body.
    ///
    /// A pass that ends because the step expired, whether the timer fired or
    /// a hook reported it, gives up the output it held back.
    async fn run_marked_body_hooks(
        &mut self,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        bounded: bool,
    ) -> StepBodyPass {
        let step_deadline = self.continuation.step_deadline;
        let pass = {
            let marked = HookPassMark::start(self);
            let pass = marked.body.run_step_body_hooks(body, end_of_stream);
            let pass = if bounded {
                let timed = tokio::time::timeout_at(std_instant_to_tokio(step_deadline), pass).await;
                super::on_time(timed, step_deadline)
            } else {
                Some(pass.await)
            };
            marked.finish();
            pass
        };
        self.settle_hook_pass(pass)
    }

    /// Turn a pass that did not finish in time into step expiry, and
    /// classify its error once.
    fn settle_hook_pass(&mut self, pass: Option<StepBodyPass>) -> StepBodyPass {
        let (result, read_timeout, stream_deadline) = pass.unwrap_or_else(|| {
            let expired = praxis_core::subrequest::SubRequestError::DeadlineExceeded;
            (Err(expired.into()), None, None)
        });
        (
            result.map_err(|error| self.classify_hook_error(error)),
            read_timeout,
            stream_deadline,
        )
    }

    /// Decide once whether a failed pass hit the step deadline.
    ///
    /// Callers then match on the error type alone, so cleanup and dispatch
    /// cannot disagree when the clock passes the deadline in between. A
    /// hook's own nested timeout while the step has time left becomes an
    /// ordinary filter failure.
    fn classify_hook_error(&mut self, error: FilterError) -> FilterError {
        if !is_step_deadline(&*error) {
            return error;
        }
        if Instant::now() < self.continuation.step_deadline {
            return format!(
                "filtered_subrequest: response body hook reported a deadline with step time left ({error})"
            )
            .into();
        }
        self.discard_withheld_output();
        error
    }

    /// Refund the download charges of output the hooks held back and drop
    /// their emitted chunks, so only an explicit recovery can emit and charge.
    fn discard_withheld_output(&mut self) {
        #[cfg(feature = "bandwidth")]
        crate::BandwidthLimitFilter::discard_buffered_download(&mut self.continuation.extensions);
        if let Some(pending) = self.continuation.extensions.get_mut::<PendingStreamChunks>() {
            drop(pending.drain_chunks());
        }
    }

    /// Lend the response context to the body hooks for one pass.
    async fn run_step_body_hooks(&mut self, body: &mut Option<Bytes>, end_of_stream: bool) -> StepBodyPass {
        let mut loan = self.continuation.lend_response_context();
        let result = loan
            .pipeline
            .execute_http_response_body_with_response_header(
                &mut loan.context,
                body,
                end_of_stream,
                Some(loan.response),
            )
            .await;
        (
            result,
            leftover_stream_read_timeout(&mut loan.context),
            leftover_stream_deadline(&mut loan.context),
        )
    }

    /// The same pass for a chain without body hooks, which never suspends.
    fn record_step_body(&mut self, body: Option<&Bytes>) -> StepBodyPass {
        let mut loan = self.continuation.lend_response_context();
        let result = Ok(loan.pipeline.record_response_body(&mut loan.context, body));
        (
            result,
            leftover_stream_read_timeout(&mut loan.context),
            leftover_stream_deadline(&mut loan.context),
        )
    }

    /// Run the sub-request's completion lifecycle exactly once.
    ///
    /// On clean EOF the hooks receive the retained entity. On suppression or
    /// failure they receive the termination marker and no partial entity.
    async fn complete_step(&mut self, end: StepEnd) -> Result<Option<Bytes>, FilterError> {
        if self.continuation.completed {
            return Ok(None);
        }
        self.continuation.completed = true;
        let buffer = self.buffer.take();
        let mut body = if end == StepEnd::Eof {
            buffer.and_then(|buffer| {
                // The pipeline counts the frozen entity at EOF after observing its individual chunks.
                self.continuation.response_body_bytes = 0;
                (buffer.total_bytes() != 0).then(|| buffer.freeze())
            })
        } else {
            // Only an explicit recovery may emit and charge a new completion body.
            self.discard_withheld_output();
            None
        };
        let bounded = end != StepEnd::StepDeadline;
        self.run_step_body_filters(&mut body, true, bounded).await?;
        Ok(body)
    }

    /// Handle a chunk received from the upstream.
    async fn filter_upstream_chunk(&mut self, chunk: Bytes) -> Result<Option<Bytes>, FilterError> {
        let mut body = Some(chunk);
        let release = self.run_step_body_filters(&mut body, false, true).await?;
        if self.buffer.is_some() {
            if release {
                self.continuation.response_body_mode = crate::BodyMode::Stream;
                return Ok(self.buffer.take().map(crate::BodyBuffer::freeze));
            }
            return Ok(None);
        }
        Ok(body)
    }

    /// Collect emitted and callback bytes without confusing their independent charges.
    fn enqueue_filtered(&mut self, body: Option<Bytes>) {
        let emitted = self
            .continuation
            .extensions
            .get_mut::<PendingStreamChunks>()
            .map_or_else(VecDeque::new, PendingStreamChunks::drain_chunks);
        for body in emitted {
            self.pending_chunks
                .push_back(PendingOutput::generated(body, &self.continuation.extensions));
        }
        self.enqueue_callback(body);
    }

    /// Keep a successful consuming callback's plan even when it has no output.
    fn enqueue_callback(&mut self, body: Option<Bytes>) {
        let body = body.unwrap_or_default();
        #[cfg(feature = "bandwidth")]
        let plan = crate::bandwidth::take_download(&mut self.continuation.extensions);
        #[cfg(feature = "bandwidth")]
        let consumed = plan.as_ref().is_some_and(|plan| plan.remaining() != 0);
        #[cfg(not(feature = "bandwidth"))]
        let consumed = false;
        if !body.is_empty() || consumed {
            self.pending_chunks.push_back(PendingOutput {
                body,
                #[cfg(feature = "bandwidth")]
                plan,
            });
        }
    }

    /// Bound ordinary IRR output while leaving completion to transition selection.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn limit_active_output(&mut self, remaining: usize, limit: usize) {
        self.remaining_limit = Some((remaining, limit));
        self.limit_scope = OutputLimitScope::ActiveBody;
    }

    /// Admit the complete logical output before a wait can consume its allowance.
    fn check_output_limit(&mut self, bytes: usize) -> Result<(), FilterError> {
        check_response_limit(self.remaining_limit, bytes)
            .inspect_err(|_| crate::cancel_download_pace(&mut self.continuation.extensions))
    }

    /// Admit the complete logical chunk before spending any of its allowance.
    ///
    /// A pacing wait that reaches the step deadline ends the step exactly like
    /// an upstream read deadline, so deadline completion and transitions run.
    async fn release_pending(&mut self) -> Result<Option<Bytes>, FilterError> {
        let remaining_limit = self.remaining_limit;
        let released = release_output(
            &mut self.pending_chunks,
            &mut self.release_in_progress,
            self.continuation.step_deadline,
            |bytes| check_response_limit(remaining_limit, bytes),
        )
        .await
        .inspect_err(|_| crate::cancel_download_pace(&mut self.continuation.extensions));
        match released {
            Err(error) if !self.finished && is_step_deadline(&*error) => {
                let deadline = praxis_core::subrequest::SubRequestError::DeadlineExceeded;
                Box::pin(self.handle_upstream_error(deadline, StepEnd::StepDeadline)).await
            },
            released => released,
        }
    }

    /// Preserve completion charges until the caller selects and releases output.
    fn release_completion(&mut self, body: Option<Bytes>) -> Result<Option<CompletionOutput>, FilterError> {
        let emitted_len = self
            .continuation
            .extensions
            .get::<PendingStreamChunks>()
            .map_or(0, PendingStreamChunks::len_bytes);
        if matches!(self.limit_scope, OutputLimitScope::IncludingCompletion) {
            self.check_output_limit(emitted_len.saturating_add(body.as_ref().map_or(0, Bytes::len)))?;
        }
        self.enqueue_filtered(body);
        Ok((!self.pending_chunks.is_empty()).then(|| CompletionOutput {
            chunks: std::mem::take(&mut self.pending_chunks),
            deadline: self.continuation.step_deadline,
            releasing: false,
        }))
    }

    /// Release a normal callback incrementally, retaining completion output for its caller.
    async fn release_filtered(&mut self, body: Option<Bytes>) -> Result<Option<Bytes>, FilterError> {
        if self.finished {
            self.deferred_completion_output = self.release_completion(body)?;
            return Ok(None);
        }
        if self.buffer.is_some() {
            // The download plan accumulates charges per schedule. Leave it unspent until
            // the consumer can pull the released prefix or selected completion output.
            return Ok(None);
        }
        self.enqueue_filtered(body);
        Box::pin(self.release_pending()).await
    }

    /// End the step after a chunk's body hooks failed.
    ///
    /// A hook that outlived the step deadline ends the step like an upstream
    /// read deadline, so deadline completion runs instead of filter failure.
    async fn handle_chunk_error(&mut self, error: FilterError) -> Result<Option<Bytes>, FilterError> {
        if is_step_deadline(&*error) {
            let deadline = praxis_core::subrequest::SubRequestError::DeadlineExceeded;
            return Box::pin(self.handle_upstream_error(deadline, StepEnd::StepDeadline)).await;
        }
        Box::pin(self.handle_filter_error(error)).await
    }

    /// Complete the step after a response-body filter failure.
    async fn handle_filter_error(&mut self, error: FilterError) -> Result<Option<Bytes>, FilterError> {
        warn!("filtered_subrequest: response body filter failed: {error}");
        if let Some(upstream_body) = self.upstream.take() {
            (*upstream_body).cancel().await;
        }
        self.continuation
            .extensions
            .insert(StreamTermination::new(StreamTerminationCause::Filter));
        crate::cancel_download_pace(&mut self.continuation.extensions);
        let completion = match self.complete_step(StepEnd::Abnormal).await {
            Err(completion_error) if is_step_deadline(&*completion_error) => {
                self.record_expired_completion();
                return Ok(None);
            },
            completion => completion.map_err(|completion_error| -> FilterError {
                format!(
                    "filtered_subrequest: response filter failed ({error}); completion also failed ({completion_error})"
                )
                .into()
            })?,
        };
        self.finished = true;
        self.deferred_completion_output = self.paced_completion(completion)?;
        Ok(None)
    }

    /// Handle upstream EOF.
    async fn handle_upstream_eof(&mut self) -> Result<Option<Bytes>, FilterError> {
        #[cfg(feature = "chain-binding")]
        if let Some(observation) = self.continuation.stream_health.take() {
            observation.finish(false);
        }
        self.finished = true;
        let completion = match self.complete_step(StepEnd::Eof).await {
            Err(error) if is_step_deadline(&*error) => return Box::pin(self.expire_completion()).await,
            completion => completion.inspect_err(|_| crate::cancel_download_pace(&mut self.continuation.extensions))?,
        };
        self.deferred_completion_output = self.release_completion(completion)?;
        Ok(None)
    }

    /// End a stream whose completion pass outlived the step deadline.
    ///
    /// That pass was the step's one completion, so no recovery pass follows:
    /// the unhandled termination reports the deadline to the caller.
    async fn expire_completion(&mut self) -> Result<Option<Bytes>, FilterError> {
        if let Some(upstream_body) = self.upstream.take() {
            end_upstream(upstream_body, true).await;
        }
        self.record_expired_completion();
        Ok(None)
    }

    /// Record the deadline as the stream's unhandled termination once the
    /// upstream is gone.
    fn record_expired_completion(&mut self) {
        self.finished = true;
        crate::cancel_download_pace(&mut self.continuation.extensions);
        self.continuation
            .extensions
            .insert(StreamTermination::new(StreamTerminationCause::DeadlineExceeded));
    }

    /// Classify how an upstream read error ends the step.
    ///
    /// Only the step deadline itself earns unbounded recovery. The upstream
    /// enforces the earliest of the step deadline, `max_stream_duration` and
    /// any hook cap, so its `DeadlineExceeded` is the step's only when the
    /// step deadline is what bound it. The deadlines decide, not the clock:
    /// the read can return late, after its cleanup.
    fn upstream_step_end(&self, error: &praxis_core::subrequest::SubRequestError) -> StepEnd {
        if !matches!(error, praxis_core::subrequest::SubRequestError::DeadlineExceeded) {
            return StepEnd::Abnormal;
        }
        let step_deadline = std_instant_to_tokio(self.continuation.step_deadline);
        let bound_by_step = self
            .upstream
            .as_ref()
            .and_then(|upstream| upstream.stream_deadline())
            .is_some_and(|deadline| deadline >= step_deadline);
        if bound_by_step {
            StepEnd::StepDeadline
        } else {
            StepEnd::Abnormal
        }
    }

    /// Handle an upstream error, ending the step as `end` says.
    async fn handle_upstream_error(
        &mut self,
        e: praxis_core::subrequest::SubRequestError,
        end: StepEnd,
    ) -> Result<Option<Bytes>, FilterError> {
        #[cfg(feature = "chain-binding")]
        if let Some(observation) = self.continuation.stream_health.take()
            && endpoint_fault(&e)
        {
            observation.finish(true);
        }
        if let praxis_core::subrequest::SubRequestError::ResponseTooLarge { limit, .. } = &e {
            self.transport_overflow_limit = Some(*limit);
        }
        if let Some(upstream_body) = self.upstream.take() {
            let expired = matches!(e, praxis_core::subrequest::SubRequestError::DeadlineExceeded);
            end_upstream(upstream_body, expired).await;
        }
        self.continuation
            .extensions
            .insert(StreamTermination::new(termination_cause(&e)));
        let completion = match self.complete_step(end).await {
            Err(error) if is_step_deadline(&*error) => {
                self.record_expired_completion();
                return Ok(None);
            },
            completion => completion.inspect_err(|_| crate::cancel_download_pace(&mut self.continuation.extensions))?,
        };
        self.finished = true;
        self.deferred_completion_output = self.paced_completion(completion)?;
        Ok(None)
    }

    /// Wait for a completion chunk that will be released, or refund one that will not.
    fn paced_completion(&mut self, completion: Option<Bytes>) -> Result<Option<CompletionOutput>, FilterError> {
        let output = self.handled_completion_output(completion);
        let handled = self
            .continuation
            .extensions
            .get::<StreamTermination>()
            .is_some_and(StreamTermination::is_handled);
        if handled {
            self.release_completion(output)
        } else {
            crate::cancel_download_pace(&mut self.continuation.extensions);
            Ok(None)
        }
    }

    /// Read the next upstream chunk, preserving its transport error.
    async fn read_upstream_chunk(
        &mut self,
    ) -> Result<Result<Option<Bytes>, praxis_core::subrequest::SubRequestError>, FilterError> {
        let upstream = self
            .upstream
            .as_mut()
            .ok_or_else(|| -> FilterError { "filtered_subrequest: upstream already consumed".to_owned().into() })?;
        // Let SubResponseBody observe the absolute step deadline itself.
        // An outer timeout here drops its future before the body can run
        // its timeout cleanup and record DeadlineExceeded on the CLIENT
        // span. The body also enforces its own read/idle limits, so this
        // cap is the single authoritative bound for the next read.
        Ok(upstream.next_chunk().await)
    }

    /// Expose an abnormal completion body only when a filter explicitly
    /// converted the failure into a valid terminal sequence.
    fn handled_completion_output(&self, completion: Option<Bytes>) -> Option<Bytes> {
        self.continuation
            .extensions
            .get::<StreamTermination>()
            .is_some_and(StreamTermination::is_handled)
            .then_some(completion)
            .flatten()
            .filter(|bytes| !bytes.is_empty())
    }

    /// Retain the raw chunk while leaving it available to hooks that can release the prefix.
    fn retain_upstream_chunk(
        &mut self,
        chunk: Option<Bytes>,
    ) -> Result<Option<Bytes>, praxis_core::subrequest::SubRequestError> {
        if let (Some(buffer), Some(bytes)) = (self.buffer.as_mut(), chunk.as_ref()) {
            buffer.push(bytes.clone()).map_err(|overflow| {
                praxis_core::subrequest::SubRequestError::ResponseTooLarge {
                    actual: overflow.attempted,
                    limit: overflow.limit,
                }
            })?;
        }
        Ok(chunk)
    }

    /// Pull until a body filter produces output or the upstream finishes.
    async fn pull_filtered(&mut self) -> Result<Option<Bytes>, FilterError> {
        loop {
            let next = Box::pin(self.read_upstream_chunk())
                .await?
                .and_then(|chunk| self.retain_upstream_chunk(chunk));

            let body = match next {
                Ok(Some(chunk)) => match self.filter_upstream_chunk(chunk).await {
                    Ok(bytes) => bytes,
                    Err(error) => return Box::pin(self.handle_chunk_error(error)).await,
                },
                Ok(None) => return self.handle_upstream_eof().await,
                Err(e) => {
                    let end = self.upstream_step_end(&e);
                    return Box::pin(self.handle_upstream_error(e, end)).await;
                },
            };
            let output = Box::pin(self.release_filtered(body)).await?;
            if output.is_some() || self.finished {
                return Ok(output);
            }
        }
    }
}

/// Marks a body hook pass on a [`FilteredStreamingBody`] as in progress.
///
/// A pass dropped mid-hook keeps the mark, so the next pull cancels the body
/// instead of resuming it, and gives up the output and charges it staged.
struct HookPassMark<'a> {
    /// The body whose hooks are running.
    body: &'a mut FilteredStreamingBody,
}

impl<'a> HookPassMark<'a> {
    /// Mark a pass on `body` as started.
    const fn start(body: &'a mut FilteredStreamingBody) -> Self {
        body.filter_in_progress = true;
        Self { body }
    }

    /// Clear the mark once the pass has run to an end.
    fn finish(self) {
        self.body.filter_in_progress = false;
    }
}

impl Drop for HookPassMark<'_> {
    fn drop(&mut self) {
        // The pass future, and with it the context loan, is dropped first,
        // so the staged state is back in the continuation here.
        if self.body.filter_in_progress {
            self.body.discard_withheld_output();
        }
    }
}

#[async_trait]
impl StreamingResponseBody for FilteredStreamingBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, FilterError> {
        if self.release_in_progress {
            self.cancel().await;
            return Err("filtered_subrequest: output release was cancelled".into());
        }
        if self.filter_in_progress {
            self.cancel().await;
            return Err("filtered_subrequest: response body filter was cancelled".into());
        }
        if !self.pending_chunks.is_empty()
            && let Some(chunk) = Box::pin(self.release_pending()).await?
        {
            return Ok(Some(chunk));
        }
        if self.finished {
            return Ok(None);
        }
        self.pull_filtered().await
    }

    async fn suppress(&mut self) -> Result<(), FilterError> {
        if !self.finished {
            self.finished = true;
            if let Some(upstream_body) = self.upstream.take() {
                (*upstream_body).cancel().await;
            }
            self.continuation.extensions.insert(StreamBodySuppressed);
            let completion = self.complete_step(StepEnd::Abnormal).await;
            crate::cancel_download_pace(&mut self.continuation.extensions);
            let _ = self.continuation.extensions.remove::<StreamBodySuppressed>();
            completion?;
        }
        Ok(())
    }

    async fn cancel(&mut self) {
        self.release_in_progress = false;
        self.filter_in_progress = false;
        self.buffer = None;
        self.pending_chunks.clear();
        self.deferred_completion_output = None;
        self.continuation.extensions.remove::<PendingStreamChunks>();
        crate::cancel_bandwidth(&mut self.continuation.extensions);
        self.finished = true;
        if let Some(upstream_body) = self.upstream.take() {
            (*upstream_body).cancel().await;
        }
    }

    fn swap_extensions(&mut self, extensions: &mut RequestExtensions) {
        self.exchange_extensions(extensions);
    }
}

/// How the step's one completion pass ends the stream.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StepEnd {
    /// Clean upstream EOF: the hooks receive the retained entity.
    Eof,
    /// Suppression, or a failure while the step had budget left: completion
    /// keeps the remaining budget, even once it is spent.
    Abnormal,
    /// The step deadline ended the stream: recovery runs unbounded so
    /// terminal emitters can still format it.
    StepDeadline,
}

/// One body-filter pass: its outcome and the read limits its hooks left.
type StepBodyPass = (
    Result<crate::FilterAction, FilterError>,
    Option<Duration>,
    Option<Instant>,
);

/// Leftover per-read timeout from this body-filter pass.
///
/// Prefers [`crate::HttpFilterContext::cap_stream_read_timeout`], which recaps
/// the live body. A reconstructed `ctx.upstream` is only a fallback for
/// filters that still mutate the detached peer.
fn leftover_stream_read_timeout(ctx: &mut crate::filter::HttpFilterContext<'_>) -> Option<Duration> {
    ctx.take_stream_read_timeout_cap()
        .or_else(|| ctx.upstream.as_ref().and_then(|peer| peer.connection.read_timeout))
}

/// Copy leftover budget onto the live streaming body after body filters.
fn apply_leftover_read_timeout(body: &mut Option<Box<SubResponseBody>>, leftover: Option<Duration>) {
    if let Some(timeout) = leftover
        && let Some(upstream) = body.as_mut()
    {
        upstream.cap_read_timeout(timeout);
    }
}

/// Take the absolute stream deadline requested by the current body-filter pass.
fn leftover_stream_deadline(ctx: &mut crate::filter::HttpFilterContext<'_>) -> Option<Instant> {
    ctx.take_stream_deadline_cap()
}

/// Convert the filter context's standard monotonic instant to Tokio's instant
/// without sampling either clock.
///
/// Tokio's direct conversion preserves the supplied absolute cutoff, including
/// when Tokio's clock is paused in a test.
fn std_instant_to_tokio(deadline: Instant) -> tokio::time::Instant {
    tokio::time::Instant::from_std(deadline)
}

/// Tear down the upstream, recording a step expiry as a deadline, not a cancel.
fn end_upstream(upstream: Box<SubResponseBody>, expired: bool) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
    if expired {
        Box::pin(upstream.expire())
    } else {
        Box::pin(upstream.cancel())
    }
}

/// Apply an absolute stream deadline to the live response body.
fn apply_leftover_stream_deadline(body: &mut Option<Box<SubResponseBody>>, deadline: Option<Instant>) {
    if let Some(deadline) = deadline
        && let Some(upstream) = body.as_mut()
    {
        upstream.cap_stream_deadline(std_instant_to_tokio(deadline));
    }
}

/// Single-round streaming body handed back to an application callout.
///
/// Wraps [`FilteredStreamingBody`] and closes the two gaps a bare wrapper would
/// leave for a caller that only pulls [`next_chunk`](StreamingResponseBody::next_chunk):
///
/// - At upstream EOF the inner body withholds its completion output (a terminal SSE event, a closing bracket) in favor
///   of `into_finished_parts`. This adapter drains and emits it before yielding the terminal `None`, so the chain's
///   last bytes are not silently dropped.
/// - An upstream termination the chain did not convert into a valid terminal sequence is surfaced as an error after
///   already-emitted chunks drain, rather than passing off a truncated stream as a clean end.
///
/// It also enforces the callout's response byte ceiling across emitted chunks.
/// This is the single-step analog of the iterative request router's
/// `IrrStreamingSession`; it has no transitions because a callout runs exactly
/// one bound chain.
pub(crate) struct CalloutStreamingBody {
    /// Active upstream-backed body; `None` once completion has been drained.
    inner: Option<FilteredStreamingBody>,
    /// Completion chunks queued ahead of the terminal `None`.
    pending: VecDeque<Bytes>,
    /// Selected completion bytes are paced only when pulled.
    pending_completion: Option<CompletionOutput>,
    /// Extensions recovered after `inner` is consumed, for `swap_extensions`.
    held_extensions: Option<RequestExtensions>,
    /// Error surfaced after `pending` drains (unhandled termination).
    deferred_error: Option<FilterError>,
    /// Cumulative emitted bytes, checked against `max_response_bytes`.
    emitted_bytes: usize,
    /// Response byte ceiling for the logical stream.
    max_response_bytes: usize,
    /// Whether the terminal `None` has been reached.
    finished: bool,
}

impl CalloutStreamingBody {
    /// Wrap an opened streaming body with completion flushing and a byte ceiling.
    pub(crate) fn new(inner: FilteredStreamingBody, max_response_bytes: usize) -> Self {
        Self {
            inner: Some(inner),
            pending: VecDeque::new(),
            pending_completion: None,
            held_extensions: None,
            deferred_error: None,
            emitted_bytes: 0,
            max_response_bytes,
            finished: false,
        }
    }

    /// Set the remaining ceiling before the inner body can pace or emit bytes.
    async fn next_bounded_chunk(&mut self) -> Result<Option<Bytes>, FilterError> {
        let result = {
            let inner = self
                .inner
                .as_mut()
                .ok_or_else(|| -> FilterError { "filtered_subrequest: streaming body has no active source".into() })?;
            inner.remaining_limit = Some((
                self.max_response_bytes.saturating_sub(self.emitted_bytes),
                self.max_response_bytes,
            ));
            inner.next_chunk().await
        };
        if result.is_err() {
            self.finished = true;
            self.finish_request_completion();
        }
        result
    }

    /// Account one outgoing chunk against the response byte ceiling, ending the
    /// stream if it does not fit.
    ///
    /// A breach is *terminal*. The rejected chunk is never emitted, so
    /// `emitted_bytes` does not advance; without marking the stream finished a
    /// caller that polled again would resume around the hole and keep delivering
    /// later chunks against the stale count, handing the consumer a body with a
    /// gap in it instead of an error-terminated stream. Marking it finished and
    /// dropping queued chunks makes the next poll report end-of-stream, matching
    /// the `deferred_error` arm of [`next_chunk`](CalloutStreamingBody::next_chunk).
    ///
    /// The inner body is deliberately left in place: tearing it down here would
    /// have to drop the upstream synchronously, whereas a subsequent
    /// [`cancel`](CalloutStreamingBody::cancel) or
    /// [`suppress`](CalloutStreamingBody::suppress) can still cancel it
    /// asynchronously and recover the parent extensions.
    fn checked(&mut self, chunk: Bytes) -> Result<Option<Bytes>, FilterError> {
        let outcome = self.account(chunk);
        if outcome.is_err() {
            self.finished = true;
            self.pending.clear();
            self.pending_completion = None;
            self.finish_request_completion();
        }
        outcome
    }

    /// Add `chunk` to the emitted-byte total, rejecting a counter overflow or a
    /// breach of the response ceiling.
    fn account(&mut self, chunk: Bytes) -> Result<Option<Bytes>, FilterError> {
        let total = self
            .emitted_bytes
            .checked_add(chunk.len())
            .ok_or_else(|| -> FilterError {
                Box::new(CalloutResponseTooLarge {
                    limit: self.max_response_bytes,
                })
            })?;
        if total > self.max_response_bytes {
            return Err(Box::new(CalloutResponseTooLarge {
                limit: self.max_response_bytes,
            }));
        }
        self.emitted_bytes = total;
        Ok(Some(chunk))
    }

    /// Dispatch an observed terminal error while keeping the transport available for cancellation.
    fn finish_request_completion(&mut self) {
        if let Some(inner) = self.inner.as_mut()
            && inner.continuation.completion.is_some()
        {
            // Suppression may still cancel the transport, but it must not run
            // another body hook after terminal notification released state.
            inner.continuation.completed = true;
            self.finished = true;
            inner.continuation.finish_request_completion();
        }
    }

    /// Finish deferred observers after output drains, retaining error bodies for cancellation.
    fn finish_drained(&mut self) {
        if let Some(inner) = self
            .inner
            .take_if(|inner| inner.finished && inner.continuation.completion.is_some())
        {
            self.held_extensions = Some(inner.into_continuation().into_parent_extensions());
        }
    }

    /// Hold an observer's context until buffered terminal output is read or dropped.
    fn defer_completion_for_pending_output(&mut self) -> bool {
        let Some(inner) = self.inner.as_mut() else {
            return false;
        };
        let continuation = &mut inner.continuation;
        if continuation.completion.is_none()
            || continuation
                .extensions
                .get::<StreamTermination>()
                .is_some_and(|termination| !termination.is_handled())
        {
            return false;
        }
        // Upstream EOF ends admission even if a final local chunk remains.
        #[cfg(feature = "chain-binding")]
        drop(continuation.lease.take());
        if let Some(chunks) = continuation.extensions.remove::<PendingStreamChunks>() {
            self.pending.extend(chunks.into_chunks());
        }
        self.pending_completion = inner.deferred_completion_output.take();
        self.finished = !self.pending.is_empty() || self.pending_completion.is_some();
        self.finished
    }

    /// Consume the inner body at EOF, queueing completion output or recording an
    /// unhandled termination to surface after buffered chunks drain.
    fn drain_completion(&mut self) -> Result<(), FilterError> {
        if self.defer_completion_for_pending_output() {
            return Ok(());
        }
        let transport_overflow_limit = self.inner.as_ref().and_then(|inner| inner.transport_overflow_limit);
        let (continuation, completion_output) = self
            .inner
            .take()
            .ok_or_else(|| -> FilterError { "filtered_subrequest: streaming body already consumed".into() })?
            .into_finished_parts();
        let completion = continuation.into_completion();
        self.held_extensions = Some(completion.extensions);
        if let Some(termination) = completion.termination.filter(|t| !t.is_handled()) {
            let cause = termination.cause();
            self.deferred_error = Some(match transport_overflow_limit {
                Some(limit) if cause == StreamTerminationCause::ResponseTooLarge => {
                    Box::new(CalloutResponseTooLarge { limit })
                },
                _ => Box::new(cause),
            });
            return Ok(());
        }
        self.pending.extend(completion.pending_chunks);
        self.pending_completion = completion_output;
        self.finished = true;
        Ok(())
    }

    /// Drain selected completion only when the consumer requests another prefix.
    async fn next_pending(&mut self) -> Result<Option<Bytes>, FilterError> {
        if let Some(chunk) = self.pending.pop_front() {
            return self.checked(chunk);
        }
        let limit = (
            self.max_response_bytes.saturating_sub(self.emitted_bytes),
            self.max_response_bytes,
        );
        if let Some(completion) = self.pending_completion.as_mut() {
            let result = completion
                .next_chunk(|bytes| check_response_limit(Some(limit), bytes))
                .await;
            if result.is_err() {
                self.finished = true;
                self.pending_completion = None;
                self.finish_request_completion();
            }
            if let Some(chunk) = result? {
                return self.checked(chunk);
            }
            self.pending_completion = None;
        }
        Ok(None)
    }
}

#[async_trait]
impl StreamingResponseBody for CalloutStreamingBody {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, FilterError> {
        loop {
            if let Some(chunk) = self.next_pending().await? {
                return Ok(Some(chunk));
            }
            if let Some(error) = self.deferred_error.take() {
                self.finished = true;
                self.inner = None;
                return Err(error);
            }
            if self.finished {
                self.finish_drained();
                return Ok(None);
            }
            let chunk = self.next_bounded_chunk().await?;
            match chunk {
                Some(chunk) => return self.checked(chunk),
                None => self.drain_completion()?,
            }
        }
    }

    async fn suppress(&mut self) -> Result<(), FilterError> {
        self.pending.clear();
        self.pending_completion = None;
        self.deferred_error = None;
        // Recover the parent extensions before propagating any completion error:
        // the completion lifecycle writes them back into the continuation even
        // when a body filter rejects, so `held_extensions` must be populated on
        // every path out (matching `cancel` and `drain_completion`). `inner`
        // stays in `self` across the await, so a dropped suppression leaves it
        // for `cancel` to recover.
        let outcome = match self.inner.as_mut() {
            Some(inner) => inner.suppress().await,
            None => Ok(()),
        };
        if let Some(inner) = self.inner.take() {
            self.held_extensions = Some(inner.into_continuation().into_parent_extensions());
        }
        self.finished = true;
        outcome
    }

    async fn cancel(&mut self) {
        self.pending.clear();
        self.pending_completion = None;
        self.deferred_error = None;
        if let Some(mut inner) = self.inner.take() {
            inner.cancel().await;
            self.held_extensions = Some(inner.into_continuation().into_parent_extensions());
        }
        self.finished = true;
    }

    async fn cancel_with_extensions(&mut self, extensions: &mut RequestExtensions) {
        if self
            .inner
            .as_ref()
            .is_some_and(|inner| inner.continuation.completion.is_some())
        {
            // Lend the extensions for synchronous completion. Give them back
            // before awaiting transport cancellation, which can itself be dropped.
            self.swap_extensions(extensions);
            self.finish_request_completion();
            self.swap_extensions(extensions);
        }
        self.cancel().await;
    }

    fn swap_extensions(&mut self, extensions: &mut RequestExtensions) {
        if let Some(inner) = self.inner.as_mut() {
            inner.swap_extensions(extensions);
        } else if let Some(held) = self.held_extensions.as_mut() {
            std::mem::swap(held, extensions);
        }
    }
}

/// Whether a stream error says something about the endpoint.
///
/// The caller's own limits, the response ceiling and the step deadline, are
/// not the endpoint's failures. A stream idle timeout is: the endpoint sent
/// its headers and then nothing for the whole idle window.
#[cfg(feature = "chain-binding")]
fn endpoint_fault(error: &praxis_core::subrequest::SubRequestError) -> bool {
    !matches!(
        error,
        praxis_core::subrequest::SubRequestError::ResponseTooLarge { .. }
            | praxis_core::subrequest::SubRequestError::DeadlineExceeded
    )
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "streaming deadline integration setup"
)]
pub(crate) mod tests {
    #[cfg(feature = "bandwidth")]
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::{
        collections::{HashMap, VecDeque},
        sync::Arc,
        time::{Duration, Instant},
    };

    use async_trait::async_trait;
    use bytes::Bytes;
    use http::HeaderMap;
    use praxis_core::subrequest::{StreamLimits, SubRequest, SubRequestClient, SubRequestError};

    #[cfg(feature = "bandwidth")]
    use super::OutputLimitScope;
    use super::{
        CalloutResponseTooLarge, CalloutStreamingBody, CompletionOutput, FilteredStreamingBody, PendingOutput,
        std_instant_to_tokio,
    };

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "into_continuation consumes the body and drops its upstream before the final assertions"
    )]
    async fn cancelling_a_pacing_wait_neither_leaks_output_nor_holds_budget() {
        let (addr, resume, backend) = spawn_continuing_backend().await;
        praxis_tls::provider::install();
        let client = SubRequestClient::new(praxis_core::subrequest::SubRequestConnector::new(1, None));
        let request = SubRequest {
            method: http::Method::GET,
            uri: "/".parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        };
        let response = Box::pin(client.send_streaming(
            &praxis_core::egress::PeerSpec::plain(addr),
            &request,
            Duration::from_secs(5),
            StreamLimits {
                idle_timeout: Duration::from_secs(30),
                max_stream_duration: None,
                max_total_bytes: None,
            },
            None,
        ))
        .await
        .unwrap();
        let snapshot = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&snapshot);
        ctx.response_body_mode = crate::BodyMode::Stream;
        ctx.extensions.insert(crate::context::PendingStreamChunks::new(100));
        ctx.emit_stream_chunk(Bytes::from_static(b"one")).unwrap();
        ctx.emit_stream_chunk(Bytes::from_static(b"two")).unwrap();
        let schedule = crate::bandwidth::Schedule::new(1, 0);
        crate::bandwidth::push_download_schedule(&mut ctx.extensions, Arc::clone(&schedule));
        crate::bandwidth::push_download(&mut ctx.extensions, schedule.prepare(1000));
        let continuation = super::super::continuation::FilteredSubrequestContinuation::capture(
            Arc::new(crate::FilterPipeline::from_filters(vec![])),
            snapshot.clone(),
            crate::Response {
                headers: HeaderMap::new(),
                status: http::StatusCode::OK,
            },
            &mut ctx,
            false,
            Instant::now() + Duration::from_secs(2000),
        );
        drop(ctx);
        let mut body = FilteredStreamingBody::new(Box::new(response.body), continuation);
        let cancelled = tokio::time::timeout(
            Duration::from_millis(50),
            crate::StreamingResponseBody::next_chunk(&mut body),
        )
        .await;
        assert!(cancelled.is_err(), "the body must still be waiting for its reservation");
        resume.send(()).unwrap();
        backend.await.unwrap();
        let resumed = tokio::time::timeout(
            Duration::from_millis(50),
            crate::StreamingResponseBody::next_chunk(&mut body),
        )
        .await;
        let error = resumed
            .expect("an abandoned release must fail immediately")
            .unwrap_err();
        assert!(error.to_string().contains("output release was cancelled"));
        let next = schedule.reserve(1000);
        assert!(
            next.delay() <= Duration::from_secs(1000),
            "cancelling a wait must immediately refund its bytes"
        );
        drop(next);
        crate::StreamingResponseBody::cancel(&mut body).await;
        let completion = body.into_continuation().into_completion();
        assert!(
            completion.pending_chunks.is_empty(),
            "cancelled output must not escape through the continuation"
        );
        drop(completion);
    }


    #[cfg(feature = "bandwidth")]
    pub(crate) fn paced_output(
        rate: u64,
        burst: u64,
        emitted: usize,
        callback: usize,
    ) -> (FilteredStreamingBody, Arc<crate::bandwidth::Schedule>) {
        let snapshot = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&snapshot);
        let schedule = crate::bandwidth::Schedule::new(rate, burst);
        crate::bandwidth::push_download_schedule(&mut ctx.extensions, Arc::clone(&schedule));
        ctx.enable_stream_chunk_emission(10000);
        if emitted != 0 {
            ctx.emit_stream_chunk(Bytes::from(vec![b'e'; emitted])).unwrap();
        }
        if callback != 0 {
            crate::bandwidth::push_download(&mut ctx.extensions, schedule.prepare(u64::try_from(callback).unwrap()));
        }
        let continuation = super::super::continuation::FilteredSubrequestContinuation::capture(
            Arc::new(crate::FilterPipeline::from_filters(vec![])),
            snapshot.clone(),
            crate::Response {
                headers: HeaderMap::new(),
                status: http::StatusCode::OK,
            },
            &mut ctx,
            false,
            Instant::now() + Duration::from_secs(1),
        );
        let mut body = FilteredStreamingBody {
            buffer: None,
            upstream: None,
            continuation,
            finished: false,
            deferred_completion_output: None,
            pending_chunks: VecDeque::new(),
            remaining_limit: None,
            limit_scope: OutputLimitScope::IncludingCompletion,
            transport_overflow_limit: None,
            release_in_progress: false,
            filter_in_progress: false,
        };
        body.enqueue_filtered((callback != 0).then(|| Bytes::from(vec![b'b'; callback])));
        (body, schedule)
    }

    #[cfg(feature = "bandwidth")]
    struct ConsumeResponse {
        empty: bool,
        fail: bool,
    }

    #[cfg(feature = "bandwidth")]
    fn empty_emission_body(
        burst: u64,
        emitted: bool,
        completion: bool,
    ) -> (CalloutStreamingBody, Arc<crate::bandwidth::Schedule>) {
        let (mut inner, schedule) =
            paced_output(1, burst, if emitted { 100 } else { 0 }, if emitted { 0 } else { 100 });
        inner
            .pending_chunks
            .push_front(PendingOutput::generated(Bytes::new(), &inner.continuation.extensions));
        if completion {
            inner.deferred_completion_output = Some(CompletionOutput {
                chunks: std::mem::take(&mut inner.pending_chunks),
                deadline: inner.continuation.step_deadline,
                releasing: false,
            });
            inner.finished = true;
        }
        (CalloutStreamingBody::new(inner, 10), schedule)
    }

    #[cfg(feature = "bandwidth")]
    async fn assert_empty_emission_is_bounded(completion: bool) {
        for burst in [0, 10, 100] {
            for emitted in [false, true] {
                let (mut body, schedule) = empty_emission_body(burst, emitted, completion);
                let result = tokio::time::timeout(
                    Duration::from_millis(50),
                    crate::StreamingResponseBody::next_chunk(&mut body),
                )
                .await;
                let error = result
                    .expect("size rejection must precede pacing after an empty emission")
                    .unwrap_err();
                assert_eq!(error.downcast_ref::<CalloutResponseTooLarge>().unwrap().limit, 10);
                assert_eq!(body.emitted_bytes, 0);
                assert!(!body.inner.as_ref().is_some_and(|inner| inner.release_in_progress));
                crate::StreamingResponseBody::cancel(&mut body).await;
                drop(body);
                if burst != 0 {
                    assert!(
                        schedule.prepare(burst).delay().is_zero(),
                        "an oversized logical output must not spend the burst"
                    );
                }
            }
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn empty_emission_cannot_hide_oversized_active_output() {
        assert_empty_emission_is_bounded(false).await;
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn empty_emission_cannot_hide_oversized_completion_output() {
        assert_empty_emission_is_bounded(true).await;
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn empty_emission_checks_preserve_consumed_input_accounting() {
        for empty in [false, true] {
            let mut body = consuming_body(empty, false);
            let callback = body.filter_upstream_chunk(Bytes::from(vec![b'x'; 1000])).await.unwrap();
            let template = crate::bandwidth::generated_download_plan(&body.continuation.extensions, 1000).unwrap();
            body.enqueue_filtered(callback);
            body.pending_chunks.push_back(PendingOutput::generated(
                Bytes::from(vec![b'e'; 100]),
                &body.continuation.extensions,
            ));
            body.remaining_limit = Some((10, 10));
            let result = tokio::time::timeout(Duration::from_millis(50), body.release_pending()).await;
            let error = result
                .expect("the later oversized chunk must be rejected without pacing it")
                .unwrap_err();
            assert_eq!(error.downcast_ref::<CalloutResponseTooLarge>().unwrap().limit, 10);
            let delay = template.delay();
            assert!(
                delay > Duration::from_secs(900) && delay <= Duration::from_secs(1000),
                "charge exactly the consumed input, excluding the rejected output"
            );
            drop(body);
        }
    }

    #[cfg(feature = "bandwidth")]
    #[async_trait]
    impl crate::HttpFilter for ConsumeResponse {
        fn name(&self) -> &'static str {
            "consume_response_test"
        }

        async fn on_request(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }

        fn response_body_access(&self) -> crate::BodyAccess {
            crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            if !end_of_stream {
                if self.fail {
                    return Err("consuming transform failed".into());
                }
                *body = self.empty.then(Bytes::new);
            }
            Ok(crate::FilterAction::Continue)
        }
    }

    #[cfg(feature = "bandwidth")]
    fn consuming_body(empty: bool, fail: bool) -> FilteredStreamingBody {
        paced_pipeline(vec![Box::new(ConsumeResponse { empty, fail }), download_limiter()])
    }

    #[cfg(feature = "bandwidth")]
    fn download_limiter() -> Box<dyn crate::HttpFilter> {
        let config = serde_yaml::from_str("mode: per_ip\ndownload_bytes_per_sec: 1\nburst_bytes: 1000").unwrap();
        crate::BandwidthLimitFilter::from_config(&config).unwrap()
    }

    #[cfg(feature = "bandwidth")]
    fn paced_pipeline(filters: Vec<Box<dyn crate::HttpFilter>>) -> FilteredStreamingBody {
        let (mut inner, _) = paced_output(1, 1000, 0, 0);
        inner.continuation.pipeline = Arc::new(crate::FilterPipeline::from_filters(
            filters
                .into_iter()
                .enumerate()
                .map(|(id, filter)| {
                    crate::pipeline::filter::PipelineFilter::new(id, crate::AnyFilter::Http(filter), vec![], vec![])
                })
                .collect(),
        ));
        inner.continuation.client_addr = Some(std::net::IpAddr::from([192, 0, 2, 1]));
        inner.continuation.response_body_mode = crate::BodyMode::Stream;
        inner
    }

    #[cfg(all(feature = "bandwidth", feature = "iterative-request-router"))]
    #[test]
    fn active_irr_ceiling_does_not_preempt_completion_transition_selection() {
        let (mut body, schedule) = paced_output(1, 100, 0, 0);
        body.limit_active_output(0, 100);
        crate::bandwidth::push_download(&mut body.continuation.extensions, schedule.prepare(100));
        let output = body
            .release_completion(Some(Bytes::from(vec![b'x'; 100])))
            .unwrap()
            .unwrap();
        assert_eq!(
            output.len_bytes(),
            100,
            "IRR must still select or suppress completion after the step"
        );
        drop(output);
        drop(body);
        assert!(
            schedule.prepare(100).delay().is_zero(),
            "unselected completion is refundable"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn consuming_transforms_charge_input_for_none_and_empty_output() {
        for empty in [false, true] {
            let mut body = consuming_body(empty, false);
            let output = body.filter_upstream_chunk(Bytes::from(vec![b'x'; 1000])).await.unwrap();
            assert!(output.as_ref().is_none_or(Bytes::is_empty));
            let template = crate::bandwidth::generated_download_plan(&body.continuation.extensions, 1000).unwrap();
            body.enqueue_filtered(output);
            assert!(
                body.release_pending().await.unwrap().is_none(),
                "input-only accounting is not a stream chunk"
            );
            assert!(
                template.delay() > Duration::from_secs(900),
                "the successful consuming transform spends its input allowance"
            );
            let output = body.filter_upstream_chunk(Bytes::from(vec![b'x'; 1000])).await.unwrap();
            body.enqueue_filtered(output);
            assert!(
                body.release_pending().await.unwrap().is_none() && body.finished,
                "the second consumed input cannot bypass pacing; its deadline ends the step"
            );
            crate::StreamingResponseBody::cancel(&mut body).await;
            drop(body);
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn failed_or_cancelled_consumption_refunds_the_unadmitted_input() {
        for empty in [false, true] {
            for fail in [false, true] {
                let mut body = consuming_body(empty, fail);
                let result = body.filter_upstream_chunk(Bytes::from(vec![b'x'; 1000])).await;
                let template = crate::bandwidth::generated_download_plan(&body.continuation.extensions, 1000).unwrap();
                if let Err(error) = result {
                    body.handle_filter_error(error).await.unwrap();
                } else {
                    body.enqueue_filtered(result.unwrap());
                }
                crate::StreamingResponseBody::cancel(&mut body).await;
                drop(body);
                assert!(
                    template.delay().is_zero(),
                    "failed or abandoned processing must not spend allowance"
                );
            }
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn abandoned_callback_release_fails_before_later_output() {
        let (inner, schedule) = paced_output(1, 0, 0, 100);
        let mut body = CalloutStreamingBody::new(inner, 10_000);
        tokio::time::timeout(
            Duration::from_millis(10),
            crate::StreamingResponseBody::next_chunk(&mut body),
        )
        .await
        .expect_err("cancel the pending output before admission completes");
        body.inner
            .as_mut()
            .unwrap()
            .enqueue_filtered(Some(Bytes::from_static(b"later")));
        let error = crate::StreamingResponseBody::next_chunk(&mut body).await.unwrap_err();
        assert!(error.to_string().contains("output release was cancelled"));
        assert!(
            crate::StreamingResponseBody::next_chunk(&mut body)
                .await
                .unwrap()
                .is_none()
        );
        assert!(body.inner.as_ref().unwrap().pending_chunks.is_empty());
        assert!(!body.inner.as_ref().unwrap().release_in_progress);
        let delay = schedule.reserve(1).delay();
        drop(body);
        assert!(delay <= Duration::from_secs(1));
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn abandoned_completion_release_errors_instead_of_clean_eof() {
        for emitted in [false, true] {
            let (mut inner, schedule) = paced_output(1, 0, 0, 100);
            inner.pending_chunks.clear();
            crate::bandwidth::push_download(&mut inner.continuation.extensions, schedule.prepare(100));
            if emitted {
                let snapshot = crate::test_utils::make_request(http::Method::GET, "/");
                let mut ctx = crate::test_utils::make_filter_context(&snapshot);
                ctx.enable_stream_chunk_emission(100);
                ctx.emit_stream_chunk(Bytes::from_static(b"emitted completion"))
                    .unwrap();
                inner
                    .continuation
                    .extensions
                    .insert(ctx.extensions.remove::<crate::context::PendingStreamChunks>().unwrap());
            }
            inner.finished = true;
            inner.continuation.completed = true;
            inner
                .release_filtered(Some(Bytes::from_static(b"completion")))
                .await
                .unwrap();
            let mut body = CalloutStreamingBody::new(inner, 10_000);
            tokio::time::timeout(
                Duration::from_millis(10),
                crate::StreamingResponseBody::next_chunk(&mut body),
            )
            .await
            .expect_err("cancel each completion wait before it can release output");
            let error = crate::StreamingResponseBody::next_chunk(&mut body).await.unwrap_err();
            assert!(error.to_string().contains("output release was cancelled"));
            assert!(
                crate::StreamingResponseBody::next_chunk(&mut body)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(body.pending_completion.is_none());
            let delay = schedule.reserve(1).delay();
            drop(body);
            assert!(delay <= Duration::from_secs(1));
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn pacing_deadline_clears_the_release_marker() {
        let (mut body, schedule) = paced_output(1, 0, 0, 100);
        body.continuation.step_deadline = Instant::now();
        assert!(body.release_pending().await.unwrap().is_none());
        assert!(!body.release_in_progress);
        crate::bandwidth::push_download(&mut body.continuation.extensions, schedule.prepare(3));
        let mut completion = body
            .release_completion(Some(Bytes::from_static(b"end")))
            .unwrap()
            .unwrap();
        completion.next_chunk(|_| Ok(())).await.unwrap_err();
        assert!(!completion.releasing);
        assert!(!body.release_in_progress);
    }

    #[cfg(feature = "bandwidth")]
    fn completion_body(
        rate: u64,
        burst: u64,
        bytes: usize,
        emitted: bool,
    ) -> (CalloutStreamingBody, Arc<crate::bandwidth::Schedule>) {
        let (mut inner, schedule) = paced_output(rate, burst, 0, bytes);
        inner.pending_chunks.clear();
        let body = if emitted {
            let snapshot = crate::test_utils::make_request(http::Method::GET, "/");
            let mut ctx = crate::test_utils::make_filter_context(&snapshot);
            ctx.enable_stream_chunk_emission(bytes);
            ctx.emit_stream_chunk(Bytes::from(vec![b'e'; bytes])).unwrap();
            inner
                .continuation
                .extensions
                .insert(ctx.extensions.remove::<crate::context::PendingStreamChunks>().unwrap());
            None
        } else {
            crate::bandwidth::push_download(
                &mut inner.continuation.extensions,
                schedule.prepare(u64::try_from(bytes).unwrap()),
            );
            Some(Bytes::from(vec![b'b'; bytes]))
        };
        inner.continuation.step_deadline = Instant::now() + Duration::from_secs(3000);
        inner.finished = true;
        inner.continuation.completed = true;
        inner.deferred_completion_output = inner.release_completion(body).unwrap();
        (CalloutStreamingBody::new(inner, 10000), schedule)
    }

    #[cfg(feature = "bandwidth")]
    struct DeadlineCompletionFilter {
        emit: bool,
    }

    #[cfg(feature = "bandwidth")]
    #[async_trait]
    impl crate::HttpFilter for DeadlineCompletionFilter {
        fn name(&self) -> &'static str {
            "deadline_completion_test"
        }

        async fn on_request(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }

        fn response_body_access(&self) -> crate::BodyAccess {
            crate::BodyAccess::ReadWrite(crate::BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            ctx: &mut crate::HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            if end_of_stream {
                let recovery = Bytes::from_static(b"timeout completion");
                if self.emit {
                    ctx.emit_stream_chunk(recovery)?;
                } else {
                    *body = Some(recovery);
                }
                assert!(ctx.mark_stream_termination_handled());
            }
            Ok(crate::FilterAction::Continue)
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn deadline_completion_delivers_emitted_output_with_available_burst() {
        let (mut inner, schedule) = paced_output(1, 100, 0, 0);
        inner.continuation.step_deadline = Instant::now() - Duration::from_secs(1);
        inner.continuation.pipeline = Arc::new(crate::FilterPipeline::from_filters(vec![
            crate::pipeline::filter::PipelineFilter::new(
                0,
                crate::AnyFilter::Http(Box::new(DeadlineCompletionFilter { emit: true })),
                vec![],
                vec![],
            ),
        ]));
        inner
            .handle_upstream_error(SubRequestError::DeadlineExceeded, super::StepEnd::StepDeadline)
            .await
            .unwrap();
        let mut body = CalloutStreamingBody::new(inner, 100);
        assert_eq!(
            crate::StreamingResponseBody::next_chunk(&mut body).await.unwrap(),
            Some(Bytes::from_static(b"timeout completion"))
        );
        assert!(
            crate::StreamingResponseBody::next_chunk(&mut body)
                .await
                .unwrap()
                .is_none()
        );
        drop(body);
        assert!(
            schedule.prepare(83).delay() > Duration::ZERO,
            "the delivered completion remains charged"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn pacing_deadline_runs_deadline_completion_and_refunds_the_tail() {
        let (mut inner, schedule) = paced_output(1, 0, 0, 100);
        inner.continuation.step_deadline = Instant::now();
        inner.continuation.pipeline = Arc::new(crate::FilterPipeline::from_filters(vec![
            crate::pipeline::filter::PipelineFilter::new(
                0,
                crate::AnyFilter::Http(Box::new(DeadlineCompletionFilter { emit: true })),
                vec![],
                vec![],
            ),
        ]));
        assert!(
            inner.release_pending().await.unwrap().is_none(),
            "a pacing deadline ends the step like an upstream read deadline"
        );
        assert!(inner.finished);
        assert_eq!(
            inner
                .continuation
                .extensions
                .get::<crate::context::StreamTermination>()
                .map(crate::context::StreamTermination::cause),
            Some(crate::context::StreamTerminationCause::DeadlineExceeded)
        );
        let (continuation, completion) = inner.into_finished_parts();
        let completion = completion.expect("the deadline completion filter ran");
        assert_eq!(
            completion.chunks.front().map(|chunk| chunk.body.as_ref()),
            Some(b"timeout completion".as_slice())
        );
        drop((continuation, completion));
        assert!(schedule.is_fresh(), "unsent output is refunded");
    }

    #[cfg(feature = "bandwidth")]
    struct FailingCompletionFilter;

    #[cfg(feature = "bandwidth")]
    #[async_trait]
    impl crate::HttpFilter for FailingCompletionFilter {
        fn name(&self) -> &'static str {
            "failing_completion_test"
        }

        async fn on_request(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }

        fn response_body_access(&self) -> crate::BodyAccess {
            crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            if end_of_stream {
                return Err("completion rejected".into());
            }
            Ok(crate::FilterAction::Continue)
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn failed_completion_after_upstream_error_refunds_the_download_grant() {
        let (mut inner, schedule) = paced_output(1, 100, 0, 0);
        crate::bandwidth::push_download(&mut inner.continuation.extensions, schedule.prepare(100));
        inner.continuation.pipeline = Arc::new(crate::FilterPipeline::from_filters(vec![
            crate::pipeline::filter::PipelineFilter::new(
                0,
                crate::AnyFilter::Http(Box::new(FailingCompletionFilter)),
                vec![],
                vec![],
            ),
        ]));
        inner
            .handle_upstream_error(SubRequestError::Io("reset".to_owned()), super::StepEnd::Abnormal)
            .await
            .unwrap_err();
        assert!(crate::bandwidth::take_download(&mut inner.continuation.extensions).is_none());
        assert!(
            schedule.prepare(100).delay().is_zero(),
            "a failed completion must not keep the burst charged"
        );
    }

    #[cfg(feature = "bandwidth")]
    async fn withheld_output() -> (FilteredStreamingBody, Arc<crate::bandwidth::Schedule>) {
        let (mut body, schedule) = paced_output(1, 100, 0, 0);
        body.buffer = Some(crate::BodyBuffer::new(100));
        for _ in 0..2 {
            let chunk = Bytes::from(vec![b'x'; 50]);
            body.retain_upstream_chunk(Some(chunk)).unwrap();
            crate::bandwidth::push_download(&mut body.continuation.extensions, schedule.prepare(50));
            assert!(body.release_filtered(None).await.unwrap().is_none());
        }
        (body, schedule)
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn abandoned_buffer_preserves_the_shared_download_burst() {
        let (mut body, schedule) = withheld_output().await;
        crate::StreamingResponseBody::cancel(&mut body).await;
        assert!(schedule.prepare(100).delay().is_zero());

        let (mut body, schedule) = withheld_output().await;
        crate::StreamingResponseBody::suppress(&mut body).await.unwrap();
        assert!(schedule.prepare(100).delay().is_zero());

        let (mut body, schedule) = withheld_output().await;
        body.handle_upstream_error(SubRequestError::DeadlineExceeded, super::StepEnd::Abnormal)
            .await
            .unwrap();
        assert!(schedule.prepare(100).delay().is_zero());
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn recovery_callback_charges_only_the_replacement_body() {
        let mut body = paced_pipeline(vec![
            download_limiter(),
            Box::new(DeadlineCompletionFilter { emit: false }),
        ]);
        body.continuation.response_body_mode = crate::BodyMode::StreamBuffer { max_bytes: Some(100) };
        body.buffer = Some(crate::BodyBuffer::new(100));
        let raw = body
            .retain_upstream_chunk(Some(Bytes::from(vec![b'x'; 100])))
            .unwrap()
            .unwrap();
        let withheld = body.filter_upstream_chunk(raw).await.unwrap();
        assert!(body.release_filtered(withheld).await.unwrap().is_none());

        body.handle_upstream_error(SubRequestError::DeadlineExceeded, super::StepEnd::Abnormal)
            .await
            .unwrap();
        let mut output = body.deferred_completion_output.take().unwrap();
        drop(body);
        let recovery = b"timeout completion";
        let charge = output
            .chunks
            .front()
            .unwrap()
            .plan
            .as_ref()
            .map(crate::PaceReservation::remaining);
        assert_eq!(charge, Some(u64::try_from(recovery.len()).unwrap()));
        assert_eq!(
            output.next_chunk(|_| Ok(())).await.unwrap().as_deref(),
            Some(recovery.as_slice())
        );
    }

    /// Fails a deadline test that would otherwise hang on a stalled hook.
    #[cfg(feature = "bandwidth")]
    const WATCHDOG: Duration = Duration::from_secs(5);

    /// The body pass a [`StallingFilter`] never finishes.
    #[cfg(feature = "bandwidth")]
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Stall {
        /// A live chunk pass.
        Chunk,
        /// The end-of-stream pass of a clean or suppressed completion.
        Completion,
        /// The end-of-stream pass after an abnormal termination.
        Recovery,
    }

    /// Stalls one body pass and counts every end-of-stream pass.
    #[cfg(feature = "bandwidth")]
    struct StallingFilter {
        stall: Stall,
        eos_calls: Arc<AtomicUsize>,
    }

    #[cfg(feature = "bandwidth")]
    #[async_trait]
    impl crate::HttpFilter for StallingFilter {
        fn name(&self) -> &'static str {
            "stalling_body_test"
        }

        async fn on_request(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }

        fn response_body_access(&self) -> crate::BodyAccess {
            crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            ctx: &mut crate::HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            if end_of_stream {
                self.eos_calls.fetch_add(1, Ordering::SeqCst);
            }
            let pass = match (end_of_stream, ctx.stream_termination().is_some()) {
                (false, _) => Stall::Chunk,
                (true, false) => Stall::Completion,
                (true, true) => Stall::Recovery,
            };
            if pass == self.stall {
                ctx.emit_stream_chunk(Bytes::from_static(b"partial"))?;
                std::future::pending::<()>().await;
            } else if pass == Stall::Recovery {
                // A recovery pass held to the expired step deadline would end here.
                tokio::task::yield_now().await;
            }
            Ok(crate::FilterAction::Continue)
        }
    }

    #[cfg(feature = "bandwidth")]
    fn stalling(stall: Stall) -> (Box<dyn crate::HttpFilter>, Arc<AtomicUsize>) {
        let eos_calls = Arc::new(AtomicUsize::new(0));
        let filter = StallingFilter {
            stall,
            eos_calls: Arc::clone(&eos_calls),
        };
        (Box::new(filter), eos_calls)
    }

    #[cfg(feature = "bandwidth")]
    fn termination_of(body: &FilteredStreamingBody) -> Option<(crate::StreamTerminationCause, bool)> {
        body.continuation
            .extensions
            .get::<crate::StreamTermination>()
            .map(|termination| (termination.cause(), termination.is_handled()))
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn mid_stream_hook_past_the_step_deadline_ends_the_step_like_a_read_deadline() {
        let (addr, backend) = spawn_stalling_backend().await;
        let (stall, eos_calls) = stalling(Stall::Chunk);
        let mut body = paced_pipeline(vec![Box::new(DeadlineCompletionFilter { emit: true }), stall]);
        body.upstream = Some(Box::new(open_stream(addr).await));
        body.continuation.step_deadline = Instant::now() + Duration::from_millis(200);
        let pull = Box::pin(crate::StreamingResponseBody::next_chunk(&mut body));
        let pulled = tokio::time::timeout(WATCHDOG, pull)
            .await
            .expect("the stalled chunk hook ends at the step deadline");
        assert!(pulled.unwrap().is_none());
        assert!(body.finished && body.upstream.is_none() && !body.filter_in_progress);
        assert_eq!(
            termination_of(&body),
            Some((crate::StreamTerminationCause::DeadlineExceeded, true)),
            "a hook timeout is the step deadline, not a filter failure"
        );
        assert_eq!(
            eos_calls.load(Ordering::SeqCst),
            1,
            "only the recovery pass reaches end of stream"
        );
        let output = body
            .deferred_completion_output
            .take()
            .expect("the recovery pass ran past the expired deadline");
        let chunks: Vec<&[u8]> = output.chunks.iter().map(|chunk| chunk.body.as_ref()).collect();
        assert_eq!(
            chunks,
            [b"timeout completion".as_slice()],
            "the timed-out pass's emission is dropped"
        );
        drop((body, output));
        backend.abort();
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the body moves into the callout wrapper, which the test drops explicitly"
    )]
    async fn clean_completion_past_the_step_deadline_ends_with_deadline_exceeded() {
        let (stall, eos_calls) = stalling(Stall::Completion);
        let mut body = paced_pipeline(vec![
            Box::new(DeadlineCompletionFilter { emit: true }),
            stall,
            download_limiter(),
        ]);
        body.continuation.response_body_mode = crate::BodyMode::StreamBuffer { max_bytes: Some(100) };
        body.buffer = Some(crate::BodyBuffer::new(100));
        let raw = body
            .retain_upstream_chunk(Some(Bytes::from(vec![b'x'; 100])))
            .unwrap()
            .unwrap();
        let withheld = body.filter_upstream_chunk(raw).await.unwrap();
        assert!(body.release_filtered(withheld).await.unwrap().is_none());
        assert!(crate::bandwidth::download_grants_pending(&body.continuation.extensions));

        body.continuation.step_deadline = Instant::now();
        let completion = tokio::time::timeout(WATCHDOG, Box::pin(body.handle_upstream_eof()))
            .await
            .expect("the stalled completion hook ends at the step deadline");
        assert!(completion.unwrap().is_none());
        assert!(body.finished && body.continuation.completed && !body.filter_in_progress);
        assert!(body.deferred_completion_output.is_none());
        assert!(
            !crate::bandwidth::download_grants_pending(&body.continuation.extensions),
            "the withheld chunk's charge is refunded"
        );
        assert_eq!(
            body.continuation
                .extensions
                .get::<crate::context::PendingStreamChunks>()
                .map_or(0, crate::context::PendingStreamChunks::len_bytes),
            0,
            "the timed-out pass's emission is dropped"
        );
        assert_eq!(
            termination_of(&body),
            Some((crate::StreamTerminationCause::DeadlineExceeded, false))
        );

        let mut callout = CalloutStreamingBody::new(body, 1000);
        let error = crate::StreamingResponseBody::next_chunk(&mut callout)
            .await
            .unwrap_err();
        drop(callout);
        assert_eq!(
            error.downcast_ref::<crate::StreamTerminationCause>().copied(),
            Some(crate::StreamTerminationCause::DeadlineExceeded)
        );
        assert_eq!(
            eos_calls.load(Ordering::SeqCst),
            1,
            "the completion pass runs exactly once"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn timed_out_chunk_charge_does_not_leak_into_the_recovery_body() {
        let (stall, _) = stalling(Stall::Chunk);
        let mut body = paced_pipeline(vec![
            stall,
            download_limiter(),
            Box::new(DeadlineCompletionFilter { emit: false }),
        ]);
        body.continuation.step_deadline = Instant::now();
        let pass = Box::pin(body.filter_upstream_chunk(Bytes::from(vec![b'x'; 100])));
        let error = tokio::time::timeout(WATCHDOG, pass)
            .await
            .expect("the stalled chunk hook ends at the step deadline")
            .unwrap_err();
        assert!(super::is_step_deadline(&*error));
        assert!(!body.filter_in_progress);
        assert!(!crate::bandwidth::download_grants_pending(
            &body.continuation.extensions
        ));

        body.handle_upstream_error(SubRequestError::DeadlineExceeded, super::StepEnd::StepDeadline)
            .await
            .unwrap();
        let output = body.deferred_completion_output.take().unwrap();
        drop(body);
        let recovery = b"timeout completion";
        assert_eq!(output.chunks.len(), 1);
        let chunk = output.chunks.front().unwrap();
        assert_eq!(chunk.body.as_ref(), recovery.as_slice());
        assert_eq!(
            chunk.plan.as_ref().map(crate::PaceReservation::remaining),
            Some(u64::try_from(recovery.len()).unwrap()),
            "only the replacement body is charged"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn a_pull_dropped_mid_hook_cancels_instead_of_resuming() {
        let (stall, eos_calls) = stalling(Stall::Chunk);
        let mut body = paced_pipeline(vec![stall, download_limiter()]);
        tokio::time::timeout(
            Duration::from_millis(10),
            body.filter_upstream_chunk(Bytes::from(vec![b'x'; 100])),
        )
        .await
        .expect_err("the hook is still stalled when its pull is dropped");
        assert!(body.filter_in_progress, "the next pull must not resume the torn pass");
        assert!(
            !crate::bandwidth::download_grants_pending(&body.continuation.extensions),
            "dropping the pull refunds the pass's charge"
        );
        assert_eq!(
            body.continuation
                .extensions
                .get::<crate::context::PendingStreamChunks>()
                .map_or(0, crate::context::PendingStreamChunks::len_bytes),
            0,
            "dropping the pull drops the pass's emission"
        );

        let error = crate::StreamingResponseBody::next_chunk(&mut body).await.unwrap_err();
        assert!(
            error.to_string().contains("response body filter was cancelled"),
            "{error}"
        );
        assert!(body.finished && !body.filter_in_progress);
        assert!(
            !crate::bandwidth::download_grants_pending(&body.continuation.extensions),
            "the torn pass's charge is refunded"
        );
        assert!(
            body.continuation
                .extensions
                .get::<crate::context::PendingStreamChunks>()
                .is_none()
        );
        drop(body);
        assert_eq!(eos_calls.load(Ordering::SeqCst), 0, "no further body pass runs");
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn an_early_upstream_failure_bounds_recovery_by_the_remaining_step() {
        let (stall, eos_calls) = stalling(Stall::Recovery);
        let mut body = paced_pipeline(vec![stall, download_limiter()]);
        body.continuation.step_deadline = Instant::now() + Duration::from_millis(50);
        let failure = SubRequestError::Io("connection reset".to_owned());
        let recovery = Box::pin(body.handle_upstream_error(failure, super::StepEnd::Abnormal));
        let ended = tokio::time::timeout(WATCHDOG, recovery)
            .await
            .expect("recovery ends at the step deadline")
            .unwrap();
        assert!(ended.is_none());
        assert_eq!(
            termination_of(&body),
            Some((crate::StreamTerminationCause::DeadlineExceeded, false)),
            "an expired recovery reports the deadline, not the upstream failure"
        );
        assert!(body.finished && !body.filter_in_progress);
        assert!(!crate::bandwidth::download_grants_pending(
            &body.continuation.extensions
        ));
        drop(body);
        assert_eq!(eos_calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn suppression_bounds_completion_by_the_remaining_step() {
        let (stall, eos_calls) = stalling(Stall::Completion);
        let mut body = paced_pipeline(vec![stall]);
        body.continuation.step_deadline = Instant::now() + Duration::from_millis(50);
        let error = tokio::time::timeout(WATCHDOG, crate::StreamingResponseBody::suppress(&mut body))
            .await
            .expect("suppression ends at the step deadline")
            .unwrap_err();
        assert!(super::is_step_deadline(&*error), "{error}");
        assert!(body.finished && !body.filter_in_progress);
        drop(body);
        assert_eq!(eos_calls.load(Ordering::SeqCst), 1);
    }

    /// Emits part of a live chunk, then reports a deadline from its own I/O.
    #[cfg(feature = "bandwidth")]
    struct DeadlineReturningFilter;

    #[cfg(feature = "bandwidth")]
    #[async_trait]
    impl crate::HttpFilter for DeadlineReturningFilter {
        fn name(&self) -> &'static str {
            "deadline_returning_test"
        }

        async fn on_request(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }

        fn response_body_access(&self) -> crate::BodyAccess {
            crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            ctx: &mut crate::HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            if end_of_stream {
                return Ok(crate::FilterAction::Continue);
            }
            ctx.emit_stream_chunk(Bytes::from_static(b"partial"))?;
            Err(SubRequestError::DeadlineExceeded.into())
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn a_hook_reported_deadline_past_the_step_discards_its_partial_output() {
        let mut body = paced_pipeline(vec![
            Box::new(DeadlineCompletionFilter { emit: true }),
            Box::new(DeadlineReturningFilter),
            download_limiter(),
        ]);
        body.continuation.step_deadline = Instant::now();
        let error = body
            .filter_upstream_chunk(Bytes::from(vec![b'x'; 100]))
            .await
            .unwrap_err();
        assert!(
            !crate::bandwidth::download_grants_pending(&body.continuation.extensions),
            "the failed pass's charge is refunded"
        );
        assert!(body.handle_chunk_error(error).await.unwrap().is_none());
        assert_eq!(
            termination_of(&body),
            Some((crate::StreamTerminationCause::DeadlineExceeded, true))
        );
        let output = body.deferred_completion_output.take().unwrap();
        drop(body);
        let chunks: Vec<&[u8]> = output.chunks.iter().map(|chunk| chunk.body.as_ref()).collect();
        assert_eq!(
            chunks,
            [b"timeout completion".as_slice()],
            "the failed pass's emission is dropped"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn a_hook_reported_deadline_with_step_time_left_is_a_filter_failure() {
        let mut body = paced_pipeline(vec![Box::new(DeadlineReturningFilter)]);
        body.continuation.step_deadline = Instant::now() + Duration::from_secs(60);
        let error = body
            .filter_upstream_chunk(Bytes::from_static(b"chunk"))
            .await
            .unwrap_err();
        assert!(body.handle_chunk_error(error).await.unwrap().is_none());
        let cause = termination_of(&body).map(|(cause, _)| cause);
        drop(body);
        assert_eq!(
            cause,
            Some(crate::StreamTerminationCause::Filter),
            "a nested timeout is not the step deadline"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn a_hook_deadline_classified_with_time_left_stays_a_filter_failure() {
        let mut body = paced_pipeline(vec![
            Box::new(DeadlineCompletionFilter { emit: true }),
            Box::new(DeadlineReturningFilter),
            download_limiter(),
        ]);
        body.continuation.step_deadline = Instant::now() + Duration::from_secs(60);
        let error = body
            .filter_upstream_chunk(Bytes::from(vec![b'x'; 100]))
            .await
            .unwrap_err();
        assert!(
            !super::is_step_deadline(&*error),
            "a hook deadline with step time left is a filter failure: {error}"
        );
        body.continuation.step_deadline = Instant::now();
        assert!(body.handle_chunk_error(error).await.unwrap().is_none());
        assert!(
            body.deferred_completion_output.is_none(),
            "with the step expired before dispatch, neither the failed pass's emission nor the bounded recovery is delivered"
        );
        assert!(
            body.continuation
                .extensions
                .get::<crate::context::PendingStreamChunks>()
                .is_none_or(|pending| pending.len_bytes() == 0)
        );
        assert!(!crate::bandwidth::download_grants_pending(
            &body.continuation.extensions
        ));
        drop(body);
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the upstream borrow only sets its deadlines; the test drops the body explicitly"
    )]
    async fn an_early_upstream_deadline_stays_bounded_once_the_step_expires() {
        let (addr, backend) = spawn_stalling_backend().await;
        let (stall, eos_calls) = stalling(Stall::Recovery);
        let mut body = paced_pipeline(vec![stall]);
        let now = Instant::now();
        body.continuation.step_deadline = now - Duration::from_millis(1);
        let upstream = body.upstream.insert(Box::new(open_stream(addr).await));
        upstream.cap_stream_deadline(std_instant_to_tokio(body.continuation.step_deadline));
        upstream.cap_stream_deadline(std_instant_to_tokio(now - Duration::from_millis(2)));
        let pulled = tokio::time::timeout(WATCHDOG, crate::StreamingResponseBody::next_chunk(&mut body))
            .await
            .expect("an upstream deadline earlier than the step's keeps recovery bounded, however late it returns");
        backend.abort();
        assert!(pulled.unwrap().is_none());
        assert_eq!(
            termination_of(&body),
            Some((crate::StreamTerminationCause::DeadlineExceeded, false)),
            "the bounded recovery found no budget left"
        );
        drop(body);
        assert_eq!(eos_calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the upstream borrow only sets its deadlines; the test drops the body explicitly"
    )]
    async fn an_upstream_deadline_bound_by_the_step_is_the_step_deadline() {
        let (addr, backend) = spawn_stalling_backend().await;
        let mut body = paced_pipeline(vec![]);
        let upstream = body.upstream.insert(Box::new(open_stream(addr).await));
        upstream.cap_stream_deadline(std_instant_to_tokio(body.continuation.step_deadline));
        let end = body.upstream_step_end(&SubRequestError::DeadlineExceeded);
        backend.abort();
        assert!(
            end == super::StepEnd::StepDeadline,
            "the upstream enforced the step's own deadline"
        );
        drop(body);
    }

    /// Emits a chunk after blocking its thread, as a synchronous dispatch does.
    #[cfg(feature = "bandwidth")]
    struct BlockingFilter;

    #[cfg(feature = "bandwidth")]
    #[async_trait]
    impl crate::HttpFilter for BlockingFilter {
        fn name(&self) -> &'static str {
            "blocking_body_test"
        }

        async fn on_request(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }

        fn response_body_access(&self) -> crate::BodyAccess {
            crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            ctx: &mut crate::HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
            _end_of_stream: bool,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            #[expect(clippy::disallowed_methods, reason = "models a hook that blocks its thread")]
            std::thread::sleep(Duration::from_millis(60));
            ctx.emit_stream_chunk(Bytes::from_static(b"late"))?;
            Ok(crate::FilterAction::Continue)
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn a_hook_that_returns_after_the_deadline_is_expired() {
        let mut body = paced_pipeline(vec![Box::new(BlockingFilter)]);
        body.continuation.step_deadline = Instant::now() + Duration::from_millis(20);
        let error = body
            .filter_upstream_chunk(Bytes::from_static(b"chunk"))
            .await
            .unwrap_err();
        assert!(super::is_step_deadline(&*error), "{error}");
        assert!(
            body.continuation
                .extensions
                .get::<crate::context::PendingStreamChunks>()
                .is_none_or(|pending| pending.len_bytes() == 0),
            "the late pass's emission is dropped"
        );
        drop(body);
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn a_step_expiry_records_the_upstream_as_deadline_exceeded() {
        let (addr, backend) = spawn_stalling_backend().await;
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let _local_recorder = metrics::set_default_local_recorder(&recorder);
        let mut body = paced_pipeline(vec![]);
        body.upstream = Some(Box::new(open_stream(addr).await));
        body.continuation.step_deadline = Instant::now();
        body.handle_upstream_error(SubRequestError::DeadlineExceeded, super::StepEnd::StepDeadline)
            .await
            .unwrap();
        drop(body);
        backend.abort();
        let metrics = recorder.handle().render();
        assert!(
            metrics.contains(r#"praxis_subrequest_streams_total{termination="deadline_exceeded"} 1"#),
            "{metrics}"
        );
        assert!(!metrics.contains(r#"termination="cancel""#), "{metrics}");
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn suppression_after_the_deadline_stays_bounded() {
        let (stall, eos_calls) = stalling(Stall::Completion);
        let mut body = paced_pipeline(vec![stall]);
        body.continuation.step_deadline = Instant::now();
        let error = tokio::time::timeout(WATCHDOG, crate::StreamingResponseBody::suppress(&mut body))
            .await
            .expect("suppression past the deadline does not wait on its hook")
            .unwrap_err();
        assert!(super::is_step_deadline(&*error), "{error}");
        drop(body);
        assert_eq!(eos_calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the body moves into the callout wrapper, which the test drops explicitly"
    )]
    async fn an_expired_recovery_reports_a_typed_deadline_to_the_caller() {
        let (addr, backend) = spawn_truncating_backend().await;
        let (stall, _eos_calls) = stalling(Stall::Recovery);
        let mut inner = paced_pipeline(vec![stall]);
        inner.upstream = Some(Box::new(open_stream(addr).await));
        inner.continuation.step_deadline = Instant::now() + Duration::from_millis(200);
        let mut body = CalloutStreamingBody::new(inner, 10_000);
        let ended = tokio::time::timeout(WATCHDOG, async {
            loop {
                match crate::StreamingResponseBody::next_chunk(&mut body).await {
                    Ok(Some(_)) => {},
                    ended => break ended,
                }
            }
        })
        .await
        .expect("recovery ends at the step deadline");
        let error = ended.expect_err("the truncated stream must fail");
        drop(body);
        backend.abort();
        assert_eq!(
            error.downcast_ref::<crate::StreamTerminationCause>(),
            Some(&crate::StreamTerminationCause::DeadlineExceeded),
            "{error}"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn delivered_buffer_charges_the_shared_download_burst_at_handoff() {
        let (mut body, schedule) = withheld_output().await;
        body.handle_upstream_eof().await.unwrap();
        let mut selected = body.deferred_completion_output.take().unwrap();
        assert!(schedule.prepare(100).delay().is_zero(), "EOF still precedes hand-off");
        assert_eq!(selected.next_chunk(|_| Ok(())).await.unwrap().unwrap().len(), 100);
        assert!(schedule.prepare(100).delay() > Duration::from_secs(90));
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn completion_ceiling_rejects_before_waiting_or_spending_burst() {
        for emitted in [false, true] {
            let (mut body, schedule) = completion_body(1, 100, 200, emitted);
            body.max_response_bytes = 100;
            let result = tokio::time::timeout(
                Duration::from_millis(50),
                crate::StreamingResponseBody::next_chunk(&mut body),
            )
            .await;
            let error = result
                .expect("the size check must precede a bandwidth wait")
                .unwrap_err();
            assert_eq!(error.downcast_ref::<CalloutResponseTooLarge>().unwrap().limit, 100);
            assert!(body.pending_completion.is_none());
            drop(body);
            assert!(
                schedule.prepare(100).delay().is_zero(),
                "oversized completion cannot spend the initial burst"
            );
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn completion_callback_and_emitted_chunks_release_their_burst_before_the_tail() {
        for emitted in [false, true] {
            let (mut body, _schedule) = completion_body(1000, 10, 100, emitted);
            let start = Instant::now();
            let first = std::pin::pin!(crate::StreamingResponseBody::next_chunk(&mut body))
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .map(|chunk| chunk.unwrap());
            let burst = Bytes::from(vec![if emitted { b'e' } else { b'b' }; 10]);
            assert_eq!(
                first,
                std::task::Poll::Ready(Some(burst)),
                "the initial burst must be released on the first poll"
            );
            let mut total = 10;
            while let Some(chunk) = crate::StreamingResponseBody::next_chunk(&mut body).await.unwrap() {
                assert!(chunk.len() <= 10);
                total += chunk.len();
            }
            drop(body);
            assert_eq!(total, 100);
            assert!(start.elapsed() >= Duration::from_millis(80));
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn completion_cancellation_charges_only_output_already_handed_off() {
        for emitted in [false, true] {
            let (unpulled, schedule) = completion_body(1, 1000, 2000, emitted);
            assert!(
                schedule.prepare(1000).delay().is_zero(),
                "queuing completion must not spend its burst"
            );
            drop(unpulled);
            assert!(schedule.prepare(1000).delay().is_zero());
            let (mut body, schedule) = completion_body(1, 1000, 2000, emitted);
            let first = crate::StreamingResponseBody::next_chunk(&mut body)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(first.len(), 1000);
            tokio::time::timeout(
                Duration::from_millis(10),
                crate::StreamingResponseBody::next_chunk(&mut body),
            )
            .await
            .expect_err("the next output byte still needs refill");
            crate::StreamingResponseBody::cancel(&mut body).await;
            let delay = schedule.prepare(1).delay();
            drop(body);
            assert!(delay > Duration::from_millis(900), "accepted output stays charged");
            assert!(delay <= Duration::from_secs(1), "unreturned output was refunded");
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn emitted_output_is_paced_independently_of_the_callback_body() {
        for callback in [0, 100] {
            let (mut body, _schedule) = paced_output(1000, 0, 100, callback);
            let started = Instant::now();
            let mut bytes = Vec::new();
            while !body.pending_chunks.is_empty() {
                bytes.extend_from_slice(&body.release_pending().await.unwrap().unwrap());
            }
            assert_eq!(bytes.len(), 100 + callback);
            assert!(
                started.elapsed() >= Duration::from_millis(u64::try_from(90 + callback).unwrap()),
                "emitted bytes and the callback body each consume shared allowance"
            );
            assert!(bytes.starts_with(&[b'e'; 100]));
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn oversized_callout_output_fails_before_pacing_and_preserves_the_shared_burst() {
        let (mut body, schedule) = paced_output(1, 100, 0, 200);
        body.remaining_limit = Some((50, 50));
        let started = Instant::now();
        let error = body.release_pending().await.unwrap_err();
        assert_eq!(error.downcast_ref::<CalloutResponseTooLarge>().unwrap().limit, 50);
        assert!(started.elapsed() < Duration::from_millis(50));
        assert!(
            schedule.prepare(100).delay().is_zero(),
            "unreleased output cannot consume the burst"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn oversized_emitted_output_reports_the_configured_limit_before_a_bandwidth_deadline() {
        let (mut body, _schedule) = paced_output(1, 0, 100, 0);
        body.remaining_limit = Some((10, 50));
        let error = body.release_pending().await.unwrap_err();
        assert_eq!(error.downcast_ref::<CalloutResponseTooLarge>().unwrap().limit, 50);
    }

    #[tokio::test]
    async fn generated_completion_obeys_the_callout_ceiling_and_finishes() {
        for limit in [3, 4] {
            let output = PendingOutput::generated(Bytes::from_static(b"done"), &crate::RequestExtensions::default());
            let mut body = CalloutStreamingBody {
                inner: None,
                pending: VecDeque::new(),
                pending_completion: Some(CompletionOutput {
                    chunks: VecDeque::from([output]),
                    deadline: Instant::now() + Duration::from_secs(1),
                    releasing: false,
                }),
                held_extensions: None,
                deferred_error: None,
                emitted_bytes: 0,
                max_response_bytes: limit,
                finished: true,
            };
            let result = crate::StreamingResponseBody::next_chunk(&mut body).await;
            if limit == 3 {
                let error = result.expect_err("oversized completion must not be emitted");
                assert_eq!(error.downcast_ref::<CalloutResponseTooLarge>().unwrap().limit, limit);
                assert_eq!(body.emitted_bytes, 0, "rejected output must not advance delivery");
            } else {
                assert_eq!(result.unwrap(), Some(Bytes::from_static(b"done")));
                assert_eq!(body.emitted_bytes, 4);
            }
            assert!(
                crate::StreamingResponseBody::next_chunk(&mut body)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(body.pending_completion.is_none());
            drop(body);
        }
    }

    #[cfg(feature = "chain-binding")]
    #[test]
    fn a_stream_gone_silent_counts_against_its_endpoint() {
        assert!(
            super::endpoint_fault(&SubRequestError::StreamIdleTimeout {
                idle_timeout: Duration::from_secs(30),
            }),
            "an endpoint that stops sending after its headers has failed"
        );
        assert!(
            super::endpoint_fault(&SubRequestError::Io("reset".to_owned())),
            "a transport failure mid-body counts"
        );
        assert!(
            !super::endpoint_fault(&SubRequestError::DeadlineExceeded),
            "the caller's step deadline is not the endpoint's failure"
        );
        assert!(
            !super::endpoint_fault(&SubRequestError::ResponseTooLarge { actual: 2, limit: 1 }),
            "the caller's response ceiling is not the endpoint's failure"
        );
    }

    #[test]
    fn streaming_callout_limit_error_is_typed_and_terminal() {
        let mut body = CalloutStreamingBody {
            inner: None,
            pending: VecDeque::new(),
            pending_completion: None,
            held_extensions: None,
            deferred_error: None,
            emitted_bytes: 0,
            max_response_bytes: 4,
            finished: false,
        };

        body.checked(Bytes::from_static(b"1234"))
            .expect("the first four bytes fit the ceiling");
        let error = body
            .checked(Bytes::from_static(b"5"))
            .expect_err("the fifth byte exceeds the ceiling");
        assert_eq!(
            error.downcast_ref::<CalloutResponseTooLarge>().map(|e| e.limit),
            Some(4)
        );
        assert!(body.finished, "the rejected chunk must terminate the stream");
        drop(body);
    }

    #[tokio::test]
    async fn expired_completion_discards_the_terminal_frame_and_reports_the_deadline() -> Result<(), crate::FilterError>
    {
        use super::super::{
            FilteredSubrequestInput, OpenedResponse,
            tests::{callout_registry, spawn_raw_backend},
        };
        use crate::StreamingResponseBody as _;

        let (addr, backend) = spawn_raw_backend("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx").await;
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str("- filter: test_terminal_event")?;
        let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &callout_registry())?);
        let request = SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        };
        let mut extensions = crate::RequestExtensions::default();
        extensions.insert(crate::StagedResponseMode(crate::SubRequestResponseMode::Streaming));
        extensions.insert(crate::StagedUpstream(praxis_core::connectivity::Upstream {
            address: Arc::from(addr.to_string()),
            authority: None,
            base_path: None,
            connection: Arc::default(),
            tls: None,
        }));
        let budget = Duration::from_secs(5);
        let executor = crate::FilteredSubrequestExecutor::for_callout(
            SubRequestClient::new(crate::test_support::connector(1, None)),
            crate::SubrequestRuntime::new(None, false, None, Instant::now()),
            0,
            1024,
            budget,
        );
        let input = FilteredSubrequestInput::callout(&pipeline, &request, Instant::now() + budget, extensions);
        let mut callout = {
            let opened = Box::pin(executor.execute(input))
                .await
                .map_err(|error| error.into_parts().0)?;
            let OpenedResponse::Streaming { body, .. } = opened.kind else {
                return Err("expected a streaming callout".into());
            };
            CalloutStreamingBody::new(FilteredStreamingBody::new(body, opened.continuation), 1024)
        };
        assert_eq!(callout.next_chunk().await?.as_deref(), Some(b"x".as_slice()));
        backend.abort();

        // The last byte arrived in time. Exhaust the hook budget at EOF
        // without racing a wall-clock timer against the network.
        callout
            .inner
            .as_mut()
            .ok_or("expected an active stream")?
            .continuation
            .step_deadline = Instant::now();
        let error = callout.next_chunk().await.unwrap_err();
        assert_eq!(
            error.downcast_ref::<crate::StreamTerminationCause>(),
            Some(&crate::StreamTerminationCause::DeadlineExceeded)
        );
        assert!(callout.next_chunk().await?.is_none());
        drop(callout);
        Ok(())
    }

    struct ExpiredDeadlineFilter;

    #[async_trait]
    impl crate::HttpFilter for ExpiredDeadlineFilter {
        fn name(&self) -> &'static str {
            "expired_deadline_test_filter"
        }

        async fn on_request(
            &self,
            _ctx: &mut crate::HttpFilterContext<'_>,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            Ok(crate::FilterAction::Continue)
        }

        fn response_body_access(&self) -> crate::BodyAccess {
            crate::BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            ctx: &mut crate::HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
            _end_of_stream: bool,
        ) -> Result<crate::FilterAction, crate::FilterError> {
            ctx.cap_stream_deadline(Instant::now() - Duration::from_secs(1));
            Ok(crate::FilterAction::Continue)
        }
    }

    async fn spawn_stalling_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            drop(tokio::io::AsyncReadExt::read(&mut socket, &mut request).await);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                .await
                .unwrap();
            socket.flush().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        (addr, handle)
    }

    /// Sends one chunk, then closes before the chunked body ends.
    #[cfg(feature = "bandwidth")]
    async fn spawn_truncating_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            drop(tokio::io::AsyncReadExt::read(&mut socket, &mut request).await);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                .await
                .unwrap();
            socket.flush().await.unwrap();
        });
        (addr, handle)
    }

    #[cfg(feature = "bandwidth")]
    async fn open_stream(addr: std::net::SocketAddr) -> praxis_core::subrequest::SubResponseBody {
        praxis_tls::provider::install();
        let client = SubRequestClient::new(praxis_core::subrequest::SubRequestConnector::new(1, None));
        let request = SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        };
        let response = Box::pin(client.send_streaming(
            &praxis_core::egress::PeerSpec::plain(addr),
            &request,
            Duration::from_secs(5),
            StreamLimits {
                idle_timeout: Duration::from_secs(30),
                max_stream_duration: None,
                max_total_bytes: None,
            },
            None,
        ))
        .await
        .unwrap();
        response.body
    }

    #[cfg(feature = "bandwidth")]
    async fn spawn_continuing_backend() -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (resume, resumed) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 4096];
            drop(tokio::io::AsyncReadExt::read(&mut socket, &mut request).await);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                .await
                .unwrap();
            resumed.await.unwrap();
            socket.write_all(b"5\r\nlater\r\n0\r\n\r\n").await.unwrap();
        });
        (addr, resume, handle)
    }

    #[tokio::test]
    async fn body_filter_deadline_is_applied_to_live_body() {
        use praxis_core::egress::PeerSpec;

        let (addr, backend) = spawn_stalling_backend().await;
        praxis_tls::provider::install();
        let connector = praxis_core::subrequest::SubRequestConnector::new(1, None);
        let client = SubRequestClient::new(connector);
        let peer = PeerSpec::plain(addr);
        let request = SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/deadline-wire"),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        };
        let response = Box::pin(client.send_streaming(
            &peer,
            &request,
            Duration::from_secs(5),
            StreamLimits {
                idle_timeout: Duration::from_secs(30),
                max_stream_duration: None,
                max_total_bytes: None,
            },
            None,
        ))
        .await
        .unwrap();

        let mut registry = crate::FilterRegistry::with_builtins();
        registry
            .register(
                "expired_deadline_test_filter",
                crate::FilterFactory::Http(Arc::new(|_| Ok(Box::new(ExpiredDeadlineFilter)))),
            )
            .unwrap();
        let mut entries = vec![praxis_core::config::FilterEntry {
            branch_chains: None,
            conditions: vec![],
            filter_type: "expired_deadline_test_filter".into(),
            config: serde_yaml::Value::Null,
            name: None,
            response_conditions: vec![],
            failure_mode: praxis_core::config::FailureMode::default(),
        }];
        let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
        let continuation = super::super::continuation::FilteredSubrequestContinuation {
            pipeline,
            request_body_mode: crate::BodyMode::Stream,
            request_snapshot: crate::Request {
                headers: HeaderMap::new(),
                method: http::Method::GET,
                uri: http::Uri::from_static("/deadline-wire"),
            },
            response_snapshot: crate::Response {
                headers: HeaderMap::new(),
                status: http::StatusCode::OK,
            },
            extensions: crate::RequestExtensions::default(),
            filter_state: HashMap::new(),
            filter_results: HashMap::new(),
            filter_metadata: crate::FilterMetadata::default(),
            structured_metadata: HashMap::new(),
            executed_filter_indices: vec![true],
            executed_branch_filters: Vec::new(),
            body_done_indices: vec![false],
            response_body_bytes: 0,
            response_body_mode: crate::BodyMode::Stream,
            completed: false,
            #[cfg(feature = "chain-binding")]
            outbound_depth: 0,
            completion: None,
            client_addr: None,
            client_socket_addr: None,
            local_socket_addr: None,
            downstream_tls: false,
            request_start: Instant::now(),
            step_deadline: Instant::now() + Duration::from_secs(30),
            peer_identity: None,
            #[cfg(feature = "chain-binding")]
            stream_health: None,
            #[cfg(feature = "chain-binding")]
            lease: None,
        };
        let mut filtered = FilteredStreamingBody::new(Box::new(response.body), continuation);
        let mut body = Some(Bytes::from_static(b"first chunk"));

        filtered.run_step_body_filters(&mut body, false, true).await.unwrap();
        let err = filtered
            .upstream
            .as_mut()
            .expect("the live upstream body must remain attached")
            .next_chunk()
            .await
            .unwrap_err();
        drop(filtered);
        backend.abort();

        assert!(
            matches!(err, SubRequestError::DeadlineExceeded),
            "the body filter's expired absolute deadline must reach the live body: {err}"
        );
    }

    #[tokio::test]
    async fn step_deadline_is_observed_by_the_underlying_stream_body() {
        use praxis_core::egress::PeerSpec;

        let (addr, backend) = spawn_stalling_backend().await;
        praxis_tls::provider::install();
        let connector = praxis_core::subrequest::SubRequestConnector::new(1, None);
        let client = SubRequestClient::new(connector);
        let peer = PeerSpec::plain(addr);
        let request = SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/step-deadline-wire"),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        };
        let response = Box::pin(client.send_streaming(
            &peer,
            &request,
            Duration::from_secs(5),
            StreamLimits {
                idle_timeout: Duration::from_secs(30),
                max_stream_duration: None,
                max_total_bytes: None,
            },
            None,
        ))
        .await
        .unwrap();

        let registry = crate::FilterRegistry::with_builtins();
        let pipeline = Arc::new(crate::FilterPipeline::build(&mut [], &registry).unwrap());
        let step_deadline = Instant::now() + Duration::from_millis(150);
        let continuation = super::super::continuation::FilteredSubrequestContinuation {
            pipeline,
            request_body_mode: crate::BodyMode::Stream,
            request_snapshot: crate::Request {
                headers: HeaderMap::new(),
                method: http::Method::GET,
                uri: http::Uri::from_static("/step-deadline-wire"),
            },
            response_snapshot: crate::Response {
                headers: HeaderMap::new(),
                status: http::StatusCode::OK,
            },
            extensions: crate::RequestExtensions::default(),
            filter_state: HashMap::new(),
            filter_results: HashMap::new(),
            filter_metadata: crate::FilterMetadata::default(),
            structured_metadata: HashMap::new(),
            executed_filter_indices: Vec::new(),
            executed_branch_filters: Vec::new(),
            body_done_indices: Vec::new(),
            response_body_bytes: 0,
            response_body_mode: crate::BodyMode::Stream,
            completed: false,
            #[cfg(feature = "chain-binding")]
            outbound_depth: 0,
            completion: None,
            client_addr: None,
            client_socket_addr: None,
            local_socket_addr: None,
            downstream_tls: false,
            request_start: Instant::now(),
            step_deadline,
            peer_identity: None,
            #[cfg(feature = "chain-binding")]
            stream_health: None,
            #[cfg(feature = "chain-binding")]
            lease: None,
        };
        let mut callout = CalloutStreamingBody::new(
            FilteredStreamingBody::new(Box::new(response.body), continuation),
            usize::MAX,
        );
        assert_eq!(
            crate::StreamingResponseBody::next_chunk(&mut callout).await.unwrap(),
            Some(Bytes::from_static(b"hello")),
            "the first chunk arrives before the step deadline"
        );
        let error = tokio::time::timeout(
            Duration::from_secs(1),
            crate::StreamingResponseBody::next_chunk(&mut callout),
        )
        .await
        .expect("the stalled read must end by the constructor's step deadline")
        .unwrap_err();
        drop(callout);
        assert_eq!(
            error.downcast_ref::<crate::StreamTerminationCause>().copied(),
            Some(crate::StreamTerminationCause::DeadlineExceeded),
            "the underlying read deadline must reach the caller after completion"
        );
        backend.abort();
    }

    #[test]
    fn std_instant_to_tokio_preserves_a_future_deadline() {
        let deadline = Instant::now() + Duration::from_secs(1);
        let converted = std_instant_to_tokio(deadline);
        assert!(
            converted > tokio::time::Instant::now(),
            "a future standard deadline must remain in the future after conversion"
        );
        assert_eq!(
            converted.into_std(),
            deadline,
            "direct conversion must preserve the absolute deadline"
        );
    }

    #[test]
    fn std_instant_to_tokio_clamps_an_expired_deadline() {
        let deadline = Instant::now() - Duration::from_secs(1);
        let converted = std_instant_to_tokio(deadline);
        assert!(
            converted <= tokio::time::Instant::now(),
            "an expired standard deadline must not become a future Tokio deadline"
        );
        assert_eq!(
            converted.into_std(),
            deadline,
            "direct conversion must preserve an expired absolute deadline"
        );
    }
}
