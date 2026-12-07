// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Streaming response lifecycle for the iterative request router.
//!
//! The iterative request router runs step pipelines across multiple
//! sub-requests. When a step's pipeline selects streaming mode,
//! `on_request()` returns a terminal streaming response whose body
//! is owned by [`IrrStreamingSession`].
//!
//! [`IrrStreamingSession`] pulls upstream chunks through each step's
//! response-body filters — via the generic [`FilteredStreamingBody`] — until
//! the stream ends, then runs the step's completion lifecycle exactly once
//! and evaluates the next transition. A matching `next` opens another step
//! without recommitting downstream response headers.
//!
//! [`step_completion_from`] adapts the executor's caller-agnostic
//! [`SubrequestCompletion`] into the router's [`StepCompletion`], recovering
//! the router's [`IterationState`] and [`NextIterationBody`] from the returned
//! extensions.

use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

use async_trait::async_trait;
use bytes::Bytes;
use praxis_core::subrequest::SubResponseBody;

use crate::{
    FilterError, IterationState, NextIterationBody, StreamTermination,
    actions::StreamingResponseBody,
    extensions::RequestExtensions,
    filtered_subrequest::{
        CompletionOutput, FilteredStreamingBody, FilteredSubrequestContinuation, SubrequestCompletion,
    },
    results::FilterResultSet,
};

/// State made available after a step's completion hook has run.
pub(super) struct StepCompletion {
    /// Shared request extensions after step completion.
    pub(super) extensions: RequestExtensions,
    /// Results retained across all step phases.
    pub(super) filter_results: HashMap<&'static str, FilterResultSet>,
    /// Optional request body for the next step.
    pub(super) next_iteration_body: Option<Bytes>,
    /// Bounded locally emitted chunks.
    pub(super) pending_chunks: VecDeque<CompletionOutput>,
    /// Updated iteration state.
    pub(super) state: IterationState,
    /// Typed abnormal source termination, when present.
    pub(super) termination: Option<StreamTermination>,
}

/// A completion conversion failure together with recoverable parent state.
pub(super) struct StepCompletionError {
    /// Underlying lifecycle error.
    error: FilterError,
    /// Parent-owned extensions recovered from the failed continuation.
    extensions: RequestExtensions,
}

impl StepCompletionError {
    /// Split the error from the extensions its caller must restore.
    pub(super) fn into_parts(self) -> (FilterError, RequestExtensions) {
        (self.error, self.extensions)
    }
}

/// Adapt the executor's generic completion into the router's step vocabulary.
///
/// Emitted output captures the step's budgets before the continuation restores
/// the caller's scope. The generic [`SubrequestCompletion`] then lifts the
/// executor-owned state into typed fields. This recovers [`IterationState`] and
/// [`NextIterationBody`]; a missing iteration state is a lifecycle error whose
/// recoverable extensions have both router-owned types stripped, matching the
/// parent-facing end state of every other exit path.
pub(super) fn step_completion_from(
    mut continuation: FilteredSubrequestContinuation,
) -> Result<StepCompletion, StepCompletionError> {
    // Retained emissions belong to the logical response, which can outlive this step.
    let deadline = continuation
        .extensions()
        .get::<IterationState>()
        .map(IterationState::deadline);
    let pending_chunks = deadline
        .map(|deadline| continuation.take_pending_output(deadline))
        .unwrap_or_default();
    let SubrequestCompletion {
        mut extensions,
        filter_results,
        termination,
        ..
    } = continuation.into_completion();
    let Some(state) = extensions.remove::<IterationState>() else {
        return Err(StepCompletionError {
            error: "iterative_request_router: iteration state missing after step completion"
                .to_owned()
                .into(),
            extensions: super::strip_iteration_extensions(extensions),
        });
    };
    let next_iteration_body = extensions.remove::<NextIterationBody>().map(|body| body.0);
    Ok(StepCompletion {
        extensions,
        filter_results,
        next_iteration_body,
        pending_chunks,
        state,
        termination,
    })
}

/// A committed logical response that can span multiple IRR steps.
pub(super) struct IrrStreamingSession {
    /// Active step body, when a streamed step is being consumed.
    current: Option<FilteredStreamingBody>,
    /// Outcome corresponding to `current`.
    current_outcome: Option<super::StepOutcome>,
    /// Request inherited or replaced for the current step.
    current_request: crate::SubRequest,
    /// Current configured step name.
    current_step: Arc<str>,
    /// Whether the logical response reached a terminal state.
    done: bool,
    /// Unhandled failure returned after final pending chunks drain.
    deferred_error: Option<FilterError>,
    /// Cumulative downstream payload bytes produced by this session.
    emitted_bytes: usize,
    /// Extensions held between active steps.
    extensions: Option<RequestExtensions>,
    /// Whether EOF follows the pending local output queue.
    finish_after_pending: bool,
    /// Retained-state and pending-output ceiling.
    max_state_bytes: usize,
    /// Optional logical streamed-response byte ceiling.
    max_stream_response_bytes: Option<usize>,
    /// Step selected after the current completion.
    next_step: Option<Arc<str>>,
    /// Locally emitted or terminal buffered chunks awaiting delivery.
    pending_chunks: VecDeque<CompletionOutput>,
    /// Transition-selected completion retains its pacing plan until each pull.
    pending_completion: Option<CompletionOutput>,
    /// Reusable one-step executor.
    runner: super::runner::IrrStepRunner,
    /// Iteration state held between active steps.
    state: Option<IterationState>,
    /// Ordered transition rules for every named step.
    step_transitions: HashMap<Arc<str>, Vec<super::config::StepTransition>>,
}

impl IrrStreamingSession {
    /// Create a logical session from the already opened first streamed step.
    #[expect(
        clippy::too_many_arguments,
        reason = "session owns the complete logical response state"
    )]
    pub(super) fn new(
        runner: super::runner::IrrStepRunner,
        current_step: Arc<str>,
        current_request: crate::SubRequest,
        outcome: super::StepOutcome,
        body: Box<SubResponseBody>,
        continuation: FilteredSubrequestContinuation,
        pending_chunks: VecDeque<CompletionOutput>,
        step_transitions: HashMap<Arc<str>, Vec<super::config::StepTransition>>,
        max_state_bytes: usize,
        max_stream_response_bytes: Option<usize>,
    ) -> Self {
        Self {
            current: Some(FilteredStreamingBody::new(body, continuation)),
            current_outcome: Some(outcome),
            current_request,
            current_step,
            done: false,
            deferred_error: None,
            emitted_bytes: 0,
            extensions: None,
            finish_after_pending: false,
            max_state_bytes,
            max_stream_response_bytes,
            next_step: None,
            pending_chunks,
            pending_completion: None,
            runner,
            state: None,
            step_transitions,
        }
    }

    /// Account for one outgoing chunk against the logical byte ceiling.
    fn checked_chunk(&mut self, chunk: Bytes) -> Result<Option<Bytes>, FilterError> {
        self.emitted_bytes = self.checked_chunk_total(chunk.len())?;
        Ok(Some(chunk))
    }

    /// Reject a complete logical chunk before it can spend bandwidth allowance.
    fn checked_chunk_total(&self, bytes: usize) -> Result<usize, FilterError> {
        checked_output_total(self.emitted_bytes, self.max_stream_response_bytes, bytes)
    }

    /// Pass the remaining logical ceiling into the active body before pacing.
    async fn next_current(&mut self) -> Result<Option<Bytes>, FilterError> {
        let result = {
            let current = self
                .current
                .as_mut()
                .ok_or_else(|| -> FilterError { "iterative_request_router: no active body".into() })?;
            if let Some(limit) = self.max_stream_response_bytes {
                current.limit_active_output(limit.saturating_sub(self.emitted_bytes), limit);
            }
            current.next_chunk().await
        };
        if result.as_ref().is_err_and(|error| {
            error
                .downcast_ref::<crate::filtered_subrequest::CalloutResponseTooLarge>()
                .is_some()
        }) {
            self.done = true;
            return Err("iterative_request_router: logical stream byte limit exceeded".into());
        }
        result
    }

    /// Transition rules for the current step.
    fn transitions(&self) -> &[super::config::StepTransition] {
        self.step_transitions.get(&self.current_step).map_or(&[], Vec::as_slice)
    }

    /// Persist a completed step and select the next session phase.
    #[expect(
        clippy::too_many_lines,
        reason = "completion handles limits, failures, and transitions"
    )]
    fn apply_completion(
        &mut self,
        mut completion: StepCompletion,
        outcome: &super::StepOutcome,
        completion_output: Option<CompletionOutput>,
        terminal_body: Option<Bytes>,
    ) -> Result<(), FilterError> {
        completion.state.previous_response = Some(outcome.response.clone());
        completion.state.iteration += 1;
        if let Err(error) = ensure_combined_retained_limit(
            completion.state.retained_bytes(),
            self.pending_chunks.iter().map(CompletionOutput::len_bytes),
            self.max_state_bytes,
        ) {
            self.extensions = Some(completion.extensions);
            self.state = Some(completion.state);
            return Err(error);
        }
        let transition = super::evaluate_transitions(self.transitions(), outcome, &completion.filter_results);
        let abnormal_completion = completion.termination.is_some();
        let unhandled_termination = completion
            .termination
            .as_ref()
            .is_some_and(|termination| !termination.is_handled());
        if unhandled_termination
            && matches!(
                transition,
                super::TransitionResult::Done | super::TransitionResult::NoMatch
            )
        {
            let cause = completion.termination.as_ref().map(StreamTermination::cause);
            self.extensions = Some(completion.extensions);
            self.state = Some(completion.state);
            self.deferred_error =
                Some(format!("iterative_request_router: unhandled upstream stream termination: {cause:?}").into());
            return Ok(());
        }
        let completion_output = (!abnormal_completion || !matches!(transition, super::TransitionResult::Next(_)))
            .then_some(completion_output)
            .flatten();
        if abnormal_completion && matches!(transition, super::TransitionResult::Next(_)) {
            completion.pending_chunks.clear();
        }
        let terminal_body = matches!(
            transition,
            super::TransitionResult::Done | super::TransitionResult::NoMatch
        )
        .then_some(terminal_body)
        .flatten()
        .filter(|body| !body.is_empty());
        if let Err(error) = ensure_combined_retained_limit(
            completion.state.retained_bytes(),
            self.pending_chunks
                .iter()
                .chain(completion.pending_chunks.iter())
                .map(CompletionOutput::len_bytes)
                .chain(terminal_body.iter().map(Bytes::len))
                .chain(completion_output.iter().map(CompletionOutput::len_bytes)),
            self.max_state_bytes,
        ) {
            self.extensions = Some(completion.extensions);
            self.state = Some(completion.state);
            return Err(error);
        }
        self.pending_chunks.extend(completion.pending_chunks);
        self.pending_completion = completion_output;
        self.extensions = Some(completion.extensions);
        self.state = Some(completion.state);
        match transition {
            super::TransitionResult::Next(next) => {
                let next_body = completion
                    .next_iteration_body
                    .unwrap_or_else(|| self.current_request.body.clone());
                self.current_request = crate::SubRequest {
                    method: self.current_request.method.clone(),
                    uri: self.current_request.uri.clone(),
                    headers: http::HeaderMap::new(),
                    body: next_body,
                };
                self.next_step = Some(next);
            },
            super::TransitionResult::Done | super::TransitionResult::NoMatch => {
                self.pending_chunks
                    .extend(terminal_body.map(CompletionOutput::buffered));
                self.finish_after_pending = true;
            },
        }
        Ok(())
    }

    /// Consume the current body after clean or typed completion.
    fn finish_current(&mut self) -> Result<(), FilterError> {
        let (completion, completion_output) = self.take_current_completion()?;
        let outcome = self
            .current_outcome
            .take()
            .ok_or_else(|| -> FilterError { "iterative_request_router: current step outcome missing at EOF".into() })?;
        self.apply_completion(completion, &outcome, completion_output, None)
    }

    /// Move the finished body out before converting its retained continuation.
    fn take_current_parts(
        &mut self,
    ) -> Result<(FilteredSubrequestContinuation, Option<CompletionOutput>), FilterError> {
        self.current
            .take()
            .map(FilteredStreamingBody::into_finished_parts)
            .ok_or_else(|| -> FilterError { "iterative_request_router: current stream missing at EOF".into() })
    }

    /// Keep owned body/continuation temporaries out of the completion dispatch frame.
    fn take_current_completion(&mut self) -> Result<(StepCompletion, Option<CompletionOutput>), FilterError> {
        let (continuation, completion_output) = self.take_current_parts()?;
        match step_completion_from(continuation) {
            Ok(completion) => Ok((completion, completion_output)),
            Err(error) => {
                let (error, restored_extensions) = error.into_parts();
                self.extensions = Some(restored_extensions);
                Err(error)
            },
        }
    }

    /// Open and classify the next selected step.
    #[expect(clippy::too_many_lines, reason = "next step may fail over, buffer, or stream")]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "opened step is destructured across match arms"
    )]
    #[expect(
        clippy::large_stack_frames,
        reason = "opening a step reconstructs its filter context"
    )]
    async fn open_next(&mut self) -> Result<(), FilterError> {
        let next = self
            .next_step
            .take()
            .ok_or_else(|| -> FilterError { "iterative_request_router: next step missing".into() })?;
        self.current_step = next;
        if let Some(extensions) = self.extensions.as_mut() {
            super::clear_selected_application(extensions);
        }
        let state = self.state.take().ok_or_else(|| -> FilterError {
            "iterative_request_router: iteration state missing between steps".into()
        })?;
        if state.iteration >= state.max_iterations {
            return Err("iterative_request_router: max iterations exhausted".to_owned().into());
        }
        let extensions = self.extensions.take().unwrap_or_default();
        let opened =
            match Box::pin(
                self.runner
                    .open_step(&self.current_step, &self.current_request, &state, extensions),
            )
            .await
            {
                Ok(opened) => opened,
                Err(error) => {
                    let (error, restored_extensions) = error.into_parts();
                    self.extensions = Some(restored_extensions);
                    self.state = Some(state);
                    return Err(error);
                },
            };
        let super::runner::OpenedStep { continuation, kind } = opened;
        match kind {
            super::runner::OpenedStepKind::Streaming { body, outcome } => {
                if !super::streaming_transition_order_is_valid(self.transitions()) {
                    (*body).cancel().await;
                    self.extensions = Some(super::strip_iteration_extensions(continuation.into_parent_extensions()));
                    self.state = Some(state);
                    return Err(format!(
                        "iterative_request_router: step '{}' selected streaming with interleaved transition phases",
                        self.current_step
                    )
                    .into());
                }
                match super::evaluate_header_transitions(self.transitions(), &outcome) {
                    super::TransitionResult::Next(next) => {
                        let mut skipped = FilteredStreamingBody::new(body, continuation);
                        if let Err(error) = skipped.suppress().await {
                            self.extensions = Some(super::strip_iteration_extensions(
                                skipped.into_continuation().into_parent_extensions(),
                            ));
                            self.state = Some(state);
                            return Err(error);
                        }
                        let mut completion = match step_completion_from(skipped.into_continuation()) {
                            Ok(completion) => completion,
                            Err(error) => {
                                let (error, restored_extensions) = error.into_parts();
                                self.extensions = Some(restored_extensions);
                                self.state = Some(state);
                                return Err(error);
                            },
                        };
                        completion.state.previous_response = None;
                        completion.state.iteration += 1;
                        if let Err(error) = ensure_combined_retained_limit(
                            completion.state.retained_bytes(),
                            self.pending_chunks.iter().map(CompletionOutput::len_bytes),
                            self.max_state_bytes,
                        ) {
                            self.extensions = Some(completion.extensions);
                            self.state = Some(completion.state);
                            return Err(error);
                        }
                        self.extensions = Some(completion.extensions);
                        self.state = Some(completion.state);
                        self.current_request = crate::SubRequest {
                            method: self.current_request.method.clone(),
                            uri: self.current_request.uri.clone(),
                            headers: http::HeaderMap::new(),
                            body: completion
                                .next_iteration_body
                                .unwrap_or_else(|| self.current_request.body.clone()),
                        };
                        self.next_step = Some(next);
                    },
                    super::TransitionResult::Done | super::TransitionResult::NoMatch => {
                        self.current = Some(FilteredStreamingBody::new(body, continuation));
                        self.current_outcome = Some(outcome);
                    },
                }
            },
            super::runner::OpenedStepKind::Complete(outcome) => {
                let completion = match step_completion_from(continuation) {
                    Ok(completion) => completion,
                    Err(error) => {
                        let (error, restored_extensions) = error.into_parts();
                        self.extensions = Some(restored_extensions);
                        self.state = Some(state);
                        return Err(error);
                    },
                };
                let abnormal_completion = completion.termination.is_some();
                let completion_output =
                    abnormal_completion.then(|| CompletionOutput::buffered(outcome.response.body.clone()));
                let terminal_body = (!abnormal_completion).then(|| outcome.response.body.clone());
                self.apply_completion(completion, &outcome, completion_output, terminal_body)?;
            },
        }
        Ok(())
    }

    /// Drain selected completion only when the consumer requests another prefix.
    async fn next_pending(&mut self) -> Result<Option<Bytes>, FilterError> {
        if let Some(chunk) = self.next_queued().await? {
            return Ok(Some(chunk));
        }
        let emitted = self.emitted_bytes;
        let limit = self.max_stream_response_bytes;
        if let Some(completion) = self.pending_completion.as_mut() {
            let result = completion
                .next_chunk(|bytes| checked_output_total(emitted, limit, bytes).map(|_| ()))
                .await;
            if result.is_err() {
                self.done = true;
                self.pending_completion = None;
            }
            if let Some(chunk) = result? {
                return self.checked_chunk(chunk);
            }
            self.pending_completion = None;
        }
        Ok(None)
    }

    /// Admit queued buffered-step output only after its logical ceiling check.
    async fn next_queued(&mut self) -> Result<Option<Bytes>, FilterError> {
        let emitted = self.emitted_bytes;
        let limit = self.max_stream_response_bytes;
        while let Some(output) = self.pending_chunks.front_mut() {
            match output
                .next_chunk(|bytes| checked_output_total(emitted, limit, bytes).map(|_| ()))
                .await
            {
                Ok(Some(chunk)) => return self.checked_chunk(chunk),
                Ok(None) => {
                    self.pending_chunks.pop_front();
                },
                Err(error) => {
                    self.pending_chunks.clear();
                    self.done = true;
                    return Err(error);
                },
            }
        }
        Ok(None)
    }
}

/// Validate a complete logical output before splitting it into paced prefixes.
fn checked_output_total(emitted: usize, limit: Option<usize>, bytes: usize) -> Result<usize, FilterError> {
    let total = emitted
        .checked_add(bytes)
        .ok_or_else(|| -> FilterError { "iterative_request_router: stream byte count overflow".into() })?;
    if limit.is_some_and(|limit| total > limit) {
        return Err("iterative_request_router: logical stream byte limit exceeded".into());
    }
    Ok(total)
}

/// Enforce the shared retained-state and pending-output ceiling using the
/// final state produced by the complete response-filter lifecycle.
pub(super) fn ensure_combined_retained_limit(
    state_bytes: usize,
    mut chunk_lengths: impl Iterator<Item = usize>,
    limit: usize,
) -> Result<(), FilterError> {
    let retained = chunk_lengths.try_fold(state_bytes, |retained, chunk_len| {
        retained
            .checked_add(chunk_len)
            .ok_or_else(|| -> FilterError { "iterative_request_router: retained state size overflow".into() })
    })?;
    if retained > limit {
        return Err("iterative_request_router: retained state limit exceeded"
            .to_owned()
            .into());
    }
    Ok(())
}

#[async_trait]
impl StreamingResponseBody for IrrStreamingSession {
    async fn next_chunk(&mut self) -> Result<Option<Bytes>, FilterError> {
        loop {
            if let Some(chunk) = self.next_pending().await? {
                return Ok(Some(chunk));
            }
            if let Some(error) = self.deferred_error.take() {
                self.done = true;
                return Err(error);
            }
            if self.finish_after_pending || self.done {
                self.done = true;
                return Ok(None);
            }
            if self.current.is_some() {
                if let Some(chunk) = self.next_current().await? {
                    return self.checked_chunk(chunk);
                }
                self.finish_current()?;
                continue;
            }
            if self.next_step.is_some() {
                Box::pin(self.open_next()).await?;
                continue;
            }
            return Err("iterative_request_router: streaming session has no runnable phase"
                .to_owned()
                .into());
        }
    }

    async fn suppress(&mut self) -> Result<(), FilterError> {
        self.pending_completion = None;
        loop {
            self.pending_chunks.clear();
            if let Some(error) = self.deferred_error.take() {
                self.done = true;
                return Err(error);
            }
            if self.finish_after_pending || self.done {
                self.done = true;
                return Ok(());
            }
            if let Some(current) = self.current.as_mut() {
                current.suppress().await?;
                self.finish_current()?;
                continue;
            }
            if self.next_step.is_some() {
                Box::pin(self.open_next()).await?;
                continue;
            }
            return Err(
                "iterative_request_router: suppressed streaming session has no runnable phase"
                    .to_owned()
                    .into(),
            );
        }
    }

    async fn cancel(&mut self) {
        self.pending_completion = None;
        if let Some(current) = self.current.as_mut() {
            current.cancel().await;
        }
        self.current = None;
        self.pending_chunks.clear();
        self.next_step = None;
        self.done = true;
    }

    fn swap_extensions(&mut self, extensions: &mut RequestExtensions) {
        if let Some(current) = self.current.as_mut() {
            current.swap_extensions(extensions);
        } else if let Some(owned) = self.extensions.as_mut() {
            std::mem::swap(owned, extensions);
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::ensure_combined_retained_limit;

    /// A completed session with no transport, ready to drain selected completion.
    #[expect(
        clippy::too_many_lines,
        reason = "initialize the owned logical session without opening a transport"
    )]
    fn completed_session(limit: usize, emitted: usize) -> super::IrrStreamingSession {
        use std::{
            collections::{HashMap, VecDeque},
            sync::Arc,
            time::{Duration, Instant},
        };
        let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(1, None));
        let runner = super::super::runner::IrrStepRunner::new(
            client,
            0,
            100,
            100,
            crate::filtered_subrequest::SubrequestRuntime::new(None, false, None, Instant::now()),
            HashMap::new(),
            Duration::from_secs(1),
        );
        super::IrrStreamingSession {
            current: None,
            current_outcome: None,
            current_request: crate::SubRequest {
                method: http::Method::GET,
                uri: http::Uri::from_static("/"),
                headers: http::HeaderMap::new(),
                body: Bytes::new(),
            },
            current_step: Arc::from("completed"),
            done: false,
            deferred_error: None,
            emitted_bytes: emitted,
            extensions: None,
            finish_after_pending: true,
            max_state_bytes: 100,
            max_stream_response_bytes: Some(limit),
            next_step: None,
            pending_chunks: VecDeque::new(),
            pending_completion: Some(crate::filtered_subrequest::CompletionOutput::buffered(
                Bytes::from_static(b"end"),
            )),
            runner,
            state: None,
            step_transitions: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn completion_limit_rejects_the_logical_chunk_and_drops_its_plan_before_release() {
        for emitted in [3, 5] {
            let mut session = completed_session(5, emitted);
            let result = session.next_pending().await;
            assert!(result.is_err_and(|error| error.to_string().contains("logical stream byte limit")));
            assert!(session.done);
            assert!(
                session.pending_completion.is_none(),
                "an oversized completion must be dropped before admission"
            );
            assert_eq!(session.emitted_bytes, emitted);
            drop(session);
        }
        let mut exact = completed_session(5, 2);
        assert!(
            exact
                .next_pending()
                .await
                .is_ok_and(|chunk| chunk == Some(Bytes::from_static(b"end")))
        );
        assert_eq!(exact.emitted_bytes, 5);
        drop(exact);
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn ordinary_output_is_rejected_before_any_bandwidth_wait_or_debit() {
        use crate::StreamingResponseBody as _;
        for emitted in [false, true] {
            for burst in [0, 100] {
                let (inner, schedule) = crate::filtered_subrequest::paced_test_output(
                    1,
                    burst,
                    if emitted { 100 } else { 0 },
                    if emitted { 0 } else { 100 },
                );
                let mut session = completed_session(100, 100);
                session.finish_after_pending = false;
                session.pending_completion = None;
                session.current = Some(inner);
                let result = tokio::time::timeout(std::time::Duration::from_millis(50), session.next_chunk()).await;
                assert!(
                    result
                        .is_ok_and(|outcome| outcome
                            .is_err_and(|error| error.to_string().contains("logical stream byte limit"))),
                    "size rejection must precede pacing"
                );
                assert_eq!(session.emitted_bytes, 100);
                session.cancel().await;
                drop(session);
                if burst != 0 {
                    assert!(schedule.prepare(100).delay().is_zero());
                }
            }
        }
    }

    #[test]
    fn completion_rechecks_final_state_with_pending_output() {
        let chunks = [Bytes::from_static(b"123")];
        let result = ensure_combined_retained_limit(8, chunks.iter().map(Bytes::len), 10);
        assert!(
            result
                .as_ref()
                .is_err_and(|error| error.to_string().contains("retained state limit")),
            "combined limit failure should identify retained state: {result:?}"
        );
    }

    #[cfg(feature = "bandwidth")]
    fn queued_session(burst: u64) -> (super::IrrStreamingSession, std::sync::Arc<crate::bandwidth::Schedule>) {
        let schedule = crate::bandwidth::Schedule::new(1, burst);
        let mut extensions = crate::RequestExtensions::new();
        crate::bandwidth::push_download_schedule(&mut extensions, std::sync::Arc::clone(&schedule));
        let mut session = completed_session(1000, 0);
        session.pending_completion = None;
        session
            .pending_chunks
            .push_back(crate::filtered_subrequest::CompletionOutput::generated(
                Bytes::from(vec![b'e'; 1000]),
                &extensions,
                std::time::Instant::now() + std::time::Duration::from_secs(10),
            ));
        (session, schedule)
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn buffered_emission_limit_precedes_waiting_and_spending() {
        for burst in [0, 1000] {
            let (mut session, schedule) = queued_session(burst);
            session.emitted_bytes = 1000;
            let result = tokio::time::timeout(std::time::Duration::from_millis(30), session.next_pending()).await;
            assert!(result.is_ok_and(|result| {
                result.is_err_and(|error| error.to_string().contains("logical stream byte limit"))
            }));
            assert!(session.done && session.pending_chunks.is_empty());
            if burst != 0 {
                assert!(schedule.prepare(1000).delay().is_zero());
            }
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn cancelled_buffered_emission_refunds_every_unreturned_byte() {
        let (mut session, schedule) = queued_session(10);
        assert!(matches!(session.next_pending().await, Ok(Some(chunk)) if chunk.len() == 10));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), session.next_pending())
                .await
                .is_err_and(|_| session.emitted_bytes == 10)
        );
        assert!(schedule.prepare(10).delay() <= std::time::Duration::from_secs(10));
        assert_eq!(session.emitted_bytes, 10);
        assert!(
            session
                .next_pending()
                .await
                .is_err_and(|error| error.to_string().contains("output release was cancelled"))
        );
        assert!(session.done && session.pending_chunks.is_empty());
        drop(session);
    }

    #[cfg(feature = "bandwidth")]
    #[test]
    fn abandoned_buffered_emission_never_spends_its_burst() {
        let (session, schedule) = queued_session(1000);
        drop(session);
        assert!(schedule.prepare(1000).delay().is_zero());
    }

    #[test]
    fn completion_accepts_exact_combined_retained_limit() {
        let chunks = [Bytes::from_static(b"12")];
        let result = ensure_combined_retained_limit(8, chunks.iter().map(Bytes::len), 10);
        assert!(
            result.is_ok(),
            "final state and pending chunks should be accepted at the exact limit: {result:?}"
        );
    }
}
