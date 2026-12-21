// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Reusable execution of a filtered HTTP sub-request.
//!
//! [`FilteredSubrequestExecutor`] runs a single named filter pipeline against a
//! sub-request and returns owned continuation state: it reconstructs a nested
//! [`HttpFilterContext`](crate::HttpFilterContext), runs the request, request-body,
//! response, and (for buffered responses) response-body phases, applies the same
//! forwarding boundary as the normal upstream path, dispatches the transport in
//! either buffered or streaming mode, and captures a
//! [`FilteredSubrequestContinuation`] the caller drives to completion.
//!
//! With the `bandwidth` feature, `bandwidth_limit` only reserves bytes and this
//! executor waits for those reservations before it sends a request body or
//! releases response bytes. A reservation it does not release is refunded.
//!
//! The executor owns three transient extension mechanisms end-to-end
//! ([`RetainedFilterResults`], [`PendingStreamChunks`], and
//! [`StreamTermination`]) and recognizes four framework-defined caller-staged
//! channels: [`PendingCredentials`], which it drains to materialize each
//! authority-bound secret only after resolving the destination (see
//! [`DeferredCredential`](crate::DeferredCredential)); [`StagedUpstream`],
//! which it drains to seed the sub-request's upstream before the request phase so
//! a callout can dial a known destination without an upstream-selecting filter;
//! [`StagedResponseMode`], which selects buffered or streaming delivery without
//! a mode-selecting filter;
//! and, with the `chain-binding` feature, `StagedCluster`, which names a
//! top-level cluster whose endpoint the executor selects, pins, retries under
//! the cluster's retry policy, and reports to passive health.
//! It also scopes the parent's upstream state: on entry it clears the
//! exchange-local upstream selection and, with the `upstream-binding` feature,
//! sets the parent's logical binding aside (an IRR step keeps seeing it, a
//! callout starts unbound), and it restores that checkpoint on every exit.
//! It otherwise never
//! inspects caller-injected extension types. Callers that stash their own state
//! in the request extensions recover it from
//! [`FilteredSubrequestError::into_parts`],
//! [`FilteredSubrequestContinuation::into_parent_extensions`], or
//! [`FilteredSubrequestContinuation::into_completion`], and strip it themselves.
//!
//! Retained-state accounting is delegated to the caller through the
//! [`RetainedStateAccounting`] hook so the executor stays independent of any
//! particular caller's state layout while still enforcing a ceiling at every
//! phase boundary.

mod attempt;
mod context;
mod continuation;
#[cfg(feature = "bandwidth")]
mod pace;
mod sanitize;
#[cfg(feature = "chain-binding")]
mod staged_cluster;
#[cfg(test)]
#[cfg(feature = "chain-binding")]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "tests"
)]
mod staged_cluster_fallback_tests;
#[cfg(test)]
#[cfg(feature = "chain-binding")]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "tests"
)]
mod staged_cluster_pin_tests;
#[cfg(test)]
#[cfg(feature = "chain-binding")]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::large_stack_frames,
    reason = "tests"
)]
mod staged_cluster_tests;
mod streaming;
#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests;
mod transport;
mod types;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::HeaderMap;
use praxis_core::{
    connectivity::Upstream,
    subrequest::{FrameworkHeaders, RequestProgress, StreamLimits, SubRequestError},
};
use tracing::{Instrument as _, warn};

#[cfg(feature = "chain-binding")]
pub use self::types::{DialedEndpoint, StagedCluster};
use self::{
    attempt::AttemptResult,
    context::{ScopedSubrequestContext, SubrequestRuntimeResources, build_sub_filter_context},
    sanitize::{
        apply_request_header_mutations, body_exceeds_limit, ensure_destination_host, fold_pending_into,
        response_body_overflow_limit, sanitize_subrequest_headers, sanitize_subresponse_headers, set_authority_host,
        streaming_transport_limit, strip_reserved_headers, subrequest_uri, subresponse_from_rejection,
    },
    transport::{build_peers, classify_transport_failure, stream_termination_cause},
};
pub(crate) use self::{
    continuation::FilteredSubrequestContinuation,
    streaming::{CalloutStreamingBody, FilteredStreamingBody},
    types::{
        FilteredSubrequestError, FilteredSubrequestInput, OpenedResponse, OpenedSubrequest, RawResponse,
        ResponseOrigin, ResponseTooLargeInfo, SubrequestOutcome,
    },
};
#[cfg(feature = "iterative-request-router")]
pub(crate) use self::{
    continuation::SubrequestCompletion, sanitize::normalize_response_status, streaming::CompletionOutput,
};
pub use self::{
    streaming::{CalloutResponseTooLarge, StreamBodySuppressed},
    types::{
        CalloutOutcome, CalloutResponse, ClassifiedCallout, StagedResponseMode, StagedUpstream, StagedUpstreamFallback,
        SubrequestRuntime, TransportFailure,
    },
};
#[cfg(feature = "chain-binding")]
use crate::credentials::{InjectedSet, PendingCredentials, ResolvedDestination};
#[cfg(feature = "bound-upstream-request-body")]
use crate::extensions::BoundRequestBodyRewrite;
#[cfg(feature = "upstream-binding")]
use crate::extensions::{BoundUpstream, BoundUpstreamFrozen};
use crate::{
    FilterAction, FilterError, FilterPipeline, StreamTermination, StreamTerminationCause, SubRequest,
    SubRequestResponseMode, SubResponse,
    actions::Rejection,
    cancel_bandwidth,
    context::PendingStreamChunks,
    extensions::{RequestExtensions, SelectedClusterApplication},
    results::RetainedFilterResults,
    route_decision,
};

/// Parent routing state shadowed while a nested pipeline executes.
#[cfg(feature = "upstream-binding")]
struct ParentUpstreamState {
    /// Parent request's logical cluster binding.
    binding: Option<BoundUpstream>,
    /// Whether the parent binding had already reached its freeze point.
    frozen: bool,
    /// Body the parent's bound-upstream phase rewrote, kept away from the
    /// nested pipeline so its executor cannot take it as its own.
    #[cfg(feature = "bound-upstream-request-body")]
    body_rewrite: Option<BoundRequestBodyRewrite>,
}

/// Stack form supports filtered sub-requests nested inside another filtered
/// sub-request without overwriting the outer restoration checkpoint.
#[cfg(feature = "upstream-binding")]
#[derive(Default)]
struct ParentUpstreamStates(Vec<ParentUpstreamState>);

/// Save parent routing state before a nested pipeline runs.
///
/// A nested pipeline that `inherits_binding` (an IRR step) keeps seeing the
/// parent's binding; any other (an outbound callout) starts unbound, so its own
/// binding router can publish without colliding with the parent's frozen one.
/// The parent's bound-body rewrite is always set aside so the nested executor
/// cannot take it as its own.
#[cfg(feature = "upstream-binding")]
fn enter_nested_upstream_scope(extensions: &mut RequestExtensions, inherits_binding: bool) {
    enter_nested_transport_scope(extensions);
    route_decision::enter_nested_scope(extensions);
    let (binding, frozen) = if inherits_binding {
        (
            extensions.get::<BoundUpstream>().cloned(),
            extensions.get::<BoundUpstreamFrozen>().is_some(),
        )
    } else {
        (
            extensions.remove::<BoundUpstream>(),
            extensions.remove::<BoundUpstreamFrozen>().is_some(),
        )
    };
    let state = ParentUpstreamState {
        binding,
        frozen,
        #[cfg(feature = "bound-upstream-request-body")]
        body_rewrite: extensions.remove::<BoundRequestBodyRewrite>(),
    };
    let mut states = extensions.remove::<ParentUpstreamStates>().unwrap_or_default();
    states.0.push(state);
    extensions.insert(states);
    extensions.remove::<SelectedClusterApplication>();
}

/// Without the `upstream-binding` feature there is no binding to shadow; a
/// nested pipeline only starts without the parent's upstream selection.
#[cfg(not(feature = "upstream-binding"))]
fn enter_nested_upstream_scope(extensions: &mut RequestExtensions, _inherits_binding: bool) {
    enter_nested_transport_scope(extensions);
    route_decision::enter_nested_scope(extensions);
    extensions.remove::<SelectedClusterApplication>();
}

/// Remove nested routing state and restore the most recent parent checkpoint.
#[cfg(feature = "upstream-binding")]
fn restore_parent_upstream_scope(extensions: &mut RequestExtensions) {
    restore_parent_transport_scope(extensions);
    route_decision::restore_parent_scope(extensions);
    extensions.remove::<SelectedClusterApplication>();
    let Some(mut states) = extensions.remove::<ParentUpstreamStates>() else {
        return;
    };
    let Some(state) = states.0.pop() else {
        return;
    };
    extensions.remove::<BoundUpstream>();
    extensions.remove::<BoundUpstreamFrozen>();
    if let Some(binding) = state.binding {
        extensions.insert(binding);
    }
    if state.frozen {
        extensions.insert(BoundUpstreamFrozen);
    }
    #[cfg(feature = "bound-upstream-request-body")]
    {
        extensions.remove::<BoundRequestBodyRewrite>();
        if let Some(body_rewrite) = state.body_rewrite {
            extensions.insert(body_rewrite);
        }
    }
    if !states.0.is_empty() {
        extensions.insert(states);
    }
}

/// Without the `upstream-binding` feature the only nested state to clear is
/// the nested pipeline's upstream selection.
#[cfg(not(feature = "upstream-binding"))]
fn restore_parent_upstream_scope(extensions: &mut RequestExtensions) {
    restore_parent_transport_scope(extensions);
    route_decision::restore_parent_scope(extensions);
    extensions.remove::<SelectedClusterApplication>();
}

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Idle timeout applied to a streaming sub-request transport.
///
/// The absolute per-step deadline still bounds total duration; this only
/// caps the gap between upstream chunks so a stalled source is abandoned.
pub(crate) const STREAMING_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Cancellation-safe outcome of a nested transport phase.
///
/// A filter can retain the shared signal while its async response hook is
/// cancelled. A local timeout leaves it neutral; transport entry is a failure
/// until the transport supplies an actual response outcome. Waiting for
/// upload bandwidth is local policy, not transport, so an attempt that ends
/// there stays neutral.
#[derive(Clone)]
pub(crate) struct NestedTransportOutcome {
    /// Neutral, started, succeeded, or failed.
    state: Arc<AtomicU8>,
    /// False while the attempt waits for upload admission.
    in_transport: Arc<AtomicBool>,
}

/// Test-only suspension after transport classification but before peer setup.
#[cfg(test)]
#[derive(Clone)]
pub(super) struct PeerPreparationGate {
    /// Signals that the executor reached peer preparation.
    pub(super) entered: Arc<tokio::sync::Notify>,
    /// Releases peer preparation when a test chooses to.
    pub(super) release: Arc<tokio::sync::Notify>,
}

/// Parent transport signals suspended while a child sub-request executes.
#[derive(Default)]
struct ParentTransportOutcomes(Vec<ParentTransportState>);

/// Transport metadata that belongs only to the containing exchange.
struct ParentTransportState {
    /// Parent cancellation and circuit state.
    outcome: Option<NestedTransportOutcome>,
    /// Endpoint reached by the parent.
    forwarded: Option<crate::UpstreamForwardedEndpoint>,
    /// The parent bypassed its selected cluster.
    uncontacted: Option<crate::ClusterNotContacted>,
}

/// Keep child cancellation from changing its parent's circuit outcome.
fn enter_nested_transport_scope(extensions: &mut RequestExtensions) {
    #[cfg(feature = "bandwidth")]
    crate::BandwidthLimitFilter::enter_body_scope(extensions);
    let parent = extensions.remove::<NestedTransportOutcome>();
    let mut stack = extensions.remove::<ParentTransportOutcomes>().unwrap_or_default();
    let forwarded = extensions.remove::<crate::UpstreamForwardedEndpoint>();
    stack.0.push(ParentTransportState {
        outcome: parent,
        forwarded,
        uncontacted: extensions.remove::<crate::ClusterNotContacted>(),
    });
    extensions.insert(stack);
}

/// Restore the signal owned by the containing sub-request.
fn restore_parent_transport_scope(extensions: &mut RequestExtensions) {
    #[cfg(feature = "bandwidth")]
    crate::BandwidthLimitFilter::leave_body_scope(extensions);
    extensions.remove::<NestedTransportOutcome>();
    extensions.remove::<crate::UpstreamForwardedEndpoint>();
    let Some(mut stack) = extensions.remove::<ParentTransportOutcomes>() else {
        return;
    };
    if let Some(state) = stack.0.pop() {
        extensions.remove::<crate::ClusterNotContacted>();
        if let Some(marker) = state.uncontacted {
            extensions.insert(marker);
        }
        if let Some(parent) = state.outcome {
            extensions.insert(parent);
        }
        if let Some(forwarded) = state.forwarded {
            extensions.insert(forwarded);
        }
    }
    if !stack.0.is_empty() {
        extensions.insert(stack);
    }
}

impl NestedTransportOutcome {
    /// Make a neutral signal for the next nested exchange.
    ///
    /// `in_transport` is the executor's flag that upload admission clears
    /// while it waits for bandwidth.
    pub(crate) fn new(in_transport: &Arc<AtomicBool>) -> Self {
        Self {
            state: Arc::new(AtomicU8::new(0)),
            in_transport: Arc::clone(in_transport),
        }
    }

    /// Start an unresolved transport attempt.
    pub(crate) fn start(&self) {
        self.state.store(1, Ordering::Release);
    }

    /// Record the transport's response classification before async hooks run.
    pub(crate) fn response(&self, status: u16) {
        self.state
            .store(u8::from(status >= 500).saturating_add(2), Ordering::Release);
    }

    /// Whether cancellation should count as an upstream failure.
    pub(crate) fn failed(&self) -> bool {
        match self.state.load(Ordering::Acquire) {
            1 => self.in_transport.load(Ordering::Acquire),
            3 => true,
            _ => false,
        }
    }

    /// Whether a successful upstream response was observed before cancellation.
    pub(crate) fn succeeded(&self) -> bool {
        self.state.load(Ordering::Acquire) == 2
    }
}

// -----------------------------------------------------------------------------
// Retained-State Accounting
// -----------------------------------------------------------------------------

/// Caller-supplied accounting for retained sub-request state.
///
/// The executor enforces a ceiling on caller-owned retained state at every
/// phase boundary without knowing how that state is represented. Callers
/// implement this to report, from the live request extensions, whether their
/// retained footprint currently exceeds the limit.
pub(crate) trait RetainedStateAccounting {
    /// Whether the caller-owned retained state currently exceeds its ceiling.
    fn exceeds_limit(&self, extensions: &RequestExtensions) -> bool;
}

// -----------------------------------------------------------------------------
// Sub-Request Error
// -----------------------------------------------------------------------------

impl FilteredSubrequestError {
    /// Build an error before a nested filter context exists.
    fn new(error: FilterError, extensions: RequestExtensions) -> Self {
        Self {
            error,
            extensions,
            too_large: None,
            dial_attempts: 0,
        }
    }

    /// Recover caller-owned extensions from a failed nested context.
    ///
    /// Only the executor-owned mechanisms are stripped; caller-injected
    /// extension types remain for the caller to remove before returning them
    /// to the parent request context.
    fn capture(error: FilterError, ctx: &mut ScopedSubrequestContext<'_>) -> Self {
        ctx.finish_without_response();
        #[cfg(feature = "chain-binding")]
        {
            ctx.extensions.outbound = std::mem::take(&mut ctx.parent_scope);
        }
        ctx.extensions.remove::<PendingStreamChunks>();
        ctx.extensions.remove::<RetainedFilterResults>();
        ctx.extensions.remove::<StreamTermination>();
        // A failed step did not release its body. Dropping the grants here
        // returns the unsent bytes to the shared schedule immediately.
        cancel_bandwidth(&mut ctx.extensions);
        Self::new(error, std::mem::take(&mut ctx.extensions))
    }

    /// Attach the typed overflow detail carried by a response-size-limit breach.
    #[must_use]
    fn with_too_large(mut self, info: ResponseTooLargeInfo) -> Self {
        self.too_large = Some(info);
        self
    }

    /// Record how many transport dials ran before this error.
    #[must_use]
    fn with_dial_attempts(mut self, dial_attempts: u32) -> Self {
        self.dial_attempts = dial_attempts;
        self
    }

    /// The typed overflow detail, when this error is a response-size breach.
    pub(crate) fn too_large(&self) -> Option<ResponseTooLargeInfo> {
        self.too_large
    }

    /// Split the error from the extensions its caller must restore.
    ///
    /// The parent's upstream scope (its selection and, with binding, its
    /// logical binding) has already been restored into these extensions.
    ///
    /// The typed overflow detail is intentionally dropped here: string-based
    /// callers (the iterative request router's `IrrStepRunner`) keep their
    /// existing behavior, while callers that need the classification read it
    /// through [`too_large`](Self::too_large) first.
    pub(crate) fn into_parts(mut self) -> (FilterError, RequestExtensions) {
        restore_parent_upstream_scope(&mut self.extensions);
        (self.error, self.extensions)
    }
}

// -----------------------------------------------------------------------------
// Executor
// -----------------------------------------------------------------------------

/// No-op retained-state accounting for callers that keep no cross-sub-request
/// state, so the callout entry point never has to expose the
/// [`RetainedStateAccounting`] hook.
struct NoRetainedState;

impl RetainedStateAccounting for NoRetainedState {
    fn exceeds_limit(&self, _extensions: &RequestExtensions) -> bool {
        false
    }
}

/// Refuse a callout staged at a URL once its chain's router required a
/// credential that a binder in the chain sets.
///
/// The decision names a cluster, and the binder sets that cluster's key. A
/// staged URL belongs to no cluster, so the re-pin would send the key there.
/// A callout staged at a cluster is checked by the cluster guard instead.
///
/// # Errors
///
/// Returns [`FilterError`] when `staged_url` is set, meaning a URL with a
/// binder in the chain, and the decision requires a credential.
fn refuse_routed_credential_to_url(ctx: &crate::HttpFilterContext<'_>, staged_url: bool) -> Result<(), FilterError> {
    let Some(decision) = ctx.route_decision() else {
        return Ok(());
    };
    if staged_url && matches!(decision.credential(), crate::CredentialRequirement::Required { .. }) {
        return Err(format!(
            "filtered_subrequest: the callout is staged at a URL, but its chain's router chose cluster '{}' \
             and requires its credential; stage the callout at that cluster instead",
            decision.cluster()
        )
        .into());
    }
    Ok(())
}

/// Restore a caller-staged destination and discard metadata published for any
/// load-balanced selection it replaces.
fn repin_staged_upstream(ctx: &mut crate::HttpFilterContext<'_>, pinned_upstream: Option<&Upstream>) {
    if let Some(upstream) = pinned_upstream {
        ctx.upstream = Some(upstream.clone());
        ctx.extensions.remove::<SelectedClusterApplication>();
    }
}

/// A hook can block its thread past the deadline and return a ready result
/// before Tokio polls the timer. Treat that result as a timeout too.
fn on_time<T>(result: Result<T, tokio::time::error::Elapsed>, deadline: Instant) -> Option<T> {
    result.ok().filter(|_| Instant::now() < deadline)
}

/// Executes exactly one filtered sub-request and returns owned continuation state.
pub struct FilteredSubrequestExecutor {
    /// Caller-supplied retained-state ceiling accounting.
    accounting: Box<dyn RetainedStateAccounting + Send + Sync>,
    /// Shared transport client.
    client: praxis_core::subrequest::SubRequestClient,
    /// Nested depth forwarded to sub-requests.
    depth: u8,
    /// Owned downstream request attributes.
    downstream: SubrequestRuntime,
    /// Per-step buffered response ceiling, enforced by the transport before
    /// the complete body is materialized.
    max_response_bytes: usize,
    /// Cumulative emitted-byte ceiling for a streaming callout response.
    max_stream_response_bytes: usize,
    /// Retained-state raw byte ceiling for stream chunk emission.
    max_state_bytes: usize,
    /// Per-step duration ceiling.
    step_timeout: Duration,
}

impl FilteredSubrequestExecutor {
    /// Build an executor for one logical filtered-sub-request sequence.
    #[expect(
        clippy::too_many_arguments,
        reason = "executor owns explicit subrequest limits and resources"
    )]
    pub(crate) fn new(
        accounting: Box<dyn RetainedStateAccounting + Send + Sync>,
        client: praxis_core::subrequest::SubRequestClient,
        depth: u8,
        downstream: SubrequestRuntime,
        max_response_bytes: usize,
        max_state_bytes: usize,
        step_timeout: Duration,
    ) -> Self {
        Self {
            accounting,
            client,
            depth,
            downstream,
            max_response_bytes,
            max_stream_response_bytes: max_response_bytes,
            max_state_bytes,
            step_timeout,
        }
    }

    /// Build an executor for an application callout that runs a single bound
    /// outbound chain and keeps no cross-sub-request retained state.
    ///
    /// This is the small constructor a chain-binding filter (for example an AI
    /// provider callout) uses together with [`run`]. `client` is the
    /// shared sub-request transport (available from
    /// `HttpFilterContext::subrequest_client`); `downstream` carries the
    /// originating client attributes; `depth` is the current sub-request nesting
    /// depth; `max_response_bytes` caps the response (the buffered body, or the
    /// cumulative bytes emitted by a streaming body); `step_timeout` bounds the
    /// sub-request's own duration within the caller's deadline.
    ///
    /// [`run`]: Self::run
    #[must_use]
    pub fn for_callout(
        client: praxis_core::subrequest::SubRequestClient,
        downstream: SubrequestRuntime,
        depth: u8,
        max_response_bytes: usize,
        step_timeout: Duration,
    ) -> Self {
        Self::for_callout_with_limits(
            client,
            downstream,
            depth,
            max_response_bytes,
            max_response_bytes,
            step_timeout,
        )
    }

    /// Build a callout with separate limits for buffered and streaming responses.
    ///
    /// `max_buffered_response_bytes` is passed to the buffered transport, which
    /// stops reading before retaining a larger complete body. The selected
    /// streaming mode instead limits cumulative emitted bytes to
    /// `max_stream_response_bytes`. Pending chunks emitted by response filters
    /// use the same streaming limit while they are retained. The nested
    /// pipeline's response-body ceiling may tighten either limit. If a stream
    /// fails and a response-body filter synthesizes a buffered completion body,
    /// that body is checked against `max_buffered_response_bytes` after the
    /// filter returns; the filter must bound its own temporary output.
    #[expect(clippy::too_many_arguments, reason = "callout limits and resources are explicit")]
    #[must_use]
    pub fn for_callout_with_limits(
        client: praxis_core::subrequest::SubRequestClient,
        downstream: SubrequestRuntime,
        depth: u8,
        max_buffered_response_bytes: usize,
        max_stream_response_bytes: usize,
        step_timeout: Duration,
    ) -> Self {
        let mut executor = Self::new(
            Box::new(NoRetainedState),
            client,
            depth,
            downstream,
            max_buffered_response_bytes,
            max_stream_response_bytes,
            step_timeout,
        );
        executor.max_stream_response_bytes = max_stream_response_bytes;
        executor
    }

    /// Run `request` through `pipeline` as a filtered sub-request and return the
    /// response the outbound chain produced — buffered or streaming.
    ///
    /// This is the deliberately small entry point for application callout
    /// filters that bound an outbound chain via
    /// [`ChainBindingContext::bind_chain`]. It runs the request, request-body,
    /// response, and (for buffered responses) response-body phases; enforces the
    /// resolved destination authority, DNS/SSRF, TLS/SNI, Host, deadline, and
    /// transport limits; and materializes any staged [`PendingCredentials`] only
    /// after the destination is resolved. `extensions` is the caller-staged
    /// projection moved into the isolated child context.
    ///
    /// The outbound chain decides the response shape: a filter that selects a
    /// streaming sub-request response yields [`CalloutResponse::Streaming`] with
    /// the transition-time headers and a pull-based body that keeps applying the
    /// chain's response-body filters as chunks flow; otherwise the fully
    /// filtered response is returned as [`CalloutResponse::Buffered`].
    /// Completion observers run once when the callout ends, including when a
    /// streaming body is dropped. They receive the status returned to the
    /// caller, or zero if no HTTP response was returned.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if a filter phase errors or the deadline is
    /// exceeded before the response transition. For a streaming response, errors
    /// that occur while pulling the body surface from
    /// [`StreamingResponseBody::next_chunk`](crate::StreamingResponseBody::next_chunk)
    /// instead.
    ///
    /// # Examples
    ///
    /// A callout drives its prebuilt outbound chain to a response. In production
    /// the pipeline comes from [`ChainBindingContext::bind_chain`] at
    /// construction and the shared client from the filter's
    /// [`HttpFilterContext`]; here both are built directly so the example runs,
    /// and a `static_response` filter answers locally so no upstream is needed.
    ///
    /// ```
    /// use std::{
    ///     sync::Arc,
    ///     time::{Duration, Instant},
    /// };
    ///
    /// use praxis_core::subrequest::{SubRequestClient, SubRequestConnector};
    /// use praxis_filter::{
    ///     CalloutResponse, FilterEntry, FilterPipeline, FilterRegistry, FilteredSubrequestExecutor,
    ///     RequestExtensions, SubRequest, SubrequestRuntime,
    /// };
    ///
    /// let rt = tokio::runtime::Builder::new_current_thread()
    ///     .enable_all()
    ///     .build()
    ///     .unwrap();
    /// rt.block_on(async {
    ///     // The outbound chain a callout binds once at construction.
    ///     let registry = FilterRegistry::with_builtins();
    ///     let mut chain: Vec<FilterEntry> = serde_yaml::from_str(
    ///         "- filter: static_response\n  status: 200\n  body: hello from the outbound chain\n",
    ///     )
    ///     .unwrap();
    ///     let outbound = Arc::new(FilterPipeline::build(&mut chain, &registry).unwrap());
    ///
    ///     // At request time the callout builds an executor from the shared client
    ///     // and the downstream attributes it reads off its `HttpFilterContext`.
    ///     praxis_tls::provider::install(); // required before any connector is built
    ///     let client = SubRequestClient::new(SubRequestConnector::new(1, None));
    ///     // A filter passes its context: `SubrequestRuntime::from_context(ctx)`.
    ///     let downstream = SubrequestRuntime::new(None, false, None, Instant::now());
    ///     let executor = FilteredSubrequestExecutor::for_callout(
    ///         client,
    ///         downstream,
    ///         0,                      // sub-request nesting depth
    ///         1 << 20,                // 1 MiB response ceiling
    ///         Duration::from_secs(5), // per-sub-request step timeout
    ///     );
    ///
    ///     let request = SubRequest {
    ///         method: http::Method::GET,
    ///         uri: http::Uri::from_static("/"),
    ///         headers: http::HeaderMap::new(),
    ///         body: bytes::Bytes::new(),
    ///     };
    ///     let deadline = Instant::now() + Duration::from_secs(5);
    ///     let response = match executor
    ///         .run(&outbound, &request, RequestExtensions::default(), deadline)
    ///         .await
    ///         .expect("the outbound chain produces a response")
    ///     {
    ///         CalloutResponse::Buffered(response) => response,
    ///         CalloutResponse::Streaming { .. } => unreachable!("static_response is buffered"),
    ///     };
    ///
    ///     assert_eq!(response.status, 200);
    ///     assert_eq!(&response.body[..], b"hello from the outbound chain");
    /// });
    /// ```
    ///
    /// [`ChainBindingContext::bind_chain`]: crate::ChainBindingContext::bind_chain
    /// [`HttpFilterContext`]: crate::HttpFilterContext
    #[expect(clippy::large_futures, reason = "delegates to the full step future")]
    #[expect(
        clippy::large_stack_frames,
        reason = "delegates to execute, which reconstructs a full filter context"
    )]
    pub async fn run(
        &self,
        pipeline: &Arc<FilterPipeline>,
        request: &SubRequest,
        extensions: RequestExtensions,
        deadline: Instant,
    ) -> Result<CalloutResponse, FilterError> {
        let input = FilteredSubrequestInput::callout(pipeline, request, deadline, extensions);
        let opened = self.execute(input).await.map_err(|error| error.into_parts().0)?;
        Ok(self.callout_response_from(opened))
    }

    /// Run `request` through `pipeline` and return a *classified* outcome.
    ///
    /// Additive companion to [`run`](Self::run) for callers that must
    /// distinguish an oversized response from other results. It behaves exactly
    /// like `run` for every response the outbound chain produces, but instead of
    /// collapsing a response-size overflow into a synthesized gateway response it
    /// returns [`CalloutOutcome::ResponseTooLarge`] carrying the observed size
    /// (when known) and the tripped limit. Both the transport-level overflow
    /// (upstream body over the per-response ceiling) and the executor-side
    /// body-limit breach (a response-body filter grew the body past the ceiling)
    /// are covered, and the response-filter lifecycle runs in both cases.
    ///
    /// A genuine upstream `502` is delivered as
    /// [`CalloutOutcome::Response`] — overflow is never inferred from status.
    ///
    /// A classified overflow returns no HTTP response, so its completion
    /// status is zero. A stream that overflows after opening retains the
    /// status returned with its headers.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] under the same conditions as [`run`](Self::run),
    /// except that a response-size overflow is reported as
    /// [`CalloutOutcome::ResponseTooLarge`] rather than an error.
    ///
    /// # Examples
    ///
    /// Like [`run`](Self::run), but the caller matches a [`CalloutOutcome`].
    /// Because the enum is `#[non_exhaustive]` a wildcard arm is required — here
    /// it also absorbs the streaming response shape. As in the `run` example the
    /// pipeline and client are built directly and a `static_response` filter
    /// answers locally, so the example runs without an upstream.
    ///
    /// ```
    /// use std::{
    ///     sync::Arc,
    ///     time::{Duration, Instant},
    /// };
    ///
    /// use praxis_core::subrequest::{SubRequestClient, SubRequestConnector};
    /// use praxis_filter::{
    ///     CalloutOutcome, CalloutResponse, FilterEntry, FilterPipeline, FilterRegistry,
    ///     FilteredSubrequestExecutor, RequestExtensions, SubRequest, SubrequestRuntime,
    /// };
    ///
    /// let rt = tokio::runtime::Builder::new_current_thread()
    ///     .enable_all()
    ///     .build()
    ///     .unwrap();
    /// rt.block_on(async {
    ///     let registry = FilterRegistry::with_builtins();
    ///     let mut chain: Vec<FilterEntry> = serde_yaml::from_str(
    ///         "- filter: static_response\n  status: 200\n  body: hello from the outbound chain\n",
    ///     )
    ///     .unwrap();
    ///     let outbound = Arc::new(FilterPipeline::build(&mut chain, &registry).unwrap());
    ///
    ///     praxis_tls::provider::install(); // required before any connector is built
    ///     let client = SubRequestClient::new(SubRequestConnector::new(1, None));
    ///     let downstream = SubrequestRuntime::new(None, false, None, Instant::now());
    ///     let executor = FilteredSubrequestExecutor::for_callout(
    ///         client,
    ///         downstream,
    ///         0,                      // sub-request nesting depth
    ///         1 << 20,                // 1 MiB response ceiling
    ///         Duration::from_secs(5), // per-sub-request step timeout
    ///     );
    ///
    ///     let request = SubRequest {
    ///         method: http::Method::GET,
    ///         uri: http::Uri::from_static("/"),
    ///         headers: http::HeaderMap::new(),
    ///         body: bytes::Bytes::new(),
    ///     };
    ///     let deadline = Instant::now() + Duration::from_secs(5);
    ///     match executor
    ///         .run_classified(&outbound, &request, RequestExtensions::default(), deadline)
    ///         .await
    ///         .expect("the outbound chain produces a response")
    ///     {
    ///         CalloutOutcome::Response(CalloutResponse::Buffered(response)) => {
    ///             assert_eq!(response.status, 200);
    ///             assert_eq!(&response.body[..], b"hello from the outbound chain");
    ///         },
    ///         CalloutOutcome::ResponseTooLarge { actual, limit } => {
    ///             unreachable!("within the {limit}-byte ceiling (saw {actual:?})")
    ///         },
    ///         // `CalloutOutcome` is `#[non_exhaustive]`: downstream callers must
    ///         // keep a wildcard arm so added outcomes — and the streaming
    ///         // response shape — stay forward-compatible.
    ///         _ => unreachable!("static_response yields a buffered response"),
    ///     }
    /// });
    /// ```
    #[expect(clippy::large_futures, reason = "delegates to the full step future")]
    #[expect(
        clippy::large_stack_frames,
        reason = "delegates to execute, which reconstructs a full filter context"
    )]
    pub async fn run_classified(
        &self,
        pipeline: &Arc<FilterPipeline>,
        request: &SubRequest,
        extensions: RequestExtensions,
        deadline: Instant,
    ) -> Result<CalloutOutcome, FilterError> {
        self.run_classified_detailed(pipeline, request, extensions, deadline)
            .await
            .map(|classified| classified.outcome)
    }

    /// Like [`run_classified`](Self::run_classified), but keeps the transport
    /// failure cause and dial-attempt count from Core.
    ///
    /// `dial_attempts` is zero when outbound filters reject before any dial.
    /// Each address-fallback transport dial increments the count once; peer
    /// prep failures do not. Callers that publish attempt metrics should use
    /// this count instead of wrapping the whole executor future.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] under the same conditions as
    /// [`run_classified`](Self::run_classified).
    #[expect(clippy::large_futures, reason = "delegates to the full step future")]
    #[expect(
        clippy::large_stack_frames,
        reason = "delegates to execute, which reconstructs a full filter context"
    )]
    pub async fn run_classified_detailed(
        &self,
        pipeline: &Arc<FilterPipeline>,
        request: &SubRequest,
        extensions: RequestExtensions,
        deadline: Instant,
    ) -> Result<ClassifiedCallout, FilterError> {
        let input = FilteredSubrequestInput::callout(pipeline, request, deadline, extensions);
        let (outcome, transport_failure, dial_attempts) = self.classify_callout(self.execute(input).await)?;
        Ok(ClassifiedCallout {
            outcome,
            transport_failure,
            dial_attempts,
        })
    }

    /// Keep the transport future off the calling filter's async frame.
    #[cfg(feature = "chain-binding")]
    pub(crate) fn execute_boxed<'call>(
        &'call self,
        input: FilteredSubrequestInput<'call>,
    ) -> impl Future<Output = Result<OpenedSubrequest, FilteredSubrequestError>> + 'call {
        Box::pin(self.execute(input))
    }

    /// Retain the transport cause and dial count alongside the response.
    pub(crate) fn classify_callout(
        &self,
        opened: Result<OpenedSubrequest, FilteredSubrequestError>,
    ) -> Result<(CalloutOutcome, Option<TransportFailure>, u32), FilterError> {
        match opened {
            Ok(opened) => Ok(self.classify_opened_callout(opened)),
            // An executor-side body-limit breach carries the typed detail on the
            // error; every other error stays a plain `FilterError`.
            Err(error) => {
                let dial_attempts = error.dial_attempts;
                match error.too_large() {
                    Some(info) => Ok((
                        CalloutOutcome::ResponseTooLarge {
                            actual: info.actual,
                            limit: info.limit,
                        },
                        None,
                        dial_attempts,
                    )),
                    None => Err(error.into_parts().0),
                }
            },
        }
    }

    /// Classify a successfully opened callout, including dial count.
    fn classify_opened_callout(&self, opened: OpenedSubrequest) -> (CalloutOutcome, Option<TransportFailure>, u32) {
        let dial_attempts = opened.dial_attempts;
        // A transport-level overflow rides in the completed outcome's transport
        // classification; surface it as the typed outcome rather than the
        // synthesized gateway response `run` returns.
        let (OpenedResponse::Complete(outcome) | OpenedResponse::Streaming { outcome, .. }) = &opened.kind;
        let failure = outcome.transport_error;
        if let Some(TransportFailure::ResponseTooLarge { actual, limit }) = failure {
            return (
                CalloutOutcome::ResponseTooLarge {
                    actual: Some(actual),
                    limit,
                },
                failure,
                dial_attempts,
            );
        }
        (
            CalloutOutcome::Response(self.callout_response_from(opened)),
            failure,
            dial_attempts,
        )
    }

    /// Map an opened sub-request onto the buffered/streaming callout response,
    /// shared by [`run`](Self::run) and [`run_classified`](Self::run_classified).
    fn callout_response_from(&self, opened: OpenedSubrequest) -> CalloutResponse {
        let OpenedSubrequest {
            mut continuation, kind, ..
        } = opened;
        if let Some(completion) = continuation.completion.as_mut() {
            completion.status = match &kind {
                OpenedResponse::Complete(outcome) | OpenedResponse::Streaming { outcome, .. } => {
                    outcome.response.status
                },
            };
        }
        match kind {
            OpenedResponse::Complete(outcome) => CalloutResponse::Buffered(outcome.response),
            OpenedResponse::Streaming { body, outcome } => CalloutResponse::Streaming {
                response: outcome.response,
                body: Box::new(CalloutStreamingBody::new(
                    FilteredStreamingBody::new(body, continuation),
                    self.max_stream_response_bytes,
                )),
            },
        }
    }

    /// Execute one sub-request under the remaining overall deadline.
    #[expect(
        clippy::too_many_lines,
        reason = "one sub-request owns the complete filter and transport lifecycle"
    )]
    #[expect(
        clippy::allow_attributes,
        reason = "the future's size depends on the network backend compiled in"
    )]
    #[allow(
        clippy::large_futures,
        clippy::large_stack_frames,
        reason = "step execution spans filter and transport futures"
    )]
    pub(crate) async fn execute(
        &self,
        input: FilteredSubrequestInput<'_>,
    ) -> Result<OpenedSubrequest, FilteredSubrequestError> {
        let FilteredSubrequestInput {
            pipeline,
            request: current_request,
            label,
            iteration,
            deadline,
            mut extensions,
            inherits_binding,
        } = input;
        // Clear a caller-staged report first, so no early return below leaves a
        // reused handle naming an earlier callout's endpoint.
        #[cfg(feature = "chain-binding")]
        if let Some(dialed) = extensions.get::<DialedEndpoint>() {
            dialed.clear();
        }
        // Every error below is handed back through `into_parts`, which restores
        // one parent checkpoint, so enter the scope before the first of them.
        enter_nested_upstream_scope(&mut extensions, inherits_binding);
        if inherits_binding && pipeline.has_request_completion_observer() {
            return Err(FilteredSubrequestError::new(
                "filtered_subrequest: request-completion observers are unsupported in iterative steps"
                    .to_owned()
                    .into(),
                extensions,
            ));
        }

        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        if remaining.is_zero() {
            return Err(FilteredSubrequestError::new(
                "filtered_subrequest: overall deadline exceeded".to_owned().into(),
                extensions,
            ));
        }

        let mut sub_headers = current_request.headers.clone();
        strip_reserved_headers(&mut sub_headers);
        let sub_req = crate::Request {
            method: current_request.method.clone(),
            uri: current_request.uri.clone(),
            headers: sub_headers.clone(),
        };
        let mut routed_req = sub_req.clone();
        let mut response_header = crate::Response {
            headers: HeaderMap::new(),
            status: http::StatusCode::OK,
        };
        let resources = SubrequestRuntimeResources {
            client_addr: self.downstream.client_addr,
            client_socket_addr: self.downstream.client_socket_addr,
            local_socket_addr: self.downstream.local_socket_addr,
            downstream_tls: self.downstream.downstream_tls,
            health_registry: pipeline.health_registry(),
            id_generator: pipeline.id_generator(),
            kv_stores: pipeline.kv_stores(),
            session_stores: pipeline.session_stores(),
            peer_identity: self.downstream.peer_identity.as_ref(),
            request_start: self.downstream.request_start,
            subrequest_client: Some(&self.client),
            job_handle: pipeline.job_handle(),
            time_source: pipeline.time_source(),
        };
        let mut filter_ctx = build_sub_filter_context(pipeline, &sub_req, resources);
        filter_ctx.extensions = std::mem::take(&mut extensions);
        // A caller-staged response mode seeds the mode chain filters see, and is
        // reapplied before dispatch so they cannot change it.
        let response_mode = filter_ctx.extensions.remove::<StagedResponseMode>().map(|mode| mode.0);
        if let Some(mode) = response_mode {
            filter_ctx.subrequest_response_mode = mode;
        }
        #[cfg(feature = "chain-binding")]
        {
            let child_depth = if inherits_binding {
                filter_ctx.extensions.outbound.depth
            } else {
                self.depth.saturating_add(1)
            };
            filter_ctx.parent_scope = filter_ctx.extensions.outbound.enter(child_depth);
        }
        filter_ctx.arm_completion(pipeline);
        filter_ctx.extensions.insert(RetainedFilterResults::default());
        let in_transport = Arc::new(AtomicBool::new(false));
        let transport_outcome = NestedTransportOutcome::new(&in_transport);
        filter_ctx.extensions.insert(transport_outcome.clone());
        filter_ctx.enable_stream_chunk_emission(self.max_state_bytes);
        // Incremented inside RequestProgress when a dial starts (after circuit
        // and admission). Stays zero for pre-dial rejection or open-circuit /
        // admission timeout; survives cancel after dial start.
        let dial_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        // A callout may stage a pre-resolved upstream (for example a URL prepared
        // via `prepare_url_target`) so the executor dials a specific destination
        // without the outbound chain needing an upstream-selecting filter. Seed it
        // before the request phase so chain filters observe the resolved upstream
        // and the central SSRF/TLS/Host enforcement at `build_peer` still applies.
        //
        // Keep a copy so the destination can be re-pinned after the request phase:
        // a chain filter may observe the seeded upstream but must not be able to
        // retarget a callout that already resolved and validated its destination.
        // Without the re-pin a filter could redirect the dial — and any body-borne
        // credential (e.g. Tavily's key) — to an authority the callout never
        // prepared. `Upstream` is `Arc`-backed, so the clone is a refcount bump.
        #[cfg_attr(
            not(feature = "chain-binding"),
            expect(unused_mut, reason = "only a staged cluster replaces the pinned upstream")
        )]
        let mut pinned_upstream = filter_ctx.extensions.remove::<StagedUpstream>().map(|staged| staged.0);
        if let Some(upstream) = &pinned_upstream {
            filter_ctx.upstream = Some(upstream.clone());
        }
        // A callout may additionally stage the full validated address set so a
        // connection refusal on the pinned primary address falls back to the
        // next resolved address (matching the low-level transport's DNS
        // behavior) without re-resolving. Every address was SSRF-validated
        // together by the same preparation hook.
        let fallback_addresses = filter_ctx
            .extensions
            .remove::<StagedUpstreamFallback>()
            .map(|fallback| fallback.0)
            .unwrap_or_default();
        // A caller-staged report of the dialed endpoint, taken out before the
        // request phase so chain filters can neither read nor replace it.
        #[cfg(feature = "chain-binding")]
        let dialed = filter_ctx.extensions.remove::<DialedEndpoint>();
        // Streaming a chain that buffers response bodies cannot succeed, so a
        // staged streaming mode fails before cluster admission and before any
        // chain filter runs.
        if response_mode == Some(SubRequestResponseMode::Streaming)
            && matches!(
                pipeline.body_capabilities().response_body_mode,
                crate::BodyMode::StreamBuffer { .. }
            )
        {
            return Err(FilteredSubrequestError::capture(
                format!("filtered_subrequest: step '{label}' staged streaming despite a StreamBuffer response mode")
                    .into(),
                &mut filter_ctx,
            ));
        }
        // A callout may instead stage a named cluster. Its endpoint is selected
        // here, before the request phase, and pinned exactly like a staged
        // upstream; the cluster name is pinned with it so `ctx.cluster`
        // consumers (credential injection, observability) see the staged
        // cluster and cannot be pointed at another.
        #[cfg(feature = "chain-binding")]
        let mut pinned_cluster = {
            let conflicting = pinned_upstream.is_some() || !fallback_addresses.is_empty();
            match staged_cluster::stage_cluster(&mut filter_ctx, conflicting) {
                Ok(Some((upstream, pinned))) => {
                    pinned_upstream = Some(upstream);
                    Some(pinned)
                },
                Ok(None) => None,
                Err(error) => return Err(FilteredSubrequestError::capture(error, &mut filter_ctx)),
            }
        };

        // A staged cluster's `request_timeout_ms` bounds the whole callout,
        // every attempt and backoff included.
        #[cfg(feature = "chain-binding")]
        let remaining = pinned_cluster
            .as_ref()
            .and_then(|pinned| pinned.cluster.entry().retry_policy().request_timeout_ms)
            .map_or(remaining, |timeout_ms| remaining.min(Duration::from_millis(timeout_ms)));
        let step_budget = remaining.min(self.step_timeout);
        let step_started = Instant::now();
        let step_deadline = step_started.checked_add(step_budget).unwrap_or(deadline).min(deadline);
        let in_transport_inner = Arc::clone(&in_transport);
        let transport_outcome_inner = transport_outcome.clone();
        let mut forwarding: Option<(Arc<str>, RequestProgress)> = None;
        // Dial count at the start of the attempt still awaiting a health report.
        #[cfg(feature = "chain-binding")]
        let mut outstanding = None;
        #[cfg(feature = "chain-binding")]
        let mut stream_health = None;
        // Whether a selected-upstream body writer adapted the body for the
        // first endpoint, which then binds every retry to that endpoint.
        #[cfg(feature = "chain-binding")]
        let mut body_bound = false;

        let step_span = tracing::info_span!("filtered_subrequest", step = label, iteration = iteration);

        let timed: Result<Result<RawResponse, FilterError>, tokio::time::error::Elapsed> =
            tokio::time::timeout_at(step_deadline.into(), async {
            let mut request_body = Some(current_request.body.clone());
            if body_exceeds_limit(
                filter_ctx.request_body_mode,
                request_body.as_ref().map_or(0, Bytes::len),
            ) {
                return Ok(RawResponse::Rejected(Rejection::status(413)));
            }

            let pre_read_body = matches!(
                filter_ctx.request_body_mode,
                crate::BodyMode::StreamBuffer { .. }
            );

            if pre_read_body {
                let action = pipeline
                    .execute_http_request_body(&mut filter_ctx, &mut request_body, true)
                    .await?;
                if let FilterAction::Reject(rejection) = action {
                    return Ok(RawResponse::Rejected(rejection));
                }
                if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                    return Ok(RawResponse::Rejected(Rejection::status(413)));
                }
                fold_pending_into(&mut routed_req.headers, &mut filter_ctx);
                filter_ctx.buffered_request_body.clone_from(&request_body);
            }

            // Re-point after pre-read: the pre-read phase baked its promoted
            // headers into `routed_req` and cleared the pending channels.
            // Storing `&routed_req` freezes it for the context's lifetime, so it
            // must happen after every mutable access above; the request phase
            // then routes on those headers. When pre-read did not run,
            // `routed_req` still equals `sub_req` and the re-point is a no-op.
            if pre_read_body {
                sub_headers.clone_from(&routed_req.headers);
                filter_ctx.request = &routed_req;
            }

            let action = pipeline.execute_http_request(&mut filter_ctx).await?;
            if let FilterAction::Reject(rejection) = action {
                return Ok(RawResponse::Rejected(rejection));
            }
            if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                return Ok(RawResponse::Rejected(Rejection::status(413)));
            }
            if let Some(rewritten) = filter_ctx.take_bound_request_body_rewrite() {
                request_body = Some(rewritten);
            }
            if !pre_read_body {
                let action = pipeline
                    .execute_http_request_body(&mut filter_ctx, &mut request_body, true)
                    .await?;
                if let FilterAction::Reject(rejection) = action {
                    return Ok(RawResponse::Rejected(rejection));
                }
                if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                    return Ok(RawResponse::Rejected(Rejection::status(413)));
                }
            }

            // Re-pin the staged upstream: the request phase may have let a chain
            // filter observe (and try to rewrite) `ctx.upstream`, but a resolved
            // callout must dial only the destination it prepared. Reasserting here
            // overrides any mid-chain rewrite so a staged credential — a header
            // credential, or for a body-authenticated provider the request body
            // itself — can only ever reach the authority it was prepared for.
            // #1138 Correction 2: a staged upstream carries no application
            // metadata. Any value a chain filter published for the discarded
            // load-balancer selection would misdescribe the pinned destination,
            // so the body phase must not read it.
            #[cfg(feature = "chain-binding")]
            staged_cluster::ensure_cluster_unchanged(&filter_ctx, pinned_cluster.as_ref())?;
            #[cfg(feature = "chain-binding")]
            let staged_url = pinned_upstream.is_some() && pinned_cluster.is_none();
            #[cfg(not(feature = "chain-binding"))]
            let staged_url = pinned_upstream.is_some();
            refuse_routed_credential_to_url(&filter_ctx, staged_url && pipeline.binds_route_credential())?;
            repin_staged_upstream(&mut filter_ctx, pinned_upstream.as_ref());
            #[cfg(feature = "chain-binding")]
            staged_cluster::repin_cluster(&mut filter_ctx, pinned_cluster.as_ref());

            // #1138: selected-upstream request-body phase. Mirrors the Pingora
            // path (crates/protocol .../request_filter/mod.rs run_pipeline): after
            // upstream selection and the staged re-pin, run any selected-upstream
            // body filters over the buffered body before dialing. `request_body`
            // is a step-local clone of `current_request.body`, so the adapted
            // bytes flow into the SubRequest (built below) without disturbing the
            // canonical iteration input (D5). The transport reframes from the
            // adapted bytes, so no explicit Content-Length stamping is needed.
            // Gated on participation and a selected upstream.
            if matches!(filter_ctx.request_body_mode, crate::BodyMode::StreamBuffer { .. })
                && filter_ctx.upstream.is_some()
            {
                let action = pipeline
                    .execute_http_selected_upstream_request_body(&mut filter_ctx, &mut request_body)
                    .await?;
                if let FilterAction::Reject(rejection) = action {
                    return Ok(RawResponse::Rejected(rejection));
                }
                let writer_ran = pipeline.selected_body_writer_for(&filter_ctx);
                if writer_ran && request_body.as_ref().is_some_and(|body| {
                    body.len() > pipeline.request_body_limit(pipeline.request_body_mode_for(filter_ctx.request))
                }) {
                    return Ok(RawResponse::Rejected(Rejection::status(413)));
                }
                // Enforce the retained-state ceiling before dialing, like every
                // preceding filter boundary. A phase filter may have grown
                // cross-sub-request state (for the IRR, the retained
                // `IterationState`); an oversized retention must be rejected here
                // rather than carried across a dial and held until the response or
                // timeout.
                if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                    return Ok(RawResponse::Rejected(Rejection::status(413)));
                }
                #[cfg(feature = "chain-binding")]
                {
                    body_bound = writer_ran;
                }
                // Re-pin the staged upstream once more. This phase received a
                // mutable `ctx` and may have rewritten `ctx.upstream` after the
                // pre-phase re-pin, so reassert the prepared destination before the
                // dial. Otherwise a body adapted for the pinned upstream — for a
                // body-authenticated provider, the request body itself carries the
                // credential — could be redirected to an authority the callout never
                // prepared, the exact exfiltration the staged-upstream invariant
                // blocks. Mirror the pre-phase re-pin: clear any discarded-selection
                // metadata a rewrite may have republished.
                #[cfg(feature = "chain-binding")]
                staged_cluster::ensure_cluster_unchanged(&filter_ctx, pinned_cluster.as_ref())?;
                repin_staged_upstream(&mut filter_ctx, pinned_upstream.as_ref());
                #[cfg(feature = "chain-binding")]
                staged_cluster::repin_cluster(&mut filter_ctx, pinned_cluster.as_ref());
            }

            // Staged secrets are matched afresh on every attempt, so a retry to
            // another endpoint can never carry a credential issued elsewhere.
            #[cfg(feature = "chain-binding")]
            let pending_credentials = filter_ctx.extensions.remove::<PendingCredentials>();
            #[cfg(feature = "chain-binding")]
            if let Some(pending) = &pending_credentials {
                pending.validate_staged_cluster(pinned_cluster.as_ref().map(|pinned| &pinned.cluster))?;
            }
            #[cfg(feature = "chain-binding")]
            let mut first_injected: Option<InjectedSet> = None;
            #[cfg(feature = "chain-binding")]
            let mut retries: u32 = 0;
            #[cfg(feature = "chain-binding")]
            let mut attempted: Vec<Arc<str>> = Vec::new();
            let request_body = request_body.unwrap_or_default();
            let header_base = std::mem::take(&mut sub_headers);
            let mut framework_headers = FrameworkHeaders::new();
            framework_headers.set_depth(self.depth.saturating_add(1));
            filter_ctx.apply_trace_propagation(&mut framework_headers);
            if let Some(mode) = response_mode {
                filter_ctx.subrequest_response_mode = mode;
            }
            let streaming = filter_ctx.subrequest_response_mode == SubRequestResponseMode::Streaming;
            if streaming
                && matches!(
                    pipeline.body_capabilities().response_body_mode,
                    crate::BodyMode::StreamBuffer { .. }
                )
            {
                return Err(format!(
                    "filtered_subrequest: step '{label}' selected streaming despite a StreamBuffer response mode"
                )
                .into());
            }
            let limits = StreamLimits {
                idle_timeout: STREAMING_IDLE_TIMEOUT,
                // FilteredStreamingBody enforces the original absolute step
                // deadline so header time cannot be granted twice.
                max_stream_duration: None,
                max_total_bytes: streaming_transport_limit(pipeline.body_capabilities().response_body_mode),
            };
            // A staged cluster's `per_try_timeout_ms` caps each attempt within
            // the step deadline; an expired attempt is not retried.
            #[cfg(feature = "chain-binding")]
            let per_try_cap = pinned_cluster
                .as_ref()
                .and_then(|pinned| pinned.cluster.entry().retry_policy().per_try_timeout_ms)
                .map_or(Duration::MAX, Duration::from_millis);
            #[cfg(not(feature = "chain-binding"))]
            let per_try_cap = Duration::MAX;
            // Keep the original preparation time across DNS and connection setup.
            #[cfg(feature = "bandwidth")]
            let upload = pace::Upload::from_extensions(&mut filter_ctx.extensions, step_deadline, &in_transport_inner);
            #[cfg(feature = "bandwidth")]
            let request_client = upload.as_ref().map_or_else(|| self.client.clone(), |upload| upload.client(&self.client));
            #[cfg(not(feature = "bandwidth"))]
            let request_client = &self.client;
            in_transport_inner.store(true, Ordering::Release);
            transport_outcome_inner.start();
            #[cfg(test)]
            if let Some(gate) = filter_ctx.extensions.get::<PeerPreparationGate>() {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
            // One iteration per transport attempt. Only a callout staged at a
            // cluster makes more than one: its retry policy may send the request
            // again, to another endpoint under a configured policy. Request
            // filters ran once above; response filters run once, below, on the
            // final attempt.
            #[cfg_attr(
                not(feature = "chain-binding"),
                expect(clippy::never_loop, reason = "only cluster-staged callouts retry")
            )]
            let attempt_result = loop {
                forwarding = None;
                let upstream = filter_ctx.upstream.clone().ok_or_else(|| -> FilterError {
                    format!("filtered_subrequest: step '{label}' did not resolve an upstream").into()
                })?;
                let destination_authority = Arc::clone(&upstream.address);
                // The credential-matching key and upstream Host are the *logical*
                // authority the operator configured for this upstream (`authority`
                // override), not the transport endpoint bytes travel to. Derived
                // from trusted config, never the client-influenced Host header.
                let authority_override: Option<Arc<str>> = upstream
                    .authority
                    .as_ref()
                    .and_then(|value| value.to_str().ok())
                    .map(Arc::from);
                // Fall back to the transport only when no override is set.
                #[cfg(feature = "chain-binding")]
                let logical_authority: Arc<str> = authority_override
                    .clone()
                    .unwrap_or_else(|| Arc::clone(&destination_authority));
                // The attempt's clock starts before peer construction, which may
                // resolve a hostname: `per_try_timeout_ms` bounds the whole
                // attempt, within the step deadline.
                let attempt_deadline = Instant::now()
                    .checked_add(per_try_cap)
                    .map_or(step_deadline, |cap| cap.min(step_deadline));
                // Build one transport peer per validated address so a connection
                // refusal can fall back to the next: every address a staged
                // cluster's endpoint resolves to, or the staged fallback set. With
                // neither (or a single address) this is a single-peer dial of the
                // seeded upstream address, resolved once.
                // A construction still pending at the attempt deadline dials nothing
                // and ends the attempt as a timeout.
                let allow_private = pipeline.allow_private_upstreams();
                #[cfg(feature = "chain-binding")]
                let built = if let Some(pinned) = &pinned_cluster {
                    transport::build_cluster_peers(&upstream, allow_private, attempt_deadline, pinned.pinned_socket).await
                } else {
                    build_peers(&upstream, &fallback_addresses, allow_private, attempt_deadline).await
                };
                #[cfg(not(feature = "chain-binding"))]
                let built = build_peers(&upstream, &fallback_addresses, allow_private, attempt_deadline).await;
                let peers_timed_out = built.is_none();
                let mut peers = built.unwrap_or_default();
                // Binding checks literal endpoints. Check the actual dial
                // addresses too, before adding credentials or using a pooled connection.
                #[cfg(feature = "chain-binding")]
                if let Some(pinned) = &pinned_cluster
                    && peers.iter().filter_map(|(_, peer)| peer.as_ref().ok()).any(|peer| {
                        praxis_core::connectivity::classify_ip(&peer.address.ip()).is_cloud_metadata()
                    })
                {
                    // Release the circuit token neutrally on a local policy refusal.
                    in_transport_inner.store(false, Ordering::Release);
                    return Err(format!(
                        "filtered_subrequest: cluster '{}' resolved to a cloud metadata address",
                        pinned.cluster.name()
                    ).into());
                }
                filter_ctx.upstream_reached = true;
                let mut sub_headers = header_base.clone();
                apply_request_header_mutations(&mut sub_headers, &filter_ctx);
                // Mirror the normal proxy path (`apply_authority_override`): a
                // configured authority override becomes the upstream Host,
                // replacing any prior step's or caller's Host. Without an override,
                // default the Host to the transport endpoint only when absent.
                match authority_override.as_deref() {
                    Some(authority) => set_authority_host(&mut sub_headers, authority)?,
                    None => ensure_destination_host(&mut sub_headers, &destination_authority)?,
                }
                sanitize_subrequest_headers(&mut sub_headers);
                // Destination-bound credential injection: only now that the upstream
                // authority is resolved do we materialize staged secrets, and only
                // into a request bound for the authority each credential was issued
                // for. Injecting after sanitization keeps the credential header from
                // being stripped as hop-by-hop/framing.
                #[cfg(feature = "chain-binding")]
                if let Some(pending) = pending_credentials.as_ref() {
                    let destination = ResolvedDestination {
                        authority: &logical_authority,
                        transport: &destination_authority,
                        staged_cluster: pinned_cluster.as_ref().map(|pinned| &pinned.cluster),
                    };
                    let injected = pending.inject_matching(&destination, &mut sub_headers);
                    if injected.len() > 0 {
                        // A credential was authorized against `logical_authority`, so
                        // the upstream must see exactly that authority as its Host. Pin
                        // it here — replacing any step- or caller-set Host the
                        // no-override path preserved — so a secret can never be
                        // delivered under a divergent Host to a shared-vhost endpoint.
                        // (With an override the Host already equals `logical_authority`;
                        // this keeps that true.) A staged credential that matched
                        // nothing injects no secret, so it must not retarget the Host —
                        // doing so would silently change virtual-host routing.
                        set_authority_host(&mut sub_headers, &logical_authority)?;
                        tracing::debug!(
                            authority = %logical_authority,
                            transport = %destination_authority,
                            injected = injected.len(),
                            "materialized destination-bound credentials"
                        );
                    }
                    if first_injected.is_none() {
                        first_injected = Some(injected);
                    }
                }
                let request = SubRequest {
                    method: current_request.method.clone(),
                    uri: subrequest_uri(
                        filter_ctx.rewritten_path.as_ref(),
                        &current_request.uri,
                        upstream.base_path.as_deref(),
                    )?,
                    headers: sub_headers,
                    body: request_body.clone(),
                };
                #[cfg(feature = "chain-binding")]
                let dials_before = dial_attempts.load(Ordering::Acquire);
                #[cfg(feature = "chain-binding")]
                {
                    outstanding = Some(dials_before);
                }
                // Only address fallback shares a setup budget. A lone dial keeps
                // the configured timeouts, including an unset total timeout.
                #[cfg(feature = "chain-binding")]
                let mut connect_budget = (pinned_cluster.is_some() && peers.len() > 1)
                    .then(|| upstream.connection.connect_budget());
                #[cfg(not(feature = "chain-binding"))]
                let mut connect_budget = None;
                let result = if streaming {
                    let mut refused = false;
                    let mut response = if peers_timed_out {
                        Err(SubRequestError::DeadlineExceeded)
                    } else {
                        Err(SubRequestError::Connect("filtered_subrequest: no addresses to dial".to_owned()))
                    };
                    for (index, (address, peer)) in peers.iter_mut().enumerate() {
                        let previous = forwarding.as_ref().filter(|_| index > 0).map(|(_, progress)| progress);
                        if !transport::cap_fallback_connect(peer, &mut connect_budget, previous) {
                            break;
                        }
                        // Recompute the remaining budget before every fallback
                        // attempt so a slow-but-not-refused earlier address cannot
                        // hand each later attempt the full step budget again; the
                        // absolute step deadline bounds all attempts together (the
                        // outer `tokio::time::timeout` is the hard backstop).
                        let attempt_budget = attempt_deadline
                            .checked_duration_since(Instant::now())
                            .unwrap_or(Duration::ZERO);
                        if attempt_budget.is_zero() {
                            response = Err(SubRequestError::DeadlineExceeded);
                            break;
                        }
                        let progress = RequestProgress::with_dial_counter(Arc::clone(&dial_attempts));
                        forwarding = Some((Arc::clone(address), progress.clone()));
                        if let Some(selected) = filter_ctx.upstream.as_mut() {
                            selected.address = Arc::clone(address);
                        }
                        #[cfg(feature = "chain-binding")]
                        if let (Some(dialed), Ok(candidate)) = (dialed.as_ref(), &*peer) {
                            dialed.set(Arc::clone(address), candidate.address);
                        }
                        let outcome = match &*peer {
                            Ok(peer) => {
                                request_client
                                    .send_streaming_with_progress(peer, &request, attempt_budget, limits.clone(), Some(&framework_headers), Some(&progress))
                                    .await
                            },
                            Err(error) => Err(SubRequestError::Connect(error.to_string())),
                        };
                        // Advance to the next validated address only when nothing
                        // was sent: a connection refusal, or an open circuit, which
                        // is kept per address. An open circuit never hides an
                        // earlier refusal. Any other outcome is final.
                        match outcome {
                            Err(SubRequestError::Connect(_)) => {
                                refused = true;
                                response = outcome;
                            },
                            Err(SubRequestError::CircuitOpen { .. }) if refused => {},
                            Err(SubRequestError::CircuitOpen { .. }) => response = outcome,
                            _ => {
                                response = outcome;
                                break;
                            },
                        }
                    }
                    AttemptResult::Streaming(Box::new(response))
                } else {
                    let mut attempt = None;
                    for (index, (address, peer)) in peers.iter_mut().enumerate() {
                        let previous = forwarding.as_ref().filter(|_| index > 0).map(|(_, progress)| progress);
                        if !transport::cap_fallback_connect(peer, &mut connect_budget, previous) {
                            break;
                        }
                        // Recompute the remaining budget before every fallback
                        // attempt (see the streaming arm). If the step deadline is
                        // already reached, stop dialing and fall through to the
                        // `attempt.unwrap_or_else(...)` synthesized failure below.
                        let attempt_budget = attempt_deadline
                            .checked_duration_since(Instant::now())
                            .unwrap_or(Duration::ZERO);
                        if attempt_budget.is_zero() {
                            attempt = None;
                            break;
                        }
                        let progress = RequestProgress::with_dial_counter(Arc::clone(&dial_attempts));
                        forwarding = Some((Arc::clone(address), progress.clone()));
                        if let Some(selected) = filter_ctx.upstream.as_mut() {
                            selected.address = Arc::clone(address);
                        }
                        #[cfg(feature = "chain-binding")]
                        if let (Some(dialed), Ok(candidate)) = (dialed.as_ref(), &*peer) {
                            dialed.set(Arc::clone(address), candidate.address);
                        }
                        let outcome = match &*peer {
                            Ok(peer) => {
                                match request_client
                                    .execute_with_progress(peer, &request, self.max_response_bytes.min(pipeline.response_buffer_limit()), attempt_budget, Some(&framework_headers), &progress)
                                    .await
                                {
                                    Ok(response) => (response, ResponseOrigin::Upstream, None),
                                    Err(error) => {
                                        let (status, kind) = classify_transport_failure(&error);
                                        warn!(step = label, %error, status, "filtered sub-request buffered transport failure");
                                        let response =
                                            SubResponse { version: http::Version::HTTP_11, status, headers: HeaderMap::new(), body: Bytes::new() , trailers: None };
                                        if matches!(error, SubRequestError::Connect(_)) {
                                            // Connection refused/unreachable: remember
                                            // it and try the next validated address.
                                            attempt = Some((response, ResponseOrigin::Transport, Some(kind)));
                                            continue;
                                        }
                                        if matches!(error, SubRequestError::CircuitOpen { .. }) {
                                            // Circuits are per address: try the next one,
                                            // without hiding an earlier refusal.
                                            attempt = attempt.or(Some((response, ResponseOrigin::Transport, Some(kind))));
                                            continue;
                                        }
                                        (response, ResponseOrigin::Transport, Some(kind))
                                    },
                                }
                            },
                            Err(error) => {
                                warn!(step = label, %error, status = 502_u16, "filtered sub-request buffered transport failure");
                                // Peer construction failed (resolution, SSRF, or
                                // no TLS name): remember it and try the next
                                // validated address.
                                attempt = Some((
                                    SubResponse { version: http::Version::HTTP_11, status: 502, headers: HeaderMap::new(), body: Bytes::new() , trailers: None },
                                    ResponseOrigin::Transport,
                                    Some(TransportFailure::Connect),
                                ));
                                continue;
                            },
                        };
                        attempt = Some(outcome);
                        break;
                    }
                    AttemptResult::Buffered(Box::new(attempt.unwrap_or_else(|| {
                        let (status, kind) = if peers_timed_out || Instant::now() >= attempt_deadline {
                            (504, TransportFailure::DeadlineExceeded)
                        } else {
                            (502, TransportFailure::Connect)
                        };
                        (
                            SubResponse { version: http::Version::HTTP_11, status, headers: HeaderMap::new(), body: Bytes::new() , trailers: None },
                            ResponseOrigin::Transport,
                            Some(kind),
                        )
                    })))
                };
                #[cfg(feature = "bandwidth")]
                if upload.as_ref().and_then(|upload| upload.take_error()).is_some() {
                    // Upload pacing timed out before/during the exchange: surface
                    // DeadlineExceeded so callers do not treat it as a real
                    // upstream 504 (which leaves transport_failure unset).
                    return Ok(RawResponse::Complete(SubrequestOutcome {
                        response: SubResponse {
                            version: http::Version::HTTP_11,
                            status: 504,
                            headers: HeaderMap::new(),
                            body: Bytes::new(),
                            trailers: None,
                        },
                        origin: ResponseOrigin::Local,
                        transport_error: Some(TransportFailure::DeadlineExceeded),
                    }));
                }
                // A cluster-staged callout reports every attempt to passive
                // health, then retries under the cluster's policy when it allows.
                #[cfg(feature = "chain-binding")]
                if let Some(pinned) = pinned_cluster.as_mut() {
                    outstanding = None;
                    let progress = forwarding.as_ref().map(|(_, progress)| progress);
                    // Any of the attempt's addresses counts, not just the last.
                    let contacted = dial_attempts.load(Ordering::Acquire) > dials_before;
                    let exchange = progress.and_then(RequestProgress::exchange_failure);
                    let facts = attempt::facts(&result, contacted, exchange);
                    if matches!(&result, AttemptResult::Streaming(_)) && facts.contacted && !facts.failure {
                        stream_health = attempt::PassiveObservation::new(&filter_ctx, &pinned.cluster);
                    } else {
                        attempt::record_passive(&filter_ctx, &pinned.cluster, &facts);
                    }
                    let retry_context = attempt::RetryContext {
                        method: &current_request.method,
                        body_len: request_body.len().max(current_request.body.len()),
                        started: step_started,
                        deadline: step_deadline,
                    };
                    if let Some(backoff) = attempt::decide(&pinned.cluster, &facts, retries, &retry_context) {
                        if !attempted.contains(&upstream.address) {
                            attempted.push(Arc::clone(&upstream.address));
                        }
                        let credentials = pending_credentials.as_ref().zip(first_injected.as_ref());
                        let target = attempt::RetryTarget {
                            attempted: &attempted,
                            current: &upstream,
                            credentials,
                            body_bound,
                        };
                        if let Some((next, reservation)) = attempt::next_endpoint(&mut filter_ctx, pinned, &target) {
                            // The retried attempt's response arrived, so settle its
                            // deferred observation now; it must never follow the
                            // next attempt's stream.
                            if let Some(observation) = stream_health.take() {
                                observation.finish(false);
                            }
                            result.discard().await;
                            #[cfg(feature = "bandwidth")]
                            if let Some(upload) = upload.as_ref() {
                                upload.prepare_retry();
                            }
                            retries = retries.saturating_add(1);
                            tracing::debug!(
                                step = label,
                                cluster = %pinned.cluster.name(),
                                retries,
                                ?backoff,
                                upstream_address = %next.address,
                                "retrying cluster-staged callout"
                            );
                            if !backoff.is_zero() {
                                tokio::time::sleep(backoff).await;
                            }
                            reservation.commit();
                            filter_ctx.upstream = Some(next);
                            continue;
                        }
                    }
                }
                break result;
            };
            // A transport timeout can beat the outer timer on the same poll.
            // Keep its origin for failover and skip hooks with no budget left.
            if Instant::now() >= step_deadline {
                return Err(SubRequestError::DeadlineExceeded.into());
            }
            in_transport_inner.store(false, Ordering::Release);
            transport::publish_forwarding(&mut filter_ctx, forwarding.as_ref());

            match attempt_result {
                AttemptResult::Streaming(response) => {
                    match *response {
                        Ok(response) => {
                            let status = response.status;
                            transport_outcome_inner.response(status);
                            let mut headers = response.headers;
                            sanitize_subresponse_headers(&mut headers);
                            response_header.status = http::StatusCode::from_u16(status)
                                .map_err(|error| -> FilterError { format!("invalid upstream status: {error}").into() })?;
                            response_header.headers.clone_from(&headers);
                            filter_ctx.response_header = Some(&mut response_header);
                            let response_action = pipeline.execute_http_response(&mut filter_ctx).await?;
                            if let FilterAction::Reject(rejection) = response_action {
                                response.body.cancel().await;
                                return Ok(RawResponse::Rejected(rejection));
                            }
                            if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                                response.body.cancel().await;
                                return Ok(RawResponse::Rejected(Rejection::status(413)));
                            }
                            let metadata = filter_ctx.response_header.as_deref().ok_or_else(|| -> FilterError {
                                "filtered_subrequest: response metadata missing after header filters"
                                    .to_owned()
                                    .into()
                            })?;
                            let status = metadata.status;
                            let mut headers = metadata.headers.clone();
                            sanitize_subresponse_headers(&mut headers);
                            Ok(RawResponse::Streaming {
                                body: Box::new(response.body),
                                outcome: SubrequestOutcome {
                                    response: SubResponse { version: http::Version::HTTP_11, status: status.as_u16(), headers, body: Bytes::new() , trailers: None },
                                    origin: ResponseOrigin::Upstream,
                                    transport_error: None,
                                },
                            })
                        },
                        Err(error) => {
                            let (status, kind) = classify_transport_failure(&error);
                            transport_outcome_inner.response(status);
                            warn!(step = label, %error, status, "filtered sub-request streaming transport failure");
                            let response = SubResponse { version: http::Version::HTTP_11, status, headers: HeaderMap::new(), body: Bytes::new() , trailers: None };
                            response_header.status = http::StatusCode::from_u16(status)
                                .map_err(|source| -> FilterError { source.into() })?;
                            filter_ctx.response_header = Some(&mut response_header);
                            let response_action = pipeline.execute_http_response(&mut filter_ctx).await?;
                            if let FilterAction::Reject(rejection) = response_action {
                                return Ok(RawResponse::Rejected(rejection));
                            }
                            if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                                return Ok(RawResponse::Rejected(Rejection::status(413)));
                            }
                            let metadata = filter_ctx.response_header.as_deref().ok_or_else(|| -> FilterError {
                                "filtered_subrequest: response metadata missing after header filters"
                                    .to_owned()
                                    .into()
                            })?;
                            let mut headers = metadata.headers.clone();
                            sanitize_subresponse_headers(&mut headers);
                            Ok(RawResponse::Complete(SubrequestOutcome {
                                response: SubResponse {
                                    version: http::Version::HTTP_11,
                                    status: metadata.status.as_u16(),
                                    headers,
                                    body: response.body,
                                    trailers: None,
                                },
                                origin: ResponseOrigin::Transport,
                                transport_error: Some(kind),
                            }))
                        },
                    }
                },
                AttemptResult::Buffered(attempt) => {
                    let (mut response, origin, transport_error) = *attempt;
                    transport_outcome_inner.response(response.status);
                    sanitize_subresponse_headers(&mut response.headers);
                    response_header.status = http::StatusCode::from_u16(response.status)
                        .map_err(|error| -> FilterError { error.into() })?;
                    response_header.headers.clone_from(&response.headers);
                    filter_ctx.response_header = Some(&mut response_header);
                    let response_action = pipeline.execute_http_response(&mut filter_ctx).await?;
                    if let FilterAction::Reject(rejection) = response_action {
                        return Ok(RawResponse::Rejected(rejection));
                    }
                    if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                        return Ok(RawResponse::Rejected(Rejection::status(413)));
                    }
                    let mut body = Some(std::mem::take(&mut response.body));
                    if let Some(limit) = response_body_overflow_limit(
                        pipeline.body_capabilities().response_body_mode,
                        self.max_response_bytes.min(pipeline.response_buffer_limit()),
                        body.as_ref().map_or(0, Bytes::len),
                    ) {
                        return Ok(RawResponse::ResponseTooLarge {
                            actual: body.as_ref().map_or(0, Bytes::len),
                            limit,
                            message: "filtered_subrequest: step response exceeds configured body limit",
                        });
                    }
                    let body_action = Box::pin(pipeline.execute_http_response_body(&mut filter_ctx, &mut body, true)).await?;
                    if let FilterAction::Reject(rejection) = body_action {
                        return Ok(RawResponse::Rejected(rejection));
                    }
                    if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                        return Ok(RawResponse::Rejected(Rejection::status(413)));
                    }
                    if let Some(limit) = response_body_overflow_limit(
                        pipeline.body_capabilities().response_body_mode,
                        self.max_response_bytes.min(pipeline.response_buffer_limit()),
                        body.as_ref().map_or(0, Bytes::len),
                    ) {
                        return Ok(RawResponse::ResponseTooLarge {
                            actual: body.as_ref().map_or(0, Bytes::len),
                            limit,
                            message: "filtered_subrequest: transformed step response exceeds configured body limit",
                        });
                    }
                    #[cfg(feature = "bandwidth")]
                    pace::pace_download(&mut filter_ctx.extensions, step_deadline).await?;
                    response.body = body.unwrap_or_default();
                    if let Some(metadata) = filter_ctx.response_header.as_deref() {
                        response.status = metadata.status.as_u16();
                        response.headers.clone_from(&metadata.headers);
                    }
                    sanitize_subresponse_headers(&mut response.headers);
                    Ok(RawResponse::Complete(SubrequestOutcome { response, origin, transport_error }))
                },
            }
            }
            .instrument(step_span))
            .await;

        let result = on_time(timed, step_deadline);
        transport::publish_forwarding(&mut filter_ctx, forwarding.as_ref());
        let outer_deadline = result.is_none();
        // The deadline cancelled an attempt before it was reported: count it
        // against its endpoint once. Waiting for a fallback slot does not
        // erase a previous dial. DNS, initial admission and backoff stay neutral.
        #[cfg(feature = "chain-binding")]
        if outer_deadline
            && in_transport.load(Ordering::Acquire)
            && outstanding.is_some_and(|before| dial_attempts.load(Ordering::Acquire) > before)
            && let Some(pinned) = pinned_cluster.as_ref()
        {
            attempt::record_passive(&filter_ctx, &pinned.cluster, &attempt::AttemptFacts::cancelled());
        }
        let mut raw = match result {
            Some(Ok(raw)) => raw,
            Some(Err(error)) => return Err(FilteredSubrequestError::capture(error, &mut filter_ctx)),
            None if in_transport.load(Ordering::Acquire) => RawResponse::Complete(SubrequestOutcome {
                response: SubResponse {
                    version: http::Version::HTTP_11,
                    status: 504,
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                    trailers: None,
                },
                origin: ResponseOrigin::Transport,
                transport_error: Some(TransportFailure::DeadlineExceeded),
            }),
            // Pre-dial / post-dial filter-phase outer deadline: keep a buffered
            // 504 and expose DeadlineExceeded so callout metrics do not treat it
            // as a genuine upstream HTTP status.
            None => RawResponse::Complete(SubrequestOutcome {
                response: SubResponse {
                    version: http::Version::HTTP_11,
                    status: 504,
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                    trailers: None,
                },
                origin: ResponseOrigin::Local,
                transport_error: Some(TransportFailure::DeadlineExceeded),
            }),
        };

        filter_ctx.response_header = None;
        if filter_ctx.subrequest_response_mode == SubRequestResponseMode::Streaming
            && let RawResponse::Complete(outcome) = &mut raw
            && outcome.origin == ResponseOrigin::Transport
        {
            let cause = outcome
                .transport_error
                .map_or(StreamTerminationCause::Io, stream_termination_cause);
            filter_ctx.extensions.insert(StreamTermination::new(cause));
            let mut completion_body = None;
            // Boxed with its snapshot so the hooks' state stays off this frame.
            // An early transport failure leaves step budget, which the hooks
            // must not outlive. Once the deadline has fired, the recovery pass
            // runs unbounded so terminal emitters can still format the error.
            let completion = Box::pin(async {
                let response_snapshot = crate::Response {
                    status: http::StatusCode::from_u16(outcome.response.status)
                        .unwrap_or(http::StatusCode::BAD_GATEWAY),
                    headers: outcome.response.headers.clone(),
                };
                pipeline
                    .execute_http_response_body_with_response_header(
                        &mut filter_ctx,
                        &mut completion_body,
                        true,
                        Some(&response_snapshot),
                    )
                    .await
            });
            let completion_action = if outer_deadline {
                completion.await
            } else {
                let timed = tokio::time::timeout_at(step_deadline.into(), completion).await;
                on_time(timed, step_deadline).unwrap_or_else(|| {
                    Err("filtered_subrequest: step deadline exceeded during stream completion"
                        .to_owned()
                        .into())
                })
            }
            .map_err(|error| FilteredSubrequestError::capture(error, &mut filter_ctx))?;
            if let FilterAction::Reject(_) = completion_action {
                let error = "filtered_subrequest: step completion filter rejected an abnormal stream"
                    .to_owned()
                    .into();
                return Err(FilteredSubrequestError::capture(error, &mut filter_ctx));
            }
            if self.accounting.exceeds_limit(&filter_ctx.extensions) {
                let error = "filtered_subrequest: retained state limit exceeded during stream completion"
                    .to_owned()
                    .into();
                return Err(FilteredSubrequestError::capture(error, &mut filter_ctx));
            }
            // An abnormal streaming transport termination returns this
            // synthesized completion body as a buffered response. Keep it
            // under the buffered ceiling before returning it to the caller;
            // the nested body mode may tighten that ceiling further.
            //
            // Reachability invariant — today this collapses to the buffered
            // response ceiling.
            // A `StreamBuffer` response mode is rejected before streaming is selected
            // (the guard at the top of the streaming arm), and a `SizeLimit` mode only
            // arises when no response-body filter runs — in which case nothing writes
            // `completion_body` and it stays empty. So the only mode under which a
            // completion body can exist is `Stream`, for which the utility returns
            // exactly that ceiling. Routing through the shared utility keeps all
            // three sites uniform and correct-by-construction should that guard ever
            // be relaxed to admit a tighter response mode here.
            if let Some(limit) = response_body_overflow_limit(
                pipeline.body_capabilities().response_body_mode,
                self.max_response_bytes.min(pipeline.response_buffer_limit()),
                completion_body.as_ref().map_or(0, Bytes::len),
            ) {
                let error = FilteredSubrequestError::capture(
                    "filtered_subrequest: abnormal completion exceeds response body limit"
                        .to_owned()
                        .into(),
                    &mut filter_ctx,
                )
                .with_too_large(ResponseTooLargeInfo {
                    actual: Some(completion_body.as_ref().map_or(0, Bytes::len)),
                    limit,
                })
                .with_dial_attempts(dial_attempts.load(Ordering::Relaxed));
                return Err(error);
            }
            #[cfg(feature = "bandwidth")]
            pace::pace_download(&mut filter_ctx.extensions, step_deadline)
                .await
                .map_err(|error| FilteredSubrequestError::capture(error, &mut filter_ctx))?;
            outcome.response.body = completion_body.unwrap_or_default();
        }
        if outer_deadline && !pipeline.has_request_completion_observer() {
            // The async response-header phase has no remaining budget. Body
            // completion has already run where applicable; dropping the
            // remaining per-filter state settles cancellation guards before
            // the caller receives this completed synthetic response.
            filter_ctx.filter_state.clear();
        }
        let (kind, response_snapshot, completed) = match raw {
            RawResponse::Complete(outcome) => {
                let snapshot = crate::Response {
                    status: http::StatusCode::from_u16(outcome.response.status)
                        .unwrap_or(http::StatusCode::BAD_GATEWAY),
                    headers: outcome.response.headers.clone(),
                };
                (OpenedResponse::Complete(outcome), snapshot, true)
            },
            RawResponse::Rejected(rejection) => {
                let response = subresponse_from_rejection(rejection);
                if let Some(limit) = response_body_overflow_limit(
                    pipeline.body_capabilities().response_body_mode,
                    self.max_response_bytes.min(pipeline.response_buffer_limit()),
                    response.body.len(),
                ) {
                    return Err(FilteredSubrequestError::capture(
                        "filtered_subrequest: local response exceeds configured body limit".into(),
                        &mut filter_ctx,
                    )
                    .with_too_large(ResponseTooLargeInfo {
                        actual: Some(response.body.len()),
                        limit,
                    })
                    .with_dial_attempts(dial_attempts.load(Ordering::Relaxed)));
                }
                #[cfg(feature = "bandwidth")]
                {
                    cancel_bandwidth(&mut filter_ctx.extensions);
                    crate::reserve_generated_download(
                        &mut filter_ctx.extensions,
                        u64::try_from(response.body.len()).unwrap_or(u64::MAX),
                    );
                    pace::pace_download(&mut filter_ctx.extensions, step_deadline)
                        .await
                        .map_err(|error| FilteredSubrequestError::capture(error, &mut filter_ctx))?;
                }
                let snapshot = crate::Response {
                    status: http::StatusCode::from_u16(response.status).unwrap_or(http::StatusCode::BAD_GATEWAY),
                    headers: response.headers.clone(),
                };
                (
                    OpenedResponse::Complete(SubrequestOutcome {
                        response,
                        origin: ResponseOrigin::Local,
                        transport_error: None,
                    }),
                    snapshot,
                    true,
                )
            },
            RawResponse::Streaming { body, outcome } => {
                // A header filter can select buffering after a streaming transport has opened.
                // Apply the same finite ceiling as a buffered exchange before handing off the body.
                if let crate::BodyMode::StreamBuffer { max_bytes } = filter_ctx.response_body_mode {
                    let ceiling = self.max_response_bytes.min(pipeline.response_buffer_limit());
                    filter_ctx.response_body_mode = crate::BodyMode::StreamBuffer {
                        max_bytes: Some(max_bytes.map_or(ceiling, |limit| limit.min(ceiling))),
                    };
                }
                let snapshot = crate::Response {
                    status: http::StatusCode::from_u16(outcome.response.status)
                        .unwrap_or(http::StatusCode::BAD_GATEWAY),
                    headers: outcome.response.headers.clone(),
                };
                (OpenedResponse::Streaming { body, outcome }, snapshot, false)
            },
            // An executor-side body-limit breach carries the typed overflow
            // detail out as an error, uniformly with the transport path. The
            // response-filter lifecycle already ran before the breach.
            RawResponse::ResponseTooLarge { actual, limit, message } => {
                let error = FilteredSubrequestError::capture(message.to_owned().into(), &mut filter_ctx)
                    .with_too_large(ResponseTooLargeInfo {
                        actual: Some(actual),
                        limit,
                    })
                    .with_dial_attempts(dial_attempts.load(Ordering::Relaxed));
                return Err(error);
            },
        };
        let request_snapshot = crate::Request {
            method: filter_ctx.request.method.clone(),
            uri: filter_ctx.request.uri.clone(),
            headers: filter_ctx.request.headers.clone(),
        };
        // Commit already removed reservations whose bytes were released.
        // Anything still stored was not sent; return it to the schedule
        // before the continuation keeps the extensions alive.
        cancel_bandwidth(&mut filter_ctx.extensions);
        let completion = filter_ctx.take_completion();
        let mut continuation = FilteredSubrequestContinuation::capture(
            Arc::clone(pipeline),
            request_snapshot,
            response_snapshot,
            &mut filter_ctx,
            completed,
            step_deadline,
        );
        continuation.completion = completion;
        #[cfg(feature = "chain-binding")]
        {
            continuation.extensions.outbound = std::mem::take(&mut filter_ctx.parent_scope);
            continuation.stream_health = stream_health;
            if let (Some(report), Some(pinned)) = (&dialed, &pinned_cluster) {
                match &kind {
                    OpenedResponse::Streaming { .. } => report.opened_stream(pinned),
                    OpenedResponse::Complete(outcome) => {
                        if outcome.origin == ResponseOrigin::Upstream && (200..300).contains(&outcome.response.status) {
                            report.completed_session(&pinned.cluster);
                        }
                    },
                }
            }
            continuation.lease = pinned_cluster.map(|pinned| pinned.lease);
        }
        Ok(OpenedSubrequest {
            continuation,
            kind,
            dial_attempts: dial_attempts.load(Ordering::Relaxed),
        })
    }
}

#[cfg(all(test, feature = "bandwidth", feature = "iterative-request-router"))]
pub(crate) use streaming::tests::paced_output as paced_test_output;
