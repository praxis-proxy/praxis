// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Filter pipeline engine: the runtime representation of a listener's
//! filter processing.
//!
//! ## Module Layout
//!
//! | Module | Responsibility |
//! |---|---|
//! | [`build`] | `FilterPipeline` construction from config entries |
//! | [`build_branch`] | Recursive branch chain resolution |
//! | [`http`] | Request, response, and body execution loops |
//! | [`tcp`] | Connect/disconnect execution |
//! | [`evaluate`] | Branch condition checking and dispatch |
//! | [`branch`] | Runtime branch types ([`ResolvedBranch`], [`BranchOutcome`]) |
//! | [`filter`] | [`PipelineFilter`], the per-filter wrapper |
//! | [`body`] | Body chunk processing utilities |
//! | [`checks`] | Ordering validation (router before LB, etc.) |
//! | [`clusters`] | Cluster reference collection |
//! | [`extension`] | [`PipelineExtension`] trait for injecting per-request resources |
//!
//! At runtime, chains do not exist. All listener chains are
//! concatenated into a flat `Vec<PipelineFilter>`. Branch chains are
//! stored as nested `Vec<PipelineFilter>` inside each filter's
//! [`branches`] field.
//!
//! [`ResolvedBranch`]: branch::ResolvedBranch
//! [`BranchOutcome`]: branch::BranchOutcome
//! [`PipelineFilter`]: filter::PipelineFilter
//! [`branches`]: filter::PipelineFilter::branches

pub(crate) mod body;
pub(crate) mod branch;
mod build;
pub(crate) mod build_branch;
#[cfg(feature = "upstream-binding")]
pub(crate) mod catalog;
mod checks;
mod clusters;
pub(crate) mod evaluate;
mod extension;
pub(crate) mod filter;
mod http;
mod http_utils;
/// Public pipeline introspection snapshots for admin surfaces.
pub(crate) mod introspection;
/// Sub-request execution for iterative request routing.
pub(crate) mod subrequest;
mod tcp;
#[cfg(test)]
mod test_filters;
#[cfg(feature = "udp-proxy")]
mod udp;
mod upgrade;
#[cfg(feature = "managed-websocket")]
mod websocket;

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::field_reassign_with_default,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::redundant_closure_for_method_calls,
    clippy::significant_drop_tightening,
    clippy::doc_markdown,
    reason = "tests"
)]
mod tests;

use std::sync::Arc;

pub use extension::PipelineExtension;
use praxis_core::{
    config::{BodyLimitsConfig, FailureMode, InsecureOptions, UpgradeAction, UpgradePolicy},
    health::HealthRegistry,
    id::IdGenerator,
    kv::KvStoreRegistry,
    time::TimeSource,
};
use tracing::{error, warn};
pub use upgrade::RequiredBodyProcessing;

use self::filter::PipelineFilter;
use crate::{
    FilterError,
    any_filter::AnyFilter,
    body::{BodyCapabilities, BodyMode},
    builtins::http::payload_processing::compression_config::CompressionConfig,
    extensions::RequestExtensions,
};

// -----------------------------------------------------------------------------
// FilterPipeline
// -----------------------------------------------------------------------------

/// An ordered list of filters executed on every request.
///
/// ```
/// use praxis_filter::{FilterPipeline, FilterRegistry};
///
/// let registry = FilterRegistry::with_builtins();
/// let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
/// assert!(pipeline.is_empty());
/// ```
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent server-injected runtime toggles, not a state machine"
)]
pub struct FilterPipeline {
    /// Managed routes compiled for this pipeline generation.
    #[cfg(feature = "managed-websocket")]
    websocket_routes: websocket::Routes,

    /// Listener-scoped upgrade permission pinned with this pipeline generation.
    upgrade_policy: Option<UpgradePolicy>,

    /// Pre-computed, conservative body capabilities for the entire pipeline.
    ///
    /// This inventory includes conditionally inactive filters. Protocol adapters
    /// must use [`Self::request_body_mode_for`] before reading a request body.
    /// Using this static request mode preserves legacy buffering and limits,
    /// including on requests whose method/path conditions exclude body readers.
    body_capabilities: BodyCapabilities,

    /// Whether any top-level or branch HTTP filter requests terminal observation.
    has_request_completion_observer: bool,

    /// Compression configuration, if a compression filter is present.
    compression: Option<CompressionConfig>,

    /// Ordered list of filters with their conditions and branches.
    pub(crate) filters: Vec<PipelineFilter>,

    /// Whether per-filter duration metrics are recorded.
    record_filter_duration_metrics: bool,

    /// Compiled path templates for the `route` metric label.
    route_templates: Arc<praxis_core::config::RouteTemplates>,

    /// Shared health registry for endpoint health lookups.
    health_registry: Option<HealthRegistry>,

    /// Shared ID generator for request correlation IDs.
    id_generator: Arc<IdGenerator>,

    /// Named key-value stores for runtime mappings.
    kv_stores: Option<KvStoreRegistry>,

    /// Per-cluster session stores for sticky session affinity, preserved across reloads.
    session_stores: Option<Arc<crate::SessionStoreRegistry>>,

    /// Slow-start ramp state, preserved across reloads.
    slow_start_registry: Option<Arc<crate::SlowStartRegistry>>,

    /// Cluster handles chain-binding filters resolved during this build,
    /// whose slow-start ramps attach with the load balancers' own.
    #[cfg(all(feature = "chain-binding", feature = "slow-start"))]
    pub(crate) bound_clusters: Vec<crate::ClusterRef>,

    /// Shared sub-request client for iterative sub-requests.
    subrequest_client: Option<praxis_core::subrequest::SubRequestClient>,

    /// Background job submission handle, shared across reloads.
    job_handle: Option<crate::jobs::JobHandle>,

    /// Whether any filter, including branch filters, may select a streaming
    /// sub-request response.
    may_select_streaming_subrequest_response: bool,

    /// Top-level `trace_context` filters whose conditions gate early propagation.
    trace_context_filter_indices: Vec<usize>,

    /// External pipeline extensions injected after construction.
    pipeline_extensions: Vec<Box<dyn PipelineExtension>>,

    /// Wall-clock time source for filters that need timestamps.
    time_source: Arc<dyn TimeSource>,

    /// Global request body ceiling, enforced by counting in Stream mode.
    request_body_ceiling: Option<usize>,

    /// Global response body ceiling, enforced by counting in Stream mode.
    response_body_ceiling: Option<usize>,

    /// Cap on each accumulated body, separate from cumulative streaming limits.
    buffer_cap: usize,

    /// Indices into `filters` of top-level filters that run the request-head
    /// phase, walked once per request by [`execute_http_request_head`] before
    /// any `StreamBuffer` request-body pre-read. Empty when no filter opts in,
    /// which keeps the head phase off the zero-buffering fast path.
    ///
    /// [`execute_http_request_head`]: FilterPipeline::execute_http_request_head
    request_head_filter_indices: Vec<usize>,

    /// Filter indices whose body denials must preserve earlier request filters' precedence.
    shielded_admitter_indices: Vec<usize>,

    /// Indices into `filters` of filters declaring request-body access.
    request_body_filter_indices: Vec<usize>,

    /// Conditional request-body participants in every lifecycle phase.
    conditional_request_body_indices: Vec<usize>,

    /// Indices into `filters` of filters declaring response-body access.
    response_body_filter_indices: Vec<usize>,

    /// Indices into `filters` of filters declaring selected-upstream
    /// request-body access.
    selected_upstream_request_body_filter_indices: Vec<usize>,

    /// Indices into `filters` of top-level filters declaring bound-upstream
    /// request-body access, drained once per request by the barrier in
    /// [`execute_http_request`].
    ///
    /// [`execute_http_request`]: FilterPipeline::execute_http_request
    #[cfg(feature = "bound-upstream-request-body")]
    bound_upstream_request_body_filter_indices: Vec<usize>,

    /// Whether upstream hostnames may resolve to private or reserved IPs.
    ///
    /// Mirrors `insecure_options.allow_private_upstreams`; consumed by the
    /// upstream peer builders when they resolve a hostname.
    allow_private_upstreams: bool,
    /// Indices into `filters` of filters declaring response-trailer access.
    response_trailer_filter_indices: Vec<usize>,
}

/// Final response-hook decisions for request-completion observers.
#[derive(Default)]
pub(crate) struct CompletionResponseHooks {
    /// Final response eligibility by invocation ID.
    decisions: Vec<Option<bool>>,
    /// Invocation IDs whose request hook started in an outbound callout.
    started: Vec<bool>,
    /// A callout can end while its request hook is still in flight.
    track_started: bool,
}

impl CompletionResponseHooks {
    /// Begin isolated tracking for a callout that has completion observers.
    pub(crate) fn callout() -> Self {
        Self {
            track_started: true,
            ..Self::default()
        }
    }

    /// Whether the request phase should record an observer before awaiting it.
    fn tracks_started(ctx: &crate::HttpFilterContext<'_>) -> bool {
        ctx.extensions.get::<Self>().is_some_and(|hooks| hooks.track_started)
    }

    /// Record entry independently of response hook eligibility.
    fn record_started(ctx: &mut crate::HttpFilterContext<'_>, filter_id: usize) {
        if let Some(hooks) = ctx.extensions.get_mut::<Self>().filter(|hooks| hooks.track_started) {
            branch::record_executed_branch_filter(&mut hooks.started, filter_id);
        }
    }

    /// Whether a callout entered this invocation.
    fn started(ctx: &crate::HttpFilterContext<'_>, filter_id: usize) -> bool {
        ctx.extensions
            .get::<Self>()
            .is_some_and(|hooks| branch::branch_filter_executed(&hooks.started, filter_id))
    }

    /// Record whether one final response hook was eligible.
    fn mark(&mut self, filter_id: usize, eligible: bool) {
        if self.decisions.len() <= filter_id {
            self.decisions.resize(filter_id.saturating_add(1), None);
        }
        if let Some(decision) = self.decisions.get_mut(filter_id) {
            *decision = Some(eligible);
        }
    }

    /// The final response decision, or none if no final hook reached it.
    fn decision(&self, filter_id: usize) -> Option<bool> {
        self.decisions.get(filter_id).copied().flatten()
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "pipeline concerns are split across modules"
)]
impl FilterPipeline {
    /// Record a validated, listener-permitted opaque upgrade before executing filter phases.
    ///
    /// Protocol adapters call this only after upgrade admission has accepted the request.
    pub fn mark_opaque_upgrade_requested(extensions: &mut RequestExtensions) {
        upgrade::mark_upgrade_requested(extensions);
    }

    /// Attach the listener's upgrade policy to this immutable pipeline generation.
    pub fn set_upgrade_policy(&mut self, policy: Option<UpgradePolicy>) {
        self.upgrade_policy = policy;
    }

    /// Whether a protocol upgrade is allowed by this pipeline's listener policy.
    #[must_use]
    pub fn permits_upgrade(&self, protocol: &str) -> bool {
        self.upgrade_policy.as_ref().map_or_else(
            || protocol.eq_ignore_ascii_case("websocket"),
            |policy| policy.action_for(protocol) == UpgradeAction::Passthrough,
        )
    }

    /// Whether this pipeline requires downstream managed WebSocket admission.
    #[must_use]
    #[cfg_attr(
        not(feature = "managed-websocket"),
        expect(clippy::unused_self, reason = "builds without reservations have no route table")
    )]
    pub fn requires_managed_websocket(&self) -> bool {
        #[cfg(feature = "managed-websocket")]
        {
            !self.websocket_routes.owners.is_empty()
        }
        #[cfg(not(feature = "managed-websocket"))]
        {
            false
        }
    }

    /// Whether the listener has an explicit upgrade policy.
    #[must_use]
    pub fn has_explicit_upgrade_policy(&self) -> bool {
        self.upgrade_policy.is_some()
    }

    /// Return the first selected required body declaration recorded for a request.
    #[must_use]
    pub fn required_body_processing(extensions: &RequestExtensions) -> Option<RequiredBodyProcessing> {
        upgrade::required_body_processing(extensions)
    }

    /// Resolve required processing using the final response before admitting an opaque tunnel.
    #[must_use]
    pub fn required_body_processing_for_response(
        extensions: &RequestExtensions,
        response: &crate::context::Response,
    ) -> Option<RequiredBodyProcessing> {
        upgrade::final_response_requirement(extensions, response)
    }

    /// Apply global body size ceilings.
    ///
    /// When no filter requires body access (mode is [`Stream`]),
    /// uses [`SizeLimit`] to enforce the ceiling without
    /// buffering. When a filter already requested
    /// [`StreamBuffer`], the ceiling tightens the existing limit.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if a [`StreamBuffer`] has no byte limit
    /// and `allow_unbounded` is `false`, or if a buffered request's finite
    /// `max_request` exceeds the default buffering cap.
    ///
    /// [`Stream`]: BodyMode::Stream
    /// [`SizeLimit`]: BodyMode::SizeLimit
    /// [`StreamBuffer`]: BodyMode::StreamBuffer
    pub fn apply_body_limits(
        &mut self,
        max_request: Option<usize>,
        max_response: Option<usize>,
        allow_unbounded: bool,
    ) -> Result<(), FilterError> {
        self.configure_body_limits(
            &BodyLimitsConfig {
                max_request_bytes: max_request,
                max_response_bytes: max_response,
                ..BodyLimitsConfig::default()
            },
            allow_unbounded,
        )
    }

    /// Apply configured transfer limits and the independent buffering cap.
    /// Nested pipelines and filter-owned buffers receive the same cap.
    ///
    /// # Errors
    ///
    /// Returns an error for an unbounded buffer without the insecure opt-in,
    /// or when a statically buffered request's finite `max_request_bytes`
    /// exceeds `max_buffer_bytes`, including in nested pipelines.
    pub fn configure_body_limits(
        &mut self,
        limits: &BodyLimitsConfig,
        allow_unbounded: bool,
    ) -> Result<(), FilterError> {
        check_buffered_request_limits(self.body_capabilities.request_body_mode, limits)?;
        self.apply_nested_body_limits(limits, allow_unbounded)?;
        self.buffer_cap = limits.max_buffer_bytes.get();
        apply_filter_buffer_cap(&mut self.filters, self.buffer_cap);
        let max_request = limits.max_request_bytes;
        let max_response = limits.max_response_bytes;

        self.apply_transfer_limits(max_request, max_response);

        check_unbounded_stream_buffer(
            "request",
            &mut self.body_capabilities.request_body_mode,
            self.buffer_cap,
            allow_unbounded,
        )?;
        check_unbounded_stream_buffer(
            "response",
            &mut self.body_capabilities.response_body_mode,
            self.buffer_cap,
            allow_unbounded,
        )?;

        self.request_body_ceiling = max_request;
        self.response_body_ceiling = max_response;

        Ok(())
    }

    /// Clamp cumulative limits without converting explicitly incremental filters.
    fn apply_transfer_limits(&mut self, max_request: Option<usize>, max_response: Option<usize>) {
        if let Some(ceiling) = max_request {
            self.body_capabilities.request_body_mode = clamp_body_mode(
                self.body_capabilities.request_body_mode,
                ceiling,
                self.body_capabilities.needs_request_body,
            );
            self.body_capabilities.needs_request_body = true;
        }

        if let Some(ceiling) = max_response {
            self.body_capabilities.response_body_mode = clamp_body_mode(
                self.body_capabilities.response_body_mode,
                ceiling,
                self.body_capabilities.needs_response_body,
            );
            self.body_capabilities.needs_response_body = true;
        }
    }

    /// Apply the listener ceilings recursively to nested pipelines.
    fn apply_nested_body_limits(
        &mut self,
        limits: &BodyLimitsConfig,
        allow_unbounded: bool,
    ) -> Result<(), FilterError> {
        let mut nested_error = None;
        self.visit_nested_pipelines(&mut |pipeline| {
            if nested_error.is_none()
                && let Err(error) = pipeline.configure_body_limits(limits, allow_unbounded)
            {
                nested_error = Some(error);
            }
        });
        if let Some(error) = nested_error {
            return Err(error);
        }
        Ok(())
    }

    /// Maximum bytes retained by an accumulated body.
    #[must_use]
    pub fn buffer_cap(&self) -> usize {
        self.buffer_cap
    }

    /// Global request body ceiling; `None` means unbounded was allowed.
    #[must_use]
    pub fn request_body_ceiling(&self) -> Option<usize> {
        self.request_body_ceiling
    }

    /// Conservative build-time byte limit for the selected-upstream phase.
    ///
    /// Runtime adapters select this request's mode with [`Self::request_body_mode_for`]
    /// and apply its limit; this getter preserves the static inventory contract.
    ///
    /// The adapted output is checked against the merged `StreamBuffer` limit
    /// clamped to the listener ceiling — the same bound that governed the
    /// canonical pre-read — never an individual filter's limit. `min` keeps this
    /// correct whether or not `request_body_mode` is already clamped at build.
    ///
    /// ```
    /// use praxis_core::config::DEFAULT_MAX_BUFFER_BYTES;
    /// use praxis_filter::{FilterPipeline, FilterRegistry};
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
    /// assert_eq!(
    ///     pipeline.selected_upstream_request_body_limit(),
    ///     DEFAULT_MAX_BUFFER_BYTES,
    ///     "an empty pipeline uses the defensive absolute limit",
    /// );
    /// ```
    #[must_use]
    pub fn selected_upstream_request_body_limit(&self) -> usize {
        self.request_body_limit(self.body_capabilities().request_body_mode)
    }

    /// Buffered output limit derived from this request's selected delivery mode.
    pub(crate) fn request_body_limit(&self, mode: BodyMode) -> usize {
        let mode_limit = match mode {
            BodyMode::StreamBuffer { max_bytes } => max_bytes.unwrap_or(self.buffer_cap),
            // Defensive default: selected-upstream participation always merges the
            // request-body mode to StreamBuffer (see `selected_upstream_body_mode`
            // in crates/filter/src/pipeline/body.rs), so this arm is not reachable
            // for the phase; it keeps the limit well-defined if that ever changes.
            BodyMode::SizeLimit { max_bytes } => max_bytes,
            _ => self.buffer_cap,
        };
        self.request_body_ceiling()
            .map_or(mode_limit, |ceiling| mode_limit.min(ceiling))
            .min(self.buffer_cap)
    }

    /// Cap for buffered upstream responses, including hedged attempts.
    #[must_use]
    pub fn response_buffer_limit(&self) -> usize {
        self.response_body_ceiling
            .map_or(self.buffer_cap, |limit| limit.min(self.buffer_cap))
    }

    /// Global response body ceiling; `None` means unbounded was allowed.
    #[must_use]
    pub fn response_body_ceiling(&self) -> Option<usize> {
        self.response_body_ceiling
    }

    /// Conservative build-time inventory, including conditionally inactive filters.
    ///
    /// HTTP adapters must use [`Self::request_body_mode_for`] before reading a
    /// request body. Response capabilities and static introspection use this inventory.
    pub fn body_capabilities(&self) -> &BodyCapabilities {
        &self.body_capabilities
    }

    /// Request delivery mode after excluding inapplicable request-body filters.
    ///
    /// Call before reading the body. Other filters, post-routing body phases,
    /// listener transfer ceilings, and the buffering cap remain authoritative.
    /// Static capabilities remain the conservative build-time inventory.
    #[must_use]
    pub fn request_body_mode_for(&self, request: &crate::Request) -> BodyMode {
        if self.conditional_request_body_indices.iter().all(|idx| {
            self.filters
                .get(*idx)
                .is_none_or(|pf| crate::condition::may_execute_before_body(&pf.conditions, request))
        }) {
            return self.body_capabilities.request_body_mode;
        }
        let caps = body::request_body_capabilities_for(&self.filters, request);
        let mode = caps.request_body_mode;
        let mode = self
            .request_body_ceiling
            .map_or(mode, |ceiling| clamp_body_mode(mode, ceiling, caps.needs_request_body));
        match mode {
            BodyMode::StreamBuffer { max_bytes } => BodyMode::StreamBuffer {
                max_bytes: Some(max_bytes.unwrap_or(self.buffer_cap).min(self.buffer_cap)),
            },
            BodyMode::Stream | BodyMode::SizeLimit { .. } => mode,
        }
    }

    /// Reset request-body completion flags before replaying an upstream attempt.
    pub fn clear_request_body_done(&self, body_done_indices: &mut [bool]) {
        for &idx in &self.request_body_filter_indices {
            if let Some(done) = body_done_indices.get_mut(idx) {
                *done = false;
            }
        }
    }

    /// Whether any filter in the pipeline needs body access.
    pub fn needs_body_filters(&self) -> bool {
        self.body_capabilities.needs_request_body || self.body_capabilities.needs_response_body
    }

    /// Whether any filter opts in to the request-head phase.
    ///
    /// The protocol layer calls [`execute_http_request_head`] only when this is
    /// `true`, so a pipeline with no head participant pays nothing and keeps the
    /// zero-buffering fast path.
    ///
    /// [`execute_http_request_head`]: FilterPipeline::execute_http_request_head
    #[must_use]
    pub fn has_request_head_phase(&self) -> bool {
        !self.request_head_filter_indices.is_empty()
    }

    /// Whether any filter requires a request-head phase to function correctly.
    #[must_use]
    pub fn requires_request_head_phase(&self) -> bool {
        self.request_head_filter_indices.iter().any(|&idx| {
            self.filters
                .get(idx)
                .is_some_and(|pf| matches!(&pf.filter, AnyFilter::Http(filter) if !filter.repeats_request_head()))
        })
    }

    /// Number of filters in the pipeline.
    pub fn len(&self) -> usize {
        self.filters.len()
    }

    /// Whether the pipeline has no filters.
    pub fn is_empty(&self) -> bool {
        self.filters.is_empty()
    }

    /// Whether any top-level filter has the given type name.
    ///
    /// ```
    /// use praxis_filter::{FilterPipeline, FilterRegistry};
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
    /// assert!(!pipeline.contains_filter("access_log"));
    /// ```
    pub fn contains_filter(&self, type_name: &str) -> bool {
        self.filters.iter().any(|pf| pf.filter.name() == type_name)
    }

    /// Count a direct backup in each load balancer managing that cluster and address.
    /// Keep the returned leases until the request completes or is cancelled.
    #[cfg(feature = "connect-failure-reselection")]
    pub fn reserve_replacement_endpoints(&self, cluster: &str, address: &Arc<str>) -> Vec<crate::EndpointLease> {
        let mut leases = Vec::new();
        for_each_pipeline_filter(&self.filters, &mut |entry| {
            if let AnyFilter::Http(filter) = &entry.filter
                && let Some(lease) = filter.reserve_replacement_endpoint(cluster, address)
            {
                leases.push(lease);
            }
        });
        leases
    }

    /// Reserve a direct retry against the replacement cluster's connection
    /// limit. Return no new lease when uncapped or when the current
    /// admission holds the same counter. Multiple distinct caps remain
    /// ambiguous even when the replacement has the original cluster name.
    ///
    /// # Errors
    ///
    /// Returns an error if the cluster is full or multiple load balancers
    /// declare separate limits for the same destination.
    #[cfg(feature = "connect-failure-reselection")]
    pub fn reserve_replacement(
        &self,
        cluster: &str,
        current: Option<&praxis_core::retry::AdmissionLease>,
    ) -> Result<Option<Arc<praxis_core::retry::AdmissionLease>>, crate::ReplacementAdmissionError> {
        let mut limits = Vec::new();
        for_each_pipeline_filter(&self.filters, &mut |entry| {
            if let AnyFilter::Http(filter) = &entry.filter
                && let Some(limit) = filter.replacement_capacity(cluster)
                && !limits.iter().any(|existing| Arc::ptr_eq(existing, &limit))
            {
                limits.push(limit);
            }
        });
        match limits.as_slice() {
            [] => Ok(None),
            [limit]
                if current.is_some_and(|held| !held.is_released() && std::ptr::eq(held.state(), limit.as_ref())) =>
            {
                Ok(None)
            },
            [limit] => praxis_core::retry::AdmissionLease::claim(limit)
                .map(Some)
                .ok_or(crate::ReplacementAdmissionError::Full),
            _ => Err(crate::ReplacementAdmissionError::Ambiguous),
        }
    }

    /// Whether a filter at any depth binds a routed credential.
    pub(crate) fn binds_route_credential(&self) -> bool {
        /// Whether `node` or a filter in its branches binds one.
        fn binds(node: &PipelineFilter) -> bool {
            matches!(&node.filter, AnyFilter::Http(filter) if filter.binds_route_credential())
                || node.branches.iter().flat_map(|branch| &branch.filters).any(binds)
        }
        self.filters.iter().any(binds)
    }

    /// Whether a top-level `trace_context` filter matches this request.
    pub(crate) fn enables_trace_propagation(&self, request: &crate::Request) -> bool {
        self.trace_context_filter_indices.iter().any(|&idx| {
            self.filters
                .get(idx)
                .is_some_and(|pf| crate::condition::should_execute(&pf.conditions, request))
        })
    }

    /// Whether a top-level `trace_context` filter matches the supplied header view.
    pub(crate) fn enables_trace_propagation_from<S: crate::condition::HeaderSource>(
        &self,
        request: &crate::Request,
        headers: &S,
    ) -> Result<bool, S::Error> {
        for &idx in &self.trace_context_filter_indices {
            let Some(pf) = self.filters.get(idx) else {
                continue;
            };
            if crate::condition::should_execute_from(
                &pf.conditions,
                request,
                headers,
                crate::condition::BoundUpstreamView::default(),
                crate::condition::SelectedUpstream::none(),
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Names of filters in this pipeline whose protocol level is not
    /// supported by `listener_protocol`.
    ///
    /// A TCP listener silently skips HTTP-level filters at runtime, so an
    /// HTTP security filter placed on a TCP listener would never run. This
    /// surfaces that mismatch at build time.
    pub fn filters_unsupported_by(&self, listener_protocol: praxis_core::config::ProtocolKind) -> Vec<&'static str> {
        let mut names = Vec::new();
        for_each_pipeline_filter(&self.filters, &mut |pf| {
            if !listener_protocol.supports(pf.filter.protocol_level()) {
                names.push(pf.filter.name());
            }
        });
        names
    }

    /// Names of filters in this pipeline that operate below the HTTP layer.
    ///
    /// Unlike [`filters_unsupported_by`], which honors a listener's protocol
    /// stack (an HTTP listener legitimately runs TCP-level filters at the
    /// connection layer), this reports filters that a *filtered sub-request*
    /// cannot run: that executor drives only the HTTP request phase, so any
    /// filter whose protocol level is not [`ProtocolKind::Http`] is never
    /// invoked. Binding one into an outbound chain is a silent runtime no-op;
    /// this surfaces it at build time.
    ///
    /// [`filters_unsupported_by`]: Self::filters_unsupported_by
    /// [`ProtocolKind::Http`]: praxis_core::config::ProtocolKind::Http
    pub fn non_http_filters(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        for_each_pipeline_filter(&self.filters, &mut |pf| {
            if pf.filter.protocol_level() != praxis_core::config::ProtocolKind::Http {
                names.push(pf.filter.name());
            }
        });
        names
    }

    /// Names of terminal filters in this pipeline, recursively including those
    /// nested inside branch sub-chains.
    ///
    /// A terminal filter short-circuits the request phase with a response and no
    /// upstream. The HTTP filtered sub-request executor forwards to a resolved
    /// upstream and cannot surface such a response, so a terminal filter bound
    /// into an outbound chain (at the top level or buried in a branch) must be
    /// rejected at build time rather than silently activate and drop its response
    /// at runtime.
    ///
    /// Detection is capability-based
    /// ([`HttpFilter::produces_terminal_response`]), not a match against the
    /// hard-coded builtin names in [`TERMINAL_FILTERS`], so a custom filter that
    /// can return a terminal action is caught even though its name is unknown to
    /// the builtin list.
    ///
    /// [`HttpFilter::produces_terminal_response`]: crate::HttpFilter::produces_terminal_response
    /// [`TERMINAL_FILTERS`]: praxis_core::config::TERMINAL_FILTERS
    pub fn terminal_filters(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        for_each_pipeline_filter(&self.filters, &mut |pf| {
            if let AnyFilter::Http(filter) = &pf.filter
                && filter.produces_terminal_response()
            {
                names.push(filter.name());
            }
        });
        names
    }

    /// Whether any filter of `type_name` has request conditions matching the
    /// request carried by `ctx` (an unconditional entry always matches).
    ///
    /// Used by protocol-level fallbacks that emit on a filter's behalf, so
    /// an operator's `when`/`unless` scoping is honored outside the normal
    /// request phase. Evaluates against both the request's bound-upstream view
    /// and the load balancer's published selection carried by `ctx`, so
    /// `bound_upstream` and `selected_upstream` predicates are honored on the
    /// fallback path exactly as during the normal request phase. The selection
    /// restored by `logging_cleanup` is on the context, so a
    /// `selected_upstream`-scoped filter is matched against it rather than
    /// silently dropped; passing the request alone would evaluate every such
    /// predicate against an empty view and mis-gate the fallback record. Absent
    /// metadata still fails closed.
    pub fn filter_request_conditions_match(&self, type_name: &str, ctx: &crate::HttpFilterContext<'_>) -> bool {
        let bound = ctx.bound_upstream_view();
        let selected = http_utils::ctx_selected_upstream(ctx);
        self.filters
            .iter()
            .filter(|pf| pf.filter.name() == type_name)
            .any(|pf| crate::condition::should_execute_bound_selected(&pf.conditions, ctx.request, bound, selected))
    }

    /// Let the first eligible access-log instance claim an incomplete
    /// request's one fallback record.
    pub fn emit_deferred_access_record(&self, ctx: &mut crate::HttpFilterContext<'_>, status: u16) -> bool {
        for entry in self.filters.iter().filter(|entry| entry.filter.name() == "access_log") {
            let eligible = crate::condition::should_execute_bound_selected(
                &entry.conditions,
                ctx.request,
                ctx.bound_upstream_view(),
                http_utils::ctx_selected_upstream(ctx),
            );
            if !eligible {
                continue;
            }
            let invocation = entry.enter(ctx);
            let claimed = entry.filter.emit_deferred_record(&invocation, status);
            drop(invocation);
            return claimed;
        }
        false
    }

    /// Whether a listener access log saw a bodyless response that still needs its final status.
    pub fn has_pending_bodyless_access_log(extensions: &RequestExtensions) -> bool {
        extensions.get::<PendingBodylessAccessLog>().is_some()
    }

    /// Emit eligible bodyless records after the adapter accepts or refuses the final head.
    pub fn finish_bodyless_access_logs(&self, ctx: &mut crate::HttpFilterContext<'_>, status: u16) {
        if ctx.extensions.remove::<PendingBodylessAccessLog>().is_some() {
            finish_access_logs(&self.filters, ctx, status);
        }
    }

    /// Notify executed HTTP filter invocations that the request has ended.
    ///
    /// Branch filters retain their own invocation IDs and execution bits.
    /// A final response hook's eligible or skipped decision is retained.
    /// If no final hook reached an observer, only status-only response scope
    /// can be checked from the written status. Header-dependent scope and
    /// unknown status fail closed without final response evidence.
    pub fn emit_request_completion(&self, ctx: &mut crate::HttpFilterContext<'_>, status: u16) {
        if !self.has_request_completion_observer {
            return;
        }
        for (index, entry) in self.filters.iter().enumerate() {
            if ctx.executed_filter_indices.get(index) == Some(&true)
                || CompletionResponseHooks::started(ctx, entry.filter_id)
            {
                emit_completion_entry(entry, ctx, status);
            }
            for branch in &entry.branches {
                for_each_pipeline_filter(&branch.filters, &mut |child| {
                    if branch::branch_filter_executed(&ctx.executed_branch_filters, child.filter_id)
                        || CompletionResponseHooks::started(ctx, child.filter_id)
                    {
                        emit_completion_entry(child, ctx, status);
                    }
                });
            }
        }
    }

    /// Whether this pipeline needs terminal request-completion dispatch.
    pub fn has_request_completion_observer(&self) -> bool {
        self.has_request_completion_observer
    }

    /// Whether any filter in this pipeline rewrites response trailers.
    ///
    /// Lets the protocol layer skip the trailer hook entirely for the
    /// pipelines — nearly all of them — that do not need it.
    pub fn needs_response_trailers(&self) -> bool {
        self.body_capabilities.needs_response_trailers
    }

    /// Compression configuration, if a compression filter is present.
    pub fn compression_config(&self) -> Option<&CompressionConfig> {
        self.compression.as_ref()
    }

    /// Set the shared [`HealthRegistry`] for this pipeline.
    pub fn set_health_registry(&mut self, registry: HealthRegistry) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_health_registry(Arc::clone(&registry)));
        self.health_registry = Some(registry);
    }

    /// Enable or disable recording of per-filter duration metrics.
    pub fn set_record_filter_duration_metrics(&mut self, enabled: bool) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_record_filter_duration_metrics(enabled));
        self.record_filter_duration_metrics = enabled;
    }

    /// Whether per-filter duration metrics are recorded.
    pub fn records_filter_duration_metrics(&self) -> bool {
        self.record_filter_duration_metrics
    }

    /// Set the compiled path templates used for the `route` metric label.
    pub fn set_route_templates(&mut self, templates: Arc<praxis_core::config::RouteTemplates>) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_route_templates(Arc::clone(&templates)));
        self.route_templates = templates;
    }

    /// The compiled path templates for the `route` metric label.
    pub fn route_templates(&self) -> &praxis_core::config::RouteTemplates {
        &self.route_templates
    }

    /// The shared health registry, if set.
    pub fn health_registry(&self) -> Option<&HealthRegistry> {
        self.health_registry.as_ref()
    }

    /// The shared request ID generator.
    pub fn id_generator(&self) -> &IdGenerator {
        &self.id_generator
    }

    /// Override the [`IdGenerator`] for this pipeline.
    pub fn set_id_generator(&mut self, generator: Arc<IdGenerator>) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_id_generator(Arc::clone(&generator)));
        self.id_generator = generator;
    }

    /// The shared KV store registry, if set.
    pub fn kv_stores(&self) -> Option<&KvStoreRegistry> {
        self.kv_stores.as_ref()
    }

    /// Set the shared [`KvStoreRegistry`] for this pipeline.
    pub fn set_kv_stores(&mut self, stores: KvStoreRegistry) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_kv_stores(stores.clone()));
        self.kv_stores = Some(stores);
    }

    /// The shared session store registry, if set.
    pub fn session_stores(&self) -> Option<&Arc<crate::SessionStoreRegistry>> {
        self.session_stores.as_ref()
    }

    /// Set the shared [`crate::SessionStoreRegistry`] for this pipeline.
    pub fn set_session_stores(&mut self, stores: Arc<crate::SessionStoreRegistry>) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_session_stores(Arc::clone(&stores)));
        for_each_pipeline_filter(&self.filters, &mut |filter| filter.filter.bind_session_stores(&stores));
        self.session_stores = Some(stores);
    }

    /// The shared slow-start registry, if set.
    pub fn slow_start_registry(&self) -> Option<&Arc<crate::SlowStartRegistry>> {
        self.slow_start_registry.as_ref()
    }

    /// Set the shared [`crate::SlowStartRegistry`] for this pipeline.
    ///
    /// Load balancers that configure slow start attach their tables here, so
    /// the baseline is recorded when the pipeline is installed.
    pub fn set_slow_start_registry(&mut self, registry: Arc<crate::SlowStartRegistry>) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_slow_start_registry(Arc::clone(&registry)));
        #[cfg(feature = "slow-start")]
        bind_pipeline_slow_start(&self.filters, &registry);
        #[cfg(all(feature = "chain-binding", feature = "slow-start"))]
        for cluster in &self.bound_clusters {
            cluster.bind_slow_start(&registry);
        }
        self.slow_start_registry = Some(registry);
    }

    /// The shared sub-request client, if set.
    pub fn subrequest_client(&self) -> Option<&praxis_core::subrequest::SubRequestClient> {
        self.subrequest_client.as_ref()
    }

    /// Whether any filter in this pipeline or its branches may select a
    /// streaming sub-request response.
    pub fn may_select_streaming_subrequest_response(&self) -> bool {
        self.may_select_streaming_subrequest_response
    }

    /// Set the shared [`SubRequestClient`] for this pipeline.
    ///
    /// [`SubRequestClient`]: praxis_core::subrequest::SubRequestClient
    pub fn set_subrequest_client(&mut self, client: praxis_core::subrequest::SubRequestClient) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_subrequest_client(client.clone()));
        self.subrequest_client = Some(client);
    }

    /// The shared job submission handle, if set.
    pub fn job_handle(&self) -> Option<&crate::jobs::JobHandle> {
        self.job_handle.as_ref()
    }

    /// Set the shared [`JobHandle`] for this pipeline.
    ///
    /// [`JobHandle`]: crate::jobs::JobHandle
    pub fn set_job_handle(&mut self, handle: crate::jobs::JobHandle) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_job_handle(handle.clone()));
        self.job_handle = Some(handle);
    }

    /// Register an external pipeline extension.
    ///
    /// Extensions are called once per request via
    /// [`prepare_extensions`] to inject pipeline-scoped resources
    /// into the per-request [`RequestExtensions`] container.
    ///
    /// [`prepare_extensions`]: FilterPipeline::prepare_extensions
    /// [`RequestExtensions`]: crate::RequestExtensions
    pub fn add_pipeline_extension(&mut self, ext: Box<dyn PipelineExtension>) {
        self.pipeline_extensions.push(ext);
    }

    /// Inject pipeline-level resources into per-request extensions.
    ///
    /// Called by the protocol adapter when building each request's
    /// filter context. Delegates to each registered
    /// [`PipelineExtension`].
    pub fn prepare_extensions(&self, extensions: &mut RequestExtensions) {
        for ext in &self.pipeline_extensions {
            ext.prepare(extensions);
        }
    }

    /// The wall-clock time source.
    pub fn time_source(&self) -> &dyn TimeSource {
        &*self.time_source
    }

    /// Override the [`TimeSource`] for this pipeline.
    pub fn set_time_source(&mut self, source: Arc<dyn TimeSource>) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_time_source(Arc::clone(&source)));
        self.time_source = source;
    }

    /// Filesystem paths the filters in this pipeline read configuration from,
    /// beyond the main Praxis config.
    ///
    /// Used by the config watcher to decide which files should trigger a reload.
    /// Without this, a filter that loads an external document never picks up edits
    /// to it, because the reload gate only ever sees the main config's bytes.
    ///
    /// Walks branch sub-chains recursively, so a document referenced solely from
    /// a filter inside a branch is observed too.
    pub fn referenced_files(&self) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        for_each_pipeline_filter(&self.filters, &mut |pf| {
            if let AnyFilter::Http(f) = &pf.filter {
                files.extend(f.referenced_files());
                #[cfg(feature = "chain-binding")]
                if let Some(binding) = &pf.outbound_http {
                    files.extend(binding.pipeline.referenced_files());
                }
            }
        });
        files
    }

    /// Whether upstream hostnames are allowed to resolve to private or
    /// reserved IP addresses.
    ///
    /// Mirrors `insecure_options.allow_private_upstreams`. Defaults to
    /// `false`, so a pipeline that was never configured fails closed.
    pub fn allow_private_upstreams(&self) -> bool {
        self.allow_private_upstreams
    }

    /// Set the runtime private-upstream override, including for nested pipelines.
    ///
    /// Called once per (re)configuration from
    /// `insecure_options.allow_private_upstreams`, so a hot reload that
    /// flips the flag takes effect with the swapped-in pipeline.
    pub fn set_allow_private_upstreams(&mut self, allow: bool) {
        self.visit_nested_pipelines(&mut |pipeline| pipeline.set_allow_private_upstreams(allow));
        self.allow_private_upstreams = allow;
    }

    /// Apply [`InsecureOptions`] to all filters in the pipeline.
    ///
    /// Delegates to each filter's [`apply_insecure_options`] method, recursing
    /// into branch sub-chains so a filter buried in a branch honors the override
    /// too. Filters that support insecure overrides (e.g. CSRF log-only mode)
    /// handle the relevant flags; others ignore the call.
    ///
    /// [`apply_insecure_options`]: crate::HttpFilter::apply_insecure_options
    /// [`InsecureOptions`]: praxis_core::config::InsecureOptions
    pub fn apply_insecure_options(&self, options: &InsecureOptions) {
        for_each_pipeline_filter(&self.filters, &mut |pf| {
            #[cfg(feature = "chain-binding")]
            if let Some(binding) = &pf.outbound_http {
                binding.pipeline.apply_insecure_options(options);
            }
            if let AnyFilter::Http(f) = &pf.filter {
                f.apply_insecure_options(options);
            }
        });
    }

    /// Check the bound chain against its caller's static transport contract.
    #[cfg(feature = "chain-binding")]
    pub(crate) fn validate_outbound_http(
        &self,
        requirements: crate::OutboundHttpRequirements,
    ) -> Result<(), FilterError> {
        if requirements.requires_streaming
            && matches!(
                self.body_capabilities().response_body_mode,
                BodyMode::StreamBuffer { .. }
            )
        {
            return Err("outbound_chain requires response buffering but its caller requires streaming".into());
        }
        if !requirements.caller_stages_destination && !outbound_can_answer_or_select(&self.filters) {
            return Err("outbound_chain must select a destination or answer locally".into());
        }
        Ok(())
    }

    /// Apply a mutation to every pipeline directly embedded by a filter,
    /// including filters nested inside branch sub-chains.
    fn visit_nested_pipelines(&mut self, visitor: &mut dyn FnMut(&mut FilterPipeline)) {
        visit_branch_nested_pipelines(&mut self.filters, visitor);
    }

    /// Whether any filter in this pipeline (including branch sub-chains and
    /// nested framework pipelines) selects its cluster from the frozen logical
    /// binding.
    ///
    /// A framework filter that owns nested pipelines (the IRR) folds its
    /// reachable steps' consumption up through [`consumes_bound_upstream`], so
    /// this walk sees an IRR-step bound consumer even though
    /// [`for_each_pipeline_filter`] does not descend into step pipelines
    /// directly.
    ///
    /// [`consumes_bound_upstream`]: crate::HttpFilter::consumes_bound_upstream
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn consumes_bound_upstream(&self) -> bool {
        let mut found = false;
        for_each_pipeline_filter(&self.filters, &mut |pf| {
            if let AnyFilter::Http(f) = &pf.filter {
                found = found || f.consumes_bound_upstream();
            }
        });
        found
    }

    /// Whether this pipeline contains any logical-binding observer or consumer.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn uses_bound_upstream(&self) -> bool {
        checks::uses_bound_upstream(&self.filters)
    }

    /// Clusters this pipeline's bound-source consumers declare, at any branch
    /// depth.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn bound_upstream_candidates(&self) -> std::collections::HashSet<String> {
        checks::bound_consumer_clusters(&self.filters)
    }

    /// The `when: bound_upstream` matchers on this pipeline's filters, at any
    /// branch depth, in pipeline order.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn bound_when_matchers(&self) -> Vec<praxis_core::config::BoundUpstreamMatch> {
        checks::bound_when_matchers(&self.filters)
    }

    /// Whether every path through this pipeline, entered already bound to
    /// `cluster`, reaches a load balancer serving it or an answer.
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn serves_bound_cluster(
        &self,
        cluster: &str,
        metadata: Option<&catalog::ClusterApplicationMetadata>,
    ) -> bool {
        checks::serves_bound_cluster(&self.filters, cluster, metadata)
    }

    /// Cluster application-metadata declarations from every filter in this
    /// pipeline, descending into branch sub-chains.
    ///
    /// A framework filter that owns nested pipelines folds its steps'
    /// declarations up through [`declared_cluster_metadata`], so an IRR step's
    /// cluster metadata reaches the parent catalog and its conflict check.
    ///
    /// [`declared_cluster_metadata`]: crate::HttpFilter::declared_cluster_metadata
    #[cfg(feature = "iterative-request-router")]
    pub(crate) fn cluster_metadata_declarations(&self) -> Vec<catalog::ClusterMetadataDeclaration> {
        collect_cluster_declarations(&self.filters)
    }
}

/// Attach slow-start tables on every filter, including filters inside branches.
#[cfg(feature = "slow-start")]
fn bind_pipeline_slow_start(filters: &[PipelineFilter], registry: &Arc<crate::SlowStartRegistry>) {
    for_each_pipeline_filter(filters, &mut |filter| {
        filter.filter.bind_slow_start(registry);
    });
}

/// Visit every filter in `filters` and, recursively, every filter nested inside
/// their branch sub-chains.
///
/// The shared read-only walk behind the pipeline-wide scans (non-HTTP filter
/// detection, terminal-filter detection, referenced-file discovery, insecure
/// option application) so a filter buried in a branch is treated exactly like a
/// top-level one rather than silently skipped.
fn for_each_pipeline_filter(filters: &[PipelineFilter], visit: &mut dyn FnMut(&PipelineFilter)) {
    for pf in filters {
        visit(pf);
        for branch in &pf.branches {
            for_each_pipeline_filter(&branch.filters, visit);
        }
    }
}

/// Set while a listener-managed bodyless access record awaits the final head.
pub(crate) struct PendingBodylessAccessLog;

/// Visit pending access logs in the same order as response hooks.
fn finish_access_logs(entries: &[PipelineFilter], ctx: &mut crate::HttpFilterContext<'_>, status: u16) {
    for entry in entries.iter().rev() {
        for branch in entry.branches.iter().rev() {
            finish_access_logs(&branch.filters, ctx, status);
        }
        if let AnyFilter::Http(filter) = &entry.filter
            && filter.name() == "access_log"
        {
            let mut invocation = entry.enter(ctx);
            filter.finish_bodyless_access_record(&mut invocation, status);
            drop(invocation);
        }
    }
}

/// Cache whether any resolved filter, including branch filters, needs completion.
fn pipeline_has_request_completion_observer(filters: &[PipelineFilter]) -> bool {
    let mut has_observer = false;
    for_each_pipeline_filter(filters, &mut |entry| {
        has_observer |= entry.filter.observes_request_completion();
    });
    has_observer
}

/// Deliver one terminal hook with the entry's invocation identity bound.
#[expect(
    clippy::too_many_lines,
    reason = "final response evidence and fallback scope are checked together"
)]
fn emit_completion_entry(entry: &PipelineFilter, ctx: &mut crate::HttpFilterContext<'_>, status: u16) {
    if !entry.filter.observes_request_completion() {
        return;
    }
    let decision = ctx
        .extensions
        .get::<CompletionResponseHooks>()
        .and_then(|hooks| hooks.decision(entry.filter_id));
    if decision == Some(false) {
        return;
    }
    if decision.is_none() && !entry.response_conditions.is_empty() {
        let needs_unknown_headers = entry.response_conditions.iter().any(|condition| {
            let (praxis_core::config::ResponseCondition::When(scope)
            | praxis_core::config::ResponseCondition::Unless(scope)) = condition;
            scope.headers.is_some() || scope.headers_present.is_some()
        });
        if needs_unknown_headers {
            return;
        }
        let Ok(written) = ::http::StatusCode::from_u16(status) else {
            return;
        };
        if !crate::condition::should_execute_response_ref(
            &entry.response_conditions,
            written,
            &::http::HeaderMap::new(),
        ) {
            return;
        }
    }
    let mut invocation = entry.enter(ctx);
    let _activity = crate::metrics::FilterActivity::new(entry.filter.name());
    entry.filter.on_request_complete(&mut invocation, status);
    drop(invocation);
}

/// Collect every filter's cluster application-metadata declarations,
/// descending into branch sub-chains.
///
/// Shared by pipeline construction (which folds these into the runtime
/// catalog) and validation (which detects conflicting declarations). Walks
/// the same reachable filter set as the other pipeline-wide scans so a
/// cluster declared only inside a branch still contributes.
#[cfg(feature = "upstream-binding")]
pub(super) fn collect_cluster_declarations(filters: &[PipelineFilter]) -> Vec<catalog::ClusterMetadataDeclaration> {
    let mut declarations = Vec::new();
    for_each_pipeline_filter(filters, &mut |pf| {
        if let AnyFilter::Http(f) = &pf.filter {
            declarations.extend(f.declared_cluster_metadata());
        }
    });
    declarations
}

/// Clamp filter-owned buffers throughout branch sub-chains.
fn apply_filter_buffer_cap(filters: &mut [PipelineFilter], cap: usize) {
    for entry in filters {
        if let AnyFilter::Http(filter) = &mut entry.filter {
            filter.apply_buffer_cap(cap);
        }
        for branch in &mut entry.branches {
            apply_filter_buffer_cap(&mut branch.filters, cap);
        }
    }
}

/// Determine whether any reachable entry may select an endpoint or answer.
#[cfg(feature = "chain-binding")]
fn outbound_can_answer_or_select(filters: &[PipelineFilter]) -> bool {
    filters.iter().any(|filter| {
        filter.filter.selects_upstream_endpoint()
            || filter::ANSWERING_FILTERS.contains(&filter.filter.name())
            || matches!(&filter.filter, AnyFilter::Http(http) if http.answers_outbound_requests())
            || filter
                .branches
                .iter()
                .any(|branch| outbound_can_answer_or_select(&branch.filters))
    })
}

/// Invoke each filter's [`visit_nested_pipelines`], descending recursively into
/// branch sub-chains so pipelines embedded by branch-contained filters (for
/// example an outbound chain bound by a callout placed inside a branch) receive
/// the same mutation as top-level ones.
///
/// [`visit_nested_pipelines`]: crate::HttpFilter::visit_nested_pipelines
fn visit_branch_nested_pipelines(filters: &mut [PipelineFilter], visitor: &mut dyn FnMut(&mut FilterPipeline)) {
    for pf in filters {
        #[cfg(feature = "chain-binding")]
        if let Some(pipeline) = pf
            .outbound_http
            .as_mut()
            .and_then(|binding| Arc::get_mut(&mut binding.pipeline))
        {
            visitor(pipeline);
        }
        if let AnyFilter::Http(filter) = &mut pf.filter {
            filter.visit_nested_pipelines(visitor);
        }
        for branch in &mut pf.branches {
            visit_branch_nested_pipelines(&mut branch.filters, visitor);
        }
    }
}

// -----------------------------------------------------------------------------
// Body Limit Utilities
// -----------------------------------------------------------------------------

/// Reject a request transfer limit that a statically buffered pipeline cannot retain.
fn check_buffered_request_limits(mode: BodyMode, limits: &BodyLimitsConfig) -> Result<(), FilterError> {
    if matches!(mode, BodyMode::StreamBuffer { .. })
        && let Some(max_request) = limits.max_request_bytes
        && max_request > limits.max_buffer_bytes.get()
    {
        let buffer_cap = limits.max_buffer_bytes.get();
        return Err(format!(
            "body_limits.max_request_bytes ({max_request}) exceeds \
             body_limits.max_buffer_bytes ({buffer_cap}) for a buffered request pipeline; \
             lower max_request_bytes or raise max_buffer_bytes"
        )
        .into());
    }
    Ok(())
}

/// Tighten a body mode's size limit to the given ceiling.
/// When `filter_declared` is true a filter explicitly chose Stream
/// mode; preserve it so streaming filters keep working. When false
/// the mode is the default (no filter needs body); convert to
/// `SizeLimit` so the body limit is enforced by counting.
fn clamp_body_mode(mode: BodyMode, ceiling: usize, filter_declared: bool) -> BodyMode {
    match mode {
        BodyMode::StreamBuffer { max_bytes } => BodyMode::StreamBuffer {
            max_bytes: Some(max_bytes.map_or(ceiling, |m| m.min(ceiling))),
        },
        BodyMode::SizeLimit { max_bytes } => BodyMode::SizeLimit {
            max_bytes: max_bytes.min(ceiling),
        },
        BodyMode::Stream if filter_declared => BodyMode::Stream,
        BodyMode::Stream => BodyMode::SizeLimit { max_bytes: ceiling },
    }
}

/// Enforce the configured buffering cap, including explicit finite limits.
///
/// When `allow_unbounded` is `true`, the mode is clamped to
/// the configured cap and a warning is emitted. Finite limits
/// are always tightened to that cap.
///
/// # Errors
///
/// Returns [`FilterError`] when the body mode is unbounded
/// and `allow_unbounded` is `false`.
///
/// [`StreamBuffer`]: BodyMode::StreamBuffer
fn check_unbounded_stream_buffer(
    direction: &str,
    mode: &mut BodyMode,
    buffer_cap: usize,
    allow_unbounded: bool,
) -> Result<(), FilterError> {
    if let BodyMode::StreamBuffer { max_bytes: Some(max) } = mode {
        *max = (*max).min(buffer_cap);
    }
    if let BodyMode::StreamBuffer { max_bytes: max @ None } = mode {
        if allow_unbounded {
            warn!(
                direction = direction,
                ceiling = buffer_cap,
                "StreamBuffer body mode has no per-filter size limit; \
                 clamped to configured buffering cap ({} MiB)",
                buffer_cap / 1_048_576
            );
            *max = Some(buffer_cap);
        } else {
            return Err(format!(
                "StreamBuffer {direction} body mode has no size limit; \
                 set max_{direction}_body_bytes or set \
                 insecure_options.allow_unbounded_body: true to allow"
            )
            .into());
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Failure Mode
// -----------------------------------------------------------------------------

/// Check failure mode and either swallow or propagate a filter error.
///
/// When `failure_mode` is [`FailureMode::Open`], the error is logged as a
/// warning and `Ok(())` is returned so the caller can continue.
pub(crate) fn check_failure_mode(
    filter_name: &str,
    error: FilterError,
    phase: &str,
    failure_mode: FailureMode,
) -> Result<(), FilterError> {
    match failure_mode {
        FailureMode::Open => {
            warn!(
                filter = filter_name,
                error = %error,
                phase,
                failure_mode = "open",
                "filter error, continuing"
            );
            Ok(())
        },
        FailureMode::Closed => {
            error!(
                filter = filter_name,
                error = %error,
                phase,
                failure_mode = "closed",
                "filter error, aborting request"
            );
            Err(error)
        },
    }
}
