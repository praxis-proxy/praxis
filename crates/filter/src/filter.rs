// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! The [`HttpFilter`] trait definition.
//!
//! Every HTTP filter implements this trait.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use praxis_core::config::InsecureOptions;

pub(crate) use crate::context::HttpFilterContext;
#[cfg(feature = "upstream-binding")]
use crate::pipeline::catalog::{ClusterApplicationCatalog, ClusterMetadataDeclaration};
use crate::{
    actions::{FilterAction, SelectedUpstreamBodyOutcome},
    body::{BodyAccess, BodyMode},
    builtins::http::payload_processing::compression_config::CompressionConfig,
    pipeline::FilterPipeline,
};

// -----------------------------------------------------------------------------
// Backward-compatible Aliases
// -----------------------------------------------------------------------------

/// Backward-compatible alias for [`HttpFilter`].
pub type Filter = dyn HttpFilter;

/// Backward-compatible alias for [`HttpFilterContext`].
///
/// [`HttpFilterContext`]: crate::context::HttpFilterContext
pub type FilterContext<'a> = HttpFilterContext<'a>;

// -----------------------------------------------------------------------------
// HttpFilter Trait
// -----------------------------------------------------------------------------

/// A filter that participates in HTTP request/response processing.
///
/// # Example
///
/// ```
/// use async_trait::async_trait;
/// use praxis_filter::{FilterAction, FilterError, HttpFilter, HttpFilterContext};
///
/// struct NoopFilter;
///
/// #[async_trait]
/// impl HttpFilter for NoopFilter {
///     fn name(&self) -> &'static str {
///         "noop"
///     }
///
///     async fn on_request(
///         &self,
///         _ctx: &mut HttpFilterContext<'_>,
///     ) -> Result<FilterAction, FilterError> {
///         Ok(FilterAction::Continue)
///     }
/// }
///
/// let filter = NoopFilter;
/// assert_eq!(filter.name(), "noop");
/// ```
#[async_trait]
pub trait HttpFilter: Send + Sync {
    /// Opt into Core's per-instance outbound HTTP chain binding.
    #[cfg(feature = "chain-binding")]
    fn outbound_http_requirements(&self) -> Option<crate::OutboundHttpRequirements> {
        None
    }


    /// Unique name identifying this filter type (e.g. `"router"`, `"rate_limit"`).
    fn name(&self) -> &'static str;

    /// Bind state shared by identical sticky-session configurations in this
    /// candidate pipeline generation. Called during pipeline construction,
    /// before a server publishes a successful reload.
    #[doc(hidden)]
    fn bind_session_stores(&self, _registry: &Arc<crate::SessionStoreRegistry>) {}

    /// Attach this filter's slow-start tables when the pipeline is installed.
    ///
    /// Framework-internal. A load balancer that configures `slow_start`
    /// records the current endpoints as the baseline here, before the first
    /// request, and holds that table for the pipeline's lifetime. Builds
    /// without the `slow-start` feature reject that key and do not grow the
    /// trait.
    #[doc(hidden)]
    #[cfg(feature = "slow-start")]
    fn bind_slow_start(&self, _registry: &Arc<crate::SlowStartRegistry>) {}

    /// Immutable local route declarations, collected at construction.
    #[cfg(feature = "local-http")]
    fn local_http_routes(&self) -> &[crate::local_http::LocalRoute] {
        &[]
    }

    /// Local policy support. External filters must explicitly opt in.
    #[cfg(feature = "local-http")]
    fn local_http_compatibility(&self) -> crate::local_http::LocalCompatibility {
        crate::local_http::LocalCompatibility::Unsupported
    }

    /// Construct a handler after policy approval, without external service work.
    /// Initialization belongs in the handler's execution hook.
    ///
    /// # Errors
    /// Returns an error when a handler cannot be constructed.
    #[cfg(feature = "local-http")]
    fn create_local_http_handler(
        &self,
        _route: &str,
    ) -> Result<Box<dyn crate::local_http::LocalHttpHandler>, FilterError> {
        Err("filter has no local HTTP handler".into())
    }

    /// Complete configured local logging, including sampling and emit conditions.
    /// Called for policies whose head or request hook ran, preserving
    /// request-phase eligibility through later header mutations. Before any
    /// request hook runs, eligible policies complete against request conditions.
    #[cfg(feature = "local-http")]
    fn complete_local_http(&self, _ctx: &mut HttpFilterContext<'_>, _status: u16) {}

    /// Whether this filter participates in managed WebSocket admission.
    #[cfg(feature = "managed-websocket")]
    fn can_claim_managed_websocket(&self) -> bool {
        false
    }

    /// Reserve GET on one exact URI path for this top-level claimant, including
    /// requests with missing upgrade headers. Query parameters do not affect matching.
    /// Return a stable path from this filter's configuration. When request filters
    /// continue to upgrade dispatch, a skipped claimant
    /// or a `Pass` on its path causes a local refusal, as does a rewritten target.
    #[cfg(feature = "managed-websocket")]
    fn managed_websocket_path(&self) -> Option<&str> {
        None
    }

    /// Decide whether to claim a validated handshake after request authorization.
    /// The protocol layer calls this hook only for filters declaring the capability.
    #[cfg(feature = "managed-websocket")]
    async fn on_managed_websocket(
        &self,
        _context: &crate::managed_websocket::ManagedWebSocketContext,
    ) -> crate::managed_websocket::ManagedWebSocketDecision {
        crate::managed_websocket::ManagedWebSocketDecision::Pass
    }

    /// Called for each incoming request, in pipeline order.
    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError>;

    /// Called once per request during the request-head phase, before any
    /// optional `StreamBuffer` request-body pre-read and before the main
    /// request phase, for filters that declare [`runs_request_head`].
    ///
    /// The head phase runs after ingress normalization and reserved-header
    /// validation but before a body is read, giving a filter a supported point
    /// to publish facts derived only from the request head (method, path,
    /// headers): typed extensions, metadata, filter results, and trusted header
    /// mutations. Those facts are durable, so they are visible both during the
    /// body pre-read and the later request phase, in that order. Filters run in
    /// pipeline order, honoring each filter's request conditions and
    /// `failure_mode`.
    ///
    /// The head phase selects no upstream, buffers no body, and synthesizes no
    /// response, so only [`FilterAction::Continue`] and [`FilterAction::Reject`]
    /// are honored. Any other action (a terminal, streaming, release, or
    /// body-done action) is logged and treated as [`FilterAction::Continue`];
    /// synthesizing a response or selecting an upstream belongs in
    /// [`on_request`], which still runs for every filter.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if head processing fails. The pipeline honors
    /// the filter's `failure_mode`: a closed filter's error aborts the request,
    /// an open filter's error is logged and treated as
    /// [`FilterAction::Continue`].
    ///
    /// [`runs_request_head`]: HttpFilter::runs_request_head
    /// [`on_request`]: HttpFilter::on_request
    async fn on_request_head(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let _ = ctx;
        Ok(FilterAction::Continue)
    }

    // -------------------------------------------------------------------------
    // Pipeline Capability Declarations
    // -------------------------------------------------------------------------

    /// Whether this filter publishes facts during the request-head phase.
    ///
    /// Return `true` to receive [`on_request_head`], the lifecycle point that
    /// runs once before any `StreamBuffer` request-body pre-read. Pipeline
    /// construction invokes the head hook only for filters that opt in, so a
    /// pipeline where no filter overrides this runs no head phase and keeps the
    /// zero-buffering fast path untouched. A filter that classifies from the
    /// request head alone overrides this; filters that act only in the request
    /// or body phases leave the default.
    ///
    /// [`on_request_head`]: HttpFilter::on_request_head
    fn runs_request_head(&self) -> bool {
        false
    }

    /// Whether this filter's request-head hook may reject the request.
    ///
    /// If `true`, [`on_request`] must also enforce admission: the head hook is
    /// skipped when this filter has request conditions or an earlier filter can
    /// end the request. Filters that only publish head metadata leave this `false`.
    ///
    /// [`on_request`]: HttpFilter::on_request
    fn admits_at_request_head(&self) -> bool {
        false
    }

    /// Whether [`on_request`] can answer or reject the request, requiring later
    /// filters to defer head admission (see [`admits_at_request_head`]).
    ///
    /// Return `false` when the request hook only continues. Body-hook rejections
    /// and errors handled by `failure_mode: closed` do not count. Keep `true` if
    /// the request hook has effects a later rejection must preserve, such as
    /// publishing an event.
    ///
    /// [`on_request`]: HttpFilter::on_request
    /// [`admits_at_request_head`]: HttpFilter::admits_at_request_head
    fn may_end_request(&self) -> bool {
        true
    }

    /// Whether this filter serves local HTTP callout responses through
    /// [`FilterAction::Reject`], as `static_response` does.
    /// Filters that only deny requests leave this disabled.
    #[cfg(feature = "chain-binding")]
    fn answers_outbound_requests(&self) -> bool {
        false
    }

    /// Whether [`on_request`] provides all request-head behavior too.
    ///
    /// Return `true` if the filter supports pipelines without a head phase,
    /// such as an `iterative_request_router` step.
    ///
    /// [`on_request`]: HttpFilter::on_request
    fn repeats_request_head(&self) -> bool {
        false
    }

    /// Whether this filter can assign [`HttpFilterContext::cluster`].
    ///
    /// Pipeline validation uses this to detect `load_balancer`
    /// configurations that cannot receive a cluster selection and to
    /// reject multiple competing cluster selectors before the same
    /// load balancer. Filters that route to named clusters should
    /// override this. A route decision publisher selects one by default.
    ///
    /// [`HttpFilterContext::cluster`]: crate::HttpFilterContext::cluster
    fn selects_cluster(&self) -> bool {
        self.route_decision_publisher().is_some()
    }

    /// Whether `on_request` can assign a new [`HttpFilterContext::upstream`]
    /// endpoint address. Terminal-branch security validation uses this
    /// capability to detect a branch that may forward around later security
    /// filters. Extensions that assign an endpoint should override it.
    ///
    /// [`HttpFilterContext::upstream`]: crate::HttpFilterContext::upstream
    fn selects_upstream_endpoint(&self) -> bool {
        false
    }

    /// The cluster names this filter may select at runtime.
    ///
    /// Return every configured cluster target so pipeline validation
    /// can verify that downstream load balancers define matching
    /// clusters. Filters without static cluster targets can leave the
    /// default empty list.
    fn selected_clusters(&self) -> Vec<String> {
        Vec::new()
    }

    /// The handle this router publishes its [`RouteDecision`] through.
    ///
    /// A router that returns one is a decision publisher. A pipeline with a
    /// credential binder ([`binds_route_credential`]) must have exactly one, at
    /// the top level and ahead of the binder. Return the same handle on every
    /// call, and override [`selected_clusters`] to list every cluster it may
    /// choose.
    ///
    /// [`RouteDecision`]: crate::RouteDecision
    /// [`binds_route_credential`]: HttpFilter::binds_route_credential
    /// [`selected_clusters`]: HttpFilter::selected_clusters
    fn route_decision_publisher(&self) -> Option<&crate::RouteDecisionPublisher> {
        None
    }

    /// Whether this filter sets the credential the request's
    /// [`RouteDecision`] requires.
    ///
    /// Pipeline validation then requires a decision before this filter and
    /// refuses anything after it that could send the request, with its
    /// credential, to another cluster.
    ///
    /// [`RouteDecision`]: crate::RouteDecision
    fn binds_route_credential(&self) -> bool {
        false
    }

    /// Whether this filter sets an upstream credential by its own means.
    ///
    /// Such a filter cannot share a pipeline with a credential binder, whose
    /// credential it could replace or join.
    fn injects_upstream_credential(&self) -> bool {
        false
    }

    /// The request headers a credential binder sets or removes, lowercase.
    ///
    /// Pipeline validation refuses a later filter that writes one of them,
    /// since it would replace or join the bound credential. Only a filter
    /// that [`binds_route_credential`] returns any.
    ///
    /// [`binds_route_credential`]: HttpFilter::binds_route_credential
    fn route_credential_headers(&self) -> Vec<String> {
        Vec::new()
    }

    /// Whether the filter may set, add or remove the request header `name`,
    /// given lowercase, in any request phase.
    ///
    /// Read by pipeline validation for filters after a credential binder. A
    /// filter that rewrites request headers from its configuration should
    /// override it.
    fn may_write_request_header(&self, _name: &str) -> bool {
        false
    }

    /// Claim the request's deferred access record from the logging phase.
    ///
    /// The access log normally emits from its own completion hooks, but
    /// some responses never reach them: a request rejected before the
    /// upstream, a stream aborted mid-body, or a gRPC response whose
    /// body ends with trailers rather than an end-of-stream body chunk.
    /// The protocol logging phase supplies late facts such as `grpc-status`.
    ///
    /// The pipeline calls this only on the first top-level `access_log`
    /// instance whose own request conditions match, with that instance's
    /// `current_filter_id` bound for the call. Other filters, including
    /// independent event publishers, do not participate in this dispatch.
    ///
    /// Return `true` when the access record is claimed, including when
    /// sampling or emit conditions suppress it; `false` permits the protocol's
    /// fixed-shape access-log fallback. Other filters leave the default.
    fn emit_deferred_record(&self, _ctx: &HttpFilterContext<'_>, _status: u16) -> bool {
        false
    }

    /// Finish a pending bodyless access record with the adapter's final status.
    /// Called in response order for access logs that observed the response head.
    fn finish_bodyless_access_record(&self, _ctx: &mut HttpFilterContext<'_>, _status: u16) {}

    /// Observe terminal request completion after response delivery or failure.
    ///
    /// This hook runs once at the end of a listener request or logical
    /// outbound callout, for an invocation that ran in the request phase.
    /// In a callout, entering a buffered request-body hook also qualifies.
    /// The dispatcher enforces response conditions; see
    /// [`FilterPipeline::emit_request_completion`]. The completion context has
    /// no response headers, so retain needed values in `on_response`. A zero
    /// status means no response status was written. Implementations must not
    /// change the client response, block on outbound work, or panic. A
    /// callout can invoke this hook when its future or stream is dropped,
    /// including on a thread other than the one that ran the request hook.
    ///
    /// [`FilterPipeline::emit_request_completion`]: crate::FilterPipeline::emit_request_completion
    fn on_request_complete(&self, _ctx: &mut HttpFilterContext<'_>, _status: u16) {}

    /// Whether this filter needs the terminal request-completion hook.
    ///
    /// The pipeline caches this declaration, including branch filters, so
    /// ordinary requests avoid a completion-phase filter traversal.
    fn observes_request_completion(&self) -> bool {
        false
    }

    /// The cluster names this filter can load balance.
    ///
    /// Load-balancing filters override this so validation can compare
    /// selector outputs against the configured upstream cluster set.
    fn load_balancer_clusters(&self) -> Vec<String> {
        Vec::new()
    }

    /// Application metadata for the clusters this filter declares.
    ///
    /// The pipeline folds every filter's declarations into a single
    /// metadata catalog so a binding `router` can resolve a matched
    /// cluster's opaque application protocol and provider without owning
    /// endpoint state. Load-balancing filters override this and declare the
    /// same names they report from [`load_balancer_clusters`]; a name declared
    /// here but not served there would tag a binding nothing can dispatch.
    /// Filters that declare no clusters leave the default empty list.
    ///
    /// [`load_balancer_clusters`]: HttpFilter::load_balancer_clusters
    #[cfg(feature = "upstream-binding")]
    fn declared_cluster_metadata(&self) -> Vec<ClusterMetadataDeclaration> {
        Vec::new()
    }

    /// Whether this filter publishes the request's logical upstream binding.
    ///
    /// Framework-internal. Two kinds of filter publish one: the built-in
    /// `router`, and a filter with a [`route_decision_publisher`], whose
    /// decision binds its cluster in the same step. Either reports `true` only
    /// after [`enable_upstream_binding`] handed it a catalog. Pipeline
    /// validation treats the first filter that reports `true` as the binding
    /// router, so an out-of-tree filter must leave the default.
    ///
    /// [`enable_upstream_binding`]: HttpFilter::enable_upstream_binding
    /// [`route_decision_publisher`]: HttpFilter::route_decision_publisher
    #[doc(hidden)]
    #[cfg(feature = "upstream-binding")]
    fn binds_upstream(&self) -> bool {
        self.route_decision_publisher()
            .is_some_and(crate::RouteDecisionPublisher::binds_upstream)
    }

    /// Enable logical-upstream publication for this filter.
    ///
    /// Pipeline construction calls this only when the resolved pipeline
    /// contains a bound-upstream observer or consumer, passing the pipeline's
    /// cluster `catalog` so a published binding carries each cluster's
    /// application metadata. The built-in `router` uses the hook to keep
    /// ordinary routing pipelines on their pre-binding fast path. The default
    /// enables the filter's [`route_decision_publisher`], if it has one.
    ///
    /// [`route_decision_publisher`]: HttpFilter::route_decision_publisher
    #[doc(hidden)]
    #[cfg(feature = "upstream-binding")]
    fn enable_upstream_binding(&mut self, catalog: Arc<ClusterApplicationCatalog>) {
        if let Some(publisher) = self.route_decision_publisher() {
            publisher.enable_upstream_binding(catalog);
        }
    }

    /// Whether this filter selects its cluster from the frozen logical
    /// binding (`BoundUpstream`) rather than a preceding `router`'s
    /// exchange-local [`HttpFilterContext::cluster`].
    ///
    /// A load balancer configured with `cluster_source: bound_upstream`
    /// overrides this. Pipeline validation uses it to reason about direct
    /// branches and IRR-owned pipelines: a bound-consuming load balancer
    /// needs a binding guaranteed on every reachable path and must declare
    /// the bound cluster among its own [`load_balancer_clusters`].
    ///
    /// [`HttpFilterContext::cluster`]: crate::HttpFilterContext::cluster
    /// [`load_balancer_clusters`]: HttpFilter::load_balancer_clusters
    #[cfg(feature = "upstream-binding")]
    fn consumes_bound_upstream(&self) -> bool {
        false
    }

    /// Names of the nested steps this composite filter runs that read the
    /// logical binding, sorted.
    ///
    /// Framework filters that own nested step pipelines (the IRR) override
    /// this. A non-empty list means the filter needs a binding to
    /// exist when its own execution begins, and pipeline validation names these
    /// pipelines when no binding is guaranteed. This is broader than
    /// [`HttpFilter::consumes_bound_upstream`]: a nested condition or body
    /// participant observes the binding without selecting a cluster from it.
    #[cfg(feature = "iterative-request-router")]
    fn nested_bound_upstream_readers(&self) -> Vec<String> {
        Vec::new()
    }

    /// The `when: bound_upstream` matchers inside this composite filter's
    /// nested steps, each with its step name, sorted by step.
    ///
    /// Framework filters that own nested step pipelines (the IRR) override
    /// this so pipeline validation can judge a step's matchers against the
    /// clusters the parent's router can bind, exactly as it judges the parent's
    /// own conditions.
    #[cfg(feature = "iterative-request-router")]
    fn nested_bound_upstream_matchers(&self) -> Vec<(String, praxis_core::config::BoundUpstreamMatch)> {
        Vec::new()
    }

    /// Cluster names this filter can select from the frozen logical binding.
    ///
    /// A load balancer with `cluster_source: bound_upstream` reports the
    /// cluster names it can resolve from `BoundUpstream`; framework filters
    /// that own nested pipelines (the IRR) fold their steps' bound-consuming
    /// declarations up through this hook. Pipeline validation unions these
    /// across every reachable path so a cluster the binding router may bind
    /// must be served by some bound-consuming load balancer. Filters that do
    /// not consume the binding leave the default empty list.
    #[cfg(feature = "upstream-binding")]
    fn bound_upstream_clusters(&self) -> Vec<String> {
        Vec::new()
    }

    /// Whether this filter may select a streaming sub-request response.
    ///
    /// Pipeline validation uses this declaration to reject response
    /// pipelines that require [`BodyMode::StreamBuffer`], which is
    /// incompatible with incremental terminal delivery. Filters that can
    /// call [`HttpFilterContext::set_subrequest_response_mode`] with
    /// `Streaming` must override this method.
    ///
    /// A runtime guard still validates an actual streaming terminal action,
    /// protecting dynamically registered or incorrectly declared filters.
    ///
    /// [`HttpFilterContext::set_subrequest_response_mode`]: crate::HttpFilterContext::set_subrequest_response_mode
    fn may_select_streaming_subrequest_response(&self) -> bool {
        false
    }

    /// Whether this filter may return a terminal [`FilterAction`] — one that
    /// short-circuits the request phase with a response and no upstream
    /// (`TerminalResponse` / `StreamingTerminalResponse`).
    ///
    /// Pipeline validation uses this declaration to reject terminal filters from
    /// outbound chains bound into a filtered sub-request: that executor forwards
    /// to a resolved upstream and cannot surface such a response, so it would
    /// drop the action and then error that no upstream resolved. Any filter that
    /// can return a terminal action must override this, so detection is not
    /// limited to the hard-coded builtin terminal names in [`TERMINAL_FILTERS`].
    ///
    /// Binding validation reads this as "may answer": it keeps the path past
    /// the filter alive and requires that path to be served too. Only the
    /// built-in answering filters (`redirect`, `static_response`, and the IRR)
    /// are treated as always ending the request.
    ///
    /// [`FilterAction`]: crate::FilterAction
    /// [`TERMINAL_FILTERS`]: praxis_core::config::TERMINAL_FILTERS
    fn produces_terminal_response(&self) -> bool {
        false
    }

    /// Tighten filter-owned body accumulators to the configured buffering cap.
    /// Pipeline-managed buffers are bounded separately. Framework filters that
    /// retain additional bodies or iteration state override this hook.
    #[doc(hidden)]
    fn apply_buffer_cap(&mut self, _max_bytes: usize) {}

    /// Visit pipelines owned by this filter.
    ///
    /// Framework filters that embed nested pipelines override this hook so
    /// server-provided runtime resources are propagated into those pipelines.
    /// Ordinary filters should use the default no-op implementation.
    #[doc(hidden)]
    fn visit_nested_pipelines(&mut self, _visitor: &mut dyn FnMut(&mut FilterPipeline)) {}

    /// Called for each response, in reverse pipeline order.
    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let _ = ctx;
        Ok(FilterAction::Continue)
    }

    // -------------------------------------------------------------------------
    // Body Access Declarations
    // -------------------------------------------------------------------------

    /// Declares what access this filter needs to request bodies.
    ///
    /// Return [`BodyAccess::None`] (the default) when the filter
    /// does not inspect or modify request bodies. Otherwise choose
    /// [`BodyAccess::ReadOnly`] or [`BodyAccess::ReadWrite`] with an explicit
    /// [`crate::BodyRequirement`]. Access rights, requirement, and delivery mode are
    /// independent declarations.
    ///
    /// This declares the *pre-read* request-body hook, which runs before the
    /// request phase selects an upstream. A filter whose body operation can run
    /// either before routing or only after a logical binding declares this hook
    /// **and** `bound_upstream_request_body_access`; core then schedules the
    /// single hook in exactly one phase based on the filter's conditions (see
    /// that method's dual-access contract).
    ///
    /// [`on_request_body`]: HttpFilter::on_request_body
    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::None
    }

    /// Declares what access this filter needs to response bodies.
    ///
    /// Return [`BodyAccess::None`] (the default) when the filter
    /// does not inspect or modify response bodies. Otherwise choose
    /// [`BodyAccess::ReadOnly`] or [`BodyAccess::ReadWrite`] with an explicit
    /// [`crate::BodyRequirement`].
    ///
    /// [`on_response_body`]: HttpFilter::on_response_body
    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::None
    }

    /// Declares what access this filter needs to the request body during
    /// the selected-upstream phase.
    ///
    /// The selected-upstream request-body phase runs after the request
    /// phase has chosen an upstream cluster, giving a filter a final
    /// opportunity to inspect or rewrite the request body for the
    /// specific upstream it is about to be forwarded to. Return
    /// [`BodyAccess::None`] (the default) to opt out, or declare read-only or
    /// read-write access with an explicit [`crate::BodyRequirement`].
    ///
    /// A participating filter must declare a bounded
    /// [`BodyMode::StreamBuffer`] via [`request_body_mode`] so the
    /// complete body is buffered before this phase runs; the phase reuses
    /// the same request-body delivery mode rather than defining its own.
    /// Pipeline validation rejects a participant whose
    /// [`request_body_mode`] is not a bounded `StreamBuffer`.
    ///
    /// [`on_selected_upstream_request_body`]: HttpFilter::on_selected_upstream_request_body
    /// [`request_body_mode`]: HttpFilter::request_body_mode
    /// [`BodyMode::StreamBuffer`]: crate::BodyMode::StreamBuffer
    fn selected_upstream_request_body_access(&self) -> BodyAccess {
        BodyAccess::None
    }

    /// Declares what access this filter needs to the request body during
    /// the bound-upstream phase.
    ///
    /// Requires the experimental `bound-upstream-request-body` build feature.
    ///
    /// The bound-upstream request-body phase runs at most once per downstream
    /// request, at the barrier immediately after the `router` binds a logical
    /// upstream (`BoundUpstream`) and before any later request filters
    /// or IRR run. It is skipped when routing stops before a binding is
    /// published. It gives a filter a
    /// chance to inspect or rewrite the request body against the frozen
    /// logical binding, before an endpoint is selected. Return
    /// [`BodyAccess::None`] (the default) to opt out, or declare read-only or
    /// read-write access with an explicit [`crate::BodyRequirement`].
    ///
    /// A participating filter must declare a bounded
    /// [`BodyMode::StreamBuffer`] via [`request_body_mode`] so the complete
    /// body is buffered before this phase runs; the phase reuses the same
    /// request-body delivery mode rather than defining its own. Pipeline
    /// validation rejects a participant whose [`request_body_mode`] is not a
    /// bounded `StreamBuffer`, and rejects a participant that no binding
    /// filter can precede.
    ///
    /// # Dual-access contract
    ///
    /// A filter may declare both [`request_body_access`] and this method.
    /// Declaring both means "this body operation can be *deferred* to the
    /// binding barrier when its conditions require the binding" — it never means
    /// "run the hook twice." Core resolves a single effective phase per filter
    /// and runs the hook exactly once:
    ///
    /// | Declared access | Has `bound_upstream` condition | Effective phase |
    /// |---|---|---|
    /// | Pre-read only | No | pre-read ([`on_request_body`]) |
    /// | Pre-read only | Yes | validation error |
    /// | Bound only | Either | bound-upstream ([`on_bound_upstream_request_body`]) |
    /// | Both | No | pre-read ([`on_request_body`]) |
    /// | Both | Yes | bound-upstream ([`on_bound_upstream_request_body`]) |
    ///
    /// So a filter that adapts to the binding when required implements both
    /// hooks, and the operator writes only the policy — e.g. a
    /// `bound_upstream` condition — to defer it. Because a pre-read-only hook
    /// runs before any binding exists, validation rejects a `bound_upstream`
    /// condition on a filter that leaves this method at [`BodyAccess::None`].
    ///
    /// [`on_bound_upstream_request_body`]: HttpFilter::on_bound_upstream_request_body
    /// [`on_request_body`]: HttpFilter::on_request_body
    /// [`request_body_access`]: HttpFilter::request_body_access
    /// [`request_body_mode`]: HttpFilter::request_body_mode
    /// [`BodyMode::StreamBuffer`]: crate::BodyMode::StreamBuffer
    #[cfg(feature = "bound-upstream-request-body")]
    fn bound_upstream_request_body_access(&self) -> BodyAccess {
        BodyAccess::None
    }

    /// Declares the delivery mode for request body chunks.
    ///
    /// [`BodyMode::Stream`] (the default) delivers chunks as they
    /// arrive with minimal latency. [`BodyMode::StreamBuffer`]
    /// accumulates chunks and defers forwarding until the filter
    /// calls [`FilterAction::Release`] or end-of-stream; use this
    /// when the filter needs the full body before making a decision
    /// (e.g. JSON parsing for routing).
    /// A filter-declared [`BodyMode::SizeLimit`] does not install an
    /// independent transfer limit. The listener body ceiling remains
    /// the hard cap when buffering is requested.
    ///
    /// [`FilterAction::Release`]: crate::FilterAction::Release
    fn request_body_mode(&self) -> BodyMode {
        BodyMode::Stream
    }

    /// Declares the delivery mode for response body chunks.
    ///
    /// [`BodyMode::Stream`] (the default) delivers chunks as they
    /// arrive with minimal latency. [`BodyMode::StreamBuffer`]
    /// accumulates chunks and defers forwarding until the filter
    /// calls [`FilterAction::Release`] or end-of-stream; use this
    /// when the filter needs the complete response body (e.g.
    /// response persistence).
    /// A filter-declared [`BodyMode::SizeLimit`] does not install an
    /// independent transfer limit. The listener body ceiling remains
    /// the hard cap when buffering is requested.
    ///
    /// [`FilterAction::Release`]: crate::FilterAction::Release
    fn response_body_mode(&self) -> BodyMode {
        BodyMode::Stream
    }

    /// Whether this filter needs the original request context
    /// during body phases.
    ///
    /// When `true`, the pipeline preserves the original request
    /// headers and URI so they are available in [`on_request_body`]
    /// and [`on_response_body`]. Enable this when body-phase
    /// decisions depend on request metadata (method, path, headers).
    ///
    /// [`on_request_body`]: HttpFilter::on_request_body
    /// [`on_response_body`]: HttpFilter::on_response_body
    fn needs_request_context(&self) -> bool {
        false
    }

    /// Filesystem paths this filter reads its configuration from, beyond the
    /// main Praxis config.
    ///
    /// The config watcher uses this to decide which files should trigger a
    /// reload. A filter whose configuration lives entirely inside the Praxis
    /// config has nothing to declare.
    ///
    /// Paths are returned as configured, not canonicalized; the watcher
    /// resolves them itself.
    fn referenced_files(&self) -> Vec<std::path::PathBuf> {
        Vec::new()
    }

    /// Apply global [`InsecureOptions`] to this filter.
    ///
    /// Filters that support insecure overrides (e.g. CSRF
    /// log-only mode) override this.
    ///
    /// [`InsecureOptions`]: praxis_core::config::InsecureOptions
    fn apply_insecure_options(&self, _options: &InsecureOptions) {}

    /// Returns the compression configuration if this filter enables
    /// response compression.
    ///
    /// Return `Some` to activate response compression with the
    /// given algorithm and level settings. Return `None` (the
    /// default) to leave compression unmodified. Only one filter
    /// in a pipeline should return `Some`.
    fn compression_config(&self) -> Option<&CompressionConfig> {
        None
    }

    // -------------------------------------------------------------------------
    // Body Hooks
    // -------------------------------------------------------------------------

    /// Called for each chunk of request body data, in pipeline order.
    ///
    /// `body` contains the current chunk (`None` when empty).
    /// `end_of_stream` is `true` on the final chunk. Filters may
    /// safely modify `body` before `end_of_stream` when using
    /// [`BodyAccess::ReadWrite`]; buffered modes guarantee all
    /// bytes arrive in a single call with `end_of_stream = true`.
    /// Return [`FilterAction::Reject`] to abort with an error
    /// response.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if body processing fails. The
    /// pipeline converts errors into 500 responses.
    ///
    /// [`FilterAction::Reject`]: crate::FilterAction::Reject
    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        let _ = (ctx, body, end_of_stream);
        Ok(FilterAction::Continue)
    }

    /// Called for each chunk of response body data, in reverse
    /// pipeline order.
    ///
    /// `body` contains the current chunk (`None` when empty).
    /// `end_of_stream` is `true` on the final chunk. Filters may
    /// safely modify `body` before `end_of_stream` when using
    /// [`BodyAccess::ReadWrite`]; buffered modes guarantee all
    /// bytes arrive in a single call with `end_of_stream = true`.
    /// Return [`FilterAction::Reject`] to abort with an error
    /// response.
    ///
    /// A response delivered to completion gets exactly one call with
    /// `end_of_stream = true`, including one whose upstream sent no
    /// body (`body` is `None`). Responses that cannot carry a body
    /// (1xx, 204, 304, and responses to `HEAD`) get no call, and
    /// neither does a filter that returned
    /// [`FilterAction::BodyDone`] on an earlier chunk. When
    /// the upstream ends the response at its head, the client may
    /// already have the end of the stream, so bytes added in that
    /// call are not guaranteed to be sent.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if body processing fails. The
    /// pipeline converts errors into 502 responses.
    ///
    /// [`FilterAction::BodyDone`]: crate::FilterAction::BodyDone
    /// [`FilterAction::Reject`]: crate::FilterAction::Reject
    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        let _ = (ctx, body, end_of_stream);
        Ok(FilterAction::Continue)
    }

    /// Called once with the fully buffered request body after the request
    /// phase has selected an upstream cluster.
    ///
    /// Runs only for filters that declare
    /// [`selected_upstream_request_body_access`] other than
    /// [`BodyAccess::None`], in pipeline order, and only if the filter
    /// executed during the request phase. `body` holds the complete
    /// request body (`None` when the request had no body). Filters that
    /// declared [`BodyAccess::ReadWrite`] may mutate `body` in place;
    /// this is a working value distinct from any canonical body the
    /// pipeline retains. Return [`SelectedUpstreamBodyOutcome::Reject`] to
    /// abort with an error response; the pipeline stops and does not call
    /// later selected-upstream body filters.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if body processing fails. The pipeline
    /// honors the filter's `failure_mode`: a closed filter's error aborts
    /// the request, an open filter's error is logged and treated as
    /// [`SelectedUpstreamBodyOutcome::Continue`].
    ///
    /// [`selected_upstream_request_body_access`]: HttpFilter::selected_upstream_request_body_access
    /// [`SelectedUpstreamBodyOutcome::Reject`]: crate::SelectedUpstreamBodyOutcome::Reject
    /// [`SelectedUpstreamBodyOutcome::Continue`]: crate::SelectedUpstreamBodyOutcome::Continue
    async fn on_selected_upstream_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<SelectedUpstreamBodyOutcome, FilterError> {
        let _ = (ctx, body);
        Ok(SelectedUpstreamBodyOutcome::Continue)
    }

    /// Called at most once with the fully buffered request body at the
    /// bound-upstream barrier, immediately after the `router` binds a logical
    /// upstream and before any later request filters or the IRR run. It is
    /// not called when routing stops before a binding is published.
    ///
    /// Requires the experimental `bound-upstream-request-body` build feature.
    ///
    /// Runs only for filters that declare
    /// [`bound_upstream_request_body_access`] other than
    /// [`BodyAccess::None`], in pipeline order, and only when the filter's
    /// request conditions (including any `bound_upstream` predicate) match
    /// the frozen binding. Conditions are evaluated at the barrier, not at the
    /// participant's later header-phase position, so they must not depend on
    /// headers or results produced by later request filters. `body` holds the complete request body (`None`
    /// when the request had no body). Filters that declared
    /// [`BodyAccess::ReadWrite`] may mutate `body` in place; the rewritten
    /// buffer becomes the canonical body observed by the remaining pipeline,
    /// direct dispatch, IRR, and retries. Return
    /// [`BoundUpstreamBodyOutcome::Reject`] to abort with an error response;
    /// the pipeline stops and does not call later bound-upstream body
    /// filters.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if body processing fails. The pipeline honors
    /// the filter's `failure_mode`: a closed filter's error aborts the
    /// request, an open filter's error is logged and treated as
    /// [`BoundUpstreamBodyOutcome::Continue`].
    ///
    /// [`bound_upstream_request_body_access`]: HttpFilter::bound_upstream_request_body_access
    /// [`BoundUpstreamBodyOutcome::Reject`]: crate::BoundUpstreamBodyOutcome::Reject
    /// [`BoundUpstreamBodyOutcome::Continue`]: crate::BoundUpstreamBodyOutcome::Continue
    #[cfg(feature = "bound-upstream-request-body")]
    async fn on_bound_upstream_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<crate::BoundUpstreamBodyOutcome, FilterError> {
        let _ = (ctx, body);
        Ok(crate::BoundUpstreamBodyOutcome::Continue)
    }

    /// Whether this filter rewrites upstream response trailers.
    ///
    /// Declaring `false` (the default) lets the protocol layer skip the
    /// trailer hook entirely for pipelines that do not need it.
    fn response_trailer_access(&self) -> bool {
        false
    }

    /// Called once with the upstream response trailers, before they are
    /// forwarded downstream.
    ///
    /// Returning `Some(bytes)` replaces the downstream trailers with
    /// those bytes, appended to the response body as its final chunk.
    /// That is how a gRPC call's status reaches a client that cannot
    /// read HTTP trailers at all.
    ///
    /// Trailers exist only on an HTTP/2 upstream leg, so this never
    /// fires for a cluster left on the default HTTP/1.1.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the trailers cannot be processed.
    fn on_response_trailers(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        trailers: &mut http::HeaderMap,
    ) -> Result<Option<Bytes>, FilterError> {
        let _ = (ctx, trailers);
        Ok(None)
    }
}

/// Boxed error type for filter results.
pub type FilterError = Box<dyn std::error::Error + Send + Sync>;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use async_trait::async_trait;

    use super::*;

    #[tokio::test]
    async fn default_on_response_returns_continue() {
        let filter = MinimalFilter;
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);

        let action = filter.on_response(&mut ctx).await.unwrap();

        assert!(
            matches!(action, FilterAction::Continue),
            "default on_response should return Continue"
        );
    }

    #[test]
    fn default_body_access_is_none() {
        let filter = MinimalFilter;
        assert_eq!(
            filter.request_body_access(),
            BodyAccess::None,
            "default request body access should be None"
        );
        assert_eq!(
            filter.response_body_access(),
            BodyAccess::None,
            "default response body access should be None"
        );
        assert_eq!(
            filter.selected_upstream_request_body_access(),
            BodyAccess::None,
            "default selected-upstream request body access should be None"
        );
        assert_eq!(
            filter.request_body_mode(),
            BodyMode::Stream,
            "default request body mode should be Stream"
        );
        assert_eq!(
            filter.response_body_mode(),
            BodyMode::Stream,
            "default response body mode should be Stream"
        );
        assert!(
            !filter.needs_request_context(),
            "default needs_request_context should be false"
        );
    }

    #[test]
    fn default_referenced_files_is_empty() {
        let filter = MinimalFilter;
        assert!(
            filter.referenced_files().is_empty(),
            "a filter with no external config must declare nothing"
        );
    }

    #[test]
    fn default_cluster_capabilities_are_empty() {
        let filter = MinimalFilter;
        assert!(!filter.selects_cluster(), "default selects_cluster should be false");
        assert!(
            filter.selected_clusters().is_empty(),
            "default selected_clusters should be empty"
        );
        assert!(
            filter.load_balancer_clusters().is_empty(),
            "default load_balancer_clusters should be empty"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    #[tokio::test]
    async fn default_body_hooks_return_continue() {
        let filter = MinimalFilter;
        let req = crate::test_utils::make_request(http::Method::POST, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        let mut body = Some(Bytes::from_static(b"chunk"));

        let request_action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
        assert!(
            matches!(request_action, FilterAction::Continue),
            "default on_request_body should return Continue"
        );

        let response_action = filter.on_response_body(&mut ctx, &mut body, true).await.unwrap();
        assert!(
            matches!(response_action, FilterAction::Continue),
            "default on_response_body should return Continue"
        );

        let selected_action = filter
            .on_selected_upstream_request_body(&mut ctx, &mut body)
            .await
            .unwrap();
        assert!(
            matches!(selected_action, SelectedUpstreamBodyOutcome::Continue),
            "default on_selected_upstream_request_body should return Continue"
        );
        assert_eq!(
            body.as_deref(),
            Some(b"chunk".as_slice()),
            "defaults must not touch the body"
        );
    }

    #[test]
    fn default_streaming_selection_is_disabled() {
        let filter = MinimalFilter;
        assert!(
            !filter.may_select_streaming_subrequest_response(),
            "filters must opt in to streaming selection"
        );
    }

    #[test]
    fn default_runs_request_head_is_false() {
        let filter = MinimalFilter;
        assert!(
            !filter.runs_request_head(),
            "filters must opt in to the request-head phase"
        );
    }

    #[tokio::test]
    async fn default_on_request_head_returns_continue() {
        let filter = MinimalFilter;
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);

        let action = filter.on_request_head(&mut ctx).await.unwrap();

        assert!(
            matches!(action, FilterAction::Continue),
            "default on_request_head should return Continue"
        );
    }

    /// Minimal filter for verifying trait defaults.
    struct MinimalFilter;

    #[async_trait]
    impl HttpFilter for MinimalFilter {
        fn name(&self) -> &'static str {
            "minimal"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }
}
