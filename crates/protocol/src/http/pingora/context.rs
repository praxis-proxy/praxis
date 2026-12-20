// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Per-request context that carries filter pipeline results through Pingora's request/response lifecycle hooks.

use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use bytes::Bytes;
use praxis_core::{
    connectivity::{Upstream, normalize_mapped_socket_addr},
    server::LifecycleHandle,
};
use praxis_filter::{BodyBuffer, BodyMode, FilterPipeline, Request, Response, TrustedHeaderMutation};
use tokio::sync::OwnedSemaphorePermit;
use tracing::Span;

#[cfg(feature = "pingora")]
use crate::http::upgrade::WebSocketOffer;

// -----------------------------------------------------------------------------
// PingoraRequestCtx
// -----------------------------------------------------------------------------

/// Source of a refused protocol switch, used for retry and endpoint health.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UpgradeFailure {
    /// The backend sent an invalid switching response.
    #[cfg(feature = "pingora")]
    Upstream,
    /// Local policy or a filter prevented an otherwise ordinary exchange.
    Local,
}

/// Per-request context carrying filter pipeline results through Pingora hooks.
///
/// ```
/// use std::sync::Arc;
///
/// use praxis_protocol::http::pingora::context::PingoraRequestCtx;
///
/// let mut ctx = PingoraRequestCtx::default();
/// ctx.cluster = Some(Arc::from("api-cluster"));
/// assert_eq!(ctx.cluster.as_deref(), Some("api-cluster"));
/// ```
#[expect(clippy::struct_excessive_bools, reason = "lifecycle flags")]
#[cfg_attr(
    not(feature = "pingora"),
    expect(
        clippy::partial_pub_fields,
        clippy::pub_underscore_fields,
        reason = "the context's field visibility and names are the Pingora handler's"
    )
)]
pub struct PingoraRequestCtx {
    /// Process lifecycle used by direct response writers during drain.
    pub lifecycle: Option<LifecycleHandle>,

    /// Listener that owns this request's pinned pipeline generation.
    #[cfg(feature = "pingora")]
    pub(crate) listener_name: ::metrics::SharedString,

    /// Valid client WebSocket handshake admitted by this request's pinned pipeline.
    #[cfg(feature = "pingora")]
    pub(crate) admitted_websocket: Option<Box<WebSocketOffer>>,

    /// Owning server controller; standalone default contexts leave actions disabled.
    pub overload: Option<Arc<praxis_core::overload::Signal>>,

    /// Connection permit from the per-listener semaphore.
    ///
    /// Held for the request's lifetime; released on drop,
    /// including error and timeout paths.
    pub _connection_permit: Option<OwnedSemaphorePermit>,

    /// Permit from the process-wide connection semaphore.
    ///
    /// Present only when `runtime.max_connections` is configured.
    pub _global_connection_permit: Option<OwnedSemaphorePermit>,

    /// Downstream client IP address.
    pub client_addr: Option<IpAddr>,

    /// Downstream client address and port.
    pub client_socket_addr: Option<SocketAddr>,

    /// Local address and port the downstream connection arrived on.
    pub local_socket_addr: Option<SocketAddr>,

    /// HTTP version of the downstream client request.
    ///
    /// Captured during `request_filter` so the response-phase Via
    /// header can reflect the protocol the client used.
    pub client_http_version: Option<http::Version>,

    /// Name of the cluster selected by a cluster-selecting filter.
    pub cluster: Option<Arc<str>>,

    /// Cached per-filter body-done indices. Swapped into each
    /// [`HttpFilterContext`] and written back after execution.
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    pub cached_body_done_indices: Vec<bool>,

    /// Cached branch-filter execution record. Same lifecycle as
    /// [`cached_body_done_indices`].
    ///
    /// [`cached_body_done_indices`]: Self::cached_body_done_indices
    pub cached_executed_branch_filters: Vec<bool>,

    /// Cached per-filter execution indices. Same lifecycle as
    /// [`cached_body_done_indices`].
    ///
    /// [`cached_body_done_indices`]: Self::cached_body_done_indices
    pub cached_executed_filter_indices: Vec<bool>,

    /// Whether the downstream connection uses TLS.
    ///
    /// Set during `request_filter`. Used by the forwarded headers
    /// filter to set `X-Forwarded-Proto` correctly for HTTP/1.1
    /// connections where the URI lacks a scheme.
    pub downstream_tls: bool,

    /// Verified downstream TLS peer identity.
    ///
    /// Set once from the SSL digest in `request_filter` before the first
    /// filter runs. Shared via [`Arc`] with each `HttpFilterContext` so it
    /// is available in both pre-read body phases and the main filter
    /// pipeline. `None` for non-mTLS or no-client-cert connections.
    pub peer_identity: Option<Arc<praxis_tls::TlsPeerIdentity>>,

    /// Whether the connection was upgraded via 101 Switching Protocols.
    ///
    /// Set during `response_filter` when the upstream returns 101.
    /// Body filter hooks skip processing when true, since post-upgrade
    /// bytes are raw protocol frames (e.g. `WebSocket`), not HTTP bodies.
    pub connection_upgraded: bool,

    /// Final upgrade refusal, independent of the first error recorded for metrics.
    pub(crate) upgrade_failure: Option<UpgradeFailure>,

    /// Type-safe request-scoped extension container. Swapped into each
    /// [`HttpFilterContext`] and written back after filter execution,
    /// following the same lifecycle as [`filter_metadata`].
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    /// [`filter_metadata`]: PingoraRequestCtx::filter_metadata
    pub extensions: praxis_filter::RequestExtensions,

    /// Durable per-request metadata that persists across all lifecycle
    /// phases. Swapped into each [`HttpFilterContext`] and written back
    /// after filter execution.
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    pub filter_metadata: praxis_filter::FilterMetadata,

    /// Ordered log of trusted header mutations from pre-read body
    /// processing. Swapped into each [`HttpFilterContext`] and written
    /// back after filter execution.
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    pub pre_read_mutations: Vec<TrustedHeaderMutation>,

    /// Structured per-request metadata keyed by namespace.
    /// Swapped into each [`HttpFilterContext`] and written back
    /// after filter execution.
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    pub structured_metadata: std::collections::HashMap<String, serde_json::Value>,

    /// Post-mutation request body length produced during `StreamBuffer`
    /// pre-read.
    ///
    /// Stored so `upstream_request_filter` can repair request framing
    /// before Pingora sends headers to the backend.
    pub mutated_request_body_len: Option<usize>,

    /// Pipeline pinned for this request's entire lifecycle.
    ///
    /// Set once during `request_filter` by cloning the [`Arc`] from the
    /// listener's [`ArcSwap`]. All subsequent hooks (request body, response,
    /// response body, logging) use this reference instead of re-loading
    /// from the [`ArcSwap`], ensuring that a hot configuration reload
    /// cannot change the pipeline mid-request.
    ///
    /// [`ArcSwap`]: arc_swap::ArcSwap
    pub pinned_pipeline: Option<Arc<FilterPipeline>>,

    /// Filter results from body pre-read. Carried into the next
    /// [`HttpFilterContext`] so that branch chains attached to the
    /// first `on_request` filter can evaluate body-derived results.
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    pub filter_results: std::collections::HashMap<&'static str, praxis_filter::FilterResultSet>,

    /// Typed per-filter state that persists across all lifecycle
    /// phases. Keyed by stable filter invocation ID, unique within
    /// the request's pinned [`FilterPipeline`]. Swapped into each
    /// [`HttpFilterContext`] and written back after filter execution,
    /// following the same pattern as [`filter_metadata`].
    ///
    /// [`FilterPipeline`]: praxis_filter::FilterPipeline
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    /// [`filter_metadata`]: Self::filter_metadata
    pub filter_state: std::collections::HashMap<usize, Box<dyn std::any::Any + Send + Sync>>,

    /// Cluster name snapshot retained for metrics emission in the
    /// `logging()` hook, after `cluster` has been consumed by filter
    /// context construction.
    pub metrics_cluster: Option<Arc<str>>,

    /// Pre-built [`SharedString`] for the metrics cluster label, set
    /// alongside `metrics_cluster`.
    ///
    /// [`SharedString`]: ::metrics::SharedString
    pub metrics_cluster_shared: Option<::metrics::SharedString>,

    /// Matched route path-match pattern for the `route` metric label.
    pub metrics_route: Option<::metrics::SharedString>,

    /// First proxy error cause seen for this request, for the
    /// `praxis_errors_total` `type` label.
    ///
    /// Stamped first-cause-wins: one failing request can traverse several
    /// classification sites across a retry fan-out, so the counter is
    /// incremented once from the logging hook rather than at each site.
    pub(crate) error_type: Option<&'static str>,

    /// RAII guard that decrements `praxis_http_active_requests` on drop.
    pub(crate) _active_request: Option<crate::http::pingora::metrics::ActiveRequestGuard>,

    /// Claim on descriptors this request may still open, settled once its
    /// upstream connects and released on drop.
    pub(crate) fd_admission: Option<praxis_core::fd::Admission<'static>>,

    /// When the current upstream connect attempt started.
    pub upstream_connect_start: Option<Instant>,

    /// Pre-read body chunks (`StreamBuffer` mode). When `StreamBuffer` is
    /// active, the body is read during `request_filter` (before upstream
    /// selection) so that body-based routing can influence `upstream_peer`.
    /// The `request_body_filter` hook then forwards these stored chunks
    /// instead of reading from the session.
    pub pre_read_body: Option<VecDeque<Bytes>>,

    /// Retained copy of the mutated pre-read body for retry replay.
    ///
    /// The first attempt drains `pre_read_body` as it forwards the mutated
    /// body. A retry replays from Pingora's fixed retry buffer, which holds the
    /// ORIGINAL (pre-mutation) bytes, while `apply_mutated_content_length`
    /// re-stamps the mutated length. This retained copy re-seeds `pre_read_body`
    /// on each retry so the replayed body matches the stamped Content-Length,
    /// closing a request-smuggling mismatch. Set only when a body writer ran.
    pub retained_pre_read_body: Option<VecDeque<Bytes>>,

    /// Adapted request body captured by the selected-upstream phase (#1139).
    ///
    /// When a selected-upstream body writer ran, the phase output is frozen
    /// here as the exchange-local body Pingora forwards to the selected
    /// upstream. Drained by `request_body_filter` in preference to
    /// `pre_read_body`; kept separate from the canonical pre-read body so the
    /// canonical bytes are never forwarded once adaptation ran (#1138).
    ///
    /// Uses `VecDeque` so draining from the front is O(1).
    pub adapted_request_body: Option<VecDeque<Bytes>>,

    /// Retained copy of the adapted body for retry replay (#1139).
    ///
    /// `Some(_)` is the durable marker that adaptation ran for this request; it
    /// persists for the request's lifetime (unlike `adapted_request_body`,
    /// which drains to `None`). `reseed_retry_body` restores
    /// `adapted_request_body` from this copy on each retry so replays match the
    /// stamped `Content-Length`.
    pub retained_adapted_request_body: Option<VecDeque<Bytes>>,

    /// Authoritative length of the adapted body sent to the selected upstream
    /// (#1139). Takes precedence over `mutated_request_body_len` in
    /// `apply_mutated_content_length` and the retry-body replay guard.
    pub adapted_request_body_len: Option<usize>,

    /// Buffer for request body accumulation in [`StreamBuffer`] mode.
    ///
    /// [`StreamBuffer`]: praxis_filter::BodyMode::StreamBuffer
    pub request_body_buffer: Option<BodyBuffer>,

    /// Accumulated request body bytes seen so far.
    pub request_body_bytes: u64,

    /// The next body callback carries Pingora's already-read retry prefix.
    pub(crate) request_replay_prefix_pending: bool,

    /// A main-path streaming writer may have changed bytes without retaining
    /// an authoritative representation for another Pingora attempt.
    pub(crate) streaming_request_writer_ran: bool,

    /// Per-request body delivery mode for the request direction.
    /// Seeded from static pipeline capabilities, then potentially
    /// upgraded by filters during `on_request`.
    pub request_body_mode: BodyMode,

    /// Whether the request body has been released (`StreamBuffer` mode).
    /// Once true, remaining chunks bypass buffering and stream through.
    pub request_body_released: bool,

    /// Whether the method permits automatic replay (GET, HEAD, OPTIONS, QUERY).
    pub request_is_idempotent: bool,

    /// Snapshot of the original request for body/response body phases.
    pub request_snapshot: Option<Request>,

    /// Root tracing span for this request's lifecycle.
    ///
    /// Created during `request_filter` with OpenTelemetry HTTP semantic
    /// convention attributes. Response-phase attributes
    /// (`http.response.status_code`, `http.route`, `error.type`,
    /// `upstream.address`, `upstream.cluster`) are recorded in the
    /// `logging` hook before the span is dropped.
    pub request_span: Span,

    /// HTTP client span for the current upstream request attempt.
    ///
    /// Created when Pingora selects a peer, before it dials. Its context is
    /// injected into the final upstream request headers after connection, and
    /// the next attempt replaces it rather than reusing a stale span ID.
    pub upstream_client_span: Span,

    /// Child span covering upstream request/response exchange.
    ///
    /// Created below the per-attempt client span when Pingora selects a peer.
    /// Response-phase attributes (`http.response.status_code`,
    /// `http.response.body.size`) are recorded in the `logging` hook before
    /// the span is dropped.
    pub upstream_exchange_span: Span,

    /// When this request was received.
    pub request_start: Instant,

    /// Buffer for response body accumulation in [`StreamBuffer`] mode.
    ///
    /// [`StreamBuffer`]: praxis_filter::BodyMode::StreamBuffer
    pub response_body_buffer: Option<BodyBuffer>,

    /// Accumulated response body bytes seen so far.
    pub response_body_bytes: u64,

    /// Per-request body delivery mode for the response direction.
    /// Seeded from static pipeline capabilities, then potentially
    /// upgraded by filters during `on_response`.
    pub response_body_mode: BodyMode,

    /// Whether the response body has been released (`StreamBuffer` mode).
    pub response_body_released: bool,

    /// Snapshot of response headers after response-phase filters.
    ///
    /// Used to evaluate `response_conditions` consistently during
    /// response-body hooks, where Pingora no longer exposes mutable
    /// response headers.
    pub response_header_snapshot: Option<Response>,

    /// Upstream response status code, captured during `response_filter`
    /// for passive health recording in the `logging` hook.
    pub upstream_response_status: Option<u16>,

    /// Endpoint that supplied the retained status, even after retry reselection.
    pub(in crate::http) response_endpoint_index: Option<usize>,

    /// How the gRPC call ended, including expiry before status delivery.
    ///
    /// Captured from the response trailers, or from the response header
    /// block of a Trailers-Only response. Held here rather than in the
    /// filter context because trailers arrive after the response-header
    /// phase, and the access log runs later still.
    pub grpc_completion: Option<praxis_core::grpc::GrpcCompletion>,

    /// Whether the response phase has been executed. Used to ensure
    /// cleanup (e.g. least-connections counter release) in the
    /// `logging()` hook when errors bypass `response_filter`.
    pub response_phase_done: bool,

    /// Rejection raised during request-body or response processing, carried
    /// across the Pingora error boundary so `fail_to_proxy` can deliver its full
    /// configured headers and body instead of a bare status envelope.
    pub pending_rejection: Option<praxis_filter::Rejection>,

    /// A local response needs transport cleanup after completion is recorded.
    #[cfg(feature = "pingora")]
    pub(crate) rejection_cleanup_pending: bool,

    /// The upstream's final response head also ended its stream, so Pingora
    /// will deliver no body task. Set per head and consumed by
    /// `response_filter`, so it never outlives the attempt that produced it.
    #[cfg(feature = "pingora")]
    pub(crate) upstream_head_ended_stream: bool,

    /// Whether the response was delivered to completion: a bodyless
    /// response finished its response phase, or the response body
    /// reached end-of-stream. When still `false` in the `logging()`
    /// hook, the request ended early (rejection, upstream failure, or
    /// aborted stream) and a fallback access record is emitted.
    pub response_delivery_complete: bool,

    /// Number of upstream connection retries attempted.
    pub retries: u32,

    /// Attempts started after the first, whatever retried them: the policy,
    /// a stale pooled connection, or Pingora. Address fallbacks don't count.
    #[cfg(feature = "pingora")]
    pub(in crate::http) retried_attempts: u32,

    /// Index of the selected endpoint in the cluster's
    /// endpoint list. Set during load balancing; used
    /// for passive health recording in the logging hook.
    pub selected_endpoint_index: Option<usize>,

    /// Endpoints already attempted (for alternate-host retry).
    pub attempted_endpoints: Vec<Arc<str>>,

    /// Snapshot of the resolved retry policy for this request.
    pub retry_policy: Option<Arc<praxis_core::config::RetryPolicy>>,

    /// Optional route-level retry policy override (merged by the load balancer).
    pub route_retry_policy: Option<Arc<praxis_core::config::RetryPolicy>>,

    /// Per-route hedge policy copied from the filter context.
    pub hedge_policy: Option<Arc<praxis_core::config::HedgePolicy>>,

    /// This request's claim on the cluster's in-flight count, carrying the
    /// cluster's retry budget with it.
    ///
    /// Shared with the filter contexts the phases run on rather than copied,
    /// so a cancelled phase cannot strand the slot or release it twice.
    pub cluster_admission: Option<Arc<praxis_core::retry::AdmissionLease>>,

    /// The selected endpoint reservation, owned across filter phases.
    pub endpoint_lease: Option<Arc<praxis_filter::EndpointLease>>,

    /// Reselector for alternate-host selection on retry.
    pub endpoint_reselector: Option<Arc<praxis_filter::EndpointReselector>>,

    /// Pending backoff delay to apply before the next `upstream_peer` call.
    pub pending_backoff: Option<std::time::Duration>,

    /// Endpoint whose transport failure led to a retry that has yet to dispatch.
    pub(in crate::http) retry_failure_endpoint: Option<usize>,

    /// SNI the failed attempt presented, kept when a retry clears
    /// `upstream_for_retry` to reselect so the next attempt presents the
    /// same name instead of deriving one from the new endpoint.
    pub prior_attempt_sni: Option<Arc<str>>,

    /// Whether the next upstream attempt should re-select (alternate host).
    pub reselect_on_retry: bool,

    /// Rewritten URI path for the upstream request.
    ///
    /// Set by the `path_rewrite` filter via [`HttpFilterContext`] and
    /// applied in `upstream_request_filter`.
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    pub rewritten_path: Option<String>,

    /// Upstream endpoint selected by the load balancer filter.
    pub upstream: Option<Upstream>,

    /// Saved upstream for retry (cloned before first use).
    pub upstream_for_retry: Option<Upstream>,

    /// The checked addresses of the upstream being dialed and where this
    /// request is in them, so a refused address falls back to the next one
    /// without resolving the name again. Built on the first dial of an
    /// upstream (or with the destination, for a forward request) and
    /// replaced when a retry reselects another endpoint.
    pub dial_plan: Option<praxis_core::connectivity::dial::DialPlan>,

    /// Whether the current dial finished its TCP connect, so a connect error
    /// from its TLS handshake does not fall back to the next address.
    /// Replaced on every dial.
    #[cfg(feature = "pingora")]
    pub(in crate::http) tcp_connect_probe: Option<crate::http::pingora::handler::retry::TcpConnectProbe>,

    /// Whether the upstream was contacted (a peer was resolved for at least
    /// one attempt) during this request. Unlike `upstream_for_retry`, which a
    /// retry decision clears to force reselection, this stays set once the
    /// upstream has been reached, so response-phase health accounting (passive
    /// health, circuit breaker) can tell a genuine connect/read failure from a
    /// request that never reached the cluster. Reset per request.
    pub upstream_contacted: bool,

    /// Whether `upstream` is a client-chosen forward-proxy destination rather
    /// than an endpoint from configuration. Metrics then label it with a
    /// fixed endpoint, so each destination a client names does not add a
    /// series that is never removed.
    pub(crate) upstream_is_forward_destination: bool,

    /// The local deadline ended the request before an upstream failure.
    pub(in crate::http) local_deadline_expired: bool,

    /// Set in the logging phase when the client went away before the
    /// upstream answered, so the cleanup response pass does not report the
    /// upstream as reached and a circuit breaker releases instead of
    /// recording a failure.
    pub ended_by_client: bool,
}

/// Build an [`HttpFilterContext`] from a `PingoraRequestCtx`.
///
/// Macro (not a function) so Rust's disjoint field borrowing
/// works: `filter_context_for` borrows `self.request_snapshot`
/// immutably while `cluster`, `upstream`, and `rewritten_path`
/// are taken mutably. A function call with `&mut self` would
/// collapse these into a single mutable borrow.
///
/// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
macro_rules! filter_context {
    ($ctx:expr, $pipeline:expr, $request:expr, $response_header:expr) => {{
        praxis_filter::HttpFilterContext {
            buffered_request_body: $ctx
                .pre_read_body
                .as_ref()
                .map(|chunks| chunks.front().cloned().unwrap_or_default()),
            body_done_indices: std::mem::take(&mut $ctx.cached_body_done_indices),
            branch_iterations: std::collections::HashMap::new(),
            client_addr: $ctx.client_addr,
            client_socket_addr: $ctx.client_socket_addr,
            local_socket_addr: $ctx.local_socket_addr,
            cluster: $ctx.cluster.take(),
            current_filter_id: None,
            downstream_tls: $ctx.downstream_tls,
            metrics_route: $ctx.metrics_route.clone(),
            peer_identity: $ctx.peer_identity.clone(),
            extensions: std::mem::take(&mut $ctx.extensions),
            executed_branch_filters: std::mem::take(&mut $ctx.cached_executed_branch_filters),
            executed_filter_indices: std::mem::take(&mut $ctx.cached_executed_filter_indices),
            extra_request_headers: Vec::new(),
            request_headers_to_remove: Vec::new(),
            request_headers_to_set: Vec::new(),
            request_header_mutations: Vec::new(),
            filter_metadata: std::mem::take(&mut $ctx.filter_metadata),
            // Seeded per pre-read pass by `pre_read_body`; empty otherwise.
            prior_pre_read_mutations: Vec::new(),
            grpc_completion: $ctx.grpc_completion.clone(),
            pre_read_mutations: std::mem::take(&mut $ctx.pre_read_mutations),
            structured_metadata: std::mem::take(&mut $ctx.structured_metadata),
            filter_results: std::mem::take(&mut $ctx.filter_results),
            filter_state: std::mem::take(&mut $ctx.filter_state),
            health_registry: $pipeline.health_registry(),
            id_generator: $pipeline.id_generator(),
            kv_stores: $pipeline.kv_stores(),
            session_stores: $pipeline.session_stores(),
            subrequest_client: $pipeline.subrequest_client(),
            job_handle: $pipeline.job_handle(),
            subrequest_response_mode: praxis_filter::SubRequestResponseMode::Buffered,
            request: $request,
            request_body_bytes: $ctx.request_body_bytes,
            request_body_mode: $ctx.request_body_mode,
            request_start: $ctx.request_start,
            response_body_bytes: $ctx.response_body_bytes,
            response_delivery_complete: Some($ctx.response_delivery_complete),
            response_body_mode: $ctx.response_body_mode,
            response_header: $response_header,
            response_headers_modified: false,
            upstream_reached: $ctx.upstream_contacted && !$ctx.ended_by_client && !$ctx.local_deadline_expired,
            rewritten_path: $ctx.rewritten_path.take(),
            selected_endpoint_index: $ctx.selected_endpoint_index,
            attempted_endpoints: std::mem::take(&mut $ctx.attempted_endpoints),
            retry_policy: $ctx.retry_policy.clone(),
            route_retry_policy: $ctx.route_retry_policy.clone(),
            hedge_policy: $ctx.hedge_policy.clone(),
            cluster_admission: $ctx.cluster_admission.clone(),
            endpoint_lease: $ctx.endpoint_lease.take(),
            endpoint_reselector: $ctx.endpoint_reselector.clone(),
            pinned_endpoint_address: None,
            time_source: $pipeline.time_source(),
            upstream: $ctx.upstream.take().or_else(|| $ctx.upstream_for_retry.clone()),
        }
    }};
}

impl PingoraRequestCtx {
    /// A new attempt supersedes the transport failure that prompted it.
    pub(in crate::http) fn spend_pending_retry(&mut self) {
        self.pending_backoff = None;
        self.retry_failure_endpoint = None;
    }

    /// Return an admission if the next attempt has yet to dispatch.
    pub(in crate::http) fn refund_pending_retry(&mut self) {
        if let Some(lease) = self.pending_backoff.take().and(self.cluster_admission.as_ref()) {
            lease.state().refund_retry();
        }
    }

    /// Replace an undelivered status while keeping incomplete calls without a status.
    pub(in crate::http) fn record_local_expiry(&mut self) {
        self.local_deadline_expired = true;
        self.refund_pending_retry();
        if matches!(self.extensions.get::<praxis_core::grpc::GrpcDeadline>(), Some(end) if end.is_expired()) {
            self.response_delivery_complete = false;
            if self.grpc_completion.is_some() {
                let mut trailers = http::HeaderMap::new();
                let code = praxis_core::grpc::GrpcStatusCode::DeadlineExceeded;
                trailers.insert("grpc-status", code.as_header_value());
                self.grpc_completion = praxis_core::grpc::GrpcCompletion::from_headers(&trailers);
            }
        }
    }

    /// Record the downstream connection's client and local addresses.
    ///
    /// IPv4-mapped IPv6 addresses are normalized to IPv4, and `client_addr`
    /// takes the client's IP, so it always matches `client_socket_addr`.
    pub fn record_downstream_addrs(&mut self, client: Option<SocketAddr>, local: Option<SocketAddr>) {
        self.client_socket_addr = client.map(normalize_mapped_socket_addr);
        self.client_addr = self.client_socket_addr.map(|addr| addr.ip());
        self.local_socket_addr = local.map(normalize_mapped_socket_addr);
    }

    /// Build an [`HttpFilterContext`] using an external request reference.
    ///
    /// Takes `cluster` and `upstream` from `self` (leaving `None`
    /// behind) so that filters can reassign them. The caller must
    /// write those fields back after filter execution.
    ///
    /// ```
    /// use praxis_filter::{FilterPipeline, FilterRegistry, Request};
    /// use praxis_protocol::http::pingora::context::PingoraRequestCtx;
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
    /// let request = Request {
    ///     method: http::Method::GET,
    ///     uri: http::Uri::from_static("/"),
    ///     headers: http::HeaderMap::new(),
    /// };
    /// let mut ctx = PingoraRequestCtx::default();
    /// let filter_ctx = ctx.build_filter_context(&pipeline, &request, None);
    /// assert!(filter_ctx.cluster.is_none());
    /// ```
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    pub fn build_filter_context<'a>(
        &mut self,
        pipeline: &'a FilterPipeline,
        request: &'a Request,
        response_header: Option<&'a mut Response>,
    ) -> praxis_filter::HttpFilterContext<'a> {
        filter_context!(self, pipeline, request, response_header)
    }

    /// Build an [`HttpFilterContext`] from the stored [`request_snapshot`].
    ///
    /// Returns `None` when `request_snapshot` is not set.
    ///
    /// ```
    /// use praxis_filter::{FilterPipeline, FilterRegistry, Request};
    /// use praxis_protocol::http::pingora::context::PingoraRequestCtx;
    ///
    /// let registry = FilterRegistry::with_builtins();
    /// let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
    /// let mut ctx = PingoraRequestCtx::default();
    /// ctx.request_snapshot = Some(Request {
    ///     method: http::Method::GET,
    ///     uri: http::Uri::from_static("/"),
    ///     headers: http::HeaderMap::new(),
    /// });
    /// let filter_ctx = ctx.filter_context_for(&pipeline, None);
    /// assert!(filter_ctx.is_some());
    /// ```
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    /// [`request_snapshot`]: PingoraRequestCtx::request_snapshot
    pub fn filter_context_for<'a>(
        &'a mut self,
        pipeline: &'a FilterPipeline,
        response_header: Option<&'a mut Response>,
    ) -> Option<praxis_filter::HttpFilterContext<'a>> {
        let request = self.request_snapshot.as_ref()?;
        Some(filter_context!(self, pipeline, request, response_header))
    }

    /// Build an [`HttpFilterContext`] plus the saved response header for body conditions.
    ///
    /// Response body hooks do not receive mutable headers, but their
    /// `response_conditions` still need the response status and headers
    /// captured during the response phase.
    ///
    /// [`HttpFilterContext`]: praxis_filter::HttpFilterContext
    pub fn response_body_context_for<'a>(
        &'a mut self,
        pipeline: &'a FilterPipeline,
    ) -> Option<(praxis_filter::HttpFilterContext<'a>, Option<&'a Response>)> {
        let request = self.request_snapshot.as_ref()?;
        let response_header = self.response_header_snapshot.as_ref();
        Some((filter_context!(self, pipeline, request, None), response_header))
    }

    /// Restore request state on return or cancellation of a filter hook.
    pub(crate) fn lend_filter_context<'a>(
        &'a mut self,
        pipeline: &'a FilterPipeline,
        response_header: Option<&'a mut Response>,
    ) -> Option<FilterContextLoan<'a>> {
        let request = self.request_snapshot.as_ref()?;
        let context = filter_context!(self, pipeline, request, response_header);
        Some(FilterContextLoan {
            context,
            pipeline,
            response_header: self.response_header_snapshot.as_ref(),
            home: LoanHome {
                attempted_endpoints: &mut self.attempted_endpoints,
                body_done_indices: &mut self.cached_body_done_indices,
                cluster: &mut self.cluster,
                endpoint_lease: &mut self.endpoint_lease,
                executed_branch_filters: &mut self.cached_executed_branch_filters,
                executed_filter_indices: &mut self.cached_executed_filter_indices,
                extensions: &mut self.extensions,
                filter_metadata: &mut self.filter_metadata,
                filter_results: &mut self.filter_results,
                filter_state: &mut self.filter_state,
                pre_read_mutations: &mut self.pre_read_mutations,
                request_body_bytes: &mut self.request_body_bytes,
                response_body_bytes: &mut self.response_body_bytes,
                rewritten_path: &mut self.rewritten_path,
                structured_metadata: &mut self.structured_metadata,
                upstream: &mut self.upstream,
            },
        })
    }

    /// Pin the current pipeline for this request's entire lifecycle.
    ///
    /// Clones the [`Arc`] from the [`ArcSwap`] and stores it in
    /// [`pinned_pipeline`]. All subsequent hooks should call
    /// [`pipeline`] instead of re-loading from the [`ArcSwap`].
    ///
    /// Called by `early_request_filter` before compression negotiation;
    /// repeated calls in later hooks reuse the same generation.
    ///
    /// [`ArcSwap`]: arc_swap::ArcSwap
    /// [`pinned_pipeline`]: Self::pinned_pipeline
    /// [`pipeline`]: Self::pipeline
    pub fn pin_pipeline(&mut self, swap: &arc_swap::ArcSwap<FilterPipeline>) -> Arc<FilterPipeline> {
        if let Some(existing) = &self.pinned_pipeline {
            return Arc::clone(existing);
        }
        let pipeline = swap.load_full();
        // Extension preparation is once per request, when the pipeline is
        // pinned — not per filter context (body chunks build one each).
        pipeline.prepare_extensions(&mut self.extensions);
        self.pinned_pipeline = Some(Arc::clone(&pipeline));
        pipeline
    }

    /// Record the first proxy error cause seen for this request.
    ///
    /// Later causes are ignored: a single failing request can pass through
    /// several classification sites (connect failure, retry, final proxy
    /// error), and the counter must reflect the root cause once.
    pub(crate) fn stamp_error_type(&mut self, error_type: &'static str) {
        self.error_type.get_or_insert(error_type);
    }

    /// Return the pinned pipeline, falling back to a fresh
    /// [`ArcSwap`] load when no pipeline was pinned.
    ///
    /// The fallback covers early-failure paths where a lifecycle
    /// hook runs before `request_filter` (e.g. after
    /// `early_request_filter` rejection triggers `logging`).
    ///
    /// [`ArcSwap`]: arc_swap::ArcSwap
    pub fn pipeline(&self, swap: &arc_swap::ArcSwap<FilterPipeline>) -> Arc<FilterPipeline> {
        self.pinned_pipeline
            .as_ref()
            .map_or_else(|| swap.load_full(), Arc::clone)
    }
}

/// Borrows fields separately so the snapshot stays available while the hook runs.
pub(crate) struct FilterContextLoan<'a> {
    /// Context for the current hook.
    pub(crate) context: praxis_filter::HttpFilterContext<'a>,
    /// Response head saved during the response phase, for `response_conditions`.
    pub(crate) response_header: Option<&'a Response>,
    /// Pipeline to consult if the response hook is cancelled.
    pipeline: &'a FilterPipeline,
    /// Where each lent field returns on drop.
    home: LoanHome<'a>,
}

impl Drop for FilterContextLoan<'_> {
    fn drop(&mut self) {
        if let Some(head) = self.context.response_header.take()
            && matches!(self.context.extensions.get::<praxis_core::grpc::GrpcDeadline>(), Some(end) if end.is_expired())
        {
            praxis_filter::CircuitBreakerFilter::settle_cancelled(self.pipeline, &mut self.context, head);
        }
        self.home.restore(&mut self.context);
    }
}

/// The [`PingoraRequestCtx`] fields `filter_context!` takes, borrowed apart.
struct LoanHome<'a> {
    /// Home of [`PingoraRequestCtx::attempted_endpoints`].
    attempted_endpoints: &'a mut Vec<Arc<str>>,
    /// Home of [`PingoraRequestCtx::cached_body_done_indices`].
    body_done_indices: &'a mut Vec<bool>,
    /// Home of [`PingoraRequestCtx::cluster`].
    cluster: &'a mut Option<Arc<str>>,
    /// Home of [`PingoraRequestCtx::endpoint_lease`].
    endpoint_lease: &'a mut Option<Arc<praxis_filter::EndpointLease>>,
    /// Home of [`PingoraRequestCtx::cached_executed_branch_filters`].
    executed_branch_filters: &'a mut Vec<bool>,
    /// Home of [`PingoraRequestCtx::cached_executed_filter_indices`].
    executed_filter_indices: &'a mut Vec<bool>,
    /// Home of [`PingoraRequestCtx::extensions`].
    extensions: &'a mut praxis_filter::RequestExtensions,
    /// Home of [`PingoraRequestCtx::filter_metadata`].
    filter_metadata: &'a mut praxis_filter::FilterMetadata,
    /// Home of [`PingoraRequestCtx::filter_results`].
    filter_results: &'a mut std::collections::HashMap<&'static str, praxis_filter::FilterResultSet>,
    /// Home of [`PingoraRequestCtx::filter_state`].
    filter_state: &'a mut std::collections::HashMap<usize, Box<dyn std::any::Any + Send + Sync>>,
    /// Home of [`PingoraRequestCtx::pre_read_mutations`].
    pre_read_mutations: &'a mut Vec<TrustedHeaderMutation>,
    /// Home of [`PingoraRequestCtx::request_body_bytes`].
    request_body_bytes: &'a mut u64,
    /// Home of [`PingoraRequestCtx::response_body_bytes`].
    response_body_bytes: &'a mut u64,
    /// Home of [`PingoraRequestCtx::rewritten_path`].
    rewritten_path: &'a mut Option<String>,
    /// Home of [`PingoraRequestCtx::structured_metadata`].
    structured_metadata: &'a mut std::collections::HashMap<String, serde_json::Value>,
    /// Home of [`PingoraRequestCtx::upstream`].
    upstream: &'a mut Option<Upstream>,
}

impl LoanHome<'_> {
    /// Move every lent field from `context` back to its home.
    fn restore(&mut self, context: &mut praxis_filter::HttpFilterContext<'_>) {
        *self.attempted_endpoints = std::mem::take(&mut context.attempted_endpoints);
        *self.body_done_indices = std::mem::take(&mut context.body_done_indices);
        *self.cluster = context.cluster.take();
        *self.endpoint_lease = context.endpoint_lease.take();
        *self.executed_branch_filters = std::mem::take(&mut context.executed_branch_filters);
        *self.executed_filter_indices = std::mem::take(&mut context.executed_filter_indices);
        *self.extensions = std::mem::take(&mut context.extensions);
        *self.filter_metadata = std::mem::take(&mut context.filter_metadata);
        *self.filter_results = std::mem::take(&mut context.filter_results);
        *self.filter_state = std::mem::take(&mut context.filter_state);
        *self.pre_read_mutations = std::mem::take(&mut context.pre_read_mutations);
        *self.request_body_bytes = context.request_body_bytes;
        *self.response_body_bytes = context.response_body_bytes;
        *self.rewritten_path = context.rewritten_path.take();
        *self.structured_metadata = std::mem::take(&mut context.structured_metadata);
        *self.upstream = context.upstream.take();
    }
}

impl Default for PingoraRequestCtx {
    #[expect(
        clippy::too_many_lines,
        reason = "context construction enumerates all lifecycle fields explicitly"
    )]
    fn default() -> Self {
        Self {
            #[cfg(feature = "pingora")]
            admitted_websocket: None,
            #[cfg(feature = "pingora")]
            listener_name: ::metrics::SharedString::const_str("unknown"),
            overload: None,
            _connection_permit: None,
            _global_connection_permit: None,
            cached_body_done_indices: Vec::new(),
            cached_executed_branch_filters: Vec::new(),
            cached_executed_filter_indices: Vec::new(),
            client_addr: None,
            client_socket_addr: None,
            local_socket_addr: None,
            lifecycle: None,
            client_http_version: None,
            cluster: None,
            connection_upgraded: false,
            upgrade_failure: None,
            downstream_tls: false,
            peer_identity: None,
            extensions: praxis_filter::RequestExtensions::new(),
            filter_metadata: praxis_filter::FilterMetadata::default(),
            pre_read_mutations: Vec::new(),
            structured_metadata: std::collections::HashMap::new(),
            mutated_request_body_len: None,
            pinned_pipeline: None,
            filter_results: std::collections::HashMap::new(),
            filter_state: std::collections::HashMap::new(),
            metrics_cluster: None,
            metrics_cluster_shared: None,
            metrics_route: None,
            error_type: None,
            _active_request: None,
            fd_admission: None,
            upstream_connect_start: None,
            pre_read_body: None,
            retained_pre_read_body: None,
            adapted_request_body: None,
            retained_adapted_request_body: None,
            adapted_request_body_len: None,
            request_body_buffer: None,
            request_body_bytes: 0,
            request_replay_prefix_pending: false,
            streaming_request_writer_ran: false,
            request_body_mode: BodyMode::Stream,
            request_body_released: false,
            request_is_idempotent: false,
            request_snapshot: None,
            request_span: Span::none(),
            upstream_client_span: Span::none(),
            request_start: Instant::now(),
            upstream_exchange_span: Span::none(),
            response_body_buffer: None,
            response_body_bytes: 0,
            response_body_mode: BodyMode::Stream,
            response_body_released: false,
            response_header_snapshot: None,
            upstream_response_status: None,
            response_endpoint_index: None,
            grpc_completion: None,
            response_phase_done: false,
            response_delivery_complete: false,
            pending_rejection: None,
            #[cfg(feature = "pingora")]
            rejection_cleanup_pending: false,
            #[cfg(feature = "pingora")]
            upstream_head_ended_stream: false,
            retries: 0,
            #[cfg(feature = "pingora")]
            retried_attempts: 0,
            rewritten_path: None,
            selected_endpoint_index: None,
            attempted_endpoints: Vec::new(),
            retry_policy: None,
            route_retry_policy: None,
            hedge_policy: None,
            cluster_admission: None,
            endpoint_lease: None,
            endpoint_reselector: None,
            pending_backoff: None,
            retry_failure_endpoint: None,
            prior_attempt_sni: None,
            reselect_on_retry: false,
            upstream: None,
            upstream_for_retry: None,
            dial_plan: None,
            #[cfg(feature = "pingora")]
            tcp_connect_probe: None,
            upstream_contacted: false,
            upstream_is_forward_destination: false,
            local_deadline_expired: false,
            ended_by_client: false,
        }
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
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests {
    use std::net::Ipv4Addr;

    use http::{HeaderMap, Method, Uri};
    use praxis_filter::FilterRegistry;

    use super::*;

    #[test]
    fn local_expiry_replaces_only_a_captured_grpc_completion() {
        use praxis_core::grpc::{GrpcCompletion, GrpcDeadline, GrpcStatusCode};

        let mut ctx = default_ctx();
        ctx.extensions.insert(GrpcDeadline::new(Instant::now(), false, false));
        ctx.record_local_expiry();
        assert!(
            ctx.grpc_completion.is_none(),
            "an incomplete call has no captured status"
        );

        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        trailers.insert("grpc-message", "upstream".parse().unwrap());
        trailers.insert("grpc-status-details-bin", "YQ==".parse().unwrap());
        ctx.grpc_completion = GrpcCompletion::from_headers(&trailers);
        ctx.response_delivery_complete = true;
        ctx.record_local_expiry();
        assert!(!ctx.response_delivery_complete);
        let completion = ctx.grpc_completion.unwrap();
        assert_eq!(completion.code(), Some(GrpcStatusCode::DeadlineExceeded));
        assert_eq!(completion.raw_code(), 4);
        assert!(completion.message().is_none());
        assert!(completion.status_details_bin().is_none());
    }

    #[test]
    fn default_state_has_no_client_addr() {
        let ctx = default_ctx();
        assert!(ctx.client_addr.is_none(), "default client_addr should be None");
    }

    #[test]
    fn recorded_downstream_addrs_are_normalized_and_agree() {
        let mut ctx = default_ctx();
        ctx.record_downstream_addrs(
            Some("[::ffff:192.0.2.7]:50123".parse().unwrap()),
            Some("[::ffff:127.0.0.1]:8080".parse().unwrap()),
        );
        assert_eq!(
            ctx.client_socket_addr,
            Some("192.0.2.7:50123".parse().unwrap()),
            "the mapped client keeps its port"
        );
        assert_eq!(
            ctx.client_addr,
            Some("192.0.2.7".parse().unwrap()),
            "IP matches the socket"
        );
        assert_eq!(
            ctx.local_socket_addr,
            Some("127.0.0.1:8080".parse().unwrap()),
            "the mapped local address is IPv4"
        );
    }

    #[test]
    fn default_state_has_no_cluster() {
        let ctx = default_ctx();
        assert!(ctx.cluster.is_none(), "default cluster should be None");
    }

    #[test]
    fn default_state_has_zero_retries() {
        let ctx = default_ctx();
        assert_eq!(ctx.retries, 0, "default retries should be zero");
    }

    #[test]
    fn default_state_flags_are_false() {
        let ctx = default_ctx();
        assert!(
            !ctx.request_body_released,
            "default request_body_released should be false"
        );
        assert!(
            !ctx.response_body_released,
            "default response_body_released should be false"
        );
        assert!(
            !ctx.request_is_idempotent,
            "default request_is_idempotent should be false"
        );
        assert!(!ctx.response_phase_done, "default response_phase_done should be false");
    }

    #[test]
    fn default_state_buffers_are_none() {
        let ctx = default_ctx();
        assert!(
            ctx.request_body_buffer.is_none(),
            "default request_body_buffer should be None"
        );
        assert!(
            ctx.response_body_buffer.is_none(),
            "default response_body_buffer should be None"
        );
        assert!(ctx.pre_read_body.is_none(), "default pre_read_body should be None");
    }

    #[test]
    fn default_state_request_span_is_disabled() {
        let ctx = default_ctx();
        assert!(
            ctx.request_span.is_disabled(),
            "default request_span should be a disabled (none) span"
        );
    }

    #[test]
    fn default_state_upstream_exchange_span_is_disabled() {
        let ctx = default_ctx();
        assert!(
            ctx.upstream_exchange_span.is_disabled(),
            "default upstream_exchange_span should be a disabled (none) span"
        );
    }

    #[test]
    fn default_state_snapshots_are_none() {
        let ctx = default_ctx();
        assert!(
            ctx.request_snapshot.is_none(),
            "default request_snapshot should be None"
        );
        assert!(ctx.upstream.is_none(), "default upstream should be None");
        assert!(
            ctx.upstream_for_retry.is_none(),
            "default upstream_for_retry should be None"
        );
    }

    #[test]
    fn set_client_addr() {
        let mut ctx = default_ctx();
        let addr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));
        ctx.client_addr = Some(addr);
        assert_eq!(
            ctx.client_addr.unwrap(),
            addr,
            "client_addr should match assigned value"
        );
    }

    #[test]
    fn set_cluster() {
        let mut ctx = default_ctx();
        ctx.cluster = Some(Arc::from("api-cluster"));
        assert_eq!(
            ctx.cluster.as_deref(),
            Some("api-cluster"),
            "cluster should match assigned value"
        );
    }

    #[test]
    fn set_upstream() {
        let mut ctx = default_ctx();
        let upstream = Upstream {
            address: Arc::from("10.0.0.1:80"),
            authority: None,
            base_path: None,
            tls: None,
            connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        };
        ctx.upstream = Some(upstream.clone());
        assert_eq!(
            &*ctx.upstream.as_ref().unwrap().address,
            "10.0.0.1:80",
            "upstream address should match assigned value"
        );
    }

    #[test]
    fn increment_retries() {
        let mut ctx = default_ctx();
        ctx.retries += 1;
        ctx.retries += 1;
        assert_eq!(ctx.retries, 2, "retries should be 2 after two increments");
    }

    #[test]
    fn release_request_body_flag() {
        let mut ctx = default_ctx();
        assert!(!ctx.request_body_released, "request_body_released should start false");
        ctx.request_body_released = true;
        assert!(
            ctx.request_body_released,
            "request_body_released should be true after setting"
        );
    }

    #[test]
    fn release_response_body_flag() {
        let mut ctx = default_ctx();
        assert!(!ctx.response_body_released, "response_body_released should start false");
        ctx.response_body_released = true;
        assert!(
            ctx.response_body_released,
            "response_body_released should be true after setting"
        );
    }

    #[test]
    fn response_phase_done_flag() {
        let mut ctx = default_ctx();
        assert!(!ctx.response_phase_done, "response_phase_done should start false");
        ctx.response_phase_done = true;
        assert!(
            ctx.response_phase_done,
            "response_phase_done should be true after setting"
        );
    }

    #[test]
    fn set_pre_read_body() {
        let mut ctx = default_ctx();
        let chunks = VecDeque::from([Bytes::from_static(b"chunk1"), Bytes::from_static(b"chunk2")]);
        ctx.pre_read_body = Some(chunks);
        let body = ctx.pre_read_body.as_ref().unwrap();
        assert_eq!(body.len(), 2, "pre_read_body should contain 2 chunks");
        assert_eq!(body[0], Bytes::from_static(b"chunk1"), "first chunk should be 'chunk1'");
        assert_eq!(
            body[1],
            Bytes::from_static(b"chunk2"),
            "second chunk should be 'chunk2'"
        );
    }

    #[test]
    fn set_request_snapshot() {
        let mut ctx = default_ctx();
        let snapshot = Request {
            method: Method::POST,
            uri: "/api/data".parse::<Uri>().unwrap(),
            headers: HeaderMap::new(),
        };
        ctx.request_snapshot = Some(snapshot);
        let snap = ctx.request_snapshot.as_ref().unwrap();
        assert_eq!(snap.method, Method::POST, "snapshot method should be POST");
        assert_eq!(snap.uri.path(), "/api/data", "snapshot URI path should be /api/data");
    }

    #[test]
    fn request_body_buffer_lifecycle() {
        let mut ctx = default_ctx();
        let mut buf = BodyBuffer::new(100);
        buf.push(Bytes::from_static(b"data")).unwrap();
        ctx.request_body_buffer = Some(buf);

        assert!(
            ctx.request_body_buffer.is_some(),
            "buffer should be present after assignment"
        );
        let taken = ctx.request_body_buffer.take().unwrap();
        assert_eq!(
            taken.freeze(),
            Bytes::from_static(b"data"),
            "frozen buffer should contain pushed data"
        );
        assert!(ctx.request_body_buffer.is_none(), "buffer should be None after take");
    }

    #[test]
    fn default_request_body_mode_is_stream() {
        let ctx = default_ctx();
        assert_eq!(
            ctx.request_body_mode,
            BodyMode::Stream,
            "default request_body_mode should be Stream"
        );
    }

    #[test]
    fn default_response_body_mode_is_stream() {
        let ctx = default_ctx();
        assert_eq!(
            ctx.response_body_mode,
            BodyMode::Stream,
            "default response_body_mode should be Stream"
        );
    }

    #[test]
    fn set_request_body_mode() {
        let mut ctx = default_ctx();
        ctx.request_body_mode = BodyMode::StreamBuffer { max_bytes: Some(4096) };
        assert_eq!(
            ctx.request_body_mode,
            BodyMode::StreamBuffer { max_bytes: Some(4096) },
            "request_body_mode should match assigned value"
        );
    }

    #[test]
    fn set_response_body_mode() {
        let mut ctx = default_ctx();
        ctx.response_body_mode = BodyMode::StreamBuffer { max_bytes: Some(8192) };
        assert_eq!(
            ctx.response_body_mode,
            BodyMode::StreamBuffer { max_bytes: Some(8192) },
            "response_body_mode should match assigned value"
        );
    }

    // -------------------------------------------------------------------------
    // Metadata Roundtrip Tests
    // -------------------------------------------------------------------------

    #[test]
    fn metadata_roundtrip_through_filter_context() {
        let registry = FilterRegistry::with_builtins();
        let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
        let request = Request {
            method: Method::GET,
            uri: "/".parse::<Uri>().unwrap(),
            headers: HeaderMap::new(),
        };

        let mut ctx = default_ctx();
        ctx.filter_metadata
            .insert("rpc.method", "echo")
            .expect("entry must fit in the filter's metadata");
        ctx.filter_metadata
            .insert("rpc.status", "ok")
            .expect("entry must fit in the filter's metadata");

        let fctx = ctx.build_filter_context(&pipeline, &request, None);
        assert_eq!(
            fctx.filter_metadata.get("rpc.method"),
            Some("echo"),
            "metadata written before build should survive into filter context"
        );
        assert_eq!(
            fctx.filter_metadata.get("rpc.status"),
            Some("ok"),
            "multiple metadata keys should round-trip"
        );
    }

    #[test]
    fn metadata_written_in_filter_context_persists_back() {
        let registry = FilterRegistry::with_builtins();
        let pipeline = FilterPipeline::build(&mut [], &registry).unwrap();
        let request = Request {
            method: Method::GET,
            uri: "/".parse::<Uri>().unwrap(),
            headers: HeaderMap::new(),
        };

        let mut ctx = default_ctx();
        let mut fctx = ctx.build_filter_context(&pipeline, &request, None);
        fctx.filter_metadata
            .insert("trace.id", "abc-123")
            .expect("entry must fit in the filter's metadata");
        fctx.filter_metadata
            .insert("trace.span", "42")
            .expect("entry must fit in the filter's metadata");

        ctx.filter_metadata = fctx.filter_metadata;
        assert_eq!(
            ctx.filter_metadata.get("trace.id"),
            Some("abc-123"),
            "metadata set in filter context should persist back to protocol context"
        );
        assert_eq!(
            ctx.filter_metadata.get("trace.span"),
            Some("42"),
            "multiple metadata keys should persist back"
        );
    }

    // -------------------------------------------------------------------------
    // Hot-Reload Pipeline Pinning (via production utilities)
    // -------------------------------------------------------------------------

    #[test]
    fn pin_pipeline_captures_current_arc() {
        let registry = FilterRegistry::with_builtins();
        let pipeline_a = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let swap = arc_swap::ArcSwap::from(Arc::clone(&pipeline_a));

        let mut ctx = default_ctx();
        let pinned = ctx.pin_pipeline(&swap);
        assert!(
            Arc::ptr_eq(&pinned, &pipeline_a),
            "pin_pipeline should return the current pipeline"
        );
        assert!(
            Arc::ptr_eq(ctx.pinned_pipeline.as_ref().unwrap(), &pipeline_a),
            "pinned_pipeline should be stored in ctx"
        );
    }

    #[test]
    fn stamp_error_type_is_first_write_wins() {
        let mut ctx = PingoraRequestCtx::default();
        ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
        ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_INTERNAL);
        assert_eq!(
            ctx.error_type,
            Some(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT),
            "the first classification wins; a later site must not overwrite it"
        );
    }

    #[test]
    fn error_type_is_unset_until_stamped() {
        let ctx = PingoraRequestCtx::default();
        assert_eq!(ctx.error_type, None, "a fresh context carries no error cause");
    }

    #[test]
    fn pipeline_returns_pinned_after_reload() {
        let registry = FilterRegistry::with_builtins();
        let pipeline_a = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let swap = arc_swap::ArcSwap::from(Arc::clone(&pipeline_a));

        let mut ctx = default_ctx();
        ctx.pin_pipeline(&swap);

        let pipeline_b = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        swap.store(pipeline_b);

        let later = ctx.pipeline(&swap);
        assert!(
            Arc::ptr_eq(&later, &pipeline_a),
            "later hooks should still return pipeline A after reload"
        );
    }

    #[test]
    fn new_request_after_reload_pins_new_pipeline() {
        let registry = FilterRegistry::with_builtins();
        let pipeline_a = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let swap = arc_swap::ArcSwap::from(Arc::clone(&pipeline_a));

        let mut ctx_a = default_ctx();
        ctx_a.pin_pipeline(&swap);

        let pipeline_b = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        swap.store(Arc::clone(&pipeline_b));

        let mut ctx_b = default_ctx();
        ctx_b.pin_pipeline(&swap);

        assert!(
            Arc::ptr_eq(&ctx_a.pipeline(&swap), &pipeline_a),
            "request A should use old pipeline"
        );
        assert!(
            Arc::ptr_eq(&ctx_b.pipeline(&swap), &pipeline_b),
            "request B should use new pipeline"
        );
    }

    #[test]
    fn old_pipeline_drops_after_ctx_drops() {
        let registry = FilterRegistry::with_builtins();
        let pipeline_a = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let weak_a = Arc::downgrade(&pipeline_a);
        let swap = arc_swap::ArcSwap::from(pipeline_a);

        let mut ctx = default_ctx();
        ctx.pin_pipeline(&swap);

        swap.store(Arc::new(FilterPipeline::build(&mut [], &registry).unwrap()));

        assert!(weak_a.upgrade().is_some(), "old pipeline alive while ctx exists");

        drop(ctx);

        assert!(weak_a.upgrade().is_none(), "old pipeline drops with ctx");
    }

    #[test]
    fn pipeline_utility_returns_pinned_for_every_phase() {
        let registry = FilterRegistry::with_builtins();
        let pipeline_a = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let swap = arc_swap::ArcSwap::from(Arc::clone(&pipeline_a));

        let mut ctx = default_ctx();
        ctx.pin_pipeline(&swap);

        swap.store(Arc::new(FilterPipeline::build(&mut [], &registry).unwrap()));

        for phase in ["request_body", "response", "response_body", "logging"] {
            let p = ctx.pipeline(&swap);
            assert!(
                Arc::ptr_eq(&p, &pipeline_a),
                "{phase}: should still return pinned pipeline A"
            );
        }
    }

    #[test]
    fn pipeline_fallback_when_not_pinned() {
        let registry = FilterRegistry::with_builtins();
        let pipeline_a = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let swap = arc_swap::ArcSwap::from(Arc::clone(&pipeline_a));

        let ctx = default_ctx();

        let loaded = ctx.pipeline(&swap);
        assert!(
            Arc::ptr_eq(&loaded, &pipeline_a),
            "unpinned ctx should fall back to current ArcSwap value"
        );
    }

    #[test]
    fn pin_pipeline_is_idempotent_after_reload() {
        let registry = FilterRegistry::with_builtins();
        let pipeline_a = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let swap = arc_swap::ArcSwap::from(Arc::clone(&pipeline_a));

        let mut ctx = default_ctx();
        ctx.pin_pipeline(&swap);

        let pipeline_b = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        swap.store(pipeline_b);

        let second_pin = ctx.pin_pipeline(&swap);
        assert!(
            Arc::ptr_eq(&second_pin, &pipeline_a),
            "repeated pin_pipeline after reload should return the original pin"
        );
    }

    #[test]
    fn filter_state_isolated_across_pipelines_with_same_ids() {
        let registry = FilterRegistry::with_builtins();
        let pipeline_a = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let pipeline_b = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());

        let request = Request {
            method: Method::GET,
            uri: "/".parse::<Uri>().unwrap(),
            headers: HeaderMap::new(),
        };

        let mut ctx_a = default_ctx();
        ctx_a.pinned_pipeline = Some(Arc::clone(&pipeline_a));
        ctx_a.request_snapshot = Some(request.clone());
        let mut fctx_a = ctx_a.build_filter_context(&pipeline_a, &request, None);
        fctx_a.current_filter_id = Some(0);
        fctx_a.insert_filter_state(String::from("from_pipeline_a"));
        ctx_a.filter_state = fctx_a.filter_state;

        let mut ctx_b = default_ctx();
        ctx_b.pinned_pipeline = Some(Arc::clone(&pipeline_b));
        ctx_b.request_snapshot = Some(request.clone());
        let fctx_b = ctx_b.build_filter_context(&pipeline_b, &request, None);

        assert!(
            fctx_b.filter_state.is_empty(),
            "request B should have its own empty state map"
        );

        let fctx_a2 = ctx_a.filter_context_for(&pipeline_a, None).unwrap();
        assert_eq!(
            fctx_a2.filter_state.get(&0).and_then(|v| v.downcast_ref::<String>()),
            Some(&String::from("from_pipeline_a")),
            "request A should still see its own state in a later phase"
        );
    }

    #[test]
    fn default_ctx_has_no_adapted_body() {
        let ctx = PingoraRequestCtx::default();
        assert!(ctx.adapted_request_body.is_none(), "adapted body defaults to None");
        assert!(
            ctx.retained_adapted_request_body.is_none(),
            "retained adapted body defaults to None"
        );
        assert!(
            ctx.adapted_request_body_len.is_none(),
            "adapted body length defaults to None"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Create a default request context for tests.
    fn default_ctx() -> PingoraRequestCtx {
        PingoraRequestCtx::default()
    }
}
