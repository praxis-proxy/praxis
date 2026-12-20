// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Plain data, result, and error types for the filtered sub-request executor.
//!
//! These are the owned inputs, outcomes, staged-destination, and callout-result
//! types that [`FilteredSubrequestExecutor`](super::FilteredSubrequestExecutor)
//! threads across its phase boundaries and public callout boundary. They carry
//! no executor logic beyond pure construction and accessors; the executor, the
//! runtime hook it drives, and the impls that manipulate a live filter context
//! stay in the parent module.

use std::{net::SocketAddr, sync::Arc, time::Instant};

use praxis_core::{
    config::{CachedClusterTls, ClusterTls},
    connectivity::{ConnectionOptions, PreparedTarget, Upstream},
    subrequest::SubResponseBody,
};

use super::continuation::FilteredSubrequestContinuation;
use crate::{
    FilterError, FilterPipeline, SubRequest, SubRequestResponseMode, SubResponse, actions::Rejection,
    extensions::RequestExtensions,
};

// -----------------------------------------------------------------------------
// Downstream Runtime
// -----------------------------------------------------------------------------

/// Owned downstream request attributes carried into a filtered sub-request.
///
/// A chain-binding callout builds this from its request context so the nested
/// pipeline sees the real client identity, transport security, and request
/// clock — the inputs security and observability filters in an outbound chain
/// depend on.
#[derive(Clone)]
pub struct SubrequestRuntime {
    /// Original downstream client address.
    pub(crate) client_addr: Option<std::net::IpAddr>,
    /// Original downstream client address and port.
    pub(crate) client_socket_addr: Option<SocketAddr>,
    /// Local address and port the original downstream connection arrived on.
    pub(crate) local_socket_addr: Option<SocketAddr>,
    /// Whether the original downstream uses TLS.
    pub(crate) downstream_tls: bool,
    /// Verified downstream peer identity.
    pub(crate) peer_identity: Option<Arc<praxis_tls::TlsPeerIdentity>>,
    /// Start time of the logical client request.
    pub(crate) request_start: Instant,
}

impl SubrequestRuntime {
    /// Capture the downstream attributes to forward into a filtered sub-request.
    ///
    /// `client_addr`, `downstream_tls`, and `peer_identity` come from the
    /// originating client connection; `request_start` is the instant the logical
    /// client request began, used for consistent duration accounting across the
    /// sub-request. The connection's socket addresses stay unset; use
    /// [`from_context`](Self::from_context) to carry them too.
    #[must_use]
    pub fn new(
        client_addr: Option<std::net::IpAddr>,
        downstream_tls: bool,
        peer_identity: Option<Arc<praxis_tls::TlsPeerIdentity>>,
        request_start: Instant,
    ) -> Self {
        Self {
            client_addr,
            client_socket_addr: None,
            local_socket_addr: None,
            downstream_tls,
            peer_identity,
            request_start,
        }
    }

    /// Set the downstream connection's client and local socket addresses.
    #[must_use]
    pub const fn with_socket_addresses(mut self, client: Option<SocketAddr>, local: Option<SocketAddr>) -> Self {
        self.client_socket_addr = client;
        self.local_socket_addr = local;
        self
    }

    /// Capture every downstream attribute of `ctx`, including the
    /// connection's client and local socket addresses.
    #[must_use]
    pub fn from_context(ctx: &crate::HttpFilterContext<'_>) -> Self {
        Self {
            client_addr: ctx.client_addr,
            client_socket_addr: ctx.client_socket_addr,
            local_socket_addr: ctx.local_socket_addr,
            downstream_tls: ctx.downstream_tls,
            peer_identity: ctx.peer_identity.clone(),
            request_start: ctx.request_start,
        }
    }
}

// -----------------------------------------------------------------------------
// Response Classification
// -----------------------------------------------------------------------------

/// Where a captured sub-response originated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ResponseOrigin {
    /// A real upstream produced the response.
    Upstream,
    /// A nested filter produced the response locally.
    Local,
    /// A transport failure was synthesized into a response.
    Transport,
}

/// Transport failure classification used to synthesize a gateway response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum TransportFailure {
    /// Admission control timed out before dispatch.
    AdmissionTimeout,
    /// The circuit breaker was open.
    CircuitOpen,
    /// The connection could not be established.
    Connect,
    /// A generic I/O failure occurred.
    Io,
    /// The request could not be built locally (for example an invalid
    /// authority); the endpoint was never asked.
    InvalidRequest,
    /// The transport deadline was exceeded.
    DeadlineExceeded,
    /// The response exceeded the configured size limit.
    ResponseTooLarge {
        /// Observed cumulative body size that tripped the limit.
        actual: usize,
        /// The effective limit that was exceeded.
        limit: usize,
    },
}

/// Typed detail for a response that exceeded its configured size ceiling.
///
/// Carried across the executor's public boundary so a caller can classify an
/// oversized response and map it to its own status (for example HTTP 413)
/// instead of the opaque gateway response
/// [`run`](super::FilteredSubrequestExecutor::run) synthesizes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ResponseTooLargeInfo {
    /// Observed size that tripped the limit, when known.
    pub(crate) actual: Option<usize>,
    /// The effective limit that was exceeded.
    pub(crate) limit: usize,
}

// -----------------------------------------------------------------------------
// Execution Inputs and Outcomes
// -----------------------------------------------------------------------------

/// One sub-request to execute against a named step pipeline.
pub(crate) struct FilteredSubrequestInput<'a> {
    /// Pre-built pipeline for this step.
    pub(crate) pipeline: &'a Arc<FilterPipeline>,
    /// The sub-request to dispatch.
    pub(crate) request: &'a SubRequest,
    /// Human-readable step label for tracing and error messages.
    pub(crate) label: &'a str,
    /// Zero-based iteration index for tracing.
    pub(crate) iteration: u32,
    /// Absolute overall deadline shared across the logical request.
    pub(crate) deadline: Instant,
    /// Caller-provided request extensions, moved into the nested context.
    pub(crate) extensions: RequestExtensions,
    /// Whether the nested pipeline continues the caller's request and so sees
    /// its logical binding (an IRR step), rather than issuing a separate
    /// outbound request that starts unbound (a callout).
    pub(crate) inherits_binding: bool,
}

impl<'a> FilteredSubrequestInput<'a> {
    /// Input for a one-shot outbound callout, which starts unbound.
    pub(crate) fn callout(
        pipeline: &'a Arc<FilterPipeline>,
        request: &'a SubRequest,
        deadline: Instant,
        extensions: RequestExtensions,
    ) -> Self {
        Self {
            pipeline,
            request,
            label: "callout",
            iteration: 0,
            deadline,
            extensions,
            inherits_binding: false,
        }
    }
}

/// A captured sub-response together with its origin classification.
pub(crate) struct SubrequestOutcome {
    /// The buffered or header-only response.
    pub(crate) response: SubResponse,
    /// Where the response came from.
    pub(crate) origin: ResponseOrigin,
    /// Transport failure detail, when the response was synthesized.
    pub(crate) transport_error: Option<TransportFailure>,
}

/// Transport/body shape selected by the sub-request's filters.
pub(crate) enum OpenedResponse {
    /// The complete response was collected and filtered.
    Complete(SubrequestOutcome),
    /// Response headers are filtered; body remains pull-based.
    Streaming {
        /// Live upstream response body.
        body: Box<SubResponseBody>,
        /// Header-time transition metadata.
        outcome: SubrequestOutcome,
    },
}

/// One opened sub-request, including state needed for body/completion processing.
pub(crate) struct OpenedSubrequest {
    /// Owned filter lifecycle state.
    pub(crate) continuation: FilteredSubrequestContinuation,
    /// Buffered or pull-based response source.
    pub(crate) kind: OpenedResponse,
    /// How many transport dials this callout started.
    ///
    /// Zero when outbound filters rejected the exchange before any dial. Address
    /// fallback increments once per dialed peer.
    pub(crate) dial_attempts: u32,
}

/// Internal result before owned continuation state is captured.
pub(crate) enum RawResponse {
    /// Complete buffered or synthetic response.
    Complete(SubrequestOutcome),
    /// Local filter rejection.
    Rejected(Rejection),
    /// Open pull-based upstream response.
    Streaming {
        /// Live upstream response body.
        body: Box<SubResponseBody>,
        /// Header-time transition metadata.
        outcome: SubrequestOutcome,
    },
    /// An executor-side body-limit check tripped after the response transition.
    ///
    /// Carried out of the timed block (rather than returned as an error inline)
    /// so the shared post-processing path attaches the typed overflow detail to
    /// [`FilteredSubrequestError`] uniformly.
    ResponseTooLarge {
        /// Observed body size that tripped the limit.
        actual: usize,
        /// The effective limit that was exceeded.
        limit: usize,
        /// Human-readable message preserved for string-based callers.
        message: &'static str,
    },
}

// -----------------------------------------------------------------------------
// Errors
// -----------------------------------------------------------------------------

/// A sub-request error together with the caller extensions it borrowed.
pub(crate) struct FilteredSubrequestError {
    /// Underlying filter or lifecycle error.
    pub(crate) error: FilterError,
    /// Caller-owned extensions recovered from the nested filter context.
    pub(crate) extensions: RequestExtensions,
    /// Typed response-size-overflow detail, when this error is an overflow.
    pub(crate) too_large: Option<ResponseTooLargeInfo>,
    /// Transport dials started before this error, when known.
    pub(crate) dial_attempts: u32,
}

// -----------------------------------------------------------------------------
// Callout Results
// -----------------------------------------------------------------------------

/// The response an outbound chain produced for a callout.
///
/// The outbound chain — not the calling method — decides whether the response
/// is delivered whole or streamed, by whether a filter selects a streaming
/// sub-request response. [`run`](super::FilteredSubrequestExecutor::run) surfaces
/// that choice so the caller handles each shape explicitly, mirroring the epic's
/// "one buffered or streaming subrequest" contract.
pub enum CalloutResponse {
    /// The complete response, fully filtered through the response-body phase.
    Buffered(SubResponse),
    /// Transition-time headers now, with the body pulled through the outbound
    /// chain's response-body filters as it flows.
    Streaming {
        /// Status and headers after the response-header phase; the body field
        /// is empty because the payload is delivered through `body`.
        response: SubResponse,
        /// Pull-based response body. Each [`next_chunk`] applies the outbound
        /// chain's response-body filters and, after upstream EOF, flushes any
        /// completion output the chain emits before yielding `None`. An
        /// upstream failure the chain did not convert into a valid terminal
        /// sequence surfaces as an error after buffered chunks drain.
        ///
        /// [`next_chunk`]: crate::StreamingResponseBody::next_chunk
        body: Box<dyn crate::StreamingResponseBody>,
    },
}

/// The classified outcome of a callout run.
///
/// Additive companion to [`CalloutResponse`], returned by
/// [`run_classified`](super::FilteredSubrequestExecutor::run_classified). It
/// preserves the typed response-size-overflow classification that
/// [`run`](super::FilteredSubrequestExecutor::run) collapses into a generic
/// gateway response, so a caller can map an oversized response to its own status
/// (for example HTTP 413) instead of an opaque 502. The overflow classification
/// is exposed directly — never inferred from a `502` status.
///
/// Marked `#[non_exhaustive]` so future classified outcomes can be added
/// without breaking downstream `match` arms.
#[non_exhaustive]
pub enum CalloutOutcome {
    /// The outbound chain produced a response — buffered or streaming.
    Response(CalloutResponse),
    /// The response exceeded the configured size limit before delivery.
    ///
    /// Covers both a transport-level overflow (the upstream body exceeded the
    /// per-response ceiling mid-download) and an executor-side body-limit breach
    /// (a response-body filter grew the body past the ceiling). The
    /// response-filter lifecycle runs in both cases before this is surfaced.
    ResponseTooLarge {
        /// Observed size that tripped the limit, when known.
        actual: Option<usize>,
        /// The effective limit that was exceeded.
        limit: usize,
    },
}

/// Classified callout result with Core transport facts for attempt metrics.
///
/// Returned by
/// [`run_classified_detailed`](super::FilteredSubrequestExecutor::run_classified_detailed).
/// `dial_attempts` is the number of transport dials Core started (peer-prep
/// failures do not count); it is zero when outbound filters reject before any
/// dial. `transport_failure` is set only when Core synthesized the gateway
/// response from a transport error.
#[non_exhaustive]
pub struct ClassifiedCallout {
    /// Response or size-limit outcome seen by the caller.
    pub outcome: CalloutOutcome,
    /// Transport failure behind a synthesized gateway response, when present.
    pub transport_failure: Option<TransportFailure>,
    /// Transport dials started for this callout.
    pub dial_attempts: u32,
}

// -----------------------------------------------------------------------------
// Staged Response Mode
// -----------------------------------------------------------------------------

/// Response delivery a caller stages for one callout.
///
/// Insert it in the request extensions passed to
/// [`run`](super::FilteredSubrequestExecutor::run) to choose buffered or
/// streaming delivery without a chain filter selecting it. Chain filters see
/// the staged mode through
/// [`subrequest_response_mode`](crate::HttpFilterContext::subrequest_response_mode),
/// and the executor applies it again before dispatch, so they cannot change
/// it. A chain that declares [`BodyMode::StreamBuffer`](crate::BodyMode::StreamBuffer)
/// rejects staged streaming before its request filters run. A streaming chain
/// can still select bounded buffering from the response headers. Its body hooks
/// see individual chunks for early release and the complete entity at clean EOF
/// if no hook released it earlier.
///
/// ```
/// use praxis_filter::{RequestExtensions, StagedResponseMode, SubRequestResponseMode};
///
/// let mut extensions = RequestExtensions::default();
/// extensions.insert(StagedResponseMode(SubRequestResponseMode::Streaming));
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StagedResponseMode(pub SubRequestResponseMode);

// -----------------------------------------------------------------------------
// Staged Upstream
// -----------------------------------------------------------------------------

/// A pre-resolved upstream a callout stages so the executor dials a specific
/// destination without the outbound chain needing an upstream-selecting filter.
///
/// A chain-binding callout that already knows its destination — for example a
/// provider URL prepared via [`prepare_url_target`] — stages one of these in the
/// request extensions it passes to [`run`](super::FilteredSubrequestExecutor::run).
/// The executor seeds [`HttpFilterContext::upstream`](crate::HttpFilterContext)
/// from it before the request phase, so the outbound chain carries only
/// cross-cutting filters (observability, security, credentials) and never has to
/// resolve a cluster. Central SSRF, TLS/SNI, and Host enforcement still apply at
/// transport time exactly as for a chain-resolved upstream.
///
/// [`prepare_url_target`]: praxis_core::connectivity::prepare_url_target
pub struct StagedUpstream(pub Upstream);

impl StagedUpstream {
    /// Build a staged upstream from a [`PreparedTarget`].
    ///
    /// The transport address is pinned to the first address the target resolved
    /// (so the executor dials the same endpoint the SSRF validation hook saw,
    /// closing the resolve-then-dial race), the HTTP `Host` authority is the
    /// URL's authority, and TLS/SNI are derived from the URL scheme and host.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the target resolved no addresses or its TLS
    /// material cannot be prepared.
    pub fn from_prepared_target(target: &PreparedTarget) -> Result<Self, FilterError> {
        let address = target
            .addresses()
            .first()
            .ok_or_else(|| -> FilterError { "filtered_subrequest: prepared target resolved no addresses".into() })?;
        let tls = if target.is_tls() {
            let cluster_tls = ClusterTls {
                sni: Some(target.sni().to_owned()),
                ..ClusterTls::default()
            };
            Some(
                CachedClusterTls::try_from_config(&cluster_tls)
                    .map_err(|error| -> FilterError { format!("filtered_subrequest: invalid TLS: {error}").into() })?,
            )
        } else {
            None
        };
        Ok(Self(Upstream {
            address: Arc::from(address.to_string().as_str()),
            authority: Some(target.host_authority().clone()),
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls,
        }))
    }
}

/// Caller-staged multi-address fallback set for a [`StagedUpstream`].
///
/// [`StagedUpstream`] pins the sub-request's primary transport address (the
/// first address its [`PreparedTarget`] resolved), which closes the
/// resolve-then-dial SSRF race. When a hostname resolved to several addresses,
/// staging this alongside it lets the executor advance past a connection
/// refusal or an open circuit to the next validated address — preserving the DNS fallback the
/// low-level transport performs — without ever re-resolving DNS. Every address
/// was SSRF-validated together by the same preparation hook, and each literal
/// is re-checked at connect time, so dialing any of them is safe. Absent this
/// extension (or with a single address), the executor dials the single staged
/// upstream exactly as before.
pub struct StagedUpstreamFallback(pub(crate) Vec<SocketAddr>);

impl StagedUpstreamFallback {
    /// Capture every address a [`PreparedTarget`] resolved, in resolver order.
    #[must_use]
    pub fn from_prepared_target(target: &PreparedTarget) -> Self {
        Self(target.addresses().to_vec())
    }

    /// The validated fallback addresses, in resolver order.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.0
    }
}

// -----------------------------------------------------------------------------
// Staged Cluster
// -----------------------------------------------------------------------------

/// A top-level cluster a callout stages as its destination.
///
/// A chain-binding filter resolves the cluster once at construction with
/// [`ChainBindingContext::cluster`] and stages it on each callout:
///
/// ```ignore
/// let cluster = binding.cluster("weather-mcp")?; // at construction
/// extensions.insert(StagedCluster::new(&cluster)); // per call
/// executor.run(&outbound, &request, extensions, deadline).await?;
/// ```
///
/// Before the request phase the executor picks an endpoint with the cluster's
/// load-balancing strategy, health, and slow start, and sets
/// [`HttpFilterContext::cluster`] and [`HttpFilterContext::upstream`] so
/// outbound-chain filters (for example `credential_injection`) see them. Both
/// are re-pinned after the request phase, so a chain filter cannot retarget
/// the callout. The cluster's TLS (including client certificates), authority,
/// base path, and connection options apply to the dial, and the central DNS,
/// SSRF, and Host enforcement still runs at transport time.
///
/// Health is read from the outbound pipeline's health registry, which reaches
/// the pipeline only when the owning filter forwards
/// `visit_nested_pipelines` to it; without that, selection ignores health
/// and attempts are not reported to passive health.
///
/// Staging a `StagedCluster` together with a [`StagedUpstream`] or
/// [`StagedUpstreamFallback`] fails the callout.
///
/// [`with_endpoint`](Self::with_endpoint) selects a configured endpoint,
/// which may have several IP addresses. For state held by one backend,
/// stage a [`DialedEndpoint`] and use [`DialedEndpoint::session_pin`] after a
/// successful buffered call. Use [`DialedEndpoint::follow_up`] to reply to
/// an open cluster stream under its admission slot.
///
/// [`ChainBindingContext::cluster`]: crate::ChainBindingContext::cluster
/// [`HttpFilterContext::cluster`]: crate::HttpFilterContext
/// [`HttpFilterContext::upstream`]: crate::HttpFilterContext
#[cfg(feature = "chain-binding")]
#[derive(Clone, Debug)]
pub struct StagedCluster {
    /// The staged cluster.
    pub(crate) cluster: crate::ClusterRef,

    /// The endpoint the callout is pinned to, if any.
    pub(crate) endpoint: Option<Arc<str>>,

    /// Validated socket for a session or stream follow-up.
    pub(super) pinned_socket: Option<SocketAddr>,

    /// Shared admission for a follow-up to a streaming cluster callout.
    pub(crate) admission: std::sync::Weak<praxis_core::retry::AdmissionLease>,
}

#[cfg(feature = "chain-binding")]
impl StagedCluster {
    /// Stage `cluster` as the callout's destination.
    #[must_use]
    pub fn new(cluster: &crate::ClusterRef) -> Self {
        Self {
            cluster: cluster.clone(),
            endpoint: None,
            pinned_socket: None,
            admission: std::sync::Weak::new(),
        }
    }

    /// Pin the callout to `endpoint`, an address from the cluster's
    /// `endpoints` (as [`DialedEndpoint::get`] reports it).
    ///
    /// The executor dials `endpoint` instead of picking with the cluster's
    /// `load_balancer_strategy`, even when health marks it down, and retries
    /// under the cluster's `retry_policy` redial it instead of selecting
    /// another endpoint. The callout fails when `endpoint` is not one of the
    /// cluster's endpoints, for example after a config reload removed it.
    /// `max_connections` admission, passive health, and the cluster's TLS,
    /// authority, and connection options still apply. Like a
    /// `load_balancer` session-affinity pin, the pick is not counted by
    /// strategies that track in-flight load. Calling this method discards any
    /// shared admission and socket pin, even for the same endpoint. A hostname
    /// can resolve to multiple backends. Use [`DialedEndpoint::session_pin`]
    /// for state held by a particular socket.
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<Arc<str>>) -> Self {
        self.pinned_socket = None;
        self.admission = std::sync::Weak::new();
        self.endpoint = Some(endpoint.into());
        self
    }
}

// -----------------------------------------------------------------------------
// Dialed Endpoint
// -----------------------------------------------------------------------------

/// Reports which endpoint a callout dialed.
///
/// Stage a clone in the callout's extensions and keep the original; after
/// the executor returns, [`get`](Self::get) holds the endpoint address the
/// last transport attempt dialed, whether or not its connection succeeded,
/// or `None` when no attempt got as far as dialing (for example a refused
/// private address or a failed lookup). The executor clears it when the
/// callout starts, so a handle reused by a later callout never reports an
/// earlier one. Concurrent callouts need a handle each:
///
/// ```ignore
/// let dialed = DialedEndpoint::default();
/// extensions.insert(StagedCluster::new(&cluster));
/// extensions.insert(dialed.clone());
/// executor.run(&outbound, &request, extensions, deadline).await?;
/// let endpoint = dialed.get(); // Option<Arc<str>>
/// ```
///
/// For a [`StagedCluster`] callout the address is the cluster endpoint as
/// configured, ready for [`StagedCluster::with_endpoint`]. For other
/// callouts it is the address of the selected upstream; with a
/// [`StagedUpstreamFallback`] set, it is the fallback address the attempt
/// dialed last, the one that took the connection when any did. The executor
/// takes it out of the extensions before the outbound chain runs, so chain
/// filters cannot read or replace it.
#[cfg(feature = "chain-binding")]
#[derive(Clone, Debug, Default)]
pub struct DialedEndpoint(Arc<parking_lot::Mutex<DialReport>>);

/// Last dial attempt and any destination for a related callout.
#[cfg(feature = "chain-binding")]
#[derive(Debug, Default)]
struct DialReport {
    /// Reported endpoint and the socket attempted by the transport.
    endpoint: Option<(Arc<str>, SocketAddr)>,

    /// Pin issued for a successful buffered session call.
    session: Option<StagedCluster>,

    /// Pin issued when the staged cluster returned an open stream.
    follow_up: Option<StagedCluster>,
}

#[cfg(feature = "chain-binding")]
impl DialReport {
    /// Preserve the configured endpoint and the particular socket that answered.
    fn destination(&self, cluster: &crate::ClusterRef) -> Option<StagedCluster> {
        let (endpoint, address) = self.endpoint.as_ref()?;
        let mut destination = StagedCluster::new(cluster).with_endpoint(Arc::clone(endpoint));
        destination.pinned_socket = Some(*address);
        Some(destination)
    }
}

#[cfg(feature = "chain-binding")]
impl DialedEndpoint {
    /// Forget any endpoint an earlier callout recorded.
    pub(crate) fn clear(&self) {
        *self.0.lock() = DialReport::default();
    }

    /// The endpoint the last attempt dialed, if any.
    #[must_use]
    pub fn get(&self) -> Option<Arc<str>> {
        self.0
            .lock()
            .endpoint
            .as_ref()
            .map(|(endpoint, _)| Arc::clone(endpoint))
    }

    /// Pin later calls to the socket that returned a buffered 2xx response.
    ///
    /// Insert this destination into a fresh set of extensions for each call.
    /// The socket must still resolve for the configured endpoint. Each call
    /// acquires its own admission. For open streams use [`Self::follow_up`].
    #[must_use]
    pub fn session_pin(&self) -> Option<StagedCluster> {
        self.0.lock().session.clone()
    }

    /// Save a successful buffered call's destination without sharing admission.
    pub(super) fn completed_session(&self, cluster: &crate::ClusterRef) {
        let mut report = self.0.lock();
        report.session = report.destination(cluster);
    }

    /// Stage a related callout at the endpoint of the reported cluster stream.
    ///
    /// Insert the returned destination into the follow-up's extensions. It
    /// dials only the stream's socket while it remains a validated candidate.
    /// It shares the stream's admission while the slot is held and claims a new
    /// slot once released. Concurrent replies staged with this destination share
    /// one slot. Keeping the destination alone does not hold a slot.
    /// Returns `None` until a staged cluster callout opens a streaming response.
    #[must_use]
    pub fn follow_up(&self) -> Option<StagedCluster> {
        self.0.lock().follow_up.clone()
    }

    /// Bind the last dialed endpoint to the open stream's cluster and admission.
    pub(super) fn opened_stream(&self, pinned: &super::staged_cluster::PinnedCluster) {
        let mut report = self.0.lock();
        report.follow_up = report.destination(&pinned.cluster).map(|mut destination| {
            destination.admission = Arc::downgrade(pinned.lease.admission());
            destination
        });
    }

    /// Record `endpoint` as dialed.
    pub(crate) fn set(&self, endpoint: Arc<str>, address: SocketAddr) {
        self.0.lock().endpoint = Some((endpoint, address));
    }
}
