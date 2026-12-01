// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Type-safe, request-scoped extension container.
//!
//! [`RequestExtensions`] is a type-map keyed by [`TypeId`]. Filters
//! store and retrieve arbitrary typed values that persist across all
//! Pingora lifecycle phases (request, request body, response,
//! response body, logging).
//!
//! The framework has no knowledge of what filters store in it; when
//! unused it holds an empty [`HashMap`].
//!
//! Only one value per concrete type can be stored. Filters must use
//! private newtypes for their state, not bare types like
//! [`serde_json::Value`] or `Vec<String>`, to avoid overwriting
//! each other's data.
//!
//! [`TypeId`]: std::any::TypeId

use std::{
    any::Any,
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

#[cfg(feature = "bound-upstream-request-body")]
use bytes::Bytes;
#[cfg(feature = "policy-engine")]
use ppe::praxis_policy_core::extensions::CandidateConstraintExtension;
use praxis_core::config::InputModality;

/// The client-facing headers of a streaming terminal response were written.
///
/// Published only after the downstream header write succeeds, before the first
/// body pull. It persists across iterative-router steps so response filters
/// can distinguish a committed stream from a request that merely selected
/// streaming mode. The marker does not imply that any body bytes were written
/// or that the peer consumed headers buffered by the transport.
#[derive(Clone, Copy, Debug)]
pub struct ClientResponseHeadersCommitted;

/// Marks a synthetic response-body EOF that is followed by upstream trailers.
///
/// Streaming filters use this marker to flush only bytes that are safe to
/// emit before trailer filters append their final frame. The protocol layer
/// removes it before the trailer phase begins.
#[derive(Clone, Copy, Debug)]
pub struct ResponseTrailersPending;

/// Media type and framing of the original response head, before response filters can edit it.
#[derive(Default)]
pub(crate) struct InferenceResponseHead {
    /// The media class the upstream declared. No value until the response phase runs.
    #[cfg(feature = "policy-engine")]
    media: Option<HeadMedia>,
    /// Whether the upstream response was already complete before header edits.
    #[cfg(feature = "policy-engine")]
    ended: bool,
    /// The listener is resuming the same nested stream, not a new response.
    pub(crate) handoff: bool,
}

/// Media class of an original response head.
#[cfg(feature = "policy-engine")]
#[derive(Clone, Copy, Eq, PartialEq)]
enum HeadMedia {
    /// Server-sent events.
    EventStream,
    /// Every Content-Type is binary audio, image or video.
    Opaque,
    /// Anything else, including no Content-Type.
    Other,
}

#[cfg(feature = "policy-engine")]
impl InferenceResponseHead {
    /// Capture the original response when an inference filter requested it.
    pub(crate) fn capture(ctx: &mut crate::HttpFilterContext<'_>) {
        let Some(head) = ctx.extensions.get_mut::<Self>() else {
            return;
        };
        if std::mem::take(&mut head.handoff) && head.media.is_some() {
            return;
        }
        let ended = Self::original_ends_at_headers(ctx);
        let media = ctx
            .response_header
            .as_ref()
            .map(|response| Self::classify_media(&response.headers));
        if let Some(original) = ctx.extensions.get_mut::<Self>() {
            original.ended = ended;
            original.media = media;
        }
    }

    /// Use original framing when the pipeline has captured the response.
    pub(crate) fn ends_at_headers(ctx: &crate::HttpFilterContext<'_>) -> bool {
        ctx.extensions
            .get::<Self>()
            .filter(|head| head.media.is_some())
            .map_or_else(|| Self::original_ends_at_headers(ctx), |head| head.ended)
    }

    /// Whether the final response is complete when its headers are delivered.
    fn original_ends_at_headers(ctx: &crate::HttpFilterContext<'_>) -> bool {
        let Some(response) = ctx.response_header.as_ref() else {
            return false;
        };
        if response.status.is_informational() {
            return false;
        }
        if ctx.upstream_head_ended_stream || crate::bodyless_response(response.status, &ctx.request.method) {
            return true;
        }
        if response.headers.contains_key(http::header::TRANSFER_ENCODING) {
            return false;
        }
        let mut values = response.headers.get_all(http::header::CONTENT_LENGTH).iter();
        let Some(first) = values.next() else {
            return false;
        };
        std::iter::once(first).chain(values).all(|value| {
            value
                .to_str()
                .ok()
                .is_some_and(|value| value.split(',').all(|part| part.trim() == "0"))
        })
    }

    /// Use the original media type, or the current one when invoked directly.
    pub(crate) fn is_event_stream(ctx: &crate::HttpFilterContext<'_>) -> bool {
        Self::media(ctx) == HeadMedia::EventStream
    }

    /// Whether the original head declares only binary audio, image or video.
    pub(crate) fn is_opaque_media(ctx: &crate::HttpFilterContext<'_>) -> bool {
        Self::media(ctx) == HeadMedia::Opaque
    }

    /// The captured media class, or the current head's when invoked directly.
    fn media(ctx: &crate::HttpFilterContext<'_>) -> HeadMedia {
        ctx.extensions
            .get::<Self>()
            .and_then(|head| head.media)
            .unwrap_or_else(|| {
                ctx.response_header
                    .as_ref()
                    .map_or(HeadMedia::Other, |response| Self::classify_media(&response.headers))
            })
    }

    /// Classify the declared media types of a response head.
    fn classify_media(headers: &http::HeaderMap) -> HeadMedia {
        if Self::headers_are_event_stream(headers) {
            HeadMedia::EventStream
        } else if Self::headers_are_opaque_media(headers) {
            HeadMedia::Opaque
        } else {
            HeadMedia::Other
        }
    }

    /// Whether every Content-Type is a well-formed audio, image or video type.
    ///
    /// XML and JSON structured suffixes, such as `image/svg+xml`, carry text
    /// and are not opaque.
    fn headers_are_opaque_media(headers: &http::HeaderMap) -> bool {
        let token = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&byte))
        };
        let mut values = headers.get_all(http::header::CONTENT_TYPE).iter().peekable();
        values.peek().is_some()
            && values.all(|value| {
                let Some((type_name, subtype)) = value
                    .to_str()
                    .ok()
                    .and_then(|value| value.split(';').next())
                    .and_then(|essence| essence.trim().split_once('/'))
                else {
                    return false;
                };
                let subtype = subtype.to_ascii_lowercase();
                token(type_name)
                    && token(&subtype)
                    && ["audio", "image", "video"]
                        .iter()
                        .any(|opaque| type_name.eq_ignore_ascii_case(opaque))
                    && !subtype.ends_with("+xml")
                    && !subtype.ends_with("+json")
            })
    }

    /// Whether the received headers declare the event stream media type.
    fn headers_are_event_stream(headers: &http::HeaderMap) -> bool {
        headers.get_all(http::header::CONTENT_TYPE).iter().any(|value| {
            value
                .to_str()
                .ok()
                .and_then(|value| value.split(';').next())
                .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("text/event-stream"))
        })
    }
}

/// Endpoint whose connected upstream exchange reached request forwarding.
///
/// Published by an HTTP adapter after a successful connection and request-head
/// preparation. A failed dial or a local rejection before forwarding leaves
/// it absent. A subsequent read failure remains ambiguous: the backend may
/// already have processed the request. The endpoint identity prevents a later
/// failed retry from claiming a session after an earlier attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamForwardedEndpoint(pub Arc<str>);

/// Trace ID of the exported root HTTP request span.
///
/// Published by an HTTP adapter right after it creates the root `http_request`
/// span, when the `otel` feature is compiled in and a configured exporter gave
/// the span a valid OpenTelemetry span context. Consumers that report
/// correlation IDs (such as the policy filter's request metadata) prefer it, so
/// an audit record joins the trace the collector exports instead of the
/// filter-level [`TraceContext`] trace ID, which is minted independently.
/// Absent when `otel` is off or no exporter is active; consumers fall back to
/// [`TraceContext`].
///
/// [`TraceContext`]: crate::trace_context::TraceContext
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExportedSpanTraceId(pub Arc<str>);

/// The request will not reach the cluster a router selects for it.
///
/// Published by an HTTP adapter before the request filters run, for a
/// request it serves some other way. A forward-proxy `CONNECT` dials its own
/// destination, yet its target still matches a catch-all route on a
/// listener that also reverse-proxies. Filters that learn a cluster's health
/// from request outcomes leave such a request uncounted: `circuit_breaker`
/// takes no token for it, so it can neither hold the half-open probe nor
/// close the circuit.
#[derive(Clone, Copy, Debug)]
pub struct ClusterNotContacted;

// -----------------------------------------------------------------------------
// AuthenticatedIdentity
// -----------------------------------------------------------------------------

/// Raw-credential-free identity established by a trusted authentication filter.
///
/// This is the stable, request-scoped identity contract for filters that need
/// to consume an authenticated principal without accessing the credential or
/// depending on an authentication provider's payload types. Presence means
/// authentication succeeded and produced a non-empty subject identifier; it
/// does not by itself mean that every subsequent operation was authorized.
///
/// The fields are intentionally read-only outside this crate. Only trusted
/// built-in producers can construct the value, while external filters can
/// inspect it through the getters below. The type deliberately does not
/// implement serialization so wire adapters must choose an explicit output
/// format rather than serializing authentication state wholesale.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedIdentity {
    /// Stable identifier of the authenticated subject.
    subject_id: String,
    /// Roles assigned to the authenticated subject.
    roles: BTreeSet<String>,
    /// Teams assigned to the authenticated subject.
    teams: BTreeSet<String>,
    /// Provider-mapped custom claims from the validated identity.
    custom_claims: BTreeMap<String, String>,
}

impl AuthenticatedIdentity {
    /// Construct a raw-credential-free identity from trusted, normalized parts.
    ///
    /// Returns `None` when authentication did not produce a subject ID.
    #[cfg(any(feature = "basic-auth-filter", feature = "policy-engine", test))]
    pub(crate) fn new(
        subject_id: String,
        roles: impl IntoIterator<Item = String>,
        teams: impl IntoIterator<Item = String>,
        custom_claims: impl IntoIterator<Item = (String, String)>,
    ) -> Option<Self> {
        (!subject_id.is_empty()).then(|| Self {
            subject_id,
            roles: roles.into_iter().collect(),
            teams: teams.into_iter().collect(),
            custom_claims: custom_claims.into_iter().collect(),
        })
    }

    /// Stable identifier of the authenticated subject.
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }

    /// Roles assigned to the authenticated subject.
    pub fn roles(&self) -> &BTreeSet<String> {
        &self.roles
    }

    /// Teams assigned to the authenticated subject.
    pub fn teams(&self) -> &BTreeSet<String> {
        &self.teams
    }

    /// Provider-mapped custom claims from the validated identity.
    ///
    /// Registered JWT claims and claims promoted to typed fields are excluded.
    /// Strings are preserved; other JSON values use their compact serialized
    /// form to maintain this type's string-valued contract.
    ///
    /// Wire adapters must explicitly allowlist and bound claims before
    /// serializing them outside Praxis.
    pub fn custom_claims(&self) -> &BTreeMap<String, String> {
        &self.custom_claims
    }
}

// -----------------------------------------------------------------------------
// PolicyCandidateConstraint
// -----------------------------------------------------------------------------

/// Non-empty candidate constraint emitted by the trusted policy filter.
///
/// The value is request-scoped and never originates from an HTTP header. It is
/// stored privately so only the built-in policy filter can publish it; a later
/// candidate publisher reads it through
/// [`HttpFilterContext::policy_candidate_constraint`].
///
/// [`HttpFilterContext::policy_candidate_constraint`]: crate::HttpFilterContext::policy_candidate_constraint
#[cfg(feature = "policy-engine")]
#[derive(Clone, Debug)]
pub(crate) struct PolicyCandidateConstraint(Arc<CandidateConstraintExtension>);

#[cfg(feature = "policy-engine")]
impl PolicyCandidateConstraint {
    /// Wrap a non-empty policy output for request-scoped publication.
    pub(crate) fn new(constraint: Arc<CandidateConstraintExtension>) -> Option<Self> {
        (!constraint.is_empty()).then_some(Self(constraint))
    }

    /// Borrow the policy engine's typed constraint without copying it.
    pub(crate) fn as_ref(&self) -> &CandidateConstraintExtension {
        &self.0
    }
}

// -----------------------------------------------------------------------------
// PolicyCandidatePublisherConfigured
// -----------------------------------------------------------------------------

/// Marker that the current pipeline unconditionally publishes policy candidates.
///
/// The pipeline installs this before request-body processing so the policy
/// filter can warn only when a non-empty PPE constraint would otherwise be
/// discarded. Pipeline validation guarantees that a marked publisher cannot be
/// conditional, branched, or bypassed.
#[cfg(feature = "candidate-constraints")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct PolicyCandidatePublisherConfigured;

// -----------------------------------------------------------------------------
// PolicyEligibleCandidates
// -----------------------------------------------------------------------------

/// Logical clusters remaining after policy candidate filtering.
///
/// The trusted candidate publisher creates this request-scoped value after it
/// evaluates every declared cluster with PPE's typed matcher. AI routing
/// filters can inspect its names through the request context, but cannot
/// replace the list.
#[cfg(feature = "candidate-constraints")]
#[derive(Clone, Debug)]
pub(crate) struct PolicyEligibleCandidates(Arc<[Arc<str>]>);

#[cfg(feature = "candidate-constraints")]
impl PolicyEligibleCandidates {
    /// Wrap the eligible logical cluster names for one request.
    pub(crate) fn new(clusters: Vec<Arc<str>>) -> Self {
        Self(clusters.into())
    }

    /// Borrow the names without allowing mutation of the published set.
    pub(crate) fn clusters(&self) -> &[Arc<str>] {
        &self.0
    }
}

// -----------------------------------------------------------------------------
// SelectedClusterApplication
// -----------------------------------------------------------------------------

/// Application metadata of the cluster selected
/// for this exchange.
///
/// Published once by the trusted built-in load balancer after a successful
/// upstream selection and read-only thereafter, so request, response,
/// response-body, and logging filters all observe the same values for the
/// life of the exchange. Absent when no cluster was selected or the
/// selected cluster declares no application metadata.
///
/// The identifiers are opaque to Praxis core: consuming filters interpret
/// them; Praxis defines no enum of known protocols or providers. The type
/// is deliberately crate-private with read-only getters: only the load
/// balancer constructs it (via
/// [`HttpFilterContext::publish_selected_application`]), and external
/// filters read it through
/// [`HttpFilterContext::selected_application_protocol`],
/// [`HttpFilterContext::selected_application_provider`], and
/// [`crate::HttpFilterContext::selected_input_modality_declared`].
///
/// [`HttpFilterContext::publish_selected_application`]: crate::HttpFilterContext::publish_selected_application
/// [`HttpFilterContext::selected_application_protocol`]: crate::HttpFilterContext::selected_application_protocol
/// [`HttpFilterContext::selected_application_provider`]: crate::HttpFilterContext::selected_application_provider
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SelectedClusterApplication {
    /// Opaque application protocol of the selected cluster, if tagged.
    protocol: Option<Arc<str>>,
    /// Opaque application provider of the selected cluster, if tagged.
    provider: Option<Arc<str>>,
    /// Input modalities declared for the selected cluster.
    input_modalities: Option<Arc<BTreeSet<InputModality>>>,
}

impl SelectedClusterApplication {
    /// Build selected-application metadata, if the cluster declared any.
    pub(crate) fn new(
        protocol: Option<Arc<str>>,
        provider: Option<Arc<str>>,
        input_modalities: Option<Arc<BTreeSet<InputModality>>>,
    ) -> Option<Self> {
        (protocol.is_some() || provider.is_some() || input_modalities.is_some()).then_some(Self {
            protocol,
            provider,
            input_modalities,
        })
    }

    /// Whether the selected cluster explicitly declares this input modality.
    pub(crate) fn declares(&self, modality: InputModality) -> bool {
        self.input_modalities
            .as_ref()
            .is_some_and(|modalities| modalities.contains(&modality))
    }

    /// Opaque application protocol of the selected cluster, if tagged.
    pub(crate) fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Opaque application provider of the selected cluster, if tagged.
    pub(crate) fn provider(&self) -> Option<&str> {
        self.provider.as_deref()
    }
}

// -----------------------------------------------------------------------------
// BoundUpstream
// -----------------------------------------------------------------------------

/// Logical upstream cluster bound once for the whole downstream request.
///
/// Published by the built-in `router` after it matches a route, or by a router
/// that publishes a [`RouteDecision`], in a pipeline that reads the binding
/// somewhere. Ordinary router pipelines never create this extension. Unlike
/// [`SelectedClusterApplication`], which is exchange-local and cleared between
/// IRR rounds, `BoundUpstream` stays put for the entire downstream request and
/// survives every IRR iteration, so request, bound-body, response, and logging
/// filters all see the same binding.
///
/// The identifiers are opaque to Praxis core: consuming filters interpret
/// them, and Praxis defines no list of known protocols or providers. The type
/// is crate-private with read-only getters. Only those two construct it
/// (through [`HttpFilterContext::publish_bound_upstream`]); filters read it
/// through [`HttpFilterContext::bound_cluster`],
/// [`HttpFilterContext::bound_application_protocol`], and
/// [`HttpFilterContext::bound_application_provider`]. The metadata comes from
/// the pipeline's cluster catalog, keyed by the cluster name.
///
/// The executor freezes the binding right after the first router publishes
/// it, before that router's branches run. Until then a later binding router
/// would replace it; after it, republishing the same cluster is a no-op and a
/// different cluster fails closed. Validation rejects branch publishers,
/// IRR-step publishers, and `ReEnter` paths that could run a binding router
/// again, so only the no-op case happens in a valid config.
///
/// [`RouteDecision`]: crate::RouteDecision
/// [`HttpFilterContext::publish_bound_upstream`]: crate::HttpFilterContext::publish_bound_upstream
/// [`HttpFilterContext::bound_cluster`]: crate::HttpFilterContext::bound_cluster
/// [`HttpFilterContext::bound_application_protocol`]: crate::HttpFilterContext::bound_application_protocol
/// [`HttpFilterContext::bound_application_provider`]: crate::HttpFilterContext::bound_application_provider
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BoundUpstream {
    /// Logical cluster name selected by the router.
    cluster: Arc<str>,
    /// Opaque application protocol of the bound cluster, if tagged.
    application_protocol: Option<Arc<str>>,
    /// Opaque application provider of the bound cluster, if tagged.
    application_provider: Option<Arc<str>>,
}

/// The request body a bound-upstream read-write participant produced at the
/// binding barrier.
///
/// Recorded only when a writer actually ran, so the transport forwards and
/// replays the barrier's output even if a later request filter takes or
/// replaces the buffered body. Crate-private so no filter can forge it; the
/// transport reads it through
/// [`HttpFilterContext::take_bound_request_body_rewrite`].
///
/// [`HttpFilterContext::take_bound_request_body_rewrite`]: crate::HttpFilterContext::take_bound_request_body_rewrite
#[cfg(feature = "bound-upstream-request-body")]
#[derive(Clone, Debug)]
pub(crate) struct BoundRequestBodyRewrite(pub(crate) Bytes);

/// Request-scoped marker that freezes [`BoundUpstream`] and records that the
/// once-per-request bound-body barrier has run.
#[cfg(feature = "upstream-binding")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct BoundUpstreamFrozen;

impl BoundUpstream {
    /// Build a binding for `cluster` with its catalog-resolved application
    /// metadata. The cluster name is mandatory (a route always names a
    /// cluster); protocol and provider are present only when the cluster
    /// declaration tagged them.
    #[cfg(feature = "upstream-binding")]
    pub(crate) fn new(
        cluster: Arc<str>,
        application_protocol: Option<Arc<str>>,
        application_provider: Option<Arc<str>>,
    ) -> Self {
        Self {
            cluster,
            application_protocol,
            application_provider,
        }
    }

    /// Logical cluster name selected by the router.
    pub(crate) fn cluster(&self) -> &str {
        &self.cluster
    }

    /// Opaque application protocol of the bound cluster, if tagged.
    pub(crate) fn application_protocol(&self) -> Option<&str> {
        self.application_protocol.as_deref()
    }

    /// Opaque application provider of the bound cluster, if tagged.
    pub(crate) fn application_provider(&self) -> Option<&str> {
        self.application_provider.as_deref()
    }
}

// -----------------------------------------------------------------------------
// RequestExtensions
// -----------------------------------------------------------------------------

/// Type-safe, request-scoped extension container.
///
/// Keyed by [`TypeId`], so only one value per concrete type is
/// stored. Use private newtypes to avoid collisions between
/// independent filters.
///
/// [`TypeId`]: std::any::TypeId
#[derive(Default)]
pub struct RequestExtensions {
    /// Filter-projected values shared across phases.
    values: HashMap<std::any::TypeId, Box<dyn Any + Send + Sync>>,
    /// Framework-owned invocation state, kept separate from the filter type map.
    #[cfg(feature = "chain-binding")]
    pub(crate) outbound: OutboundScope,
}

/// Scope visible only while a filter is executing.
#[cfg(feature = "chain-binding")]
#[derive(Default)]
pub(crate) struct OutboundScope {
    /// Outbound chain bound to the current filter instance.
    pub(crate) binding: Option<crate::outbound_http::BoundOutboundHttp>,
    /// Callout nesting depth of the current exchange.
    pub(crate) depth: u8,
}

#[cfg(feature = "chain-binding")]
impl OutboundScope {
    /// Install the child depth and suspend the caller's active binding.
    pub(crate) fn enter(&mut self, depth: u8) -> Self {
        std::mem::replace(self, Self { binding: None, depth })
    }
}

impl RequestExtensions {
    /// Create an empty extension container.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a typed value, replacing any previous value of the same type.
    pub fn insert<T: Send + Sync + 'static>(&mut self, val: T) {
        self.values.insert(std::any::TypeId::of::<T>(), Box::new(val));
    }

    /// Get a shared reference to a stored value by type.
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.values
            .get(&std::any::TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_ref())
    }

    /// Get an exclusive reference to a stored value by type.
    pub fn get_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
        self.values
            .get_mut(&std::any::TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_mut())
    }

    /// Get an exclusive reference to a stored value, inserting a
    /// default computed by `f` if absent.
    ///
    /// # Panics
    ///
    /// Cannot panic in practice: the value was just inserted with
    /// the correct type.
    pub fn get_or_insert_with<T: Send + Sync + 'static>(&mut self, f: impl FnOnce() -> T) -> &mut T {
        #[expect(clippy::expect_used, reason = "downcast cannot fail after typed insert")]
        self.values
            .entry(std::any::TypeId::of::<T>())
            .or_insert_with(|| Box::new(f()))
            .downcast_mut()
            .expect("type mismatch after insert")
    }

    /// Remove a stored value by type, returning it if present.
    pub fn remove<T: Send + Sync + 'static>(&mut self) -> Option<T> {
        self.values
            .remove(&std::any::TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast().ok())
            .map(|boxed| *boxed)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn authenticated_identity_exposes_stable_collections_and_getters() {
        let identity = AuthenticatedIdentity::new(
            "alice".to_owned(),
            ["writer".to_owned(), "admin".to_owned(), "admin".to_owned()],
            ["platform".to_owned()],
            [("tenant".to_owned(), "acme".to_owned())],
        )
        .expect("non-empty subject");

        assert_eq!(identity.subject_id(), "alice");
        assert_eq!(
            identity.roles().iter().map(String::as_str).collect::<Vec<_>>(),
            ["admin", "writer"],
        );
        assert_eq!(
            identity.teams().iter().map(String::as_str).collect::<Vec<_>>(),
            ["platform"]
        );
        assert_eq!(identity.custom_claims().get("tenant").map(String::as_str), Some("acme"));
    }

    #[test]
    fn authenticated_identity_rejects_empty_subject() {
        assert!(
            AuthenticatedIdentity::new(
                String::new(),
                std::iter::empty(),
                std::iter::empty(),
                std::iter::empty(),
            )
            .is_none(),
        );
    }

    #[test]
    fn default_is_empty() {
        let ext = RequestExtensions::default();
        assert!(ext.get::<String>().is_none(), "default should contain no values");
    }

    // -------------------------------------------------------------------------
    // SelectedClusterApplication Tests
    // -------------------------------------------------------------------------

    #[test]
    fn selected_cluster_application_absent_when_both_fields_absent() {
        assert!(
            SelectedClusterApplication::new(None, None, None).is_none(),
            "an untagged cluster must not produce a metadata value"
        );
    }

    #[test]
    fn selected_cluster_application_present_with_protocol_only() {
        let app = SelectedClusterApplication::new(Some(Arc::from("openai_chat_completions")), None, None)
            .expect("a protocol-only cluster should produce a value");
        assert_eq!(
            app.protocol(),
            Some("openai_chat_completions"),
            "protocol should read back"
        );
        assert!(app.provider().is_none(), "an absent provider should read back as None");
    }

    #[test]
    fn selected_cluster_application_present_with_provider_only() {
        let app = SelectedClusterApplication::new(None, Some(Arc::from("vllm")), None)
            .expect("a provider-only cluster should produce a value");
        assert!(app.protocol().is_none(), "an absent protocol should read back as None");
        assert_eq!(app.provider(), Some("vllm"), "provider should read back");
    }

    #[test]
    fn selected_cluster_application_exposes_both_fields() {
        let app = SelectedClusterApplication::new(Some(Arc::from("openai_responses")), Some(Arc::from("openai")), None)
            .expect("a fully tagged cluster should produce a value");
        assert_eq!(app.protocol(), Some("openai_responses"), "protocol should read back");
        assert_eq!(app.provider(), Some("openai"), "provider should read back");
    }

    // -------------------------------------------------------------------------
    // BoundUpstream Tests
    // -------------------------------------------------------------------------

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn bound_upstream_exposes_cluster_and_metadata() {
        let bound = BoundUpstream::new(
            Arc::from("inference-backend"),
            Some(Arc::from("openai_responses")),
            Some(Arc::from("openai")),
        );
        assert_eq!(bound.cluster(), "inference-backend", "cluster name should read back");
        assert_eq!(
            bound.application_protocol(),
            Some("openai_responses"),
            "protocol should read back"
        );
        assert_eq!(
            bound.application_provider(),
            Some("openai"),
            "provider should read back"
        );
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn bound_upstream_allows_untagged_cluster() {
        let bound = BoundUpstream::new(Arc::from("backend"), None, None);
        assert_eq!(
            bound.cluster(),
            "backend",
            "an untagged cluster still produces a binding (the cluster name is mandatory)"
        );
        assert!(
            bound.application_protocol().is_none(),
            "absent protocol reads back as None"
        );
        assert!(
            bound.application_provider().is_none(),
            "absent provider reads back as None"
        );
    }

    #[test]
    fn insert_and_get() {
        let mut ext = RequestExtensions::new();
        ext.insert(42_u32);
        assert_eq!(ext.get::<u32>(), Some(&42), "should retrieve inserted value");
    }

    #[test]
    fn insert_and_get_mut() {
        let mut ext = RequestExtensions::new();
        ext.insert("hello".to_owned());
        if let Some(val) = ext.get_mut::<String>() {
            val.push_str(" world");
        }
        assert_eq!(
            ext.get::<String>().map(String::as_str),
            Some("hello world"),
            "get_mut should allow mutation"
        );
    }

    #[test]
    fn multiple_types_coexist() {
        let mut ext = RequestExtensions::new();
        ext.insert(1_u32);
        ext.insert("text".to_owned());
        ext.insert(1.5_f64);
        assert_eq!(ext.get::<u32>(), Some(&1), "u32 should be present");
        assert_eq!(
            ext.get::<String>().map(String::as_str),
            Some("text"),
            "String should be present"
        );
        assert_eq!(ext.get::<f64>(), Some(&1.5), "f64 should be present");
    }

    #[test]
    fn insert_same_type_overwrites() {
        let mut ext = RequestExtensions::new();
        ext.insert(1_u32);
        ext.insert(2_u32);
        assert_eq!(ext.get::<u32>(), Some(&2), "second insert should overwrite first");
    }

    #[test]
    fn remove_returns_owned_value() {
        let mut ext = RequestExtensions::new();
        ext.insert(99_u32);
        let removed = ext.remove::<u32>();
        assert_eq!(removed, Some(99), "remove should return the stored value");
        assert!(ext.get::<u32>().is_none(), "value should be gone after remove");
    }

    #[test]
    fn remove_absent_returns_none() {
        let mut ext = RequestExtensions::new();
        assert!(ext.remove::<u32>().is_none(), "removing absent type should return None");
    }

    #[test]
    fn get_or_insert_with_creates_when_absent() {
        let mut ext = RequestExtensions::new();
        let val = ext.get_or_insert_with(|| 42_u32);
        assert_eq!(*val, 42, "should create value when absent");
    }

    #[test]
    fn get_or_insert_with_returns_existing() {
        let mut ext = RequestExtensions::new();
        ext.insert(10_u32);
        let val = ext.get_or_insert_with(|| 42_u32);
        assert_eq!(*val, 10, "should return existing value without calling factory");
    }

    #[test]
    fn get_wrong_type_returns_none() {
        let mut ext = RequestExtensions::new();
        ext.insert(42_u32);
        assert!(ext.get::<String>().is_none(), "wrong type should return None");
    }

    #[test]
    fn newtypes_are_independent() {
        struct FilterAState(u32);
        struct FilterBState(u32);

        let mut ext = RequestExtensions::new();
        ext.insert(FilterAState(1));
        ext.insert(FilterBState(2));

        assert_eq!(
            ext.get::<FilterAState>().map(|s| s.0),
            Some(1),
            "FilterAState should be 1"
        );
        assert_eq!(
            ext.get::<FilterBState>().map(|s| s.0),
            Some(2),
            "FilterBState should be 2"
        );
    }
}
