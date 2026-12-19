// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! What a router decided for one request, in a form caller input cannot forge.
//!
//! A router that picks a provider embeds a [`RouteDecisionPublisher`] and
//! publishes a [`RouteDecision`] through it. A filter that binds the
//! provider's credential reads the decision back with
//! [`HttpFilterContext::route_decision`]. The record never travels in
//! `filter_metadata`, which any filter can write from caller input.
//!
//! [`HttpFilterContext::route_decision`]: crate::HttpFilterContext::route_decision

#[cfg(feature = "policy-engine")]
use std::collections::HashSet;
#[cfg(any(feature = "policy-engine", feature = "upstream-binding"))]
use std::sync::OnceLock;
use std::{fmt, sync::Arc};

#[cfg(feature = "upstream-binding")]
use crate::pipeline::catalog::ClusterApplicationCatalog;
use crate::{context::HttpFilterContext, extensions::RequestExtensions};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Longest Secret name and Secret key Kubernetes accepts.
const MAX_SECRET_FIELD_BYTES: usize = 253;

/// Longest namespace name Kubernetes accepts.
const MAX_NAMESPACE_BYTES: usize = 63;

/// Longest accepted cluster, candidate, router or overlay revision name.
const MAX_LABEL_BYTES: usize = 1024; // 1 KiB

// -----------------------------------------------------------------------------
// RouteDecision
// -----------------------------------------------------------------------------

/// The upstream a router chose, and the credential that upstream needs.
///
/// ```
/// use praxis_filter::{
///     CredentialReference, CredentialRequirement, CredentialStrategy, RouteDecision,
/// };
///
/// let reference = CredentialReference::kubernetes_secret("openai-provider", "grid", "token")?;
/// let decision = RouteDecision::new(
///     "intelligent_route",
///     "openai",
///     "openai-gpt-4o",
///     CredentialRequirement::required(reference, CredentialStrategy::Bearer),
/// )?;
///
/// assert_eq!(decision.cluster(), "openai");
/// # Ok::<(), praxis_filter::RouteDecisionError>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteDecision {
    /// The router's identifier for the chosen candidate.
    candidate: Arc<str>,

    /// The cluster the request goes to.
    cluster: Arc<str>,

    /// Whether the cluster needs a credential, and which one.
    credential: CredentialRequirement,

    /// The revision of the routing overlay the choice came from.
    overlay_revision: Option<Arc<str>>,

    /// The filter type of the router that decided.
    router: Arc<str>,
}

impl RouteDecision {
    /// Record that `router` chose `candidate` in `cluster`.
    ///
    /// # Errors
    ///
    /// Returns [`RouteDecisionError::InvalidField`] when a name is empty, too
    /// long or contains a control character.
    pub fn new(
        router: &str,
        cluster: &str,
        candidate: &str,
        credential: CredentialRequirement,
    ) -> Result<Self, RouteDecisionError> {
        Ok(Self {
            candidate: label("candidate", candidate)?,
            cluster: label("cluster", cluster)?,
            credential,
            overlay_revision: None,
            router: label("router", router)?,
        })
    }

    /// The router's identifier for the chosen candidate.
    #[must_use]
    pub fn candidate(&self) -> &str {
        &self.candidate
    }

    /// The cluster the request goes to.
    #[must_use]
    pub fn cluster(&self) -> &str {
        &self.cluster
    }

    /// Whether the cluster needs a credential, and which one.
    #[must_use]
    pub fn credential(&self) -> &CredentialRequirement {
        &self.credential
    }

    /// The revision of the routing overlay the choice came from, if any.
    #[must_use]
    pub fn overlay_revision(&self) -> Option<&str> {
        self.overlay_revision.as_deref()
    }

    /// The filter type of the router that decided.
    #[must_use]
    pub fn router(&self) -> &str {
        &self.router
    }

    /// Record the overlay revision the choice came from.
    ///
    /// # Errors
    ///
    /// Returns [`RouteDecisionError::InvalidField`] as [`RouteDecision::new`]
    /// does.
    pub fn with_overlay_revision(mut self, revision: &str) -> Result<Self, RouteDecisionError> {
        self.overlay_revision = Some(label("overlay_revision", revision)?);
        Ok(self)
    }
}

/// Whether a chosen upstream needs a credential.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CredentialRequirement {
    /// The upstream takes no credential. Distinct from no decision at all.
    NotRequired,

    /// The upstream needs the credential `reference` names. Build it with
    /// [`CredentialRequirement::required`].
    #[non_exhaustive]
    Required {
        /// Names the credential, never its value.
        reference: CredentialReference,

        /// How the upstream expects the credential to be written.
        strategy: CredentialStrategy,
    },
}

impl CredentialRequirement {
    /// The upstream needs the credential `reference` names, written as
    /// `strategy`.
    #[must_use]
    pub fn required(reference: CredentialReference, strategy: CredentialStrategy) -> Self {
        Self::Required { reference, strategy }
    }
}

/// How an upstream expects its credential to be written.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum CredentialStrategy {
    /// The bare key under a vendor header.
    ApiKey,

    /// `Authorization: Bearer <token>`.
    Bearer,
}

// -----------------------------------------------------------------------------
// CredentialReference
// -----------------------------------------------------------------------------

/// The name of a credential, as routing configuration spells it.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum CredentialReference {
    /// One key of a Kubernetes Secret.
    KubernetesSecret(KubernetesSecretReference),
}

impl CredentialReference {
    /// Name `key` of the Secret `name` in `namespace`.
    ///
    /// # Errors
    ///
    /// Returns [`RouteDecisionError::InvalidField`] when Kubernetes would refuse
    /// a field: `name` must be a DNS-1123 subdomain, `namespace` a DNS-1123
    /// label, and `key` a Secret data key.
    pub fn kubernetes_secret(name: &str, namespace: &str, key: &str) -> Result<Self, RouteDecisionError> {
        Ok(Self::KubernetesSecret(KubernetesSecretReference {
            name: reference_field("name", name, is_dns_subdomain)?,
            key: reference_field("key", key, is_secret_key)?,
            namespace: reference_field("namespace", namespace, is_namespace)?,
        }))
    }
}

impl fmt::Display for CredentialReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KubernetesSecret(secret) => write!(
                f,
                "kubernetes_secret {}/{}/{}",
                secret.namespace, secret.name, secret.key
            ),
        }
    }
}

/// One key of a Kubernetes Secret.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct KubernetesSecretReference {
    /// The Secret's name.
    name: Arc<str>,

    /// The key within the Secret's data.
    key: Arc<str>,

    /// The Secret's namespace.
    namespace: Arc<str>,
}

impl KubernetesSecretReference {
    /// The Secret's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key within the Secret's data.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The Secret's namespace.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
}

// -----------------------------------------------------------------------------
// RouteDecisionPublisher
// -----------------------------------------------------------------------------

/// A router's right to publish route decisions.
///
/// Embed one, return it from [`HttpFilter::route_decision_publisher`], and
/// publish through it. Pipeline construction then places the router correctly
/// and, when a later filter reads the logical upstream binding, makes the same
/// publication bind the upstream too.
///
/// [`HttpFilter::route_decision_publisher`]: crate::HttpFilter::route_decision_publisher
#[derive(Debug, Default)]
pub struct RouteDecisionPublisher {
    /// The pipeline's cluster catalog, set only when the pipeline reads the
    /// logical binding.
    #[cfg(feature = "upstream-binding")]
    catalog: OnceLock<Arc<ClusterApplicationCatalog>>,

    /// Configured clusters this router can select, for bounded policy metrics.
    #[cfg(feature = "policy-engine")]
    credential_metric_clusters: OnceLock<HashSet<String>>,
}

impl RouteDecisionPublisher {
    /// Create a publisher for one router instance.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish `decision` and route the request to its cluster.
    ///
    /// Publishes once per pipeline run: each `iterative_request_router` step and
    /// each outbound callout starts without a decision. Nothing changes when
    /// this fails, and the router must reject the request.
    ///
    /// # Errors
    ///
    /// Returns [`RouteDecisionError::AlreadyPublished`] when the request already
    /// has a decision, and [`RouteDecisionError::BindingConflict`] when this
    /// publication would bind the logical upstream and another cluster already
    /// holds it. In a pipeline that reads no binding, an inherited one is
    /// ignored, as the built-in `router` ignores it.
    #[cfg_attr(
        not(any(feature = "upstream-binding", feature = "policy-engine")),
        expect(
            clippy::unused_self,
            reason = "the handle holds state only for binding or credential telemetry"
        )
    )]
    pub fn publish(&self, ctx: &mut HttpFilterContext<'_>, decision: RouteDecision) -> Result<(), RouteDecisionError> {
        if let Some(existing) = ctx.route_decision() {
            return Err(RouteDecisionError::AlreadyPublished {
                router: Arc::clone(&existing.router),
            });
        }
        #[cfg(feature = "upstream-binding")]
        let binds = self.try_bind_upstream(ctx, &decision)?;
        #[cfg(not(feature = "upstream-binding"))]
        let binds = false;
        ctx.cluster = Some(Arc::clone(&decision.cluster));
        #[cfg(feature = "policy-engine")]
        let configured_cluster = self
            .credential_metric_clusters
            .get()
            .is_some_and(|clusters| clusters.contains(decision.cluster()));
        ctx.extensions.insert(PublishedRouteDecision {
            decision,
            binds,
            #[cfg(feature = "policy-engine")]
            configured_cluster,
            #[cfg(feature = "policy-engine")]
            bound_credential_name: None,
        });
        Ok(())
    }

    /// Pin the router's declared cluster names when building its pipeline.
    #[cfg(feature = "policy-engine")]
    pub(crate) fn configure_credential_metric_clusters(&self, clusters: Vec<String>) {
        self.credential_metric_clusters
            .get_or_init(|| clusters.into_iter().collect());
    }

    /// Publish the logical upstream if this pipeline uses a binding.
    #[cfg(feature = "upstream-binding")]
    fn try_bind_upstream(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        decision: &RouteDecision,
    ) -> Result<bool, RouteDecisionError> {
        let Some(catalog) = self.catalog.get() else {
            return Ok(false);
        };
        if let Some(bound) = ctx.bound_cluster().filter(|bound| *bound != decision.cluster()) {
            return Err(RouteDecisionError::BindingConflict {
                attempted: Arc::clone(&decision.cluster),
                bound: Arc::from(bound),
            });
        }
        ctx.bind_upstream(Arc::clone(&decision.cluster), catalog)
            .map_err(|frozen| RouteDecisionError::BindingConflict {
                attempted: frozen.attempted,
                bound: frozen.frozen,
            })?;
        Ok(true)
    }

    /// Whether a publication also binds the logical upstream.
    #[cfg(feature = "upstream-binding")]
    pub(crate) fn binds_upstream(&self) -> bool {
        self.catalog.get().is_some()
    }

    /// Make every publication bind the logical upstream from `catalog`.
    #[cfg(feature = "upstream-binding")]
    pub(crate) fn enable_upstream_binding(&self, catalog: Arc<ClusterApplicationCatalog>) {
        if self.catalog.set(catalog).is_err() {
            tracing::debug!("upstream binding was already enabled for this route decision publisher");
        }
    }
}

// -----------------------------------------------------------------------------
// PublishedRouteDecision
// -----------------------------------------------------------------------------

/// The request's decision. Crate-private, so only [`RouteDecisionPublisher`]
/// can store one.
#[derive(Clone, Debug)]
pub(crate) struct PublishedRouteDecision {
    /// The decision.
    decision: RouteDecision,

    /// Whether publishing it bound the logical upstream.
    #[cfg_attr(
        not(feature = "policy-engine"),
        expect(dead_code, reason = "read only by the policy filter")
    )]
    binds: bool,

    /// Whether the selected cluster is among the router's declared choices.
    #[cfg(feature = "policy-engine")]
    configured_cluster: bool,

    /// The policy alias for the credential actually applied to this exchange.
    #[cfg(feature = "policy-engine")]
    bound_credential_name: Option<String>,
}

/// The decision stored for the current pipeline run.
pub(crate) fn published(extensions: &RequestExtensions) -> Option<&RouteDecision> {
    extensions
        .get::<PublishedRouteDecision>()
        .map(|stored| &stored.decision)
}

/// Whether the stored decision bound the logical upstream. A decision that
/// did not, such as one in an `iterative_request_router` step, may leave an
/// inherited binding.
#[cfg(feature = "policy-engine")]
pub(crate) fn published_binds(extensions: &RequestExtensions) -> bool {
    extensions
        .get::<PublishedRouteDecision>()
        .is_some_and(|stored| stored.binds)
}

/// The decision's cluster, if the router declared it at pipeline build time.
#[cfg(feature = "policy-engine")]
pub(crate) fn credential_metric_cluster(extensions: &RequestExtensions) -> Option<Arc<str>> {
    extensions
        .get::<PublishedRouteDecision>()
        .filter(|stored| stored.configured_cluster)
        .map(|stored| Arc::clone(&stored.decision.cluster))
}

/// Publish the alias for a credential successfully applied by the policy filter.
#[cfg(feature = "policy-engine")]
pub(crate) fn publish_bound_credential_name(extensions: &mut RequestExtensions, name: String) {
    if let Some(stored) = extensions.get_mut::<PublishedRouteDecision>() {
        stored.bound_credential_name = Some(name);
    }
}

/// Read the current pipeline run's applied credential alias.
#[cfg(feature = "policy-engine")]
pub(crate) fn bound_credential_name(extensions: &RequestExtensions) -> Option<&str> {
    extensions
        .get::<PublishedRouteDecision>()
        .and_then(|stored| stored.bound_credential_name.as_deref())
}

/// Decisions set aside while nested pipelines run, outermost first.
#[derive(Default)]
struct ParentRouteDecisions(Vec<Option<PublishedRouteDecision>>);

/// Set the decision aside, so a nested pipeline (an `iterative_request_router`
/// step or an outbound callout) neither reads it nor collides with it.
pub(crate) fn enter_nested_scope(extensions: &mut RequestExtensions) {
    let decision = extensions.remove::<PublishedRouteDecision>();
    let mut parents = extensions.remove::<ParentRouteDecisions>().unwrap_or_default();
    parents.0.push(decision);
    extensions.insert(parents);
}

/// Drop the nested pipeline's decision and restore its parent's.
pub(crate) fn restore_parent_scope(extensions: &mut RequestExtensions) {
    let Some(mut parents) = extensions.remove::<ParentRouteDecisions>() else {
        return;
    };
    let Some(decision) = parents.0.pop() else {
        return;
    };
    extensions.remove::<PublishedRouteDecision>();
    if let Some(decision) = decision {
        extensions.insert(decision);
    }
    if !parents.0.is_empty() {
        extensions.insert(parents);
    }
}

// -----------------------------------------------------------------------------
// RouteDecisionError
// -----------------------------------------------------------------------------

/// Why a route decision could not be built or published.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum RouteDecisionError {
    /// The request already has a decision.
    #[error("router '{router}' already published a route decision for this request")]
    AlreadyPublished {
        /// The router that published first.
        router: Arc<str>,
    },

    /// The request's logical upstream is bound to another cluster.
    #[error("cannot route to cluster '{attempted}': the request is bound to '{bound}'")]
    BindingConflict {
        /// The cluster the decision named.
        attempted: Arc<str>,

        /// The cluster already bound.
        bound: Arc<str>,
    },

    /// A name is empty, too long, or holds a character it may not.
    #[error("invalid route decision field '{field}'")]
    InvalidField {
        /// The refused field. Its value is left out, since it may be a
        /// mispasted secret.
        field: &'static str,
    },
}

// -----------------------------------------------------------------------------
// Validation Utilities
// -----------------------------------------------------------------------------

/// Accept a non-empty, bounded name without control characters.
fn label(field: &'static str, value: &str) -> Result<Arc<str>, RouteDecisionError> {
    let valid = !value.is_empty() && value.len() <= MAX_LABEL_BYTES && !value.chars().any(char::is_control);
    valid
        .then(|| Arc::from(value))
        .ok_or(RouteDecisionError::InvalidField { field })
}

/// Accept one field of a Kubernetes Secret reference that `is_valid` passes.
fn reference_field(
    field: &'static str,
    value: &str,
    is_valid: fn(&str) -> bool,
) -> Result<Arc<str>, RouteDecisionError> {
    is_valid(value)
        .then(|| Arc::from(value))
        .ok_or(RouteDecisionError::InvalidField { field })
}

/// Whether `name` is a DNS-1123 subdomain.
fn is_dns_subdomain(name: &str) -> bool {
    name.len() <= MAX_SECRET_FIELD_BYTES && name.split('.').all(is_dns_label)
}

/// Whether `name` is a namespace name.
fn is_namespace(name: &str) -> bool {
    name.len() <= MAX_NAMESPACE_BYTES && is_dns_label(name)
}

/// Whether `label` has DNS-1123 label form, whatever its length.
fn is_dns_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `key` is a Secret data key.
fn is_secret_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_SECRET_FIELD_BYTES
        && key != "."
        && !key.starts_with("..")
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use http::Method;

    use super::*;
    use crate::test_utils::{make_filter_context, make_request};

    #[test]
    fn publishing_routes_the_request_and_records_the_decision() {
        let request = make_request(Method::POST, "/v1/chat/completions");
        let mut ctx = make_filter_context(&request);
        let decision = required("openai").with_overlay_revision("rev-7").unwrap();

        RouteDecisionPublisher::new()
            .publish(&mut ctx, decision.clone())
            .unwrap();

        assert_eq!(
            ctx.cluster.as_deref(),
            Some("openai"),
            "the decision must select its cluster"
        );
        assert_eq!(
            ctx.route_decision(),
            Some(&decision),
            "the record must read back unchanged"
        );
        assert_eq!(decision.router(), "test_router", "the router must be named");
        assert_eq!(decision.candidate(), "openai-candidate", "the candidate must be named");
        assert_eq!(
            decision.overlay_revision(),
            Some("rev-7"),
            "the overlay revision must be kept"
        );
        assert!(
            ctx.filter_metadata.is_empty(),
            "the decision must not travel in filter metadata"
        );
    }

    #[test]
    fn a_second_publication_changes_nothing() {
        let request = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&request);
        let publisher = RouteDecisionPublisher::new();
        publisher.publish(&mut ctx, required("openai")).unwrap();

        let error = publisher.publish(&mut ctx, required("anthropic")).unwrap_err();

        assert_eq!(
            error,
            RouteDecisionError::AlreadyPublished {
                router: Arc::from("test_router")
            },
            "the error must name the first router"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("openai"), "the cluster must not move");
        assert_eq!(
            ctx.route_decision().map(RouteDecision::cluster),
            Some("openai"),
            "the record must not change"
        );
    }

    #[test]
    fn no_credential_needed_differs_from_no_decision() {
        let request = make_request(Method::GET, "/");
        let mut ctx = make_filter_context(&request);
        assert_eq!(ctx.route_decision(), None, "nothing has been decided yet");

        let decision =
            RouteDecision::new("test_router", "local", "local-1", CredentialRequirement::NotRequired).unwrap();
        RouteDecisionPublisher::new().publish(&mut ctx, decision).unwrap();

        assert_eq!(
            ctx.route_decision().map(RouteDecision::credential),
            Some(&CredentialRequirement::NotRequired),
            "a reader must see that the upstream takes no credential"
        );
    }

    #[test]
    fn malformed_fields_are_refused_without_echoing_them() {
        let oversized = "a".repeat(254);
        let long_namespace = "a".repeat(64);
        for (name, namespace, key, field) in [
            ("", "grid", "token", "name"),
            (oversized.as_str(), "grid", "token", "name"),
            ("OpenAI_Provider", "grid", "token", "name"),
            ("openai-", "grid", "token", "name"),
            ("openai..eu", "grid", "token", "name"),
            ("openai", "grid/other", "token", "namespace"),
            ("openai", "grid.other", "token", "namespace"),
            ("openai", long_namespace.as_str(), "token", "namespace"),
            ("openai", "grid", "sk live", "key"),
            ("openai", "grid", "", "key"),
            ("openai", "grid", ".", "key"),
            ("openai", "grid", "..token", "key"),
        ] {
            let error = CredentialReference::kubernetes_secret(name, namespace, key).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("invalid route decision field '{field}'"),
                "the error must name the field and leave its value out"
            );
        }
        assert_eq!(
            RouteDecision::new("test_router", "a\nb", "c", CredentialRequirement::NotRequired),
            Err(RouteDecisionError::InvalidField { field: "cluster" }),
            "a cluster with a control character must be refused"
        );
    }

    #[test]
    fn every_name_kubernetes_accepts_is_accepted() {
        let longest = "a".repeat(253);
        let longest_namespace = "a".repeat(63);
        for (name, namespace, key) in [
            ("openai.eu-1", "grid", "API_KEY.v2"),
            (longest.as_str(), longest_namespace.as_str(), longest.as_str()),
            ("0", "0", ".token"),
        ] {
            CredentialReference::kubernetes_secret(name, namespace, key).expect("a valid Secret reference");
        }
    }

    #[test]
    fn nested_scopes_hide_and_restore_the_parent_decision() {
        let mut extensions = RequestExtensions::default();
        extensions.insert(stored_decision("parent"));

        enter_nested_scope(&mut extensions);
        assert_eq!(
            stored_cluster(&extensions),
            None,
            "a nested pipeline must start undecided"
        );
        extensions.insert(stored_decision("child"));
        enter_nested_scope(&mut extensions);
        assert_eq!(stored_cluster(&extensions), None, "so must one nested inside it");

        restore_parent_scope(&mut extensions);
        assert_eq!(
            stored_cluster(&extensions),
            Some("child"),
            "the middle scope must come back"
        );
        restore_parent_scope(&mut extensions);
        assert_eq!(stored_cluster(&extensions), Some("parent"), "then the outer one");
    }

    #[cfg(feature = "policy-engine")]
    #[test]
    fn nested_scopes_hide_and_restore_the_applied_credential_alias() {
        let mut extensions = RequestExtensions::default();
        extensions.insert(stored_decision("parent"));
        publish_bound_credential_name(&mut extensions, "parent_alias".to_owned());

        enter_nested_scope(&mut extensions);
        assert_eq!(bound_credential_name(&extensions), None);
        extensions.insert(stored_decision("child"));
        publish_bound_credential_name(&mut extensions, "child_alias".to_owned());

        assert_eq!(bound_credential_name(&extensions), Some("child_alias"));
        restore_parent_scope(&mut extensions);
        assert_eq!(bound_credential_name(&extensions), Some("parent_alias"));
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn a_conflicting_binding_leaves_every_record_alone() {
        let request = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&request);
        ctx.publish_bound_upstream(Arc::from("openai"), None, None).unwrap();

        let error = binding_publisher()
            .publish(&mut ctx, required("anthropic"))
            .unwrap_err();
        assert_eq!(
            error,
            RouteDecisionError::BindingConflict {
                attempted: Arc::from("anthropic"),
                bound: Arc::from("openai"),
            },
            "the error must name both clusters"
        );
        assert_eq!(ctx.cluster, None, "the request must stay unrouted");
        assert_eq!(ctx.route_decision(), None, "no decision must be stored");
        assert_eq!(ctx.bound_cluster(), Some("openai"), "the binding must not move");
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn a_publisher_that_does_not_bind_ignores_an_inherited_binding() {
        let request = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&request);
        ctx.publish_bound_upstream(Arc::from("primary"), None, None).unwrap();
        ctx.freeze_bound_upstream();

        RouteDecisionPublisher::new()
            .publish(&mut ctx, required("fallback"))
            .unwrap();

        assert_eq!(ctx.cluster.as_deref(), Some("fallback"));
        assert_eq!(
            ctx.bound_cluster(),
            Some("primary"),
            "the parent's binding must not move"
        );
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn a_matching_frozen_binding_keeps_its_metadata() {
        let request = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&request);
        ctx.publish_bound_upstream(Arc::from("openai"), Some(Arc::from("parent_protocol")), None)
            .unwrap();
        ctx.freeze_bound_upstream();

        binding_publisher().publish(&mut ctx, required("openai")).unwrap();

        assert_eq!(
            ctx.bound_application_protocol(),
            Some("parent_protocol"),
            "a frozen binding must keep the metadata it was frozen with"
        );
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn without_a_catalog_nothing_is_bound() {
        let request = make_request(Method::POST, "/");
        let mut ctx = make_filter_context(&request);

        RouteDecisionPublisher::new()
            .publish(&mut ctx, required("openai"))
            .unwrap();

        assert_eq!(ctx.bound_cluster(), None, "a credential-only pipeline must not bind");
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn required(cluster: &str) -> RouteDecision {
        let reference = CredentialReference::kubernetes_secret("provider", "grid", "token").unwrap();
        RouteDecision::new(
            "test_router",
            cluster,
            &format!("{cluster}-candidate"),
            CredentialRequirement::required(reference, CredentialStrategy::Bearer),
        )
        .unwrap()
    }

    /// An unpublished test fixture for simulating nested scope state.
    fn stored_decision(cluster: &str) -> PublishedRouteDecision {
        PublishedRouteDecision {
            decision: required(cluster),
            binds: false,
            #[cfg(feature = "policy-engine")]
            configured_cluster: false,
            #[cfg(feature = "policy-engine")]
            bound_credential_name: None,
        }
    }

    /// The cluster in the current route decision fixture.
    fn stored_cluster(extensions: &RequestExtensions) -> Option<&str> {
        extensions
            .get::<PublishedRouteDecision>()
            .map(|published| published.decision.cluster())
    }

    #[cfg(feature = "upstream-binding")]
    fn binding_publisher() -> RouteDecisionPublisher {
        let publisher = RouteDecisionPublisher::new();
        publisher.enable_upstream_binding(Arc::new(ClusterApplicationCatalog::default()));
        publisher
    }
}
