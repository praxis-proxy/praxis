// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Binds the credential of the provider a router chose.
//!
//! Policy is evaluated before routing, so an allow only returns a plan. This
//! filter keeps the plan and, in its own `on_request`, gives the engine the
//! router's [`RouteDecision`]. The engine answers with the one header to set or
//! a coded denial.

use std::collections::BTreeSet;

use http::{HeaderName, HeaderValue};
use ppe::{
    CredentialAudit, CredentialBinding, CredentialPlan, CredentialReference as PolicyReference, CredentialSelector,
    CredentialStrategy as PolicyStrategy,
    praxis_policy_core::{
        assertions::Direction,
        config::PolicyConfig,
        credential_plan::{
            CREDENTIAL_BIND_UNAVAILABLE_CODE, CREDENTIAL_CLUSTER_MISMATCH_CODE, CREDENTIAL_REFERENCE_UNDECLARED_CODE,
            CREDENTIAL_ROUTE_NOT_ENABLED_CODE, CREDENTIAL_SECRET_UNAVAILABLE_CODE,
        },
        error::PluginViolation,
    },
};

use super::{
    assertions::assertion_levels,
    construction::credential_source_headers,
    error::{http_authz_rejection, json_rpc_error_rejection, llm_deny_rejection},
    request_headers,
    request_state::state_mut,
};
use crate::{
    CredentialReference, CredentialRequirement, CredentialStrategy, FilterError, HttpFilterContext, Rejection,
    RouteDecision,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Fixed client text: a credential denial never says which credential.
const REFUSED_REASON: &str = "the provider credential could not be used";

/// Header prefix the AI extension filters own.
const MCP_HEADER_PREFIX: &str = "x-mcp-";

// -----------------------------------------------------------------------------
// CredentialContract
// -----------------------------------------------------------------------------

/// What a policy's `request.credential` blocks mean for this filter.
pub(super) struct CredentialContract {
    /// Caller headers any level removes, lowercase.
    caller_headers: BTreeSet<String>,

    /// Whether any level opts in with `allow:`.
    opted_in: bool,

    /// Headers the policy's own plugins read a caller credential from.
    source_headers: BTreeSet<String>,
}

impl CredentialContract {
    /// Collect every level's block, or `None` when the policy has none.
    ///
    /// # Errors
    ///
    /// Fails when a mapping presents a credential on a header Praxis reserves.
    pub(super) fn from_config(config: &PolicyConfig) -> Result<Option<Self>, FilterError> {
        let mut contract = None;
        let blocks = assertion_levels(config)
            .filter_map(|level| Direction::Request.block_of(level))
            .filter_map(|block| block.credential.as_ref());
        for block in blocks {
            for row in block.mapping.iter().flatten() {
                refuse_reserved(row.present.header())?;
            }
            let found: &mut Self = contract.get_or_insert_with(|| Self {
                caller_headers: BTreeSet::new(),
                opted_in: false,
                source_headers: credential_source_headers(config),
            });
            found.caller_headers.extend(block.caller_headers());
            found.opted_in |= block.allow.is_some();
        }
        Ok(contract)
    }

    /// Whether any level opts in with `allow:`.
    pub(super) fn opted_in(&self) -> bool {
        self.opted_in
    }

    /// Every caller header any level removes, lowercase.
    pub(super) fn caller_headers(&self) -> &BTreeSet<String> {
        &self.caller_headers
    }

    /// Whether any level removes this (already lowercased) caller header.
    pub(super) fn strips(&self, lowercase: &str) -> bool {
        self.caller_headers.contains(lowercase)
    }

    /// Remove every caller credential the policy knows of.
    pub(super) fn strip(&self, ctx: &mut HttpFilterContext<'_>) {
        remove_all(ctx, &self.caller_headers);
        self.strip_sources(ctx);
    }

    /// Remove the headers this policy read a caller credential from.
    pub(super) fn strip_sources(&self, ctx: &mut HttpFilterContext<'_>) {
        remove_all(ctx, &self.source_headers);
    }
}

/// Refuse a presentation header that only Praxis may write.
fn refuse_reserved(header: &str) -> Result<(), FilterError> {
    let lowercase = header.to_ascii_lowercase();
    if praxis_core::reserved_headers::is_reserved(&lowercase) || lowercase.starts_with(MCP_HEADER_PREFIX) {
        return Err(format!(
            "policy: a `request.credential` mapping presents a credential on `{header}`, a header \
             prefix reserved for Praxis; use the provider's own header"
        )
        .into());
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// CredentialState
// -----------------------------------------------------------------------------

/// Where one request's credential is between evaluation and routing.
#[derive(Default)]
pub(super) struct CredentialState {
    /// Caller headers the bind removes, lowercase.
    deferred: BTreeSet<String>,

    /// The header the bound credential was set in.
    pub(super) header: Option<HeaderName>,

    /// The plan the allow returned, until it is bound.
    pub(super) plan: Option<CredentialPlan>,

    /// How the evaluated request expects a denial.
    pub(super) reply: ReplyFormat,
}

/// How a denial raised after evaluation reaches the client.
#[derive(Default)]
pub(super) enum ReplyFormat {
    /// A plain HTTP response.
    #[default]
    Http,

    /// An inference error envelope.
    Inference,

    /// A JSON-RPC error that echoes this request id.
    JsonRpc(serde_json::Value),
}

impl ReplyFormat {
    /// Render `violation` for the client.
    pub(super) fn reject(&self, violation: &PluginViolation) -> Rejection {
        match self {
            Self::Http => http_authz_rejection(Some(violation)),
            Self::Inference => llm_deny_rejection(Some(violation)),
            Self::JsonRpc(id) => json_rpc_error_rejection(Some(violation), id),
        }
    }
}

// -----------------------------------------------------------------------------
// Decision
// -----------------------------------------------------------------------------

/// Why a credential was not bound. Safe to show a client.
pub(super) type Refusal = Box<PluginViolation>;

/// Whether the router chose an upstream that needs a credential.
pub(super) fn requires_credential(decision: Option<&RouteDecision>) -> bool {
    matches!(
        decision.map(RouteDecision::credential),
        Some(CredentialRequirement::Required { .. })
    )
}

/// Refuse a decision that no longer names where the request goes. The
/// logical binding counts only when the decision set it.
pub(super) fn check_cluster(ctx: &HttpFilterContext<'_>) -> Result<(), Refusal> {
    let Some(decided) = ctx.route_decision().map(RouteDecision::cluster) else {
        return Ok(());
    };
    let bound = ctx
        .bound_cluster()
        .filter(|_| crate::route_decision::published_binds(&ctx.extensions));
    if ctx.cluster.as_deref() == Some(decided) && bound.is_none_or(|cluster| cluster == decided) {
        return Ok(());
    }
    tracing::warn!(
        target: "policy.filter",
        outcome = CREDENTIAL_CLUSTER_MISMATCH_CODE,
        decided,
        selected = ctx.cluster.as_deref(),
        bound,
        "the router's decision does not match the request's cluster; refusing its credential"
    );
    Err(refused(CREDENTIAL_CLUSTER_MISMATCH_CODE))
}

/// The denial for a bind this filter could not prepare.
pub(super) fn bind_unavailable(cause: &str) -> Refusal {
    log_refusal(CREDENTIAL_BIND_UNAVAILABLE_CODE, cause)
}

/// The denial for a router that needs a credential where no route allows one.
pub(super) fn route_not_enabled() -> Refusal {
    log_refusal(
        CREDENTIAL_ROUTE_NOT_ENABLED_CODE,
        "the router requires a credential that no allow covers here; an MCP session method needs an http route that allows one",
    )
}

/// Put the router's choice in the engine's terms.
pub(super) fn selector(decision: Option<&RouteDecision>) -> Result<CredentialSelector, Refusal> {
    let Some(decision) = decision else {
        return Ok(CredentialSelector::NoDecision);
    };
    match decision.credential() {
        CredentialRequirement::NotRequired => Ok(CredentialSelector::NotRequired),
        CredentialRequirement::Required { reference, strategy } => Ok(CredentialSelector::credential(
            policy_reference(reference)?,
            policy_strategy(*strategy),
            decision.cluster(),
        )),
    }
}

/// The engine's form of a router's reference. One the engine cannot express
/// cannot have been declared either.
fn policy_reference(reference: &CredentialReference) -> Result<PolicyReference, Refusal> {
    match reference {
        CredentialReference::KubernetesSecret(secret) => {
            PolicyReference::kubernetes_secret(secret.name(), secret.namespace(), secret.key()).map_err(|_error| {
                log_refusal(
                    CREDENTIAL_REFERENCE_UNDECLARED_CODE,
                    "the engine cannot express the reference",
                )
            })
        },
    }
}

/// The engine's form of a router's strategy.
fn policy_strategy(strategy: CredentialStrategy) -> PolicyStrategy {
    match strategy {
        CredentialStrategy::ApiKey => PolicyStrategy::ApiKey,
        CredentialStrategy::Bearer => PolicyStrategy::Bearer,
    }
}

/// Log a refusal the engine never saw, under the field its audit records use.
fn log_refusal(code: &'static str, cause: &str) -> Refusal {
    tracing::warn!(target: "policy.filter", outcome = code, cause, "refusing the provider credential");
    refused(code)
}

/// A 503 denial that names no credential.
fn refused(code: &str) -> Refusal {
    let details = [("http.status".to_owned(), serde_json::json!(503))].into();
    Box::new(PluginViolation::new(code, REFUSED_REASON).with_details(details))
}

// -----------------------------------------------------------------------------
// Outcome
// -----------------------------------------------------------------------------

/// Remove the caller's credentials, then set the provider's, returning the
/// header it was set in.
pub(super) fn apply(
    ctx: &mut HttpFilterContext<'_>,
    binding: &CredentialBinding,
) -> Result<Option<HeaderName>, Refusal> {
    remove_all(ctx, binding.removals());
    let Some((name, value)) = binding.header() else {
        return Ok(None);
    };
    let (Ok(name), Ok(mut value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) else {
        return Err(log_refusal(
            CREDENTIAL_SECRET_UNAVAILABLE_CODE,
            "the value is not a legal header",
        ));
    };
    value.set_sensitive(true);
    #[cfg(any(feature = "chain-binding", feature = "fallback-cluster"))]
    if let Some(cluster) = &ctx.cluster {
        ctx.extensions
            .get_or_insert_with(crate::extensions::QueuedCredentialClusters::default)
            .record(cluster);
    }
    request_headers::set(ctx, name.clone(), value);
    Ok(Some(name))
}

/// Remove the bound header from a response that echoes it, so the provider's
/// key never reaches the client.
pub(super) fn strip_echo(ctx: &mut HttpFilterContext<'_>, name: &HeaderName) {
    let removed = ctx
        .response_header
        .as_mut()
        .is_some_and(|response| response.headers.remove(name).is_some());
    if removed {
        ctx.response_headers_modified = true;
        tracing::debug!(target: "policy.filter", header = %name, "removed an echoed provider credential");
    }
}

/// Leave the removal of a caller header to the bind.
pub(super) fn defer_removal(ctx: &mut HttpFilterContext<'_>, lowercase: &str) {
    state_mut(ctx).credential.deferred.insert(lowercase.to_owned());
}

/// Remove the caller headers whose removal was left to the bind.
pub(super) fn remove_deferred(ctx: &mut HttpFilterContext<'_>) {
    let names = std::mem::take(&mut state_mut(ctx).credential.deferred);
    remove_all(ctx, &names);
}

/// Remove each representable header in `names`.
fn remove_all(ctx: &mut HttpFilterContext<'_>, names: &BTreeSet<String>) {
    for name in names.iter().filter_map(|name| HeaderName::try_from(name.as_str()).ok()) {
        request_headers::remove(ctx, name);
    }
}

/// Log which credential a request was given or refused, never its value.
pub(super) fn log_audit(decision: Option<&RouteDecision>, audit: &CredentialAudit) {
    tracing::info!(
        target: "policy.filter",
        outcome = %audit.outcome,
        generation = audit.generation,
        router = decision.map(RouteDecision::router),
        cluster = decision.map(RouteDecision::cluster),
        candidate = decision.map(RouteDecision::candidate),
        overlay_revision = decision.and_then(RouteDecision::overlay_revision),
        reference = audit.reference.as_deref(),
        secret = audit.secret.as_deref(),
        provider_kind = audit.provider_kind.as_deref(),
        provider_ref = audit.provider_ref.as_deref(),
        refused_by = audit.refused_by.as_ref().map(|violation| violation.code.as_str()),
        refused_reason = audit.refused_by.as_ref().map(|violation| violation.reason.as_str()),
        "routed provider credential"
    );
}
