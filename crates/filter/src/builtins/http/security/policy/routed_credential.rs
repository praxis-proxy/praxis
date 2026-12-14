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
    praxis_policy_core::{assertions::Direction, config::PolicyConfig, error::PluginViolation},
};

use super::{
    assertions::assertion_levels,
    error::{http_authz_rejection, json_rpc_error_rejection, llm_deny_rejection},
    request_headers,
};
use crate::{
    CredentialReference, CredentialRequirement, CredentialStrategy, FilterError, HttpFilterContext, Rejection,
    RouteDecision,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The router, the request and the logical binding disagree on the cluster.
const CLUSTER_MISMATCH_CODE: &str = "credential.cluster_mismatch";

/// The engine's code for a bind that could not run.
const BIND_UNAVAILABLE_CODE: &str = "credential.bind_unavailable";

/// The engine's code for a reference no mapping row declares.
const REFERENCE_UNDECLARED_CODE: &str = "credential.reference_undeclared";

/// The router needs a credential on a route that did not opt in.
const ROUTE_NOT_ENABLED_CODE: &str = "credential.route_not_enabled";

/// The engine's code for a value that cannot be sent as a header.
const SECRET_UNAVAILABLE_CODE: &str = "credential.secret_unavailable";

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

    /// Remove every caller credential the policy knows of.
    pub(super) fn strip(&self, ctx: &mut HttpFilterContext<'_>) {
        remove_all(ctx, &self.caller_headers);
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

/// Refuse a decision that no longer names where the request goes.
pub(super) fn check_cluster(ctx: &HttpFilterContext<'_>) -> Result<(), Refusal> {
    let Some(decided) = ctx.route_decision().map(RouteDecision::cluster) else {
        return Ok(());
    };
    let bound = ctx.bound_cluster();
    if ctx.cluster.as_deref() == Some(decided) && bound.is_none_or(|cluster| cluster == decided) {
        return Ok(());
    }
    tracing::warn!(
        target: "policy.filter",
        decided,
        selected = ctx.cluster.as_deref(),
        bound,
        "the router's decision does not match the request's cluster; refusing its credential"
    );
    Err(refused(CLUSTER_MISMATCH_CODE))
}

/// The denial for a request whose plugin contexts an earlier dispatch lost.
pub(super) fn bind_unavailable() -> Refusal {
    refused(BIND_UNAVAILABLE_CODE)
}

/// The denial for a router that needs a credential where no route allows one.
pub(super) fn route_not_enabled() -> Refusal {
    refused(ROUTE_NOT_ENABLED_CODE)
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
            PolicyReference::kubernetes_secret(secret.name(), secret.namespace(), secret.key())
                .map_err(|_error| refused(REFERENCE_UNDECLARED_CODE))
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

/// A 503 denial that names no credential.
fn refused(code: &str) -> Refusal {
    let details = [("http.status".to_owned(), serde_json::json!(503))].into();
    Box::new(PluginViolation::new(code, REFUSED_REASON).with_details(details))
}

// -----------------------------------------------------------------------------
// Outcome
// -----------------------------------------------------------------------------

/// Remove the caller's credentials, then set the provider's.
pub(super) fn apply(ctx: &mut HttpFilterContext<'_>, binding: &CredentialBinding) -> Result<(), Refusal> {
    remove_all(ctx, binding.removals());
    let Some((name, value)) = binding.header() else {
        return Ok(());
    };
    let (Ok(name), Ok(mut value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) else {
        return Err(refused(SECRET_UNAVAILABLE_CODE));
    };
    value.set_sensitive(true);
    request_headers::set(ctx, name, value);
    Ok(())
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
