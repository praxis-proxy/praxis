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
    CredentialBinding, CredentialPlan, CredentialReference as PolicyReference, CredentialSelector,
    CredentialStrategy as PolicyStrategy,
    praxis_policy_core::{
        assertions::Direction,
        config::PolicyConfig,
        credential_plan::{
            CREDENTIAL_BIND_UNAVAILABLE_CODE, CREDENTIAL_CLUSTER_MISMATCH_CODE, CREDENTIAL_DECISION_MISSING_CODE,
            CREDENTIAL_DESTINATION_NOT_ALLOWED_CODE, CREDENTIAL_REFERENCE_AMBIGUOUS_CODE,
            CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE, CREDENTIAL_REFERENCE_UNDECLARED_CODE,
            CREDENTIAL_ROUTE_NOT_ENABLED_CODE, CREDENTIAL_SECRET_UNAVAILABLE_CODE, CREDENTIAL_STRATEGY_MISMATCH_CODE,
            CredentialBindResult,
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
    RouteDecision, route_decision,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Fixed client text: a credential denial never says which credential.
const REFUSED_REASON: &str = "the provider credential could not be used";

/// Metric for completed routed credential binding decisions.
const BINDS_TOTAL: &str = "praxis_policy_credential_binds_total";

/// The selected credential was applied to the request.
const BOUND: &str = "bound";

/// No credential was required by the selected route.
pub(super) const NOT_REQUIRED: &str = "not_required";

/// A bind plugin returned a code outside the standard credential outcomes.
const BIND_DENIED: &str = "credential.bind_denied";

/// A bind did not resolve a policy secret alias.
const NO_SECRET: &str = "<none>";

/// No configured cluster could be attributed to this bind.
const NO_CLUSTER: &str = "<unknown>";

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
        .filter(|_| route_decision::published_binds(&ctx.extensions));
    if ctx.cluster.as_deref() == Some(decided) && bound.is_none_or(|cluster| cluster == decided) {
        return Ok(());
    }
    Err(refused(CREDENTIAL_CLUSTER_MISMATCH_CODE))
}

/// The denial for a bind this filter could not prepare.
pub(super) fn bind_unavailable() -> Refusal {
    refused(CREDENTIAL_BIND_UNAVAILABLE_CODE)
}

/// The denial for a router that needs a credential where no route allows one.
pub(super) fn route_not_enabled() -> Refusal {
    refused(CREDENTIAL_ROUTE_NOT_ENABLED_CODE)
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
                .map_err(|_error| refused(CREDENTIAL_REFERENCE_UNDECLARED_CODE))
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

/// Apply the engine's result, then record the effective outcome and alias.
pub(super) fn finish(ctx: &mut HttpFilterContext<'_>, result: CredentialBindResult) -> Result<(), Refusal> {
    state_mut(ctx).restore_table(result.context_table);
    let applied = result
        .outcome
        .map_err(Box::new)
        .and_then(|binding| apply(ctx, &binding));
    let outcome = match &applied {
        Ok(Some(_)) => BOUND,
        Ok(None) => NOT_REQUIRED,
        Err(refusal) => denial_outcome(&refusal.code),
    };
    record(ctx, result.audit.secret.as_deref(), outcome);
    let header = applied?;
    if let Some(name) = result.audit.secret.filter(|_| header.is_some()) {
        route_decision::publish_bound_credential_name(&mut ctx.extensions, name);
    }
    state_mut(ctx).credential.header = header;
    Ok(())
}

/// Remove the caller's credentials, then set the provider's, returning the
/// header it was set in.
fn apply(ctx: &mut HttpFilterContext<'_>, binding: &CredentialBinding) -> Result<Option<HeaderName>, Refusal> {
    remove_all(ctx, binding.removals());
    let Some((name, value)) = binding.header() else {
        return Ok(None);
    };
    let (Ok(name), Ok(mut value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) else {
        return Err(refused(CREDENTIAL_SECRET_UNAVAILABLE_CODE));
    };
    value.set_sensitive(true);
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

/// Record an early refusal that occurred before the engine selected a secret.
pub(super) fn record_refusal(ctx: &HttpFilterContext<'_>, refusal: &PluginViolation) {
    record(ctx, None, denial_outcome(&refusal.code));
}

/// Bound arbitrary plugin denial codes to the host's fixed outcome set.
fn denial_outcome(code: &str) -> &'static str {
    match code {
        CREDENTIAL_BIND_UNAVAILABLE_CODE => CREDENTIAL_BIND_UNAVAILABLE_CODE,
        CREDENTIAL_CLUSTER_MISMATCH_CODE => CREDENTIAL_CLUSTER_MISMATCH_CODE,
        CREDENTIAL_DECISION_MISSING_CODE => CREDENTIAL_DECISION_MISSING_CODE,
        CREDENTIAL_DESTINATION_NOT_ALLOWED_CODE => CREDENTIAL_DESTINATION_NOT_ALLOWED_CODE,
        CREDENTIAL_REFERENCE_AMBIGUOUS_CODE => CREDENTIAL_REFERENCE_AMBIGUOUS_CODE,
        CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE => CREDENTIAL_REFERENCE_NOT_ALLOWED_CODE,
        CREDENTIAL_REFERENCE_UNDECLARED_CODE => CREDENTIAL_REFERENCE_UNDECLARED_CODE,
        CREDENTIAL_ROUTE_NOT_ENABLED_CODE => CREDENTIAL_ROUTE_NOT_ENABLED_CODE,
        CREDENTIAL_SECRET_UNAVAILABLE_CODE => CREDENTIAL_SECRET_UNAVAILABLE_CODE,
        CREDENTIAL_STRATEGY_MISMATCH_CODE => CREDENTIAL_STRATEGY_MISMATCH_CODE,
        _ => BIND_DENIED,
    }
}

/// Count and audit the final bind outcome using only configured names and fixed outcomes.
pub(super) fn record(ctx: &HttpFilterContext<'_>, secret: Option<&str>, outcome: &'static str) {
    let cluster = route_decision::credential_metric_cluster(&ctx.extensions)
        .map_or_else(|| metrics::SharedString::from(NO_CLUSTER), metrics::SharedString::from);
    let secret = secret.map_or_else(|| metrics::SharedString::from(NO_SECRET), |name| name.to_owned().into());
    tracing::info!(target: "policy.filter", outcome, cluster = cluster.as_ref(), secret = secret.as_ref(), "routed provider credential");
    metrics::counter!(BINDS_TOTAL, "cluster" => cluster, "secret" => secret, "outcome" => outcome).increment(1);
}
