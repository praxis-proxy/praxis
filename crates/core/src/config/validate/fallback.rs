// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Validation for `fallback_cluster` (health-based failover).
//!
//! Failover is single-hop: a cluster's `fallback_cluster` names another
//! cluster in the same inline `clusters:` list, and that target must not
//! declare a `fallback_cluster` of its own. Both clusters must match a
//! same-named top-level `health_check` declaration with the same endpoint
//! set, because the shared `HealthRegistry` is keyed by cluster name and
//! built only from top-level declarations.

use std::collections::HashMap;

use super::inline_clusters::endpoints_match;
use crate::{config::Cluster, errors::ProxyError};

// -----------------------------------------------------------------------------
// Per-scope validation
// -----------------------------------------------------------------------------

/// Validate every `fallback_cluster` reference in one inline `clusters:`
/// list.
///
/// Checked per scope (the list declared by a single `load_balancer` /
/// `tcp_load_balancer` filter entry, including scopes nested in inline
/// branch chains and `iterative_request_router` steps, and bound outbound
/// chains):
///
/// - the target must exist in the same list and must not be the cluster's own name;
/// - the target must not declare a `fallback_cluster` of its own (fallback chains are not supported);
/// - source and target must declare identical `application_protocol` and `application_provider`;
/// - source and target must each match a same-named top-level cluster with a `health_check` and the same endpoint set.
///
/// `top_level` is the config's top-level `clusters:` list. Inline references
/// are resolved (and their endpoints filled) before this runs, so a member
/// that omits `endpoints` compares equal to its declaration.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] on any of the above violations.
pub(super) fn validate_fallback_clusters(
    context: &str,
    clusters: &[Cluster],
    top_level: &[Cluster],
) -> Result<(), ProxyError> {
    let by_name: HashMap<&str, &Cluster> = clusters
        .iter()
        .map(|cluster| (cluster.name.as_ref(), cluster))
        .collect();

    for cluster in clusters {
        if cluster.fallback_cluster.is_some() {
            validate_fallback_edge(context, cluster, &by_name, top_level)?;
        }
    }

    Ok(())
}

/// Validate one cluster's `fallback_cluster` edge.
fn validate_fallback_edge(
    context: &str,
    cluster: &Cluster,
    by_name: &HashMap<&str, &Cluster>,
    top_level: &[Cluster],
) -> Result<(), ProxyError> {
    let Some(fallback) = cluster.fallback_cluster.as_deref() else {
        return Ok(());
    };

    if fallback == cluster.name.as_ref() {
        return Err(ProxyError::Config(format!(
            "{context}: cluster '{}': fallback_cluster cannot reference itself",
            cluster.name
        )));
    }

    let Some(target) = by_name.get(fallback) else {
        return Err(ProxyError::Config(format!(
            "{context}: cluster '{}': fallback_cluster '{fallback}' is not defined in the same cluster list",
            cluster.name
        )));
    };

    if target.fallback_cluster.is_some() {
        return Err(ProxyError::Config(format!(
            "{context}: cluster '{fallback}': fallback_cluster chains are not supported; \
             '{fallback}' is the fallback of '{}' and must not declare its own fallback_cluster",
            cluster.name
        )));
    }

    validate_edge_protocol_match(context, cluster, target)?;
    validate_member_health_declaration(context, cluster, top_level)?;
    validate_member_health_declaration(context, target, top_level)
}

/// Require identical `application_protocol` / `application_provider` across
/// one fallback edge.
fn validate_edge_protocol_match(context: &str, source: &Cluster, target: &Cluster) -> Result<(), ProxyError> {
    if source.http.application_protocol != target.http.application_protocol {
        return Err(ProxyError::Config(format!(
            "{context}: fallback edge '{}' -> '{}': application_protocol mismatch ({:?} vs {:?})",
            source.name, target.name, source.http.application_protocol, target.http.application_protocol
        )));
    }
    if source.http.application_provider != target.http.application_provider {
        return Err(ProxyError::Config(format!(
            "{context}: fallback edge '{}' -> '{}': application_provider mismatch ({:?} vs {:?})",
            source.name, target.name, source.http.application_provider, target.http.application_provider
        )));
    }
    Ok(())
}

/// Require one fallback member to match a same-named top-level declaration
/// with a `health_check` and the same endpoint set.
///
/// Failover judges an inline cluster only through the name-keyed
/// `HealthRegistry`, which is built from top-level declarations: without a
/// matching declaration the member's health is never tracked, and with a
/// divergent endpoint set its verdicts describe the wrong endpoints.
fn validate_member_health_declaration(
    context: &str,
    member: &Cluster,
    top_level: &[Cluster],
) -> Result<(), ProxyError> {
    let Some(declared) = top_level
        .iter()
        .find(|declared| declared.name == member.name && declared.health_check.is_some())
    else {
        return Err(ProxyError::Config(format!(
            "{context}: fallback cluster '{}' has no matching top-level health_check declaration",
            member.name
        )));
    };
    if !endpoints_match(&member.endpoints, &declared.endpoints) {
        return Err(ProxyError::Config(format!(
            "{context}: cluster '{}' endpoint set does not match its top-level health \
             declaration's endpoint set",
            member.name
        )));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Config-wide rules
// -----------------------------------------------------------------------------

/// Validate the config-wide failover rule: `fallback_cluster` is rejected on
/// top-level declarations. The per-scope rules
/// ([`validate_fallback_clusters`]) run with the inline-cluster validation
/// pass.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] on a top-level `fallback_cluster`.
pub(super) fn validate_failover(clusters: &[Cluster]) -> Result<(), ProxyError> {
    for cluster in clusters {
        if cluster.fallback_cluster.is_some() {
            return Err(ProxyError::Config(format!(
                "cluster '{}': fallback_cluster is not valid on a top-level cluster declaration; \
                 it is valid only on an inline load_balancer/tcp_load_balancer routing cluster",
                cluster.name
            )));
        }
    }
    Ok(())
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
    clippy::needless_raw_strings,
    clippy::needless_raw_string_hashes,
    reason = "tests use unwrap/expect/indexing/raw strings for brevity"
)]
mod tests {
    use crate::config::Config;

    /// Base config: a `main` chain with a `load_balancer` whose inline
    /// `clusters:` block is spliced in, plus a top-level `clusters:` block
    /// (health declarations) also spliced in.
    fn config_with(inline_clusters_yaml: &str, top_level_clusters_yaml: &str) -> String {
        format!(
            r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: load_balancer
        clusters:
{inline_clusters_yaml}
clusters:
{top_level_clusters_yaml}
"#
        )
    }

    const HEALTH_CHECK: &str = "    health_check:\n      type: tcp\n";

    /// Top-level health declarations for `a` (10.0.0.1) and `b` (10.0.0.2).
    fn health_declarations_a_b() -> String {
        format!(
            "  - name: a\n    endpoints: [\"10.0.0.1:80\"]\n{HEALTH_CHECK}  - name: b\n    endpoints: [\"10.0.0.2:80\"]\n{HEALTH_CHECK}"
        )
    }

    #[test]
    fn accept_fallback_cluster_valid_local_target() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: b\n          - name: b\n            endpoints: [\"10.0.0.2:80\"]\n",
            &health_declarations_a_b(),
        );
        Config::from_yaml(&yaml).expect("valid local fallback target should be accepted");
    }

    #[test]
    fn reject_fallback_cluster_missing_target() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: missing\n",
            "  - name: a\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n",
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("is not defined in the same cluster list"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_fallback_cluster_self_reference() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: a\n",
            "  - name: a\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n",
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(err.to_string().contains("cannot reference itself"), "got: {err}");
    }

    #[test]
    fn reject_two_hop_fallback_chain() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: b\n          - name: b\n            endpoints: [\"10.0.0.2:80\"]\n            fallback_cluster: c\n          - name: c\n            endpoints: [\"10.0.0.3:80\"]\n",
            "  - name: a\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n  - name: b\n    endpoints: [\"10.0.0.2:80\"]\n    health_check:\n      type: tcp\n  - name: c\n    endpoints: [\"10.0.0.3:80\"]\n    health_check:\n      type: tcp\n",
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("fallback_cluster chains are not supported"),
            "a fallback target with its own fallback_cluster must be rejected: {err}"
        );
    }

    #[test]
    fn reject_top_level_fallback_cluster() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n",
            "  - name: a\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n    fallback_cluster: b\n  - name: b\n    endpoints: [\"10.0.0.2:80\"]\n",
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("not valid on a top-level cluster declaration"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_mismatched_application_protocol_on_fallback_edge() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: b\n            http:\n              application_protocol: openai_chat_completions\n          - name: b\n            endpoints: [\"10.0.0.2:80\"]\n",
            &health_declarations_a_b(),
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(err.to_string().contains("application_protocol mismatch"), "got: {err}");
    }

    #[test]
    fn reject_mismatched_application_provider_on_fallback_edge() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: b\n            http:\n              application_provider: vllm\n          - name: b\n            endpoints: [\"10.0.0.2:80\"]\n",
            &health_declarations_a_b(),
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(err.to_string().contains("application_provider mismatch"), "got: {err}");
    }

    #[test]
    fn reject_fallback_member_without_top_level_health_declaration() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: b\n          - name: b\n            endpoints: [\"10.0.0.2:80\"]\n",
            "  - name: a\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n",
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string()
                .contains("'b' has no matching top-level health_check declaration"),
            "fallback member 'b' with no top-level health declaration must be rejected: {err}"
        );
    }

    #[test]
    fn reject_fallback_member_with_mismatched_endpoints() {
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: b\n          - name: b\n            endpoints: [\"10.0.0.99:80\"]\n",
            &health_declarations_a_b(),
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("does not") && err.to_string().contains("match"),
            "got: {err}"
        );
    }

    #[test]
    fn accept_fallback_member_that_omits_endpoints() {
        // A member that omits `endpoints` gets them filled from its top-level
        // declaration before fallback validation runs, so it must pass.
        let yaml = config_with(
            "          - name: a\n            endpoints: [\"10.0.0.1:80\"]\n            fallback_cluster: b\n          - name: b\n",
            &health_declarations_a_b(),
        );
        Config::from_yaml(&yaml).expect("an endpoint-less reference to the declaration must pass");
    }

    /// Inline `a -> b` failover clusters, indented to sit under a filter's
    /// `clusters:` key at `indent` spaces.
    fn inline_a_to_b(indent: usize, b_address: &str) -> String {
        let pad = " ".repeat(indent);
        format!(
            "{pad}- name: a\n{pad}  endpoints: [\"10.0.0.1:80\"]\n{pad}  fallback_cluster: b\n{pad}- name: b\n{pad}  endpoints: [\"{b_address}\"]\n"
        )
    }

    #[test]
    fn tcp_load_balancer_scope_enforces_health_contract() {
        let yaml = format!(
            "listeners:\n  - name: db\n    address: \"127.0.0.1:15432\"\n    protocol: tcp\n    filter_chains: [tcp]\nfilter_chains:\n  - name: tcp\n    filters:\n      - filter: tcp_load_balancer\n        clusters:\n{}clusters:\n{}",
            inline_a_to_b(10, "10.0.0.99:80"),
            health_declarations_a_b()
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("tcp_load_balancer") && err.to_string().contains("endpoint set does not"),
            "tcp_load_balancer fallback members must meet the health contract: {err}"
        );
    }

    #[test]
    fn branch_chain_scope_enforces_health_contract() {
        let yaml = format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:18080\"\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: headers\n        request_add:\n          - name: x-a\n            value: b\n        branch_chains:\n          - name: br\n            chains:\n              - name: inline-sub\n                filters:\n                  - filter: load_balancer\n                    clusters:\n{}            rejoin: next\nclusters:\n  - name: a\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n",
            inline_a_to_b(22, "10.0.0.2:80")
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("inline-sub") && err.to_string().contains("'b' has no matching"),
            "fallback members inside inline branch chains must meet the health contract: {err}"
        );
    }

    #[test]
    fn iterative_router_step_scope_enforces_health_contract() {
        let yaml = format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:18080\"\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: iterative_request_router\n        steps:\n          - name: call\n            filters:\n              - filter: load_balancer\n                clusters:\n{}clusters:\n  - name: a\n    endpoints: [\"10.0.0.1:80\"]\n    health_check:\n      type: tcp\n",
            inline_a_to_b(18, "10.0.0.2:80")
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("'b' has no matching"),
            "fallback members inside iterative_request_router steps must meet the health contract: {err}"
        );
    }
}
