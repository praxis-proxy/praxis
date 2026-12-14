// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Refuse rule paths that a canonicalizing listener would never deliver.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use super::inline_clusters::{STEP_BEARING_FILTER, extract_indexed_step_filters};
use crate::{
    config::{
        BranchChainConfig, ChainRef, Condition, FilterChainConfig, FilterEntry, Listener, PathNormalization,
        ProtocolKind,
    },
    errors::ProxyError,
    path::{PathCanonError, canonicalize_path},
};

/// A configured rule path and where in its chain it was read from.
struct RulePath {
    /// Key path within the chain, such as `filters[0].routes[1].path_prefix`.
    key: String,
    /// The configured path.
    path: String,
}

/// Refuse a route, classifier or condition path that a canonicalizing HTTP
/// listener would never deliver, so no rule silently stops matching and lets
/// requests fall through to a looser one. Each such listener checks every
/// chain it reaches, directly or through named branches; `none` listeners
/// check nothing.
pub(super) fn validate_canonical_rule_paths(
    chains: &[FilterChainConfig],
    listeners: &[Listener],
) -> Result<(), ProxyError> {
    let by_name: HashMap<&str, &FilterChainConfig> = chains.iter().map(|chain| (chain.name.as_str(), chain)).collect();
    let canonical = listeners.iter().filter(|listener| {
        listener.protocol == ProtocolKind::Http && listener.path_normalization() == PathNormalization::Canonical
    });
    for listener in canonical {
        let mut pending = listener.filter_chains.clone();
        let mut seen = HashSet::new();
        while let Some(name) = pending.pop() {
            let Some(chain) = by_name.get(name.as_str()).filter(|_| seen.insert(name.clone())) else {
                continue;
            };
            let mut paths = Vec::new();
            condition_paths("conditions", &chain.conditions, &mut paths);
            for (idx, entry) in chain.filters.iter().enumerate() {
                entry_paths(&name, &format!("filters[{idx}]"), entry, &mut paths, &mut pending)?;
            }
            for rule in &paths {
                check_path(listener, &name, rule)?;
            }
        }
    }
    Ok(())
}

/// Filters whose config holds a list of rules matched against the request
/// path: the filter type, the list key, and each rule's path keys.
const PATH_RULE_FILTERS: &[(&str, &str, &[&str])] = &[
    ("router", "routes", &["path", "path_prefix"]),
    ("head_classifier", "rules", &["path_prefix"]),
];

/// Collect the condition and rule paths of the entry at key path `at`,
/// recursing into inline branch chains and iterative-router steps; named
/// branch chains are queued.
fn entry_paths(
    chain_name: &str,
    at: &str,
    entry: &FilterEntry,
    paths: &mut Vec<RulePath>,
    pending: &mut Vec<String>,
) -> Result<(), ProxyError> {
    condition_paths(&format!("{at}.conditions"), &entry.conditions, paths);
    rule_list_paths(at, entry, paths);
    for (branch_idx, branch) in entry.branch_chains.iter().flatten().enumerate() {
        branch_paths(
            chain_name,
            &format!("{at}.branch_chains[{branch_idx}]"),
            branch,
            paths,
            pending,
        )?;
    }
    if entry.filter_type == STEP_BEARING_FILTER {
        for (step_idx, filters) in extract_indexed_step_filters(chain_name, entry)? {
            for (idx, nested) in filters.iter().enumerate() {
                let nested_at = format!("{at}.steps[{step_idx}].filters[{idx}]");
                entry_paths(chain_name, &nested_at, nested, paths, pending)?;
            }
        }
    }
    Ok(())
}

/// Collect the paths of a branch's inline chains and queue its named ones.
fn branch_paths(
    chain_name: &str,
    at: &str,
    branch: &BranchChainConfig,
    paths: &mut Vec<RulePath>,
    pending: &mut Vec<String>,
) -> Result<(), ProxyError> {
    for (chain_idx, chain_ref) in branch.chains.iter().enumerate() {
        match chain_ref {
            ChainRef::Named(name) => pending.push(name.clone()),
            ChainRef::Inline { filters, .. } => {
                for (idx, nested) in filters.iter().enumerate() {
                    let nested_at = format!("{at}.chains[{chain_idx}].filters[{idx}]");
                    entry_paths(chain_name, &nested_at, nested, paths, pending)?;
                }
            },
        }
    }
    Ok(())
}

/// Collect the path keys of each rule in a `router` or `head_classifier`
/// rule list.
fn rule_list_paths(at: &str, entry: &FilterEntry, paths: &mut Vec<RulePath>) {
    for &(filter_type, list_key, path_keys) in PATH_RULE_FILTERS {
        let Some(serde_yaml::Value::Sequence(rules)) =
            entry.config.get(list_key).filter(|_| entry.filter_type == filter_type)
        else {
            continue;
        };
        for (idx, rule) in rules.iter().enumerate() {
            for key in path_keys {
                if let Some(path) = rule.get(key).and_then(serde_yaml::Value::as_str) {
                    paths.push(RulePath {
                        key: format!("{at}.{list_key}[{idx}].{key}"),
                        path: path.to_owned(),
                    });
                }
            }
        }
    }
}

/// Collect the `path` and `path_prefix` of every `when`/`unless` condition
/// in the list at key path `at`.
fn condition_paths(at: &str, conditions: &[Condition], paths: &mut Vec<RulePath>) {
    for (idx, condition) in conditions.iter().enumerate() {
        let (kind, matcher) = match condition {
            Condition::When(matcher) => ("when", matcher),
            Condition::Unless(matcher) => ("unless", matcher),
        };
        for (key, path) in [("path", &matcher.path), ("path_prefix", &matcher.path_prefix)] {
            if let Some(path) = path {
                paths.push(RulePath {
                    key: format!("{at}[{idx}].{kind}.{key}"),
                    path: path.clone(),
                });
            }
        }
    }
}

/// Refuse `rule` unless `listener` would deliver its path unchanged.
fn check_path(listener: &Listener, chain_name: &str, rule: &RulePath) -> Result<(), ProxyError> {
    let reason = match canonicalize_path(&rule.path, listener.escaped_slashes()) {
        Ok(Cow::Borrowed(_)) => return Ok(()),
        Ok(Cow::Owned(canonical)) => format!("use '{canonical}' instead"),
        Err(err) => {
            let fix = match err {
                PathCanonError::EscapedSeparator => "set 'escaped_slashes: keep' on the listener to accept it",
                PathCanonError::Backslash | PathCanonError::MalformedEscape | PathCanonError::DotDot => {
                    "write the path without it"
                },
            };
            format!("{err}, which the listener refuses, so this rule can never match; {fix}")
        },
    };
    Err(ProxyError::Config(format!(
        "listener '{}', chain '{chain_name}', {}: rule path '{}' is not canonical; {reason}",
        listener.name, rule.key, rule.path
    )))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, reason = "tests use expect for brevity")]
mod tests {
    use crate::config::Config;

    /// A config whose `main` chain holds `filters`, used by a listener per
    /// entry in `listener_settings` (extra listener YAML, may be empty).
    fn config(listener_settings: &[&str], filters: &str) -> String {
        let listeners: String = listener_settings
            .iter()
            .enumerate()
            .map(|(idx, settings)| {
                format!("  - name: l{idx}\n    address: \"127.0.0.1:1808{idx}\"\n    filter_chains: [main]\n{settings}")
            })
            .collect();
        format!("listeners:\n{listeners}filter_chains:\n  - name: main\n    filters:\n{filters}")
    }

    /// A router filter entry with one route line (`path:` or `path_prefix:`).
    fn router(route: &str) -> String {
        format!("      - filter: router\n        routes:\n          - {route}\n            cluster: web\n")
    }

    /// Settings line for `path_normalization: none`.
    const NONE: &str = "    path_normalization: none\n";

    /// Settings line for `escaped_slashes: keep`.
    const KEEP: &str = "    escaped_slashes: keep\n";

    /// Load `yaml` and return the refusal message.
    fn load_err(yaml: &str) -> String {
        Config::from_yaml(yaml)
            .expect_err("config should be refused")
            .to_string()
    }

    #[test]
    fn non_canonical_route_prefix_fails_under_default_listener() {
        let err = load_err(&config(&[""], &router("path_prefix: \"/caf%c3%a9\"")));
        assert!(
            err.contains("listener 'l0', chain 'main', filters[0].routes[0].path_prefix: rule path '/caf%c3%a9'"),
            "error names listener, chain, key path and path: {err}"
        );
        assert!(
            err.contains("use '/caf%C3%A9' instead"),
            "error gives canonical form: {err}"
        );
    }

    #[test]
    fn non_canonical_head_classifier_prefix_fails_under_default_listener() {
        let filters = "      - filter: head_classifier\n        rules:\n          - path_prefix: \"//x\"\n            class: restricted\n";
        let err = load_err(&config(&[""], filters));
        assert!(
            err.contains("filters[0].rules[0].path_prefix: rule path '//x'") && err.contains("use '/x' instead"),
            "head_classifier rule path is checked: {err}"
        );
    }

    #[test]
    fn non_canonical_exact_route_path_fails_under_default_listener() {
        let err = load_err(&config(&[""], &router("path: \"/a/./b\"")));
        assert!(
            err.contains("filters[0].routes[0].path:") && err.contains("use '/a/b' instead"),
            "error gives key path and canonical form: {err}"
        );
    }

    #[test]
    fn non_canonical_condition_path_fails_under_default_listener() {
        let filters =
            "      - filter: headers\n        conditions:\n          - when:\n              path_prefix: \"//admin\"\n";
        let err = load_err(&config(&[""], filters));
        assert!(
            err.contains("filters[0].conditions[0].when.path_prefix:") && err.contains("use '/admin' instead"),
            "condition path is checked: {err}"
        );
    }

    #[test]
    fn non_canonical_chain_condition_path_fails_under_default_listener() {
        let yaml = config(&[""], "      - filter: headers\n").replace(
            "  - name: main\n",
            "  - name: main\n    conditions:\n      - unless:\n          path: \"/%61dmin\"\n",
        );
        let err = load_err(&yaml);
        assert!(
            err.contains("chain 'main', conditions[0].unless.path:") && err.contains("use '/admin' instead"),
            "chain condition path is checked: {err}"
        );
    }

    #[test]
    fn chain_used_only_by_none_listeners_loads() {
        Config::from_yaml(&config(&[NONE, NONE], &router("path_prefix: \"/caf%c3%a9\"")))
            .expect("a chain used only by none listeners is not checked");
    }

    #[test]
    fn chain_shared_by_none_and_default_listener_is_checked() {
        let err = load_err(&config(&[NONE, ""], &router("path_prefix: \"//x\"")));
        assert!(err.contains("listener 'l1'"), "the default listener is named: {err}");
    }

    #[test]
    fn uppercase_escaped_slash_fails_under_reject_and_loads_under_keep() {
        let route = router("path_prefix: \"/a%2Fb\"");
        let err = load_err(&config(&[""], &route));
        assert!(
            err.contains("can never match") && err.contains("escaped_slashes: keep"),
            "reject refuses %2F and names the fix: {err}"
        );
        Config::from_yaml(&config(&[KEEP], &route)).expect("keep listener accepts uppercase %2F");
    }

    #[test]
    fn lowercase_escaped_slash_fails_under_reject_and_keep() {
        let route = router("path_prefix: \"/a%2fb\"");
        let err = load_err(&config(&[""], &route));
        assert!(err.contains("can never match"), "reject refuses %2f: {err}");
        let keep_err = load_err(&config(&[KEEP], &route));
        assert!(
            keep_err.contains("use '/a%2Fb' instead"),
            "keep wants uppercase hex: {keep_err}"
        );
    }

    #[test]
    fn route_in_inline_branch_chain_is_checked() {
        let filters = "      - filter: headers\n        branch_chains:\n          - name: br\n            chains:\n              - name: inl\n                filters:\n                  - filter: router\n                    routes:\n                      - path_prefix: \"//x\"\n                        cluster: web\n      - filter: static_response\n        status: 200\n";
        let err = load_err(&config(&[""], filters));
        assert!(
            err.contains("filters[0].branch_chains[0].chains[0].filters[0].routes[0].path_prefix:")
                && err.contains("use '/x' instead"),
            "inline branch route is checked: {err}"
        );
    }

    #[test]
    fn chain_reached_through_named_branch_is_checked() {
        let main = config(
            &[""],
            "      - filter: headers\n        branch_chains:\n          - name: br\n            chains: [side]\n      - filter: static_response\n        status: 200\n",
        );
        let yaml = format!("{main}  - name: side\n    filters:\n{}", router("path_prefix: \"//x\""));
        let err = load_err(&yaml);
        assert!(
            err.contains("chain 'side', filters[0].routes[0].path_prefix:") && err.contains("use '/x' instead"),
            "named branch chain is checked: {err}"
        );
    }

    #[test]
    fn route_in_iterative_router_step_is_checked() {
        let filters = "      - filter: iterative_request_router\n        initial_step: one\n        steps:\n          - name: one\n            filters:\n              - filter: router\n                routes:\n                  - path_prefix: \"//x\"\n                    cluster: web\n            on_result:\n              - default: true\n                done: true\n";
        let err = load_err(&config(&[""], filters));
        assert!(
            err.contains("filters[0].steps[0].filters[0].routes[0].path_prefix:") && err.contains("use '/x' instead"),
            "step route is checked: {err}"
        );
    }

    #[test]
    fn error_key_path_counts_filters_and_rules() {
        let filters = "      - filter: headers\n      - filter: router\n        routes:\n          - path_prefix: \"/ok\"\n            cluster: web\n          - path: \"//x\"\n            cluster: web\n";
        let err = load_err(&config(&[""], filters));
        assert!(
            err.contains("filters[1].routes[1].path: rule path '//x'"),
            "key path counts from zero across filters and rules: {err}"
        );
    }

    #[test]
    fn dot_dot_route_fails_with_never_matches() {
        let err = load_err(&config(&[""], &router("path_prefix: \"/a/%2e%2e/b\"")));
        assert!(
            err.contains("'/a/%2e%2e/b'")
                && err.contains("dot-dot")
                && err.contains("can never match")
                && err.contains("write the path without it"),
            "dot-dot path can never match: {err}"
        );
    }

    #[test]
    fn canonical_paths_load() {
        Config::from_yaml(&config(&[""], &router("path_prefix: \"/caf%C3%A9/a\"")))
            .expect("canonical route path loads");
    }
}
