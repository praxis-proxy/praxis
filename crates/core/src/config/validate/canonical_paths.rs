// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Refuse rule paths that are not canonical on a `path_normalization:
//! canonical` listener, and list the path rules the check leaves unchecked.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fmt,
};

use super::inline_clusters::{STEP_BEARING_FILTER, extract_indexed_step_filters};
use crate::{
    config::{
        BranchChainConfig, ChainRef, Condition, Config, FilterChainConfig, FilterEntry, Listener, PathNormalization,
        ProtocolKind,
    },
    errors::ProxyError,
    path::{CanonicalPaths, EscapedSlashes, PathCanonError, canonicalize_path},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Filters whose config holds a list of rules matched against the request
/// path: the filter type, the list key, and each rule's path keys.
const PATH_RULE_FILTERS: &[(&str, &str, &[&str])] = &[
    ("router", "routes", &["path", "path_prefix"]),
    ("head_classifier", "rules", &["path_prefix"]),
];

/// Filters that set the rewritten path the `router` matches instead of the
/// request path. A filter outside this list that sets the rewritten path is
/// not detected, so a router behind it is still checked.
const REWRITE_FILTERS: &[&str] = &["path_rewrite", "url_rewrite"];

/// Filters that match request paths with selectors this check cannot read:
/// rewrite patterns and the `policy` filter's `http:` routes.
const OPAQUE_PATH_FILTERS: &[&str] = &["path_rewrite", "url_rewrite", "policy"];

// -----------------------------------------------------------------------------
// Validation
// -----------------------------------------------------------------------------

/// Refuse a route, classifier or condition path that a canonical HTTP
/// listener would never deliver, so no rule silently stops matching and lets
/// requests fall through to a looser one.
///
/// Each canonical listener checks every chain it reaches, directly or through
/// named branches, under its own `escaped_slashes` and `path_parameters`
/// settings. Router rules are not checked on a listener that reaches a
/// `path_rewrite` or `url_rewrite`, because the router then matches the
/// rewritten path, not the request path.
pub(super) fn validate_canonical_rule_paths(
    chains: &[FilterChainConfig],
    listeners: &[Listener],
) -> Result<(), ProxyError> {
    let by_name: HashMap<&str, &FilterChainConfig> = chains.iter().map(|chain| (chain.name.as_str(), chain)).collect();
    for listener in listeners {
        let Some(paths) = listener.canonical_paths() else {
            continue;
        };
        let found = collect_listener_paths(listener, &by_name)?;
        for rule in found.paths.iter().filter(|rule| !(rule.routed && found.rewrites)) {
            check_path(listener, paths, rule)?;
        }
    }
    Ok(())
}

/// Refuse a path that `filter`, built for `listener`, matches against the
/// request path, when the canonical listener would never deliver it.
///
/// For selectors read from a built filter rather than the chain config, such
/// as managed-WebSocket reservations, policy `http:` routes and `access_log`
/// condition paths. `key` names the selector within the filter and `matcher`
/// says how it matches, which shapes the suggested fix. A listener that is
/// not canonical accepts any path.
///
/// # Errors
///
/// Returns [`ProxyError::Config`] naming the listener, filter, key and path,
/// with the spelling to use instead.
pub fn validate_filter_rule_path(
    listener: &Listener,
    filter: &str,
    key: &str,
    path: &str,
    matcher: PathSelectorMatch,
) -> Result<(), ProxyError> {
    let Some(paths) = listener.canonical_paths() else {
        return Ok(());
    };
    let rule = RulePath {
        source: RuleSource::Filter(filter.to_owned()),
        key: key.to_owned(),
        path: path.to_owned(),
        matcher,
        routed: false,
    };
    check_path(listener, paths, &rule)
}

// -----------------------------------------------------------------------------
// Diagnostics
// -----------------------------------------------------------------------------

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the path-rule diagnostics live next to the check they report on"
)]
impl Config {
    /// For each canonical HTTP listener that reaches a `path_rewrite` or
    /// `url_rewrite`, the router rules the check skipped that it would have
    /// refused, each as `chain '<name>', <key> '<path>'`. Listeners with no
    /// such rule are left out.
    pub fn unchecked_router_paths(&self) -> Vec<(&str, Vec<String>)> {
        self.http_listener_paths(PathNormalization::Canonical)
            .filter_map(|(listener, found)| {
                let paths = listener.canonical_paths()?;
                let skipped: Vec<String> = found
                    .paths
                    .iter()
                    .filter(|rule| found.rewrites && rule.routed && check_path(listener, paths, rule).is_err())
                    .map(|rule| format!("{}, {} '{}'", rule.source, rule.key, rule.path))
                    .collect();
                (!skipped.is_empty()).then_some((listener.name.as_str(), skipped))
            })
            .collect()
    }

    /// Names of the HTTP listeners left at `path_normalization: none` whose
    /// chains match request paths: a router, `head_classifier` or condition
    /// path other than the catch-all `/`, a rewrite or a `policy` filter.
    pub fn listeners_with_unchecked_path_rules(&self) -> Vec<&str> {
        self.http_listener_paths(PathNormalization::None)
            .filter(|(_, found)| found.opaque || found.paths.iter().any(|rule| !rule.matches_everything()))
            .map(|(listener, _)| listener.name.as_str())
            .collect()
    }

    /// Each HTTP listener set to `mode`, with the rule paths it reaches.
    fn http_listener_paths(&self, mode: PathNormalization) -> impl Iterator<Item = (&Listener, Collected)> {
        let by_name: HashMap<&str, &FilterChainConfig> = self
            .filter_chains
            .iter()
            .map(|chain| (chain.name.as_str(), chain))
            .collect();
        self.listeners
            .iter()
            .filter(move |listener| listener.protocol == ProtocolKind::Http && listener.path_normalization() == mode)
            .filter_map(move |listener| Some((listener, collect_listener_paths(listener, &by_name).ok()?)))
    }
}

// -----------------------------------------------------------------------------
// Types
// -----------------------------------------------------------------------------

/// A configured rule path and where it was read from.
struct RulePath {
    /// Where the rule was read from.
    source: RuleSource,

    /// Key path within the chain, such as `filters[0].routes[1].path_prefix`.
    key: String,

    /// The configured path.
    path: String,

    /// How the rule matches the path.
    matcher: PathSelectorMatch,

    /// Whether the rule is a router rule, which matches a rewritten path
    /// when one is set.
    routed: bool,
}

/// Where a rule path was read from.
enum RuleSource {
    /// A filter chain's config, by chain name.
    Chain(String),

    /// A built filter, by filter name.
    Filter(String),
}

impl fmt::Display for RuleSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(name) => write!(f, "chain '{name}'"),
            Self::Filter(name) => write!(f, "filter '{name}'"),
        }
    }
}

/// How a path selector matches the request path, which decides the spelling
/// a refused selector is told to use instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathSelectorMatch {
    /// An exact path.
    Exact,

    /// A segment prefix on a rule that also takes an exact `path`, such as a
    /// `router` route's `path_prefix`.
    Prefix,

    /// A segment prefix on a rule that takes no exact path, such as a
    /// `head_classifier` rule's `path_prefix` or an `access_log`
    /// `conditions.paths` entry.
    PrefixOnly,
}

impl PathSelectorMatch {
    /// The matcher for `key` on a rule whose path keys are `path_keys`.
    fn for_key(key: &str, path_keys: &[&str]) -> Self {
        match (key == "path_prefix", path_keys.contains(&"path")) {
            (false, _) => Self::Exact,
            (true, true) => Self::Prefix,
            (true, false) => Self::PrefixOnly,
        }
    }
}

impl RulePath {
    /// Whether the rule is a catch-all prefix (`""` or `/`), which no
    /// spelling of a path can escape.
    fn matches_everything(&self) -> bool {
        self.matcher != PathSelectorMatch::Exact && self.path.strip_suffix('/').unwrap_or(&self.path).is_empty()
    }
}

/// What collecting one listener's chains found.
#[derive(Default)]
struct Collected {
    /// Named chains still to visit.
    pending: Vec<String>,

    /// Rule paths found so far.
    paths: Vec<RulePath>,

    /// Whether any reached filter rewrites the path.
    rewrites: bool,

    /// Whether any reached filter matches paths this check cannot read.
    opaque: bool,
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Collect the rule paths of every chain `listener` reaches.
fn collect_listener_paths(
    listener: &Listener,
    by_name: &HashMap<&str, &FilterChainConfig>,
) -> Result<Collected, ProxyError> {
    let mut found = Collected {
        pending: listener.filter_chains.clone(),
        ..Collected::default()
    };
    let mut seen = HashSet::new();
    while let Some(name) = found.pending.pop() {
        let Some(chain) = by_name.get(name.as_str()).filter(|_| seen.insert(name.clone())) else {
            continue;
        };
        condition_paths(&name, "conditions", &chain.conditions, &mut found);
        for (idx, entry) in chain.filters.iter().enumerate() {
            entry_paths(&name, &format!("filters[{idx}]"), entry, &mut found)?;
        }
    }
    Ok(found)
}

/// Collect the condition and rule paths of the entry at key path `at`,
/// recursing into inline branch chains and iterative-router steps; named
/// branch chains are queued.
fn entry_paths(chain: &str, at: &str, entry: &FilterEntry, found: &mut Collected) -> Result<(), ProxyError> {
    found.rewrites |= REWRITE_FILTERS.contains(&entry.filter_type.as_str());
    found.opaque |= OPAQUE_PATH_FILTERS.contains(&entry.filter_type.as_str());
    condition_paths(chain, &format!("{at}.conditions"), &entry.conditions, found);
    rule_list_paths(chain, at, entry, found);
    for (branch_idx, branch) in entry.branch_chains.iter().flatten().enumerate() {
        branch_paths(chain, &format!("{at}.branch_chains[{branch_idx}]"), branch, found)?;
    }
    if entry.filter_type == STEP_BEARING_FILTER {
        for (step_idx, filters) in extract_indexed_step_filters(chain, entry)? {
            for (idx, nested) in filters.iter().enumerate() {
                entry_paths(chain, &format!("{at}.steps[{step_idx}].filters[{idx}]"), nested, found)?;
            }
        }
    }
    Ok(())
}

/// Collect the paths of a branch's inline chains and queue its named ones.
fn branch_paths(chain: &str, at: &str, branch: &BranchChainConfig, found: &mut Collected) -> Result<(), ProxyError> {
    for (chain_idx, chain_ref) in branch.chains.iter().enumerate() {
        match chain_ref {
            ChainRef::Named(name) => found.pending.push(name.clone()),
            ChainRef::Inline { filters, .. } => {
                for (idx, nested) in filters.iter().enumerate() {
                    entry_paths(
                        chain,
                        &format!("{at}.chains[{chain_idx}].filters[{idx}]"),
                        nested,
                        found,
                    )?;
                }
            },
        }
    }
    Ok(())
}

/// Collect the path keys of each rule in a `router` or `head_classifier`
/// rule list.
fn rule_list_paths(chain: &str, at: &str, entry: &FilterEntry, found: &mut Collected) {
    for &(filter_type, list_key, path_keys) in PATH_RULE_FILTERS {
        let Some(serde_yaml::Value::Sequence(rules)) =
            entry.config.get(list_key).filter(|_| entry.filter_type == filter_type)
        else {
            continue;
        };
        for (idx, rule) in rules.iter().enumerate() {
            for key in path_keys {
                if let Some(path) = rule.get(key).and_then(serde_yaml::Value::as_str) {
                    found.paths.push(RulePath {
                        source: RuleSource::Chain(chain.to_owned()),
                        key: format!("{at}.{list_key}[{idx}].{key}"),
                        path: path.to_owned(),
                        matcher: PathSelectorMatch::for_key(key, path_keys),
                        routed: filter_type == "router",
                    });
                }
            }
        }
    }
}

/// Collect the `path` and `path_prefix` of every `when`/`unless` condition
/// in the list at key path `at`.
fn condition_paths(chain: &str, at: &str, conditions: &[Condition], found: &mut Collected) {
    for (idx, condition) in conditions.iter().enumerate() {
        let (kind, matcher) = match condition {
            Condition::When(matcher) => ("when", matcher),
            Condition::Unless(matcher) => ("unless", matcher),
        };
        for (key, path) in [("path", &matcher.path), ("path_prefix", &matcher.path_prefix)] {
            if let Some(path) = path {
                found.paths.push(RulePath {
                    source: RuleSource::Chain(chain.to_owned()),
                    key: format!("{at}[{idx}].{kind}.{key}"),
                    path: path.clone(),
                    matcher: PathSelectorMatch::for_key(key, &["path", "path_prefix"]),
                    routed: false,
                });
            }
        }
    }
}

/// Refuse `rule` unless `listener`, admitting paths under `paths`, would
/// deliver its path unchanged.
fn check_path(listener: &Listener, paths: CanonicalPaths, rule: &RulePath) -> Result<(), ProxyError> {
    let reason = if rule.path.contains('?') {
        "a path selector never sees the query string; remove it".to_owned()
    } else if let Some(byte) = undeliverable_byte(&rule.path) {
        format!(
            "a request path never carries {:?}, so this rule can never match; write it as %{byte:02X}",
            char::from(byte)
        )
    } else {
        match paths.canonicalize(&rule.path) {
            Ok(Cow::Borrowed(_)) => return Ok(()),
            Ok(Cow::Owned(canonical)) => replacement(rule, &canonical),
            Err(err) => format!(
                "{err}, which the listener refuses, so this rule can never match; {}",
                fix(rule, paths, err)
            ),
        }
    };
    Err(ProxyError::Config(format!(
        "listener '{}', {}, {}: rule path '{}' is not canonical; {reason}",
        listener.name, rule.source, rule.key, rule.path
    )))
}

/// The spelling to use instead of `rule`, whose canonical form is
/// `canonical`. A prefix matcher ignores one trailing `/`, so a prefix whose
/// matched part canonicalizes to a path ending in `/` has no prefix spelling
/// that matches the same canonical requests, except the root `/`, which
/// matches everything either way. An exact `path` is offered only when the
/// rule type takes one.
fn replacement(rule: &RulePath, canonical: &str) -> String {
    let matched = rule.path.strip_suffix('/').unwrap_or(&rule.path);
    match canonicalize_path(matched, EscapedSlashes::Keep) {
        Ok(base) if rule.matcher != PathSelectorMatch::Exact && base.ends_with('/') && base != "/" => {
            let base = base.replace('\'', "''");
            let subtree = base.strip_suffix('/').filter(|rest| !rest.is_empty()).unwrap_or("/");
            if rule.matcher == PathSelectorMatch::Prefix {
                return format!(
                    "no path_prefix matches the same requests once paths are canonical; use path: '{base}' for that \
                     path alone, or path_prefix: '{subtree}' for everything under it"
                );
            }
            let (field, spelling) = prefix_only_spelling(&rule.key, subtree);
            format!(
                "no {field} matches the same requests once paths are canonical; this rule takes no exact path; \
                 {spelling} matches everything under it"
            )
        },
        Ok(_) | Err(_) => format!("use '{}' instead", canonical.replace('\'', "''")),
    }
}

/// The field a prefix-only selector at `key` is written under, and `subtree`
/// spelled as that field takes it: `path_prefix: '/a'` for a scalar key, or
/// `paths: ['/a']` for an entry of a list such as `conditions.paths[0]`.
fn prefix_only_spelling(key: &str, subtree: &str) -> (String, String) {
    let field = key.rsplit('.').next().unwrap_or(key);
    match field.split_once('[') {
        Some((list, _)) => (format!("{list} entry"), format!("{list}: ['{subtree}']")),
        None => (field.to_owned(), format!("{field}: '{subtree}'")),
    }
}

/// The first byte of `path` that the request parser never delivers in a
/// path: a control byte, space, `#`, `<`, `>` or `` ` ``. Other ASCII, such
/// as `"`, `{` or `|`, can arrive unescaped.
fn undeliverable_byte(path: &str) -> Option<u8> {
    path.bytes()
        .find(|byte| byte.is_ascii_control() || b" #<>`".contains(byte))
}

/// How to make `rule`, refused with `err`, deliverable.
fn fix(rule: &RulePath, paths: CanonicalPaths, err: PathCanonError) -> String {
    match err {
        PathCanonError::EscapedSeparator => match canonicalize_path(&rule.path, EscapedSlashes::Keep) {
            Ok(Cow::Borrowed(_)) => "set 'escaped_slashes: keep' on the listener to accept it".to_owned(),
            Ok(Cow::Owned(canonical)) => {
                format!(
                    "set 'escaped_slashes: keep' on the listener; {}",
                    replacement(rule, &canonical)
                )
            },
            Err(keep_err) => format!("'escaped_slashes: keep' still refuses this path: {keep_err}"),
        },
        PathCanonError::PathParameter => match canonicalize_path(&rule.path, paths.escaped_slashes) {
            Ok(Cow::Owned(canonical)) => {
                format!(
                    "set 'path_parameters: keep' on the listener; {}",
                    replacement(rule, &canonical)
                )
            },
            Ok(Cow::Borrowed(_)) | Err(_) => "set 'path_parameters: keep' on the listener to accept it".to_owned(),
        },
        PathCanonError::Backslash | PathCanonError::MalformedEscape | PathCanonError::DotDot => {
            "write the path without it".to_owned()
        },
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::expect_used, reason = "tests use expect for brevity")]
mod tests {
    use super::{PathSelectorMatch, validate_filter_rule_path};
    use crate::config::{Config, Listener};

    #[test]
    fn non_canonical_route_prefix_fails_under_canonical_listener() {
        let err = load_err(&config(&[CANONICAL], &router("path_prefix: \"/caf%c3%a9\"")));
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
    fn default_listener_is_not_checked() {
        Config::from_yaml(&config(&[""], &router("path_prefix: \"//x\"")))
            .expect("path_normalization defaults to none, which checks nothing");
    }

    #[test]
    fn non_canonical_head_classifier_prefix_fails() {
        let filters = "      - filter: head_classifier\n        rules:\n          - path_prefix: \"//x\"\n            class: restricted\n";
        let err = load_err(&config(&[CANONICAL], filters));
        assert!(
            err.contains("filters[0].rules[0].path_prefix: rule path '//x'") && err.contains("use '/x' instead"),
            "head_classifier rule path is checked: {err}"
        );
    }

    #[test]
    fn non_canonical_exact_route_path_fails() {
        let err = load_err(&config(&[CANONICAL], &router("path: \"/a/./b\"")));
        assert!(
            err.contains("filters[0].routes[0].path:") && err.contains("use '/a/b' instead"),
            "error gives key path and canonical form: {err}"
        );
    }

    #[test]
    fn non_canonical_condition_path_fails() {
        let filters =
            "      - filter: headers\n        conditions:\n          - when:\n              path_prefix: \"//admin\"\n";
        let err = load_err(&config(&[CANONICAL], filters));
        assert!(
            err.contains("filters[0].conditions[0].when.path_prefix:") && err.contains("use '/admin' instead"),
            "condition path is checked: {err}"
        );
    }

    #[test]
    fn non_canonical_chain_condition_path_fails() {
        let yaml = config(&[CANONICAL], "      - filter: headers\n").replace(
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
    fn chain_shared_by_none_and_canonical_listener_is_checked() {
        let err = load_err(&config(&[NONE, CANONICAL], &router("path_prefix: \"//x\"")));
        assert!(err.contains("listener 'l1'"), "the canonical listener is named: {err}");
    }

    #[test]
    fn uppercase_escaped_slash_fails_under_reject_and_loads_under_keep() {
        let route = router("path_prefix: \"/a%2Fb\"");
        let err = load_err(&config(&[CANONICAL], &route));
        assert!(
            err.contains("can never match") && err.contains("set 'escaped_slashes: keep' on the listener to accept it"),
            "reject refuses %2F and names the fix: {err}"
        );
        Config::from_yaml(&config(&[KEEP], &route)).expect("keep listener accepts uppercase %2F");
        let shared_err = load_err(&config(&[KEEP, REJECT], &route));
        assert!(
            shared_err.contains("listener 'l1'") && shared_err.contains("can never match"),
            "the reject listener still checks the shared chain: {shared_err}"
        );
    }

    #[test]
    fn lowercase_escaped_slash_hint_gives_the_keep_spelling() {
        let route = router("path_prefix: \"/groups/team%2fproject\"");
        let err = load_err(&config(&[CANONICAL], &route));
        assert!(
            err.contains("set 'escaped_slashes: keep' on the listener; use '/groups/team%2Fproject' instead"),
            "the first refusal gives the spelling keep needs: {err}"
        );
        let keep_err = load_err(&config(&[KEEP], &route));
        assert!(
            keep_err.contains("use '/groups/team%2Fproject' instead"),
            "keep wants uppercase hex: {keep_err}"
        );
    }

    #[test]
    fn escaped_slash_hint_keeps_the_prefix_safeguard() {
        let route = router("path_prefix: \"/a%2F//\"");
        let err = load_err(&config(&[CANONICAL], &route));
        assert!(
            err.contains("set 'escaped_slashes: keep' on the listener; no path_prefix matches the same requests")
                && err.contains("path: '/a%2F/'")
                && err.contains("path_prefix: '/a%2F'")
                && !err.contains("use '/a%2F/' instead"),
            "the reject hint does not suggest a broader prefix: {err}"
        );
        let keep_err = load_err(&config(&[KEEP], &route));
        assert!(
            keep_err.contains("no path_prefix matches the same requests"),
            "keep gives the same guidance: {keep_err}"
        );
    }

    #[test]
    fn apostrophes_are_doubled_in_yaml_path_hints() {
        let prefix = router("path_prefix: \"/docs/O'Reilly//\"");
        let err = load_err(&config(&[CANONICAL], &prefix));
        assert!(err.contains("path: '/docs/O''Reilly/'"), "{err}");
        assert!(err.contains("path_prefix: '/docs/O''Reilly'"), "{err}");
        let exact = router("path: \"/docs//O'Reilly\"");
        let exact_err = load_err(&config(&[CANONICAL], &exact));
        assert!(exact_err.contains("use '/docs/O''Reilly' instead"), "{exact_err}");
    }

    #[test]
    fn classifier_prefix_hint_offers_no_exact_path() {
        let filters = "      - filter: head_classifier\n        rules:\n          - path_prefix: \"/a%2F//\"\n            class: restricted\n";
        for listener in [CANONICAL, KEEP] {
            let err = load_err(&config(&[listener], filters));
            assert!(
                err.contains("no path_prefix matches the same requests")
                    && err.contains("this rule takes no exact path; path_prefix: '/a%2F' matches everything under it")
                    && !err.contains("path: '/a%2F/'"),
                "a head_classifier rule is not told to use path: {err}"
            );
        }
    }

    #[test]
    fn escaped_slash_hint_names_what_keep_still_refuses() {
        let err = load_err(&config(&[CANONICAL], &router("path_prefix: \"/a/..%2fb\"")));
        assert!(
            err.contains("'escaped_slashes: keep' still refuses this path: path contains a dot-dot segment"),
            "the hint does not suggest keep when keep refuses too: {err}"
        );
    }

    #[test]
    fn rule_path_with_query_is_refused() {
        let err = load_err(&config(&[CANONICAL], &router("path: \"/a?b=%2f\"")));
        assert!(
            err.contains("rule path '/a?b=%2f'") && err.contains("never sees the query string"),
            "a query in a selector is refused before any suggestion: {err}"
        );
    }

    #[test]
    fn rule_path_a_request_never_carries_is_refused() {
        for (path, shown, escape) in [
            ("/a#b", "'#'", "%23"),
            ("/a b", "' '", "%20"),
            ("/a\\tb", "'\\t'", "%09"),
            ("/a<b", "'<'", "%3C"),
            ("/a`b", "'`'", "%60"),
        ] {
            let err = load_err(&config(&[CANONICAL], &router(&format!("path: \"{path}\""))));
            assert!(
                err.contains(&format!("a request path never carries {shown}"))
                    && err.contains(&format!("write it as {escape}")),
                "{path:?} can never match a request: {err}"
            );
        }
    }

    #[test]
    fn unescaped_bytes_a_request_can_carry_load() {
        for path in ["/a\"b", "/a{b}", "/a|b", "/a^b", "/a[b]"] {
            Config::from_yaml(&config(&[CANONICAL], &router(&format!("path: '{path}'"))))
                .expect("the request parser delivers these bytes unescaped");
        }
    }

    #[test]
    fn prefix_ending_in_double_slash_gets_no_broader_suggestion() {
        let err = load_err(&config(&[CANONICAL], &router("path_prefix: \"/assets//\"")));
        assert!(
            err.contains("no path_prefix matches the same requests")
                && err.contains("path: '/assets/'")
                && err.contains("path_prefix: '/assets'")
                && !err.contains("use '/assets/' instead"),
            "the error offers both narrower and broader rules without picking one: {err}"
        );
    }

    #[test]
    fn root_prefix_spellings_get_the_root_prefix() {
        for path in ["//", "/.", "/./"] {
            let err = load_err(&config(&[CANONICAL], &router(&format!("path_prefix: \"{path}\""))));
            assert!(
                err.contains("use '/' instead") && !err.contains("no path_prefix matches"),
                "'{path}' matches every request, as '/' does: {err}"
            );
        }
    }

    #[test]
    fn prefix_with_trailing_slash_keeps_its_suggestion() {
        let err = load_err(&config(&[CANONICAL], &router("path_prefix: \"//api/\"")));
        assert!(
            err.contains("use '/api/' instead"),
            "'/api/' matches what '//api/' meant: {err}"
        );
    }

    #[test]
    fn router_after_rewrite_is_not_checked_but_conditions_are() {
        let rewrite = "      - filter: path_rewrite\n        strip_prefix: /v1\n";
        let routed = format!("{rewrite}{}", router("path_prefix: \"/a%2Fb\""));
        Config::from_yaml(&config(&[CANONICAL], &routed)).expect("router matches the rewritten path");
        let gated = format!(
            "{rewrite}      - filter: headers\n        conditions:\n          - when:\n              path_prefix: \"//admin\"\n"
        );
        let err = load_err(&config(&[CANONICAL], &gated));
        assert!(
            err.contains("use '/admin' instead"),
            "conditions match the request path: {err}"
        );
    }

    #[test]
    fn unchecked_router_paths_lists_skipped_rules_that_are_not_canonical() {
        let filters = format!(
            "      - filter: path_rewrite\n        strip_prefix: /v1\n{}          - path_prefix: \"/ok\"\n            cluster: web\n",
            router("path_prefix: \"/%61dmin\"")
        );
        let loaded = Config::from_yaml(&config(&[CANONICAL, NONE], &filters))
            .expect("router rules behind a rewrite are skipped");
        assert_eq!(
            loaded.unchecked_router_paths(),
            vec![(
                "l0",
                vec!["chain 'main', filters[1].routes[0].path_prefix '/%61dmin'".to_owned()]
            )],
            "only the canonical listener's skipped non-canonical rule is listed"
        );
        let plain =
            Config::from_yaml(&config(&[CANONICAL], &router("path_prefix: \"/ok\""))).expect("canonical route loads");
        assert!(
            plain.unchecked_router_paths().is_empty(),
            "nothing is skipped without a rewrite"
        );
    }

    #[test]
    fn none_listeners_with_path_rules_are_listed() {
        let cases = [
            (router("path_prefix: \"/admin\""), vec!["l0"]),
            (router("path_prefix: \"/\""), vec![]),
            (
                "      - filter: path_rewrite\n        strip_prefix: /v1\n".to_owned(),
                vec!["l0"],
            ),
            (
                "      - filter: policy\n        config_path: policy.yaml\n".to_owned(),
                vec!["l0"],
            ),
            (
                "      - filter: headers\n        conditions:\n          - when:\n              path: /admin\n"
                    .to_owned(),
                vec!["l0"],
            ),
            (
                "      - filter: static_response\n        status: 200\n".to_owned(),
                vec![],
            ),
        ];
        for (filters, expected) in cases {
            let loaded = Config::from_yaml(&config(&["", CANONICAL], &filters)).expect("config loads");
            assert_eq!(
                loaded.listeners_with_unchecked_path_rules(),
                expected,
                "only the none listener with path rules is listed: {filters}"
            );
        }
    }

    #[test]
    fn route_in_inline_branch_chain_is_checked() {
        let filters = "      - filter: headers\n        branch_chains:\n          - name: br\n            chains:\n              - name: inl\n                filters:\n                  - filter: router\n                    routes:\n                      - path_prefix: \"//x\"\n                        cluster: web\n      - filter: static_response\n        status: 200\n";
        let err = load_err(&config(&[CANONICAL], filters));
        assert!(
            err.contains("filters[0].branch_chains[0].chains[0].filters[0].routes[0].path_prefix:")
                && err.contains("use '/x' instead"),
            "inline branch route is checked: {err}"
        );
    }

    #[test]
    fn chain_reached_through_named_branch_is_checked() {
        let main = config(
            &[CANONICAL],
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
        let err = load_err(&config(&[CANONICAL], filters));
        assert!(
            err.contains("filters[0].steps[0].filters[0].routes[0].path_prefix:") && err.contains("use '/x' instead"),
            "step route is checked: {err}"
        );
    }

    #[test]
    fn error_key_path_counts_filters_and_rules() {
        let filters = "      - filter: headers\n      - filter: router\n        routes:\n          - path_prefix: \"/ok\"\n            cluster: web\n          - path: \"//x\"\n            cluster: web\n";
        let err = load_err(&config(&[CANONICAL], filters));
        assert!(
            err.contains("filters[1].routes[1].path: rule path '//x'"),
            "key path counts from zero across filters and rules: {err}"
        );
    }

    #[test]
    fn path_parameter_fails_under_reject_naming_the_setting() {
        let err = load_err(&config(&[CANONICAL], &router("path_prefix: \"/admin;x\"")));
        assert!(
            err.contains("rule path '/admin;x' is not canonical; path contains a ';' path parameter")
                && err.contains("can never match; set 'path_parameters: keep' on the listener to accept it"),
            "a ; can never match under reject: {err}"
        );
        let hint = load_err(&config(&[CANONICAL], &router("path: \"//admin;x\"")));
        assert!(
            hint.contains("set 'path_parameters: keep' on the listener; use '/admin;x' instead"),
            "the hint gives the canonical spelling for keep: {hint}"
        );
    }

    #[test]
    fn path_parameter_loads_under_keep() {
        let keep = "    path_normalization: canonical\n    path_parameters: keep\n";
        Config::from_yaml(&config(&[keep], &router("path_prefix: \"/admin;x\"")))
            .expect("path_parameters: keep delivers a ; unchanged");
        Config::from_yaml(&config(&[CANONICAL], &router("path_prefix: \"/admin%3Bx\"")))
            .expect("an escaped ; is ordinary text under reject");
        let err = load_err(&config(&[keep], &router("path_prefix: \"/public/..;/admin\"")));
        assert!(
            err.contains("dot-dot segment") && err.contains("can never match"),
            "a dot segment with parameters is refused under keep too: {err}"
        );
    }

    #[test]
    fn filter_selector_with_path_parameter_fails_under_reject() {
        let canonical: Listener =
            serde_yaml::from_str("name: gw\naddress: \"0.0.0.0:8080\"\npath_normalization: canonical\n")
                .expect("the listener parses");
        let err = validate_filter_rule_path(
            &canonical,
            "policy",
            "routes[0].http.path_prefix",
            "/admin;x",
            PathSelectorMatch::Prefix,
        )
        .expect_err("a ; can never match under reject")
        .to_string();
        assert!(
            err.contains("set 'path_parameters: keep' on the listener to accept it"),
            "the hint names the setting: {err}"
        );
    }

    #[test]
    fn dot_segment_with_parameters_fails_with_never_matches() {
        let err = load_err(&config(&[CANONICAL], &router("path_prefix: \"/public/..;/admin\"")));
        assert!(
            err.contains("'/public/..;/admin'") && err.contains("can never match"),
            "a dot-dot segment with parameters can never match: {err}"
        );
    }

    #[test]
    fn dot_dot_route_fails_with_never_matches() {
        let err = load_err(&config(&[CANONICAL], &router("path_prefix: \"/a/%2e%2e/b\"")));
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
        Config::from_yaml(&config(&[CANONICAL], &router("path_prefix: \"/caf%C3%A9/a\"")))
            .expect("canonical route path loads");
    }

    #[test]
    fn built_filter_path_is_checked_only_on_a_canonical_listener() {
        let canonical: Listener =
            serde_yaml::from_str("name: gw\naddress: \"0.0.0.0:8080\"\npath_normalization: canonical\n")
                .expect("the listener parses");
        let plain = Listener::new("plain", "0.0.0.0:8081");
        let (exact, prefix) = (PathSelectorMatch::Exact, PathSelectorMatch::Prefix);

        let err = validate_filter_rule_path(&canonical, "policy", "routes[0].http.path_prefix", "/%61dmin", prefix)
            .expect_err("the path is not canonical")
            .to_string();
        assert!(
            err.contains("listener 'gw', filter 'policy', routes[0].http.path_prefix: rule path '/%61dmin' is not canonical; use '/admin' instead"),
            "error names listener, filter, key and fix: {err}"
        );
        validate_filter_rule_path(&canonical, "policy", "routes[0].http.path", "/admin", exact)
            .expect("a canonical path passes");
        validate_filter_rule_path(&plain, "policy", "routes[0].http.path", "/%61dmin", exact)
            .expect("a listener that is not canonical checks nothing");
    }

    #[test]
    fn refused_websocket_reservation_names_the_listener_setting() {
        let canonical: Listener =
            serde_yaml::from_str("name: gw\naddress: \"0.0.0.0:8080\"\npath_normalization: canonical\n")
                .expect("the listener parses");

        let err = validate_filter_rule_path(
            &canonical,
            "ws",
            "managed WebSocket path",
            "/a%2fb",
            PathSelectorMatch::Exact,
        )
        .expect_err("the path is not canonical")
        .to_string();
        assert!(
            err.contains("set 'escaped_slashes: keep' on the listener; use '/a%2Fb' instead"),
            "an escaped slash points at the listener setting: {err}"
        );
    }

    #[test]
    fn a_prefix_list_entry_is_told_to_use_a_list_entry() {
        let canonical: Listener =
            serde_yaml::from_str("name: gw\naddress: \"0.0.0.0:8080\"\npath_normalization: canonical\n")
                .expect("the listener parses");
        let selector = ("access_log", "conditions.paths[0]", "/assets//");

        let err = validate_filter_rule_path(
            &canonical,
            selector.0,
            selector.1,
            selector.2,
            PathSelectorMatch::PrefixOnly,
        )
        .expect_err("the path is not canonical")
        .to_string();
        let hint = "no paths entry matches the same requests once paths are canonical; this rule takes no exact path; \
                    paths: ['/assets'] matches everything under it";
        assert!(
            err.contains(hint) && !err.contains("path_prefix") && !err.contains("path: '"),
            "an access_log entry is offered a paths entry, not keys it does not take: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Settings line for `path_normalization: canonical`.
    const CANONICAL: &str = "    path_normalization: canonical\n";

    /// Settings line for `path_normalization: none`.
    const NONE: &str = "    path_normalization: none\n";

    /// Settings lines for a canonical listener with `escaped_slashes: keep`.
    const KEEP: &str = "    path_normalization: canonical\n    escaped_slashes: keep\n";

    /// Settings lines for a canonical listener with `escaped_slashes: reject`.
    const REJECT: &str = "    path_normalization: canonical\n    escaped_slashes: reject\n";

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

    /// Load `yaml` and return the refusal message.
    fn load_err(yaml: &str) -> String {
        Config::from_yaml(yaml)
            .expect_err("config should be refused")
            .to_string()
    }
}
