// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Load-time diagnostics for inbound credential headers.

use std::collections::{BTreeSet, HashMap};

use http::{HeaderName, header};
use ppe::praxis_policy_core::{
    assertions::Direction,
    config::{MatchedRoute, PolicyConfig, identity_resolvers_named_by_route, route_entity_identity},
    identity::HOOK_IDENTITY_RESOLVE,
    plugin::PluginConfig,
};
use serde_json::Value;

/// Warn once per credential header whose original value may be forwarded.
pub(super) fn warn_on_forwarded_credentials(policy: &PolicyConfig) {
    let remedy = if policy.dispatch_mode().is_policy() {
        "add it to `global.assertions.request.strip`"
    } else {
        "use `request_remove` in a `headers` filter after `policy`"
    };
    for name in uncovered_headers(policy) {
        tracing::warn!(
            target: "policy.filter",
            header = %name,
            "the caller credential may be forwarded upstream after authentication. \
             Removing this header also removes any delegated token written to it. \
             If delegation does not use this header, {remedy}"
        );
    }
}

/// Find the credential headers without a global request assertion.
///
/// Route assertions only cover their routes. Delegation only removes a caller
/// credential when a token is attached, so it cannot establish coverage here.
fn uncovered_headers(policy: &PolicyConfig) -> BTreeSet<String> {
    let global_request = policy
        .global
        .assertions
        .as_ref()
        .and_then(|block| Direction::Request.block_of(block));
    let mut headers = resolver_headers(policy);
    headers.retain(|name| {
        !global_request.is_some_and(|block| {
            block.headers.iter().any(|entry| entry.name.eq_ignore_ascii_case(name))
                || block.strip.iter().any(|pattern| pattern.matches_lowercase(name))
        })
    });
    headers
}

/// Collect headers of resolvers reached by hooks or named in authentication steps.
pub(super) fn resolver_headers(policy: &PolicyConfig) -> BTreeSet<String> {
    let plugins = policy.plugins.iter().filter(|plugin| {
        plugin.kind.starts_with("identity/")
            || (plugin.kind == "oauth/introspection" && plugin.hooks.iter().any(|hook| hook == HOOK_IDENTITY_RESOLVE))
    });
    if !policy.dispatch_mode().is_policy() {
        return plugins.filter_map(|plugin| source_header(plugin, None)).collect();
    }

    let indexed: HashMap<_, _> = plugins.map(|plugin| (plugin.name.as_str(), plugin)).collect();
    if indexed.is_empty() {
        return BTreeSet::new();
    }
    let routes = policy.routes.iter().filter_map(|route| {
        let (_, names) = route_entity_identity(route)?;
        let name = names.into_iter().next()?;
        Some(MatchedRoute { route, name })
    });
    std::iter::once(None)
        .chain(routes.map(Some))
        .flat_map(|route| identity_resolvers_named_by_route(policy, route.as_ref()))
        .filter_map(|step| {
            let overlay = step.config_overrides.as_ref().and_then(|value| value.get("config"));
            source_header(indexed.get(step.name.as_str())?, overlay)
        })
        .collect()
}

/// Read the source from the same top-level overlay PPE applies to a resolver
/// step. Validate the name before putting it in a diagnostic.
fn source_header(plugin: &PluginConfig, overlay: Option<&Value>) -> Option<String> {
    let setting = |key| {
        overlay
            .and_then(|value| value.get(key))
            .or_else(|| plugin.config.as_ref()?.get(key))
    };
    let credential = if plugin.kind == "oauth/introspection" {
        setting("identity").and_then(|identity| identity.get("credential"))
    } else {
        setting("credential").filter(|value| !value.is_null())
    };
    let name = if let Some(credential) = credential {
        match credential.get("kind")?.as_str()? {
            "header" => credential.get("name")?.as_str()?,
            "cookie" => header::COOKIE.as_str(),
            _ => return None,
        }
    } else {
        setting("header")
            .and_then(Value::as_str)
            .or_else(|| match plugin.kind.as_str() {
                "identity/jwt" | "oauth/introspection" => Some(header::AUTHORIZATION.as_str()),
                _ => None,
            })?
    };
    HeaderName::from_bytes(name.as_bytes())
        .ok()
        .map(|name| name.as_str().to_owned())
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use ppe::praxis_policy_core::config::parse_config;

    use super::uncovered_headers;

    /// The authentication declaration runs the JWT resolver on any route.
    const JWT_POLICY: &str = "plugins:
  - name: jwt-user
    kind: identity/jwt
global:
  authentication: [jwt-user]
";

    #[test]
    fn global_request_strips_and_header_entries_cover_the_default_header() {
        let baseline = parse_config(JWT_POLICY).expect("default JWT fixture parses");
        assert_eq!(uncovered_headers(&baseline), ["authorization".to_owned()].into());
        for assertions in [
            "request: {strip: [Authorization]}",
            "request: {strip: ['Auth*']}",
            "request: {headers: [{name: AUTHORIZATION, from: subject.id, allow_credential_target: true}]}",
        ] {
            let yaml = format!("{JWT_POLICY}  assertions: {{{assertions}}}\n");
            let config = parse_config(&yaml).expect("global request assertion fixture parses");
            assert!(
                uncovered_headers(&config).is_empty(),
                "global request assertion covers the header"
            );
        }
    }

    #[test]
    fn route_override_warns_when_only_the_default_header_is_stripped() {
        let yaml = format!(
            "{JWT_POLICY}  assertions:
    request: {{strip: [Authorization]}}
routes:
  - http: {{path: /private}}
    authentication:
      - name: jwt-user
        config:
          credential: {{kind: header, name: X-Route}}
"
        );
        let config = parse_config(&yaml).expect("route credential override fixture parses");
        assert_eq!(uncovered_headers(&config), ["x-route".to_owned()].into());
    }

    #[test]
    fn route_only_strips_and_a_configured_delegator_do_not_cover_the_default_header() {
        let yaml = JWT_POLICY.replace(
            "global:",
            "  - {name: exchange, kind: delegator/oauth, hooks: [token.delegate]}\nglobal:",
        );
        let yaml = format!(
            "{yaml}routes:\n  - http: {{path: /private}}\n    assertions:\n      request: {{strip: [authorization]}}\n"
        );
        let config = parse_config(&yaml).expect("route and delegator fixture parses");
        assert_eq!(uncovered_headers(&config), ["authorization".to_owned()].into());
    }

    /// Conditional branches with two spellings of the same override header.
    const CONDITIONAL_POLICY: &str = "plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    config:
      credential: {kind: header, name: X-Original}
  - name: unused
    kind: identity/jwt
    hooks: [identity.resolve]
groups:
  unused:
    authentication: [unused]
global:
  authentication:
    - first_applicable:
        steps:
          - when: \"http.authorization.scheme == 'bearer'\"
            do:
              - name: jwt-user
                config:
                  credential: {kind: header, name: X-Custom}
          - when: \"http.method == 'GET'\"
            do:
              - name: jwt-user
                config:
                  credential: {kind: header, name: x-custom}
          - when: \"http.method == 'POST'\"
            do: [jwt-user]
";

    #[test]
    fn resolver_steps_follow_conditional_overrides_and_deduplicate_header_names() {
        let config = parse_config(CONDITIONAL_POLICY).expect("conditional authentication fixture parses");
        assert_eq!(
            uncovered_headers(&config),
            ["x-custom".to_owned(), "x-original".to_owned()].into(),
        );
    }

    /// Hook-based policy with header, cookie, query, and malformed sources.
    const HOOK_POLICY: &str = "engine_settings: {dispatch: hooks}
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    config:
      header: X-Legacy
  - name: api-key
    kind: identity/api-key
    hooks: [identity.resolve]
    config:
      credential: {kind: query_param, name: example}
  - name: cookie
    kind: oauth/introspection
    hooks: [identity.resolve]
    config:
      identity:
        credential: {kind: cookie, name: example}
  - name: malformed
    kind: identity/jwt
    hooks: [identity.resolve]
    config:
      header: 'contains a space'
";

    #[test]
    fn hook_dispatch_uses_active_resolvers_and_ignores_query_sources() {
        let config = parse_config(HOOK_POLICY).expect("hook dispatch fixture parses");
        assert_eq!(
            uncovered_headers(&config),
            ["cookie".to_owned(), "x-legacy".to_owned()].into()
        );
    }
}
