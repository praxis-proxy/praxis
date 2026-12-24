// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Construction-time refusals for the `policy` filter: `DPoP` issuers without
//! a fixed external URL, query credentials beside delegation, limiters on a
//! hook the filter never dispatches, `file` secret providers without
//! `base_dir`, crypto backend failures, and a build that cannot honor a FIPS
//! requirement.

use std::collections::BTreeSet;

use ppe::praxis_policy_core::{
    CRYPTO_FAILED_CODE,
    config::{PolicyConfig, PolicyGroup, route_bundle_names},
    delegation::HOOK_TOKEN_DELEGATE,
    error::PluginError,
    identity::RouteIdentityConfig,
};
use praxis_core::connectivity::CidrRange;

use super::routed_credential::CredentialContract;
use crate::FilterError;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The plugin kind whose trusted issuers can enable `DPoP`.
const JWT_KIND: &str = "identity/jwt";

/// Kind prefix of the bundled delegators.
const DELEGATOR_KIND_PREFIX: &str = "delegator/";

/// `credential.kind` of a query-parameter credential.
const QUERY_CREDENTIAL_KIND: &str = "query_param";

/// The bundled secret provider kind that reads files.
pub(super) const FILE_SECRET_KIND: &str = "file";

// -----------------------------------------------------------------------------
// Trusted proxies
// -----------------------------------------------------------------------------

/// Parse `trusted_proxies`, refusing a malformed CIDR.
pub(super) fn parse_trusted_proxies(entries: &[String]) -> Result<Vec<CidrRange>, FilterError> {
    entries
        .iter()
        .map(|entry| CidrRange::parse(entry))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("policy: trusted_proxies: {e}").into())
}

// -----------------------------------------------------------------------------
// FIPS
// -----------------------------------------------------------------------------

/// Refuse construction when FIPS is `required` and `host`, the registrations
/// this build installs, or the compiled crypto name a blocker.
pub(super) fn refuse_fips_blockers(required: bool, host: &super::HostRegistrations) -> Result<(), FilterError> {
    // Startup cannot cover host plugin or secret provider factories registered
    // before a later reload.
    let Some(reason) = required.then(|| host.fips_blocker()).flatten() else {
        return Ok(());
    };
    Err(format!(
        "policy: {} is set but this `policy` filter is not FIPS-capable: {reason}",
        praxis_tls::provider::REQUIRE_FIPS_ENV
    )
    .into())
}

// -----------------------------------------------------------------------------
// Crypto failures
// -----------------------------------------------------------------------------

/// Map an engine load or initialization error to a construction error.
///
/// Crypto failures include the failure code and remedy. Secret-resolution
/// backend text is withheld; other errors keep their message.
pub(super) fn engine_error(stage: &str, config_path: &str, error: &PluginError) -> FilterError {
    let detail = match error {
        PluginError::Crypto { source } => format!(
            "the Policy crypto backend is unavailable ({CRYPTO_FAILED_CODE}: {source}); \
             configure the OpenSSL provider, and for FIPS JWT \
             `default_properties = fips=yes`, before praxis starts"
        ),
        PluginError::Config { message } => withhold_secret_detail(message).unwrap_or_else(|| error.to_string()),
        other => other.to_string(),
    };
    format!("policy: {stage} failed for {config_path}: {detail}").into()
}

/// A secret-resolution error with backend text withheld, or `None` if no redaction applies.
///
/// Keeps the secret and provider names and reasons about the configured reference.
fn withhold_secret_detail(message: &str) -> Option<String> {
    // PPE flattens SecretResolveError into this message. Reference errors start
    // with a backtick; other reasons are backend text that may echo credentials.
    let rest = message.strip_prefix("secret `")?;
    let (secret, rest) = rest.split_once("` via provider `")?;
    let (provider, reason) = rest.split_once("`: ")?;
    if reason.starts_with('`') {
        return None;
    }
    Some(format!(
        "secret `{secret}` via provider `{provider}` could not be resolved; the provider's error is \
         withheld because it can repeat a credential"
    ))
}

// -----------------------------------------------------------------------------
// DPoP issuers
// -----------------------------------------------------------------------------

/// Refuse a JWT trusted issuer that enables `DPoP` without
/// `dpop.external_base_url`.
///
/// Without it the proof's `htu` is compared against a URL rebuilt from the
/// client-sent `Host` header. Checks each JWT plugin's `config:` and every
/// `authentication:` step override naming one, since an override replaces
/// `trusted_issuers` wholesale.
///
/// # Errors
///
/// Returns a [`FilterError`] naming the plugin and the issuer.
///
/// [`FilterError`]: FilterError
pub(super) fn require_dpop_external_base_url(policy: &PolicyConfig) -> Result<(), FilterError> {
    let jwt_plugins: Vec<&str> = policy
        .plugins
        .iter()
        .filter(|plugin| plugin.kind == JWT_KIND)
        .map(|plugin| plugin.name.as_str())
        .collect();
    for plugin in policy.plugins.iter().filter(|plugin| plugin.kind == JWT_KIND) {
        check_issuers(&plugin.name, plugin.config.as_ref())?;
    }
    for step in authentication_blocks(policy).flat_map(RouteIdentityConfig::resolver_steps) {
        if jwt_plugins.contains(&step.name.as_str()) {
            check_issuers(&step.name, step.config_override.as_ref())?;
        }
    }
    Ok(())
}

/// Check JWKS transport for built-in JWT plugins and their authentication overrides.
pub(super) fn validate_jwks_sources(engine: &ppe::PolicyEngine, policy: &PolicyConfig) -> Result<(), FilterError> {
    for plugin in engine.plugin_names().iter().filter_map(|name| engine.get_plugin(name)) {
        let config = plugin.trusted_config();
        if config.kind == JWT_KIND {
            validate_jwks_issuers(
                config.config.as_ref(),
                &config.name,
                config.capabilities.contains("perform_http"),
            )?;
        }
    }
    for step in authentication_blocks(policy).flat_map(RouteIdentityConfig::resolver_steps) {
        if let Some(plugin) = engine.get_plugin(&step.name) {
            let config = plugin.trusted_config();
            if config.kind == JWT_KIND {
                // PPE merges overrides by top-level key, so this list replaces the base list.
                validate_jwks_issuers(
                    step.config_override.as_ref(),
                    &step.name,
                    config.capabilities.contains("perform_http"),
                )?;
            }
        }
    }
    Ok(())
}

/// Check the JWKS sources supplied in a base or replacement issuer list.
fn validate_jwks_issuers(config: Option<&serde_json::Value>, name: &str, can_fetch: bool) -> Result<(), FilterError> {
    let issuers = config
        .and_then(|value| value.get("trusted_issuers"))
        .and_then(serde_json::Value::as_array);
    for key in issuers
        .into_iter()
        .flatten()
        .filter_map(|issuer| issuer.get("decoding_key"))
    {
        validate_jwks_key(key, name, can_fetch)?;
    }
    Ok(())
}

/// Check transport requirements that the JWT plugin would enforce before its first fetch.
fn validate_jwks_key(key: &serde_json::Value, name: &str, can_fetch: bool) -> Result<(), FilterError> {
    if key.get("kind").and_then(serde_json::Value::as_str) != Some("jwks_url") {
        return Ok(());
    }
    if !can_fetch {
        return Err(format!("policy: JWT plugin '{name}' requires perform_http for a jwks_url issuer").into());
    }
    let plaintext = key
        .get("url")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|url| url.trim_start().to_ascii_lowercase().starts_with("http://"));
    if plaintext && key.get("insecure_http").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(
            format!("policy: JWT plugin '{name}' requires HTTPS for JWKS unless insecure_http is enabled").into(),
        );
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Global tool wildcard synthesis
// -----------------------------------------------------------------------------

/// Literal wildcard pattern PPE's route matcher treats as "every tool".
const TOOL_WILDCARD: &str = "*";

/// For `authenticate_at_head: required`, add an internal `tool: "*"` route so
/// a `global:` block that declares `authorization.pre_invocation` also runs
/// against a resolved MCP `tools/call` with real CMF arguments and the
/// trusted facts a resolver stage published, instead of only the
/// entity-less `http.request` hook the `global:` visitor installs on its
/// own (which carries no `args.*`).
///
/// A no-op when the document already declares no
/// `global.authorization.pre_invocation` (nothing to extend), or already
/// matches every tool name itself (an explicit route, including the
/// operator's own wildcard, always keeps its standard precedence over this
/// internal one, so adding a second wildcard would only be redundant).
///
/// # Errors
///
/// Returns [`FilterError`] when `yaml` cannot be parsed or the synthesized
/// document cannot be rendered back to YAML.
pub(super) fn synthesize_global_tool_wildcard(yaml: &str) -> Result<String, FilterError> {
    let mut document: serde_yaml::Value = serde_yaml::from_str(yaml).map_err(|error| -> FilterError {
        format!("policy: authenticate_at_head: required could not parse the policy document: {error}").into()
    })?;
    if !declares_global_pre_invocation(&document) || declares_tool_wildcard_route(&document) {
        return Ok(yaml.to_owned());
    }
    let Some(root) = document.as_mapping_mut() else {
        return Ok(yaml.to_owned());
    };
    let routes = root
        .entry(serde_yaml::Value::String("routes".to_owned()))
        .or_insert_with(|| serde_yaml::Value::Sequence(Vec::new()));
    let Some(routes) = routes.as_sequence_mut() else {
        return Ok(yaml.to_owned());
    };
    let mut route = serde_yaml::Mapping::new();
    route.insert(
        serde_yaml::Value::String("tool".to_owned()),
        serde_yaml::Value::String(TOOL_WILDCARD.to_owned()),
    );
    routes.push(serde_yaml::Value::Mapping(route));
    serde_yaml::to_string(&document).map_err(|error| {
        format!("policy: authenticate_at_head: required could not render the synthesized tool wildcard route: {error}")
            .into()
    })
}

/// Whether `global.authorization.pre_invocation` declares at least one step.
fn declares_global_pre_invocation(document: &serde_yaml::Value) -> bool {
    document
        .get("global")
        .and_then(|global| global.get("authorization"))
        .and_then(|authorization| authorization.get("pre_invocation"))
        .and_then(serde_yaml::Value::as_sequence)
        .is_some_and(|steps| !steps.is_empty())
}

/// Whether any declared `routes[].tool` already matches every tool name.
fn declares_tool_wildcard_route(document: &serde_yaml::Value) -> bool {
    document
        .get("routes")
        .and_then(serde_yaml::Value::as_sequence)
        .is_some_and(|routes| routes.iter().any(|route| tool_matches_wildcard(route.get("tool"))))
}

/// Whether a route's `tool:` selector is the wildcard itself, as a scalar or
/// a member of a list of patterns.
fn tool_matches_wildcard(tool: Option<&serde_yaml::Value>) -> bool {
    match tool {
        Some(serde_yaml::Value::String(pattern)) => pattern == TOOL_WILDCARD,
        Some(serde_yaml::Value::Sequence(patterns)) => {
            patterns.iter().any(|pattern| pattern.as_str() == Some(TOOL_WILDCARD))
        },
        _ => false,
    }
}

// -----------------------------------------------------------------------------
// Head identity blocker
// -----------------------------------------------------------------------------

/// Return a section-specific reason to defer identity resolution to the route.
///
/// Assumes inherited authentication steps decide consistently across HTTP and
/// entity routes.
pub(super) fn head_identity_blocker(policy: &PolicyConfig, global_only: bool) -> Option<String> {
    let global = &policy.global;
    let sections = sorted(&global.defaults, "global.defaults")
        .chain(sorted(&global.bundles, "groups"))
        .chain(sorted(&policy.groups, "groups"))
        .filter_map(|(section, group)| group.authentication.as_ref().map(|auth| (section, auth, false)));
    let routes = policy.routes.iter().enumerate().filter_map(|(index, route)| {
        route
            .authentication
            .as_ref()
            .map(|auth| (format!("routes[{index}]"), auth, route.http.is_some()))
    });
    sections
        .chain(routes)
        .find_map(|(section, auth, http_route)| {
            if global_only {
                Some(format!("`{section}` declares route-dependent authentication"))
            } else if http_route || section == "global.defaults.http" {
                Some(format!("`{section}` adds authentication on the http coordinates"))
            } else {
                auth.replace_inherited
                    .then(|| format!("`{section}` sets `authentication.replace_inherited`"))
            }
        })
        .or_else(|| http_route_group_blocker(policy))
}

/// Return a reason to defer identity when an HTTP route's group adds authentication.
fn http_route_group_blocker(policy: &PolicyConfig) -> Option<String> {
    let authenticates = |name: &str| {
        policy
            .global
            .bundles
            .get(name)
            .or_else(|| policy.groups.get(name))
            .is_some_and(|group| group.authentication.is_some())
    };
    policy
        .routes
        .iter()
        .enumerate()
        .filter(|(_, route)| route.http.is_some())
        .find_map(|(index, route)| {
            route_bundle_names(route)
                .into_iter()
                .find(|name| authenticates(name))
                .map(|name| {
                    format!(
                        "`routes[{index}]` joins `groups.{name}`, which adds authentication on the http coordinates"
                    )
                })
        })
}

/// The named sections of `map` as `prefix.name`, in name order.
fn sorted<'p>(
    map: &'p std::collections::HashMap<String, PolicyGroup>,
    prefix: &'p str,
) -> impl Iterator<Item = (String, &'p PolicyGroup)> {
    let mut names: Vec<_> = map.iter().collect();
    names.sort_by(|left, right| left.0.cmp(right.0));
    names
        .into_iter()
        .map(move |(name, group)| (format!("{prefix}.{name}"), group))
}

/// Every `authentication:` block in the document: global, entity defaults,
/// groups and routes.
fn authentication_blocks(policy: &PolicyConfig) -> impl Iterator<Item = &RouteIdentityConfig> {
    let global = &policy.global;
    let groups = global
        .bundles
        .values()
        .chain(global.defaults.values())
        .chain(policy.groups.values())
        .filter_map(|group: &PolicyGroup| group.authentication.as_ref());
    global
        .authentication
        .iter()
        .chain(groups)
        .chain(policy.routes.iter().filter_map(|route| route.authentication.as_ref()))
}

/// Check the `trusted_issuers` of one JWT plugin config, if it has any.
fn check_issuers(plugin: &str, config: Option<&serde_json::Value>) -> Result<(), FilterError> {
    let issuers = config
        .and_then(|config| config.get("trusted_issuers"))
        .and_then(serde_json::Value::as_array);
    for issuer in issuers.into_iter().flatten() {
        if dpop_enabled(issuer) && !has_external_base_url(issuer) {
            let name = issuer
                .get("issuer")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("<unnamed>");
            return Err(format!(
                "policy: plugin '{plugin}' trusted_issuer '{name}' enables DPoP without \
                 dpop.external_base_url; set it to the URL clients address (for example \
                 `https://api.example.com`) so the proof's `htu` does not depend on the \
                 client-sent Host header"
            )
            .into());
        }
    }
    Ok(())
}

/// Whether the issuer's `dpop.mode` is anything but absent or `off`.
fn dpop_enabled(issuer: &serde_json::Value) -> bool {
    issuer
        .get("dpop")
        .and_then(|dpop| dpop.get("mode"))
        .is_some_and(|mode| mode.as_str() != Some("off"))
}

/// Whether the issuer sets a non-empty `dpop.external_base_url`.
fn has_external_base_url(issuer: &serde_json::Value) -> bool {
    issuer
        .get("dpop")
        .and_then(|dpop| dpop.get("external_base_url"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|base| !base.is_empty())
}

// -----------------------------------------------------------------------------
// Query credentials
// -----------------------------------------------------------------------------

/// Refuse a policy that reads a credential from the query string and also
/// delegates or binds a routed provider credential.
///
/// Either replaces the inbound credential upstream, but the filter does not
/// rewrite the URL, so the caller's query credential would be forwarded beside
/// it. Checks each plugin's `config:` and every
/// `authentication:` step override.
///
/// # Errors
///
/// Returns a [`FilterError`] naming the query-credential plugin.
///
/// [`FilterError`]: FilterError
pub(super) fn refuse_forwarded_query_credentials(policy: &PolicyConfig) -> Result<(), FilterError> {
    let replacement = if delegates(policy) {
        "delegates; a delegated token"
    } else if CredentialContract::from_config(policy)?.is_some_and(|contract| contract.opted_in()) {
        "binds routed provider credentials; one"
    } else {
        return Ok(());
    };
    let reader = authentication_configs(policy).find(|(_, config)| reads_query_credential(config));
    match reader {
        Some((plugin, _)) => Err(format!(
            "policy: plugin '{plugin}' reads its credential from a query parameter and the policy \
             {replacement} cannot be forwarded while the caller's query credential stays in the \
             upstream URL. Use a header or cookie credential"
        )
        .into()),
        None => Ok(()),
    }
}

/// Whether the policy declares a plugin that mints delegated tokens.
pub(super) fn delegates(policy: &PolicyConfig) -> bool {
    policy.plugins.iter().any(|plugin| {
        plugin.kind.starts_with(DELEGATOR_KIND_PREFIX) || plugin.hooks.iter().any(|hook| hook == HOOK_TOKEN_DELEGATE)
    })
}

/// Refuse a bundled `file` secret provider without `base_dir`, which would
/// read any path; `base_dir: /` opts in to that. A host `file` factory
/// (`host_file`) defines `base_dir` itself, so it is exempt.
///
/// # Errors
///
/// Returns a [`FilterError`] naming the provider.
///
/// [`FilterError`]: FilterError
pub(super) fn require_file_secret_base_dir(policy: &PolicyConfig, host_file: bool) -> Result<(), FilterError> {
    if host_file {
        return Ok(());
    }
    let unconfined = policy
        .secrets
        .providers
        .iter()
        .filter(|(_, provider)| {
            provider.kind == FILE_SECRET_KIND
                && provider
                    .settings
                    .get("base_dir")
                    .and_then(serde_yaml::Value::as_str)
                    .is_none_or(str::is_empty)
        })
        .map(|(name, _)| name.as_str())
        .min();
    let Some(name) = unconfined else {
        return Ok(());
    };
    Err(format!(
        "policy: secret provider '{name}' is a `file` provider without `base_dir`; set \
         `base_dir` to the directory its references live under, or `base_dir: /` to allow any \
         path (references are then written relative to `/`)"
    )
    .into())
}

/// Every plugin config and `authentication:` step override, with the plugin's
/// name.
fn authentication_configs(policy: &PolicyConfig) -> impl Iterator<Item = (&str, &serde_json::Value)> {
    let overrides = authentication_blocks(policy)
        .flat_map(RouteIdentityConfig::resolver_steps)
        .map(|step| (step.name.as_str(), step.config_override.as_ref()));
    policy
        .plugins
        .iter()
        .map(|plugin| (plugin.name.as_str(), plugin.config.as_ref()))
        .chain(overrides)
        .filter_map(|(name, config)| Some((name, config?)))
}

/// The request headers, lowercase, that the policy's plugins read a caller's
/// credential from.
///
/// Read from the configuration because some resolvers, such as the API key
/// one, never record the credential they accepted.
pub(super) fn credential_source_headers(policy: &PolicyConfig) -> BTreeSet<String> {
    authentication_configs(policy)
        .filter_map(|(_, config)| {
            let Some(credential) = configured_credential(config) else {
                return config.get("header")?.as_str();
            };
            match credential.get("kind")?.as_str()? {
                "cookie" => Some(http::header::COOKIE.as_str()),
                "header" => credential.get("name")?.as_str(),
                _ => None,
            }
        })
        .map(str::to_ascii_lowercase)
        .collect()
}

/// The credential source a plugin config names: top-level `credential`, or
/// `identity.credential` as `oauth/introspection` writes it.
fn configured_credential(config: &serde_json::Value) -> Option<&serde_json::Value> {
    config
        .get("credential")
        .or_else(|| config.get("identity")?.get("credential"))
}

/// Whether a plugin config names a `query_param` credential.
fn reads_query_credential(config: &serde_json::Value) -> bool {
    configured_credential(config)
        .and_then(|credential| credential.get("kind"))
        .and_then(serde_json::Value::as_str)
        == Some(QUERY_CREDENTIAL_KIND)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use std::sync::Arc;

    use super::{
        super::{
            HostRegistrations,
            feature_tests::{filter_config, write_policy},
            filter::PolicyFilter,
            register_policy_plugin_factory,
        },
        PluginError, credential_source_headers, engine_error, refuse_fips_blockers, require_dpop_external_base_url,
        require_file_secret_base_dir,
    };

    // -----------------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------------

    /// Policy requiring the optional model-scoped rate limiter.
    const LLM_INPUT_LIMITER_POLICY: &str = "plugins:
  - name: per-model
    kind: ratelimit/limitador
    hooks: [ratelimit.llm_input]
    config:
      namespace: per-model
      bindings:
        model: llm.model_id
      limits:
        - max: 1
          seconds: 60
          variables: [model]
routes:
  - llm: \"*\"
    rate_limits: [per-model]
    authorization:
      pre_invocation:
        - \"require(authenticated)\"
";

    // -----------------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------------

    #[test]
    fn a_secret_failure_keeps_the_names_and_withholds_the_providers_text() {
        let error = PluginError::Config {
            message: "secret `upstream` via provider `vault`: Vault login failed: echoed s.hunter2".to_owned(),
        };
        let message = engine_error("PolicyEngine::initialize", "/etc/praxis/policy.yaml", &error).to_string();
        assert!(
            message.contains("secret `upstream` via provider `vault`"),
            "the secret and provider stay named"
        );
        assert!(!message.contains("hunter2"), "the provider's text is withheld");
    }

    #[test]
    fn a_reference_failure_keeps_its_reason() {
        let error = PluginError::Config {
            message: "secret `key` via provider `local`: `../key` is not a reference this provider can address: \
                      it leaves base_dir"
                .to_owned(),
        };
        let message = engine_error("PolicyEngine::initialize", "/etc/praxis/policy.yaml", &error).to_string();
        assert!(
            message.contains("leaves base_dir"),
            "a reason about the reference is kept"
        );
    }

    #[test]
    fn other_config_errors_keep_their_message() {
        let error = PluginError::Config {
            message: "unknown plugin kind `x`".to_owned(),
        };
        let message = engine_error("load_config_yaml", "/etc/praxis/policy.yaml", &error).to_string();
        assert_eq!(
            message,
            format!("policy: load_config_yaml failed for /etc/praxis/policy.yaml: {error}")
        );
    }

    #[test]
    fn a_dpop_issuer_without_an_external_base_url_is_refused_by_name() {
        for mode in ["optional", "required"] {
            let error = refusal(&policy(&format!("dpop: {{ mode: {mode} }}"), ""))
                .expect("a DPoP issuer without external_base_url must be refused");
            assert!(
                error.contains("'jwt-user'")
                    && error.contains("'https://idp.test.local'")
                    && error.contains("dpop.external_base_url"),
                "the refusal must name the plugin, the issuer and the setting: {error}"
            );
        }
    }

    #[test]
    fn a_dpop_issuer_with_an_external_base_url_is_accepted() {
        let yaml = policy(
            "dpop: { mode: required, external_base_url: \"https://api.example.com\" }",
            "",
        );
        assert_eq!(refusal(&yaml), None, "a DPoP issuer with a base URL must load");
    }

    #[test]
    fn issuers_without_dpop_are_accepted() {
        assert_eq!(refusal(&policy("", "")), None, "an issuer without dpop must load");
        assert_eq!(
            refusal(&policy("dpop: { mode: off }", "")),
            None,
            "an issuer with dpop off must load"
        );
    }

    #[test]
    fn a_route_override_enabling_dpop_without_a_base_url_is_refused() {
        let route = "routes:
  - tool: echo
    authentication:
      - name: jwt-user
        config:
          trusted_issuers:
            - issuer: https://route.test.local
              audiences: [api]
              algorithms: [RS256]
              decoding_key: { kind: pem_file, path: /unused.pem }
              dpop: { mode: required }
";
        let error = refusal(&policy("", route)).expect("an override enabling DPoP must be checked");
        assert!(
            error.contains("'https://route.test.local'"),
            "the refusal must name the override's issuer: {error}"
        );
    }

    #[test]
    fn an_override_inside_a_when_do_step_is_checked_too() {
        assert_nested_override_refused(
            "routes:
  - tool: echo
    authentication:
      - when: \"http.authorization.scheme == 'dpop'\"
        do:
          - name: jwt-user
            config:
              trusted_issuers:
                - issuer: https://nested.test.local
                  audiences: [api]
                  algorithms: [RS256]
                  decoding_key: { kind: pem_file, path: /unused.pem }
                  dpop: { mode: required }
",
        );
    }

    #[test]
    fn an_override_inside_a_first_applicable_branch_is_checked_too() {
        assert_nested_override_refused(
            "routes:
  - tool: echo
    authentication:
      - first_applicable:
          steps:
            - when: \"http.authorization.scheme == 'dpop'\"
              do:
                - name: jwt-user
                  config:
                    trusted_issuers:
                      - issuer: https://nested.test.local
                        audiences: [api]
                        algorithms: [RS256]
                        decoding_key: { kind: pem_file, path: /unused.pem }
                        dpop: { mode: required }
",
        );
    }

    #[test]
    fn a_header_named_inside_a_branch_override_is_a_credential_source() {
        let yaml = policy(
            "",
            "routes:
  - tool: echo
    authentication:
      - first_applicable:
          steps:
            - when: \"http.authorization.scheme == 'bearer'\"
              do: [jwt-user]
            - when: { cel: \"'x-alt-key' in http.request_headers\" }
              do:
                - name: jwt-user
                  config:
                    credential: { kind: header, name: X-Alt-Key }
",
        );
        let parsed = ppe::praxis_policy_core::config::parse_config(&yaml).expect("the fixture parses");
        assert!(
            credential_source_headers(&parsed).contains("x-alt-key"),
            "a branch override's header must be stripped before a routed bind"
        );
    }

    #[test]
    fn an_introspection_credential_under_identity_is_a_credential_source() {
        let yaml = "plugins:
  - name: introspect
    kind: oauth/introspection
    hooks: [identity.resolve]
    config:
      identity:
        credential: { kind: header, name: X-Introspect-Token }
";
        let parsed = ppe::praxis_policy_core::config::parse_config(yaml).expect("the fixture parses");
        assert!(
            credential_source_headers(&parsed).contains("x-introspect-token"),
            "introspection names its credential under `identity`"
        );
    }

    #[test]
    fn construction_refuses_a_dpop_issuer_without_an_external_base_url() {
        let (_dir, path) = write_policy(&policy("dpop: { mode: required }", ""));
        let Err(error) = PolicyFilter::new(filter_config(path), None) else {
            panic!("a DPoP issuer without external_base_url must fail construction");
        };
        let error = error.to_string();
        assert!(
            error.contains("'jwt-user'") && error.contains("dpop.external_base_url"),
            "construction must refuse before any plugin is built and name the plugin: {error}"
        );
    }

    #[test]
    fn llm_input_limiter_construction_matches_the_registered_feature() {
        let (_dir, path) = write_policy(LLM_INPUT_LIMITER_POLICY);
        let error = PolicyFilter::new(filter_config(path), None)
            .err()
            .map(|error| error.to_string());
        if cfg!(feature = "policy-experimental-ratelimit") {
            assert!(error.is_none(), "the registered llm_input limiter must construct");
        } else {
            let error = error.expect("an unavailable limiter must fail construction");
            assert!(
                error.contains("ratelimit/limitador"),
                "the error must name the missing plugin kind"
            );
        }
    }

    #[test]
    fn a_file_secret_provider_needs_base_dir_unless_a_host_replaces_it() {
        let check = |provider: &str, host_file: bool| {
            let yaml = format!("secrets:\n  providers:\n    local: {{ kind: file{provider} }}\n");
            let parsed = ppe::praxis_policy_core::config::parse_config(&yaml).expect("the fixture parses");
            require_file_secret_base_dir(&parsed, host_file)
                .err()
                .map(|error| error.to_string())
        };
        let refused = check("", false).expect("a bundled `file` provider without `base_dir` is refused");
        assert!(refused.contains("'local'"), "the refusal names the provider");
        assert!(
            check(", base_dir: \"\"", false).is_some(),
            "an empty `base_dir` is refused"
        );
        assert_eq!(
            check(", base_dir: /", false),
            None,
            "`base_dir: /` is the explicit opt-in"
        );
        assert_eq!(check("", true), None, "a host `file` factory defines `base_dir` itself");
    }

    #[test]
    fn a_crypto_failure_while_loading_fails_construction_with_the_crypto_code() {
        if fips_required() {
            return;
        }
        register_policy_plugin_factory(
            "test/crypto-create-failing",
            Arc::new(|| -> Box<dyn ppe::PluginFactory> { Box::new(CryptoFailingFactory) }),
        );
        let yaml =
            "plugins:\n  - name: failing\n    kind: test/crypto-create-failing\n    hooks: [cmf.tool_pre_invoke]\n";
        let (_dir, path) = write_policy(yaml);
        let Err(error) = PolicyFilter::new(filter_config(path), None) else {
            panic!("a crypto failure while building plugins must fail construction");
        };
        let error = error.to_string();
        assert!(
            error.contains(ppe::CRYPTO_FAILED_CODE) && error.contains("OpenSSL provider"),
            "a crypto failure must name the failure code and the remedy: {error}"
        );
    }

    #[test]
    fn a_fips_requirement_refuses_a_registered_host_factory() {
        if fips_required() {
            return;
        }
        register_policy_plugin_factory(
            "test/fips-unreviewed",
            Arc::new(|| -> Box<dyn ppe::PluginFactory> { Box::new(CryptoFailingFactory) }),
        );
        let error = refuse_fips_blockers(true, &HostRegistrations::snapshot())
            .expect_err("a host factory carries no FIPS evidence")
            .to_string();
        assert!(
            error.contains("PRAXIS_REQUIRE_FIPS") && error.contains("host policy plugin"),
            "the refusal must name the requirement and the blocker: {error}"
        );
        assert!(
            refuse_fips_blockers(false, &HostRegistrations::snapshot()).is_ok(),
            "without the requirement nothing is refused"
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// A JWT plugin whose one issuer carries `dpop`.
    fn policy(dpop: &str, extra: &str) -> String {
        format!(
            "plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    config:
      trusted_issuers:
        - issuer: https://idp.test.local
          audiences: [api]
          algorithms: [RS256]
          decoding_key: {{ kind: pem_file, path: /unused.pem }}
          {dpop}
{extra}"
        )
    }

    /// Assert that `route`, whose nested override enables `DPoP` for
    /// `https://nested.test.local` without a base URL, is refused.
    fn assert_nested_override_refused(route: &str) {
        let error = refusal(&policy("", route)).expect("a nested override enabling DPoP must be checked");
        assert!(
            error.contains("'https://nested.test.local'"),
            "the refusal must name the nested override's issuer: {error}"
        );
    }

    /// The refusal for `yaml`, if any.
    fn refusal(yaml: &str) -> Option<String> {
        let parsed = ppe::praxis_policy_core::config::parse_config(yaml).expect("the fixture parses");
        require_dpop_external_base_url(&parsed)
            .err()
            .map(|error| error.to_string())
    }

    /// Whether this process requires FIPS. A host factory registered here
    /// would make every later construction in the process refuse, so the
    /// tests that register one skip.
    fn fips_required() -> bool {
        praxis_tls::provider::required()
    }

    /// A host factory whose construction fails the way a missing crypto
    /// provider does.
    struct CryptoFailingFactory;

    impl ppe::PluginFactory for CryptoFailingFactory {
        fn create(&self, _config: &ppe::prelude::PluginConfig) -> Result<ppe::PluginInstance, Box<PluginError>> {
            Err(Box::new(PluginError::Crypto {
                source: ppe::CryptoError::DigestLength,
            }))
        }
    }
}
