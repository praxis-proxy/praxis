// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `--dump` output: serializable effective configuration with resolved top-level listener chains.

use std::collections::HashMap;

use praxis_core::config::{
    ChainRef, Config, FailureMode, FilterEntry, is_credential_header_name, redact_condition_headers,
    redact_response_condition_headers,
};
use praxis_filter::{ServiceFactoryRegistry, ValidatedServices};
use serde::Serialize;

use crate::composition::ServerComposition;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Field names that should be redacted in config dumps.
const SENSITIVE_FIELD_NAMES: &[&str] = &[
    "access_key",
    "api_key",
    "apikey",
    "auth_token",
    "bearer_token",
    "client_secret",
    "credential",
    "database_url",
    "key_path",
    "password",
    "private_key",
    "secret",
    "signing_key",
    "token",
];

// -----------------------------------------------------------------------------
// Dump Model
// -----------------------------------------------------------------------------

/// Top-level dump output written to stdout as YAML.
#[derive(Serialize)]
pub(crate) struct EffectiveConfigDump {
    /// Where the configuration was loaded from.
    pub config_source: String,

    /// The fully parsed configuration (with defaults applied). Known
    /// sensitive values are redacted on a best-effort, name-based basis
    /// (see `redact_sensitive_keys`); review before sharing.
    pub configuration: Config,

    /// Resolved top-level listener chains, preserving config order.
    pub resolved_listeners: Vec<ResolvedListenerDump>,
}

/// A single listener with its resolved chain and filter information.
#[derive(Serialize)]
pub(crate) struct ResolvedListenerDump {
    /// Listener name from configuration.
    pub name: String,

    /// Named chains referenced by this listener, in config order.
    pub chains: Vec<String>,

    /// Flattened filters across all chains, in execution order.
    pub filters: Vec<ResolvedFilterDump>,
}

/// A single resolved filter entry with its position metadata.
#[derive(Serialize)]
pub(crate) struct ResolvedFilterDump {
    /// Optional user-assigned name for this filter entry.
    pub name: Option<String>,

    /// Name of the chain this filter belongs to.
    pub chain: String,

    /// Zero-based index of this filter within its chain.
    pub chain_index: usize,

    /// Per-filter failure behaviour.
    pub failure_mode: FailureMode,

    /// Filter type name (e.g. `"router"`, `"load_balancer"`).
    pub filter: String,

    /// Zero-based index of this filter in the overall pipeline.
    pub pipeline_index: usize,
}

// -----------------------------------------------------------------------------
// Build + Write
// -----------------------------------------------------------------------------

/// Build the dump model from a validated configuration.
///
/// Known sensitive values are redacted before inclusion in the dump:
/// credential-injection literals, the field names in `SENSITIVE_FIELD_NAMES`,
/// and sensitive header values. Service instance configs go through the
/// fail-closed two-pass redaction (`ServiceFactory::redact_config` followed
/// by the structure-preserving leaf walk — see `redact_secrets`).
/// Redaction is name-based and best-effort — it cannot cover every custom
/// secret field, so dump output should still be reviewed before sharing.
///
/// # Errors
///
/// Returns an error if a listener references a chain not present in the config
/// (should not happen after validation) or if service-config redaction fails.
pub(crate) fn build_dump(
    config: &Config,
    config_source: &str,
    validated: &ValidatedServices,
    factories: &ServiceFactoryRegistry,
) -> Result<EffectiveConfigDump, Box<dyn std::error::Error + Send + Sync>> {
    let chains: HashMap<&str, &[FilterEntry]> = config
        .filter_chains
        .iter()
        .map(|chain| (chain.name.as_str(), chain.filters.as_slice()))
        .collect();

    Ok(EffectiveConfigDump {
        config_source: config_source.to_owned(),
        configuration: redact_secrets(config, validated, factories)?,
        resolved_listeners: build_resolved_listeners(config, &chains)?,
    })
}

/// Validate `config` with `composition` offline and write the effective YAML
/// dump, including resolved chains and redacted service configs.
///
/// Runs the same Step 1 candidate validation as `validate_with_composition`
/// — normalizing a copy of `config`, with no service provisioned, prepared,
/// or activated — then serializes the dump: filter configs are redacted by
/// the name-based filter walk, service configs by the factory's own
/// `redact_config` plus the structure-preserving leaf walk. Validation and
/// redaction complete before the first byte is written.
///
/// # Errors
///
/// Returns validation, redaction, serialization, or I/O errors.
pub fn dump_with_composition<W: std::io::Write>(
    config: &Config,
    config_source: &str,
    composition: ServerComposition,
    writer: &mut W,
) -> Result<(), crate::StartupError> {
    let mut candidate = config.clone();
    candidate.validate()?;
    let (validated, factories) = crate::server::validate_pipelines_and_services(&candidate, composition)?;
    let dump = build_dump(&candidate, config_source, &validated, &factories)?;
    write_dump(&dump, writer)
}

/// Clone a [`Config`] and redact sensitive values in all filter entries,
/// including those nested in branch chains, plus every service instance
/// config through the fail-closed two-pass service redaction.
///
/// Pass 1 hands each instance's already-parsed typed config to its factory's
/// [`ServiceFactory::redact_config`] (via `ValidatedServices::redact_instance`,
/// which never re-parses raw YAML), covering secret paths only the factory
/// knows. Pass 2 (`redact_sensitive_leaves`) then replaces every string leaf
/// under a sensitive-named key while preserving the YAML shape, so a nested
/// `credentials:` struct never collapses to a scalar and the dumped section
/// still round-trips through `Config::from_yaml` and
/// `ServiceRegistry::validate`. A redaction failure rejects the whole dump
/// rather than emitting raw secrets.
///
/// [`ServiceFactory::redact_config`]: praxis_filter::ServiceFactory::redact_config
/// [`ServiceRegistry::validate`]: praxis_filter::ServiceRegistry::validate
fn redact_secrets(
    config: &Config,
    validated: &ValidatedServices,
    factories: &ServiceFactoryRegistry,
) -> Result<Config, Box<dyn std::error::Error + Send + Sync>> {
    let mut redacted = config.clone();
    for chain in &mut redacted.filter_chains {
        redact_condition_headers(&mut chain.conditions);
        for entry in &mut chain.filters {
            redact_filter_entry(entry);
        }
    }
    for (name, instance) in &mut redacted.services.instances {
        let mut value = validated
            .redact_instance(name, factories)
            .map_err(|err| format!("services.instances['{name}']: {err}"))?;
        redact_sensitive_leaves(&mut value, false);
        instance.config = value;
    }
    Ok(redacted)
}

/// Whether a mapping key opens a sensitive subtree for the service-config
/// leaf walk (case-insensitive).
///
/// Covers the field names in [`SENSITIVE_FIELD_NAMES`] plus the plural
/// `credentials`, which the scalar filter-config pass deliberately leaves
/// untouched.
fn is_sensitive_key(key: &str) -> bool {
    let lowered = key.to_ascii_lowercase();
    lowered == "credentials" || SENSITIVE_FIELD_NAMES.contains(&lowered.as_str())
}

/// Replace every string leaf under a sensitive-named key with `[REDACTED]`,
/// preserving the surrounding YAML shape (service-config Pass 2).
///
/// Unlike [`redact_sensitive_keys`], which collapses a sensitive filter field
/// to a scalar string, this walk keeps mappings, sequences, booleans, and
/// numbers intact: once `in_sensitive_subtree` is set (the current key or an
/// ancestor matched [`is_sensitive_key`]), each `Value::String` leaf —
/// including those inside sequences — is replaced in place, while
/// `Value::Mapping` and `Value::Sequence` are traversed recursively and
/// `Bool`/`Number`/`Null` shapes survive untouched, so nested credential
/// structs still deserialize into `F::Config`.
fn redact_sensitive_leaves(value: &mut serde_yaml::Value, in_sensitive_subtree: bool) {
    match value {
        serde_yaml::Value::Mapping(mapping) => {
            for (key, val) in mapping.iter_mut() {
                let sensitive = in_sensitive_subtree || key.as_str().is_some_and(is_sensitive_key);
                redact_sensitive_leaves(val, sensitive);
            }
        },
        serde_yaml::Value::Sequence(sequence) => {
            for item in sequence {
                redact_sensitive_leaves(item, in_sensitive_subtree);
            }
        },
        serde_yaml::Value::Tagged(tagged) => {
            // An externally tagged enum variant (`!Token …`, what
            // `serde_yaml::to_value` produces for a newtype variant): the
            // tag itself is a key-equivalent name, so it opens a sensitive
            // subtree too, while the wrapper stays intact for the
            // round-trip back into `F::Config`.
            let tag = tagged.tag.to_string();
            let tag_name = tag.strip_prefix('!').unwrap_or(&tag);
            redact_sensitive_leaves(&mut tagged.value, in_sensitive_subtree || is_sensitive_key(tag_name));
        },
        value @ serde_yaml::Value::String(_) if in_sensitive_subtree => {
            *value = serde_yaml::Value::String("[REDACTED]".to_owned());
        },
        serde_yaml::Value::String(_)
        | serde_yaml::Value::Bool(_)
        | serde_yaml::Value::Number(_)
        | serde_yaml::Value::Null => {},
    }
}

/// Redact sensitive values in a filter entry and recursively redact any
/// nested inline branch chains.
///
/// Credential injection filters receive targeted redaction of `value` and
/// `env_var` fields; all filter types are subject to the field-name redaction
/// in `redact_sensitive_keys`. Credential-bearing header *matcher* values in
/// the entry's request and response conditions are redacted as well.
fn redact_filter_entry(entry: &mut FilterEntry) {
    redact_condition_headers(&mut entry.conditions);
    redact_response_condition_headers(&mut entry.response_conditions);
    if entry.filter_type == "credential_injection" {
        redact_credential_values(&mut entry.config);
    }
    redact_sensitive_keys(&mut entry.config);

    let Some(branches) = &mut entry.branch_chains else {
        return;
    };
    for branch in branches {
        for chain in &mut branch.chains {
            if let ChainRef::Inline { filters, .. } = chain {
                for filter_entry in filters {
                    redact_filter_entry(filter_entry);
                }
            }
        }
    }
}

/// Walk the flattened config YAML for a `credential_injection` filter
/// and replace `value` and `env_var` keys inside `clusters` entries.
fn redact_credential_values(config: &mut serde_yaml::Value) {
    let Some(mapping) = config.as_mapping_mut() else {
        return;
    };
    let Some(clusters) = mapping.get_mut("clusters") else {
        return;
    };
    let Some(seq) = clusters.as_sequence_mut() else {
        return;
    };
    // Probe with `&str` keys; owned key `Value`s are built only on the
    // rare hit path where `insert` needs them.
    let redacted = serde_yaml::Value::String("[REDACTED]".to_owned());
    for entry in seq {
        if let Some(entry_map) = entry.as_mapping_mut() {
            if entry_map.contains_key("value") {
                entry_map.insert(serde_yaml::Value::String("value".to_owned()), redacted.clone());
            }
            if entry_map.contains_key("env_var") {
                entry_map.insert(serde_yaml::Value::String("env_var".to_owned()), redacted.clone());
            }
        }
    }
}

/// Recursively redact known sensitive field names in any filter config.
///
/// Redaction is name-based and best-effort: it covers the field names in
/// [`SENSITIVE_FIELD_NAMES`], the `value` of a `{name, value}` pair whose
/// `name` is a credential-bearing header (see [`is_credential_header_name`],
/// which catches the `headers` filter's `request_set`/`response_set`
/// entries), and credential-bearing entries of a `headers:` matcher map
/// (condition and route matchers, including those nested in a filter's opaque
/// config such as `iterative_request_router` steps). It cannot know about
/// every custom secret field, so dump output should still be reviewed before
/// sharing.
fn redact_sensitive_keys(value: &mut serde_yaml::Value) {
    let Some(mapping) = value.as_mapping_mut() else {
        return;
    };
    let redacted = serde_yaml::Value::String("[REDACTED]".to_owned());
    // Probe with `&str` keys; an owned key `Value` per candidate name per
    // node would allocate ~14 strings per mapping visited.
    for key_name in SENSITIVE_FIELD_NAMES {
        if mapping.contains_key(*key_name) {
            mapping.insert(serde_yaml::Value::String((*key_name).to_owned()), redacted.clone());
        }
    }
    // Redact the `value` of a `{name, value}` header pair when `name` is a
    // credential-bearing header. This catches header-injection filters that
    // carry a bearer token or API key as a plain `value` field, which is not
    // otherwise covered by the field-name list above.
    redact_credential_header_value(mapping, &redacted);
    // Redact credential-bearing entries of a `headers:` matcher map. Condition
    // and route matchers nested inside a filter's opaque config (e.g.
    // `iterative_request_router` step filters) are not reached by the typed
    // condition walk, so they are covered here.
    redact_credential_header_map(mapping, &redacted);
    // Redact the injected secret of a `credential_injection` cluster entry.
    // The top-level filter is handled by `redact_credential_values`, but the
    // same filter nested in a step's opaque config (e.g. an
    // `iterative_request_router` step) is only reached by this walk.
    redact_credential_injection_value(mapping, &redacted);
    for (_, val) in mapping.iter_mut() {
        match val {
            serde_yaml::Value::Mapping(_) => redact_sensitive_keys(val),
            serde_yaml::Value::Sequence(seq) => {
                for item in seq {
                    redact_sensitive_keys(item);
                }
            },
            serde_yaml::Value::Null
            | serde_yaml::Value::Bool(_)
            | serde_yaml::Value::Number(_)
            | serde_yaml::Value::String(_)
            | serde_yaml::Value::Tagged(_) => {},
        }
    }
}

/// Redact the `value` entry of a mapping when its sibling `name` entry names a
/// sensitive header (case-insensitive).
///
/// A header may carry a sensitive value when its name exactly matches a
/// well-known name (e.g. `cookie` or `x-session-id`) or
/// when it contains a sensitive substring (`token`, `secret`, `key`, `auth`,
/// `pass`, `credential`, `jwt`, `session`). The substring rule catches the many vendor
/// header names (`X-Vault-Token`, `X-Functions-Key`, `X-Gitlab-Token`, …) that
/// a fixed allow-list cannot enumerate. Over-redaction of a benign header is a
/// harmless dump artifact; leaking a token is not.
fn redact_credential_header_value(mapping: &mut serde_yaml::Mapping, redacted: &serde_yaml::Value) {
    let is_credential_header = mapping
        .get("name")
        .and_then(serde_yaml::Value::as_str)
        .is_some_and(is_credential_header_name);
    if is_credential_header && mapping.contains_key("value") {
        mapping.insert(serde_yaml::Value::String("value".to_owned()), redacted.clone());
    }
}

/// Redact the values of credential-bearing entries in a `headers:` matcher map.
///
/// Condition matchers (`when`/`unless`) and router route matchers gate on exact
/// header values via a `{ header-name: value }` map. When such a matcher is
/// nested inside a filter's opaque config — e.g. `iterative_request_router`
/// step filters, whose conditions serialize into the parent filter's config
/// blob — the typed [`redact_condition_headers`] pass cannot see it, so this
/// YAML-level walk redacts it instead.
fn redact_credential_header_map(mapping: &mut serde_yaml::Mapping, redacted: &serde_yaml::Value) {
    let Some(headers) = mapping.get_mut("headers").and_then(serde_yaml::Value::as_mapping_mut) else {
        return;
    };
    for (name, val) in headers.iter_mut() {
        if name.as_str().is_some_and(is_credential_header_name) {
            *val = redacted.clone();
        }
    }
}

/// Redact the injected secret of a `credential_injection` cluster entry.
///
/// A cluster entry names a target `header` and the secret to inject as it,
/// carried in either a literal `value` or an `env_var` reference. This shape
/// (`header` present alongside `value`/`env_var`) is unique to credential
/// injection — the `headers` filter uses `{name, value}` and the maglev load
/// balancer's `header` has no such sibling — so redacting those siblings here
/// covers the filter wherever it is nested (e.g. an `iterative_request_router`
/// step's opaque config), which [`redact_credential_values`] does not reach.
fn redact_credential_injection_value(mapping: &mut serde_yaml::Mapping, redacted: &serde_yaml::Value) {
    if !mapping.contains_key("header") {
        return;
    }
    for field in ["value", "env_var"] {
        if mapping.contains_key(field) {
            mapping.insert(serde_yaml::Value::String((*field).to_owned()), redacted.clone());
        }
    }
}

/// Resolve all listeners into their dump representations by flattening each
/// listener's chain references into an ordered filter list.
fn build_resolved_listeners(
    config: &Config,
    chains: &HashMap<&str, &[FilterEntry]>,
) -> Result<Vec<ResolvedListenerDump>, Box<dyn std::error::Error + Send + Sync>> {
    config
        .listeners
        .iter()
        .map(|listener| build_resolved_listener(listener, chains))
        .collect()
}

/// Resolve a single listener's chains into a flat filter list, preserving the
/// config-declared chain order.
fn build_resolved_listener(
    listener: &praxis_core::config::Listener,
    chains: &HashMap<&str, &[FilterEntry]>,
) -> Result<ResolvedListenerDump, Box<dyn std::error::Error + Send + Sync>> {
    Ok(ResolvedListenerDump {
        name: listener.name.clone(),
        chains: listener.filter_chains.clone(),
        filters: build_resolved_filters(&listener.filter_chains, chains)?,
    })
}

/// Flatten chain references into an ordered list of resolved filters, tracking
/// both per-chain and pipeline-global indices for each filter entry.
fn build_resolved_filters(
    chain_names: &[String],
    chains: &HashMap<&str, &[FilterEntry]>,
) -> Result<Vec<ResolvedFilterDump>, Box<dyn std::error::Error + Send + Sync>> {
    let mut filters = Vec::new();
    let mut pipeline_index = 0;

    for chain_name in chain_names {
        let chain_filters = chains
            .get(chain_name.as_str())
            .ok_or_else(|| format!("unknown chain '{chain_name}' in validated config"))?;
        for (chain_index, entry) in chain_filters.iter().enumerate() {
            filters.push(ResolvedFilterDump {
                name: entry.name.clone(),
                chain: chain_name.clone(),
                chain_index,
                failure_mode: entry.failure_mode,
                filter: entry.filter_type.clone(),
                pipeline_index,
            });
            pipeline_index = pipeline_index.saturating_add(1);
        }
    }

    Ok(filters)
}

/// Serialize the dump to YAML and write it to the given writer.
///
/// # Errors
///
/// Returns an error if YAML serialization or writing fails.
pub(crate) fn write_dump(
    dump: &EffectiveConfigDump,
    writer: &mut impl std::io::Write,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let yaml = serde_yaml::to_string(dump)?;
    writer.write_all(yaml.as_bytes())?;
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
    clippy::manual_async_fn,
    clippy::panic,
    clippy::single_char_lifetime_names,
    clippy::too_many_lines,
    reason = "tests use unwrap/expect/indexing/panic for brevity; factories keep the frozen RPITIT 'a signatures"
)]
mod tests {
    use praxis_filter::{ConfigChange, Service, ServiceCtx, ServiceError, ServiceFactory, ServiceRegistry};
    use serde::{Deserialize, Serialize};

    use super::*;

    /// `build_dump` against an empty service registry: the fixtures above
    /// declare no `services:` section, so no instance config is redacted.
    fn build_dump(
        config: &Config,
        source: &str,
    ) -> Result<EffectiveConfigDump, Box<dyn std::error::Error + Send + Sync>> {
        let factories = ServiceFactoryRegistry::new();
        let validated = ValidatedServices::validate(&config.services, &factories).unwrap();
        super::build_dump(config, source, &validated, &factories)
    }

    const ORDERED_CHAINS_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [first, second]
filter_chains:
  - name: first
    filters:
      - filter: request_id
  - name: second
    filters:
      - filter: access_log
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
"#;

    const REPRESENTATIVE_CONFIG_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: branch_target
    filters:
      - filter: request_id
  - name: main
    filters:
      - filter: request_id
        name: mark
        conditions:
          - when:
              path_prefix: /api
              methods: [GET, POST]
        branch_chains:
          - name: audit_branch
            on_result:
              filter: mark
              result: hit
            chains:
              - branch_target
              - name: inline_audit
                filters:
                  - filter: access_log
            rejoin: next
      - filter: access_log
        response_conditions:
          - unless:
              status: [500]
      - filter: static_response
        status: 204
"#;

    #[test]
    fn dump_defaults_appear_under_configuration() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters: []
"#,
        )
        .unwrap();

        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            yaml.contains("shutdown_timeout_secs: 30"),
            "defaults should appear: {yaml}"
        );
        assert!(
            yaml.contains("config_source: test.yaml"),
            "config_source should appear: {yaml}"
        );
    }

    #[test]
    fn resolved_filters_preserve_chain_order() {
        let config = Config::from_yaml(ORDERED_CHAINS_YAML).unwrap();

        let dump = build_dump(&config, "test.yaml").unwrap();
        let filters = &dump.resolved_listeners[0].filters;
        assert_eq!(filters.len(), 3);
        assert_filter(&filters[0], "first", 0, 0, "request_id");
        assert_filter(&filters[1], "second", 0, 1, "access_log");
        assert_filter(&filters[2], "second", 1, 2, "router");
    }

    const CREDENTIAL_INJECTION_ENV_VAR_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: credential_injection
        clusters:
          - name: backend
            header: Authorization
            env_var: "SECRET_TOKEN"
            header_prefix: "Bearer "
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:9090"
insecure_options:
  allow_private_endpoints: true
"#;

    #[test]
    fn representative_config_roundtrips_through_yaml_serialization() {
        let config = Config::from_yaml(REPRESENTATIVE_CONFIG_YAML).unwrap();
        let serialized = serde_yaml::to_string(&config).unwrap();

        assert!(
            serialized.contains("when:"),
            "request conditions should serialize as maps"
        );
        assert!(
            serialized.contains("unless:"),
            "response conditions should serialize as maps"
        );
        assert!(
            !serialized.contains("!when"),
            "request conditions should not serialize as tags"
        );
        assert!(
            !serialized.contains("!unless"),
            "response conditions should not serialize as tags"
        );

        let reparsed = Config::from_yaml(&serialized).unwrap();
        assert_eq!(reparsed.listeners.len(), config.listeners.len());
        assert_eq!(reparsed.filter_chains.len(), config.filter_chains.len());
    }

    #[test]
    fn empty_listener_chains_produce_empty_filter_list() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters: []
"#,
        )
        .unwrap();

        let dump = build_dump(&config, "test.yaml").unwrap();
        let listener = &dump.resolved_listeners[0];
        assert!(listener.filters.is_empty(), "empty chain should produce no filters");
        assert_eq!(listener.chains, vec!["main"]);
    }

    #[test]
    fn failure_mode_serializes_lowercase() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: access_log
        failure_mode: open
      - filter: router
        routes: []
"#,
        )
        .unwrap();

        let dump = build_dump(&config, "test.yaml").unwrap();
        assert_eq!(dump.resolved_listeners[0].filters[0].failure_mode, FailureMode::Open);
        assert_eq!(dump.resolved_listeners[0].filters[1].failure_mode, FailureMode::Closed);

        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            yaml.contains("failure_mode: open"),
            "open should serialize lowercase: {yaml}"
        );
        assert!(
            yaml.contains("failure_mode: closed"),
            "closed should serialize lowercase: {yaml}"
        );
    }

    #[test]
    fn filter_name_included_when_set() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        name: routing
        routes: []
"#,
        )
        .unwrap();

        let dump = build_dump(&config, "test.yaml").unwrap();
        assert_eq!(dump.resolved_listeners[0].filters[0].name.as_deref(), Some("routing"));
    }

    const CONDITION_HEADER_MATCHER_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    conditions:
      - when:
          headers:
            authorization: "Bearer chain-secret-token"
            x-session-id: "session-identifier-secret"
            x-tenant: "acme"
    filters:
      - filter: request_id
        conditions:
          - unless:
              headers:
                x-api-key: "filter-secret-key"
        response_conditions:
          - when:
              headers:
                x-auth-token: "response-secret-token"
"#;

    const ROUTE_HEADER_MATCHER_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            headers:
              authorization: "Bearer route-secret-token"
              x-tenant: "acme"
            cluster: backend
"#;

    #[cfg(feature = "iterative-request-router")]
    const IRR_STEP_CONDITION_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: iterative_request_router
        initial_step: model-call
        steps:
          - name: model-call
            filters:
              - filter: request_id
                conditions:
                  - when:
                      headers:
                        authorization: "Bearer IRR_REVIEW_SENTINEL"
                        x-tenant: "acme"
            on_result:
              - default: true
"#;

    #[cfg(feature = "iterative-request-router")]
    const IRR_STEP_CREDENTIAL_INJECTION_YAML: &str = r#"
listeners:
  - name: gateway
    address: "127.0.0.1:8080"
    filter_chains: [sequence]
filter_chains:
  - name: sequence
    filters:
      - filter: iterative_request_router
        initial_step: step-a
        steps:
          - name: step-a
            filters:
              - filter: credential_injection
                clusters:
                  - name: service-a
                    header: Authorization
                    value: "IRR_NESTED_SECRET_abc123"
                    header_prefix: "Bearer "
              - filter: router
                routes:
                  - path_prefix: "/"
                    cluster: service-a
              - filter: load_balancer
                clusters:
                  - name: service-a
                    endpoints: ["127.0.0.1:3000"]
            on_result:
              - default: true
                done: true
insecure_options:
  allow_private_endpoints: true
"#;

    const CREDENTIAL_INJECTION_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: credential_injection
        clusters:
          - name: backend
            header: Authorization
            value: "super-secret-key"
            header_prefix: "Bearer "
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:9090"
insecure_options:
  allow_private_endpoints: true
"#;

    #[test]
    fn credential_injection_values_redacted_in_dump() {
        let config = Config::from_yaml(CREDENTIAL_INJECTION_YAML).unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !yaml.contains("super-secret-key"),
            "credential value must be redacted in dump: {yaml}"
        );
        assert!(yaml.contains("[REDACTED]"), "redaction marker must appear: {yaml}");
        assert!(
            yaml.contains("header_prefix"),
            "non-sensitive fields must remain: {yaml}"
        );
    }

    #[test]
    fn vendor_credential_header_value_redacted_in_dump() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: headers
        request_set:
          - name: X-Vault-Token
            value: "s.9f2c1a2b3c4d5e6f"
          - name: X-Trace-Id
            value: "trace-123"
"#,
        )
        .unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !yaml.contains("s.9f2c1a2b3c4d5e6f"),
            "a token carried under a vendor header name must be redacted: {yaml}"
        );
        assert!(
            yaml.contains("trace-123"),
            "a non-credential header value must remain visible: {yaml}"
        );
    }

    #[test]
    fn passwd_jwt_and_session_header_values_redacted_in_dump() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: headers
        request_set:
          - name: X-Passwd
            value: "passwd-value"
          - name: X-JWT
            value: "jwt-value"
          - name: X-Session
            value: "session-value"
"#,
        )
        .unwrap();
        let yaml = serde_yaml::to_string(&build_dump(&config, "test.yaml").unwrap()).unwrap();
        for value in ["passwd-value", "jwt-value", "session-value"] {
            assert!(!yaml.contains(value), "{value} must be redacted: {yaml}");
        }
    }

    #[test]
    fn condition_header_matcher_credentials_redacted_in_dump() {
        let config = Config::from_yaml(CONDITION_HEADER_MATCHER_YAML).unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !yaml.contains("chain-secret-token"),
            "a credential in a chain-level condition header matcher must be redacted: {yaml}"
        );
        assert!(
            !yaml.contains("session-identifier-secret"),
            "a session identifier in a condition header matcher must be redacted: {yaml}"
        );
        assert!(
            !yaml.contains("filter-secret-key"),
            "a credential in a filter-level request condition matcher must be redacted: {yaml}"
        );
        assert!(
            !yaml.contains("response-secret-token"),
            "a credential in a response condition matcher must be redacted: {yaml}"
        );
        assert!(
            yaml.contains("acme"),
            "a non-credential condition header matcher value must remain visible: {yaml}"
        );
    }

    #[test]
    fn route_header_matcher_credentials_redacted_in_dump() {
        let config = Config::from_yaml(ROUTE_HEADER_MATCHER_YAML).unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !yaml.contains("route-secret-token"),
            "a credential in a router route header matcher must be redacted: {yaml}"
        );
        assert!(
            yaml.contains("acme"),
            "a non-credential route header matcher value must remain visible: {yaml}"
        );
    }

    #[cfg(feature = "iterative-request-router")]
    #[test]
    fn iterative_router_step_condition_credentials_redacted_in_dump() {
        let config = Config::from_yaml(IRR_STEP_CONDITION_YAML).unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !yaml.contains("IRR_REVIEW_SENTINEL"),
            "a credential in an iterative_request_router step condition matcher must be redacted: {yaml}"
        );
        assert!(
            yaml.contains("acme"),
            "a non-credential step condition header matcher value must remain visible: {yaml}"
        );
    }

    #[cfg(feature = "iterative-request-router")]
    #[test]
    fn iterative_router_step_credential_injection_redacted_in_dump() {
        let config = Config::from_yaml(IRR_STEP_CREDENTIAL_INJECTION_YAML).unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !yaml.contains("IRR_NESTED_SECRET_abc123"),
            "a credential_injection value nested in an iterative_request_router step must be redacted: {yaml}"
        );
        assert!(yaml.contains("[REDACTED]"), "redaction marker must appear: {yaml}");
        assert!(
            yaml.contains("header_prefix"),
            "non-sensitive fields must remain: {yaml}"
        );
    }

    #[test]
    fn database_url_redacted_in_dump() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: some_db_filter
        backend: postgres
        database_url: "postgres://user:super-secret-db-pass@localhost:5432/praxis"
"#,
        )
        .unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !yaml.contains("super-secret-db-pass"),
            "database_url credential must be redacted in dump: {yaml}"
        );
        assert!(
            yaml.contains("database_url: '[REDACTED]'"),
            "database_url should be replaced with the redaction marker: {yaml}"
        );
    }

    const BRANCH_CHAIN_DATABASE_URL_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: request_id
        name: mark
        branch_chains:
          - name: persist_branch
            chains:
              - name: inline_store
                filters:
                  - filter: some_db_filter
                    backend: postgres
                    database_url: "postgres://user:super-secret-db-pass@localhost:5432/praxis"
            rejoin: next
"#;

    #[test]
    fn branch_chain_database_url_redacted_in_dump() {
        let config = Config::from_yaml(BRANCH_CHAIN_DATABASE_URL_YAML).unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let yaml = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !yaml.contains("super-secret-db-pass"),
            "branch chain database_url credential must be redacted in dump: {yaml}"
        );
        assert!(
            yaml.contains("database_url: '[REDACTED]'"),
            "branch chain database_url should be replaced with the redaction marker: {yaml}"
        );
    }

    #[test]
    fn redact_credential_values_no_clusters_key() {
        let mut config = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
        config.as_mapping_mut().unwrap().insert(
            serde_yaml::Value::String("header".to_owned()),
            serde_yaml::Value::String("Authorization".to_owned()),
        );
        redact_credential_values(&mut config);
        assert!(
            !config
                .as_mapping()
                .unwrap()
                .contains_key(serde_yaml::Value::String("clusters".to_owned())),
            "config without clusters key should remain unchanged"
        );
    }

    #[test]
    fn credential_injection_env_var_redacted_in_dump() {
        let config = Config::from_yaml(CREDENTIAL_INJECTION_ENV_VAR_YAML).unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();
        let output = serde_yaml::to_string(&dump).unwrap();
        assert!(
            !output.contains("SECRET_TOKEN"),
            "env_var credential must be redacted: {output}"
        );
        assert!(output.contains("[REDACTED]"), "redaction marker must appear: {output}");
        assert!(
            output.contains("header_prefix"),
            "non-sensitive fields must remain: {output}"
        );
    }

    #[test]
    fn redact_sensitive_keys_nested_password() {
        let mut value: serde_yaml::Value =
            serde_yaml::from_str("some_filter:\n  config:\n    password: secret123").expect("test YAML must parse");
        redact_sensitive_keys(&mut value);
        let nested_password = value
            .as_mapping()
            .unwrap()
            .get(serde_yaml::Value::String("some_filter".to_owned()))
            .unwrap()
            .as_mapping()
            .unwrap()
            .get(serde_yaml::Value::String("config".to_owned()))
            .unwrap()
            .as_mapping()
            .unwrap()
            .get(serde_yaml::Value::String("password".to_owned()))
            .unwrap();
        assert_eq!(
            nested_password.as_str(),
            Some("[REDACTED]"),
            "nested password field must be redacted"
        );
    }

    #[test]
    fn redact_sensitive_keys_extended_field_names() {
        let mut value: serde_yaml::Value =
            serde_yaml::from_str("api_key: abc\nclient_secret: def\nsigning_key: ghi\nkeep: visible")
                .expect("test YAML must parse");
        redact_sensitive_keys(&mut value);
        let mapping = value.as_mapping().unwrap();
        for field in ["api_key", "client_secret", "signing_key"] {
            assert_eq!(
                mapping
                    .get(serde_yaml::Value::String(field.to_owned()))
                    .and_then(|val| val.as_str()),
                Some("[REDACTED]"),
                "{field} must be redacted"
            );
        }
        assert_eq!(
            mapping
                .get(serde_yaml::Value::String("keep".to_owned()))
                .and_then(|val| val.as_str()),
            Some("visible"),
            "non-sensitive field must not be redacted"
        );
    }

    #[test]
    fn redact_credential_header_value_in_request_set() {
        let mut value: serde_yaml::Value = serde_yaml::from_str(
            "request_set:\n  - name: Authorization\n    value: Bearer sekret\n  - name: X-Trace\n    value: keep-me",
        )
        .expect("test YAML must parse");
        redact_sensitive_keys(&mut value);
        let seq = value
            .as_mapping()
            .unwrap()
            .get(serde_yaml::Value::String("request_set".to_owned()))
            .unwrap()
            .as_sequence()
            .unwrap();
        assert_eq!(
            seq[0]
                .as_mapping()
                .unwrap()
                .get(serde_yaml::Value::String("value".to_owned()))
                .and_then(|val| val.as_str()),
            Some("[REDACTED]"),
            "Authorization header value must be redacted (case-insensitive match)"
        );
        assert_eq!(
            seq[1]
                .as_mapping()
                .unwrap()
                .get(serde_yaml::Value::String("value".to_owned()))
                .and_then(|val| val.as_str()),
            Some("keep-me"),
            "non-credential header value must not be redacted"
        );
    }

    #[test]
    fn write_dump_produces_valid_yaml() {
        let config = Config::from_yaml(ORDERED_CHAINS_YAML).unwrap();
        let dump = build_dump(&config, "test.yaml").unwrap();

        let mut buf = Vec::new();
        write_dump(&dump, &mut buf).unwrap();

        let output = String::from_utf8(buf).expect("dump output should be valid UTF-8");
        let reparsed: serde_yaml::Value = serde_yaml::from_str(&output).expect("dump output should be valid YAML");
        let mapping = reparsed.as_mapping().expect("dump should be a YAML mapping");
        assert!(
            mapping.contains_key(serde_yaml::Value::String("config_source".to_owned())),
            "dump must contain config_source key"
        );
        assert!(
            mapping.contains_key(serde_yaml::Value::String("resolved_listeners".to_owned())),
            "dump must contain resolved_listeners key"
        );
    }

    #[test]
    fn redact_credential_values_non_sequence_clusters() {
        let mut config = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
        config.as_mapping_mut().unwrap().insert(
            serde_yaml::Value::String("clusters".to_owned()),
            serde_yaml::Value::String("not-a-sequence".to_owned()),
        );
        redact_credential_values(&mut config);
        let clusters = config
            .as_mapping()
            .unwrap()
            .get(serde_yaml::Value::String("clusters".to_owned()))
            .unwrap();
        assert_eq!(
            clusters.as_str(),
            Some("not-a-sequence"),
            "non-sequence clusters value should remain unchanged"
        );
    }

    // -------------------------------------------------------------------------
    // Service-Config Redaction (two-pass, over ValidatedServices)
    // -------------------------------------------------------------------------

    /// Payload of `DumpDbFactory`.
    struct DumpDbPayload;

    /// Config of `DumpDbFactory` carrying a nested credentials struct.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct DumpDbConfig {
        /// Backend host (not sensitive).
        host: String,
        /// Backend port (not sensitive).
        port: u16,
        /// Nested credentials struct (a sensitive subtree).
        credentials: DumpDbCredentials,
    }

    /// Credentials of `DumpDbConfig`.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct DumpDbCredentials {
        /// Path to a private key file, redacted by `redact_config` (Pass 1).
        file: String,
        /// Nested password source, redacted by the leaf walk (Pass 2).
        password: DumpDbPassword,
        /// TLS toggle: a boolean leaf that must survive redaction.
        tls_enabled: bool,
        /// Bearer tokens: sequence leaves inside a sensitive subtree.
        tokens: Vec<String>,
        /// Externally tagged auth source, serialized as `Value::Tagged`.
        auth: DumpDbAuth,
    }

    /// Password source of `DumpDbCredentials`.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct DumpDbPassword {
        /// Environment variable holding the password.
        env_var: String,
    }

    /// Externally tagged auth source of `DumpDbCredentials`.
    ///
    /// `serde_yaml::to_value` renders these variants as `Value::Tagged`
    /// (`!Token …`, `!File …`), so the fixture proves the leaf walk recurses
    /// into tagged wrappers without collapsing them.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    enum DumpDbAuth {
        /// Inline bearer token.
        Token(String),
        /// Path to a token file.
        File(String),
    }

    /// A factory whose `redact_config` covers its own secret path.
    struct DumpDbFactory;

    impl ServiceFactory for DumpDbFactory {
        type Config = DumpDbConfig;
        type Service = DumpDbPayload;

        fn create<'a>(
            &'a self,
            _cfg: &'a DumpDbConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<DumpDbPayload>, ServiceError>> + Send + 'a {
            async { Err(ServiceError::Cancelled) }
        }

        fn redact_config(&self, cfg: &DumpDbConfig) -> DumpDbConfig {
            let mut redacted = cfg.clone();
            redacted.credentials.file = "[REDACTED]".to_owned();
            redacted
        }

        fn classify_change(&self, _old: &DumpDbConfig, _new: &DumpDbConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    const DUMP_DB_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters: []
services:
  instances:
    db:
      type: dump_db
      host: "db.internal"
      port: 5432
      credentials:
        file: "/etc/secret/key.pem"
        password:
          env_var: "PG_PASS"
        tls_enabled: true
        tokens: ["secret-one", "secret-two"]
        auth: !Token "token-secret-value"
"#;

    /// Run `dump_with_composition` over `DUMP_DB_YAML` and return the output.
    fn dump_db_output() -> String {
        let config = Config::from_yaml(DUMP_DB_YAML).unwrap();
        let composition = ServerComposition::standard().add_service_factory("dump_db", DumpDbFactory);
        let mut buffer = Vec::new();
        dump_with_composition(&config, "test.yaml", composition, &mut buffer).unwrap();
        String::from_utf8(buffer).expect("dump output should be valid UTF-8")
    }

    #[test]
    fn dump_with_composition_redacts_custom_path_and_nested_credentials_preserving_shape() {
        let yaml = dump_db_output();
        assert!(
            !yaml.contains("/etc/secret/key.pem"),
            "the factory-redacted key path (Pass 1) must not leak: {yaml}"
        );
        assert!(
            !yaml.contains("PG_PASS"),
            "the nested password env var (Pass 2) must not leak: {yaml}"
        );
        assert!(
            !yaml.contains("secret-one") && !yaml.contains("secret-two"),
            "string leaves in sequences inside a sensitive subtree must be redacted: {yaml}"
        );
        assert!(
            !yaml.contains("token-secret-value"),
            "the string under an externally tagged enum variant must not leak: {yaml}"
        );
        assert!(
            yaml.contains("auth: !Token '[REDACTED]'"),
            "the tagged wrapper must survive redaction with its leaf redacted: {yaml}"
        );
        assert!(
            yaml.contains("db.internal"),
            "the non-sensitive host must remain: {yaml}"
        );
        assert!(
            yaml.contains("port: 5432"),
            "the numeric leaf must keep its shape: {yaml}"
        );
        assert!(
            yaml.contains("tls_enabled: true"),
            "the boolean leaf must keep its shape: {yaml}"
        );
        assert!(
            yaml.contains("env_var: '[REDACTED]'"),
            "the redaction marker must appear: {yaml}"
        );
    }

    #[test]
    fn dumped_configuration_round_trips_through_from_yaml_and_service_validate() {
        let output = dump_db_output();

        let parsed: serde_yaml::Value = serde_yaml::from_str(&output).expect("dump output should be valid YAML");
        let configuration = parsed
            .get("configuration")
            .expect("dump must contain the configuration key");
        let config_yaml = serde_yaml::to_string(configuration).unwrap();
        let round_tripped = Config::from_yaml(&config_yaml).expect("the dumped configuration must re-parse");

        let db = round_tripped
            .services
            .instances
            .get("db")
            .expect("the db instance must survive the round trip");
        let credentials = db
            .config
            .get("credentials")
            .expect("credentials must stay a mapping, not collapse to a scalar");
        assert_eq!(
            credentials.get("file").and_then(serde_yaml::Value::as_str),
            Some("[REDACTED]"),
            "the redacted key path must round-trip: {config_yaml}"
        );
        assert_eq!(
            credentials
                .get("password")
                .expect("password must stay a mapping")
                .get("env_var")
                .and_then(serde_yaml::Value::as_str),
            Some("[REDACTED]"),
            "the redacted env var must round-trip inside its nested struct: {config_yaml}"
        );
        assert_eq!(
            credentials.get("tls_enabled").and_then(serde_yaml::Value::as_bool),
            Some(true),
            "the boolean leaf must round-trip as a bool: {config_yaml}"
        );
        match credentials.get("auth") {
            Some(serde_yaml::Value::Tagged(tagged)) => {
                assert!(
                    tagged.tag.to_string().contains("Token"),
                    "the tag wrapper must survive the round trip: {config_yaml}"
                );
                assert_eq!(
                    tagged.value.as_str(),
                    Some("[REDACTED]"),
                    "the string under the tag must round-trip redacted: {config_yaml}"
                );
            },
            other => panic!("auth must stay a tagged value, got {other:?}: {config_yaml}"),
        }

        let mut factories = ServiceFactoryRegistry::new();
        factories.register("dump_db", DumpDbFactory).unwrap();
        ServiceRegistry::validate(&round_tripped.services, &factories)
            .expect("the redacted services section must revalidate against the same factories");
    }

    #[test]
    fn redact_sensitive_leaves_preserves_structure_and_redacts_sequence_strings() {
        let mut value: serde_yaml::Value = serde_yaml::from_str(
            "host: db.internal\nport: 5432\nretry: null\nauth: !Token tagged-secret\ncredentials:\n  tokens: [secret-one, secret-two]\n  password:\n    env_var: PG_PASS\n  tls_enabled: true\n",
        )
        .expect("test YAML must parse");
        redact_sensitive_leaves(&mut value, false);

        let mapping = value.as_mapping().unwrap();
        assert_eq!(
            mapping
                .get(serde_yaml::Value::String("host".to_owned()))
                .and_then(serde_yaml::Value::as_str),
            Some("db.internal"),
            "leaves outside a sensitive subtree stay visible"
        );
        match mapping.get(serde_yaml::Value::String("auth".to_owned())) {
            // A sensitive tag name opens a sensitive subtree even outside a
            // named key: the wrapper survives, its string leaf is redacted.
            Some(serde_yaml::Value::Tagged(tagged)) => {
                assert!(
                    tagged.tag.to_string().contains("Token"),
                    "the tag wrapper must survive: {value:?}"
                );
                assert_eq!(
                    tagged.value.as_str(),
                    Some("[REDACTED]"),
                    "the tagged string leaf must be redacted via the tag name"
                );
            },
            other => panic!("auth must stay a tagged value, got {other:?}"),
        }
        let credentials = mapping
            .get(serde_yaml::Value::String("credentials".to_owned()))
            .unwrap()
            .as_mapping()
            .expect("credentials must stay a mapping");
        let tokens = credentials
            .get(serde_yaml::Value::String("tokens".to_owned()))
            .unwrap()
            .as_sequence()
            .expect("tokens must stay a sequence");
        assert_eq!(tokens.len(), 2, "sequence elements are not dropped");
        for token in tokens {
            assert_eq!(
                token.as_str(),
                Some("[REDACTED]"),
                "sequence string leaves are redacted"
            );
        }
        assert_eq!(
            credentials
                .get(serde_yaml::Value::String("password".to_owned()))
                .unwrap()
                .as_mapping()
                .expect("password must stay a mapping")
                .get(serde_yaml::Value::String("env_var".to_owned()))
                .and_then(serde_yaml::Value::as_str),
            Some("[REDACTED]"),
            "nested sensitive string leaves are redacted"
        );
        assert_eq!(
            credentials
                .get(serde_yaml::Value::String("tls_enabled".to_owned()))
                .and_then(serde_yaml::Value::as_bool),
            Some(true),
            "boolean leaves keep their shape inside a sensitive subtree"
        );
        assert!(
            mapping
                .get(serde_yaml::Value::String("retry".to_owned()))
                .is_some_and(serde_yaml::Value::is_null),
            "null leaves outside a sensitive subtree keep their shape"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Assert a resolved filter's chain, indices, and type name.
    fn assert_filter(resolved: &ResolvedFilterDump, chain: &str, chain_idx: usize, pipeline_idx: usize, filter: &str) {
        assert_eq!(resolved.chain, chain, "chain mismatch for filter {filter}");
        assert_eq!(
            resolved.chain_index, chain_idx,
            "chain_index mismatch for filter {filter}"
        );
        assert_eq!(
            resolved.pipeline_index, pipeline_idx,
            "pipeline_index mismatch for filter {filter}"
        );
        assert_eq!(resolved.filter, filter, "filter type mismatch");
    }
}
