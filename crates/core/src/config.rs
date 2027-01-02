// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! YAML configuration parsing, defaults, and validation.
//!
//! Defines the root `Config` struct deserialized from
//! `praxis.yaml`. Submodules provide per-section types
//! (`Listener`, `RuntimeConfig`, `AdminConfig`,
//! `BodyLimitsConfig`), filter chain and branch chain models,
//! and a validation pass that checks structural invariants before
//! the server starts. The `bootstrap` module handles config file
//! discovery and fallback resolution.

use std::path::Path;

use serde::Deserialize;

mod admin;
mod body_limits;
mod bootstrap;
mod branch_chain;
mod chain_ref;
mod cluster;
mod condition;
mod deprecation;
mod expanded_chains;
mod filters;
mod forward_proxy;
mod hedge_policy;
mod insecure_options;
mod jobs;
mod listener;
mod logging;
mod metrics;
mod parse;
mod redaction;
mod route;
pub mod runtime;
mod services;
mod telemetry;
mod udp;
mod validate;

pub use admin::{AdminConfig, ReadinessMode};
pub use body_limits::{
    ABSOLUTE_MAX_BODY_BYTES, BodyLimitsConfig, BufferLimit, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_BUFFER_BYTES,
    MAX_BUFFER_BYTES,
};
pub use bootstrap::{ConfigFile, DEFAULT_CONFIG, load_config};
pub use branch_chain::{BranchChainConfig, BranchCondition, MAX_RESULT_KEY_LEN, ResultMatch};
pub use chain_ref::ChainRef;
pub use cluster::{
    AuthoritySource, BackoffConfig, BudgetPercent, Cluster, ClusterHttpOptions, ConsistentHashOpts,
    DEFAULT_MAX_RETRIES, DEFAULT_RETRY_BODY_LIMIT_BYTES, Endpoint, HashFunction, HealthCheckConfig, HealthCheckType,
    HttpStatusCode, InputModality, LoadBalancerStrategy, MAX_EFFECTIVE_RETRIES, MAX_RETRY_BODY_LIMIT_BYTES, MaglevOpts,
    ParameterisedStrategy, PriorityOpts, RetriableCondition, RetryBodyLimit, RetryBudgetConfig, RetryPolicy,
    RingHashOpts, SimpleStrategy, SlowStartConfig, SubsetFallbackPolicy, SubsetOpts, UpstreamAuthority,
    UpstreamHttpVersion, ZoneAwareOpts,
};
pub use condition::{
    ApplicationMatch, BoundUpstreamMatch, Condition, ConditionMatch, ResponseCondition, ResponseConditionMatch,
    SelectedUpstreamMatch,
};
pub use deprecation::{DeprecationWarnings, InlineChainDeprecations};
pub use expanded_chains::ExpandedFilterChains;
pub use filters::{FailureMode, FilterChainConfig, FilterEntry};
pub use forward_proxy::{DestinationRule, ForwardProxyConfig};
pub use hedge_policy::{HedgePolicy, MAX_HEDGE_ATTEMPTS};
pub use insecure_options::{InsecureFlag, InsecureOptions, SkipPipelineChecks};
pub use jobs::{JobQueueSize, JobQueuedBytes, JobTimeoutSecs, JobWorkers, JobsConfig};
#[cfg(feature = "path-normalization")]
pub use listener::PathNormalization;
pub use listener::{Listener, ListenerTls, ProtocolKind, UpgradeAction, UpgradePolicy};
pub use logging::{DEFAULT_BUFFER_SIZE_LINES, LogOutput, LoggingConfig};
pub use metrics::{MetricLabel, MetricLabelsConfig, MetricsConfig, RouteTemplates};
use parse::check_yaml_safety;
pub use parse::read_config_file;
pub use praxis_tls::{CachedClusterTls, ClusterTls};
pub use redaction::{is_credential_header_name, redact_condition_headers, redact_response_condition_headers};
pub use route::{PathMatch, Route};
pub use runtime::{DEFAULT_SUBREQUEST_POOL_SIZE, RuntimeConfig};
pub use services::{ReadinessImpact, ServiceDuration, ServiceInstanceConfig, ServicePolicyConfig, ServicesConfig};
#[cfg(feature = "otel")]
pub(crate) use telemetry::OTLP_PROTOCOL_ENV_VAR;
pub use telemetry::TelemetryConfig;
pub use udp::{UdpConfig, UdpRoutingMode};
pub use validate::{
    ClusterDeclarations, MAX_BRANCH_DEPTH, MAX_ITERATIONS_CEILING, TERMINAL_FILTERS, count_build_branches,
    is_ssrf_sensitive, resolve_chain_entries_references, validate_chain_entries_branch_chains,
    validate_chain_entries_cardinality, validate_chain_entries_conditions, validate_chain_entries_inline_clusters,
};

// -----------------------------------------------------------------------------
// Config
// -----------------------------------------------------------------------------

/// Top-level proxy configuration.
///
/// ```
/// use praxis_core::config::Config;
///
/// let config = Config::from_yaml(
///     r#"
/// listeners:
///   - name: web
///     address: "127.0.0.1:8080"
///     filter_chains: [main]
/// filter_chains:
///   - name: main
///     filters:
///       - filter: static_response
///         status: 200
/// "#,
/// )
/// .unwrap();
/// assert_eq!(config.listeners[0].address, "127.0.0.1:8080");
/// ```
#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Admin endpoint settings (address and verbosity).
    #[serde(default)]
    pub admin: AdminConfig,

    /// Global hard ceilings on request and response body size.
    #[serde(default)]
    pub body_limits: BodyLimitsConfig,

    /// Cluster definitions referenced by filters.
    #[serde(default)]
    pub clusters: Vec<Cluster>,

    /// Named filter chains.
    #[serde(default)]
    pub filter_chains: Vec<FilterChainConfig>,

    /// Consolidated security overrides. All default to `false`.
    #[serde(default)]
    pub insecure_options: InsecureOptions,

    /// Background job queue settings. Absent means no job runtime is started.
    ///
    /// Requires the `jobs-config` Cargo feature, which is off by default:
    /// without it the key is unknown, and a build that enables the feature
    /// warns at startup because nothing reads the section yet.
    #[cfg_attr(not(feature = "jobs-config"), serde(skip))]
    #[serde(default)]
    pub jobs: Option<JobsConfig>,

    /// Proxy listeners to bind.
    pub listeners: Vec<Listener>,

    /// Optional Prometheus metric collection settings.
    #[serde(default)]
    pub metrics: MetricsConfig,

    /// Runtime configuration knobs.
    #[serde(default)]
    pub runtime: RuntimeConfig,

    /// Long-lived resources shared by filters and pipeline extensions.
    ///
    /// An empty section is inert. Factory-specific validation and dependency
    /// resolution happen later, against the factories registered by the
    /// embedding server composition.
    #[serde(default, skip_serializing_if = "ServicesConfig::is_default")]
    pub services: ServicesConfig,

    /// Delay after shutdown begins before graceful connection shutdown; it
    /// counts against `shutdown_timeout_secs`.
    #[serde(default)]
    pub shutdown_drain_delay_secs: u64,

    /// Total budget for a graceful shutdown, including the drain delay.
    #[serde(default = "default_shutdown_timeout_secs")]
    pub shutdown_timeout_secs: u64,

    /// OpenTelemetry tracing export settings.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

impl Config {
    /// Parse config from a YAML string.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] if the YAML is invalid, oversized, or fails validation.
    ///
    /// # Security: Error Messages
    ///
    /// Parse errors from `serde_yaml` may include context snippets from the input YAML.
    /// This is acceptable for server-side operator tooling but callers should avoid
    /// exposing these errors to untrusted end users.
    ///
    /// ```
    /// use praxis_core::config::Config;
    ///
    /// let cfg = Config::from_yaml(
    ///     r#"
    /// listeners:
    ///   - name: web
    ///     address: "127.0.0.1:8080"
    ///     filter_chains: [main]
    /// filter_chains:
    ///   - name: main
    ///     filters:
    ///       - filter: static_response
    ///         status: 200
    /// "#,
    /// )
    /// .unwrap();
    /// assert_eq!(cfg.listeners[0].address, "127.0.0.1:8080");
    /// ```
    ///
    /// [`ProxyError::Config`]: crate::errors::ProxyError::Config
    pub fn from_yaml(yaml: &str) -> Result<Self, crate::errors::ProxyError> {
        let (config, warnings) = Self::from_yaml_with_deprecations(yaml)?;
        warnings.emit();
        Ok(config)
    }

    /// Parse a candidate and retain its deprecation warnings until logging is configured.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for invalid YAML or invalid settings.
    pub fn from_yaml_with_deprecations(yaml: &str) -> Result<(Self, DeprecationWarnings), crate::errors::ProxyError> {
        check_yaml_safety(yaml)?;

        let mut config: Config = serde_yaml::from_str(yaml)
            .map_err(|err| crate::errors::ProxyError::Config(format!("invalid YAML: {err}")))?;

        config.validate()?;

        let warnings = deprecation::collect(&config, yaml);
        Ok((config, warnings))
    }

    /// Load and validate config from a YAML file.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] if the file cannot be read or contains invalid config.
    ///
    /// ```no_run
    /// use std::path::Path;
    ///
    /// use praxis_core::config::Config;
    ///
    /// let cfg = Config::from_file(Path::new("praxis.yaml")).unwrap();
    /// println!("listeners: {}", cfg.listeners.len());
    /// ```
    ///
    /// [`ProxyError::Config`]: crate::errors::ProxyError::Config
    pub fn from_file(path: &Path) -> Result<Self, crate::errors::ProxyError> {
        Self::from_config_file(&ConfigFile::read(path)?)
    }

    /// Parse and validate the text of an already-read [`ConfigFile`].
    ///
    /// Reading and parsing are separate so the caller can keep the file
    /// (path plus the exact text) for the hot-reload watcher's baseline.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] if the content is invalid.
    ///
    /// ```
    /// use praxis_core::config::{Config, ConfigFile, DEFAULT_CONFIG};
    ///
    /// let file = ConfigFile {
    ///     path: "praxis.yaml".into(),
    ///     content: DEFAULT_CONFIG.to_owned(),
    /// };
    /// let cfg = Config::from_config_file(&file).unwrap();
    /// assert!(!cfg.listeners.is_empty());
    /// ```
    ///
    /// [`ProxyError::Config`]: crate::errors::ProxyError::Config
    pub fn from_config_file(file: &ConfigFile) -> Result<Self, crate::errors::ProxyError> {
        Self::from_yaml(&file.content)
    }

    /// Parse `file` when there is one, or `fallback_yaml` when there is none.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] if the chosen source is invalid.
    ///
    /// ```
    /// use praxis_core::config::{Config, DEFAULT_CONFIG};
    ///
    /// let cfg = Config::from_config_file_or(None, DEFAULT_CONFIG).unwrap();
    /// assert!(!cfg.listeners.is_empty());
    /// ```
    ///
    /// [`ProxyError::Config`]: crate::errors::ProxyError::Config
    pub fn from_config_file_or(
        file: Option<&ConfigFile>,
        fallback_yaml: &str,
    ) -> Result<Self, crate::errors::ProxyError> {
        let Some(file) = file else {
            tracing::info!("no config file found, using built-in default");
            return Self::from_yaml(fallback_yaml);
        };
        Self::from_config_file(file)
    }

    /// Resolve configuration file. Fall back to `praxis.yaml` in the working directory, then `fallback_yaml`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] if the resolved config source cannot be loaded or is invalid.
    ///
    /// ```no_run
    /// use praxis_core::config::Config;
    ///
    /// let yaml = "listeners: [{name: w, address: '0:80'}]";
    /// let cfg = Config::load(None, yaml).unwrap();
    /// ```
    ///
    /// [`ProxyError::Config`]: crate::errors::ProxyError::Config
    pub fn load(explicit_path: Option<&str>, fallback_yaml: &str) -> Result<Self, crate::errors::ProxyError> {
        Self::load_from(ConfigFile::resolve_path(explicit_path).as_deref(), fallback_yaml)
    }

    /// Load from an already-resolved source: the file at `path`, or
    /// `fallback_yaml` when there is none.
    ///
    /// Callers that also need the path (to watch it for reloads) resolve it
    /// once and pass it here, so the loaded config and the watched file
    /// cannot disagree. Callers that also need the text that was parsed, for
    /// the watcher's baseline, use [`ConfigFile::read`] and
    /// [`Config::from_config_file_or`] directly instead.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] if the source cannot be loaded or is invalid.
    ///
    /// ```
    /// use praxis_core::config::{Config, DEFAULT_CONFIG};
    ///
    /// let cfg = Config::load_from(None, DEFAULT_CONFIG).unwrap();
    /// assert!(!cfg.listeners.is_empty());
    /// ```
    ///
    /// [`ProxyError::Config`]: crate::errors::ProxyError::Config
    pub fn load_from(path: Option<&Path>, fallback_yaml: &str) -> Result<Self, crate::errors::ProxyError> {
        let file = path.map(ConfigFile::read).transpose()?;
        Self::from_config_file_or(file.as_ref(), fallback_yaml)
    }
}

/// Serde default for [`Config::shutdown_timeout_secs`].
fn default_shutdown_timeout_secs() -> u64 {
    30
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
    clippy::too_many_lines,
    clippy::panic,
    reason = "tests use unwrap/expect/indexing/raw strings/panic for brevity"
)]
mod tests {
    use std::path::Path;

    use super::{Config, DEFAULT_MAX_BODY_BYTES};

    #[test]
    fn default_shutdown_timeout_is_30() {
        let config = Config::from_yaml(VALID_YAML).unwrap();
        assert_eq!(
            config.shutdown_drain_delay_secs, 0,
            "drain delay should default to zero"
        );
        assert_eq!(
            config.shutdown_timeout_secs, 30,
            "default shutdown timeout should be 30s"
        );
    }

    #[test]
    fn default_runtime_config() {
        let config = Config::from_yaml(VALID_YAML).unwrap();
        assert_eq!(config.runtime.threads, 0, "default threads should be 0");
        assert!(config.runtime.work_stealing, "default work_stealing should be true");
    }

    #[test]
    fn body_limits_default_to_ten_mib() {
        let config = Config::from_yaml(VALID_YAML).unwrap();
        assert_eq!(
            config.body_limits.max_request_bytes,
            Some(DEFAULT_MAX_BODY_BYTES),
            "max_request_bytes should default to 10 MiB"
        );
        assert_eq!(
            config.body_limits.max_response_bytes,
            Some(DEFAULT_MAX_BODY_BYTES),
            "max_response_bytes should default to 10 MiB"
        );
    }

    #[test]
    fn metrics_defaults_filter_duration_off() {
        let config = Config::from_yaml(VALID_YAML).unwrap();
        assert!(
            !config.metrics.filter_duration,
            "filter_duration should default to false"
        );
    }

    #[test]
    fn insecure_options_default_to_false() {
        let config = Config::from_yaml(VALID_YAML).unwrap();
        assert!(
            !config.insecure_options.skip_pipeline_validation,
            "skip_pipeline_validation should default to false"
        );
        assert!(
            !config.insecure_options.allow_root,
            "allow_root should default to false"
        );
        assert!(
            !config.insecure_options.allow_public_admin,
            "allow_public_admin should default to false"
        );
        assert!(
            !config.insecure_options.allow_unbounded_body,
            "allow_unbounded_body should default to false"
        );
        assert!(
            !config.insecure_options.allow_tls_without_sni,
            "allow_tls_without_sni should default to false"
        );
        assert!(
            !config.insecure_options.allow_private_health_checks,
            "allow_private_health_checks should default to false"
        );
    }

    #[test]
    fn insecure_options_parsed_from_yaml() {
        let yaml = format!("{VALID_YAML}\ninsecure_options:\n  skip_pipeline_validation: true\n  allow_root: true");
        let config = Config::from_yaml(&yaml).unwrap();
        assert!(
            config.insecure_options.skip_pipeline_validation,
            "skip_pipeline_validation should be true when set"
        );
        assert!(config.insecure_options.allow_root, "allow_root should be true when set");
    }

    #[test]
    fn parse_valid_config() {
        let config = Config::from_yaml(VALID_YAML).unwrap();
        assert_eq!(config.listeners.len(), 1, "should have 1 listener");
        assert_eq!(
            config.listeners[0].address, "127.0.0.1:8080",
            "listener address mismatch"
        );
        assert_eq!(config.filter_chains.len(), 1, "should have 1 filter chain");
        assert_eq!(
            config.filter_chains[0].filters.len(),
            2,
            "filter chain should have 2 filters"
        );
    }

    #[test]
    fn parse_config_with_tls() {
        let yaml = r#"
listeners:
  - name: secure
    address: "0.0.0.0:443"
    tls:
      certificates:
        - cert_path: "/etc/ssl/cert.pem"
          key_path: "/etc/ssl/key.pem"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        let tls = config.listeners[0].tls.as_ref().unwrap();
        let (cert, _key) = tls.primary_cert_paths();
        assert_eq!(cert, "/etc/ssl/cert.pem", "cert_path mismatch");
    }

    #[test]
    fn load_from_file() {
        let dir = std::env::temp_dir().join("praxis-config-test");
        std::fs::create_dir_all(&dir).unwrap();

        let path = dir.join("test.yaml");
        std::fs::write(&path, VALID_YAML).unwrap();

        let config = Config::from_file(&path).unwrap();
        assert_eq!(config.listeners.len(), 1, "file-loaded config should have 1 listener");

        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn load_from_missing_file() {
        let err = Config::from_file(Path::new("/nonexistent/config.yaml")).unwrap_err();
        assert!(
            err.to_string().contains("failed to read"),
            "should report file read failure"
        );
    }

    #[test]
    fn parse_body_limits() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
body_limits:
  max_request_bytes: 10485760
  max_response_bytes: 5242880
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.body_limits.max_request_bytes,
            Some(DEFAULT_MAX_BODY_BYTES),
            "request body limit mismatch"
        );
        assert_eq!(
            config.body_limits.max_response_bytes,
            Some(5_242_880),
            "response body limit mismatch"
        );
    }

    #[test]
    fn parse_runtime_config() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
runtime:
  threads: 8
  work_stealing: false
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(config.runtime.threads, 8, "threads should be 8");
        assert!(!config.runtime.work_stealing, "work_stealing should be false");
    }

    #[test]
    fn load_returns_err_for_missing_explicit_path() {
        let err = Config::load(Some("/nonexistent/config.yaml"), "").unwrap_err();
        assert!(
            err.to_string().contains("failed to read"),
            "should report file read failure"
        );
    }

    #[test]
    fn load_uses_fallback_yaml() {
        let fallback = r#"
listeners:
  - name: fallback
    address: "127.0.0.1:9999"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
"#;
        let config = Config::load(None, fallback).unwrap();
        assert_eq!(config.listeners[0].name, "fallback", "should use fallback config");
    }

    #[test]
    fn parse_named_filter_chains() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains:
      - observability
      - routing

filter_chains:
  - name: observability
    filters:
      - filter: request_id
  - name: routing
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["10.0.0.1:80"]
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(config.filter_chains.len(), 2, "should have 2 named chains");
        assert_eq!(
            config.filter_chains[0].name, "observability",
            "first chain name mismatch"
        );
        assert_eq!(config.filter_chains[1].name, "routing", "second chain name mismatch");
        assert_eq!(
            config.listeners[0].filter_chains,
            vec!["observability", "routing"],
            "listener chain references mismatch"
        );
    }

    #[test]
    fn downstream_read_timeout_per_listener_isolation() {
        let yaml = r#"
listeners:
  - name: fast
    address: "127.0.0.1:8080"
    downstream_read_timeout_ms: 500
    filter_chains: [main]
  - name: slow
    address: "127.0.0.1:8081"
    downstream_read_timeout_ms: 30000
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].downstream_read_timeout_ms,
            Some(500),
            "fast listener should have 500ms timeout"
        );
        assert_eq!(
            config.listeners[1].downstream_read_timeout_ms,
            Some(30000),
            "slow listener should have 30000ms timeout"
        );
    }

    #[test]
    fn insecure_options_all_flags_settable() {
        let yaml = format!(
            "{VALID_YAML}\ninsecure_options:\n  allow_unbounded_body: true\n  allow_public_admin: true\n  allow_tls_without_sni: true\n  allow_private_health_checks: true"
        );
        let config = Config::from_yaml(&yaml).unwrap();
        assert!(
            config.insecure_options.allow_unbounded_body,
            "allow_unbounded_body should be true"
        );
        assert!(
            config.insecure_options.allow_public_admin,
            "allow_public_admin should be true"
        );
        assert!(
            config.insecure_options.allow_tls_without_sni,
            "allow_tls_without_sni should be true"
        );
        assert!(
            config.insecure_options.allow_private_health_checks,
            "allow_private_health_checks should be true"
        );
    }

    #[test]
    fn all_example_configs_parse() -> Result<(), Box<dyn std::error::Error>> {
        let root = format!("{}/../../examples/configs", env!("CARGO_MANIFEST_DIR"));
        let mut count = 0;
        for entry in walkdir(&root) {
            #[cfg(not(feature = "tls-health-check"))]
            if entry.file_name().is_some_and(|name| name == "tls-health-check.yaml") {
                continue;
            }
            #[cfg(not(feature = "spiffe"))]
            if entry.file_name().is_some_and(|n| n == "tls-mtls-spiffe.yaml") {
                continue;
            }
            #[cfg(not(feature = "upstream-binding"))]
            if entry
                .file_name()
                .is_some_and(|n| n == "bound-upstream-condition.yaml" || n == "bound-upstream-dispatch.yaml")
            {
                continue;
            }
            #[cfg(not(feature = "slow-start"))]
            if entry.file_name().is_some_and(|n| n == "slow-start.yaml") {
                continue;
            }
            #[cfg(not(feature = "candidate-constraints"))]
            if entry.file_name().is_some_and(|n| n == "cluster-candidate-labels.yaml") {
                continue;
            }
            #[cfg(not(feature = "forward-proxy"))]
            if entry.file_name().is_some_and(|n| {
                n == "forward-proxy.yaml" || n == "forward-proxy-ip-acl.yaml" || n == "forward-proxy-local-service.yaml"
            }) {
                continue;
            }
            #[cfg(not(feature = "jobs-config"))]
            if entry.file_name().is_some_and(|n| n == "background-jobs.yaml") {
                continue;
            }
            #[cfg(not(feature = "udp-proxy"))]
            if matches!(
                entry.file_name().and_then(std::ffi::OsStr::to_str),
                Some("udp-proxy.yaml" | "udp-session-affinity.yaml" | "udp-per-packet.yaml" | "udp-dns.yaml")
            ) {
                let Err(error) = Config::from_file(&entry) else {
                    return Err(format!("{} parsed without udp-proxy", entry.display()).into());
                };

                assert!(
                    error.to_string().contains("unknown variant `udp`"),
                    "{}: {error}",
                    entry.display()
                );
                continue;
            }
            Config::from_file(&entry).map_err(|error| format!("{}: {error}", entry.display()))?;
            count += 1;
        }
        assert!(count > 0, "no YAML files found in {root}");
        Ok(())
    }

    #[test]
    fn parse_admin_config() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
admin:
  address: "127.0.0.1:9901"
  verbose: true
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.admin.address.as_deref(),
            Some("127.0.0.1:9901"),
            "admin address mismatch"
        );
        assert!(config.admin.verbose, "admin verbose should be true");
    }

    #[test]
    fn admin_defaults_to_none_and_false() {
        let config = Config::from_yaml(VALID_YAML).unwrap();
        assert!(config.admin.address.is_none(), "admin address should default to None");
        assert!(!config.admin.verbose, "admin verbose should default to false");
    }

    #[test]
    fn reject_unrecognized_top_level_key() {
        let yaml = format!("{VALID_YAML}\nunrecognized_key: true\n");
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("unrecognized_key"),
            "error should name the unknown field"
        );
    }

    #[test]
    fn config_serialize_roundtrip() {
        let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
shutdown_drain_delay_secs: 2
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let original = Config::from_yaml(yaml).unwrap();
        let serialized = serde_yaml::to_string(&original).expect("serialization should succeed");
        let roundtripped: Config = serde_yaml::from_str(&serialized).expect("deserialization should succeed");

        assert_eq!(
            roundtripped.listeners.len(),
            original.listeners.len(),
            "listener count should survive roundtrip"
        );
        assert_eq!(
            roundtripped.listeners[0].name, original.listeners[0].name,
            "listener name should survive roundtrip"
        );
        assert_eq!(
            roundtripped.listeners[0].address, original.listeners[0].address,
            "listener address should survive roundtrip"
        );
        assert_eq!(
            roundtripped.filter_chains.len(),
            original.filter_chains.len(),
            "filter chain count should survive roundtrip"
        );
        assert_eq!(
            roundtripped.filter_chains[0].name, original.filter_chains[0].name,
            "filter chain name should survive roundtrip"
        );
        assert_eq!(
            roundtripped.shutdown_timeout_secs, original.shutdown_timeout_secs,
            "shutdown_timeout_secs should survive roundtrip"
        );
        assert_eq!(
            roundtripped.shutdown_drain_delay_secs, original.shutdown_drain_delay_secs,
            "shutdown_drain_delay_secs should survive roundtrip"
        );
    }

    #[test]
    fn reject_unknown_insecure_options_field() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
insecure_options:
  alow_root: true
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("alow_root"),
            "typo in insecure_options should be rejected: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    const VALID_YAML: &str = r#"
listeners:
  - name: test
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: "backend"
      - filter: load_balancer
        clusters:
          - name: "backend"
            endpoints:
              - "192.0.2.10:3000"
"#;

    /// Recursively collect all `.yaml` files under `root`.
    fn walkdir(root: &str) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        let mut dirs = vec![std::path::PathBuf::from(root)];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|ext| ext == "yaml") {
                    files.push(path);
                }
            }
        }
        files
    }
}
