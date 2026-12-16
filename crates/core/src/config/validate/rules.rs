// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Top-level configuration validation orchestration.

use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Component, Path},
};

use tracing::warn;

use super::{
    branch_chain::validate_branch_chains,
    canonical_paths::validate_canonical_rule_paths,
    cluster::validate_clusters,
    filter_chain::{validate_filter_chains, validate_selected_upstream_matchers},
    forward_proxy::validate_forward_proxy_listeners,
    inline_clusters::{
        resolve_inline_cluster_references, validate_inline_clusters, validate_listener_cluster_selectors,
    },
    listener::{addresses_overlap, validate_listener_names, validate_listeners},
};
use crate::{
    config::{
        BodyLimitsConfig, Config, EscapedSlashes, InsecureOptions, LogOutput, PathNormalization, ProtocolKind,
        SkipPipelineChecks,
    },
    connectivity::normalize_mapped_ipv4,
    errors::ProxyError,
    logging::validate_log_override_entries,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Maximum allowed worker threads per service.
const MAX_THREADS: usize = 1_024;

/// Maximum allowed `upstream_keepalive_pool_size` (10,000 per worker).
const MAX_KEEPALIVE_POOL_SIZE: usize = 10_000;

/// Maximum `runtime.subrequest_pool_size`. It feeds the same Pingora connector
/// pool (a `DashMap` + LRU pre-sized to this capacity) as the keepalive pool,
/// so an out-of-range value aborts the process during connector construction.
const MAX_SUBREQUEST_POOL_SIZE: usize = 10_000;

/// Minimum allowed `max_memory_bytes` (1 MiB).
const MIN_MEMORY_BYTES: usize = 1_048_576; // 1 MiB

/// Maximum allowed `max_memory_bytes` (1 `TiB`).
const MAX_MEMORY_BYTES: usize = 1_099_511_627_776; // 1 TiB

/// Minimum allowed `max_open_files`: below this the proxy cannot hold its own
/// listeners, runtimes, and log files, let alone traffic.
const MIN_OPEN_FILES: u64 = 128;

/// Maximum allowed `max_open_files`, far above any real descriptor table.
const MAX_OPEN_FILES: u64 = 1_073_741_824; // 2^30

/// Maximum allowed `shutdown_timeout_secs` (1 hour).
const MAX_SHUTDOWN_TIMEOUT_SECS: u64 = 3_600;

// -----------------------------------------------------------------------------
// Config Validation
// -----------------------------------------------------------------------------

#[expect(
    clippy::multiple_inherent_impl,
    reason = "validation is split into a dedicated module"
)]
impl Config {
    /// Validate config constraints.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Config`] if any constraint is violated.
    ///
    /// ```
    /// use praxis_core::config::Config;
    ///
    /// let err = Config::from_yaml("listeners: []\n").unwrap_err();
    /// assert!(err.to_string().contains("at least one listener"));
    /// ```
    #[expect(clippy::too_many_lines, reason = "top-level configuration validation sequence")]
    pub fn validate(&mut self) -> Result<(), ProxyError> {
        warn_active_insecure_options(&self.insecure_options);
        validate_listeners(&mut self.listeners)?;
        validate_listener_names(&self.listeners)?;
        warn_weakened_path_handling(&self.listeners);
        #[cfg(feature = "jobs-config")]
        crate::config::jobs::validate_listener_job_queues(&self.listeners, self.jobs.as_ref())?;
        validate_filter_chains(&self.filter_chains, &self.listeners)?;
        validate_branch_chains(&self.filter_chains)?;
        validate_canonical_rule_paths(&self.filter_chains, &self.listeners)?;
        let metrics_address = self
            .admin
            .metrics_address
            .as_deref()
            .map(|addr| parse_management_address("admin.metrics_address", addr))
            .transpose()?;
        if let Some(address) = metrics_address
            && !normalize_mapped_ipv4(address.ip()).is_loopback()
        {
            warn!(
                address = %address,
                "health and metrics listener binds to a non-loopback address without authentication"
            );
        }
        let admin_address = validate_admin_address(
            "admin.address",
            self.admin.address.as_deref(),
            self.insecure_options.allow_public_admin,
        )?;
        validate_management_listener_addresses(admin_address, metrics_address, &self.listeners)?;
        warn_filter_duration_without_metrics_endpoint(
            self.metrics.filter_duration,
            self.admin.metrics_address.is_some(),
        );

        for listener in &self.listeners {
            if listener.protocol == ProtocolKind::Http && listener.filter_chains.is_empty() {
                return Err(ProxyError::Config(format!(
                    "listener '{}': at least one filter chain required for HTTP listeners",
                    listener.name
                )));
            }
        }
        validate_forward_proxy_listeners(self)?;

        validate_body_limits(&self.body_limits, self.insecure_options.allow_unbounded_body)?;
        validate_cluster_names(&self.clusters)?;
        validate_clusters(&self.clusters, &self.insecure_options)?;
        resolve_inline_cluster_references(&mut self.filter_chains, &self.clusters)?;
        validate_inline_clusters(&self.filter_chains, &self.insecure_options)?;
        validate_listener_cluster_selectors(&self.listeners, &self.filter_chains)?;
        #[cfg(feature = "udp-proxy")]
        crate::config::udp::validate_pool_permissions(self)?;
        validate_selected_upstream_matchers(&self.filter_chains, &self.clusters)?;
        self.validate_runtime()?;
        validate_shutdown_drain_delay(self.shutdown_drain_delay_secs, self.shutdown_timeout_secs)?;
        validate_shutdown_timeout(self.shutdown_timeout_secs)?;
        validate_telemetry(&self.telemetry)?;

        Ok(())
    }

    /// Validate runtime-section constraints (threads, pools, limits, logging).
    fn validate_runtime(&self) -> Result<(), ProxyError> {
        validate_upstream_ca_file(self.runtime.upstream_ca_file.as_deref())?;
        validate_runtime_threads(self.runtime.threads)?;
        validate_runtime_max_connections(self.runtime.max_connections)?;
        validate_keepalive_pool_size(self.runtime.upstream_keepalive_pool_size)?;
        validate_max_memory_bytes(self.runtime.max_memory_bytes)?;
        validate_max_open_files(self.runtime.max_open_files)?;
        validate_subrequest_max_connections(self.runtime.subrequest_max_connections)?;
        validate_subrequest_pool_size(self.runtime.subrequest_pool_size)?;
        validate_subrequest_circuit_breaker(self.runtime.subrequest_circuit_breaker.as_ref())?;
        validate_global_queue_interval(self.runtime.global_queue_interval)?;
        validate_logging(&self.runtime.logging)?;
        validate_log_override_entries(&self.runtime.log_overrides)?;
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Insecure Options Warning
// -----------------------------------------------------------------------------

/// Emit a warning for each active insecure option flag.
fn warn_active_insecure_options(opts: &InsecureOptions) {
    for flag in opts.flags().into_iter().filter(|flag| flag.active) {
        warn!(
            flag = flag.name,
            "insecure_options flag is active: {}", flag.description
        );
    }
    warn_active_pipeline_checks(&opts.skip_pipeline_checks);
}

/// Emit one warning per listener whose path settings are weaker than the
/// default: `path_normalization: none`, or else `escaped_slashes: keep`
/// (which has no effect under `none`).
fn warn_weakened_path_handling(listeners: &[crate::config::Listener]) {
    for listener in listeners {
        if listener.path_normalization() == PathNormalization::None {
            warn!(
                listener = listener.name.as_str(),
                setting = "path_normalization",
                "listener '{}' sets path_normalization: none; paths are forwarded as received, \
                 so a rule written for one spelling of a path can be bypassed with another",
                listener.name
            );
        } else if listener.escaped_slashes() == EscapedSlashes::Keep {
            warn!(
                listener = listener.name.as_str(),
                setting = "escaped_slashes",
                "listener '{}' sets escaped_slashes: keep; an upstream that decodes %2F into / \
                 sees more path segments than the rules judged",
                listener.name
            );
        }
    }
}

/// Emit a warning for each active granular pipeline check skip flag.
fn warn_active_pipeline_checks(checks: &SkipPipelineChecks) {
    for (name, active) in [
        ("skip_pipeline_checks.conditional_security", checks.conditional_security),
        (
            "skip_pipeline_checks.conflicting_cluster_selectors",
            checks.conflicting_cluster_selectors,
        ),
        (
            "skip_pipeline_checks.duplicate_load_balancers",
            checks.duplicate_load_balancers,
        ),
        (
            "skip_pipeline_checks.duplicate_rewrite_filters",
            checks.duplicate_rewrite_filters,
        ),
        ("skip_pipeline_checks.duplicate_routers", checks.duplicate_routers),
        ("skip_pipeline_checks.lb_without_router", checks.lb_without_router),
        ("skip_pipeline_checks.misaligned_clusters", checks.misaligned_clusters),
        ("skip_pipeline_checks.unreachable_filters", checks.unreachable_filters),
    ] {
        if active {
            warn!(flag = name, "insecure_options flag is active");
        }
    }
}

// -----------------------------------------------------------------------------
// Body Limits Validation
// -----------------------------------------------------------------------------

/// Require both body limits unless the operator opts out.
fn validate_body_limits(limits: &BodyLimitsConfig, allow_unbounded: bool) -> Result<(), ProxyError> {
    let missing_request = limits.max_request_bytes.is_none();
    let missing_response = limits.max_response_bytes.is_none();

    if !missing_request && !missing_response {
        return Ok(());
    }

    if allow_unbounded {
        warn!(
            max_request_bytes = ?limits.max_request_bytes,
            max_response_bytes = ?limits.max_response_bytes,
            "body limits not fully configured; allowed by insecure_options.allow_unbounded_body"
        );
        return Ok(());
    }

    Err(ProxyError::Config(format!(
        "body_limits.max_request_bytes ({}) and body_limits.max_response_bytes ({}) \
         must both be set; use insecure_options.allow_unbounded_body: true to override",
        limits
            .max_request_bytes
            .map_or_else(|| "none".to_owned(), |bytes| bytes.to_string()),
        limits
            .max_response_bytes
            .map_or_else(|| "none".to_owned(), |bytes| bytes.to_string()),
    )))
}

// -----------------------------------------------------------------------------
// Cluster Name Validation
// -----------------------------------------------------------------------------

/// Reject duplicate cluster names.
fn validate_cluster_names(clusters: &[crate::config::Cluster]) -> Result<(), ProxyError> {
    let mut seen = HashSet::new();
    for cluster in clusters {
        if !seen.insert(&cluster.name) {
            return Err(ProxyError::Config(format!("duplicate cluster name '{}'", cluster.name)));
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Admin Address Validation
// -----------------------------------------------------------------------------

/// Reject admin API addresses that bind outside loopback unless explicitly allowed.
fn validate_admin_address(
    field: &str,
    addr: Option<&str>,
    allow_public: bool,
) -> Result<Option<SocketAddr>, ProxyError> {
    let Some(addr) = addr else { return Ok(None) };
    let socket_addr = parse_management_address(field, addr)?;
    if normalize_mapped_ipv4(socket_addr.ip()).is_loopback() {
        return Ok(Some(socket_addr));
    }
    if allow_public {
        warn!(
            address = %addr,
            field,
            "admin API binds to a non-loopback address; allowed by insecure_options.allow_public_admin"
        );
        return Ok(Some(socket_addr));
    }
    Err(ProxyError::Config(format!(
        "{field} '{addr}' must bind to a loopback address (127.0.0.1 or [::1]); \
         set insecure_options.allow_public_admin: true to allow non-loopback binding"
    )))
}

/// Parse a management listener address without imposing a bind-interface policy.
fn parse_management_address(field: &str, addr: &str) -> Result<SocketAddr, ProxyError> {
    addr.parse()
        .map_err(|_parse_err| ProxyError::Config(format!("invalid {field} '{addr}'")))
}

/// Reject management listeners that overlap each other or a data listener.
fn validate_management_listener_addresses(
    admin_address: Option<SocketAddr>,
    metrics_address: Option<SocketAddr>,
    listeners: &[crate::config::Listener],
) -> Result<(), ProxyError> {
    if let (Some(admin), Some(metrics)) = (admin_address, metrics_address)
        && addresses_overlap(admin, metrics)
    {
        return Err(ProxyError::Config(
            "admin.address and admin.metrics_address must not overlap; configure distinct ports or non-overlapping IP addresses"
                .to_owned(),
        ));
    }

    if admin_address.is_none() && metrics_address.is_none() {
        return Ok(());
    }

    let listener_addresses = parse_listener_addresses(listeners)?;

    for (field, management_address) in [
        ("admin.address", admin_address),
        ("admin.metrics_address", metrics_address),
    ] {
        let Some(management_address) = management_address else {
            continue;
        };
        for (listener, listener_address) in &listener_addresses {
            if addresses_overlap(management_address, *listener_address) {
                return Err(ProxyError::Config(format!(
                    "{field} overlaps listener '{}' address '{}'; configure distinct ports or non-overlapping IP addresses",
                    listener.name, listener.address
                )));
            }
        }
    }
    Ok(())
}

/// Parse each data-listener address once for management overlap checks.
fn parse_listener_addresses(
    listeners: &[crate::config::Listener],
) -> Result<Vec<(&crate::config::Listener, SocketAddr)>, ProxyError> {
    listeners
        .iter()
        .filter(|listener| !listener.protocol.is_udp())
        .map(|listener| {
            listener
                .address
                .parse::<SocketAddr>()
                .map(|address| (listener, address))
                .map_err(|_parse_err| ProxyError::Config(format!("invalid listener address '{}'", listener.address)))
        })
        .collect()
}

/// Warn when filter duration metrics are enabled without a metrics endpoint.
pub(super) fn warn_filter_duration_without_metrics_endpoint(filter_duration: bool, metrics_enabled: bool) {
    if filter_duration && !metrics_enabled {
        warn!(
            "metrics.filter_duration is enabled but admin.metrics_address is unset; \
             filter duration metrics will be recorded but not scrapeable via /metrics"
        );
    }
}

// -----------------------------------------------------------------------------
// Upstream CA File Validation
// -----------------------------------------------------------------------------

/// Reject `upstream_ca_file` paths that contain directory traversal or do not exist.
fn validate_upstream_ca_file(ca_file: Option<&str>) -> Result<(), ProxyError> {
    let Some(path) = ca_file else { return Ok(()) };

    if Path::new(path)
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(ProxyError::Config(format!(
            "upstream_ca_file must not contain path traversal (..): {path}"
        )));
    }

    if !Path::new(path).exists() {
        return Err(ProxyError::Config(format!("upstream_ca_file does not exist: {path}")));
    }

    warn_if_symlink(path);

    Ok(())
}

/// Emit a warning when a path is a symlink.
fn warn_if_symlink(path: &str) {
    let candidate = Path::new(path);
    if candidate.is_symlink() {
        let target = std::fs::canonicalize(candidate)
            .map_or_else(|_| "unknown".to_owned(), |canonical| canonical.display().to_string());
        warn!(
            path = path,
            target = %target,
            "file is a symlink"
        );
    }
}

// -----------------------------------------------------------------------------
// Runtime Validation
// -----------------------------------------------------------------------------

/// Reject unreasonable thread counts.
fn validate_runtime_threads(threads: usize) -> Result<(), ProxyError> {
    if threads > MAX_THREADS {
        return Err(ProxyError::Config(format!(
            "runtime.threads must be <= {MAX_THREADS}, got {threads}"
        )));
    }
    Ok(())
}

/// Reject `runtime.max_connections` values that are zero or above the ceiling.
fn validate_runtime_max_connections(max_connections: Option<u32>) -> Result<(), ProxyError> {
    let Some(count) = max_connections else {
        return Ok(());
    };
    if count == 0 {
        return Err(ProxyError::Config("runtime.max_connections must be >= 1".into()));
    }
    if count > super::MAX_CONNECTIONS {
        return Err(ProxyError::Config(format!(
            "runtime.max_connections ({count}) exceeds maximum ({})",
            super::MAX_CONNECTIONS,
        )));
    }
    Ok(())
}

/// Reject `upstream_keepalive_pool_size` above the ceiling.
fn validate_keepalive_pool_size(pool_size: Option<usize>) -> Result<(), ProxyError> {
    if let Some(size) = pool_size
        && size > MAX_KEEPALIVE_POOL_SIZE
    {
        return Err(ProxyError::Config(format!(
            "runtime.upstream_keepalive_pool_size ({size}) exceeds maximum ({MAX_KEEPALIVE_POOL_SIZE})"
        )));
    }
    Ok(())
}

/// Reject `runtime.subrequest_pool_size` above the ceiling.
fn validate_subrequest_pool_size(pool_size: Option<usize>) -> Result<(), ProxyError> {
    if let Some(size) = pool_size
        && size > MAX_SUBREQUEST_POOL_SIZE
    {
        return Err(ProxyError::Config(format!(
            "runtime.subrequest_pool_size ({size}) exceeds maximum ({MAX_SUBREQUEST_POOL_SIZE})"
        )));
    }
    Ok(())
}

/// Reject `runtime.max_memory_bytes` outside the allowed range.
fn validate_max_memory_bytes(max_memory_bytes: Option<usize>) -> Result<(), ProxyError> {
    let Some(bytes) = max_memory_bytes else {
        return Ok(());
    };
    if bytes < MIN_MEMORY_BYTES {
        return Err(ProxyError::Config(format!(
            "runtime.max_memory_bytes ({bytes}) must be >= {MIN_MEMORY_BYTES} (1 MiB)"
        )));
    }
    if bytes > MAX_MEMORY_BYTES {
        return Err(ProxyError::Config(format!(
            "runtime.max_memory_bytes ({bytes}) exceeds maximum ({MAX_MEMORY_BYTES} / 1 TiB)"
        )));
    }
    Ok(())
}

/// Reject `runtime.max_open_files` outside the allowed range.
fn validate_max_open_files(max_open_files: Option<u64>) -> Result<(), ProxyError> {
    match max_open_files {
        Some(count) if count < MIN_OPEN_FILES => Err(ProxyError::Config(format!(
            "runtime.max_open_files ({count}) must be >= {MIN_OPEN_FILES}"
        ))),
        Some(count) if count > MAX_OPEN_FILES => Err(ProxyError::Config(format!(
            "runtime.max_open_files ({count}) exceeds maximum ({MAX_OPEN_FILES})"
        ))),
        Some(_) | None => Ok(()),
    }
}

/// Reject `runtime.subrequest_max_connections` of zero or above the
/// semaphore permit ceiling.
fn validate_subrequest_max_connections(max: Option<usize>) -> Result<(), ProxyError> {
    let Some(count) = max else {
        return Ok(());
    };
    if count == 0 {
        return Err(ProxyError::Config(
            "runtime.subrequest_max_connections must be >= 1 when set \
             (0 would block all sub-requests indefinitely)"
                .to_owned(),
        ));
    }
    if count > tokio::sync::Semaphore::MAX_PERMITS {
        return Err(ProxyError::Config(format!(
            "runtime.subrequest_max_connections ({count}) exceeds tokio \
             Semaphore::MAX_PERMITS ({})",
            tokio::sync::Semaphore::MAX_PERMITS,
        )));
    }
    Ok(())
}

/// Reject invalid `runtime.subrequest_circuit_breaker` values.
fn validate_subrequest_circuit_breaker(
    cb: Option<&crate::config::runtime::SubRequestCircuitBreakerConfig>,
) -> Result<(), ProxyError> {
    let Some(cb) = cb else {
        return Ok(());
    };
    cb.validate().map_err(ProxyError::Config)
}

/// Reject `runtime.global_queue_interval` of zero.
fn validate_global_queue_interval(interval: Option<u32>) -> Result<(), ProxyError> {
    if let Some(0) = interval {
        return Err(ProxyError::Config(
            "runtime.global_queue_interval must be > 0".to_owned(),
        ));
    }
    Ok(())
}

/// Reject invalid `runtime.logging` settings.
fn validate_logging(logging: &crate::config::LoggingConfig) -> Result<(), ProxyError> {
    logging.validate().map_err(ProxyError::Config)?;
    if logging.output == LogOutput::File
        && let Some(path) = logging.file_path.as_deref()
    {
        warn_if_symlink(path);
    }
    Ok(())
}

/// Reject a drain delay above the one-hour safety ceiling or above the
/// shutdown timeout it consumes.
fn validate_shutdown_drain_delay(secs: u64, timeout_secs: u64) -> Result<(), ProxyError> {
    if secs > MAX_SHUTDOWN_TIMEOUT_SECS {
        return Err(ProxyError::Config(format!(
            "shutdown_drain_delay_secs ({secs}) exceeds maximum ({MAX_SHUTDOWN_TIMEOUT_SECS}s / 1 hour)"
        )));
    }
    if secs > timeout_secs {
        return Err(ProxyError::Config(format!(
            "shutdown_drain_delay_secs ({secs}) must not exceed shutdown_timeout_secs ({timeout_secs})"
        )));
    }
    Ok(())
}

/// Reject `shutdown_timeout_secs` of zero or above the ceiling.
fn validate_shutdown_timeout(secs: u64) -> Result<(), ProxyError> {
    if secs == 0 {
        return Err(ProxyError::Config("shutdown_timeout_secs must be > 0".to_owned()));
    }
    if secs > MAX_SHUTDOWN_TIMEOUT_SECS {
        return Err(ProxyError::Config(format!(
            "shutdown_timeout_secs ({secs}) exceeds maximum ({MAX_SHUTDOWN_TIMEOUT_SECS}s / 1 hour)"
        )));
    }
    Ok(())
}

/// Reject invalid telemetry batch settings.
fn validate_telemetry(telemetry: &crate::config::TelemetryConfig) -> Result<(), ProxyError> {
    telemetry.validate().map_err(ProxyError::Config)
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
    reason = "tests use unwrap/expect/indexing/raw strings for brevity"
)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt as _;

    use crate::config::{Config, DEFAULT_MAX_BODY_BYTES, InsecureOptions, ProtocolKind, SkipPipelineChecks};

    #[test]
    fn default_insecure_options_warn_nothing() {
        let warned = capture_warned_flags(|| super::warn_active_insecure_options(&InsecureOptions::default()));
        assert!(warned.is_empty(), "default options should not warn: {warned:?}");
    }

    #[test]
    fn warns_once_per_active_insecure_flag() {
        let opts: InsecureOptions = serde_yaml::from_str(
            "allow_root: true\nallow_tls_no_verify: true\nskip_pipeline_checks:\n  duplicate_routers: true\n",
        )
        .unwrap();
        let warned = capture_warned_flags(|| super::warn_active_insecure_options(&opts));
        assert_eq!(
            warned,
            [
                "allow_root",
                "allow_tls_no_verify",
                "skip_pipeline_checks.duplicate_routers"
            ],
            "each active flag should warn exactly once"
        );
    }

    #[test]
    fn warns_for_every_insecure_flag() {
        let names = InsecureOptions::default().flags().map(|flag| flag.name);
        let yaml: String = names.iter().map(|name| format!("{name}: true\n")).collect();
        let opts: InsecureOptions = serde_yaml::from_str(&yaml).unwrap();
        let warned = capture_warned_flags(|| super::warn_active_insecure_options(&opts));
        assert_eq!(warned, names, "every top-level flag should warn, in declaration order");
    }

    #[test]
    fn warns_for_every_pipeline_check_skip() {
        let opts = InsecureOptions {
            skip_pipeline_checks: SkipPipelineChecks::all(),
            ..InsecureOptions::default()
        };
        let warned = capture_warned_flags(|| super::warn_active_insecure_options(&opts));
        assert_eq!(
            warned,
            [
                "skip_pipeline_checks.conditional_security",
                "skip_pipeline_checks.conflicting_cluster_selectors",
                "skip_pipeline_checks.duplicate_load_balancers",
                "skip_pipeline_checks.duplicate_rewrite_filters",
                "skip_pipeline_checks.duplicate_routers",
                "skip_pipeline_checks.lb_without_router",
                "skip_pipeline_checks.misaligned_clusters",
                "skip_pipeline_checks.unreachable_filters",
            ],
            "every granular pipeline check skip should warn once"
        );
    }

    #[test]
    fn config_validation_warns_once_per_active_flag() {
        let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
insecure_options:
  allow_root: true
  csrf_log_only: true
"#;
        let mut config = Config::from_yaml(yaml).unwrap();
        let warned = capture_warned_flags(|| {
            config.validate().unwrap();
        });
        assert_eq!(
            warned,
            ["allow_root", "csrf_log_only"],
            "validating a config should warn exactly once per active flag"
        );
    }

    #[test]
    fn startup_warns_once_per_listener_that_weakens_path_handling() {
        for (line, setting) in [
            ("    path_normalization: none\n", "path_normalization"),
            ("    escaped_slashes: keep\n", "escaped_slashes"),
            (
                "    path_normalization: none\n    escaped_slashes: keep\n",
                "path_normalization",
            ),
        ] {
            let mut config = Config::from_yaml(&two_listener_yaml(line)).unwrap();
            let listeners = capture_warned_field("listener", || config.validate().unwrap());
            let settings = capture_warned_field("setting", || config.validate().unwrap());
            assert_eq!(listeners, ["weak"], "only the weakened listener warns, once: {line:?}");
            assert_eq!(settings, [setting], "the warning names the setting: {line:?}");
        }
    }

    #[test]
    fn startup_with_default_path_settings_does_not_warn() {
        let mut config = Config::from_yaml(&two_listener_yaml("")).unwrap();
        let listeners = capture_warned_field("listener", || config.validate().unwrap());
        assert!(
            listeners.is_empty(),
            "default path settings should not warn: {listeners:?}"
        );
    }

    /// Two HTTP listeners; `weak_lines` is appended to the one named `weak`.
    fn two_listener_yaml(weak_lines: &str) -> String {
        format!(
            r#"
listeners:
  - name: strict
    address: "127.0.0.1:8080"
    filter_chains: [main]
  - name: weak
    address: "127.0.0.1:8081"
    filter_chains: [main]
{weak_lines}filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#
        )
    }

    #[test]
    fn reject_invalid_admin_address() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "not-valid"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("invalid admin.address"), "got: {err}");
    }

    #[test]
    fn accept_valid_admin_address() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "127.0.0.1:9901"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(config.admin.address.as_deref(), Some("127.0.0.1:9901"));
    }

    #[test]
    fn reject_invalid_metrics_address_with_its_config_key() {
        let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
admin:
  metrics_address: "not-valid"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("invalid admin.metrics_address"), "got: {err}");
    }

    #[test]
    fn accept_public_metrics_address_without_public_admin_override() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  metrics_address: "0.0.0.0:9902"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(config.admin.metrics_address.as_deref(), Some("0.0.0.0:9902"));
    }

    #[test]
    fn reject_identical_admin_and_metrics_socket_addresses() {
        let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
admin:
  address: "127.0.0.1:9901"
  metrics_address: "127.0.0.1:9901"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("must not overlap"), "got: {err}");
        assert!(
            err.to_string()
                .contains("configure distinct ports or non-overlapping IP addresses"),
            "overlap error should include a remediation hint: {err}"
        );
    }

    #[test]
    fn reject_overlapping_wildcard_admin_and_metrics_addresses() {
        let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
admin:
  address: "0.0.0.0:9901"
  metrics_address: "127.0.0.1:9901"
insecure_options:
  allow_public_admin: true
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("must not overlap"), "got: {err}");
    }

    #[test]
    fn reject_management_listener_overlapping_data_listener() {
        let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
admin:
  metrics_address: "127.0.0.1:8080"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("overlaps listener 'web'"), "got: {err}");
        assert!(
            err.to_string()
                .contains("configure distinct ports or non-overlapping IP addresses"),
            "overlap error should include a remediation hint: {err}"
        );
    }

    #[test]
    fn reject_public_admin_address() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "0.0.0.0:9901"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("must bind to a loopback address"),
            "should reject public admin: {err}"
        );
    }

    #[test]
    fn reject_non_loopback_admin_address() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "10.0.0.5:9901"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("must bind to a loopback address"),
            "should reject non-loopback admin: {err}"
        );
    }

    #[test]
    fn reject_lan_admin_address() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "192.168.1.50:9901"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("must bind to a loopback address"),
            "should reject LAN admin binding: {err}"
        );
    }

    #[test]
    fn accept_ipv6_loopback_admin_address() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "[::1]:9901"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.admin.address.as_deref(),
            Some("[::1]:9901"),
            "IPv6 loopback admin address should be accepted"
        );
    }

    #[test]
    fn accept_ipv4_mapped_loopback_admin_address() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "[::ffff:127.0.0.1]:9901"
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.admin.address.as_deref(),
            Some("[::ffff:127.0.0.1]:9901"),
            "IPv4-mapped loopback admin address should be accepted"
        );
    }

    #[test]
    fn allow_public_admin_with_override() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "0.0.0.0:9901"
insecure_options:
  allow_public_admin: true
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.admin.address.as_deref(),
            Some("0.0.0.0:9901"),
            "allow_public_admin should permit public admin binding"
        );
    }

    #[test]
    fn allow_public_admin_with_lan_override() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
admin:
  address: "192.168.1.50:9901"
insecure_options:
  allow_public_admin: true
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.admin.address.as_deref(),
            Some("192.168.1.50:9901"),
            "allow_public_admin should permit non-loopback LAN admin binding"
        );
    }

    #[test]
    fn reject_upstream_ca_file_traversal() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  upstream_ca_file: /etc/../../tmp/evil-ca.pem
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("path traversal"),
            "should reject traversal: {err}"
        );
    }

    #[test]
    fn reject_upstream_ca_file_missing() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  upstream_ca_file: nonexistent/ca.pem
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("does not exist"),
            "should reject missing file: {err}"
        );
    }

    #[test]
    fn accept_upstream_ca_file_when_file_exists() {
        let dir = std::env::temp_dir().join("praxis-ca-test");
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("test-ca.pem").to_string_lossy().into_owned();
        std::fs::write(
            &ca_path,
            "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let yaml = format!(
            r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  upstream_ca_file: {ca_path}
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#
        );
        let config = Config::from_yaml(&yaml).unwrap();
        assert_eq!(
            config.runtime.upstream_ca_file.as_deref(),
            Some(ca_path.as_str()),
            "upstream_ca_file should be accepted"
        );

        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn reject_no_filter_chains_for_http() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("at least one filter chain"),
            "should reject HTTP listener without chains: {err}"
        );
    }

    #[test]
    fn reject_http_listener_without_chains_when_sibling_has_chains() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    filter_chains: [tcp_chain]
  - name: web
    address: "0.0.0.0:8080"
filter_chains:
  - name: tcp_chain
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("listener 'web'"),
            "should name the HTTP listener without chains: {err}"
        );
    }

    #[test]
    fn tcp_only_config_needs_no_pipeline() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].protocol,
            ProtocolKind::Tcp,
            "protocol should be Tcp"
        );
    }

    #[test]
    fn reject_duplicate_cluster_names() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: backend
    endpoints: ["10.0.0.1:80"]
  - name: backend
    endpoints: ["10.0.0.2:80"]
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("duplicate cluster name 'backend'"),
            "should reject duplicate cluster names: {err}"
        );
    }

    #[test]
    fn reject_empty_listener_name() {
        let yaml = r#"
listeners:
  - name: ""
    address: "0.0.0.0:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("name must not be empty"),
            "should reject empty listener name: {err}"
        );
    }

    #[test]
    fn reject_excessive_threads() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  threads: 10000
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("threads must be <= 1024"),
            "should reject excessive threads: {err}"
        );
    }

    #[test]
    fn accept_valid_threads() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  threads: 16
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn accept_threads_at_max() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  threads: 1024
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn reject_invalid_yaml() {
        let err = Config::from_yaml("not: [valid: yaml: {{").unwrap_err();
        assert!(err.to_string().contains("invalid YAML"));
    }

    #[test]
    fn reject_null_body_limits() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
body_limits:
  max_request_bytes: null
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("allow_unbounded_body"),
            "should reject null body limits: {err}"
        );
    }

    #[test]
    fn body_limits_validate_each_direction_independently() {
        for field in ["max_request_bytes", "max_response_bytes"] {
            for (value, override_flag, accepted) in [
                ("0", false, true),
                ("67108864", false, true),
                ("67108865", false, true),
                ("null", false, false),
                ("null", true, true),
                ("-1", false, false),
                ("18446744073709551616", false, false),
            ] {
                let yaml = format!(
                    "listeners:\n  - name: web\n    address: '127.0.0.1:8080'\n    filter_chains: [main]\n\
                     filter_chains:\n  - name: main\n    filters:\n      - filter: static_response\n        status: 200\n\
                     body_limits:\n  {field}: {value}\n\
                     insecure_options:\n  allow_unbounded_body: {override_flag}\n"
                );
                let result = Config::from_yaml(&yaml);
                if accepted {
                    let config = result.expect("valid independent body limit");
                    let (specified, other) = if field == "max_request_bytes" {
                        (
                            config.body_limits.max_request_bytes,
                            config.body_limits.max_response_bytes,
                        )
                    } else {
                        (
                            config.body_limits.max_response_bytes,
                            config.body_limits.max_request_bytes,
                        )
                    };
                    assert_eq!(other, Some(DEFAULT_MAX_BODY_BYTES));
                    assert_eq!(specified, value.parse::<usize>().ok());
                } else {
                    let error = result.unwrap_err().to_string();
                    let expected = match value {
                        "null" => "allow_unbounded_body".to_owned(),
                        _ => "invalid YAML".to_owned(),
                    };
                    assert!(error.contains(&expected), "{field}={value}: {error}");
                }
            }
        }
    }

    #[test]
    fn streaming_transfer_limit_can_exceed_the_buffering_cap() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
body_limits:
  max_request_bytes: 100000000
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(config.body_limits.max_request_bytes, Some(100_000_000));
        assert_eq!(config.body_limits.max_buffer_bytes.get(), 67_108_864);
    }

    #[test]
    fn accept_body_limits_at_ceiling() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
body_limits:
  max_request_bytes: 67108864
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn accept_null_body_limits_with_insecure_flag() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
body_limits:
  max_request_bytes: null
  max_response_bytes: null
insecure_options:
  allow_unbounded_body: true
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn accept_default_body_limits() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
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
            "default body limit should be 10 MiB"
        );
    }

    #[test]
    fn accept_valid_unique_listener_names() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
  - name: api
    address: "0.0.0.0:9090"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml);
        assert!(
            config.is_ok(),
            "unique listener names should be accepted: {:?}",
            config.err()
        );
    }

    #[test]
    fn accept_valid_unique_cluster_names() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: backend_a
    endpoints: ["10.0.0.1:80"]
  - name: backend_b
    endpoints: ["10.0.0.2:80"]
"#;
        let config = Config::from_yaml(yaml);
        assert!(
            config.is_ok(),
            "unique cluster names should be accepted: {:?}",
            config.err()
        );
    }

    #[test]
    fn reject_runtime_zero_max_connections() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  max_connections: 0
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("max_connections must be >= 1"),
            "should reject zero runtime max_connections: {err}"
        );
    }

    #[test]
    fn reject_runtime_max_connections_exceeding_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  max_connections: 1000001
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "should reject runtime max_connections > 1M: {err}"
        );
    }

    #[test]
    fn accept_runtime_max_connections_at_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  max_connections: 1000000
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn reject_keepalive_pool_size_exceeding_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  upstream_keepalive_pool_size: 10001
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "should reject keepalive pool > 10K: {err}"
        );
    }

    #[test]
    fn accept_keepalive_pool_size_at_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  upstream_keepalive_pool_size: 10000
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn reject_subrequest_pool_size_exceeding_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_pool_size: 10001
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "should reject subrequest pool > 10K: {err}"
        );
    }

    #[test]
    fn accept_subrequest_pool_size_at_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_pool_size: 10000
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn reject_max_memory_bytes_below_minimum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  max_memory_bytes: 1000
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("must be >= 1048576"),
            "should reject max_memory_bytes below 1 MiB: {err}"
        );
    }

    #[test]
    fn accept_max_memory_bytes_at_minimum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  max_memory_bytes: 1048576
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn accept_max_memory_bytes_unset() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert!(
            config.runtime.max_memory_bytes.is_none(),
            "max_memory_bytes should default to None"
        );
    }

    #[test]
    fn reject_max_open_files_below_minimum() {
        let err = Config::from_yaml(&runtime_yaml("max_open_files: 127")).unwrap_err();
        assert!(
            err.to_string().contains("max_open_files (127) must be >= 128"),
            "should reject max_open_files below 128: {err}"
        );
    }

    #[test]
    fn reject_max_open_files_above_maximum() {
        let err = Config::from_yaml(&runtime_yaml("max_open_files: 1073741825")).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum (1073741824)"),
            "should reject max_open_files above 2^30: {err}"
        );
    }

    #[test]
    fn accept_max_open_files_at_bounds() {
        for bound in [128_u64, 1_073_741_824] {
            let config = Config::from_yaml(&runtime_yaml(&format!("max_open_files: {bound}"))).unwrap();
            assert_eq!(config.runtime.max_open_files, Some(bound), "bound {bound} is allowed");
        }
    }

    #[test]
    fn reject_max_open_files_negative() {
        let err = Config::from_yaml(&runtime_yaml("max_open_files: -1")).unwrap_err();
        assert!(
            err.to_string().contains("max_open_files"),
            "a negative descriptor limit must fail to parse: {err}"
        );
    }

    #[test]
    fn reject_log_overrides_invalid_module_path() {
        let err = Config::from_yaml(&runtime_yaml(r#"log_overrides: { "bad module": info }"#)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "config: invalid runtime.log_overrides: invalid module path 'bad module' (must be alphanumeric, '_', or '::')",
            "from_yaml should reject a log_overrides module path that is not a Rust module path"
        );
    }

    #[test]
    fn reject_log_overrides_invalid_level() {
        let err = Config::from_yaml(&runtime_yaml("log_overrides: { praxis_core: verbose }")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "config: invalid runtime.log_overrides: invalid level 'verbose' for module 'praxis_core' \
             (must be error, warn, info, debug, or trace)",
            "from_yaml should reject a log_overrides level that is not a tracing level"
        );
    }

    #[test]
    fn accept_valid_log_overrides() {
        let config = Config::from_yaml(&runtime_yaml(
            r#"log_overrides: { "praxis_filter::pipeline": trace, praxis_protocol: DEBUG }"#,
        ))
        .unwrap();
        assert_eq!(
            config.runtime.log_overrides.len(),
            2,
            "valid module paths with case-insensitive levels should be accepted"
        );
    }

    #[test]
    fn reject_global_queue_interval_zero() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  global_queue_interval: 0
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("global_queue_interval must be > 0"),
            "should reject zero global_queue_interval: {err}"
        );
    }

    #[test]
    fn reject_subrequest_max_connections_zero() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_max_connections: 0
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("subrequest_max_connections must be >= 1"),
            "should reject zero subrequest_max_connections: {err}"
        );
    }

    #[test]
    fn accept_subrequest_max_connections_positive() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_max_connections: 1
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn accept_subrequest_max_connections_at_max_permits() {
        let max = tokio::sync::Semaphore::MAX_PERMITS;
        let yaml = format!(
            r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_max_connections: {max}
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#
        );
        Config::from_yaml(&yaml).unwrap();
    }

    #[test]
    fn reject_subrequest_max_connections_above_max_permits() {
        let above_max = tokio::sync::Semaphore::MAX_PERMITS + 1;
        let yaml = format!(
            r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_max_connections: {above_max}
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(
            err.to_string().contains("Semaphore::MAX_PERMITS"),
            "should reject above MAX_PERMITS: {err}"
        );
    }

    #[test]
    fn accept_global_queue_interval_positive() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  global_queue_interval: 1
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn reject_shutdown_timeout_zero() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
shutdown_timeout_secs: 0
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("shutdown_timeout_secs must be > 0"),
            "should reject zero shutdown timeout: {err}"
        );
    }

    #[test]
    fn reject_shutdown_timeout_exceeding_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
shutdown_timeout_secs: 7200
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "should reject shutdown timeout > 1 hour: {err}"
        );
    }

    #[test]
    fn accept_shutdown_timeout_at_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
shutdown_timeout_secs: 3600
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    /// Reject a drain delay above the one-hour ceiling.
    fn reject_shutdown_drain_delay_exceeding_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
shutdown_drain_delay_secs: 7200
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("shutdown_drain_delay_secs") && err.to_string().contains("exceeds maximum"),
            "should reject drain delay > 1 hour: {err}"
        );
    }

    #[test]
    /// Accept a drain delay exactly at the one-hour ceiling.
    fn accept_shutdown_drain_delay_at_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
shutdown_drain_delay_secs: 3600
shutdown_timeout_secs: 3600
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    /// Reject a drain delay above the shutdown timeout.
    fn reject_shutdown_drain_delay_exceeding_timeout() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
shutdown_timeout_secs: 1
shutdown_drain_delay_secs: 2
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("must not exceed shutdown_timeout_secs"),
            "delay must fit within the shutdown budget: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Circuit breaker validation
    // -------------------------------------------------------------------------

    #[test]
    fn reject_circuit_breaker_zero_failures() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_circuit_breaker:
    consecutive_failures: 0
    recovery_window_secs: 30
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("consecutive_failures must be > 0"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_circuit_breaker_zero_half_open() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_circuit_breaker:
    consecutive_failures: 5
    recovery_window_secs: 30
    half_open_timeout_secs: 0
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("half_open_timeout_secs must be > 0"),
            "got: {err}"
        );
    }

    #[test]
    fn accept_valid_circuit_breaker() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  subrequest_circuit_breaker:
    consecutive_failures: 5
    recovery_window_secs: 30
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        Config::from_yaml(yaml).unwrap();
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Minimal valid config with `runtime_line` under `runtime:`.
    fn runtime_yaml(runtime_line: &str) -> String {
        format!(
            r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
runtime:
  {runtime_line}
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#
        )
    }

    /// Run `run` and return the `flag` field of every WARN event it emits.
    fn capture_warned_flags(run: impl FnOnce()) -> Vec<String> {
        capture_warned_field("flag", run)
    }

    /// Run `run` and return the string field `field` of every WARN event it emits.
    fn capture_warned_field(field: &'static str, run: impl FnOnce()) -> Vec<String> {
        let flags = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(FlagCapture(field, Arc::clone(&flags)));
        tracing::subscriber::with_default(subscriber, || {
            // Another test in this binary may install a global subscriber
            // concurrently, leaving callsite interest cached without this one.
            tracing::callsite::rebuild_interest_cache();
            run();
        });
        std::mem::take(&mut *flags.lock().unwrap())
    }

    /// Layer recording one named string field of WARN events.
    struct FlagCapture(&'static str, Arc<Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for FlagCapture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
            if *event.metadata().level() == tracing::Level::WARN {
                event.record(&mut FlagVisitor(self.0, &mut self.1.lock().unwrap()));
            }
        }
    }

    /// Field visitor pushing the named field's string value.
    struct FlagVisitor<'flags>(&'static str, &'flags mut Vec<String>);

    impl tracing::field::Visit for FlagVisitor<'_> {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == self.0 {
                self.1.push(value.to_owned());
            }
        }

        fn record_debug(&mut self, _field: &tracing::field::Field, _value: &dyn std::fmt::Debug) {}
    }
}
