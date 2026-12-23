// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Reload diagnostics: restart-required detection, insecure option escalation,
//! weakened listener path handling, stateful filter warnings, and config
//! change auditing.

use praxis_core::config::Config;
#[cfg(feature = "path-normalization")]
use praxis_core::{
    config::PathNormalization,
    path::{EscapedSlashes, PathParameters},
};
use tracing::{info, warn};

// -----------------------------------------------------------------------------
// Restart-Required Detection
// -----------------------------------------------------------------------------

/// Compare old and new configs, logging warnings for changes that
/// require a process restart to take effect.
pub(crate) fn log_restart_required_changes(old: &Config, new: &Config) {
    // One shared name index serves every listener detector.
    let old_by_name = listeners_by_name(old);
    detect_listener_topology_changes_with(old, new, &old_by_name);
    detect_listener_setting_changes_with(new, &old_by_name);
    detect_compression_additions_with(old, new, &old_by_name);
    detect_tls_toggles_with(new, &old_by_name);
    detect_subrequest_max_connections_change(old, new);
    detect_subrequest_circuit_breaker_change(old, new);
    detect_startup_only_runtime_changes(old, new);
    detect_shutdown_timing_changes(old, new);
    detect_admin_changes(old, new);
    detect_logging_change(old, new);
    detect_metrics_labels_change(old, new);
    #[cfg(feature = "jobs-config")]
    if old.jobs != new.jobs {
        warn!("jobs settings changed; requires restart");
    }
}

/// Index a config's listeners by name for O(1) old/new pairing.
///
/// Each detector scans `new.listeners` and pairs by name; a linear
/// `find` per listener would make every detector quadratic in
/// listener count on each reload.
fn listeners_by_name(config: &Config) -> ListenersByName<'_> {
    config
        .listeners
        .iter()
        .map(|listener| (listener.name.as_str(), listener))
        .collect()
}

/// Index type shared by the restart-required listener detectors.
type ListenersByName<'cfg> = std::collections::HashMap<&'cfg str, &'cfg praxis_core::config::Listener>;

/// Detect listener additions, removals, and address rebinds.
fn detect_listener_topology_changes_with(old: &Config, new: &Config, old_by_name: &ListenersByName<'_>) {
    let old_names: std::collections::HashSet<&str> =
        old.listeners.iter().map(|listener| listener.name.as_str()).collect();
    let new_names: std::collections::HashSet<&str> =
        new.listeners.iter().map(|listener| listener.name.as_str()).collect();

    for name in new_names.difference(&old_names) {
        warn!(
            listener = %name,
            "listener added in config; requires restart to bind"
        );
    }
    for name in old_names.difference(&new_names) {
        warn!(
            listener = %name,
            "listener removed in config; it stays bound and keeps serving its previous pipeline (health checks for it are no longer updated) until restart"
        );
    }

    for new_l in &new.listeners {
        if let Some(old_l) = old_by_name.get(new_l.name.as_str())
            && old_l.address != new_l.address
        {
            warn!(
                listener = %new_l.name,
                old_address = %old_l.address,
                new_address = %new_l.address,
                "listener address changed; requires restart to rebind"
            );
        }
    }
}

/// Detect changes to listener settings the HTTP handler captures once at
/// startup: connection limits and downstream timeouts.
fn detect_listener_setting_changes_with(new: &Config, old_by_name: &ListenersByName<'_>) {
    for new_l in &new.listeners {
        let Some(old_l) = old_by_name.get(new_l.name.as_str()) else {
            continue;
        };
        for (field, changed) in [
            ("max_connections", old_l.max_connections != new_l.max_connections),
            (
                "downstream_keepalive_timeout_ms",
                old_l.downstream_keepalive_timeout_ms != new_l.downstream_keepalive_timeout_ms,
            ),
            (
                "downstream_read_timeout_ms",
                old_l.downstream_read_timeout_ms != new_l.downstream_read_timeout_ms,
            ),
        ] {
            if changed {
                warn!(
                    listener = %new_l.name,
                    field,
                    "listener setting changed; requires restart (applied when the listener starts)"
                );
            }
        }
    }
}

/// Detect compression being added to a previously uncompressed listener.
#[cfg(test)]
pub(crate) fn detect_compression_additions(old: &Config, new: &Config) {
    detect_compression_additions_with(old, new, &listeners_by_name(old));
}

/// Detect compression added to a previously uncompressed listener, using a
/// prebuilt index of the old listeners by name.
fn detect_compression_additions_with(old: &Config, new: &Config, old_by_name: &ListenersByName<'_>) {
    let old_chains_with_compression = find_chains_with_compression(old);
    let new_chains_with_compression = find_chains_with_compression(new);

    for new_l in &new.listeners {
        if let Some(old_l) = old_by_name.get(new_l.name.as_str()) {
            let old_had_compression = old_l
                .filter_chains
                .iter()
                .any(|chain| old_chains_with_compression.contains(chain.as_str()));

            let new_has_compression = new_l
                .filter_chains
                .iter()
                .any(|chain| new_chains_with_compression.contains(chain.as_str()));

            if !old_had_compression && new_has_compression {
                warn!(
                    listener = %new_l.name,
                    "compression added; requires restart (module registration is one-shot)"
                );
            }
        }
    }
}

/// Collect chain names that contain a compression filter.
pub(crate) fn find_chains_with_compression(config: &Config) -> std::collections::HashSet<&str> {
    config
        .filter_chains
        .iter()
        .filter(|chain| chain.filters.iter().any(|filter| filter.filter_type == "compression"))
        .map(|chain| chain.name.as_str())
        .collect()
}

/// Detect TLS enable/disable toggles and in-block TLS changes.
#[cfg(test)]
pub(crate) fn detect_tls_toggles(old: &Config, new: &Config) {
    detect_tls_toggles_with(new, &listeners_by_name(old));
}

/// Detect TLS enable/disable toggles and in-block TLS changes, using a
/// prebuilt index of the old listeners by name.
fn detect_tls_toggles_with(new: &Config, old_by_name: &ListenersByName<'_>) {
    for new_l in &new.listeners {
        if let Some(old_l) = old_by_name.get(new_l.name.as_str()) {
            match (&old_l.tls, &new_l.tls) {
                (None, Some(_)) => {
                    warn!(
                        listener = %new_l.name,
                        "TLS enabled; requires restart"
                    );
                },
                (Some(_), None) => {
                    warn!(
                        listener = %new_l.name,
                        "TLS disabled; requires restart"
                    );
                },
                (Some(old_tls), Some(new_tls)) => warn_tls_block_change(&new_l.name, old_tls, new_tls),
                (None, None) => {},
            }
        }
    }
}

/// Whether two config values differ. A serialization failure counts as
/// "changed" so a real change is never silently missed: the earlier
/// `serde_yaml::to_string(..).ok()` compares reported `None == None` (both
/// serializations failed) as unchanged.
pub(crate) fn config_value_changed<T: serde::Serialize>(old: &T, new: &T) -> bool {
    match (serde_yaml::to_string(old), serde_yaml::to_string(new)) {
        (Ok(old_yaml), Ok(new_yaml)) => old_yaml != new_yaml,
        _ => true,
    }
}

/// Warn when the contents of an existing listener `tls` block changed.
fn warn_tls_block_change(
    listener: &str,
    old_tls: &praxis_core::config::ListenerTls,
    new_tls: &praxis_core::config::ListenerTls,
) {
    if config_value_changed(old_tls, new_tls) {
        warn!(
            listener = %listener,
            "listener TLS configuration changed; requires restart \
             (certificate file contents are hot-reloaded by the \
             certificate watcher, but config-level TLS changes are not)"
        );
    }
}

/// Detect `subrequest_max_connections` changes that require a restart.
fn detect_subrequest_max_connections_change(old: &Config, new: &Config) {
    if old.runtime.subrequest_max_connections != new.runtime.subrequest_max_connections {
        warn!(
            old = ?old.runtime.subrequest_max_connections,
            new = ?new.runtime.subrequest_max_connections,
            "runtime.subrequest_max_connections changed; requires restart \
             (connector is shared and created at startup)"
        );
    }
}

/// Detect `subrequest_circuit_breaker` changes that require a restart.
fn detect_subrequest_circuit_breaker_change(old: &Config, new: &Config) {
    let old_cb = &old.runtime.subrequest_circuit_breaker;
    let new_cb = &new.runtime.subrequest_circuit_breaker;
    let changed = match (old_cb, new_cb) {
        (None, None) => false,
        (None, Some(_)) | (Some(_), None) => true,
        (Some(old_settings), Some(new_settings)) => {
            old_settings.consecutive_failures != new_settings.consecutive_failures
                || old_settings.recovery_window_secs != new_settings.recovery_window_secs
                || old_settings.half_open_timeout_secs != new_settings.half_open_timeout_secs
        },
    };
    if changed {
        warn!(
            old = ?old_cb.as_ref().map(|breaker| format!(
                "failures={}, recovery={}s, half_open={}s",
                breaker.consecutive_failures, breaker.recovery_window_secs, breaker.half_open_timeout_secs
            )),
            new = ?new_cb.as_ref().map(|breaker| format!(
                "failures={}, recovery={}s, half_open={}s",
                breaker.consecutive_failures, breaker.recovery_window_secs, breaker.half_open_timeout_secs
            )),
            "runtime.subrequest_circuit_breaker changed; requires restart \
             (circuit breaker registry is bound to the connector)"
        );
    }
}

/// Emit a restart-required warning for each changed runtime field in the list.
///
/// Compares `old.runtime.$field` against `new.runtime.$field` for each field
/// name given, logging a structured warning when any differs. The caller
/// supplies a list of field identifiers; the macro generates a comparison and
/// warning for each.
macro_rules! detect_runtime_field_changes {
    ($old:expr, $new:expr, [$($field:ident),* $(,)?]) => {
        $(
            if $old.runtime.$field != $new.runtime.$field {
                warn!(
                    field = concat!("runtime.", stringify!($field)),
                    "startup-only runtime setting changed; requires restart"
                );
            }
        )*
    };
}

/// Detect changes to runtime fields that are only applied at startup.
///
/// `subrequest_max_connections` and `subrequest_circuit_breaker` have
/// dedicated detectors with tailored messages and are excluded here.
fn detect_startup_only_runtime_changes(old: &Config, new: &Config) {
    detect_overload_runtime_changes(old, new);
    detect_runtime_field_changes!(
        old,
        new,
        [
            global_queue_interval,
            max_connections,
            max_memory_bytes,
            max_open_files,
            shed_on_fd_pressure,
            subrequest_pool_size,
            threads,
            upstream_ca_file,
            upstream_keepalive_pool_size,
            work_stealing,
        ]
    );
}

/// Detect shutdown timing changes captured by the runtime at startup.
fn detect_shutdown_timing_changes(old: &Config, new: &Config) {
    if old.shutdown_timeout_secs != new.shutdown_timeout_secs
        || old.shutdown_drain_delay_secs != new.shutdown_drain_delay_secs
    {
        warn!(
            old_timeout = old.shutdown_timeout_secs,
            new_timeout = new.shutdown_timeout_secs,
            old_drain_delay = old.shutdown_drain_delay_secs,
            new_drain_delay = new.shutdown_drain_delay_secs,
            "shutdown timing changed; requires restart (runtime captures it at startup)"
        );
    }
}

/// Detect restart-only changes to the overload controller.
fn detect_overload_runtime_changes(old: &Config, new: &Config) {
    detect_runtime_field_changes!(
        old,
        new,
        [overload_actions, overload_gauges, overload_purge, overload_thresholds]
    );
}

/// Detect changes to the admin endpoint configuration.
fn detect_admin_changes(old: &Config, new: &Config) {
    let changed = old.admin.address != new.admin.address
        || old.admin.verbose != new.admin.verbose
        || old.admin.metrics_address != new.admin.metrics_address
        || old.admin.readiness != new.admin.readiness;
    if changed {
        warn!(
            old_address = ?old.admin.address,
            new_address = ?new.admin.address,
            old_metrics_address = ?old.admin.metrics_address,
            new_metrics_address = ?new.admin.metrics_address,
            old_verbose = ?old.admin.verbose,
            new_verbose = ?new.admin.verbose,
            "admin configuration changed; requires restart (listener addresses bind at startup)"
        );
    }
}

/// Detect `runtime.logging` changes that require a restart.
fn detect_logging_change(old: &Config, new: &Config) {
    if old.runtime.logging != new.runtime.logging {
        warn!("runtime.logging changed; requires restart (subscriber init is once-per-process)");
    }
}

/// Warn when `metrics.labels` changed. It needs a restart.
///
/// The label set is chosen once, when the proxy starts. A gauge opened
/// before a change and closed after it would count on two different
/// series, so a reload must not change it.
fn detect_metrics_labels_change(old: &Config, new: &Config) {
    if old.metrics.labels != new.metrics.labels {
        warn!("metrics.labels changed; requires restart (label selection installs once per process)");
    }
}

// -----------------------------------------------------------------------------
// Insecure Option Escalation Detection
// -----------------------------------------------------------------------------

/// Produce `(name, old_val, new_val)` tuples for [`SkipPipelineChecks`]
/// sub-fields, prefixing each name with `skip_pipeline_checks.`.
///
/// [`SkipPipelineChecks`]: praxis_core::config::SkipPipelineChecks
macro_rules! pipeline_check_pairs {
    ($old:expr, $new:expr, [$($field:ident),* $(,)?]) => {
        [$(  (concat!("skip_pipeline_checks.", stringify!($field)), $old.$field, $new.$field)  ),*]
    };
}

/// Log a warning when insecure options are newly enabled during a reload.
///
/// Compares each [`InsecureOptions`] flag between the old and new configs.
/// Any flag that transitions from `false` to `true` is reported as a
/// security escalation. The reload proceeds regardless; this is
/// detection, not prevention.
///
/// [`InsecureOptions`]: praxis_core::config::InsecureOptions
pub(crate) fn warn_insecure_option_escalations(old: &Config, new: &Config) {
    let escalated = collect_escalated_flags(&old.insecure_options, &new.insecure_options);

    if !escalated.is_empty() {
        warn!(
            options = ?escalated,
            "proposed reload would escalate insecure options; \
             security overrides will be enabled if publication succeeds"
        );
    }
}

/// Collect names of insecure flags that transitioned from `false` to `true`.
pub(crate) fn collect_escalated_flags(
    old: &praxis_core::config::InsecureOptions,
    new: &praxis_core::config::InsecureOptions,
) -> Vec<&'static str> {
    let mut result: Vec<&str> = old
        .flags()
        .into_iter()
        .zip(new.flags())
        .filter(|(old_flag, new_flag)| !old_flag.active && new_flag.active)
        .map(|(_, new_flag)| new_flag.name)
        .collect();

    collect_escalated_pipeline_checks(&old.skip_pipeline_checks, &new.skip_pipeline_checks, &mut result);
    result
}

/// Collect escalated granular pipeline check flags.
pub(crate) fn collect_escalated_pipeline_checks(
    old: &praxis_core::config::SkipPipelineChecks,
    new: &praxis_core::config::SkipPipelineChecks,
    result: &mut Vec<&'static str>,
) {
    result.extend(
        pipeline_check_pairs!(
            old,
            new,
            [
                conditional_security,
                conflicting_cluster_selectors,
                duplicate_load_balancers,
                duplicate_rewrite_filters,
                duplicate_routers,
                lb_without_router,
                misaligned_clusters,
                unreachable_filters,
            ]
        )
        .into_iter()
        .filter(|(_, old_present, new_present)| !old_present && *new_present)
        .map(|(name, ..)| name),
    );
}

/// Log a warning naming each listener whose path settings a reload weakens:
/// `path_normalization` from `canonical` to `none`, or `escaped_slashes` or
/// `path_parameters` from `reject` to `keep` on a listener that is
/// `canonical` before and after (neither has an effect under `none`). The
/// reload proceeds regardless.
#[cfg(feature = "path-normalization")]
pub(crate) fn warn_weakened_path_handling(old: &Config, new: &Config) {
    let old_by_name = listeners_by_name(old);
    for new_l in &new.listeners {
        let Some(old_l) = old_by_name.get(new_l.name.as_str()) else {
            continue;
        };
        let weakened = weakened_path_settings(old_l, new_l);
        if weakened.is_empty() {
            continue;
        }
        warn!(
            listener = %new_l.name,
            "proposed reload weakens path handling on listener '{}' ({}); \
             applies if publication succeeds",
            new_l.name,
            weakened.join(", ")
        );
    }
}

/// Each path setting a reload from `old` to `new` weakens, in the form
/// `setting: before -> after`. Leaving `canonical` is the only one reported
/// then, since the others have no effect under `none`.
#[cfg(feature = "path-normalization")]
fn weakened_path_settings(
    old: &praxis_core::config::Listener,
    new: &praxis_core::config::Listener,
) -> Vec<&'static str> {
    let was_canonical = old.path_normalization() == PathNormalization::Canonical;
    let is_canonical = new.path_normalization() == PathNormalization::Canonical;
    if was_canonical && !is_canonical {
        return vec!["path_normalization: canonical -> none"];
    }
    if !(was_canonical && is_canonical) {
        return Vec::new();
    }
    let slashes_kept = old.escaped_slashes() == EscapedSlashes::Reject && new.escaped_slashes() == EscapedSlashes::Keep;
    let parameters_kept =
        old.path_parameters() == PathParameters::Reject && new.path_parameters() == PathParameters::Keep;
    [
        (slashes_kept, "escaped_slashes: reject -> keep"),
        (parameters_kept, "path_parameters: reject -> keep"),
    ]
    .into_iter()
    .filter_map(|(weakened, setting)| weakened.then_some(setting))
    .collect()
}

/// Text a reload appends to the path warnings, since the reloaded config
/// applies only if publication succeeds.
#[cfg(feature = "path-normalization")]
const RELOAD_NOTE: &str = " (proposed reload; applies if publication succeeds)";

/// Repeat the startup path-rule warnings for a reloaded config, and warn for
/// each listener the reload adds or switches to `canonical` with
/// `escaped_slashes: keep` or `path_parameters: keep`.
#[cfg(feature = "path-normalization")]
pub(crate) fn warn_reload_path_rules(old: &Config, new: &Config) {
    let old_by_name = listeners_by_name(old);
    for listener in &new.listeners {
        let old_l = old_by_name.get(listener.name.as_str()).copied();
        if newly_kept(old_l, listener, keeps_escaped_slashes) {
            crate::startup_checks::warn_kept_escaped_slash_listener(&listener.name, RELOAD_NOTE);
        }
        if newly_kept(old_l, listener, keeps_path_parameters) {
            crate::startup_checks::warn_kept_path_parameter_listener(&listener.name, RELOAD_NOTE);
        }
    }
    crate::startup_checks::warn_unchecked_path_rules(new, RELOAD_NOTE);
}

/// Whether `new` keeps what `kept` tests for and `old`, when there was one,
/// did not.
#[cfg(feature = "path-normalization")]
fn newly_kept(
    old: Option<&praxis_core::config::Listener>,
    new: &praxis_core::config::Listener,
    kept: fn(&praxis_core::config::Listener) -> bool,
) -> bool {
    kept(new) && !old.is_some_and(kept)
}

/// Whether `listener` is `canonical` with `escaped_slashes: keep`.
#[cfg(feature = "path-normalization")]
fn keeps_escaped_slashes(listener: &praxis_core::config::Listener) -> bool {
    listener.path_normalization() == PathNormalization::Canonical && listener.escaped_slashes() == EscapedSlashes::Keep
}

/// Whether `listener` is `canonical` with `path_parameters: keep`.
#[cfg(feature = "path-normalization")]
fn keeps_path_parameters(listener: &praxis_core::config::Listener) -> bool {
    listener.path_normalization() == PathNormalization::Canonical && listener.path_parameters() == PathParameters::Keep
}

// -----------------------------------------------------------------------------
// Stateful Filter Warnings
// -----------------------------------------------------------------------------

/// Log a warning when the new config contains stateful filters
/// whose state will reset on reload (e.g. rate limiters).
pub(crate) fn warn_stateful_filter_reset(config: &Config) {
    let has_stateful = config
        .filter_chains
        .iter()
        .any(|chain| chain.filters.iter().any(is_stateful_recursive));

    if has_stateful {
        warn!(
            "proposed reload would reset stateful filters (rate_limit, circuit_breaker); \
             in-flight requests and open TCP connections retain \
             the old state via their pinned pipeline generation"
        );
    }
}

/// Check a filter entry and its inline branch chain filters.
pub(crate) fn is_stateful_recursive(entry: &praxis_core::config::FilterEntry) -> bool {
    if entry.filter_type == "rate_limit" || entry.filter_type == "circuit_breaker" {
        return true;
    }
    entry.branch_chains.as_ref().is_some_and(|branches| {
        branches.iter().any(|branch| {
            branch.chains.iter().any(|chain_ref| {
                if let praxis_core::config::ChainRef::Inline { filters, .. } = chain_ref {
                    filters.iter().any(is_stateful_recursive)
                } else {
                    false
                }
            })
        })
    })
}

// -----------------------------------------------------------------------------
// Config Change Audit
// -----------------------------------------------------------------------------

/// Emit a structured audit log summarizing config changes during reload.
///
/// Compares old and new configs section by section, reporting the
/// number of items added, removed, or modified in each. Complements
/// the specific escalation warnings from [`warn_insecure_option_escalations`]
/// with a general-purpose change summary for incident investigation
/// and config drift tracking.
pub(crate) fn log_config_change_audit(old: &Config, new: &Config) {
    let (la, lr, lm) = diff_named_items(&old.listeners, &new.listeners, |listener| &listener.name);
    let (ca, cr, cm) = diff_named_items(&old.clusters, &new.clusters, |cluster| &cluster.name);
    let (fa, fr, fm) = diff_named_items(&old.filter_chains, &new.filter_chains, |chain| &chain.name);

    let insecure_changed = config_value_changed(&old.insecure_options, &new.insecure_options);

    info!(
        listeners_added = la,
        listeners_removed = lr,
        listeners_modified = lm,
        clusters_added = ca,
        clusters_removed = cr,
        clusters_modified = cm,
        chains_added = fa,
        chains_removed = fr,
        chains_modified = fm,
        insecure_options_changed = insecure_changed,
        "proposed config reload audit"
    );
}

/// Compare two sets of named serializable items and return change counts.
///
/// Returns `(added, removed, modified)` where:
/// - `added` -- items in `new` not present in `old`
/// - `removed` -- items in `old` not present in `new`
/// - `modified` -- items present in both with different serialized content
pub(crate) fn diff_named_items<T: serde::Serialize>(
    old: &[T],
    new: &[T],
    name_fn: impl Fn(&T) -> &str,
) -> (usize, usize, usize) {
    use std::collections::HashMap;

    let serialize = |item: &T| serde_yaml::to_string(item).unwrap_or_default();

    let old_map: HashMap<&str, String> = old.iter().map(|i| (name_fn(i), serialize(i))).collect();
    let new_map: HashMap<&str, String> = new.iter().map(|i| (name_fn(i), serialize(i))).collect();

    let added = new_map.keys().filter(|key| !old_map.contains_key(*key)).count();
    let removed = old_map.keys().filter(|key| !new_map.contains_key(*key)).count();
    let modified = new_map
        .iter()
        .filter(|(key, value)| old_map.get(*key).is_some_and(|old_v| old_v != *value))
        .count();

    (added, removed, modified)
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
    reason = "tests use unwrap/expect/indexing for brevity"
)]
mod tests {
    use std::sync::{Arc, Mutex};

    use praxis_core::config::MetricLabelsConfig;
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;

    /// Parse a `metrics.labels` block from the YAML an operator would write.
    fn label_settings(yaml: &str) -> MetricLabelsConfig {
        serde_yaml::from_str(yaml).expect("label settings should parse")
    }

    #[test]
    fn config_value_changed_treats_serialization_failure_as_changed() {
        assert!(
            config_value_changed(&AlwaysFailsToSerialize, &AlwaysFailsToSerialize),
            "values that both fail to serialize must count as changed, not silently unchanged"
        );
    }

    #[test]
    fn config_value_changed_detects_equal_and_differing_values() {
        assert!(!config_value_changed(&1_u32, &1_u32), "equal values are unchanged");
        assert!(config_value_changed(&1_u32, &2_u32), "differing values are changed");
    }

    #[test]
    fn subrequest_max_connections_changed_warns() {
        let old = config_with_subrequest_max(Some(10));
        let new = config_with_subrequest_max(Some(20));
        let warnings = capture_warnings(|| detect_subrequest_max_connections_change(&old, &new));
        assert_eq!(warnings.len(), 1, "changed value should produce one warning");
        assert!(
            warnings[0].contains("subrequest_max_connections"),
            "warning should mention subrequest_max_connections: {:?}",
            warnings[0]
        );
    }

    #[test]
    fn subrequest_max_connections_unchanged_no_warning() {
        let config = config_with_subrequest_max(Some(10));
        let warnings = capture_warnings(|| detect_subrequest_max_connections_change(&config, &config));
        assert!(warnings.is_empty(), "unchanged value should produce no warnings");
    }

    #[test]
    fn subrequest_max_connections_both_default_no_warning() {
        let config = config_with_subrequest_max(None);
        let warnings = capture_warnings(|| detect_subrequest_max_connections_change(&config, &config));
        assert!(warnings.is_empty(), "both-default should produce no warnings");
    }

    #[test]
    fn tls_in_block_change_warns() {
        let old = config_with_tls_cert("certs/old.pem");
        let new = config_with_tls_cert("certs/new.pem");
        let warnings = capture_warnings(|| detect_tls_toggles(&old, &new));
        assert_eq!(warnings.len(), 1, "in-block TLS change should produce one warning");
        assert!(
            warnings[0].contains("TLS configuration changed"),
            "warning should mention the TLS config change: {:?}",
            warnings[0]
        );
    }

    #[test]
    fn tls_unchanged_no_warning() {
        let config = config_with_tls_cert("certs/same.pem");
        let warnings = capture_warnings(|| detect_tls_toggles(&config, &config));
        assert!(warnings.is_empty(), "identical TLS blocks should produce no warnings");
    }

    #[test]
    fn runtime_overload_threshold_change_requires_restart() {
        let old = config_with_runtime("");
        let new = config_with_runtime("runtime:\n  overload_thresholds:\n    cpu: { scaling: 0.2, saturation: 0.6 }\n");
        let warnings = capture_warnings(|| detect_startup_only_runtime_changes(&old, &new));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("requires restart"));
    }

    #[test]
    fn runtime_overload_purge_change_requires_restart() {
        let enabled = config_with_runtime("");
        let disabled = config_with_runtime("runtime:\n  overload_purge: false\n");
        for (old, new) in [(&enabled, &disabled), (&disabled, &enabled)] {
            let warnings = capture_warnings(|| log_restart_required_changes(old, new));
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("requires restart"));
        }
        assert!(capture_warnings(|| log_restart_required_changes(&disabled, &disabled)).is_empty());
    }

    #[test]
    fn runtime_max_memory_change_warns() {
        let old = config_with_runtime("");
        let new = config_with_runtime("runtime:\n  max_memory_bytes: 1048576\n");
        let warnings = capture_warnings(|| detect_startup_only_runtime_changes(&old, &new));
        assert_eq!(warnings.len(), 1, "changed max_memory_bytes should produce one warning");
        assert!(
            warnings[0].contains("requires restart"),
            "warning should say a restart is required: {:?}",
            warnings[0]
        );
    }

    #[test]
    fn runtime_max_open_files_change_warns() {
        let old = config_with_runtime("");
        let new = config_with_runtime("runtime:\n  max_open_files: 4096\n");
        let warnings = capture_warnings(|| detect_startup_only_runtime_changes(&old, &new));
        assert_eq!(warnings.len(), 1, "changed max_open_files should produce one warning");
        assert!(
            warnings[0].contains("requires restart"),
            "the descriptor limit is set once at startup: {:?}",
            warnings[0]
        );
    }

    #[test]
    /// A drain delay change emits a restart warning.
    fn shutdown_drain_delay_change_warns() {
        let old = config_with_runtime("");
        let new = config_with_runtime("shutdown_drain_delay_secs: 2\n");
        let warnings = capture_warnings(|| detect_shutdown_timing_changes(&old, &new));
        assert_eq!(warnings.len(), 1, "changed drain delay should produce one warning");
        assert!(
            warnings[0].contains("requires restart"),
            "warning should require restart: {warnings:?}"
        );
    }

    #[test]
    fn listener_keepalive_timeout_change_warns() {
        let old = config_with_listener_line("");
        let new = config_with_listener_line("    downstream_keepalive_timeout_ms: 5000\n");
        let warnings = capture_warnings(|| detect_listener_setting_changes_with(&new, &listeners_by_name(&old)));
        assert_eq!(
            warnings.len(),
            1,
            "one changed listener setting, one warning: {warnings:?}"
        );
        assert!(
            warnings[0].contains("requires restart"),
            "the timeout is applied when the listener starts: {:?}",
            warnings[0]
        );
    }

    #[test]
    fn listener_limit_and_read_timeout_changes_warn() {
        let old = config_with_listener_line("");
        let new = config_with_listener_line("    max_connections: 10\n    downstream_read_timeout_ms: 5000\n");
        let warnings = capture_warnings(|| detect_listener_setting_changes_with(&new, &listeners_by_name(&old)));
        assert_eq!(warnings.len(), 2, "each changed setting warns: {warnings:?}");
    }

    #[test]
    fn unchanged_listener_settings_do_not_warn() {
        let config = config_with_listener_line("    downstream_keepalive_timeout_ms: 5000\n");
        let warnings = capture_warnings(|| detect_listener_setting_changes_with(&config, &listeners_by_name(&config)));
        assert!(warnings.is_empty(), "nothing changed: {warnings:?}");
    }

    #[cfg(feature = "path-normalization")]
    #[test]
    fn reload_weakening_path_handling_warns_naming_the_listener() {
        const CANONICAL: &str = "    path_normalization: canonical\n";
        const CANONICAL_KEEP: &str = "    path_normalization: canonical\n    escaped_slashes: keep\n";
        for (old_line, new_line, setting) in [
            (CANONICAL, "", "path_normalization"),
            (CANONICAL, "    path_normalization: none\n", "path_normalization"),
            (
                CANONICAL,
                "    path_normalization: none\n    escaped_slashes: keep\n",
                "path_normalization",
            ),
            (CANONICAL, CANONICAL_KEEP, "escaped_slashes"),
            (
                "    path_normalization: canonical\n    escaped_slashes: reject\n",
                CANONICAL_KEEP,
                "escaped_slashes",
            ),
        ] {
            let old = config_with_listener_line(old_line);
            let new = config_with_listener_line(new_line);
            let warnings = capture_warnings(|| warn_weakened_path_handling(&old, &new));
            assert_eq!(warnings.len(), 1, "one weakened listener, one warning: {warnings:?}");
            assert!(
                warnings[0].contains("listener 'web'") && warnings[0].contains(setting),
                "the warning names the listener and {setting}: {:?}",
                warnings[0]
            );
        }
    }

    #[cfg(feature = "path-normalization")]
    #[test]
    fn reload_keeping_path_parameters_warns_alone_or_with_escaped_slashes() {
        let old = config_with_listener_line("    path_normalization: canonical\n");
        for (new_line, weakened) in [
            (
                "    path_normalization: canonical\n    path_parameters: keep\n",
                "(path_parameters: reject -> keep)",
            ),
            (
                "    path_normalization: canonical\n    escaped_slashes: keep\n    path_parameters: keep\n",
                "(escaped_slashes: reject -> keep, path_parameters: reject -> keep)",
            ),
        ] {
            let new = config_with_listener_line(new_line);
            let warnings = capture_warnings(|| warn_weakened_path_handling(&old, &new));
            assert!(
                warnings.len() == 1 && warnings[0].contains("listener 'web'") && warnings[0].contains(weakened),
                "one warning naming the listener and {weakened}: {warnings:?}"
            );
        }
    }

    #[cfg(feature = "path-normalization")]
    #[test]
    fn reload_restoring_or_keeping_path_handling_does_not_warn() {
        const CANONICAL_KEEP: &str = "    path_normalization: canonical\n    escaped_slashes: keep\n";
        for (old_line, new_line) in [
            ("", "    path_normalization: canonical\n"),
            (CANONICAL_KEEP, "    path_normalization: canonical\n"),
            ("", ""),
            (
                "    path_normalization: none\n",
                "    path_normalization: none\n    escaped_slashes: keep\n",
            ),
            ("", CANONICAL_KEEP),
            (
                "    path_normalization: none\n    escaped_slashes: reject\n",
                CANONICAL_KEEP,
            ),
            (CANONICAL_KEEP, CANONICAL_KEEP),
        ] {
            let old = config_with_listener_line(old_line);
            let new = config_with_listener_line(new_line);
            let warnings = capture_warnings(|| warn_weakened_path_handling(&old, &new));
            assert!(
                warnings.is_empty(),
                "{old_line:?} -> {new_line:?} should not warn: {warnings:?}"
            );
        }
    }

    #[cfg(feature = "path-normalization")]
    #[test]
    fn reload_adding_a_kept_canonical_listener_warns() {
        const CANONICAL_KEEP: &str = "    path_normalization: canonical\n    escaped_slashes: keep\n";
        let old = config_with_listener_line(CANONICAL_KEEP);
        let added = Config::from_yaml(&format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:8080\"\n{CANONICAL_KEEP}    filter_chains: [main]\n  \
             - name: extra\n    address: \"127.0.0.1:8081\"\n{CANONICAL_KEEP}    filter_chains: [main]\n\
             filter_chains:\n  - name: main\n    filters:\n      - filter: static_response\n        status: 200\n"
        ))
        .unwrap();
        let warnings = capture_warnings(|| warn_reload_path_rules(&old, &added));
        assert_eq!(warnings.len(), 1, "only the added listener warns: {warnings:?}");
        assert!(
            warnings[0].contains("listener 'extra' sets escaped_slashes: keep")
                && warnings[0].contains("proposed reload; applies if publication succeeds"),
            "the warning names the added listener and says the reload may not apply: {warnings:?}"
        );
        let unchanged = capture_warnings(|| warn_reload_path_rules(&old, &old));
        assert!(
            unchanged.is_empty(),
            "an unchanged kept listener does not warn again: {unchanged:?}"
        );
        let switched = capture_warnings(|| {
            warn_reload_path_rules(&config_with_listener_line("    path_normalization: none\n"), &old);
        });
        assert!(
            switched.len() == 1 && switched[0].contains("listener 'web' sets escaped_slashes: keep"),
            "an existing listener switched to canonical with keep warns: {switched:?}"
        );
    }

    #[cfg(feature = "path-normalization")]
    #[test]
    fn reload_adding_or_switching_a_kept_path_parameters_listener_warns() {
        const KEPT: &str = "    path_normalization: canonical\n    path_parameters: keep\n";
        let kept = config_with_listener_line(KEPT);
        let added = Config::from_yaml(&format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:8080\"\n{KEPT}    filter_chains: [main]\n  \
             - name: extra\n    address: \"127.0.0.1:8081\"\n{KEPT}    filter_chains: [main]\n\
             filter_chains:\n  - name: main\n    filters:\n      - filter: static_response\n        status: 200\n"
        ))
        .unwrap();
        let warnings = capture_warnings(|| warn_reload_path_rules(&kept, &added));
        assert!(
            warnings.len() == 1
                && warnings[0].contains("listener 'extra' sets path_parameters: keep")
                && warnings[0].contains("proposed reload; applies if publication succeeds"),
            "only the added listener warns, and the warning says the reload may not apply: {warnings:?}"
        );
        let unchanged = capture_warnings(|| warn_reload_path_rules(&kept, &kept));
        assert!(
            unchanged.is_empty(),
            "an unchanged kept listener does not warn again: {unchanged:?}"
        );
        let switched = capture_warnings(|| {
            warn_reload_path_rules(&config_with_listener_line("    path_normalization: none\n"), &kept);
        });
        assert!(
            switched.len() == 1 && switched[0].contains("listener 'web' sets path_parameters: keep"),
            "an existing listener switched to canonical with keep warns: {switched:?}"
        );
    }

    #[test]
    fn runtime_log_overrides_change_does_not_warn() {
        let old = config_with_runtime("");
        let new = config_with_runtime("runtime:\n  log_overrides:\n    praxis_filter: debug\n");
        let warnings = capture_warnings(|| detect_startup_only_runtime_changes(&old, &new));
        assert!(
            warnings.is_empty(),
            "a log_overrides-only change is applied on reload and must not warn: {warnings:?}"
        );
    }

    #[test]
    fn runtime_unchanged_no_warning() {
        let config = config_with_runtime("runtime:\n  max_memory_bytes: 1048576\n");
        let warnings = capture_warnings(|| detect_startup_only_runtime_changes(&config, &config));
        assert!(warnings.is_empty(), "unchanged runtime should produce no warnings");
    }

    #[test]
    fn admin_address_change_warns() {
        let old = config_with_runtime("");
        let new = config_with_runtime("admin:\n  address: \"127.0.0.1:9901\"\n");
        let warnings = capture_warnings(|| detect_admin_changes(&old, &new));
        assert_eq!(warnings.len(), 1, "changed admin address should produce one warning");
        assert!(
            warnings[0].contains("admin configuration changed"),
            "warning should mention the admin change: {:?}",
            warnings[0]
        );
    }

    #[test]
    fn metrics_address_change_warns() {
        let old = config_with_runtime("");
        let new = config_with_runtime("admin:\n  metrics_address: \"127.0.0.1:9902\"\n");
        let warnings = capture_warnings(|| detect_admin_changes(&old, &new));
        assert_eq!(warnings.len(), 1, "changed metrics address should produce one warning");
        assert!(
            warnings[0].contains("admin configuration changed"),
            "warning should mention the admin change: {:?}",
            warnings[0]
        );
    }

    #[test]
    fn admin_readiness_change_warns() {
        let old = config_with_runtime("");
        let new = config_with_runtime("admin:\n  readiness: upstreams\n");
        let warnings = capture_warnings(|| detect_admin_changes(&old, &new));
        assert_eq!(warnings.len(), 1, "changed readiness policy should produce one warning");
        assert!(
            warnings[0].contains("admin configuration changed"),
            "warning should mention the admin change: {:?}",
            warnings[0]
        );
    }

    #[test]
    fn admin_unchanged_no_warning() {
        let config = config_with_runtime("admin:\n  address: \"127.0.0.1:9901\"\n");
        let warnings = capture_warnings(|| detect_admin_changes(&config, &config));
        assert!(warnings.is_empty(), "unchanged admin should produce no warnings");
    }

    // -------------------------------------------------------------------------
    // Circuit Breaker Reload Detection
    // -------------------------------------------------------------------------

    #[test]
    fn circuit_breaker_added_warns() {
        let old = config_with_circuit_breaker(None);
        let new = config_with_circuit_breaker(Some(5));
        let warnings = capture_warnings(|| detect_subrequest_circuit_breaker_change(&old, &new));
        assert_eq!(warnings.len(), 1, "adding breaker should produce one warning");
        assert!(
            warnings[0].contains("subrequest_circuit_breaker"),
            "warning should mention circuit breaker: {:?}",
            warnings[0]
        );
    }

    #[test]
    fn circuit_breaker_removed_warns() {
        let old = config_with_circuit_breaker(Some(5));
        let new = config_with_circuit_breaker(None);
        let warnings = capture_warnings(|| detect_subrequest_circuit_breaker_change(&old, &new));
        assert_eq!(warnings.len(), 1, "removing breaker should produce one warning");
    }

    #[test]
    fn circuit_breaker_threshold_changed_warns() {
        let old = config_with_circuit_breaker(Some(3));
        let new = config_with_circuit_breaker(Some(5));
        let warnings = capture_warnings(|| detect_subrequest_circuit_breaker_change(&old, &new));
        assert_eq!(warnings.len(), 1, "changed threshold should produce one warning");
    }

    #[test]
    fn circuit_breaker_unchanged_no_warning() {
        let config = config_with_circuit_breaker(Some(5));
        let warnings = capture_warnings(|| detect_subrequest_circuit_breaker_change(&config, &config));
        assert!(warnings.is_empty(), "unchanged config should produce no warnings");
    }

    #[test]
    fn circuit_breaker_both_none_no_warning() {
        let config = config_with_circuit_breaker(None);
        let warnings = capture_warnings(|| detect_subrequest_circuit_breaker_change(&config, &config));
        assert!(warnings.is_empty(), "both-none should produce no warnings");
    }

    #[test]
    fn logging_change_warns() {
        let old = config_with_circuit_breaker(None);
        let mut new = old.clone();
        new.runtime.logging.output = praxis_core::config::LogOutput::Stderr;
        let warnings = capture_warnings(|| detect_logging_change(&old, &new));
        assert_eq!(warnings.len(), 1, "logging change should warn once");
        assert!(
            warnings[0].contains("runtime.logging"),
            "warning should mention logging"
        );
    }

    #[test]
    fn metrics_labels_change_warns() {
        let old = config_with_circuit_breaker(None);
        let mut new = old.clone();
        new.metrics.labels = label_settings("cluster: false");
        let warnings = capture_warnings(|| detect_metrics_labels_change(&old, &new));
        assert_eq!(warnings.len(), 1, "a metrics.labels change should warn once");
        assert!(
            warnings[0].contains("metrics.labels"),
            "warning should mention metrics.labels"
        );
    }

    #[test]
    fn metrics_labels_reorder_does_not_warn() {
        let mut old = config_with_circuit_breaker(None);
        old.metrics.labels = label_settings("route: false\nendpoint: false");
        let mut new = old.clone();
        new.metrics.labels = label_settings("endpoint: false\nroute: false");
        let warnings = capture_warnings(|| detect_metrics_labels_change(&old, &new));
        assert!(
            warnings.is_empty(),
            "writing the same dimensions in another order must not warn"
        );
    }

    #[test]
    fn metrics_labels_redundant_setting_does_not_warn() {
        let old = config_with_circuit_breaker(None);
        let mut new = old.clone();
        new.metrics.labels = label_settings("route: true\nstatus_code: false");
        let warnings = capture_warnings(|| detect_metrics_labels_change(&old, &new));
        assert!(
            warnings.is_empty(),
            "spelling out the defaults emits the same labels, so it must not warn"
        );
    }

    #[test]
    fn metrics_labels_opt_in_change_warns() {
        let old = config_with_circuit_breaker(None);
        let mut new = old.clone();
        new.metrics.labels = label_settings("status_code: true");
        let warnings = capture_warnings(|| detect_metrics_labels_change(&old, &new));
        assert_eq!(
            warnings.len(),
            1,
            "turning on an off-by-default dimension changes the series key, so it must warn"
        );
        assert!(
            warnings[0].contains("metrics.labels"),
            "warning should mention metrics.labels"
        );
    }

    #[test]
    fn metrics_labels_opt_in_removal_warns() {
        let mut old = config_with_circuit_breaker(None);
        old.metrics.labels = label_settings("status_code: true");
        let mut new = old.clone();
        new.metrics.labels = label_settings("{}");
        let warnings = capture_warnings(|| detect_metrics_labels_change(&old, &new));
        assert_eq!(warnings.len(), 1, "dropping an opt-in dimension must warn too");
    }

    #[test]
    fn metrics_labels_unchanged_does_not_warn() {
        let mut old = config_with_circuit_breaker(None);
        old.metrics.labels = label_settings("route: false\nstatus_code: true");
        let new = old.clone();
        let warnings = capture_warnings(|| detect_metrics_labels_change(&old, &new));
        assert!(warnings.is_empty(), "an identical label selection must stay quiet");
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    struct AlwaysFailsToSerialize;

    impl serde::Serialize for AlwaysFailsToSerialize {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("intentional serialization failure"))
        }
    }

    fn config_with_subrequest_max(max: Option<usize>) -> Config {
        let runtime = max.map_or_else(String::new, |n| format!("runtime:\n  subrequest_max_connections: {n}"));
        Config::from_yaml(&format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:8080\"\n    \
             filter_chains: [main]\n{runtime}\nfilter_chains:\n  - name: main\n    \
             filters:\n      - filter: static_response\n        status: 200\n"
        ))
        .unwrap()
    }

    fn capture_warnings<F: FnOnce()>(run: F) -> Vec<String> {
        let messages = Arc::new(Mutex::new(Vec::<String>::new()));
        let capture = WarningCapture(Arc::clone(&messages));
        let subscriber = tracing_subscriber::registry().with(capture);
        tracing::subscriber::with_default(subscriber, run);
        std::mem::take(&mut *messages.lock().unwrap())
    }

    struct WarningCapture(Arc<Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarningCapture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
            if *event.metadata().level() == tracing::Level::WARN {
                let mut visitor = MessageVisitor(String::new());
                event.record(&mut visitor);
                self.0.lock().unwrap().push(visitor.0);
            }
        }
    }

    struct MessageVisitor(String);

    impl tracing::field::Visit for MessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }

    fn config_with_tls_cert(cert: &str) -> Config {
        Config::from_yaml(&format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:8443\"\n    \
             filter_chains: [main]\n    tls:\n      certificates:\n        - cert_path: \"{cert}\"\n          \
             key_path: \"certs/key.pem\"\nfilter_chains:\n  - name: main\n    \
             filters:\n      - filter: static_response\n        status: 200\n"
        ))
        .unwrap()
    }

    fn config_with_listener_line(line: &str) -> Config {
        Config::from_yaml(&format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:8080\"\n{line}    \
             filter_chains: [main]\nfilter_chains:\n  - name: main\n    \
             filters:\n      - filter: static_response\n        status: 200\n"
        ))
        .unwrap()
    }

    fn config_with_runtime(runtime: &str) -> Config {
        Config::from_yaml(&format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:8080\"\n    \
             filter_chains: [main]\n{runtime}filter_chains:\n  - name: main\n    \
             filters:\n      - filter: static_response\n        status: 200\n"
        ))
        .unwrap()
    }

    fn config_with_circuit_breaker(failures: Option<u32>) -> Config {
        let cb = failures.map_or_else(String::new, |n| {
            format!(
                "runtime:\n  subrequest_circuit_breaker:\n    \
                 consecutive_failures: {n}\n    recovery_window_secs: 30\n"
            )
        });
        Config::from_yaml(&format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:8080\"\n    \
             filter_chains: [main]\n{cb}filter_chains:\n  - name: main\n    \
             filters:\n      - filter: static_response\n        status: 200\n"
        ))
        .unwrap()
    }
}
