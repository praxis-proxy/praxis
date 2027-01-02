// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Declarative configuration for shared, long-lived services.

use std::{collections::BTreeMap, fmt, time::Duration};

use serde::{Deserialize, Serialize};

use crate::errors::ProxyError;

/// Default dedicated service-runtime worker count.
const DEFAULT_RUNTIME_THREADS: usize = 2;
/// Default service construction deadline.
const DEFAULT_STARTUP_DEADLINE: ServiceDuration = ServiceDuration::from_secs(30);
/// Default service retirement deadline.
const DEFAULT_STOP_DEADLINE: ServiceDuration = ServiceDuration::from_secs(10);
/// Default extra window for a progressing stop.
const DEFAULT_STOP_PROGRESS_GRACE: ServiceDuration = ServiceDuration::from_secs(5);
/// Default maximum heartbeat age.
const DEFAULT_HEALTH_MAX_AGE: ServiceDuration = ServiceDuration::from_secs(30);
/// Default maximum live plus draining instance count.
const DEFAULT_MAX_OVERLAPPING_INSTANCES: usize = 2;
/// Default maximum abandoned instance count.
const DEFAULT_MAX_ABANDONED_INSTANCES: usize = 1;
/// Upper bound for dedicated service-runtime workers.
const MAX_RUNTIME_THREADS: usize = 1_024;
/// Upper bound for every service lifecycle duration.
const MAX_DEADLINE: Duration = Duration::from_secs(3_600);
/// Upper bound for overlap and abandonment counters.
const MAX_INSTANCE_LIMIT: usize = 1_024;
/// Upper bound for declarations in one proxy process.
const MAX_SERVICE_INSTANCES: usize = 1_024;

/// A positive, whole-second service duration rendered as a YAML string.
///
/// The accepted suffixes are `s`, `m`, and `h`. This intentionally keeps the
/// operator-facing format small and unambiguous while covering every service
/// lifecycle bound.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ServiceDuration(Duration);

impl ServiceDuration {
    /// Construct a duration from seconds.
    #[must_use]
    pub const fn from_secs(seconds: u64) -> Self {
        Self(Duration::from_secs(seconds))
    }

    /// Return the standard-library duration.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }
}

impl fmt::Display for ServiceDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}s", self.0.as_secs())
    }
}

impl TryFrom<String> for ServiceDuration {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let (digits, multiplier) = if let Some(value) = raw.strip_suffix('s') {
            (value, 1)
        } else if let Some(value) = raw.strip_suffix('m') {
            (value, 60)
        } else if let Some(value) = raw.strip_suffix('h') {
            (value, 3_600)
        } else {
            return Err(format!("duration {raw:?} must end in 's', 'm', or 'h'"));
        };
        let value = digits
            .parse::<u64>()
            .map_err(|_parse_error| format!("duration {raw:?} must contain a whole number"))?;
        let seconds = value
            .checked_mul(multiplier)
            .ok_or_else(|| format!("duration {raw:?} is too large"))?;
        Ok(Self::from_secs(seconds))
    }
}

impl From<ServiceDuration> for String {
    fn from(duration: ServiceDuration) -> Self {
        duration.to_string()
    }
}

impl<'de> Deserialize<'de> for ServiceDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for ServiceDuration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

/// Whether a degraded service participates in the readiness gate.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessImpact {
    /// Degraded or stale health makes the proxy unready.
    Gate,
    /// Health remains observable but does not gate traffic.
    #[default]
    Advisory,
}

/// Per-instance lifecycle policy overrides.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServicePolicyConfig {
    /// Override whether health gates readiness.
    pub readiness: Option<ReadinessImpact>,
    /// Override the construction deadline.
    pub startup_deadline: Option<ServiceDuration>,
    /// Override the retirement deadline.
    pub stop_deadline: Option<ServiceDuration>,
    /// Override the extension window for a progressing stop.
    pub stop_progress_grace: Option<ServiceDuration>,
    /// Override the maximum heartbeat age.
    pub health_max_age: Option<ServiceDuration>,
    /// Override the maximum live plus draining instances.
    pub max_overlapping_instances: Option<usize>,
    /// Override the maximum abandoned instances.
    pub max_abandoned_instances: Option<usize>,
}

/// One named service declaration.
///
/// `config` contains only factory-owned fields. Core consumes `type` and
/// `policy` before a registered factory deserializes this mapping into its
/// strongly typed configuration.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ServiceInstanceConfig {
    /// Registered service factory name.
    #[serde(rename = "type")]
    pub service_type: String,
    /// Core-owned lifecycle policy overrides.
    #[serde(default)]
    pub policy: ServicePolicyConfig,
    /// Factory-owned typed configuration.
    #[serde(flatten)]
    pub config: BTreeMap<String, serde_yaml::Value>,
}

/// Top-level `services:` configuration.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServicesConfig {
    /// Worker threads when a dedicated service runtime is required.
    pub runtime_threads: usize,
    /// Default construction deadline.
    pub startup_deadline: ServiceDuration,
    /// Default retirement deadline.
    pub stop_deadline: ServiceDuration,
    /// Default extension window for a progressing stop.
    pub stop_progress_grace: ServiceDuration,
    /// Default maximum heartbeat age.
    pub health_max_age: ServiceDuration,
    /// Default maximum live plus draining instances per service.
    pub max_overlapping_instances: usize,
    /// Default maximum abandoned instances per service.
    pub max_abandoned_instances: usize,
    /// Named service declarations, iterated deterministically.
    pub instances: BTreeMap<String, ServiceInstanceConfig>,
}

impl Default for ServicesConfig {
    fn default() -> Self {
        Self {
            runtime_threads: DEFAULT_RUNTIME_THREADS,
            startup_deadline: DEFAULT_STARTUP_DEADLINE,
            stop_deadline: DEFAULT_STOP_DEADLINE,
            stop_progress_grace: DEFAULT_STOP_PROGRESS_GRACE,
            health_max_age: DEFAULT_HEALTH_MAX_AGE,
            max_overlapping_instances: DEFAULT_MAX_OVERLAPPING_INSTANCES,
            max_abandoned_instances: DEFAULT_MAX_ABANDONED_INSTANCES,
            instances: BTreeMap::new(),
        }
    }
}

impl ServicesConfig {
    /// Return whether all service settings have their inert defaults.
    pub(crate) fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Validate core-owned service names and lifecycle bounds.
    ///
    /// Factory names, typed configs, and the dependency graph are validated by
    /// `praxis-filter`, where the embedding composition's factories exist.
    pub(crate) fn validate(&self) -> Result<(), ProxyError> {
        validate_bound("services.runtime_threads", self.runtime_threads, 1, MAX_RUNTIME_THREADS)?;
        validate_duration("services.startup_deadline", self.startup_deadline)?;
        validate_duration("services.stop_deadline", self.stop_deadline)?;
        validate_duration("services.stop_progress_grace", self.stop_progress_grace)?;
        validate_duration("services.health_max_age", self.health_max_age)?;
        if self.stop_progress_grace > self.stop_deadline {
            return Err(ProxyError::Config(format!(
                "services.stop_progress_grace ({}) must not exceed stop_deadline ({})",
                self.stop_progress_grace, self.stop_deadline
            )));
        }
        validate_bound(
            "services.max_overlapping_instances",
            self.max_overlapping_instances,
            1,
            MAX_INSTANCE_LIMIT,
        )?;
        validate_bound(
            "services.max_abandoned_instances",
            self.max_abandoned_instances,
            0,
            MAX_INSTANCE_LIMIT,
        )?;
        validate_bound("services.instances", self.instances.len(), 0, MAX_SERVICE_INSTANCES)?;

        for (name, instance) in &self.instances {
            validate_service_name(name)?;
            validate_factory_name(&instance.service_type, name)?;
            validate_policy(name, &instance.policy, self)?;
        }
        Ok(())
    }
}

/// Validate one positive lifecycle duration against the global ceiling.
fn validate_duration(field: &str, duration: ServiceDuration) -> Result<(), ProxyError> {
    if duration.get().is_zero() || duration.get() > MAX_DEADLINE {
        return Err(ProxyError::Config(format!(
            "{field} must be between 1s and 1h, got {duration}"
        )));
    }
    Ok(())
}

/// Validate one inclusive integer bound with a path-aware diagnostic.
fn validate_bound(field: &str, value: usize, min: usize, max: usize) -> Result<(), ProxyError> {
    if !(min..=max).contains(&value) {
        return Err(ProxyError::Config(format!(
            "{field} must be in {min}..={max}, got {value}"
        )));
    }
    Ok(())
}

/// Validate a colon-separated service instance name.
fn validate_service_name(name: &str) -> Result<(), ProxyError> {
    let valid_segment = |segment: &str| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    };
    if !name.split(':').all(valid_segment) {
        return Err(ProxyError::Config(format!(
            "service name {name:?} must contain non-empty ':'-separated segments using only ASCII alphanumeric, '_', or '-'"
        )));
    }
    Ok(())
}

/// Validate a service factory identifier.
fn validate_factory_name(factory: &str, instance: &str) -> Result<(), ProxyError> {
    if factory.is_empty()
        || !factory
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(ProxyError::Config(format!(
            "service {instance:?}: type must use only ASCII alphanumeric, '_', or '-'"
        )));
    }
    Ok(())
}

/// Validate per-instance overrides after applying top-level defaults.
#[expect(
    clippy::too_many_lines,
    reason = "validates the complete lifecycle policy in one pass"
)]
fn validate_policy(name: &str, policy: &ServicePolicyConfig, defaults: &ServicesConfig) -> Result<(), ProxyError> {
    for (field, value) in [
        ("startup_deadline", policy.startup_deadline),
        ("stop_deadline", policy.stop_deadline),
        ("stop_progress_grace", policy.stop_progress_grace),
        ("health_max_age", policy.health_max_age),
    ] {
        if let Some(duration) = value {
            validate_duration(&format!("services.instances.{name}.policy.{field}"), duration)?;
        }
    }
    validate_bound(
        &format!("services.instances.{name}.policy.max_overlapping_instances"),
        policy
            .max_overlapping_instances
            .unwrap_or(defaults.max_overlapping_instances),
        1,
        MAX_INSTANCE_LIMIT,
    )?;
    validate_bound(
        &format!("services.instances.{name}.policy.max_abandoned_instances"),
        policy
            .max_abandoned_instances
            .unwrap_or(defaults.max_abandoned_instances),
        0,
        MAX_INSTANCE_LIMIT,
    )?;
    let stop_deadline = policy.stop_deadline.unwrap_or(defaults.stop_deadline);
    let grace = policy.stop_progress_grace.unwrap_or(defaults.stop_progress_grace);
    if grace > stop_deadline {
        return Err(ProxyError::Config(format!(
            "services.instances.{name}.policy.stop_progress_grace ({grace}) must not exceed stop_deadline ({stop_deadline})"
        )));
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::assertions_on_result_states,
    clippy::indexing_slicing,
    clippy::needless_raw_strings,
    clippy::needless_raw_string_hashes,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "tests use direct assertions, indexing, raw strings, and unwrap for brevity"
)]
mod tests {
    use super::*;
    use crate::config::Config;

    const PROXY_YAML: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;

    #[test]
    fn parses_proposal_shape_without_losing_factory_config() {
        let services: ServicesConfig = serde_yaml::from_str(
            r#"
runtime_threads: 4
startup_deadline: 30s
instances:
  pg_pool:main:
    type: pg_pool
    policy:
      readiness: gate
      stop_deadline: 1m
    host: db.internal
    port: 5432
"#,
        )
        .unwrap();

        services.validate().unwrap();
        let instance = &services.instances["pg_pool:main"];
        assert_eq!(instance.service_type, "pg_pool");
        assert_eq!(instance.policy.readiness, Some(ReadinessImpact::Gate));
        assert_eq!(instance.config["host"], serde_yaml::Value::String("db.internal".into()));
        assert_eq!(instance.config["port"], serde_yaml::Value::Number(5432.into()));
    }

    #[test]
    fn durations_round_trip_and_reject_ambiguous_values() {
        let seconds = ServiceDuration::try_from("15s".to_owned()).unwrap();
        assert_eq!(seconds.get(), Duration::from_secs(15));
        assert_eq!(String::from(seconds), "15s");
        assert_eq!(serde_yaml::to_string(&seconds).unwrap().trim(), "15s");
        assert_eq!(
            ServiceDuration::try_from("2m".to_owned()).unwrap().get(),
            Duration::from_secs(120)
        );
        assert_eq!(
            ServiceDuration::try_from("1h".to_owned()).unwrap().get(),
            Duration::from_secs(3_600)
        );

        for invalid in ["15", "xs", "18446744073709551615h"] {
            assert!(
                ServiceDuration::try_from(invalid.to_owned()).is_err(),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn validates_every_global_and_instance_bound() {
        let invalid_cases = [
            ("runtime_threads: 0\n", "runtime_threads"),
            ("runtime_threads: 1025\n", "runtime_threads"),
            ("startup_deadline: 0s\n", "startup_deadline"),
            ("health_max_age: 3601s\n", "health_max_age"),
            ("stop_deadline: 10s\nstop_progress_grace: 11s\n", "stop_progress_grace"),
            ("max_overlapping_instances: 0\n", "max_overlapping_instances"),
            ("max_abandoned_instances: 1025\n", "max_abandoned_instances"),
            ("instances:\n  pool/main:\n    type: pool\n", "service name"),
            ("instances:\n  pool:\n    type: ''\n", "type must use"),
            ("instances:\n  pool:\n    type: pool.main\n", "type must use"),
            (
                "instances:\n  pool:\n    type: pool\n    policy:\n      startup_deadline: 0s\n",
                "startup_deadline",
            ),
            (
                "instances:\n  pool:\n    type: pool\n    policy:\n      max_abandoned_instances: 1025\n",
                "max_abandoned_instances",
            ),
            (
                "instances:\n  pool:\n    type: pool\n    policy:\n      stop_deadline: 5s\n      stop_progress_grace: 6s\n",
                "stop_progress_grace",
            ),
        ];
        for (yaml, expected) in invalid_cases {
            let services: ServicesConfig = serde_yaml::from_str(yaml).unwrap();
            let error = services.validate().unwrap_err().to_string();
            assert!(error.contains(expected), "expected {expected:?} in {error:?}");
        }

        let mut too_many = ServicesConfig::default();
        for index in 0..=MAX_SERVICE_INSTANCES {
            too_many.instances.insert(
                format!("service-{index}"),
                ServiceInstanceConfig {
                    service_type: "test".to_owned(),
                    policy: ServicePolicyConfig::default(),
                    config: BTreeMap::new(),
                },
            );
        }
        assert!(
            too_many
                .validate()
                .unwrap_err()
                .to_string()
                .contains("services.instances")
        );

        let boundary: ServicesConfig = serde_yaml::from_str(
            "runtime_threads: 1024\nstartup_deadline: 1s\nstop_deadline: 1h\nstop_progress_grace: 1h\nhealth_max_age: 1h\nmax_overlapping_instances: 1024\nmax_abandoned_instances: 1024\n",
        )
        .unwrap();
        boundary.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_names_and_policy_bounds() {
        let invalid_name: ServicesConfig =
            serde_yaml::from_str("instances:\n  'pool::main':\n    type: pool\n").unwrap();
        assert!(
            invalid_name
                .validate()
                .unwrap_err()
                .to_string()
                .contains("service name")
        );

        let invalid_overlap: ServicesConfig = serde_yaml::from_str(
            "instances:\n  pool:\n    type: pool\n    policy:\n      max_overlapping_instances: 0\n",
        )
        .unwrap();
        assert!(
            invalid_overlap
                .validate()
                .unwrap_err()
                .to_string()
                .contains("max_overlapping_instances")
        );

        let inherited_grace: ServicesConfig = serde_yaml::from_str(
            "stop_progress_grace: 20s\ninstances:\n  pool:\n    type: pool\n    policy:\n      stop_deadline: 10s\n",
        )
        .unwrap();
        assert!(
            inherited_grace
                .validate()
                .unwrap_err()
                .to_string()
                .contains("stop_progress_grace")
        );
    }

    #[test]
    fn rejects_ambiguous_or_unbounded_durations() {
        assert!(serde_yaml::from_str::<ServicesConfig>("startup_deadline: 30\n").is_err());

        let too_large: ServicesConfig = serde_yaml::from_str("startup_deadline: 2h\n").unwrap();
        assert!(
            too_large
                .validate()
                .unwrap_err()
                .to_string()
                .contains("between 1s and 1h")
        );
    }

    #[test]
    fn default_services_are_absent_from_effective_yaml() {
        let config = Config::from_yaml(PROXY_YAML).unwrap();
        let serialized = serde_yaml::to_string(&config).unwrap();
        assert!(!serialized.contains("\nservices:"));
    }

    #[test]
    fn declarations_fail_closed_until_activation_is_wired() {
        let error = Config::from_yaml(&format!(
            "{PROXY_YAML}\nservices:\n  instances:\n    pool:\n      type: pool\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("composition-aware service activation"));
    }
}
