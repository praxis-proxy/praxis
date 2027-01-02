// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Background service registry configuration (`services:` section).
//!
//! Declares the instances the service registry provisions at startup, the
//! operating policy applied to each instance, and the structural bounds
//! validated before the server starts. A config without a `services:`
//! section deserializes to [`ServicesConfig::default`] with no instances.

use std::{collections::BTreeMap, time::Duration};

use serde::{Deserialize, de::DeserializeOwned};

use super::validate::validate_name_chars;
use crate::errors::ProxyError;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Maximum allowed `services.runtime_threads`, matching the runtime ceiling.
const MAX_RUNTIME_THREADS: usize = 1_024;

// -----------------------------------------------------------------------------
// ReadinessImpact
// -----------------------------------------------------------------------------

/// Whether an unready service gates the proxy's `/ready` status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessImpact {
    /// An unready service makes the replica report unready (default).
    #[default]
    Gate,
    /// An unready service is reported but does not gate readiness.
    Advisory,
}

// -----------------------------------------------------------------------------
// ServicePolicy
// -----------------------------------------------------------------------------

/// Fail-closed operating policy for one service instance.
///
/// Effective values come from the service factory's defaults, the top-level
/// `services:` section, and the instance's `policy:` block, layered by
/// [`ServicesConfig::resolve_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServicePolicy {
    /// Whether an unready service gates the proxy's readiness.
    pub readiness: ReadinessImpact,

    /// Budget for the initial service start.
    #[serde(with = "duration_serde")]
    pub startup_deadline: Duration,

    /// Budget for stopping a service instance during shutdown or reload.
    #[serde(with = "duration_serde")]
    pub stop_deadline: Duration,

    /// Grace period after the last stop progress report before a stop is
    /// considered stalled.
    #[serde(with = "duration_serde")]
    pub stop_progress_grace: Duration,

    /// Maximum age of a health sample before it is treated as stale.
    #[serde(with = "duration_serde")]
    pub health_max_age: Duration,

    /// Maximum concurrently live instances of one service across a reload
    /// (old plus new generation).
    pub max_overlapping_instances: usize,

    /// Maximum instances kept alive with outstanding leases after
    /// retirement.
    pub max_abandoned_instances: usize,
}

impl Default for ServicePolicy {
    fn default() -> Self {
        Self {
            readiness: ReadinessImpact::Gate,
            startup_deadline: Duration::from_secs(30),
            stop_deadline: Duration::from_secs(10),
            stop_progress_grace: Duration::from_secs(5),
            health_max_age: Duration::from_secs(30),
            max_overlapping_instances: 2,
            max_abandoned_instances: 1,
        }
    }
}

// -----------------------------------------------------------------------------
// ServicePolicyOverrides
// -----------------------------------------------------------------------------

/// Per-instance `policy:` overrides layered over the top-level defaults.
///
/// Every field is optional: `None` inherits the top-level `services:`
/// value (or the factory default for `readiness`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServicePolicyOverrides {
    /// Override for [`ServicePolicy::readiness`].
    pub readiness: Option<ReadinessImpact>,

    /// Override for [`ServicePolicy::startup_deadline`].
    #[serde(with = "option_duration_serde")]
    pub startup_deadline: Option<Duration>,

    /// Override for [`ServicePolicy::stop_deadline`].
    #[serde(with = "option_duration_serde")]
    pub stop_deadline: Option<Duration>,

    /// Override for [`ServicePolicy::stop_progress_grace`].
    #[serde(with = "option_duration_serde")]
    pub stop_progress_grace: Option<Duration>,

    /// Override for [`ServicePolicy::health_max_age`].
    #[serde(with = "option_duration_serde")]
    pub health_max_age: Option<Duration>,

    /// Override for [`ServicePolicy::max_overlapping_instances`].
    pub max_overlapping_instances: Option<usize>,

    /// Override for [`ServicePolicy::max_abandoned_instances`].
    pub max_abandoned_instances: Option<usize>,
}

// -----------------------------------------------------------------------------
// Duration Serde
// -----------------------------------------------------------------------------

/// Parse one duration scalar into a [`Duration`].
///
/// Accepts `"<N>ms"`, `"<N>s"`, `"<N>m"`, `"<N>h"`, or a bare whole number
/// of seconds. Minute and hour forms go through `checked_mul` so large
/// values fail closed instead of overflowing.
fn parse_duration(value: &str) -> Result<Duration, String> {
    if let Some(digits) = value.strip_suffix("ms") {
        return digits
            .parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|_parse_err| invalid_duration(value));
    }
    if let Some(digits) = value.strip_suffix('s') {
        return digits
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|_parse_err| invalid_duration(value));
    }
    if let Some(digits) = value.strip_suffix('m') {
        let minutes = digits.parse::<u64>().map_err(|_parse_err| invalid_duration(value))?;
        let secs = minutes.checked_mul(60).ok_or_else(|| overflowing_duration(value))?;
        return Ok(Duration::from_secs(secs));
    }
    if let Some(digits) = value.strip_suffix('h') {
        let hours = digits.parse::<u64>().map_err(|_parse_err| invalid_duration(value))?;
        let secs = hours.checked_mul(3_600).ok_or_else(|| overflowing_duration(value))?;
        return Ok(Duration::from_secs(secs));
    }
    value
        .parse::<u64>()
        .map(Duration::from_secs)
        .map_err(|_parse_err| invalid_duration(value))
}

/// Error for a duration string that does not match the accepted grammar.
fn invalid_duration(value: &str) -> String {
    format!(
        "invalid duration '{value}': expected \"<N>ms\", \"<N>s\", \"<N>m\", \"<N>h\", \
         or a whole number of seconds"
    )
}

/// Error for a minute or hour duration whose second count overflows `u64`.
fn overflowing_duration(value: &str) -> String {
    format!("invalid duration '{value}': value overflows 64-bit seconds")
}

/// Serde support for [`Duration`] fields.
///
/// Deserializes from a duration string (`"<N>ms"`, `"<N>s"`, `"<N>m"`,
/// `"<N>h"`) or a whole number of seconds, and serializes back to
/// `"<N>s"` (or `"<N>ms"` when the value is not a whole number of
/// seconds, at millisecond precision).
mod duration_serde {
    use std::{fmt, time::Duration};

    use serde::{
        Deserializer, Serializer,
        de::{Error, Visitor},
        ser::Error as _,
    };

    use super::parse_duration;

    /// Deserialize a [`Duration`] scalar.
    ///
    /// # Errors
    ///
    /// Returns the deserializer's error when the value does not match the
    /// accepted duration grammar.
    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DurationVisitor)
    }

    /// Serialize a [`Duration`] as `"<N>s"` or `"<N>ms"`.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error when the duration exceeds 64-bit
    /// milliseconds.
    pub(super) fn serialize<S>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if duration.subsec_nanos() == 0 {
            let secs = duration.as_secs();
            serializer.serialize_str(&format!("{secs}s"))
        } else {
            let millis = u64::try_from(duration.as_millis())
                .map_err(|_overflow| S::Error::custom("duration exceeds 64-bit milliseconds"))?;
            serializer.serialize_str(&format!("{millis}ms"))
        }
    }

    /// Serde visitor for duration scalars, reused by
    /// [`super::option_duration_serde`] for present optional values.
    pub(super) struct DurationVisitor;

    impl Visitor<'_> for DurationVisitor {
        type Value = Duration;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a duration string (\"30s\", \"500ms\", \"5m\", \"1h\") or a whole number of seconds")
        }

        fn visit_str<E: Error>(self, v: &str) -> Result<Self::Value, E> {
            parse_duration(v).map_err(E::custom)
        }

        fn visit_u64<E: Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(Duration::from_secs(v))
        }
    }
}

/// Serde support for `Option<Duration>` policy-override fields.
///
/// `null` (or an absent key) deserializes to `None`; any other value goes
/// through the same duration grammar as [`duration_serde`].
mod option_duration_serde {
    use std::{fmt, time::Duration};

    use serde::{
        Deserializer, Serializer,
        de::{Error, Visitor},
    };

    use super::duration_serde::DurationVisitor;

    /// Deserialize an optional [`Duration`] scalar.
    ///
    /// # Errors
    ///
    /// Returns the deserializer's error when a present value does not match
    /// the accepted duration grammar.
    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Duration>, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_option(OptionDurationVisitor)
    }

    /// Serialize an optional [`Duration`] as `None` or the duration string.
    ///
    /// # Errors
    ///
    /// Returns the serializer's error when a present duration exceeds
    /// 64-bit milliseconds.
    #[expect(
        clippy::ref_option,
        reason = "serde's `SerializeWith` passes the field as `&Option<Duration>`"
    )]
    pub(super) fn serialize<S>(duration: &Option<Duration>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match duration {
            None => serializer.serialize_none(),
            Some(duration) => serializer.serialize_some(&DurationString(duration)),
        }
    }

    /// Serde visitor for optional duration scalars.
    struct OptionDurationVisitor;

    impl<'de> Visitor<'de> for OptionDurationVisitor {
        type Value = Option<Duration>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a duration string or null")
        }

        fn visit_none<E: Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_any(DurationVisitor).map(Some)
        }
    }

    /// Wrapper serializing a borrowed duration in string form.
    struct DurationString<'duration>(&'duration Duration);

    impl serde::Serialize for DurationString<'_> {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            super::duration_serde::serialize(self.0, serializer)
        }
    }
}

// -----------------------------------------------------------------------------
// ServiceInstanceConfig
// -----------------------------------------------------------------------------

/// Remove an optional typed field from a YAML mapping.
///
/// Mirrors the `FilterEntry` helper of the same name: a `null` value is
/// treated as absent.
fn take_optional<T: DeserializeOwned>(map: &mut serde_yaml::Mapping, key: &str) -> Result<Option<T>, String> {
    let Some(value) = map.remove(serde_yaml::Value::from(key)) else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    serde_yaml::from_value(value).map(Some).map_err(|err| err.to_string())
}

/// Check whether per-instance policy overrides are entirely unset.
fn policy_is_default(policy: &ServicePolicyOverrides) -> bool {
    *policy == ServicePolicyOverrides::default()
}

/// One configured service instance under `services.instances`.
///
/// `type` names the service factory and `policy` carries per-instance
/// overrides; every other key is factory-owned configuration preserved
/// verbatim in [`Self::config`], mirroring `FilterEntry`'s catch-all.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ServiceInstanceConfig {
    /// Service factory type name (e.g. `"pg_pool"`).
    #[serde(rename = "type")]
    pub service_type: String,

    /// Per-instance policy overrides layered over the top-level defaults.
    #[serde(skip_serializing_if = "policy_is_default")]
    pub policy: ServicePolicyOverrides,

    /// Remaining factory-owned YAML mapping (everything except `type` and
    /// `policy`).
    #[serde(flatten)]
    pub config: serde_yaml::Value,
}

impl<'de> Deserialize<'de> for ServiceInstanceConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;

        let mut map = serde_yaml::Value::deserialize(deserializer)?
            .as_mapping()
            .ok_or_else(|| D::Error::custom("service instance must be a mapping"))?
            .clone();

        let service_type = match map.remove(serde_yaml::Value::from("type")) {
            None => return Err(D::Error::missing_field("type")),
            Some(value) => value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| D::Error::custom("type must be a string naming the service type"))?,
        };

        let policy = take_optional(&mut map, "policy")
            .map_err(D::Error::custom)?
            .unwrap_or_default();

        Ok(Self {
            service_type,
            policy,
            config: serde_yaml::Value::Mapping(map),
        })
    }
}

// -----------------------------------------------------------------------------
// ServicesConfig
// -----------------------------------------------------------------------------

/// Top-level `services:` configuration section.
///
/// ```
/// use std::time::Duration;
///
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
/// services:
///   instances:
///     pg_pool:main:
///       type: pg_pool
///       policy:
///         startup_deadline: 60s
///       host: db.internal
/// "#,
/// )
/// .unwrap();
/// assert!(!config.services.is_empty());
/// assert_eq!(config.services.startup_deadline, Duration::from_secs(30));
/// let instance = config.services.instances.get("pg_pool:main").unwrap();
/// assert_eq!(instance.service_type, "pg_pool");
/// ```
#[derive(Clone, Debug, PartialEq, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServicesConfig {
    /// Worker threads for the shared service runtime.
    pub runtime_threads: usize,

    /// Default budget for service startup.
    #[serde(with = "duration_serde")]
    pub startup_deadline: Duration,

    /// Default budget for stopping a service during shutdown or reload.
    #[serde(with = "duration_serde")]
    pub stop_deadline: Duration,

    /// Default grace period after the last stop progress report.
    #[serde(with = "duration_serde")]
    pub stop_progress_grace: Duration,

    /// Default maximum age of a health sample before it is stale.
    #[serde(with = "duration_serde")]
    pub health_max_age: Duration,

    /// Default maximum concurrently live instances across a reload.
    pub max_overlapping_instances: usize,

    /// Default maximum instances kept alive with outstanding leases.
    pub max_abandoned_instances: usize,

    /// Named service instances to provision.
    #[serde(default)]
    pub instances: BTreeMap<String, ServiceInstanceConfig>,
}

impl Default for ServicesConfig {
    fn default() -> Self {
        Self {
            runtime_threads: 2,
            startup_deadline: Duration::from_secs(30),
            stop_deadline: Duration::from_secs(10),
            stop_progress_grace: Duration::from_secs(5),
            health_max_age: Duration::from_secs(30),
            max_overlapping_instances: 2,
            max_abandoned_instances: 1,
            instances: BTreeMap::new(),
        }
    }
}

/// Prefer `top_val` when it differs from [`ServicePolicy::default`], otherwise
/// fall back to `factory_val`.
fn layer_top<T: Copy + PartialEq>(top_val: T, default_val: T, factory_val: T) -> T {
    if top_val == default_val { factory_val } else { top_val }
}

impl ServicesConfig {
    /// Check whether any service instances are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    /// Resolve the effective [`ServicePolicy`] for one instance.
    ///
    /// Layers, from lowest to highest precedence: the factory's
    /// `factory_defaults`, any top-level `services:` value that differs from
    /// [`ServicePolicy::default`] (top-level `services:` carries no
    /// `readiness` setting, so readiness keeps the factory default), and
    /// any `Some(..)` field in the instance's `policy:` block.
    #[must_use]
    pub fn resolve_policy(&self, instance: &ServiceInstanceConfig, factory_defaults: ServicePolicy) -> ServicePolicy {
        let base = self.top_level_policy(factory_defaults);
        let ovr = &instance.policy;
        ServicePolicy {
            readiness: ovr.readiness.unwrap_or(base.readiness),
            startup_deadline: ovr.startup_deadline.unwrap_or(base.startup_deadline),
            stop_deadline: ovr.stop_deadline.unwrap_or(base.stop_deadline),
            stop_progress_grace: ovr.stop_progress_grace.unwrap_or(base.stop_progress_grace),
            health_max_age: ovr.health_max_age.unwrap_or(base.health_max_age),
            max_overlapping_instances: ovr.max_overlapping_instances.unwrap_or(base.max_overlapping_instances),
            max_abandoned_instances: ovr.max_abandoned_instances.unwrap_or(base.max_abandoned_instances),
        }
    }

    /// Layer top-level `services:` settings (when customized from
    /// [`ServicePolicy::default`]) over `factory`.
    fn top_level_policy(&self, factory: ServicePolicy) -> ServicePolicy {
        let def = ServicePolicy::default();
        ServicePolicy {
            readiness: factory.readiness,
            startup_deadline: layer_top(self.startup_deadline, def.startup_deadline, factory.startup_deadline),
            stop_deadline: layer_top(self.stop_deadline, def.stop_deadline, factory.stop_deadline),
            stop_progress_grace: layer_top(
                self.stop_progress_grace,
                def.stop_progress_grace,
                factory.stop_progress_grace,
            ),
            health_max_age: layer_top(self.health_max_age, def.health_max_age, factory.health_max_age),
            max_overlapping_instances: layer_top(
                self.max_overlapping_instances,
                def.max_overlapping_instances,
                factory.max_overlapping_instances,
            ),
            max_abandoned_instances: layer_top(
                self.max_abandoned_instances,
                def.max_abandoned_instances,
                factory.max_abandoned_instances,
            ),
        }
    }

    /// Validate the section's structural bounds.
    ///
    /// # Errors
    ///
    /// Returns a message naming the offending field when any thread count,
    /// deadline, instance bound, name, or identifier is invalid.
    pub fn validate(&self) -> Result<(), String> {
        if self.runtime_threads == 0 || self.runtime_threads > MAX_RUNTIME_THREADS {
            return Err(format!(
                "services.runtime_threads must be >= 1 and <= {MAX_RUNTIME_THREADS}, got {}",
                self.runtime_threads
            ));
        }
        validate_deadlines(
            "services",
            [
                ("startup_deadline", Some(self.startup_deadline)),
                ("stop_deadline", Some(self.stop_deadline)),
                ("stop_progress_grace", Some(self.stop_progress_grace)),
                ("health_max_age", Some(self.health_max_age)),
            ],
        )?;
        validate_counts(
            "services",
            [
                ("max_overlapping_instances", Some(self.max_overlapping_instances)),
                ("max_abandoned_instances", Some(self.max_abandoned_instances)),
            ],
        )?;
        for (name, instance) in &self.instances {
            validate_instance(name, instance)?;
        }
        Ok(())
    }
}

/// Validate one instance entry: its name, its type, and its policy bounds.
fn validate_instance(name: &str, instance: &ServiceInstanceConfig) -> Result<(), String> {
    validate_instance_name(name)?;
    validate_service_type(name, &instance.service_type)?;
    let context = format!("services.instances['{name}'].policy");
    validate_deadlines(
        &context,
        [
            ("startup_deadline", instance.policy.startup_deadline),
            ("stop_deadline", instance.policy.stop_deadline),
            ("stop_progress_grace", instance.policy.stop_progress_grace),
            ("health_max_age", instance.policy.health_max_age),
        ],
    )?;
    validate_counts(
        &context,
        [
            ("max_overlapping_instances", instance.policy.max_overlapping_instances),
            ("max_abandoned_instances", instance.policy.max_abandoned_instances),
        ],
    )
}

/// Reject zero-valued deadlines, skipping absent (`None`) overrides.
fn validate_deadlines(context: &str, deadlines: [(&str, Option<Duration>); 4]) -> Result<(), String> {
    for (field, deadline) in deadlines
        .into_iter()
        .filter_map(|(field, value)| value.map(|deadline| (field, deadline)))
    {
        if deadline == Duration::ZERO {
            return Err(format!("{context}.{field} must be > 0"));
        }
    }
    Ok(())
}

/// Reject zero-valued counts, skipping absent (`None`) overrides.
fn validate_counts(context: &str, counts: [(&str, Option<usize>); 2]) -> Result<(), String> {
    for (field, count) in counts
        .into_iter()
        .filter_map(|(field, value)| value.map(|count| (field, count)))
    {
        if count == 0 {
            return Err(format!("{context}.{field} must be >= 1"));
        }
    }
    Ok(())
}

/// Validate a service instance name.
///
/// Names must be non-empty ASCII `[a-zA-Z0-9_:-]` and must not start or
/// end with `:`, so `pg_pool:main` parses as one identifier.
fn validate_instance_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("service instance name must not be empty".to_owned());
    }
    if name.starts_with(':') || name.ends_with(':') {
        return Err(format!("service instance name '{name}' must not start or end with ':'"));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b':'))
    {
        return Err(format!(
            "service instance name '{name}' must contain only ASCII alphanumeric, '_', '-', or ':'"
        ));
    }
    Ok(())
}

/// Validate a service type through the shared name-character rule.
fn validate_service_type(instance: &str, service_type: &str) -> Result<(), String> {
    match validate_name_chars(service_type, "service type") {
        Ok(()) => Ok(()),
        Err(ProxyError::Config(message)) => Err(format!("service instance '{instance}': {message}")),
    }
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
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{ReadinessImpact, ServiceInstanceConfig, ServicePolicy, ServicePolicyOverrides, ServicesConfig};
    use crate::config::Config;

    /// Minimal valid proxy config without a `services:` section.
    const BASE_YAML: &str = r#"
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
    fn omitted_services_section_is_empty_default() {
        let config = Config::from_yaml(BASE_YAML).unwrap();
        assert!(
            config.services.is_empty(),
            "a config without services: has no instances"
        );
        assert_eq!(
            config.services,
            ServicesConfig::default(),
            "omitted services: section deserializes to the documented defaults"
        );
        assert_eq!(config.services.runtime_threads, 2, "runtime_threads defaults to 2");
        assert_eq!(
            config.services.startup_deadline,
            Duration::from_secs(30),
            "startup_deadline defaults to 30s"
        );
        assert_eq!(
            config.services.stop_deadline,
            Duration::from_secs(10),
            "stop_deadline defaults to 10s"
        );
        assert_eq!(
            config.services.stop_progress_grace,
            Duration::from_secs(5),
            "stop_progress_grace defaults to 5s"
        );
        assert_eq!(
            config.services.health_max_age,
            Duration::from_secs(30),
            "health_max_age defaults to 30s"
        );
        assert_eq!(
            config.services.max_overlapping_instances, 2,
            "max_overlapping_instances defaults to 2"
        );
        assert_eq!(
            config.services.max_abandoned_instances, 1,
            "max_abandoned_instances defaults to 1"
        );
    }

    #[test]
    fn services_yaml_strips_type_and_policy_preserving_factory_mapping() {
        let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
services:
  runtime_threads: 2
  startup_deadline: 30s
  stop_deadline: 10s
  stop_progress_grace: 5s
  health_max_age: 30s
  max_overlapping_instances: 2
  max_abandoned_instances: 1
  instances:
    pg_pool:main:
      type: pg_pool
      policy:
        readiness: gate
        startup_deadline: 60s
        stop_deadline: 60s
      max_connections: 50
      credentials:
        password:
          env_var: PG_PASSWORD
      host: db.internal
      port: 5432
      database: praxis
    audit_sink:main:
      type: audit_sink
      policy:
        readiness: advisory
      pool: pg_pool:main
      batch_size: 128
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
        let config = Config::from_yaml(yaml).unwrap();

        let pg = config.services.instances.get("pg_pool:main").unwrap();
        assert_eq!(pg.service_type, "pg_pool", "type lands in service_type");
        assert_eq!(
            pg.policy.readiness,
            Some(ReadinessImpact::Gate),
            "explicit gate readiness parses"
        );
        assert_eq!(
            pg.policy.startup_deadline,
            Some(Duration::from_secs(60)),
            "policy startup_deadline override parses"
        );
        assert_eq!(
            pg.policy.stop_deadline,
            Some(Duration::from_secs(60)),
            "policy stop_deadline override parses"
        );
        assert!(pg.config.get("type").is_none(), "type is stripped from factory config");
        assert!(
            pg.config.get("policy").is_none(),
            "policy is stripped from factory config"
        );
        assert_eq!(
            pg.config.get("host").and_then(serde_yaml::Value::as_str),
            Some("db.internal"),
            "host stays in factory config"
        );
        assert_eq!(
            pg.config.get("port").and_then(serde_yaml::Value::as_u64),
            Some(5432),
            "port stays in factory config"
        );
        assert_eq!(
            pg.config.get("max_connections").and_then(serde_yaml::Value::as_u64),
            Some(50),
            "max_connections stays in factory config"
        );
        assert_eq!(
            pg.config.get("database").and_then(serde_yaml::Value::as_str),
            Some("praxis"),
            "database stays in factory config"
        );
        assert!(
            pg.config.get("credentials").is_some_and(serde_yaml::Value::is_mapping),
            "credentials mapping stays in factory config"
        );

        let audit = config.services.instances.get("audit_sink:main").unwrap();
        assert_eq!(audit.service_type, "audit_sink", "audit_sink type parses");
        assert_eq!(
            audit.policy.readiness,
            Some(ReadinessImpact::Advisory),
            "advisory readiness parses"
        );
        assert_eq!(
            audit.config.get("pool").and_then(serde_yaml::Value::as_str),
            Some("pg_pool:main"),
            "pool reference stays in factory config"
        );
        assert_eq!(
            audit.config.get("batch_size").and_then(serde_yaml::Value::as_u64),
            Some(128),
            "batch_size stays in factory config"
        );
    }

    #[test]
    fn resolve_policy_layers_instance_over_top_level_and_factory_defaults() {
        let services = ServicesConfig {
            startup_deadline: Duration::from_secs(45),
            stop_deadline: Duration::from_secs(15),
            stop_progress_grace: Duration::from_secs(6),
            health_max_age: Duration::from_secs(20),
            max_overlapping_instances: 3,
            max_abandoned_instances: 2,
            ..ServicesConfig::default()
        };
        let factory_defaults = ServicePolicy {
            readiness: ReadinessImpact::Advisory,
            startup_deadline: Duration::from_secs(5),
            stop_deadline: Duration::from_secs(5),
            stop_progress_grace: Duration::from_secs(9),
            health_max_age: Duration::from_secs(11),
            max_overlapping_instances: 7,
            max_abandoned_instances: 8,
        };
        let instance = ServiceInstanceConfig {
            service_type: "pg_pool".to_owned(),
            policy: ServicePolicyOverrides {
                readiness: Some(ReadinessImpact::Gate),
                stop_deadline: Some(Duration::from_secs(77)),
                ..ServicePolicyOverrides::default()
            },
            config: serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
        };

        let resolved = services.resolve_policy(&instance, factory_defaults);
        assert_eq!(resolved.readiness, ReadinessImpact::Gate, "instance readiness wins");
        assert_eq!(
            resolved.startup_deadline,
            Duration::from_secs(45),
            "top-level startup_deadline beats the factory default"
        );
        assert_eq!(
            resolved.stop_deadline,
            Duration::from_secs(77),
            "instance stop_deadline beats the top-level value"
        );
        assert_eq!(
            resolved.stop_progress_grace,
            Duration::from_secs(6),
            "top-level stop_progress_grace beats the factory default"
        );
        assert_eq!(
            resolved.health_max_age,
            Duration::from_secs(20),
            "top-level health_max_age beats the factory default"
        );
        assert_eq!(
            resolved.max_overlapping_instances, 3,
            "top-level max_overlapping_instances beats the factory default"
        );
        assert_eq!(
            resolved.max_abandoned_instances, 2,
            "top-level max_abandoned_instances beats the factory default"
        );

        let bare = ServiceInstanceConfig {
            service_type: "pg_pool".to_owned(),
            policy: ServicePolicyOverrides::default(),
            config: serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
        };
        let resolved_bare = services.resolve_policy(&bare, factory_defaults);
        assert_eq!(
            resolved_bare.readiness,
            ReadinessImpact::Advisory,
            "readiness falls back to the factory default when neither layer overrides"
        );

        let omitted_top = Config::from_yaml(&format!(
            "{BASE_YAML}services:\n  instances:\n    pg_pool:main:\n      type: pg_pool\n"
        ))
        .unwrap();
        let omitted_inst = omitted_top.services.instances.get("pg_pool:main").unwrap();
        assert_eq!(
            omitted_top.services.resolve_policy(omitted_inst, factory_defaults),
            factory_defaults,
            "omitted top-level policy fields fall back to factory_defaults"
        );
    }

    #[test]
    fn rejects_invalid_names_zero_deadlines_and_zero_bounds() {
        let cases = [
            (
                "  runtime_threads: 0",
                "services.runtime_threads must be >= 1 and <= 1024",
            ),
            (
                "  runtime_threads: 1025",
                "services.runtime_threads must be >= 1 and <= 1024",
            ),
            ("  startup_deadline: 0s", "services.startup_deadline must be > 0"),
            ("  stop_deadline: 0s", "services.stop_deadline must be > 0"),
            ("  stop_progress_grace: 0s", "services.stop_progress_grace must be > 0"),
            ("  health_max_age: 0s", "services.health_max_age must be > 0"),
            ("  startup_deadline: 0", "services.startup_deadline must be > 0"),
            ("  startup_deadline: 30x", "invalid duration '30x'"),
            (
                "  startup_deadline: 18446744073709551615m",
                "invalid duration '18446744073709551615m'",
            ),
            (
                "  max_overlapping_instances: 0",
                "services.max_overlapping_instances must be >= 1",
            ),
            (
                "  max_abandoned_instances: 0",
                "services.max_abandoned_instances must be >= 1",
            ),
            ("  bogus_key: 1", "bogus_key"),
            (
                "  instances:\n    \"bad name\":\n      type: pg_pool",
                "must contain only ASCII alphanumeric",
            ),
            (
                "  instances:\n    \":leading\":\n      type: pg_pool",
                "must not start or end with ':'",
            ),
            (
                "  instances:\n    \"trailing:\":\n      type: pg_pool",
                "must not start or end with ':'",
            ),
            ("  instances:\n    \"\":\n      type: pg_pool", "must not be empty"),
            ("  instances:\n    pg_pool:main:\n      type: \"\"", "must not be empty"),
            (
                "  instances:\n    pg_pool:main:\n      type: \"pg pool!\"",
                "service type name 'pg pool!'",
            ),
            (
                "  instances:\n    pg_pool:main:\n      host: db",
                "missing field `type`",
            ),
            (
                "  instances:\n    pg_pool:main:\n      type: pg_pool\n      policy:\n        startup_deadline: 0s",
                "policy.startup_deadline must be > 0",
            ),
            (
                "  instances:\n    pg_pool:main:\n      type: pg_pool\n      policy:\n        stop_deadline: 0s",
                "policy.stop_deadline must be > 0",
            ),
            (
                "  instances:\n    pg_pool:main:\n      type: pg_pool\n      policy:\n        stop_progress_grace: 0s",
                "policy.stop_progress_grace must be > 0",
            ),
            (
                "  instances:\n    pg_pool:main:\n      type: pg_pool\n      policy:\n        health_max_age: 0s",
                "policy.health_max_age must be > 0",
            ),
            (
                "  instances:\n    pg_pool:main:\n      type: pg_pool\n      policy:\n        max_overlapping_instances: 0",
                "policy.max_overlapping_instances must be >= 1",
            ),
            (
                "  instances:\n    pg_pool:main:\n      type: pg_pool\n      policy:\n        max_abandoned_instances: 0",
                "policy.max_abandoned_instances must be >= 1",
            ),
            (
                "  instances:\n    pg_pool:main:\n      type: pg_pool\n      policy:\n        bogus: 1",
                "bogus",
            ),
        ];
        for (services_yaml, expected) in cases {
            let yaml = format!("{BASE_YAML}services:\n{services_yaml}\n");
            let err = Config::from_yaml(&yaml).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "expected '{expected}' in error for services:\n{services_yaml}\ngot: {err}"
            );
        }
    }

    #[test]
    fn filter_entry_with_domain_service_key_is_unaffected() {
        let chain_yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: aws_sigv4_sign
        service: bedrock
        region: us-east-1
      - filter: static_response
        status: 200
"#;
        let services_sections = [
            String::new(),
            "services:\n  instances:\n    pg_pool:main:\n      type: pg_pool\n".to_owned(),
        ];
        for services_yaml in services_sections {
            let yaml = format!("{chain_yaml}{services_yaml}");
            let config = Config::from_yaml(&yaml).unwrap();
            let entry = &config.filter_chains[0].filters[0];
            assert_eq!(
                entry.filter_type, "aws_sigv4_sign",
                "aws_sigv4_sign filter parses (services: `{services_yaml}`)"
            );
            assert_eq!(
                entry.config.get("service").and_then(serde_yaml::Value::as_str),
                Some("bedrock"),
                "the filter's domain `service` key must stay in filter config (services: `{services_yaml}`)"
            );
        }
    }

    proptest! {
        #[test]
        fn proptest_services_config_yaml_roundtrip(services in services_config_strategy()) {
            let services_yaml = serde_yaml::to_string(&services).unwrap();
            let indented: String = services_yaml
                .lines()
                .map(|line| format!("  {line}\n"))
                .collect();
            let yaml = format!("{BASE_YAML}services:\n{indented}");
            let config = Config::from_yaml(&yaml).unwrap();
            let failure_context =
                format!("serialized services section must round-trip through Config::from_yaml:\n{services_yaml}");
            prop_assert_eq!(
                config.services,
                services,
                "{}",
                failure_context
            );
        }
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Durations in whole milliseconds (always > 0 so validation passes).
    fn millis_strategy() -> impl Strategy<Value = Duration> {
        (1_u64..=100_000_u64).prop_map(Duration::from_millis)
    }

    /// Both readiness impacts.
    fn readiness_strategy() -> impl Strategy<Value = ReadinessImpact> {
        prop_oneof![Just(ReadinessImpact::Gate), Just(ReadinessImpact::Advisory)]
    }

    /// Arbitrary per-instance policy overrides with valid bounds.
    fn overrides_strategy() -> impl Strategy<Value = ServicePolicyOverrides> {
        (
            proptest::option::of(readiness_strategy()),
            proptest::option::of(millis_strategy()),
            proptest::option::of(millis_strategy()),
            proptest::option::of(millis_strategy()),
            proptest::option::of(millis_strategy()),
            proptest::option::of(1_usize..=1_000_usize),
            proptest::option::of(1_usize..=1_000_usize),
        )
            .prop_map(
                |(
                    readiness,
                    startup_deadline,
                    stop_deadline,
                    stop_progress_grace,
                    health_max_age,
                    max_overlapping_instances,
                    max_abandoned_instances,
                )| {
                    ServicePolicyOverrides {
                        readiness,
                        startup_deadline,
                        stop_deadline,
                        stop_progress_grace,
                        health_max_age,
                        max_overlapping_instances,
                        max_abandoned_instances,
                    }
                },
            )
    }

    /// Identifier segments drawn from characters valid in instance names.
    fn name_segment_strategy() -> impl Strategy<Value = String> {
        prop::collection::vec(prop::sample::select(vec!['a', 'b', '1', '_', '-']), 1..=8)
            .prop_map(|chars| chars.into_iter().collect())
    }

    /// Instance names shaped like `pg_pool:main`: one or two segments
    /// joined by `:`, never starting or ending with `:`.
    fn instance_name_strategy() -> impl Strategy<Value = String> {
        (name_segment_strategy(), proptest::option::of(name_segment_strategy())).prop_map(|(head, tail)| match tail {
            Some(tail) => format!("{head}:{tail}"),
            None => head,
        })
    }

    /// Arbitrary service instances with a small factory config mapping.
    fn instance_strategy() -> impl Strategy<Value = ServiceInstanceConfig> {
        (
            prop::sample::select(vec!["pg_pool", "audit_sink", "kv_store", "cache"]),
            overrides_strategy(),
            proptest::option::of(name_segment_strategy()),
            0_u64..=65_535_u64,
        )
            .prop_map(|(service_type, policy, host, port)| {
                let mut mapping = serde_yaml::Mapping::new();
                if let Some(host) = host {
                    mapping.insert(serde_yaml::Value::from("host"), serde_yaml::Value::from(host));
                }
                mapping.insert(serde_yaml::Value::from("port"), serde_yaml::Value::from(port));
                ServiceInstanceConfig {
                    service_type: service_type.to_owned(),
                    policy,
                    config: serde_yaml::Value::Mapping(mapping),
                }
            })
    }

    /// Arbitrary valid `ServicesConfig` values.
    fn services_config_strategy() -> impl Strategy<Value = ServicesConfig> {
        (
            1_usize..=1_024_usize,
            millis_strategy(),
            millis_strategy(),
            millis_strategy(),
            millis_strategy(),
            1_usize..=1_000_usize,
            1_usize..=1_000_usize,
            prop::collection::btree_map(instance_name_strategy(), instance_strategy(), 0..=4),
        )
            .prop_map(
                |(
                    runtime_threads,
                    startup_deadline,
                    stop_deadline,
                    stop_progress_grace,
                    health_max_age,
                    max_overlapping_instances,
                    max_abandoned_instances,
                    instances,
                )| {
                    ServicesConfig {
                        runtime_threads,
                        startup_deadline,
                        stop_deadline,
                        stop_progress_grace,
                        health_max_age,
                        max_overlapping_instances,
                        max_abandoned_instances,
                        instances,
                    }
                },
            )
    }
}
