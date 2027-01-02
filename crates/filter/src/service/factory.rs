// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Typed service factories and their type-erased registry view.
//!
//! External code implements the strongly-typed [`ServiceFactory`] trait; the
//! registry works with it through the crate-internal `ErasedFactory`
//! object-safe view. One [`ServiceFactoryRegistry`] holds every registered
//! factory keyed by its `type:` name, and
//! [`ValidatedServices`](super::registry_validate::ValidatedServices) parses
//! and validates a `services:` section through it side-effect-free: each
//! `F::Config` is deserialized exactly once, dependency edges are recorded
//! through [`ServiceDeps`], and startup migrations are constructed offline
//! but never run.

use std::{
    any::{Any, TypeId, type_name},
    collections::{BTreeMap, BTreeSet},
    marker::PhantomData,
    path::PathBuf,
    sync::Arc,
};

use parking_lot::Mutex;
use praxis_core::config::ServicePolicy;
use serde::{Serialize, de::DeserializeOwned};

use super::{
    cleanup::{CleanupScope, ServiceCtx},
    handle::{BoxFuture, Service, ServiceHandle},
    health::{HealthFreshness, HealthSnapshot, ServiceHealth, ServiceReason},
    lease::LeaseTracker,
    stop::{StopContext, StopError},
};

/// Maximum number of directed dependency edges on any path through the
/// service dependency graph (`A -> B -> C -> D -> E` is depth `4`).
pub const MAX_SERVICE_DEPTH: usize = 4;

// -----------------------------------------------------------------------------
// ServiceDeps
// -----------------------------------------------------------------------------

/// Recorder for the dependency edges one factory declares in
/// [`ServiceFactory::validate_config`].
///
/// Only validation constructs one; factory authors receive `&mut ServiceDeps`
/// and record each edge with [`Self::require`]. Edges are verified against
/// the declared instances (existence and payload type) after validation of
/// every instance completes, so `require` cannot observe partial state.
#[derive(Default)]
pub struct ServiceDeps<'a> {
    /// Edges recorded so far: `(dependency name, expected TypeId, type name)`.
    edges: Vec<(String, TypeId, &'static str)>,
    /// Ties the recorder to the `validate_config` borrow (frozen contract).
    _marker: PhantomData<&'a mut ()>,
}

impl ServiceDeps<'_> {
    /// Record a dependency on the service named `name` carrying a `B` payload.
    ///
    /// The edge is checked against the declared instances after all of them
    /// validate: an unknown `name` or a payload `TypeId` mismatch fails
    /// validation with [`ServiceError::UnknownService`] or
    /// [`ServiceError::TypeMismatch`].
    ///
    /// # Errors
    ///
    /// Currently always `Ok`; the fallible signature is frozen so
    /// declaration-time checks can be added without a breaking change.
    #[expect(clippy::unnecessary_wraps, reason = "frozen contract: `require` stays fallible")]
    pub fn require<B: Send + Sync + 'static>(&mut self, name: &str) -> Result<(), ServiceError> {
        self.edges.push((name.to_owned(), TypeId::of::<B>(), type_name::<B>()));
        Ok(())
    }

    /// The recorded edges as a map: dependency name -> expected
    /// `(TypeId, type name)`.
    ///
    /// The first `require` for a name wins: a later `require` with a
    /// different type cannot paper over an earlier mismatch, so validation
    /// still fails against the declared instance.
    pub(crate) fn into_edges(self) -> BTreeMap<String, (TypeId, &'static str)> {
        let mut edges = BTreeMap::new();
        for (name, type_id, type_name) in self.edges {
            edges.entry(name).or_insert((type_id, type_name));
        }
        edges
    }
}

// -----------------------------------------------------------------------------
// NamespaceKey
// -----------------------------------------------------------------------------

/// The namespace a [`StartupMigration`] owns, validated offline.
///
/// Empty and whitespace-only keys are rejected at construction so a
/// misconfigured namespace fails validation, never at migration time.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NamespaceKey(String);

impl NamespaceKey {
    /// Create a namespace key, rejecting empty or whitespace-only values.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Config`] when `key` is empty or whitespace
    /// only.
    pub fn new(key: impl Into<String>) -> Result<Self, ServiceError> {
        let key = key.into();
        if key.trim().is_empty() {
            return Err(ServiceError::Config(
                "namespace key must not be empty or whitespace".to_owned(),
            ));
        }
        Ok(Self(key))
    }

    /// The key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// -----------------------------------------------------------------------------
// StartupMigration, ConfigChange, ServiceError
// -----------------------------------------------------------------------------

/// A side-effecting migration that runs once, before the owning service first
/// starts.
///
/// Validation constructs it offline to check the [`NamespaceKey`] but never
/// polls [`Self::run`]; only the service registry's provisioning path runs
/// the migration.
pub struct StartupMigration<'a> {
    /// The namespace this migration owns.
    pub namespace: NamespaceKey,
    /// The migration future; runs exactly once before first startup.
    pub run: BoxFuture<'a, Result<(), ServiceError>>,
}

/// How a config change affects a live service instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigChange {
    /// The new config is equivalent to the old one; nothing to do.
    Unchanged,
    /// The instance must be restarted to apply the change.
    Restart,
}

/// Errors from service configuration, validation, provisioning, and teardown.
///
/// Messages never carry secrets: a mispasted credential or DSN can only
/// surface as a fixed [`ServiceReason`], never as free-form text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ServiceError {
    /// A configuration or validation failure with an actionable message.
    #[error("service configuration error: {0}")]
    Config(String),
    /// No service instance or factory is registered under this name.
    #[error("unknown service '{name}'")]
    UnknownService {
        /// The name that could not be resolved.
        name: String,
    },
    /// A dependency edge's payload type does not match the target instance.
    #[error("service '{name}' type mismatch: expected '{expected}', found '{actual}'")]
    TypeMismatch {
        /// The dependency name whose type did not match.
        name: String,
        /// The expected payload type name.
        expected: &'static str,
        /// The actual payload type name.
        actual: &'static str,
    },
    /// A dependency was resolved that `validate_config` never declared.
    #[error("service dependency '{name}' was not declared in validate_config")]
    UndeclaredDependency {
        /// The undeclared dependency name.
        name: String,
    },
    /// The dependency graph contains a cycle; `path` is the full cycle.
    #[error("service dependency cycle detected: {}", path.join(" -> "))]
    DependencyCycle {
        /// The cycle path, first node repeated last (`a -> b -> a`).
        path: Vec<String>,
    },
    /// A dependency path exceeds [`MAX_SERVICE_DEPTH`] edges.
    #[error("service dependency depth {depth} exceeds maximum {max}")]
    DependencyDepthExceeded {
        /// The offending directed edge-path length.
        depth: usize,
        /// The maximum allowed depth ([`MAX_SERVICE_DEPTH`]).
        max: usize,
    },
    /// A service failed to start for a secret-free reason.
    #[error("service '{name}' startup failed ({reason:?})")]
    StartupFailed {
        /// The service that failed to start.
        name: String,
        /// The secret-free failure reason.
        reason: ServiceReason,
    },
    /// A service would exceed its overlapping-instance bound.
    #[error("service '{name}' reached max_overlapping_instances ({max})")]
    OverlapLimit {
        /// The service at its overlap limit.
        name: String,
        /// The configured maximum.
        max: usize,
    },
    /// Applying the change requires a process restart.
    #[error("process restart required: {reason}")]
    RestartRequired {
        /// Why a restart is required.
        reason: String,
    },
    /// The operation was cancelled by shutdown.
    #[error("service operation cancelled")]
    Cancelled,
}

// -----------------------------------------------------------------------------
// ServiceFactory
// -----------------------------------------------------------------------------

/// Builds and validates one kind of service instance.
///
/// Implementations are registered under a `type:` name in a
/// [`ServiceFactoryRegistry`]. Validation (`validate_config`) must be
/// side-effect-free: it runs at config-load time. [`Self::redact_config`] has
/// no default implementation on purpose — redaction is the fail-closed
/// guarantee that a service author cannot forget.
pub trait ServiceFactory: Send + Sync + 'static {
    /// The service payload type this factory builds.
    type Service: Send + Sync + 'static;

    /// The typed configuration section this factory owns.
    type Config: DeserializeOwned + Serialize + Send + Sync + 'static;

    /// The one-time migration to run before this service first starts.
    ///
    /// Validation calls this offline to check the [`NamespaceKey`]; the
    /// returned migration (including its `run` future) is dropped unpolled.
    /// Only the registry's provisioning path polls it.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Config`] when the migration's namespace is
    /// invalid.
    fn startup_migration<'a>(&'a self, _cfg: &'a Self::Config) -> Result<Option<StartupMigration<'a>>, ServiceError> {
        Ok(None)
    }

    /// Build the service instance.
    ///
    /// Called by the registry in leaf-first dependency order, with a
    /// [`ServiceCtx`] whose dependency table resolves the declared edges.
    fn create<'a>(
        &'a self,
        cfg: &'a Self::Config,
        ctx: &'a ServiceCtx,
    ) -> impl Future<Output = Result<Service<Self::Service>, ServiceError>> + Send + 'a;

    /// Validate the typed config and record dependency edges.
    ///
    /// Must be side-effect-free: no I/O, no task spawning, no mutation
    /// outside `deps`.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError`] when a bound is violated; edges recorded
    /// before the error are still checked against the declared instances.
    fn validate_config(&self, _cfg: &Self::Config, _deps: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
        Ok(())
    }

    /// Return a copy of the config with secrets removed.
    ///
    /// Required (no default): the registry serializes the redacted form for
    /// dumps and diffs, so forgetting to redact fails at compile time.
    fn redact_config(&self, cfg: &Self::Config) -> Self::Config;

    /// Files this config references, for reload watching.
    fn referenced_files(&self, _cfg: &Self::Config) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Factory-level policy defaults layered under the config's policy.
    fn policy_defaults(&self) -> ServicePolicy {
        ServicePolicy::default()
    }

    /// Classify an old -> new config change.
    fn classify_change(&self, old: &Self::Config, new: &Self::Config) -> ConfigChange;
}

// -----------------------------------------------------------------------------
// ErasedFactory
// -----------------------------------------------------------------------------

/// The typed config, parsed once and stored type-erased (crate-internal).
pub(crate) type ErasedConfig = Box<dyn Any + Send + Sync>;

/// Type-erased health probe sampled by service handles (crate-internal).
pub(crate) type HealthProbe = Arc<dyn Fn() -> HealthSnapshot + Send + Sync>;

/// Type-erased stop hook carried from `Service::on_stop` (crate-internal).
///
/// The closure captures the payload `Arc<T>`, so the registry's retirement
/// path runs the hook without knowing `T`.
pub(crate) type ErasedStopFn = Box<dyn FnOnce(StopContext) -> BoxFuture<'static, Result<(), StopError>> + Send + Sync>;

/// Activated dependency instances by name, for a `create` call's resolution
/// table (crate-internal; the registry builds one per instance).
pub(crate) type DependencyInstances = BTreeMap<String, Arc<ErasedService>>;

/// Object-safe view of a registered [`ServiceFactory`] (crate-internal).
///
/// Every method downcasts the stored [`ErasedConfig`] back to `F::Config`
/// instead of re-parsing raw YAML: the config is parsed exactly once, in
/// [`Self::parse_and_validate_erased`].
pub(crate) trait ErasedFactory: Send + Sync + 'static {
    /// Deserialize `F::Config` once, validate it, and construct the startup
    /// migration offline (its `run` future is dropped unpolled).
    fn parse_and_validate_erased(
        &self,
        raw: &serde_yaml::Value,
        deps: &mut ServiceDeps<'_>,
    ) -> Result<ErasedConfig, ServiceError>;

    /// The startup migration for an already-parsed config.
    fn startup_migration_erased<'a>(&'a self, cfg: &'a dyn Any) -> Result<Option<StartupMigration<'a>>, ServiceError>;

    /// Build the service for an already-parsed config.
    fn create_erased<'a>(
        &'a self,
        cfg: &'a dyn Any,
        ctx: &'a ServiceCtx,
    ) -> BoxFuture<'a, Result<ErasedService, ServiceError>>;

    /// Redact an already-parsed config and serialize it to YAML.
    fn redact_erased(&self, cfg: &dyn Any) -> Result<serde_yaml::Value, ServiceError>;

    /// Files referenced by an already-parsed config.
    fn referenced_files_erased(&self, cfg: &dyn Any) -> Vec<PathBuf>;

    /// The factory's policy defaults.
    fn policy_defaults_erased(&self) -> ServicePolicy;

    /// Classify an old -> new config change between parsed configs.
    fn classify_erased(&self, old: &dyn Any, new: &dyn Any) -> ConfigChange;

    /// `TypeId` of the factory's payload type.
    fn service_type_id(&self) -> TypeId;

    /// The payload type name for diagnostics.
    fn type_name(&self) -> &'static str;

    /// The registered `type:` name of this factory.
    fn factory_id(&self) -> &'static str;
}

/// A typed factory registered under its `factory_id`.
///
/// Carries the registered name so the erased view can report it; everything
/// else delegates to the typed [`ServiceFactory`].
struct RegisteredFactory<F: ServiceFactory> {
    /// The registered service type name (the `type:` value).
    factory_id: &'static str,
    /// The typed factory.
    factory: F,
}

/// Downcast an erased config to `F::Config`.
///
/// Unreachable in practice — configs are stored by the same factory — but
/// fails closed instead of guessing when the type does not match.
///
/// # Errors
///
/// Returns [`ServiceError::Config`] on a downcast failure.
fn typed_config<F: ServiceFactory>(cfg: &dyn Any) -> Result<&F::Config, ServiceError> {
    cfg.downcast_ref::<F::Config>()
        .ok_or_else(|| ServiceError::Config(format!("internal: config does not match factory {}", type_name::<F>())))
}

/// Wrap a YAML (de)serialization failure as a configuration error, redacting
/// rejected input values while preserving safe schema expectations after
/// `, expected `.
fn yaml_error(err: &serde_yaml::Error) -> ServiceError {
    const EXPECTED: &str = ", expected ";
    let raw = err.to_string();
    let forms = [
        ("unknown field ", "`[REDACTED]`"),
        ("unknown variant ", "`[REDACTED]`"),
        ("invalid type: ", "[REDACTED]"),
        ("invalid value: ", "[REDACTED]"),
    ];
    for (prefix, placeholder) in forms {
        let Some(rest) = raw.strip_prefix(prefix) else {
            continue;
        };
        let mut out = String::with_capacity(raw.len());
        out.push_str(prefix);
        out.push_str(placeholder);
        // An empty `deny_unknown_fields` struct reports no expected-field
        // list, and an enum with no deserializable variants reports no
        // expected-variant list, so any `, expected ` after those rejected
        // values is operator-controlled text, not safe schema metadata.
        if matches!(prefix, "invalid type: " | "invalid value: ")
            && let Some(idx) = rest.rfind(EXPECTED)
        {
            out.push_str(rest.get(idx..).unwrap_or_default());
        }
        return ServiceError::Config(out);
    }
    if raw.starts_with("missing field `") {
        return ServiceError::Config(raw);
    }
    ServiceError::Config("invalid service configuration".to_owned())
}

impl<F: ServiceFactory> ErasedFactory for RegisteredFactory<F> {
    fn parse_and_validate_erased(
        &self,
        raw: &serde_yaml::Value,
        deps: &mut ServiceDeps<'_>,
    ) -> Result<ErasedConfig, ServiceError> {
        let cfg: F::Config = serde_yaml::from_value(raw.clone()).map_err(|err| yaml_error(&err))?;
        self.factory.validate_config(&cfg, deps)?;
        // Offline namespace validation only: the migration (and its `run`
        // future) is dropped here unpolled; startup side effects belong to
        // the registry's provisioning path.
        drop(self.factory.startup_migration(&cfg)?);
        Ok(Box::new(cfg))
    }

    fn startup_migration_erased<'a>(&'a self, cfg: &'a dyn Any) -> Result<Option<StartupMigration<'a>>, ServiceError> {
        self.factory.startup_migration(typed_config::<F>(cfg)?)
    }

    fn create_erased<'a>(
        &'a self,
        cfg: &'a dyn Any,
        ctx: &'a ServiceCtx,
    ) -> BoxFuture<'a, Result<ErasedService, ServiceError>> {
        let typed = match typed_config::<F>(cfg) {
            Ok(typed) => typed,
            Err(err) => return Box::pin(async move { Err(err) }),
        };
        Box::pin(async move {
            let service = self.factory.create(typed, ctx).await?;
            Ok(service.erase(self.factory_id, ctx.cleanup().clone()))
        })
    }

    fn redact_erased(&self, cfg: &dyn Any) -> Result<serde_yaml::Value, ServiceError> {
        serde_yaml::to_value(self.factory.redact_config(typed_config::<F>(cfg)?)).map_err(|err| yaml_error(&err))
    }

    fn referenced_files_erased(&self, cfg: &dyn Any) -> Vec<PathBuf> {
        typed_config::<F>(cfg).map_or(Vec::new(), |cfg| self.factory.referenced_files(cfg))
    }

    fn policy_defaults_erased(&self) -> ServicePolicy {
        self.factory.policy_defaults()
    }

    fn classify_erased(&self, old: &dyn Any, new: &dyn Any) -> ConfigChange {
        let (Ok(old), Ok(new)) = (typed_config::<F>(old), typed_config::<F>(new)) else {
            // Unreachable (configs are stored by this factory); fail closed.
            return ConfigChange::Restart;
        };
        self.factory.classify_change(old, new)
    }

    fn service_type_id(&self) -> TypeId {
        TypeId::of::<F::Service>()
    }

    fn type_name(&self) -> &'static str {
        type_name::<F::Service>()
    }

    fn factory_id(&self) -> &'static str {
        self.factory_id
    }
}

// -----------------------------------------------------------------------------
// ServiceFactoryRegistry
// -----------------------------------------------------------------------------

/// Every registered service factory, keyed by its `type:` name.
#[derive(Default)]
pub struct ServiceFactoryRegistry {
    /// Factories by registered type name, sorted for deterministic lookup.
    factories: BTreeMap<&'static str, Box<dyn ErasedFactory>>,
}

impl ServiceFactoryRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register `factory` under `factory_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::Config`] when `factory_id` is empty or already
    /// registered.
    pub fn register<F: ServiceFactory>(&mut self, factory_id: &'static str, factory: F) -> Result<(), ServiceError> {
        if factory_id.trim().is_empty() {
            return Err(ServiceError::Config("service factory id must not be empty".to_owned()));
        }
        if self.factories.contains_key(factory_id) {
            return Err(ServiceError::Config(format!(
                "service factory '{factory_id}' is already registered"
            )));
        }
        self.factories
            .insert(factory_id, Box::new(RegisteredFactory { factory_id, factory }));
        Ok(())
    }

    /// The erased view of the factory registered under `factory_id`.
    pub(crate) fn get(&self, factory_id: &str) -> Option<&dyn ErasedFactory> {
        self.factories.get(factory_id).map(|factory| &**factory)
    }
}


// -----------------------------------------------------------------------------
// ErasedService
// -----------------------------------------------------------------------------

/// The live payload half of an erased service instance (crate-internal).
///
/// Dropping it drops the domain payload `Arc<T>` — and therefore any upstream
/// [`ServiceHandle`] leases `T` holds — immediately, without waiting for
/// `Arc<ErasedService>` metadata references to drop. The erased health probe
/// lives here too because it captures its own payload reference: it must die
/// with the payload, not with the metadata. The instance lease is
/// intentionally NOT held here: keeping it would pin `count >= 1` and
/// deadlock `LeaseTracker::wait_drained` at retirement — only minted handles
/// carry leases.
pub(crate) struct LivePayload {
    /// The erased domain payload `Arc<T>`.
    pub(crate) inner: Arc<dyn Any + Send + Sync>,
    /// Erased health probe minted handles sample.
    pub(crate) probe: HealthProbe,
    /// The type-erased stop hook, taken by the registry at retirement.
    pub(crate) stop: Option<ErasedStopFn>,
}

/// A type-erased activated service instance (crate-internal).
///
/// Built by [`Service::erase`](super::handle::Service::erase) at provisioning
/// time. Holds the live payload behind a mutex so retirement can drop it
/// eagerly via [`Self::clear_payload`]: the payload, its health probe, and
/// its stop hook go away without waiting for metadata references to drop.
/// The registry (`ServiceRegistry`, S2) provisions from this, attaches the
/// factory-owned config and declared dependencies via
/// [`Self::with_metadata`], and runs the taken stop hook at retirement.
pub(crate) struct ErasedService {
    /// The live payload; `None` once cleared at retirement.
    pub(crate) payload: Mutex<Option<LivePayload>>,
    /// The instance's cancellation and drain scope; teardown cancels it.
    pub(crate) cleanup: CleanupScope,
    /// Lease tracker minted handles acquire from.
    pub(crate) tracker: LeaseTracker,
    /// `TypeId` of the payload type, for reference type-checking.
    pub(crate) type_id: TypeId,
    /// Payload type name for diagnostics.
    pub(crate) type_name: &'static str,
    /// Factory that built the instance, for reload classification.
    pub(crate) factory_id: &'static str,
    /// The factory-owned typed config, attached by the registry after
    /// provisioning (via [`Self::with_metadata`]).
    pub(crate) factory_config: Option<ErasedConfig>,
    /// Names this instance declared as dependencies in `validate_config`.
    pub(crate) dependencies: BTreeSet<String>,
}

impl ErasedService {
    /// Mint a typed handle for dependency resolution.
    ///
    /// Acquires an additional lease so the instance cannot retire while the
    /// handle lives.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::TypeMismatch`] when `B` is not the payload
    /// type, and [`ServiceError::Cancelled`] when the payload has been
    /// cleared or the instance is retired and drained.
    pub(crate) fn handle<B: Send + Sync + 'static>(&self, name: &str) -> Result<ServiceHandle<B>, ServiceError> {
        let parts = self.payload.lock();
        let Some((inner, probe, lease)) = parts.as_ref().and_then(|payload| {
            self.tracker
                .try_acquire()
                .map(|lease| (Arc::clone(&payload.inner), Arc::clone(&payload.probe), lease))
        }) else {
            return Err(ServiceError::Cancelled);
        };
        drop(parts);
        let inner = inner.downcast::<B>().map_err(|_erased| ServiceError::TypeMismatch {
            name: name.to_owned(),
            expected: type_name::<B>(),
            actual: self.type_name,
        })?;
        Ok(ServiceHandle::from_parts(inner, probe, lease))
    }

    /// Drop the live payload immediately.
    ///
    /// Runs at retirement after the stop hook: the payload, its health
    /// probe, and any untaken stop hook drop now, without waiting for
    /// metadata references to drop.
    pub(crate) fn clear_payload(&self) {
        self.payload.lock().take();
    }

    /// Attach the factory-owned config and the declared dependency names
    /// (crate-internal).
    ///
    /// The registry calls this after provisioning so reload classification
    /// and reference checks can read the typed config without re-parsing.
    pub(crate) fn with_metadata(mut self, factory_config: ErasedConfig, dependencies: BTreeSet<String>) -> Self {
        self.factory_config = Some(factory_config);
        self.dependencies = dependencies;
        self
    }

    /// Take the type-erased stop hook, if one was registered
    /// (crate-internal).
    ///
    /// The registry's retirement path runs the returned hook inside the
    /// instance's stop budget; a second take returns `None`, and
    /// [`Self::clear_payload`] afterwards drops the payload without any
    /// stop state left behind.
    pub(crate) fn take_stop(&self) -> Option<ErasedStopFn> {
        self.payload.lock().as_mut().and_then(|payload| payload.stop.take())
    }

    /// The service's current health and how fresh that answer is.
    ///
    /// Fails closed to `Degraded(ShuttingDown)` once the payload has been
    /// cleared at retirement: a retired instance must never report healthy.
    #[must_use]
    pub(crate) fn snapshot(&self) -> HealthSnapshot {
        let probe = self.payload.lock().as_ref().map(|payload| Arc::clone(&payload.probe));
        match probe {
            Some(probe) => probe(),
            None => HealthSnapshot {
                state: ServiceHealth::Degraded(ServiceReason::ShuttingDown),
                freshness: HealthFreshness::StateDriven,
            },
        }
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
    clippy::manual_async_fn,
    clippy::panic,
    clippy::too_many_lines,
    reason = "tests use unwrap/expect/indexing/panic for brevity; `create` must keep the frozen RPITIT signature"
)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };

    use serde::{Deserialize, Serialize};
    use tokio::runtime::Handle;
    use tokio_util::sync::CancellationToken;

    use super::*;

    /// Config shared by the factory.rs test factories.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct TestConfig {
        /// A bound whose value classifies changes.
        size: usize,
        /// A secret that `redact_config` must strip.
        password: String,
    }

    #[test]
    fn namespace_key_rejects_empty_and_whitespace() {
        for key in ["", "   \t\n "] {
            let err = NamespaceKey::new(key).unwrap_err();
            assert!(
                matches!(err, ServiceError::Config(_)),
                "key '{key}' must be rejected as a Config error, got: {err:?}"
            );
        }
        let key = NamespaceKey::new("db.internal:5432/praxis").unwrap();
        assert_eq!(key.as_str(), "db.internal:5432/praxis", "a DSN-shaped key is accepted");
    }

    /// An empty config with no expected-field list for unknown-key errors.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    #[expect(
        clippy::empty_structs_with_brackets,
        reason = "the empty-brace shape is required to exercise serde's no-expected-field-list diagnostic"
    )]
    struct EmptyConfig {}

    /// An enum with no deserializable variants, so serde reports no
    /// expected-variant list for unknown-variant errors.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    enum EmptyEnum {}

    #[test]
    fn yaml_error_redacts_rejected_values_and_preserves_schema_metadata() {
        let unknown: serde_yaml::Error =
            serde_yaml::from_str::<TestConfig>("size: 1\npassword: p\nbogus: true").unwrap_err();
        let msg = yaml_error(&unknown).to_string();
        assert!(
            msg.contains("unknown field `[REDACTED]`") && !msg.contains("expected"),
            "unknown-field diagnostics drop the unsafe expected-field suffix, got: {msg}"
        );
        assert!(!msg.contains("bogus"), "the rejected key is redacted, got: {msg}");

        let empty: serde_yaml::Error =
            serde_yaml::from_str::<EmptyConfig>("\"x, expected hunter2\": true").unwrap_err();
        let msg = yaml_error(&empty).to_string();
        assert!(
            msg.contains("unknown field `[REDACTED]`") && !msg.contains("hunter2"),
            "an empty config has no expected-field list, so a delimiter in the key is not copied, got: {msg}"
        );

        let empty_backtick: serde_yaml::Error =
            serde_yaml::from_str::<EmptyConfig>("\"x`, expected `hunter2\": true").unwrap_err();
        let msg = yaml_error(&empty_backtick).to_string();
        assert!(
            msg.contains("unknown field `[REDACTED]`") && !msg.contains("hunter2"),
            "a backtick-bearing rejected key cannot smuggle a delimiter into the error, got: {msg}"
        );

        let empty_variant: serde_yaml::Error =
            serde_yaml::from_str::<EmptyEnum>("\"x, expected hunter2\"").unwrap_err();
        let msg = yaml_error(&empty_variant).to_string();
        assert!(
            msg.contains("unknown variant `[REDACTED]`") && !msg.contains("hunter2"),
            "an enum with no deserializable variants has no expected-variant list, got: {msg}"
        );

        let missing: serde_yaml::Error = serde_yaml::from_str::<TestConfig>("size: 1").unwrap_err();
        let msg = yaml_error(&missing).to_string();
        assert!(
            msg.contains("missing field `password`"),
            "missing-field diagnostics are safe schema metadata, got: {msg}"
        );

        let invalid_len: serde_yaml::Error = serde_yaml::from_str::<[u8; 2]>("[1, 2, 3]").unwrap_err();
        let msg = yaml_error(&invalid_len).to_string();
        assert!(
            msg.starts_with("service configuration error: invalid service configuration"),
            "unrecognized diagnostics keep only the generic message, got: {msg}"
        );
    }

    /// Factory whose startup migration is real but never polled here.
    struct MigratingFactory;

    /// Payload of `MigratingFactory`.
    struct MigratingPayload;

    impl ServiceFactory for MigratingFactory {
        type Config = TestConfig;
        type Service = MigratingPayload;

        fn startup_migration<'a>(&'a self, _cfg: &'a TestConfig) -> Result<Option<StartupMigration<'a>>, ServiceError> {
            Ok(Some(StartupMigration {
                namespace: NamespaceKey::new("migrating:ns")?,
                run: Box::pin(async { Ok(()) }),
            }))
        }

        fn create<'a>(
            &'a self,
            _cfg: &'a TestConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<MigratingPayload>, ServiceError>> + Send + 'a {
            async { Err(ServiceError::Cancelled) }
        }

        fn redact_config(&self, cfg: &TestConfig) -> TestConfig {
            TestConfig {
                password: "***".to_owned(),
                ..cfg.clone()
            }
        }

        fn classify_change(&self, old: &TestConfig, new: &TestConfig) -> ConfigChange {
            if old == new {
                ConfigChange::Unchanged
            } else {
                ConfigChange::Restart
            }
        }
    }

    #[test]
    fn erased_migration_and_classification_delegate_to_typed_factory() {
        let factory = RegisteredFactory {
            factory_id: "migrating",
            factory: MigratingFactory,
        };
        let raw = serde_yaml::from_str("size: 4\npassword: hunter2").unwrap();
        let mut deps = ServiceDeps::default();
        let cfg = factory.parse_and_validate_erased(&raw, &mut deps).unwrap();

        let migration = factory.startup_migration_erased(cfg.as_ref()).unwrap().unwrap();
        assert_eq!(
            migration.namespace.as_str(),
            "migrating:ns",
            "the namespace validates offline without polling run"
        );

        let changed: TestConfig = serde_yaml::from_str("size: 5\npassword: hunter2").unwrap();
        let changed = factory
            .parse_and_validate_erased(&serde_yaml::to_value(&changed).unwrap(), &mut deps)
            .unwrap();
        assert_eq!(
            factory.classify_erased(cfg.as_ref(), changed.as_ref()),
            ConfigChange::Restart,
            "a changed config classifies as a restart"
        );
        assert_eq!(
            factory.classify_erased(cfg.as_ref(), cfg.as_ref()),
            ConfigChange::Unchanged,
            "an identical config classifies as unchanged"
        );
        assert_eq!(
            factory.policy_defaults_erased(),
            ServicePolicy::default(),
            "policy defaults delegate"
        );
        assert_eq!(
            factory.type_name(),
            type_name::<MigratingPayload>(),
            "type name delegates"
        );
        assert_eq!(factory.factory_id(), "migrating", "the registered id is reported");
        let redacted = factory.redact_erased(cfg.as_ref()).unwrap();
        assert_eq!(
            redacted.get("password").and_then(serde_yaml::Value::as_str),
            Some("***"),
            "redact_erased delegates to redact_config"
        );
        assert!(
            factory.referenced_files_erased(cfg.as_ref()).is_empty(),
            "referenced_files_erased delegates to default empty vec"
        );
        assert_eq!(
            factory.classify_erased(&(), cfg.as_ref()),
            ConfigChange::Restart,
            "mismatched erased config type fails closed as Restart"
        );
        assert!(
            factory.startup_migration_erased(&()).is_err(),
            "mismatched erased config type fails startup_migration_erased"
        );
        assert!(
            factory.redact_erased(&()).is_err(),
            "mismatched erased config type fails redact_erased"
        );
        let mut reg = ServiceFactoryRegistry::new();
        assert!(
            reg.register("   ", MigratingFactory).is_err(),
            "empty factory id is rejected"
        );
    }

    /// Payload that records its own drop.
    struct TrackedPayload {
        /// Set when the payload drops.
        dropped: Arc<AtomicBool>,
    }

    impl Drop for TrackedPayload {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    /// Factory building one `TrackedPayload`.
    struct TrackedFactory {
        /// Flag the built payload sets on drop.
        dropped: Arc<AtomicBool>,
    }

    impl ServiceFactory for TrackedFactory {
        type Config = TestConfig;
        type Service = TrackedPayload;

        fn create<'a>(
            &'a self,
            _cfg: &'a TestConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<TrackedPayload>, ServiceError>> + Send + 'a {
            let dropped = Arc::clone(&self.dropped);
            async move {
                Ok(Service::new(Arc::new(TrackedPayload { dropped }))
                    .on_stop(|_payload, _ctx| Box::pin(async { Ok::<(), StopError>(()) })))
            }
        }

        fn redact_config(&self, cfg: &TestConfig) -> TestConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &TestConfig, _new: &TestConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn erased_service_clears_payload_immediately_at_retirement() {
        let dropped = Arc::new(AtomicBool::new(false));
        let factory = RegisteredFactory {
            factory_id: "tracked",
            factory: TrackedFactory {
                dropped: Arc::clone(&dropped),
            },
        };
        let raw = serde_yaml::from_str("size: 4\npassword: hunter2").unwrap();
        let mut deps = ServiceDeps::default();
        let cfg = factory.parse_and_validate_erased(&raw, &mut deps).unwrap();
        let ctx = ServiceCtx::new(Handle::current(), CleanupScope::new());

        let erased = factory.create_erased(cfg.as_ref(), &ctx).await.unwrap();
        assert_eq!(erased.factory_id, "tracked", "metadata survives erasure");
        assert_eq!(
            erased.type_id,
            TypeId::of::<TrackedPayload>(),
            "the payload TypeId is carried"
        );
        assert_eq!(
            erased.type_name,
            type_name::<TrackedPayload>(),
            "the payload type name is carried"
        );
        assert_eq!(
            erased.snapshot().state,
            ServiceHealth::Ready,
            "snapshot delegates to the erased health probe"
        );
        assert!(!dropped.load(Ordering::SeqCst), "the payload is live after creation");

        // The instance shares the creating context's cleanup scope.
        erased.cleanup.cancel();
        assert!(ctx.is_cancelled(), "the erased instance shares the ctx's cleanup scope");
        assert!(
            factory.create_erased(&(), &ctx).await.is_err(),
            "mismatched erased config type fails create_erased"
        );
        assert_eq!(
            factory.classify_erased(cfg.as_ref(), cfg.as_ref()),
            ConfigChange::Restart,
            "TrackedFactory classifies as Restart"
        );
        factory.redact_erased(cfg.as_ref()).unwrap();

        // The registry's post-provisioning step attaches config and deps.
        let metadata = factory.parse_and_validate_erased(&raw, &mut deps).unwrap();
        let erased = erased.with_metadata(metadata, BTreeSet::from(["dep".to_owned()]));
        let config = erased
            .factory_config
            .as_ref()
            .unwrap()
            .downcast_ref::<TestConfig>()
            .unwrap();
        assert_eq!(config.size, 4, "the factory config round-trips type-erased");
        assert!(
            erased.dependencies.contains("dep"),
            "declared dependencies are recorded"
        );

        // The stop hook survives erasure, runs once, and is taken exactly once.
        let stop = erased.take_stop().expect("the on_stop hook survives erasure");
        assert!(erased.take_stop().is_none(), "the hook is taken exactly once");
        stop(StopContext::new(
            Instant::now() + Duration::from_secs(5),
            ServicePolicy::default(),
            None,
            CancellationToken::new(),
        ))
        .await
        .unwrap();
        assert!(
            !dropped.load(Ordering::SeqCst),
            "running the stop hook alone does not drop the payload"
        );

        let handle = erased.handle::<TrackedPayload>("tracked").unwrap();
        assert!(!dropped.load(Ordering::SeqCst), "a leased payload stays live");
        drop(handle);

        erased.clear_payload();
        assert!(
            dropped.load(Ordering::SeqCst),
            "clear_payload drops the payload without waiting for metadata references"
        );
        assert_eq!(
            erased.snapshot().state,
            ServiceHealth::Degraded(ServiceReason::ShuttingDown),
            "a cleared payload fails closed to degraded health"
        );

        let Err(err) = erased.handle::<TrackedPayload>("tracked") else {
            panic!("a cleared instance must refuse new handles");
        };
        assert!(
            matches!(err, ServiceError::Cancelled),
            "a cleared instance refuses new handles, got: {err:?}"
        );
    }
}
