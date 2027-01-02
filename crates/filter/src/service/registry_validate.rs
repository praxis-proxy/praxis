// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Side-effect-free validation of a `services:` section into a checked
//! dependency DAG.
//!
//! [`ValidatedServices::validate`] parses every instance's typed config once
//! through its registered factory, verifies the declared [`ServiceDeps`]
//! edges (existence and payload type), rejects cycles with the full cycle
//! path and dependency chains deeper than [`MAX_SERVICE_DEPTH`], and
//! computes the deterministic leaf-first
//! [`ValidatedServices::topological_closure`] the registry provisions in.

use std::{
    any::TypeId,
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use praxis_core::config::{ServiceInstanceConfig, ServicePolicy, ServicesConfig};

use super::factory::{ErasedConfig, MAX_SERVICE_DEPTH, ServiceDeps, ServiceError, ServiceFactoryRegistry};

/// One validated service instance (crate-internal).
pub(crate) struct ValidatedEntry {
    /// Registered factory id (the `type:` value).
    pub(crate) factory_id: &'static str,
    /// `TypeId` of the factory's payload type.
    pub(crate) service_type_id: TypeId,
    /// Payload type name for diagnostics.
    pub(crate) type_name: &'static str,
    /// Effective policy layered from factory defaults, top level, instance.
    pub(crate) policy: ServicePolicy,
    /// The typed config parsed once by the factory.
    pub(crate) config: ErasedConfig,
    /// Declared dependency edges: name -> `(expected TypeId, type name)`.
    pub(crate) deps: BTreeMap<String, (TypeId, &'static str)>,
    /// Config-referenced files for reload watching.
    pub(crate) referenced_files: Vec<PathBuf>,
}

/// A fully validated `services:` section: parsed configs plus a checked
/// dependency DAG.
///
/// Construction ([`Self::validate`]) is side-effect-free: no service is
/// created, no migration runs. The service registry provisions from this,
/// and build-time reference checks read [`Self::identity`].
pub struct ValidatedServices {
    /// Validated instances by name, sorted for deterministic traversal
    /// (crate-internal: the registry and build view read it directly).
    pub(crate) entries: BTreeMap<String, ValidatedEntry>,
}

impl ValidatedServices {
    /// Validate `cfg` against `factories`, side-effect-free.
    ///
    /// Parses each instance's typed config exactly once through its
    /// factory, layers the effective [`ServicePolicy`], verifies every
    /// declared dependency edge against the declared instances, rejects
    /// cycles (reporting the full cycle path) and dependency chains deeper
    /// than [`MAX_SERVICE_DEPTH`].
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError`] naming the offending instance or dependency
    /// on any parse, validation, type, cycle, or depth failure.
    pub fn validate(cfg: &ServicesConfig, factories: &ServiceFactoryRegistry) -> Result<Self, ServiceError> {
        let mut entries = BTreeMap::new();
        for (name, instance) in &cfg.instances {
            let entry = validate_instance(instance, cfg, factories).map_err(|err| match err {
                ServiceError::Config(message) => {
                    ServiceError::Config(format!("services.instances['{name}']: {message}"))
                },
                // Other variants already carry names.
                other => other,
            })?;
            entries.insert(name.clone(), entry);
        }
        let adjacency: BTreeMap<String, BTreeSet<String>> = entries
            .iter()
            .map(|(n, e)| (n.clone(), e.deps.keys().cloned().collect()))
            .collect();
        verify_edges(&entries)?;
        let depth = check_dag(&adjacency)?;
        if depth > MAX_SERVICE_DEPTH {
            return Err(ServiceError::DependencyDepthExceeded {
                depth,
                max: MAX_SERVICE_DEPTH,
            });
        }
        Ok(Self { entries })
    }

    /// The validated identity of the instance called `name`:
    /// `(factory_id, payload TypeId, payload type name, effective policy)`,
    /// enough for reference type-checking without constructing the service.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::UnknownService`] when no such instance was
    /// validated.
    pub fn identity(&self, name: &str) -> Result<(&'static str, TypeId, &'static str, ServicePolicy), ServiceError> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| ServiceError::UnknownService { name: name.to_owned() })?;
        Ok((entry.factory_id, entry.service_type_id, entry.type_name, entry.policy))
    }

    /// Redact one instance's config and serialize it to YAML, for the
    /// server's config dump (Pass 1 redaction across the crate boundary).
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::UnknownService`] when no such instance was
    /// validated or its factory is no longer registered, and the factory's
    /// [`ServiceError`] when redaction or serialization fails.
    pub fn redact_instance(
        &self,
        name: &str,
        factories: &ServiceFactoryRegistry,
    ) -> Result<serde_yaml::Value, ServiceError> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| ServiceError::UnknownService { name: name.to_owned() })?;
        let factory = factories
            .get(entry.factory_id)
            .ok_or_else(|| ServiceError::UnknownService { name: name.to_owned() })?;
        factory.redact_erased(entry.config.as_ref())
    }

    /// Expand `direct` transitively and order the result leaf-first.
    ///
    /// Dependencies come before dependents, ties broken lexicographically
    /// (Kahn's algorithm over the closure, picking the smallest ready node
    /// each round); names that were not validated are skipped. Unused
    /// instances stay out unless something in `direct` reaches them.
    pub fn topological_closure(&self, direct: &BTreeSet<String>) -> Vec<String> {
        // Remaining un-emitted deps per node, collected while expanding
        // `direct` transitively (unknown names are skipped).
        let mut pending: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut stack: Vec<String> = direct.iter().cloned().collect();
        while let Some(name) = stack.pop() {
            if !pending.contains_key(&name)
                && let Some(entry) = self.entries.get(&name)
            {
                pending.insert(name, entry.deps.keys().cloned().collect());
                stack.extend(entry.deps.keys().cloned());
            }
        }
        // Kahn's algorithm: emit the lexicographically smallest node whose
        // closure deps are all emitted, so ties break deterministically.
        let mut order = Vec::with_capacity(pending.len());
        while !pending.is_empty() {
            let Some(name) = pending.iter().find_map(|(n, deps)| deps.is_empty().then(|| n.clone())) else {
                // Unreachable: validation rejected cycles, so a node whose
                // deps are all emitted always exists.
                break;
            };
            pending.remove(&name);
            order.push(name.clone());
            for deps in pending.values_mut() {
                deps.remove(&name);
            }
        }
        order
    }

    /// Every config-referenced file across all instances, sorted and
    /// deduplicated, for reload watching.
    pub fn referenced_files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = self
            .entries
            .values()
            .flat_map(|e| e.referenced_files.iter().cloned())
            .collect();
        files.sort();
        files.dedup();
        files
    }
}

/// Parse and validate one instance through its registered factory.
///
/// # Errors
///
/// Returns [`ServiceError::Config`] naming the instance when its type is
/// unknown, its config does not parse, or its `validate_config` rejects it;
/// other errors pass through unchanged.
fn validate_instance(
    instance: &ServiceInstanceConfig,
    cfg: &ServicesConfig,
    factories: &ServiceFactoryRegistry,
) -> Result<ValidatedEntry, ServiceError> {
    let Some(factory) = factories.get(&instance.service_type) else {
        // `ValidatedServices::validate` prefixes Config errors with the
        // instance name; the message itself stays suffix-only here.
        return Err(ServiceError::Config(format!(
            "unknown service type '{}'",
            instance.service_type
        )));
    };
    let mut deps = ServiceDeps::default();
    let config = factory.parse_and_validate_erased(&instance.config, &mut deps)?;
    let policy = cfg.resolve_policy(instance, factory.policy_defaults_erased());
    validate_resolved_policy(&policy)?;
    let referenced_files = factory.referenced_files_erased(config.as_ref());
    Ok(ValidatedEntry {
        factory_id: factory.factory_id(),
        service_type_id: factory.service_type_id(),
        type_name: factory.type_name(),
        policy,
        config,
        deps: deps.into_edges(),
        referenced_files,
    })
}

/// Reject a resolved [`ServicePolicy`] whose factory defaults introduced a
/// zero deadline or zero instance cap.
fn validate_resolved_policy(policy: &ServicePolicy) -> Result<(), ServiceError> {
    for (field, dur) in [
        ("startup_deadline", policy.startup_deadline),
        ("stop_deadline", policy.stop_deadline),
        ("stop_progress_grace", policy.stop_progress_grace),
        ("health_max_age", policy.health_max_age),
    ] {
        if dur.is_zero() {
            return Err(ServiceError::Config(format!("policy.{field} must be > 0")));
        }
    }
    for (field, count) in [
        ("max_overlapping_instances", policy.max_overlapping_instances),
        ("max_abandoned_instances", policy.max_abandoned_instances),
    ] {
        if count == 0 {
            return Err(ServiceError::Config(format!("policy.{field} must be >= 1")));
        }
    }
    Ok(())
}


/// Verify every declared edge points at a validated instance of the
/// expected payload type.
///
/// # Errors
///
/// Returns [`ServiceError::UnknownService`] for an undeclared name and
/// [`ServiceError::TypeMismatch`] when the target's payload type differs.
fn verify_edges(entries: &BTreeMap<String, ValidatedEntry>) -> Result<(), ServiceError> {
    for entry in entries.values() {
        for (dep, (expected_id, expected_name)) in &entry.deps {
            let Some(target) = entries.get(dep) else {
                return Err(ServiceError::UnknownService { name: dep.clone() });
            };
            if target.service_type_id != *expected_id {
                return Err(ServiceError::TypeMismatch {
                    name: dep.clone(),
                    expected: expected_name,
                    actual: target.type_name,
                });
            }
        }
    }
    Ok(())
}

/// Verify the dependency graph is acyclic and return the maximum directed
/// edge-path length from any node.
///
/// One iterative depth-first traversal (explicit stack) so no graph shape
/// can overflow the call stack, including self-loops and disconnected
/// components. Deterministic: starts and dependencies iterate in sorted
/// (`BTreeMap`/`BTreeSet`) order. `path` doubles as the on-path marker: a
/// node is on the current DFS path exactly while its frame is on the stack,
/// and `memo` marks fully processed nodes.
///
/// # Errors
///
/// Returns [`ServiceError::DependencyCycle`] with the full cycle path,
/// first node repeated last, when a cycle is reachable from any node.
fn check_dag(deps: &BTreeMap<String, BTreeSet<String>>) -> Result<usize, ServiceError> {
    let mut memo: BTreeMap<String, usize> = BTreeMap::new();
    let mut path: Vec<String> = Vec::new();
    let mut stack: Vec<(String, std::collections::btree_set::Iter<'_, String>)> = Vec::new();
    for start in deps.keys() {
        if let Some(first) = deps.get(start).filter(|_| !memo.contains_key(start)) {
            path.push(start.clone());
            stack.push((start.clone(), first.iter()));
        }
        while let Some(frame) = stack.last_mut() {
            let Some(dep) = frame.1.next().cloned() else {
                // Frame exhausted: memoize its node's depth and pop it off
                // the path. All its dependencies are memoized by now.
                let node = frame.0.clone();
                stack.pop();
                path.pop();
                memo.insert(node.clone(), node_depth(&node, deps, &memo));
                continue;
            };
            if path.contains(&dep) {
                return Err(ServiceError::DependencyCycle {
                    path: cycle_path(&path, &dep),
                });
            }
            if let Some(dep_deps) = deps.get(&dep).filter(|_| !memo.contains_key(&dep)) {
                path.push(dep.clone());
                stack.push((dep, dep_deps.iter()));
            }
        }
    }
    Ok(memo.values().copied().max().unwrap_or(0))
}

/// Build the full cycle path: from `dep`'s first occurrence on the current
/// path around back to `dep`.
fn cycle_path(path: &[String], dep: &str) -> Vec<String> {
    let mut cycle: Vec<String> = path.iter().skip_while(|node| node.as_str() != dep).cloned().collect();
    cycle.push(dep.to_owned());
    cycle
}

/// One past the deepest memoized dependency depth of `node` (0 for a leaf).
fn node_depth(node: &str, deps: &BTreeMap<String, BTreeSet<String>>, memo: &BTreeMap<String, usize>) -> usize {
    deps.get(node).map_or(0, |set| {
        set.iter()
            .filter_map(|d| memo.get(d).map(|depth| depth + 1))
            .max()
            .unwrap_or(0)
    })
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
        any::{TypeId, type_name},
        collections::BTreeSet,
    };

    use praxis_core::config::{ServiceInstanceConfig, ServicePolicy, ServicePolicyOverrides, ServicesConfig};
    use serde::{Deserialize, Serialize};

    use crate::service::{
        ConfigChange, MAX_SERVICE_DEPTH, NamespaceKey, Service, ServiceCtx, ServiceDeps, ServiceError, ServiceFactory,
        ServiceFactoryRegistry, StartupMigration, ValidatedServices,
    };

    /// Payload type for `NodeFactory` instances.
    struct NodePayload;

    /// Config of `NodeFactory`: a list of dependency names.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct NodeConfig {
        /// Names of the instances this node depends on.
        #[serde(default)]
        deps: Vec<String>,
    }

    /// A factory whose `validate_config` records `deps` as `NodePayload`
    /// edges.
    struct NodeFactory;

    impl ServiceFactory for NodeFactory {
        type Config = NodeConfig;
        type Service = NodePayload;

        fn create<'a>(
            &'a self,
            _cfg: &'a NodeConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<NodePayload>, ServiceError>> + Send + 'a {
            async { Err(ServiceError::Cancelled) }
        }

        fn validate_config(&self, cfg: &NodeConfig, deps: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
            for dep in &cfg.deps {
                deps.require::<NodePayload>(dep)?;
            }
            Ok(())
        }

        fn redact_config(&self, cfg: &NodeConfig) -> NodeConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &NodeConfig, _new: &NodeConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    /// Payload type of `PoolFactory`.
    struct PoolPayload;

    /// Pool mode used to exercise enum-variant deserialization diagnostics.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Deserialize, Serialize)]
    #[serde(rename_all = "snake_case")]
    enum PoolMode {
        /// Primary read-write pool.
        #[default]
        Primary,
        /// Read-only replica pool.
        Replica,
    }

    /// Config of `PoolFactory`.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct PoolConfig {
        /// Backend host.
        host: String,
        /// Backend port.
        port: u16,
        /// Secret redacted by `redact_config`.
        password: String,
        /// Optional pool mode.
        #[serde(default)]
        mode: PoolMode,
        /// Optional TLS flag.
        #[serde(default)]
        tls: bool,
    }

    /// A factory whose config carries a secret.
    struct PoolFactory;

    impl ServiceFactory for PoolFactory {
        type Config = PoolConfig;
        type Service = PoolPayload;

        fn create<'a>(
            &'a self,
            _cfg: &'a PoolConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<PoolPayload>, ServiceError>> + Send + 'a {
            async { Err(ServiceError::Cancelled) }
        }

        fn validate_config(&self, cfg: &PoolConfig, _deps: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
            if cfg.port == 0 {
                return Err(ServiceError::Config("port must not be 0".to_owned()));
            }
            Ok(())
        }

        fn redact_config(&self, cfg: &PoolConfig) -> PoolConfig {
            PoolConfig {
                password: "***".to_owned(),
                ..cfg.clone()
            }
        }

        fn classify_change(&self, old: &PoolConfig, new: &PoolConfig) -> ConfigChange {
            if old == new {
                ConfigChange::Unchanged
            } else {
                ConfigChange::Restart
            }
        }
    }

    /// Payload type of `SinkFactory`.
    struct SinkPayload;

    /// Config of `SinkFactory`.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct SinkConfig {
        /// The pool this sink depends on, typed as `PoolPayload`.
        pool: String,
    }

    /// A factory depending on a pool-typed instance.
    struct SinkFactory;

    impl ServiceFactory for SinkFactory {
        type Config = SinkConfig;
        type Service = SinkPayload;

        fn create<'a>(
            &'a self,
            _cfg: &'a SinkConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<SinkPayload>, ServiceError>> + Send + 'a {
            async { Err(ServiceError::Cancelled) }
        }

        fn validate_config(&self, cfg: &SinkConfig, deps: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
            deps.require::<PoolPayload>(&cfg.pool)
        }

        fn redact_config(&self, cfg: &SinkConfig) -> SinkConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &SinkConfig, _new: &SinkConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    /// Config of `BadNsFactory`.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct BadNsConfig {
        /// Namespace validated offline during validation.
        namespace: String,
    }

    /// A factory whose startup-migration namespace comes from config, so a
    /// blank namespace fails validation offline.
    struct BadNsFactory;

    impl ServiceFactory for BadNsFactory {
        type Config = BadNsConfig;
        type Service = NodePayload;

        fn startup_migration<'a>(&'a self, cfg: &'a BadNsConfig) -> Result<Option<StartupMigration<'a>>, ServiceError> {
            Ok(Some(StartupMigration {
                namespace: NamespaceKey::new(cfg.namespace.clone())?,
                run: Box::pin(async { Ok(()) }),
            }))
        }

        fn create<'a>(
            &'a self,
            _cfg: &'a BadNsConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<NodePayload>, ServiceError>> + Send + 'a {
            async { Err(ServiceError::Cancelled) }
        }

        fn redact_config(&self, cfg: &BadNsConfig) -> BadNsConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &BadNsConfig, _new: &BadNsConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    /// A factory requiring the same dependency twice: first mistyped, then
    /// correctly, proving the first recorded edge wins.
    struct ConflictingDepsFactory;

    impl ServiceFactory for ConflictingDepsFactory {
        type Config = SinkConfig;
        type Service = SinkPayload;

        fn create<'a>(
            &'a self,
            _cfg: &'a SinkConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<SinkPayload>, ServiceError>> + Send + 'a {
            async { Err(ServiceError::Cancelled) }
        }

        fn validate_config(&self, cfg: &SinkConfig, deps: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
            deps.require::<NodePayload>(&cfg.pool)?;
            deps.require::<PoolPayload>(&cfg.pool)
        }

        fn redact_config(&self, cfg: &SinkConfig) -> SinkConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &SinkConfig, _new: &SinkConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    /// Payload of `PanickingFactory`.
    struct PanickedPayload;

    /// Config of `PanickingFactory`.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct PanickedConfig {
        /// A bound that must be positive.
        size: usize,
    }

    /// A factory whose migration and create futures panic if ever polled.
    struct PanickingFactory;

    impl ServiceFactory for PanickingFactory {
        type Config = PanickedConfig;
        type Service = PanickedPayload;

        fn startup_migration<'a>(
            &'a self,
            _cfg: &'a PanickedConfig,
        ) -> Result<Option<StartupMigration<'a>>, ServiceError> {
            Ok(Some(StartupMigration {
                namespace: NamespaceKey::new("panicked:ns")?,
                run: Box::pin(async { panic!("startup migration must not run during validation") }),
            }))
        }

        fn create<'a>(
            &'a self,
            _cfg: &'a PanickedConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<PanickedPayload>, ServiceError>> + Send + 'a {
            async { panic!("create must not be polled during validation") }
        }

        fn validate_config(&self, cfg: &PanickedConfig, _deps: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
            if cfg.size == 0 {
                return Err(ServiceError::Config("size must be > 0".to_owned()));
            }
            Ok(())
        }

        fn redact_config(&self, cfg: &PanickedConfig) -> PanickedConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &PanickedConfig, _new: &PanickedConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    /// Build a `ServicesConfig` with default bounds and the given instances.
    fn services_config(instances: Vec<(String, ServiceInstanceConfig)>) -> ServicesConfig {
        ServicesConfig {
            instances: instances.into_iter().collect(),
            ..ServicesConfig::default()
        }
    }

    /// Build one instance entry from its type and a YAML config body.
    fn instance(name: &str, service_type: &str, config_yaml: &str) -> (String, ServiceInstanceConfig) {
        (
            name.to_owned(),
            ServiceInstanceConfig {
                service_type: service_type.to_owned(),
                policy: ServicePolicyOverrides::default(),
                config: serde_yaml::from_str(config_yaml).unwrap(),
            },
        )
    }

    /// Validate and panic with `context` when validation unexpectedly
    /// succeeds.
    fn expect_validate_error(cfg: &ServicesConfig, factories: &ServiceFactoryRegistry, context: &str) -> ServiceError {
        let Err(err) = ValidatedServices::validate(cfg, factories) else {
            panic!("validation must fail: {context}");
        };
        err
    }

    #[test]
    fn validate_parses_typed_config_once_without_polling_migration_or_create() {
        let mut factories = ServiceFactoryRegistry::new();
        factories.register("panicked", PanickingFactory).unwrap();
        let cfg = services_config(vec![instance("solo", "panicked", "size: 4")]);

        let validated = ValidatedServices::validate(&cfg, &factories).unwrap();
        let (factory_id, type_id, payload_type_name, policy) = validated.identity("solo").unwrap();
        assert_eq!(factory_id, "panicked", "the registered factory id is recorded");
        assert_eq!(
            type_id,
            TypeId::of::<PanickedPayload>(),
            "the payload TypeId is recorded for reference type-checking"
        );
        assert_eq!(
            payload_type_name,
            type_name::<PanickedPayload>(),
            "the payload type name is recorded for diagnostics"
        );
        assert_eq!(policy, ServicePolicy::default(), "the effective policy is recorded");
    }

    #[test]
    fn validate_rejects_unknown_type_unknown_dep_and_type_mismatch() {
        let mut factories = ServiceFactoryRegistry::new();
        factories.register("node", NodeFactory).unwrap();
        factories.register("pool", PoolFactory).unwrap();
        factories.register("sink", SinkFactory).unwrap();

        let unknown_type = services_config(vec![instance("solo", "unknown", "size: 4")]);
        let err = expect_validate_error(&unknown_type, &factories, "unknown type");
        assert!(
            matches!(&err, ServiceError::Config(message)
                if message.contains("services.instances['solo']")
                    && message.contains("unknown service type 'unknown'")),
            "an unregistered type must fail as a Config error naming the instance, got: {err:?}"
        );

        let unknown_dep = services_config(vec![instance("a", "node", "deps: [missing]")]);
        let err = expect_validate_error(&unknown_dep, &factories, "unknown dependency");
        assert_eq!(
            err,
            ServiceError::UnknownService {
                name: "missing".to_owned()
            },
            "an undeclared dependency name fails with UnknownService"
        );

        let mismatch = services_config(vec![instance("a", "node", "{}"), instance("sink", "sink", "pool: a")]);
        let err = expect_validate_error(&mismatch, &factories, "type mismatch");
        assert_eq!(
            err,
            ServiceError::TypeMismatch {
                name: "a".to_owned(),
                expected: type_name::<PoolPayload>(),
                actual: type_name::<NodePayload>(),
            },
            "a dependency edge against the wrong payload type fails with TypeMismatch"
        );

        let bad_bound = services_config(vec![instance(
            "pg",
            "pool",
            "host: db.internal\nport: 0\npassword: hunter2",
        )]);
        let err = expect_validate_error(&bad_bound, &factories, "validate_config bound");
        assert!(
            matches!(&err, ServiceError::Config(message)
                if message.contains("services.instances['pg']") && message.contains("port must not be 0")),
            "a failing validate_config bound names the instance, got: {err:?}"
        );
    }

    #[test]
    fn validate_names_the_instance_for_parse_and_namespace_failures() {
        let mut factories = ServiceFactoryRegistry::new();
        factories.register("pg_pool", PoolFactory).unwrap();
        factories.register("bad_ns", BadNsFactory).unwrap();

        let unknown_field = services_config(vec![instance(
            "pg",
            "pg_pool",
            "host: db.internal\nport: 5432\npassword: hunter2\n\"bogus\\\"key\": true",
        )]);
        let err = expect_validate_error(&unknown_field, &factories, "unknown YAML field");
        let unknown_diag = err.to_string();
        assert!(
            unknown_diag.contains("services.instances['pg']")
                && unknown_diag.contains("unknown field `[REDACTED]`")
                && !unknown_diag.contains("expected")
                && !unknown_diag.contains("bogus"),
            "an unknown YAML field in F::Config redacts the rejected key and unsafe expected-field suffix"
        );

        let bad_variant = services_config(vec![instance(
            "pg",
            "pg_pool",
            "host: db.internal\nport: 5432\npassword: hunter2\nmode: rejected_variant_token",
        )]);
        let variant_diag = expect_validate_error(&bad_variant, &factories, "rejected enum variant").to_string();
        assert!(
            !variant_diag.contains("rejected_variant_token")
                && variant_diag.contains("unknown variant `[REDACTED]`")
                && !variant_diag.contains("expected"),
            "rejected enum variants must be redacted without the unsafe expected-variant suffix"
        );

        let bad_string_port = services_config(vec![instance(
            "pg",
            "pg_pool",
            "host: db.internal\nport: \"rejected-string-literal\"\npassword: hunter2",
        )]);
        let string_diag = expect_validate_error(&bad_string_port, &factories, "rejected string scalar").to_string();
        assert!(
            !string_diag.contains("rejected-string-literal")
                && string_diag.contains("invalid type: [REDACTED], expected u16"),
            "rejected string scalar values must be redacted while preserving the expected type"
        );

        let bad_int_bool = services_config(vec![instance(
            "pg",
            "pg_pool",
            "host: db.internal\nport: 5432\npassword: hunter2\ntls: 98765",
        )]);
        let int_diag = expect_validate_error(&bad_int_bool, &factories, "rejected integer for boolean").to_string();
        assert!(
            !int_diag.contains("98765") && int_diag.contains("invalid type: [REDACTED], expected a boolean"),
            "rejected integer values must be redacted while preserving the expected type"
        );

        let hostile_key = services_config(vec![instance(
            "pg",
            "pg_pool",
            "host: db.internal\nport: 5432\npassword: hunter2\n\"bogus`, expected `leaked-key\": true",
        )]);
        let key_diag = expect_validate_error(&hostile_key, &factories, "hostile unknown key").to_string();
        assert!(
            !key_diag.contains("bogus")
                && !key_diag.contains("leaked-key")
                && key_diag.contains("unknown field `[REDACTED]`"),
            "a rejected key containing backticks or `, expected ` must be fully redacted"
        );

        let hostile_value = services_config(vec![instance(
            "pg",
            "pg_pool",
            "host: db.internal\nport: \"bogus`, expected `leaked-value\"\npassword: hunter2",
        )]);
        let value_diag = expect_validate_error(&hostile_value, &factories, "hostile rejected value").to_string();
        assert!(
            !value_diag.contains("bogus")
                && !value_diag.contains("leaked-value")
                && value_diag.contains("invalid type: [REDACTED], expected u16"),
            "a rejected value containing backticks or `, expected ` must be fully redacted"
        );

        let blank_ns = services_config(vec![instance("blank", "bad_ns", "namespace: '   '")]);
        let err = expect_validate_error(&blank_ns, &factories, "blank namespace");
        assert!(
            matches!(&err, ServiceError::Config(message)
                if message.contains("services.instances['blank']")
                    && message.contains("namespace key must not be empty or whitespace")),
            "a blank namespace key names the instance, got: {err:?}"
        );
    }

    #[test]
    fn validate_keeps_the_first_recorded_edge_for_a_doubly_required_dependency() {
        let mut factories = ServiceFactoryRegistry::new();
        factories.register("pool", PoolFactory).unwrap();
        factories.register("conflicting", ConflictingDepsFactory).unwrap();
        let cfg = services_config(vec![
            instance("pg", "pool", "host: db.internal\nport: 5432\npassword: hunter2"),
            instance("sink", "conflicting", "pool: pg"),
        ]);
        let err = expect_validate_error(&cfg, &factories, "conflicting edges");
        assert_eq!(
            err,
            ServiceError::TypeMismatch {
                name: "pg".to_owned(),
                expected: type_name::<NodePayload>(),
                actual: type_name::<PoolPayload>(),
            },
            "the first recorded edge wins: a later matching require cannot paper over an earlier mismatch"
        );
    }

    #[test]
    fn validate_allows_diamond_dag_and_orders_leaf_first_closure() {
        let mut factories = ServiceFactoryRegistry::new();
        factories.register("node", NodeFactory).unwrap();
        let cfg = services_config(vec![
            instance("a", "node", "deps: [b, c]"),
            instance("b", "node", "deps: [d]"),
            instance("c", "node", "deps: [d]"),
            instance("d", "node", "{}"),
            instance("unused", "node", "{}"),
        ]);
        let validated = ValidatedServices::validate(&cfg, &factories).unwrap();

        let direct = BTreeSet::from(["a".to_owned()]);
        assert_eq!(
            validated.topological_closure(&direct),
            ["d", "b", "c", "a"],
            "the closure is leaf-first with lexicographic ties and omits unused instances"
        );
        assert!(
            !validated
                .topological_closure(&BTreeSet::from(["unused".to_owned()]))
                .contains(&"d".to_owned()),
            "an unused instance's closure never reaches other instances"
        );
    }

    #[test]
    fn validate_rejects_cycles_with_full_path_and_depth_over_four() {
        let mut factories = ServiceFactoryRegistry::new();
        factories.register("node", NodeFactory).unwrap();

        let cycle = services_config(vec![
            instance("a", "node", "deps: [b]"),
            instance("b", "node", "deps: [c]"),
            instance("c", "node", "deps: [a]"),
        ]);
        let err = expect_validate_error(&cycle, &factories, "cycle");
        assert_eq!(
            err,
            ServiceError::DependencyCycle {
                path: vec!["a".to_owned(), "b".to_owned(), "c".to_owned(), "a".to_owned()]
            },
            "the full cycle path is reported, first node repeated last"
        );

        let self_loop = services_config(vec![instance("a", "node", "deps: [a]")]);
        let err = expect_validate_error(&self_loop, &factories, "self loop");
        assert_eq!(
            err,
            ServiceError::DependencyCycle {
                path: vec!["a".to_owned(), "a".to_owned()]
            },
            "a self-loop terminates without looping"
        );

        let chain = |end: u32| -> Vec<(String, ServiceInstanceConfig)> {
            (0..=end)
                .map(|index| {
                    let config = if index == end {
                        "{}".to_owned()
                    } else {
                        format!("deps: [n{}]", index + 1)
                    };
                    instance(&format!("n{index}"), "node", &config)
                })
                .collect()
        };
        let err = expect_validate_error(&services_config(chain(5)), &factories, "depth 5");
        assert_eq!(
            err,
            ServiceError::DependencyDepthExceeded {
                depth: 5,
                max: MAX_SERVICE_DEPTH
            },
            "a 5-edge chain exceeds the depth bound of 4"
        );

        let validated = ValidatedServices::validate(&services_config(chain(4)), &factories).unwrap();
        assert_eq!(
            validated.topological_closure(&BTreeSet::from(["n0".to_owned()])),
            ["n4", "n3", "n2", "n1", "n0"],
            "a 4-edge chain is exactly at the bound and orders leaf-first"
        );
    }

    #[test]
    fn redact_erased_downcasts_and_serializes_redacted_config() {
        let mut factories = ServiceFactoryRegistry::new();
        factories.register("pg_pool", PoolFactory).unwrap();
        let cfg = services_config(vec![instance(
            "pg",
            "pg_pool",
            "host: db.internal\nport: 5432\npassword: hunter2",
        )]);
        let validated = ValidatedServices::validate(&cfg, &factories).unwrap();

        let redacted = validated.redact_instance("pg", &factories).unwrap();
        assert_eq!(
            redacted.get("password").and_then(serde_yaml::Value::as_str),
            Some("***"),
            "the secret is redacted"
        );
        assert_eq!(
            redacted.get("host").and_then(serde_yaml::Value::as_str),
            Some("db.internal"),
            "non-secret fields survive redaction"
        );
        let roundtrip: PoolConfig = serde_yaml::from_value(redacted).unwrap();
        assert_eq!(
            roundtrip,
            PoolConfig {
                host: "db.internal".to_owned(),
                port: 5432,
                password: "***".to_owned(),
                mode: PoolMode::Primary,
                tls: false,
            },
            "the redacted config round-trips back through the typed config"
        );
        assert!(
            factories.register("pg_pool", PoolFactory).is_err(),
            "registering the same id twice fails"
        );
        assert!(
            validated.referenced_files().is_empty(),
            "PoolFactory declares no referenced files"
        );
        assert!(
            validated.identity("missing").is_err(),
            "identity on unknown service returns UnknownService"
        );
        assert!(
            validated.redact_instance("missing", &factories).is_err(),
            "redact_instance on unknown service returns UnknownService"
        );
        assert!(
            validated.redact_instance("pg", &ServiceFactoryRegistry::new()).is_err(),
            "redact_instance with missing factory returns UnknownService"
        );
    }

    #[test]
    fn factory_trait_methods_and_error_branches() {
        let pcfg = PoolConfig {
            host: "db.internal".to_owned(),
            port: 5432,
            password: "p".to_owned(),
            mode: PoolMode::Replica,
            tls: true,
        };
        assert_eq!(PoolFactory.classify_change(&pcfg, &pcfg), ConfigChange::Unchanged);
        let mut pcfg2 = pcfg.clone();
        pcfg2.port = 5433;
        assert_eq!(PoolFactory.classify_change(&pcfg, &pcfg2), ConfigChange::Restart);
        let ncfg = NodeConfig { deps: Vec::new() };
        assert_eq!(NodeFactory.redact_config(&ncfg), ncfg);
        assert_eq!(NodeFactory.classify_change(&ncfg, &ncfg), ConfigChange::Restart);
        let scfg = SinkConfig { pool: "pg".to_owned() };
        assert_eq!(SinkFactory.redact_config(&scfg), scfg);
        assert_eq!(SinkFactory.classify_change(&scfg, &scfg), ConfigChange::Restart);
        assert_eq!(ConflictingDepsFactory.redact_config(&scfg), scfg);
        assert_eq!(
            ConflictingDepsFactory.classify_change(&scfg, &scfg),
            ConfigChange::Restart
        );
        let bcfg = BadNsConfig {
            namespace: "ns".to_owned(),
        };
        assert_eq!(BadNsFactory.redact_config(&bcfg), bcfg);
        assert_eq!(BadNsFactory.classify_change(&bcfg, &bcfg), ConfigChange::Restart);
        let kcfg = PanickedConfig { size: 1 };
        assert_eq!(PanickingFactory.redact_config(&kcfg), kcfg);
        assert_eq!(PanickingFactory.classify_change(&kcfg, &kcfg), ConfigChange::Restart);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ctx = ServiceCtx::new(rt.handle().clone(), crate::service::cleanup::CleanupScope::new());
        assert!(rt.block_on(NodeFactory.create(&ncfg, &ctx)).is_err());
        assert!(rt.block_on(PoolFactory.create(&pcfg, &ctx)).is_err());
        assert!(rt.block_on(SinkFactory.create(&scfg, &ctx)).is_err());
        assert!(rt.block_on(BadNsFactory.create(&bcfg, &ctx)).is_err());
        assert!(rt.block_on(ConflictingDepsFactory.create(&scfg, &ctx)).is_err());
        rt.block_on(BadNsFactory.startup_migration(&bcfg).unwrap().unwrap().run)
            .unwrap();
        let zero_pol = ServicePolicy {
            startup_deadline: std::time::Duration::ZERO,
            ..ServicePolicy::default()
        };
        assert!(super::validate_resolved_policy(&zero_pol).is_err());
        let zero_cap = ServicePolicy {
            max_overlapping_instances: 0,
            ..ServicePolicy::default()
        };
        assert!(super::validate_resolved_policy(&zero_cap).is_err());
    }
}
