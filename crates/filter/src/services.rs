// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Typed service factory contracts and side-effect-free dependency validation.

use std::{
    any::{Any, TypeId},
    collections::{BTreeMap, BTreeSet},
    marker::PhantomData,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
};

use praxis_core::config::{ServiceInstanceConfig, ServicesConfig};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

/// Maximum number of dependency edges on a service path.
pub const MAX_SERVICE_DEPTH: usize = 4;

/// A boxed startup migration future.
pub type MigrationFuture<'a> = Pin<Box<dyn Future<Output = Result<(), ServiceError>> + Send + 'a>>;

/// A boxed runtime construction future.
pub type ServiceFuture<'a, T> = Pin<Box<dyn Future<Output = Result<Service<T>, ServiceError>> + Send + 'a>>;

/// Registry-owned lifecycle wrapper around a domain service handle.
pub struct Service<T: Send + Sync + 'static> {
    /// Domain handle exposed to filters after activation.
    inner: Arc<T>,
}

impl<T: Send + Sync + 'static> Service<T> {
    /// Wrap a constructed domain service.
    #[must_use]
    pub fn new(inner: Arc<T>) -> Self {
        Self { inner }
    }

    /// Consume the lifecycle wrapper for registry erasure.
    pub fn into_inner(self) -> Arc<T> {
        self.inner
    }
}

/// Registry-owned construction context.
///
/// Dependency handles and cleanup-scoped task spawning are added by the
/// runtime lifecycle slice. Factories receive this value only from the
/// registry; callers cannot construct one directly.
#[non_exhaustive]
pub struct ServiceCtx {
    /// Prevent construction outside this crate.
    _private: (),
}

/// Non-empty physical backend identity used to deduplicate startup migrations.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NamespaceKey(String);

impl NamespaceKey {
    /// Construct a namespace key.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::InvalidNamespace`] for an empty or
    /// whitespace-only key.
    pub fn new(key: impl Into<String>) -> Result<Self, ServiceError> {
        let key = key.into();
        if key.trim().is_empty() {
            return Err(ServiceError::InvalidNamespace);
        }
        Ok(Self(key))
    }

    /// Return the namespace key as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A startup-only migration paired with its physical backend namespace.
pub struct StartupMigration<'a> {
    /// Physical backend identity.
    pub namespace: NamespaceKey,
    /// Idempotent, forward-only migration. Validation drops this unpolled.
    pub run: MigrationFuture<'a>,
}

/// Result of comparing committed and candidate typed service configurations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigChange {
    /// Keep the existing service instance.
    Unchanged,
    /// Construct and atomically activate a replacement instance.
    Restart,
}

/// Collector for statically declared service dependencies.
pub struct ServiceDeps<'a> {
    /// Dependency edges collected for the current factory config.
    entries: &'a mut BTreeMap<String, ServiceDependency>,
}

impl ServiceDeps<'_> {
    /// Require a named service whose domain handle has type `T`.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::ConflictingDependency`] when the same name is
    /// declared with two different types by one factory.
    pub fn require<T: Send + Sync + 'static>(&mut self, name: &str) -> Result<(), ServiceError> {
        let candidate = ServiceDependency {
            type_id: TypeId::of::<T>(),
            type_name: std::any::type_name::<T>(),
        };
        if let Some(existing) = self.entries.get(name)
            && existing.type_id != candidate.type_id
        {
            return Err(ServiceError::ConflictingDependency {
                name: name.to_owned(),
                first: existing.type_name,
                second: candidate.type_name,
            });
        }
        self.entries.insert(name.to_owned(), candidate);
        Ok(())
    }
}

/// Side-effect-free schema contract for a service implementation.
///
/// The object-safe validation adapter exposes only this contract, so
/// `--validate` and `--dump` have no constructor capability to call.
pub trait ServiceSchema: Send + Sync + 'static {
    /// Domain handle exposed to filters.
    type Service: Send + Sync + 'static;
    /// Strongly typed factory-owned configuration.
    type Config: DeserializeOwned + Serialize + Send + Sync + 'static;

    /// Validate cross-field bounds and declare static dependencies.
    ///
    /// This method must not perform I/O or mutate external state.
    ///
    /// # Errors
    ///
    /// Returns a factory-owned configuration or dependency error.
    fn validate_config(&self, _config: &Self::Config, _dependencies: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
        Ok(())
    }

    /// Return an optional startup migration.
    ///
    /// Validation calls this only to validate the namespace and drops `run`
    /// without polling it. Implementations must not do work before polling.
    ///
    /// # Errors
    ///
    /// Returns a factory-owned configuration or namespace error.
    fn startup_migration<'a>(
        &'a self,
        _config: &'a Self::Config,
    ) -> Result<Option<StartupMigration<'a>>, ServiceError> {
        Ok(None)
    }

    /// Produce a typed, round-trippable redacted config for `--dump`.
    fn redact_config(&self, config: &Self::Config) -> Self::Config;

    /// Return external files that should trigger a reload when changed.
    fn referenced_files(&self, _config: &Self::Config) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Compare committed and candidate typed configurations.
    fn classify_change(&self, old: &Self::Config, new: &Self::Config) -> ConfigChange;
}

/// Complete service factory contract, including runtime construction.
pub trait ServiceFactory: ServiceSchema {
    /// Construct the runtime service without performing schema migration.
    fn create<'a>(&'a self, config: &'a Self::Config, context: &'a ServiceCtx) -> ServiceFuture<'a, Self::Service>;
}

/// Registry of service schemas available to a server composition.
#[derive(Clone, Default)]
pub struct ServiceFactoryRegistry {
    /// Factory name to object-safe schema adapter.
    factories: BTreeMap<String, Arc<dyn ErasedFactory>>,
}

impl ServiceFactoryRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one service factory name.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::DuplicateFactory`] when `name` is already
    /// registered.
    pub fn register<F: ServiceFactory>(&mut self, name: impl Into<String>, factory: F) -> Result<(), ServiceError> {
        let name = name.into();
        if self.factories.contains_key(&name) {
            return Err(ServiceError::DuplicateFactory(name));
        }
        self.factories.insert(name, Arc::new(factory));
        Ok(())
    }

    /// Parse all typed configs and validate the complete dependency graph.
    ///
    /// No migration future is polled and no runtime service is constructed.
    ///
    /// # Errors
    ///
    /// Returns a typed configuration, factory, reference, cycle, or depth
    /// error.
    pub fn validate(&self, config: &ServicesConfig) -> Result<ValidatedServices, ServiceError> {
        let mut entries = BTreeMap::new();
        for (name, declaration) in &config.instances {
            let factory =
                self.factories
                    .get(&declaration.service_type)
                    .ok_or_else(|| ServiceError::UnknownFactory {
                        service: name.clone(),
                        factory: declaration.service_type.clone(),
                    })?;
            entries.insert(name.clone(), factory.parse_and_validate(name, declaration)?);
        }
        validate_dependencies(&entries)?;
        validate_acyclic_and_depth(&entries)?;
        Ok(ValidatedServices { entries })
    }
}

/// Parsed service declarations with a validated dependency DAG.
pub struct ValidatedServices {
    /// Parsed declarations keyed by service instance name.
    entries: BTreeMap<String, ValidatedService>,
}

impl ValidatedServices {
    /// Validate a typed filter reference without binding a runtime handle.
    ///
    /// # Errors
    ///
    /// Returns an unknown-service or type-mismatch error.
    pub fn reference<T: Send + Sync + 'static>(&self, name: &str) -> Result<ServiceRef<T>, ServiceError> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| ServiceError::UnknownService(name.to_owned()))?;
        if entry.service_type_id != TypeId::of::<T>() {
            return Err(ServiceError::TypeMismatch {
                service: name.to_owned(),
                expected: std::any::type_name::<T>(),
                actual: entry.service_type_name,
            });
        }
        Ok(ServiceRef {
            name: Arc::from(name),
            service: PhantomData,
        })
    }

    /// Expand direct references to a leaf-first, deterministic closure.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::UnknownService`] for an unknown direct name.
    pub fn topological_closure(&self, direct: &BTreeSet<String>) -> Result<Vec<String>, ServiceError> {
        let mut visited = BTreeSet::new();
        let mut ordered = Vec::new();
        for name in direct {
            if !self.entries.contains_key(name) {
                return Err(ServiceError::UnknownService(name.clone()));
            }
            visit_closure(name, &self.entries, &mut visited, &mut ordered);
        }
        Ok(ordered)
    }

    /// Return the declared dependencies for a service.
    #[must_use]
    pub fn dependencies(&self, name: &str) -> Option<impl Iterator<Item = &str>> {
        self.entries
            .get(name)
            .map(|entry| entry.dependencies.keys().map(String::as_str))
    }
}

/// A typed service reference resolved during pipeline construction.
#[derive(Clone, Debug)]
pub struct ServiceRef<T: Send + Sync + 'static> {
    /// Configured service instance name.
    name: Arc<str>,
    /// Requested domain handle type.
    service: PhantomData<fn() -> T>,
}

impl<T: Send + Sync + 'static> ServiceRef<T> {
    /// Return the configured service name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Service configuration or dependency validation failure.
#[derive(Debug, Error, PartialEq)]
pub enum ServiceError {
    /// Factory-owned configuration is invalid.
    #[error("{0}")]
    Config(String),
    /// A factory name was registered twice.
    #[error("service factory {0:?} is already registered")]
    DuplicateFactory(String),
    /// A declaration names an unavailable factory.
    #[error("service {service:?} uses unregistered type {factory:?}")]
    UnknownFactory {
        /// Declared service name.
        service: String,
        /// Unregistered factory name.
        factory: String,
    },
    /// Factory-owned configuration did not deserialize or validate.
    #[error("service {service:?} ({factory}): {message}")]
    InvalidConfig {
        /// Declared service name.
        service: String,
        /// Registered factory name.
        factory: String,
        /// Secret-free validation detail.
        message: String,
    },
    /// A namespace key is empty.
    #[error("service migration namespace must not be empty")]
    InvalidNamespace,
    /// One factory declared the same dependency with incompatible types.
    #[error("dependency {name:?} was declared as both {first} and {second}")]
    ConflictingDependency {
        /// Dependency name.
        name: String,
        /// Type from the first declaration.
        first: &'static str,
        /// Type from the conflicting declaration.
        second: &'static str,
    },
    /// A declared dependency does not exist.
    #[error("service {service:?} requires undeclared service {dependency:?}")]
    MissingDependency {
        /// Service declaring the dependency.
        service: String,
        /// Missing dependency name.
        dependency: String,
    },
    /// A service reference expects a different domain type.
    #[error("service {service:?} has type {actual}, but {expected} was requested")]
    TypeMismatch {
        /// Referenced service name.
        service: String,
        /// Requested domain type.
        expected: &'static str,
        /// Registered domain type.
        actual: &'static str,
    },
    /// A dependency cycle was found.
    #[error("service dependency cycle: {}", .path.join(" -> "))]
    Cycle {
        /// Closed path, with the first service repeated at the end.
        path: Vec<String>,
    },
    /// A dependency path exceeds [`MAX_SERVICE_DEPTH`].
    #[error("service dependency path exceeds depth {max}: {}", .path.join(" -> "))]
    DepthExceeded {
        /// Maximum permitted edge count.
        max: usize,
        /// First path found beyond the bound.
        path: Vec<String>,
    },
    /// A filter or extension references an undeclared service.
    #[error("service {0:?} is not declared")]
    UnknownService(String),
}

#[derive(Clone)]
/// One statically declared, typed dependency edge.
struct ServiceDependency {
    /// Runtime identity of the requested domain handle.
    type_id: TypeId,
    /// Diagnostic name of the requested domain handle.
    type_name: &'static str,
}

/// One parsed declaration retained for later lifecycle planning.
struct ValidatedService {
    /// Runtime identity of the factory's domain handle.
    service_type_id: TypeId,
    /// Diagnostic name of the factory's domain handle.
    service_type_name: &'static str,
    /// Validated outgoing dependency edges.
    dependencies: BTreeMap<String, ServiceDependency>,
    /// Strongly typed factory config, erased only at the registry boundary.
    _config: Box<dyn Any + Send + Sync>,
}

/// Object-safe adapter for heterogeneous typed service factories.
trait ErasedFactory: Send + Sync {
    /// Parse a factory config, validate it, and retain its erased typed value.
    fn parse_and_validate(
        &self,
        service: &str,
        declaration: &ServiceInstanceConfig,
    ) -> Result<ValidatedService, ServiceError>;
}

impl<F: ServiceFactory> ErasedFactory for F {
    #[expect(
        clippy::too_many_lines,
        reason = "keeps typed parsing and validation at one erasure boundary"
    )]
    fn parse_and_validate(
        &self,
        service: &str,
        declaration: &ServiceInstanceConfig,
    ) -> Result<ValidatedService, ServiceError> {
        let raw = serde_yaml::Value::Mapping(
            declaration
                .config
                .iter()
                .map(|(key, value)| (serde_yaml::Value::String(key.clone()), value.clone()))
                .collect(),
        );
        let config: F::Config = serde_yaml::from_value(raw).map_err(|error| ServiceError::InvalidConfig {
            service: service.to_owned(),
            factory: declaration.service_type.clone(),
            message: error.to_string(),
        })?;
        let mut dependencies = BTreeMap::new();
        self.validate_config(
            &config,
            &mut ServiceDeps {
                entries: &mut dependencies,
            },
        )
        .map_err(|error| ServiceError::InvalidConfig {
            service: service.to_owned(),
            factory: declaration.service_type.clone(),
            message: error.to_string(),
        })?;
        drop(
            self.startup_migration(&config)
                .map_err(|error| ServiceError::InvalidConfig {
                    service: service.to_owned(),
                    factory: declaration.service_type.clone(),
                    message: error.to_string(),
                })?,
        );
        Ok(ValidatedService {
            service_type_id: TypeId::of::<F::Service>(),
            service_type_name: std::any::type_name::<F::Service>(),
            dependencies,
            _config: Box::new(config),
        })
    }
}

/// Validate that every dependency name exists with the requested domain type.
fn validate_dependencies(entries: &BTreeMap<String, ValidatedService>) -> Result<(), ServiceError> {
    for (service, entry) in entries {
        for (dependency, expected) in &entry.dependencies {
            let actual = entries.get(dependency).ok_or_else(|| ServiceError::MissingDependency {
                service: service.clone(),
                dependency: dependency.clone(),
            })?;
            if actual.service_type_id != expected.type_id {
                return Err(ServiceError::TypeMismatch {
                    service: dependency.clone(),
                    expected: expected.type_name,
                    actual: actual.service_type_name,
                });
            }
        }
    }
    Ok(())
}

/// Reject cycles and paths longer than [`MAX_SERVICE_DEPTH`].
fn validate_acyclic_and_depth(entries: &BTreeMap<String, ValidatedService>) -> Result<(), ServiceError> {
    let mut complete = BTreeSet::new();
    let mut path = Vec::new();
    for name in entries.keys() {
        visit_graph(name, entries, &mut complete, &mut path)?;
    }
    let mut longest_paths = BTreeMap::new();
    for name in entries.keys() {
        let path = longest_path(name, entries, &mut longest_paths);
        if path.len().saturating_sub(1) > MAX_SERVICE_DEPTH {
            return Err(ServiceError::DepthExceeded {
                max: MAX_SERVICE_DEPTH,
                path,
            });
        }
    }
    Ok(())
}

/// Visit one dependency subtree for cycle detection and an early depth bound.
fn visit_graph(
    name: &str,
    entries: &BTreeMap<String, ValidatedService>,
    complete: &mut BTreeSet<String>,
    path: &mut Vec<String>,
) -> Result<(), ServiceError> {
    if complete.contains(name) {
        return Ok(());
    }
    if let Some(start) = path.iter().position(|ancestor| ancestor == name) {
        let mut cycle = path.get(start..).unwrap_or_default().to_vec();
        cycle.push(name.to_owned());
        return Err(ServiceError::Cycle { path: cycle });
    }
    path.push(name.to_owned());
    if path.len().saturating_sub(1) > MAX_SERVICE_DEPTH {
        return Err(ServiceError::DepthExceeded {
            max: MAX_SERVICE_DEPTH,
            path: path.clone(),
        });
    }
    if let Some(entry) = entries.get(name) {
        for dependency in entry.dependencies.keys() {
            visit_graph(dependency, entries, complete, path)?;
        }
    }
    path.pop();
    complete.insert(name.to_owned());
    Ok(())
}

/// Return the longest path starting at `name`, memoized for shared diamonds.
fn longest_path(
    name: &str,
    entries: &BTreeMap<String, ValidatedService>,
    memo: &mut BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    if let Some(path) = memo.get(name) {
        return path.clone();
    }
    let suffix = entries
        .get(name)
        .into_iter()
        .flat_map(|entry| entry.dependencies.keys())
        .map(|dependency| longest_path(dependency, entries, memo))
        .max_by_key(Vec::len)
        .unwrap_or_default();
    let mut path = Vec::with_capacity(suffix.len().saturating_add(1));
    path.push(name.to_owned());
    path.extend(suffix);
    memo.insert(name.to_owned(), path.clone());
    path
}

/// Add one dependency subtree to a deterministic leaf-first closure.
fn visit_closure(
    name: &str,
    entries: &BTreeMap<String, ValidatedService>,
    visited: &mut BTreeSet<String>,
    ordered: &mut Vec<String>,
) {
    if !visited.insert(name.to_owned()) {
        return;
    }
    if let Some(entry) = entries.get(name) {
        for dependency in entry.dependencies.keys() {
            visit_closure(dependency, entries, visited, ordered);
        }
    }
    ordered.push(name.to_owned());
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::indexing_slicing,
    clippy::needless_raw_strings,
    clippy::needless_raw_string_hashes,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "tests use indexing, raw strings, and unwrap for brevity"
)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use serde::Deserialize;

    use super::*;

    struct Pool;
    struct Sink;
    struct Node;

    #[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct TestConfig {
        #[serde(default)]
        dependency: Option<String>,
    }

    struct PoolFactory;

    impl ServiceSchema for PoolFactory {
        type Config = TestConfig;
        type Service = Pool;

        fn redact_config(&self, config: &Self::Config) -> Self::Config {
            config.clone()
        }

        fn classify_change(&self, _old: &Self::Config, _new: &Self::Config) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    impl ServiceFactory for PoolFactory {
        fn create<'a>(
            &'a self,
            _config: &'a Self::Config,
            _context: &'a ServiceCtx,
        ) -> ServiceFuture<'a, Self::Service> {
            Box::pin(async { Ok(Service::new(Arc::new(Pool))) })
        }
    }

    struct SinkFactory;

    impl ServiceSchema for SinkFactory {
        type Config = TestConfig;
        type Service = Sink;

        fn validate_config(
            &self,
            config: &Self::Config,
            dependencies: &mut ServiceDeps<'_>,
        ) -> Result<(), ServiceError> {
            if config.dependency.as_deref() == Some("reject") {
                return Err(ServiceError::Config("sink config rejected".to_owned()));
            }
            if let Some(name) = &config.dependency {
                dependencies.require::<Pool>(name)?;
            }
            Ok(())
        }

        fn redact_config(&self, config: &Self::Config) -> Self::Config {
            config.clone()
        }

        fn classify_change(&self, _old: &Self::Config, _new: &Self::Config) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    impl ServiceFactory for SinkFactory {
        fn create<'a>(
            &'a self,
            _config: &'a Self::Config,
            _context: &'a ServiceCtx,
        ) -> ServiceFuture<'a, Self::Service> {
            Box::pin(async { Ok(Service::new(Arc::new(Sink))) })
        }
    }

    struct NodeFactory;

    impl ServiceSchema for NodeFactory {
        type Config = TestConfig;
        type Service = Node;

        fn validate_config(
            &self,
            config: &Self::Config,
            dependencies: &mut ServiceDeps<'_>,
        ) -> Result<(), ServiceError> {
            if let Some(name) = &config.dependency {
                dependencies.require::<Node>(name)?;
            }
            Ok(())
        }

        fn redact_config(&self, config: &Self::Config) -> Self::Config {
            config.clone()
        }

        fn classify_change(&self, _old: &Self::Config, _new: &Self::Config) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    impl ServiceFactory for NodeFactory {
        fn create<'a>(
            &'a self,
            _config: &'a Self::Config,
            _context: &'a ServiceCtx,
        ) -> ServiceFuture<'a, Self::Service> {
            Box::pin(async { Ok(Service::new(Arc::new(Node))) })
        }
    }

    struct MigrationFactory {
        migration_polled: Arc<AtomicBool>,
        create_called: Arc<AtomicBool>,
    }

    impl ServiceSchema for MigrationFactory {
        type Config = TestConfig;
        type Service = Pool;

        fn startup_migration<'a>(
            &'a self,
            config: &'a Self::Config,
        ) -> Result<Option<StartupMigration<'a>>, ServiceError> {
            if config.dependency.as_deref() == Some("reject") {
                return Err(ServiceError::Config("migration config rejected".to_owned()));
            }
            let polled = Arc::clone(&self.migration_polled);
            Ok(Some(StartupMigration {
                namespace: NamespaceKey::new("test")?,
                run: Box::pin(async move {
                    polled.store(true, Ordering::SeqCst);
                    Ok(())
                }),
            }))
        }

        fn redact_config(&self, config: &Self::Config) -> Self::Config {
            config.clone()
        }

        fn classify_change(&self, _old: &Self::Config, _new: &Self::Config) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    impl ServiceFactory for MigrationFactory {
        fn create<'a>(
            &'a self,
            _config: &'a Self::Config,
            _context: &'a ServiceCtx,
        ) -> ServiceFuture<'a, Self::Service> {
            self.create_called.store(true, Ordering::SeqCst);
            Box::pin(async { Ok(Service::new(Arc::new(Pool))) })
        }
    }

    fn registry() -> ServiceFactoryRegistry {
        let mut registry = ServiceFactoryRegistry::new();
        registry.register("pool", PoolFactory).unwrap();
        registry.register("sink", SinkFactory).unwrap();
        registry.register("node", NodeFactory).unwrap();
        registry
    }

    fn config(yaml: &str) -> ServicesConfig {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[tokio::test]
    async fn factory_contracts_construct_and_round_trip_services() {
        let config = TestConfig { dependency: None };
        let mut dependencies = BTreeMap::new();
        PoolFactory
            .validate_config(
                &config,
                &mut ServiceDeps {
                    entries: &mut dependencies,
                },
            )
            .unwrap();
        assert!(dependencies.is_empty());
        assert!(PoolFactory.startup_migration(&config).unwrap().is_none());
        assert!(PoolFactory.referenced_files(&config).is_empty());
        assert_eq!(PoolFactory.redact_config(&config), config);
        assert_eq!(PoolFactory.classify_change(&config, &config), ConfigChange::Restart);
        assert_ne!(ConfigChange::Unchanged, ConfigChange::Restart);

        let context = ServiceCtx { _private: () };
        let pool = PoolFactory.create(&config, &context).await.unwrap().into_inner();
        assert_eq!(Arc::strong_count(&pool), 1);

        assert!(SinkFactory.startup_migration(&config).unwrap().is_none());
        assert!(SinkFactory.referenced_files(&config).is_empty());
        assert_eq!(SinkFactory.redact_config(&config), config);
        assert_eq!(SinkFactory.classify_change(&config, &config), ConfigChange::Restart);
        let sink = SinkFactory.create(&config, &context).await.unwrap().into_inner();
        assert_eq!(Arc::strong_count(&sink), 1);

        assert!(NodeFactory.startup_migration(&config).unwrap().is_none());
        assert!(NodeFactory.referenced_files(&config).is_empty());
        assert_eq!(NodeFactory.redact_config(&config), config);
        assert_eq!(NodeFactory.classify_change(&config, &config), ConfigChange::Restart);
        let node = NodeFactory.create(&config, &context).await.unwrap().into_inner();
        assert_eq!(Arc::strong_count(&node), 1);

        let polled = Arc::new(AtomicBool::new(false));
        let create_called = Arc::new(AtomicBool::new(false));
        let factory = MigrationFactory {
            migration_polled: Arc::clone(&polled),
            create_called: Arc::clone(&create_called),
        };
        factory
            .validate_config(
                &config,
                &mut ServiceDeps {
                    entries: &mut dependencies,
                },
            )
            .unwrap();
        assert!(factory.referenced_files(&config).is_empty());
        assert_eq!(factory.redact_config(&config), config);
        assert_eq!(factory.classify_change(&config, &config), ConfigChange::Restart);
        let migration = factory.startup_migration(&config).unwrap().unwrap();
        assert_eq!(migration.namespace.as_str(), "test");
        migration.run.await.unwrap();
        assert!(polled.load(Ordering::SeqCst));
        let migrated = factory.create(&config, &context).await.unwrap().into_inner();
        assert_eq!(Arc::strong_count(&migrated), 1);
        assert!(create_called.load(Ordering::SeqCst));
    }

    #[test]
    fn reports_registry_config_and_reference_errors() {
        let mut registry = registry();
        assert_eq!(
            registry.register("pool", PoolFactory).unwrap_err(),
            ServiceError::DuplicateFactory("pool".to_owned())
        );

        let unknown_factory = registry
            .validate(&config("instances:\n  cache:\n    type: absent\n"))
            .err()
            .unwrap();
        assert_eq!(
            unknown_factory,
            ServiceError::UnknownFactory {
                service: "cache".to_owned(),
                factory: "absent".to_owned(),
            }
        );

        for service_type in ["pool", "sink", "node"] {
            let invalid = registry
                .validate(&config(&format!(
                    "instances:\n  invalid:\n    type: {service_type}\n    dependency: []\n"
                )))
                .err()
                .unwrap();
            assert!(matches!(invalid, ServiceError::InvalidConfig { .. }));
        }

        let validated = registry
            .validate(&config(
                "instances:\n  pool:\n    type: pool\n  sink:\n    type: sink\n    dependency: pool\n",
            ))
            .unwrap();
        assert_eq!(validated.dependencies("sink").unwrap().collect::<Vec<_>>(), ["pool"]);
        assert!(validated.dependencies("absent").is_none());
        assert!(matches!(
            validated.reference::<Pool>("absent"),
            Err(ServiceError::UnknownService(name)) if name == "absent"
        ));
        assert_eq!(
            validated
                .topological_closure(&BTreeSet::from(["absent".to_owned()]))
                .unwrap_err(),
            ServiceError::UnknownService("absent".to_owned())
        );

        let mut entries = BTreeMap::new();
        let mut dependencies = ServiceDeps { entries: &mut entries };
        dependencies.require::<Pool>("shared").unwrap();
        assert_eq!(
            dependencies.require::<Sink>("shared").unwrap_err(),
            ServiceError::ConflictingDependency {
                name: "shared".to_owned(),
                first: std::any::type_name::<Pool>(),
                second: std::any::type_name::<Sink>(),
            }
        );

        let invalid_factory_config = registry
            .validate(&config(
                "instances:\n  rejected:\n    type: sink\n    dependency: reject\n",
            ))
            .err()
            .unwrap();
        assert!(matches!(invalid_factory_config, ServiceError::InvalidConfig { .. }));

        let polled = Arc::new(AtomicBool::new(false));
        let create_called = Arc::new(AtomicBool::new(false));
        let mut migration_registry = ServiceFactoryRegistry::new();
        migration_registry
            .register(
                "migration",
                MigrationFactory {
                    migration_polled: Arc::clone(&polled),
                    create_called: Arc::clone(&create_called),
                },
            )
            .unwrap();
        let invalid_migration = migration_registry
            .validate(&config(
                "instances:\n  rejected:\n    type: migration\n    dependency: reject\n",
            ))
            .err()
            .unwrap();
        assert!(matches!(invalid_migration, ServiceError::InvalidConfig { .. }));
        assert!(!polled.load(Ordering::SeqCst));
        assert!(!create_called.load(Ordering::SeqCst));
    }

    #[test]
    fn validates_typed_references_and_leaf_first_diamonds() {
        let validated = registry()
            .validate(&config(
                r#"
instances:
  pool:
    type: pool
  left:
    type: sink
    dependency: pool
  right:
    type: sink
    dependency: pool
"#,
            ))
            .unwrap();

        assert_eq!(validated.reference::<Pool>("pool").unwrap().name(), "pool");
        assert!(matches!(
            validated.reference::<Sink>("pool"),
            Err(ServiceError::TypeMismatch { .. })
        ));
        let direct = BTreeSet::from(["left".to_owned(), "right".to_owned()]);
        assert_eq!(
            validated.topological_closure(&direct).unwrap(),
            ["pool", "left", "right"]
        );
    }

    #[test]
    fn rejects_missing_and_wrong_typed_dependencies() {
        let missing = registry()
            .validate(&config("instances:\n  sink:\n    type: sink\n    dependency: absent\n"))
            .err()
            .unwrap();
        assert!(matches!(missing, ServiceError::MissingDependency { .. }));

        let wrong = registry()
            .validate(&config(
                "instances:\n  first:\n    type: sink\n  second:\n    type: sink\n    dependency: first\n",
            ))
            .err()
            .unwrap();
        assert!(matches!(wrong, ServiceError::TypeMismatch { .. }));
    }

    #[test]
    fn rejects_cycles_with_the_full_path() {
        let error = registry()
            .validate(&config(
                r#"
instances:
  a:
    type: node
    dependency: b
  b:
    type: node
    dependency: a
"#,
            ))
            .err()
            .unwrap();
        assert_eq!(
            error,
            ServiceError::Cycle {
                path: vec!["a".to_owned(), "b".to_owned(), "a".to_owned()]
            }
        );
    }

    #[test]
    fn rejects_paths_deeper_than_the_bound() {
        let error = registry()
            .validate(&config(
                r#"
instances:
  a: { type: node }
  b: { type: node, dependency: a }
  c: { type: node, dependency: b }
  d: { type: node, dependency: c }
  e: { type: node, dependency: d }
  z: { type: node, dependency: e }
"#,
            ))
            .err()
            .unwrap();
        assert!(matches!(
            error,
            ServiceError::DepthExceeded {
                max: MAX_SERVICE_DEPTH,
                ..
            }
        ));

        let depth_first_error = registry()
            .validate(&config(
                r#"
instances:
  a: { type: node, dependency: b }
  b: { type: node, dependency: c }
  c: { type: node, dependency: d }
  d: { type: node, dependency: e }
  e: { type: node, dependency: f }
  f: { type: node }
"#,
            ))
            .err()
            .unwrap();
        assert!(matches!(depth_first_error, ServiceError::DepthExceeded { .. }));
    }

    #[test]
    fn namespace_keys_are_non_empty() {
        assert_eq!(NamespaceKey::new("  ").unwrap_err(), ServiceError::InvalidNamespace);
        assert_eq!(NamespaceKey::new("host:5432/db").unwrap().as_str(), "host:5432/db");
    }

    #[test]
    fn validation_drops_migrations_without_polling() {
        let polled = Arc::new(AtomicBool::new(false));
        let create_called = Arc::new(AtomicBool::new(false));
        let mut registry = ServiceFactoryRegistry::new();
        registry
            .register(
                "migration",
                MigrationFactory {
                    migration_polled: Arc::clone(&polled),
                    create_called: Arc::clone(&create_called),
                },
            )
            .unwrap();
        registry
            .validate(&config("instances:\n  database:\n    type: migration\n"))
            .unwrap();
        assert!(!polled.load(Ordering::SeqCst));
        assert!(!create_called.load(Ordering::SeqCst));
    }
}
