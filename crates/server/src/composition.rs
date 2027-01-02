// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Data-only server composition for embedding Praxis.
//!
//! This module provides the [`ServerComposition`] API for binaries that embed
//! Praxis as a library. It lets you customize the filter registry, inject
//! pipeline-scoped resources, and validate built pipelines, all without reaching
//! into the server's lifecycle or threading model.
//!
//! ## When to use this
//!
//! - **Standard `praxis` binary**: use [`run_server`](crate::run_server) (built-in and auto-discovered filters, no
//!   customization).
//! - **Custom filter registry only**: use [`run_server_with_registry`](crate::run_server_with_registry).
//! - **Full composition control** (custom registry, pipeline extensions, validators): use
//!   [`run_server_with_composition`](crate::run_server_with_composition) with a [`ServerComposition`].
//!
//! ## What it carries
//!
//! With `composition-config`, `ServerComposition::with_fallback_config` supplies
//! bundled YAML when no operator file exists. Startup, offline validation and
//! effective dumps use these same three hooks:
//!
//! 1. **Registry construction** (once per invocation): A factory that builds the filter [`FilterRegistry`]. It receives
//!    a [`RegistryContext`] exposing the server-owned [`SubRequestClient`], the one runtime handle a downstream
//!    registry commonly needs while wiring its filters.
//!
//! 2. **Pipeline-extension factories** (each candidate): Each produces a fresh [`PipelineExtension`] for one listener
//!    pipeline. Factories receive an immutable [`ExtensionContext`] and must be synchronous and side-effect-free. They
//!    run again on every config reload, letting you inject fresh pipeline-scoped resources (model registries,
//!    connection pools, etc.) into per-request extensions.
//!
//! 3. **Read-only pipeline validators** (each candidate): Each inspects a built pipeline via a [`ValidatorContext`] and
//!    may reject it, but cannot mutate it. Use this to enforce downstream policy (required filters, forbidden
//!    configurations, etc.).
//!
//! With the experimental `runtime-services` feature, a composition can also
//! contribute process-lifetime workers via
//! `ServerComposition::add_runtime_service`. Workers
//! initialize resources on the serving backend, signal readiness, and observe
//! the start of drain. Keep request-visible state in consumer-owned handles
//! that remain usable while current requests finish.
//!
//! Service factories registered via `ServerComposition::add_service_factory`
//! define the `type:` taxonomy of the `services:` section: every candidate —
//! startup, reload, and offline validation — validates the section against
//! them, and filter factories and pipeline extensions alike declare
//! late-bound references that bind when the candidate is activated.
//!
//! The composition never exposes mutable pipelines, watchers, listeners, or
//! publication handles. It is a description consumed by the server, not a hook
//! into a running one.
//!
//! [`SubRequestClient`]: praxis_core::subrequest::SubRequestClient

use std::{cell::RefCell, collections::BTreeSet, fmt, sync::Arc};

use praxis_core::{
    config::{Config, ConfigFile, DEFAULT_CONFIG, DeprecationWarnings, FilterEntry, Listener},
    subrequest::SubRequestClient,
};
use praxis_filter::{
    ErasedRef, FilterPipeline, FilterRegistry, PipelineExtension, ServiceBuildView, ServiceError, ServiceFactory,
    ServiceFactoryRegistry, ServiceRef,
};

// -----------------------------------------------------------------------------
// Function Types
// -----------------------------------------------------------------------------

/// Builds the filter registry once at startup from immutable server context.
///
/// [`FnOnce`] because [`FilterRegistry`] is not `Clone`: the registry is
/// constructed once and reused across reloads.
type RegistryFactory = Box<dyn FnOnce(&RegistryContext<'_>) -> Result<FilterRegistry, CompositionError>>;

/// Produces a fresh [`PipelineExtension`] for one listener pipeline.
///
/// `Send + Sync` because the factory is carried into the hot-reload watcher
/// thread and invoked again for each rebuilt pipeline.
type ExtensionFactory =
    Box<dyn Fn(&ExtensionContext<'_>) -> Result<Box<dyn PipelineExtension>, CompositionError> + Send + Sync>;

/// Validates a built pipeline read-only, rejecting it on error.
///
/// `Send + Sync` for the same reason as [`ExtensionFactory`].
type PipelineValidator = Box<dyn Fn(&ValidatorContext<'_>) -> Result<(), CompositionError> + Send + Sync>;

// -----------------------------------------------------------------------------
// CompositionError
// -----------------------------------------------------------------------------

/// Error returned by a registry factory, extension factory, or validator.
///
/// A factory or validator that returns this rejects pipeline construction, both
/// at startup and on reload, exactly like a built-in validation failure.
#[derive(Debug)]
pub struct CompositionError {
    /// Human-readable description of what went wrong.
    message: String,
}

impl CompositionError {
    /// Create a composition error with the given message.
    #[must_use]
    pub fn new<S: Into<String>>(message: S) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// The error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for CompositionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CompositionError {}

impl From<String> for CompositionError {
    fn from(message: String) -> Self {
        Self::new(message)
    }
}

impl From<&str> for CompositionError {
    fn from(message: &str) -> Self {
        Self::new(message)
    }
}

impl From<ServiceError> for CompositionError {
    fn from(err: ServiceError) -> Self {
        Self::new(err.to_string())
    }
}

// -----------------------------------------------------------------------------
// Contexts
// -----------------------------------------------------------------------------

/// Immutable server context handed to the registry factory at startup.
///
/// Deliberately narrow: it exposes the server-owned [`SubRequestClient`], not
/// general server state, so a downstream registry can wire the shared
/// sub-request client into its filters while it is being built.
///
/// [`SubRequestClient`]: praxis_core::subrequest::SubRequestClient
pub struct RegistryContext<'ctx> {
    /// The server-owned shared sub-request client.
    subrequest_client: &'ctx SubRequestClient,
}

impl<'ctx> RegistryContext<'ctx> {
    /// Construct a registry context.
    pub(crate) fn new(subrequest_client: &'ctx SubRequestClient) -> Self {
        Self { subrequest_client }
    }

    /// The server-owned shared sub-request client.
    #[must_use]
    pub fn subrequest_client(&self) -> &SubRequestClient {
        self.subrequest_client
    }
}

/// Immutable context handed to a pipeline-extension factory per listener.
///
/// An extension factory receives this each time a listener pipeline is built
/// (at startup and on every config reload) and uses it to construct a fresh
/// [`PipelineExtension`]. The context is deliberately immutable and narrow:
/// factories must be side-effect-free so they can run again on reload without
/// accumulating state or violating the server's threading model.
///
/// Extension factories typically use this to inspect the listener's configuration
/// and construct pipeline-scoped resources (model registries, connection pools,
/// lookup tables) that are later injected into per-request extensions via
/// [`PipelineExtension::prepare`]. A factory that needs a registry-managed
/// service declares a late-bound reference with [`ExtensionContext::reference`];
/// the reference resolves once the listener's pipeline is activated against a
/// serving service generation.
pub struct ExtensionContext<'ctx> {
    /// The full effective configuration.
    config: &'ctx Config,
    /// The listener whose pipeline is being built.
    listener: &'ctx Listener,
    /// The server-owned shared sub-request client.
    subrequest_client: &'ctx SubRequestClient,
    /// The validated `services:` section the listener's filters also resolve
    /// against, so extension references type-check against the same
    /// declarations.
    services: ServiceBuildView<'ctx>,
    /// Activation slots for extension-declared references, merged into the
    /// listener's `PreparedPipeline` after the extension factories run.
    refs: RefCell<Vec<ErasedRef>>,
    /// Names of every service the extensions reference.
    usage: RefCell<BTreeSet<String>>,
}

impl<'ctx> ExtensionContext<'ctx> {
    /// Construct an extension context over the same validated services the
    /// listener's filters resolve against.
    pub(crate) fn new(
        config: &'ctx Config,
        listener: &'ctx Listener,
        subrequest_client: &'ctx SubRequestClient,
        services: ServiceBuildView<'ctx>,
    ) -> Self {
        Self {
            config,
            listener,
            subrequest_client,
            services,
            refs: RefCell::new(Vec::new()),
            usage: RefCell::new(BTreeSet::new()),
        }
    }

    /// The full effective configuration.
    #[must_use]
    pub fn config(&self) -> &Config {
        self.config
    }

    /// The listener whose pipeline is being built.
    #[must_use]
    pub fn listener(&self) -> &Listener {
        self.listener
    }

    /// The server-owned shared sub-request client.
    #[must_use]
    pub fn subrequest_client(&self) -> &SubRequestClient {
        self.subrequest_client
    }

    /// Resolve a late-bound, typed reference to the configured service
    /// `name`.
    ///
    /// The name and payload type are checked against the validated
    /// `services:` section now, at build time; the returned
    /// [`ServiceRef`] resolves only once the
    /// listener's pipeline is activated against a serving
    /// [`ServiceGeneration`](praxis_filter::ServiceGeneration). The reference
    /// is recorded on the listener's activation ledger alongside every
    /// reference its filters declared, so extension references and filter
    /// references activate — and roll back — together.
    ///
    /// # Errors
    ///
    /// Returns the [`ServiceError`] from the
    /// build view: `UnknownService` for an undeclared name and
    /// `TypeMismatch` for a wrong payload type. No service is constructed
    /// either way.
    pub fn reference<T: Send + Sync + 'static>(&self, name: &str) -> Result<ServiceRef<T>, ServiceError> {
        let reference = self.services.reference::<T>(name)?;
        self.refs.borrow_mut().push(ErasedRef::new(&reference));
        self.usage.borrow_mut().insert(name.to_owned());
        Ok(reference)
    }

    /// Take the references extension factories recorded, to merge into the
    /// listener's `PreparedPipeline` (crate-internal).
    pub(crate) fn take_recorded_references(&self) -> (Vec<ErasedRef>, BTreeSet<String>) {
        (
            std::mem::take(&mut *self.refs.borrow_mut()),
            std::mem::take(&mut *self.usage.borrow_mut()),
        )
    }
}

/// Read-only context handed to a pipeline validator after a pipeline is built.
///
/// A validator may inspect the configuration, the listener, the flattened
/// filter entries, and the completed pipeline, but cannot mutate any of them.
pub struct ValidatorContext<'ctx> {
    /// The full effective configuration.
    config: &'ctx Config,
    /// The listener whose pipeline was built.
    listener: &'ctx Listener,
    /// The flattened filter entries after chain concatenation.
    entries: &'ctx [FilterEntry],
    /// The completed, ordering-validated pipeline.
    pipeline: &'ctx FilterPipeline,
}

impl<'ctx> ValidatorContext<'ctx> {
    /// Construct a validator context.
    pub(crate) fn new(
        config: &'ctx Config,
        listener: &'ctx Listener,
        entries: &'ctx [FilterEntry],
        pipeline: &'ctx FilterPipeline,
    ) -> Self {
        Self {
            config,
            listener,
            entries,
            pipeline,
        }
    }

    /// The full effective configuration.
    #[must_use]
    pub fn config(&self) -> &Config {
        self.config
    }

    /// The listener whose pipeline was built.
    #[must_use]
    pub fn listener(&self) -> &Listener {
        self.listener
    }

    /// The flattened filter entries after chain concatenation.
    #[must_use]
    pub fn entries(&self) -> &[FilterEntry] {
        self.entries
    }

    /// The completed, ordering-validated pipeline.
    #[must_use]
    pub fn pipeline(&self) -> &FilterPipeline {
        self.pipeline
    }
}

// -----------------------------------------------------------------------------
// PipelineComposition
// -----------------------------------------------------------------------------

/// The reload-durable half of a [`ServerComposition`].
///
/// A [`ServerComposition`] splits into two parts: a startup-only registry factory
/// (consumed once) and this reload-durable `PipelineComposition` (cloned into the
/// config-reload watcher). This struct holds the pipeline-extension factories and
/// validators applied on every pipeline rebuild, both at startup and on every
/// config reload, plus the service factories those rebuilds validate the
/// `services:` section against.
///
/// The default value applies no extensions and no validators, which is what the
/// standard non-embedded `praxis` binary uses when calling [`run_server`](crate::run_server).
///
/// This type is `Clone` because the server clones it into the hot-reload watcher
/// thread, where it survives across reloads while the registry is built only once.
#[derive(Clone, Default)]
pub(crate) struct PipelineComposition {
    /// Factories producing a fresh extension per listener pipeline.
    extension_factories: Arc<[ExtensionFactory]>,
    /// Read-only validators run against each built pipeline.
    validators: Arc<[PipelineValidator]>,
    /// Service factories the `services:` section validates against, shared
    /// from the startup-only composition.
    service_factories: Arc<ServiceFactoryRegistry>,
    /// The first `add_service_factory` registration error, surfaced at
    /// candidate resolution instead of panicking inside the builder.
    service_factory_error: Option<String>,
}

impl PipelineComposition {
    /// The embedder-registered service factories.
    pub(crate) fn service_factories(&self) -> &ServiceFactoryRegistry {
        &self.service_factories
    }

    /// The same factories as a shared handle, for constructing the server's
    /// [`ServiceRegistry`](praxis_filter::ServiceRegistry) over the same
    /// factory instances this composition validates the `services:` section
    /// against.
    pub(crate) fn shared_service_factories(&self) -> Arc<ServiceFactoryRegistry> {
        Arc::clone(&self.service_factories)
    }

    /// The first service-factory registration error, if any occurred.
    pub(crate) fn service_factory_error(&self) -> Option<&str> {
        self.service_factory_error.as_deref()
    }

    /// Apply every extension factory to `pipeline` for the given context.
    ///
    /// Each factory produces a fresh [`PipelineExtension`]; a factory error
    /// rejects the pipeline.
    pub(crate) fn apply_extensions(
        &self,
        pipeline: &mut FilterPipeline,
        ctx: &ExtensionContext<'_>,
    ) -> Result<(), CompositionError> {
        for factory in self.extension_factories.iter() {
            pipeline.add_pipeline_extension(factory(ctx)?);
        }
        Ok(())
    }

    /// Run every validator against the built pipeline.
    ///
    /// A validator error rejects the pipeline.
    pub(crate) fn validate(&self, ctx: &ValidatorContext<'_>) -> Result<(), CompositionError> {
        for validator in self.validators.iter() {
            validator(ctx)?;
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// ServerComposition
// -----------------------------------------------------------------------------

/// A data-only description of how to compose an embedded Praxis server.
///
/// Construct one with [`ServerComposition::standard`] (built-in and
/// auto-discovered filters), [`ServerComposition::with_registry`] (a
/// pre-built registry), or [`ServerComposition::with_registry_factory`] (a
/// registry built from server context), then layer on pipeline extensions and
/// validators. Pass it to [`run_server_with_composition`].
///
/// ```
/// use praxis::{CompositionError, PipelineExtension, RequestExtensions, ServerComposition};
///
/// // A pipeline-scoped resource a downstream filter retrieves per request.
/// #[derive(Clone)]
/// struct ModelRegistry;
///
/// impl PipelineExtension for ModelRegistry {
///     fn prepare(&self, extensions: &mut RequestExtensions) {
///         extensions.insert(self.clone());
///     }
/// }
///
/// let composition = ServerComposition::standard()
///     // A fresh extension is produced for each listener pipeline.
///     .add_pipeline_extension_factory(|_ctx| Ok(Box::new(ModelRegistry)))
///     // A read-only validator that rejects pipelines it disapproves of.
///     .add_pipeline_validator(|ctx| {
///         if ctx.listener().name.is_empty() {
///             Err(CompositionError::new("listener requires a name"))
///         } else {
///             Ok(())
///         }
///     });
/// # let _ = composition;
/// // praxis::run_server_with_composition(config, composition, config_path, log_level);
/// ```
///
/// [`run_server_with_composition`]: crate::run_server_with_composition
pub struct ServerComposition {
    /// Complete YAML used only when there is no operator file.
    fallback_yaml: &'static str,
    /// Builds the filter registry once at startup.
    registry_factory: RegistryFactory,
    /// Factories producing a fresh extension per listener pipeline.
    extension_factories: Vec<ExtensionFactory>,
    /// Read-only validators run against each built pipeline.
    validators: Vec<PipelineValidator>,
    /// Service factories the `services:` section validates against, keyed by
    /// their `type:` name.
    service_factories: ServiceFactoryRegistry,
    /// The first `add_service_factory` registration error, surfaced at
    /// candidate resolution instead of panicking inside the builder.
    service_factory_error: Option<String>,
    /// Required process-lifetime resources started by the serving backend.
    #[cfg(feature = "runtime-services")]
    runtime_services: Vec<praxis_core::server::RuntimeServiceRegistration>,
}

impl ServerComposition {
    /// A composition using built-in and auto-discovered external filters.
    ///
    /// This is the registry the standard `praxis` binary uses; it ignores the
    /// registry context. Equivalent to the behavior of [`run_server`].
    ///
    /// [`run_server`]: crate::run_server
    #[must_use]
    pub fn standard() -> Self {
        Self::with_registry_factory(|_ctx| Ok(crate::build_full_registry()))
    }

    /// A composition wrapping an already-built [`FilterRegistry`].
    ///
    /// Equivalent to the behavior of [`run_server_with_registry`]; the registry
    /// context is ignored.
    ///
    /// [`run_server_with_registry`]: crate::run_server_with_registry
    #[must_use]
    pub fn with_registry(registry: FilterRegistry) -> Self {
        Self::with_registry_factory(move |_ctx| Ok(registry))
    }

    /// A composition whose registry is built from server context at startup.
    ///
    /// The factory receives a [`RegistryContext`] exposing the server-owned
    /// [`SubRequestClient`] and runs exactly once. Returning an error aborts
    /// startup.
    ///
    /// [`SubRequestClient`]: praxis_core::subrequest::SubRequestClient
    #[must_use]
    pub fn with_registry_factory<F>(factory: F) -> Self
    where
        F: FnOnce(&RegistryContext<'_>) -> Result<FilterRegistry, CompositionError> + 'static,
    {
        Self {
            fallback_yaml: DEFAULT_CONFIG,
            registry_factory: Box::new(factory),
            extension_factories: Vec::new(),
            validators: Vec::new(),
            service_factories: ServiceFactoryRegistry::new(),
            service_factory_error: None,
            #[cfg(feature = "runtime-services")]
            runtime_services: Vec::new(),
        }
    }

    /// Use a distribution's bundled YAML when neither an explicit path nor
    /// a local `praxis.yaml` is available. Operator files replace it entirely.
    /// Loading, offline validation and dumping use the same source precedence.
    #[cfg(feature = "composition-config")]
    #[must_use]
    pub fn with_fallback_config(mut self, yaml: &'static str) -> Self {
        self.fallback_yaml = yaml;
        self
    }

    /// Read the selected file once, retaining the exact reload baseline.
    ///
    /// Pass the config and file to [`crate::try_run_server_with_composition`]
    /// and emit the returned warnings after installing the logging subscriber.
    /// With no operator file, the bundled YAML has no watcher.
    ///
    /// # Errors
    ///
    /// Returns an error if the selected source cannot be read or parsed.
    pub fn load_config(
        &self,
        explicit: Option<&str>,
    ) -> Result<(Config, Option<ConfigFile>, DeprecationWarnings), praxis_core::ProxyError> {
        let file = crate::resolve_config_path(explicit)
            .as_deref()
            .map(ConfigFile::read)
            .transpose()?;
        let yaml = file
            .as_ref()
            .map_or(self.fallback_yaml, |source| source.content.as_str());
        let (config, warnings) = Config::from_yaml_with_deprecations(yaml)?;
        Ok((config, file, warnings))
    }

    /// Load and validate a configuration offline, retaining its source for diagnostics.
    /// The same registry, extensions and validators run as during startup.
    ///
    /// # Errors
    ///
    /// Returns an error if loading or candidate construction fails.
    pub fn load_and_validate(
        self,
        explicit: Option<&str>,
    ) -> Result<(Config, Option<ConfigFile>), crate::StartupError> {
        let (config, file, warnings) = self.load_config(explicit)?;
        warnings.emit();
        crate::validate_parsed_config_pipelines(&config, self)?;
        Ok((config, file))
    }

    /// Validate the selected source with this composition and write the CLI's
    /// effective YAML, including resolved chains and best-effort redaction.
    /// Custom factories run in validation mode. Runtime services stay stopped.
    ///
    /// Delegates to [`crate::dump_with_composition`] so the CLI flag and
    /// embedded callers run the exact same validation and redaction path.
    ///
    /// # Errors
    ///
    /// Returns load, validation, serialization or output errors. Validation
    /// completes before the first byte is written.
    pub fn dump_config<W: std::io::Write>(
        self,
        explicit: Option<&str>,
        writer: &mut W,
    ) -> Result<(), crate::StartupError> {
        let (config, file, warnings) = self.load_config(explicit)?;
        warnings.emit();
        let source = file
            .as_ref()
            .and_then(|file| file.path.to_str())
            .unwrap_or("<built-in default>");
        crate::dump::dump_with_composition(&config, source, self, writer)
    }

    /// Register a pipeline-extension factory.
    ///
    /// The factory is invoked once per listener pipeline (at startup and on
    /// every reload), producing a fresh [`PipelineExtension`]. It must be
    /// synchronous and side-effect-free; returning an error rejects the
    /// pipeline.
    #[must_use]
    pub fn add_pipeline_extension_factory<F>(mut self, factory: F) -> Self
    where
        F: Fn(&ExtensionContext<'_>) -> Result<Box<dyn PipelineExtension>, CompositionError> + Send + Sync + 'static,
    {
        self.extension_factories.push(Box::new(factory));
        self
    }

    /// Register a read-only pipeline validator.
    ///
    /// The validator is invoked once per built pipeline (at startup and on
    /// every reload) with a [`ValidatorContext`]. Returning an error rejects
    /// the pipeline.
    #[must_use]
    pub fn add_pipeline_validator<F>(mut self, validator: F) -> Self
    where
        F: Fn(&ValidatorContext<'_>) -> Result<(), CompositionError> + Send + Sync + 'static,
    {
        self.validators.push(Box::new(validator));
        self
    }

    /// Register a [`ServiceFactory`] under its `type:` name.
    ///
    /// The factories registered here are what the `services:` section
    /// validates against — both at startup and on every reload — so filters
    /// and pipeline extensions can declare late-bound references to the
    /// instances they build. Registering the same `type_name` twice does not
    /// panic here; the first registration error is recorded and surfaces
    /// deterministically when the next candidate resolves.
    ///
    /// [`ServiceFactory`]: praxis_filter::ServiceFactory
    #[must_use]
    pub fn add_service_factory<F: ServiceFactory>(mut self, type_name: &'static str, factory: F) -> Self {
        if let Err(err) = self.service_factories.register(type_name, factory) {
            self.service_factory_error = Some(err.to_string());
        }
        self
    }

    /// Contribute a required process-lifetime service to the serving backend.
    ///
    /// Each service starts once per server run. Proxy listeners wait for all
    /// services to initialize. Validation and reload skip worker startup.
    /// A service that drops its readiness handle or exits during initialization
    /// causes startup to fail. A later exit revokes administrative readiness.
    ///
    /// Share the resource through a pipeline-extension factory. The worker
    /// should leave resources in consumer-owned handles usable during drain.
    #[cfg(feature = "runtime-services")]
    #[must_use]
    pub fn add_runtime_service<N, S>(mut self, name: N, service: S) -> Self
    where
        N: Into<Arc<str>>,
        S: praxis_core::server::RuntimeService,
    {
        self.runtime_services.push((name.into(), Arc::new(service)));
        self
    }

    /// Extract the process-lifetime services before consuming the composition.
    #[cfg(feature = "runtime-services")]
    pub(crate) fn take_runtime_services(&mut self) -> Vec<praxis_core::server::RuntimeServiceRegistration> {
        std::mem::take(&mut self.runtime_services)
    }

    /// Split into the startup-only registry factory and the reload-durable
    /// pipeline composition.
    pub(crate) fn into_parts(self) -> (RegistryFactory, PipelineComposition) {
        (
            self.registry_factory,
            PipelineComposition {
                extension_factories: Arc::from(self.extension_factories),
                validators: Arc::from(self.validators),
                service_factories: Arc::new(self.service_factories),
                service_factory_error: self.service_factory_error,
            },
        )
    }
}

impl Default for ServerComposition {
    fn default() -> Self {
        Self::standard()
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
    clippy::single_char_lifetime_names,
    clippy::too_many_lines,
    reason = "tests use unwrap/expect/indexing/panic for brevity; factories keep the frozen RPITIT 'a signatures"
)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use praxis_filter::{
        ConfigChange, NamespaceKey, RequestExtensions, Service, ServiceCtx, ServiceDeps, StartupMigration,
    };
    use serde::{Deserialize, Serialize};

    use super::*;

    /// An explicit file is authoritative, even when it fails to load.
    #[cfg(feature = "composition-config")]
    #[test]
    fn operator_file_wins_and_preserves_watcher_baseline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator.yaml");
        let explicit = path.to_str().unwrap();
        let composition = ServerComposition::standard().with_fallback_config("invalid fallback");
        std::fs::write(&path, DEFAULT_CONFIG).unwrap();
        let (_, baseline, _) = composition.load_config(Some(explicit)).unwrap();
        std::fs::write(&path, "invalid edit").unwrap();
        let baseline = baseline.unwrap();
        assert_eq!(baseline.path, path);
        assert_eq!(baseline.content, DEFAULT_CONFIG);
        assert!(ServerComposition::standard().load_config(Some(explicit)).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(ServerComposition::standard().load_config(Some(explicit)).is_err());
    }

    /// A marker resource inserted into per-request extensions.
    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Marker(u8);

    impl PipelineExtension for Marker {
        fn prepare(&self, extensions: &mut RequestExtensions) {
            extensions.insert(self.clone());
        }
    }

    #[test]
    fn composition_error_display_is_the_message() {
        let err = CompositionError::new("boom");
        assert_eq!(err.to_string(), "boom", "Display should render the message verbatim");
        assert_eq!(err.message(), "boom", "message() should return the message");
    }

    #[test]
    fn composition_error_converts_from_str_and_string() {
        let from_str: CompositionError = "slice".into();
        let from_string: CompositionError = String::from("owned").into();
        assert_eq!(from_str.message(), "slice");
        assert_eq!(from_string.message(), "owned");
    }

    #[test]
    fn composition_error_converts_from_service_error() {
        let err: CompositionError = ServiceError::UnknownService {
            name: "svc:main".to_owned(),
        }
        .into();
        assert_eq!(
            err.message(),
            "unknown service 'svc:main'",
            "the ServiceError message must render verbatim"
        );
    }

    /// Payload of `ProbeFactory`.
    struct ProbePayload;

    /// A payload type `ProbeFactory` never builds, for type-mismatch probes.
    struct WrongPayload;

    /// Config of `ProbeFactory`.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct ProbeConfig {
        /// Instances this one depends on (empty in the fixtures).
        #[serde(default)]
        deps: Vec<String>,
    }

    /// A factory whose migration and `create` futures panic if polled, so a
    /// passing test proves validation performs no service I/O.
    struct ProbeFactory;

    impl ServiceFactory for ProbeFactory {
        type Config = ProbeConfig;
        type Service = ProbePayload;

        fn startup_migration<'a>(
            &'a self,
            _cfg: &'a ProbeConfig,
        ) -> Result<Option<StartupMigration<'a>>, ServiceError> {
            Ok(Some(StartupMigration {
                namespace: NamespaceKey::new("probe:ns")?,
                run: Box::pin(async { panic!("startup migration must not run during validation") }),
            }))
        }

        fn create<'a>(
            &'a self,
            _cfg: &'a ProbeConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<ProbePayload>, ServiceError>> + Send + 'a {
            async { panic!("create must not be polled during validation") }
        }

        fn validate_config(&self, cfg: &ProbeConfig, deps: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
            for dep in &cfg.deps {
                deps.require::<ProbePayload>(dep)?;
            }
            Ok(())
        }

        fn redact_config(&self, cfg: &ProbeConfig) -> ProbeConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &ProbeConfig, _new: &ProbeConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    const PROBE_SERVICE_YAML: &str = r#"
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
      type: probe_db
      deps: []
"#;

    #[test]
    fn validate_with_composition_checks_custom_service_and_extension_refs_without_io() {
        let config = Config::from_yaml(PROBE_SERVICE_YAML).unwrap();

        // An extension factory declaring a late-bound reference: the name and
        // payload type are checked now; binding happens only at activation.
        let referencing = ServerComposition::standard()
            .add_pipeline_extension_factory(|ctx| {
                ctx.reference::<ProbePayload>("db")?;
                Ok(Box::new(Marker(7)))
            })
            .add_service_factory("probe_db", ProbeFactory);
        crate::validate_with_composition(&config, referencing)
            .expect("a declared service reference must validate without activation");

        let unknown_name = ServerComposition::standard()
            .add_pipeline_extension_factory(|ctx| {
                ctx.reference::<ProbePayload>("missing")?;
                Ok(Box::new(Marker(7)))
            })
            .add_service_factory("probe_db", ProbeFactory);
        let unknown_err = crate::validate_with_composition(&config, unknown_name)
            .unwrap_err()
            .to_string();
        assert!(unknown_err.contains("unknown service 'missing'"), "{unknown_err}");

        let wrong_type = ServerComposition::standard()
            .add_pipeline_extension_factory(|ctx| {
                ctx.reference::<WrongPayload>("db")?;
                Ok(Box::new(Marker(7)))
            })
            .add_service_factory("probe_db", ProbeFactory);
        let mismatch_err = crate::validate_with_composition(&config, wrong_type)
            .unwrap_err()
            .to_string();
        assert!(mismatch_err.contains("type mismatch"), "{mismatch_err}");

        // An unknown `F::Config` field is rejected when the typed config is
        // parsed by its factory during Step 1.
        let bad_field = Config::from_yaml(
            r#"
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
      type: probe_db
      bogus: true
"#,
        )
        .unwrap();
        let bad_field_err = crate::validate_with_composition(
            &bad_field,
            ServerComposition::standard().add_service_factory("probe_db", ProbeFactory),
        )
        .unwrap_err()
        .to_string();
        assert!(
            bad_field_err.contains("services.instances['db']") && bad_field_err.contains("unknown field `[REDACTED]`"),
            "the unknown typed-config field must be rejected naming the instance: {bad_field_err}"
        );

        // A `ServiceDeps` cycle is rejected with the full cycle path.
        let cyclic = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters: []
services:
  instances:
    a:
      type: probe_db
      deps: [b]
    b:
      type: probe_db
      deps: [a]
"#,
        )
        .unwrap();
        let cycle_err = crate::validate_with_composition(
            &cyclic,
            ServerComposition::standard().add_service_factory("probe_db", ProbeFactory),
        )
        .unwrap_err()
        .to_string();
        assert!(
            cycle_err.contains("cycle") && cycle_err.contains("a -> b -> a"),
            "the dependency cycle must be rejected with the full path: {cycle_err}"
        );
    }

    #[test]
    fn default_composition_has_no_extensions_or_validators() {
        let (_factory, pipeline) = ServerComposition::default().into_parts();
        assert!(
            pipeline.extension_factories.is_empty(),
            "the standard composition applies no extensions"
        );
        assert!(
            pipeline.validators.is_empty(),
            "the standard composition applies no validators"
        );
    }

    #[test]
    fn existing_server_composition_methods_compile_and_pass_unchanged() {
        let client = empty_subrequest_client();
        let registry_ctx = RegistryContext::new(&client);

        // Every public constructor keeps its signature and produces a
        // composition whose registry factory builds.
        let compositions = [
            ("standard", ServerComposition::standard()),
            (
                "with_registry",
                ServerComposition::with_registry(FilterRegistry::with_builtins()),
            ),
            (
                "with_registry_factory",
                ServerComposition::with_registry_factory(|_ctx: &RegistryContext<'_>| {
                    Ok(FilterRegistry::with_builtins())
                }),
            ),
        ];
        for (label, composition) in compositions {
            let (factory, _pipeline) = composition.into_parts();
            assert!(
                factory(&registry_ctx).is_ok(),
                "the {label} registry factory must still build a registry unchanged"
            );
        }

        // The extension and validator builders keep accepting their closures,
        // and the split keeps the (RegistryFactory, PipelineComposition)
        // shape the server consumes.
        let (_factory, pipeline_composition) = ServerComposition::standard()
            .add_pipeline_extension_factory(|_ctx| {
                let ext: Box<dyn PipelineExtension> = Box::new(Marker(3));
                Ok(ext)
            })
            .add_pipeline_validator(|_ctx| Ok(()))
            .into_parts();
        let config = single_listener_config();
        let listener = &config.listeners[0];
        let mut pipeline = empty_pipeline();
        let ext_ctx = ExtensionContext::new(&config, listener, &client, ServiceBuildView::empty());
        pipeline_composition
            .apply_extensions(&mut pipeline, &ext_ctx)
            .expect("extension application should succeed");
        let mut request_extensions = RequestExtensions::new();
        pipeline.prepare_extensions(&mut request_extensions);
        assert_eq!(
            request_extensions.get::<Marker>(),
            Some(&Marker(3)),
            "the unchanged extension path still injects its resource per request"
        );
    }

    #[test]
    fn with_registry_factory_receives_the_subrequest_client() {
        let client = empty_subrequest_client();
        let observed = Arc::new(AtomicUsize::new(0));
        let observed_in_factory = Arc::clone(&observed);
        let composition = ServerComposition::with_registry_factory(move |ctx| {
            observed_in_factory.store(std::ptr::from_ref(ctx.subrequest_client()).addr(), Ordering::SeqCst);
            Ok(FilterRegistry::with_builtins())
        });
        let (factory, _pipeline) = composition.into_parts();
        let ctx = RegistryContext::new(&client);
        factory(&ctx).expect("standard registry build should succeed");
        assert_eq!(
            observed.load(Ordering::SeqCst),
            std::ptr::from_ref(&client).addr(),
            "the factory must observe the server-owned client"
        );
    }

    #[test]
    fn apply_extensions_runs_each_factory_and_injects_resources() {
        let client = empty_subrequest_client();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_factory = Arc::clone(&calls);
        let composition = ServerComposition::standard().add_pipeline_extension_factory(move |_ctx| {
            calls_in_factory.fetch_add(1, Ordering::SeqCst);
            let ext: Box<dyn PipelineExtension> = Box::new(Marker(7));
            Ok(ext)
        });
        let (_factory, pipeline_composition) = composition.into_parts();

        let config = single_listener_config();
        let listener = &config.listeners[0];
        let mut pipeline = empty_pipeline();
        let ext_ctx = ExtensionContext::new(&config, listener, &client, ServiceBuildView::empty());
        pipeline_composition
            .apply_extensions(&mut pipeline, &ext_ctx)
            .expect("extension application should succeed");

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the factory should run exactly once here"
        );

        let mut request_extensions = RequestExtensions::new();
        pipeline.prepare_extensions(&mut request_extensions);
        assert_eq!(
            request_extensions.get::<Marker>(),
            Some(&Marker(7)),
            "the produced extension must inject its resource per request"
        );
    }

    #[test]
    fn apply_extensions_propagates_factory_errors() {
        let client = empty_subrequest_client();
        let composition = ServerComposition::standard()
            .add_pipeline_extension_factory(|_ctx| Err(CompositionError::new("factory refused")));
        let (_factory, pipeline_composition) = composition.into_parts();

        let config = single_listener_config();
        let listener = &config.listeners[0];
        let mut pipeline = empty_pipeline();
        let ext_ctx = ExtensionContext::new(&config, listener, &client, ServiceBuildView::empty());
        let err = pipeline_composition
            .apply_extensions(&mut pipeline, &ext_ctx)
            .expect_err("a failing factory must reject");
        assert_eq!(err.message(), "factory refused");
    }

    #[test]
    fn validate_propagates_validator_errors() {
        let composition = ServerComposition::standard()
            .add_pipeline_validator(|_ctx| Err(CompositionError::new("validator refused")));
        let (_factory, pipeline_composition) = composition.into_parts();

        let config = single_listener_config();
        let listener = &config.listeners[0];
        let pipeline = empty_pipeline();
        let validator_ctx = ValidatorContext::new(&config, listener, &[], &pipeline);
        let err = pipeline_composition
            .validate(&validator_ctx)
            .expect_err("a failing validator must reject");
        assert_eq!(err.message(), "validator refused");
    }

    #[test]
    fn validate_passes_when_every_validator_accepts() {
        let composition = ServerComposition::standard().add_pipeline_validator(|_ctx| Ok(()));
        let (_factory, pipeline_composition) = composition.into_parts();

        let config = single_listener_config();
        let listener = &config.listeners[0];
        let pipeline = empty_pipeline();
        let validator_ctx = ValidatorContext::new(&config, listener, &[], &pipeline);
        assert!(
            pipeline_composition.validate(&validator_ctx).is_ok(),
            "an accepting validator must not reject"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn empty_subrequest_client() -> SubRequestClient {
        SubRequestClient::new(crate::test_support::connector(8))
    }

    fn empty_pipeline() -> FilterPipeline {
        FilterPipeline::build(&mut [], &FilterRegistry::with_builtins()).unwrap()
    }

    fn single_listener_config() -> Config {
        Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#,
        )
        .unwrap()
    }
}
