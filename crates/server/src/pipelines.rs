// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Config-to-runtime bridge: builds a [`FilterPipeline`] for each listener.
//!
//! This module is the single point where YAML configuration becomes a
//! running pipeline. The sequence per listener is:
//!
//! 1. Index top-level [`FilterChainConfig`]s by name.
//! 2. Concatenate the listener's named chains into a flat `Vec<FilterEntry>`.
//! 3. Instantiate filters via the [`FilterRegistry`] and resolve branch chains
//!    ([`FilterPipeline::prepare_with_context`]), recording each listener's service-reference ledger.
//! 4. Apply body limits, health registry, and KV stores ([`configure_pipeline`]).
//! 5. Validate ordering constraints ([`validate_pipeline`]).
//!
//! After this module runs, chains no longer exist as a concept —
//! everything is a flat `Vec<PipelineFilter>` inside
//! [`FilterPipeline`].
//!
//! [`FilterChainConfig`]: praxis_core::config::FilterChainConfig
//! [`FilterPipeline`]: praxis_filter::FilterPipeline
//! [`FilterRegistry`]: praxis_filter::FilterRegistry

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
    time::Duration,
};

use praxis_core::{
    circuit::CircuitBreakerConfig,
    config::{Config, DEFAULT_SUBREQUEST_POOL_SIZE, ExpandedFilterChains},
    subrequest::{SubRequestClient, SubRequestConnector, SubRequestConnectorOptions},
};
use praxis_filter::{
    FilterPipeline, FilterRegistry, PreparedPipeline, ServiceBuildView, ServiceGeneration, ServiceRegistry,
    ValidatedServices,
};
use praxis_protocol::ListenerPipelines;

use crate::composition::{ExtensionContext, PipelineComposition, ValidatorContext};

// -----------------------------------------------------------------------------
// FilterRegistry
// -----------------------------------------------------------------------------

// Provides: fn register_external_filters(&mut FilterRegistry)
include!(concat!(env!("OUT_DIR"), "/external_filters.rs"));

/// Build a [`FilterRegistry`] with built-in and auto-discovered external
/// filters.
///
/// External filter crates are discovered at build time via
/// `[package.metadata.praxis-filters]` markers in their `Cargo.toml`.
/// This is the standard registry used by the `praxis` binary; callers
/// that need a custom registry should use [`run_server_with_registry`]
/// instead.
///
/// [`FilterRegistry`]: praxis_filter::FilterRegistry
/// [`run_server_with_registry`]: crate::run_server_with_registry
#[must_use]
pub fn build_full_registry() -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    register_external_filters(&mut registry);
    registry
}

// -----------------------------------------------------------------------------
// Sub-request client construction
// -----------------------------------------------------------------------------

/// Build the shared sub-request [`SubRequestClient`] from runtime config.
///
/// Single source of truth for translating `runtime.subrequest_*` into a
/// [`SubRequestConnector`], so the server startup path and the CLI
/// config-validate/dump path build an identical client. Wiring the pool size,
/// max-connections limit, and (critically) the circuit breaker here keeps
/// `--validate`/`--dump` a faithful proxy for runtime behavior for anything
/// gated on the circuit breaker being present. See issue #994.
///
/// [`SubRequestConnector`]: praxis_core::subrequest::SubRequestConnector
///
/// # Errors
///
/// Returns an error when `runtime.upstream_ca_file` is set and the file
/// cannot be read or parsed.
pub fn build_subrequest_client(config: &Config) -> Result<SubRequestClient, Box<dyn std::error::Error + Send + Sync>> {
    build_subrequest_client_with(config, SubRequestConnector::with_options)
}

/// Build the client with the connector appropriate for serving or offline validation.
pub(crate) fn build_subrequest_client_with(
    config: &Config,
    connector_factory: fn(SubRequestConnectorOptions) -> SubRequestConnector,
) -> Result<SubRequestClient, crate::StartupError> {
    let pool_size = config
        .runtime
        .subrequest_pool_size
        .unwrap_or(DEFAULT_SUBREQUEST_POOL_SIZE);

    let connector = connector_factory(SubRequestConnectorOptions {
        keepalive_pool_size: pool_size,
        max_connections: config.runtime.subrequest_max_connections,
        circuit_breaker: config
            .runtime
            .subrequest_circuit_breaker
            .as_ref()
            .map(|cb| CircuitBreakerConfig {
                threshold: cb.consecutive_failures,
                recovery_window: Duration::from_secs(cb.recovery_window_secs),
                half_open_timeout: Duration::from_secs(cb.half_open_timeout_secs),
            }),
    });

    let ceiling = config
        .body_limits
        .max_response_bytes
        .unwrap_or(usize::MAX)
        .min(config.body_limits.max_buffer_bytes.get());
    let mut client = SubRequestClient::with_max_response_bytes(connector, ceiling);
    if let Some(path) = config.runtime.upstream_ca_file.as_deref() {
        let cached = praxis_tls::CachedCaCerts::from_pem_file(path)?;
        client = client.with_upstream_ca(Arc::new(cached));
    }
    Ok(client)
}

// -----------------------------------------------------------------------------
// ServiceRegistrySlot
// -----------------------------------------------------------------------------

/// Lazy holder for the process-lifetime [`ServiceRegistry`].
///
/// A config with no `services:` section never constructs the dedicated
/// [`praxis_filter::ServiceRuntime`] OS thread: the registry appears on first
/// use — startup provisioning, a reload that references services, or
/// retirement of an earlier generation — and lives until process shutdown.
pub(crate) struct ServiceRegistrySlot {
    /// Every registered service factory, shared with the pipeline
    /// composition so validation and creation see one set of instances.
    factories: Arc<praxis_filter::ServiceFactoryRegistry>,
    /// Worker threads for the dedicated service runtime.
    runtime_threads: usize,
    /// Overlap counters shared with the lazily constructed registry. Exists
    /// before the registry does, so admin endpoints can hold the view on a
    /// services-free server and still observe the counters once a registry
    /// appears.
    overlap: praxis_filter::ServiceOverlapView,
    /// The registry, constructed on first use.
    registry: std::sync::Mutex<Option<Arc<ServiceRegistry>>>,
}

impl ServiceRegistrySlot {
    /// A slot over the composition's shared factories, the configured
    /// service runtime thread count, and a fresh overlap view it will share
    /// with the registry.
    pub(crate) fn new(factories: Arc<praxis_filter::ServiceFactoryRegistry>, runtime_threads: usize) -> Self {
        Self {
            factories,
            runtime_threads,
            overlap: praxis_filter::ServiceOverlapView::new(),
            registry: std::sync::Mutex::new(None),
        }
    }

    /// The shared overlap view, valid before any registry exists.
    #[cfg(feature = "admin-api")]
    pub(crate) fn overlap_view(&self) -> praxis_filter::ServiceOverlapView {
        self.overlap.clone()
    }

    /// The registry, constructing it (and its dedicated runtime thread) on
    /// first use.
    ///
    /// The state lock is held across the check and the insertion, so
    /// concurrent callers cannot double-initialize the runtime. The new
    /// registry shares this slot's overlap map, so the view handed to the
    /// admin endpoints keeps observing its counters.
    ///
    /// # Errors
    ///
    /// Returns the io error of building the dedicated service runtime.
    pub(crate) fn ensure(&self) -> Result<Arc<ServiceRegistry>, Box<dyn std::error::Error + Send + Sync>> {
        let mut guard = self.registry.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(registry) = guard.as_ref() {
            return Ok(Arc::clone(registry));
        }
        let runtime = praxis_filter::ServiceRuntime::new(praxis_filter::RuntimeMode::Owned {
            threads: self.runtime_threads,
        })?;
        let registry = Arc::new(ServiceRegistry::shared_with_overlap(
            runtime,
            Arc::clone(&self.factories),
            self.overlap.clone(),
        ));
        registry.set_metric_observer(crate::server::service_metric_observer());
        *guard = Some(Arc::clone(&registry));
        drop(guard);
        Ok(registry)
    }

    /// The registry, when one was already constructed.
    pub(crate) fn get(&self) -> Option<Arc<ServiceRegistry>> {
        let guard = self.registry.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().map(Arc::clone)
    }
}

// -----------------------------------------------------------------------------
// Pipeline Resolution
// -----------------------------------------------------------------------------

/// An unpublished pipeline candidate: prepared per-listener pipelines, the
/// validated `services:` section, and the resources activation commits.
pub(crate) struct PipelineCandidate {
    /// Prepared, not-yet-activated pipelines, keyed by listener name.
    pub(crate) pipelines: HashMap<String, PreparedPipeline>,
    /// The validated `services:` section, for closure computation and
    /// registry provisioning.
    pub(crate) validated: ValidatedServices,
    /// Each referenced service mapped to the listener pipelines that use it.
    pub(crate) usage: BTreeMap<String, BTreeSet<String>>,
    /// Health registry shared by the candidate pipelines.
    pub(crate) health_registry: praxis_core::health::HealthRegistry,
}

/// Build a candidate without publishing pipelines or starting health checks.
#[expect(clippy::too_many_arguments, reason = "candidate uses shared registries and client")]
pub(crate) fn resolve_pipeline_candidate(
    config: &Config,
    registry: &FilterRegistry,
    kv_stores: &praxis_core::kv::KvStoreRegistry,
    session_stores: &Arc<praxis_filter::SessionStoreRegistry>,
    slow_start_registry: &Arc<praxis_filter::SlowStartRegistry>,
    subrequest_client: &SubRequestClient,
    composition: &PipelineComposition,
    job_handle: Option<&praxis_filter::jobs::JobHandle>,
) -> Result<PipelineCandidate, crate::StartupError> {
    praxis_protocol::tcp::validate_tcp_groups(config)?;
    let health_registry = praxis_core::health::build_health_registry(&config.clusters);
    let prepared = resolve_prepared_pipelines_with_composition(
        config,
        registry,
        &health_registry,
        kv_stores,
        session_stores,
        slow_start_registry,
        subrequest_client,
        composition,
        job_handle,
    )?;
    Ok(PipelineCandidate {
        pipelines: prepared.pipelines,
        validated: prepared.validated,
        usage: prepared.usage,
        health_registry,
    })
}

/// Activate each prepared pipeline against `generation`, preserving
/// configuration order, and return the serving pipelines per listener.
///
/// Activation is the caller's step so offline validation can build every
/// factory and validator without binding a single handle; a failed
/// activation drops the partially activated pipeline, releasing any leases
/// it already acquired through RAII. Listeners `skip` names are left
/// unactivated (a reload skips listeners with no bound handler; startup
/// and offline validation skip nothing).
///
/// # Errors
///
/// Returns the activation error, naming the listener and the unbindable
/// service, when `generation` does not serve a referenced service or the
/// activated payload no longer matches the reference's type.
pub(crate) fn activate_prepared(
    candidate: HashMap<String, PreparedPipeline>,
    config: &Config,
    generation: &ServiceGeneration,
    skip: impl Fn(&str) -> bool,
) -> Result<HashMap<String, Arc<FilterPipeline>>, crate::StartupError> {
    let mut prepared_by_listener = candidate;
    let mut pipelines = HashMap::with_capacity(config.listeners.len());
    for listener in &config.listeners {
        // A skipped listener's prepared pipeline is never activated: it has
        // no bound handler, so activating would acquire leases nothing can
        // serve. The pipeline drops with the map, never having held one.
        if skip(listener.name.as_str()) {
            continue;
        }
        // Consume the prepared pipelines in configuration order: the map is
        // only a carrier, never an iteration order.
        let prepared = prepared_by_listener
            .remove(listener.name.as_str())
            .ok_or_else(|| format!("listener '{}': no prepared pipeline was built", listener.name))?;
        let pipeline = prepared
            .activate(generation)
            .map_err(|err| format!("listener '{}': {err}", listener.name))?;
        pipelines.insert(listener.name.clone(), pipeline);
    }
    Ok(pipelines)
}

/// Publish generation one of the serving snapshot from activated pipelines.
///
/// The snapshot carries the startup service usage and the service generation
/// the pipelines were activated against, so traffic and admin views start on
/// one coherent generation.
#[must_use]
pub(crate) fn serving_pipelines(
    config: &Config,
    pipelines: HashMap<String, Arc<FilterPipeline>>,
    usage: BTreeMap<String, BTreeSet<String>>,
    services: Arc<ServiceGeneration>,
) -> ListenerPipelines {
    let protocols = config
        .listeners
        .iter()
        .map(|listener| (listener.name.clone(), (listener.protocol, listener.http1_only)))
        .collect();
    ListenerPipelines::with_serving_generation(
        pipelines,
        protocols,
        praxis_protocol::http::health::listener_meta_from_config(config),
        usage,
        services,
    )
}

/// Build a [`FilterPipeline`] for each listener by resolving named chains.
///
/// This is the config-to-runtime bridge for callers that need no downstream composition: it applies no pipeline
/// extensions and no validators. Embedded servers that customize per-listener
/// pipelines go through [`run_server_with_composition`](crate::run_server_with_composition)
/// instead.
///
/// # Errors
///
/// Returns an error when pipeline construction fails (unknown filter chain
/// referenced by listener, filter instantiation failure, branch chain
/// resolution error, body limit conflict, or pipeline ordering violation).
///
/// [`FilterPipeline`]: praxis_filter::FilterPipeline
#[expect(clippy::too_many_arguments, reason = "pipeline wiring passes multiple registries")]
pub fn resolve_pipelines(
    config: &Config,
    registry: &FilterRegistry,
    health_registry: &praxis_core::health::HealthRegistry,
    kv_stores: &praxis_core::kv::KvStoreRegistry,
    session_stores: &Arc<praxis_filter::SessionStoreRegistry>,
    subrequest_client: &SubRequestClient,
) -> Result<ListenerPipelines, Box<dyn std::error::Error + Send + Sync>> {
    let slow_start_registry = Arc::new(praxis_filter::SlowStartRegistry::new());
    resolve_pipelines_with_composition(
        config,
        registry,
        health_registry,
        kv_stores,
        session_stores,
        &slow_start_registry,
        subrequest_client,
        &PipelineComposition::default(),
        None,
    )
}

/// Per-listener prepared pipelines plus the validated services and the
/// aggregated service usage map (crate-internal).
pub(crate) struct PreparedPipelines {
    /// The built, not-yet-activated pipeline with its service-reference
    /// ledger, per listener name.
    pub(crate) pipelines: HashMap<String, PreparedPipeline>,

    /// The validated `services:` section the pipelines were built against,
    /// for closure computation and registry provisioning.
    pub(crate) validated: ValidatedServices,

    /// Each referenced service mapped to the listener pipelines that use it.
    pub(crate) usage: BTreeMap<String, BTreeSet<String>>,
}

/// Build a [`PreparedPipeline`] for each listener, applying a downstream
/// [`ServerComposition`]'s pipeline extensions and read-only validators.
///
/// This is the config-to-runtime bridge's prepared half: after it returns,
/// the concept of "chains" no longer exists — each listener has a flat
/// pipeline of filters in execution order plus the service references its
/// filters and extensions recorded at build time. Activation (binding those
/// references against a serving generation) is the caller's step, so
/// offline validation and dumping can run every factory and validator
/// without activating any handle.
///
/// The `services:` section validates against the composition's registered
/// [`ServiceFactory`](praxis_filter::ServiceFactory)s, and the resulting
/// view is shared by filter construction and the extension context, so
/// filter-declared and extension-declared references land on one ledger per
/// listener.
///
/// For each listener pipeline, after the built-in resources are configured, a
/// fresh [`PipelineExtension`] is produced from each of `composition`'s
/// factories and attached, then each of `composition`'s validators inspects the
/// completed pipeline. A factory or validator error rejects that pipeline (and
/// therefore the whole build), exactly like a built-in validation failure. Both
/// hooks run again on every hot reload, so downstream extensions are never lost
/// across a reload.
///
/// Filters are built from a copy of `registry` that hands
/// `subrequest_client`'s connector to policy filters, since a policy filter
/// fetches JWKS while it is being constructed.
///
/// The caller opens the slow-start generation before this build and publishes
/// it only once the pipelines are the ones that will serve traffic. This
/// function does not commit that generation, so a later failure can still
/// leave the installed ramp history unchanged.
///
/// # Errors
///
/// Returns an error when pipeline construction fails (unknown filter chain
/// referenced by listener, filter instantiation failure, branch chain
/// resolution error, body limit conflict, pipeline ordering violation, an
/// invalid `services:` section, or a composition factory/validator rejecting
/// the pipeline).
///
/// [`FilterPipeline`]: praxis_filter::FilterPipeline
/// [`PipelineExtension`]: praxis_filter::PipelineExtension
/// [`ServerComposition`]: crate::ServerComposition
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "pipeline wiring passes multiple registries and validates each listener inline"
)]
pub(crate) fn resolve_prepared_pipelines_with_composition(
    config: &Config,
    registry: &FilterRegistry,
    health_registry: &praxis_core::health::HealthRegistry,
    kv_stores: &praxis_core::kv::KvStoreRegistry,
    session_stores: &Arc<praxis_filter::SessionStoreRegistry>,
    slow_start_registry: &Arc<praxis_filter::SlowStartRegistry>,
    subrequest_client: &SubRequestClient,
    composition: &PipelineComposition,
    job_handle: Option<&praxis_filter::jobs::JobHandle>,
) -> Result<PreparedPipelines, Box<dyn std::error::Error + Send + Sync>> {
    if let Some(err) = composition.service_factory_error() {
        return Err(format!("service factory registration failed: {err}").into());
    }
    let validated = ServiceRegistry::validate(&config.services, composition.service_factories())?;
    let services = ServiceBuildView::new(Some(&validated));
    let registry = runtime_registry(registry, subrequest_client);
    let expanded_chains = ExpandedFilterChains::new(&config.filter_chains);
    let chains = expanded_chains.as_slices();
    let mut pipelines = HashMap::with_capacity(config.listeners.len());
    let mut usage: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for listener in &config.listeners {
        #[cfg(not(feature = "udp-proxy"))]
        if listener.protocol.is_udp() {
            return Err(format!(
                "UDP listener '{}' requires the 'udp-proxy' server feature",
                listener.name
            )
            .into());
        }
        #[cfg(feature = "hyper")]
        if listener
            .upgrade_policy
            .as_ref()
            .is_some_and(praxis_core::config::UpgradePolicy::permits_websocket)
        {
            return Err(format!(
                "HTTP listener '{name}' cannot permit WebSocket passthrough with the Hyper backend",
                name = listener.name
            )
            .into());
        }

        let mut entries = expanded_chains.for_listener(listener)?;

        validate_terminal_position(&entries, &listener.name)?;

        // Snapshot the complete flattened entries before the build drains
        // conditions and branch chains out of them (via mem::take). The
        // built-in ordering checks read those from the built pipeline's filters,
        // but downstream validators only see this snapshot, so it must retain
        // the full configuration or conditional filters and branch chains would
        // appear absent.
        let entry_snapshot = entries.clone();
        #[cfg(all(feature = "bandwidth", feature = "pingora"))]
        let registry = registry.for_pingora_listener(listener);
        #[cfg(all(feature = "bandwidth", not(feature = "pingora")))]
        let registry = registry.for_protocol(listener.protocol);
        let mut prepared = FilterPipeline::prepare_with_context(
            &mut entries,
            &registry,
            &chains,
            &config.insecure_options,
            &config.clusters,
            &listener.name,
            services,
        )?;
        let listener_session_stores = Arc::new(session_stores.candidate());
        let listener_job_handle = if listener.job_queue.is_some() { job_handle } else { None };
        let ext_ctx = ExtensionContext::new(config, listener, subrequest_client, services);
        {
            // The pipeline Arc is freshly built and unshared, so resource
            // configuration and extension application run in place before
            // activation publishes it.
            let pipeline = prepared_pipeline_mut(&mut prepared)?;
            praxis_protocol::http::validate_managed_websocket_support(
                &listener.name,
                Some(listener.protocol),
                pipeline,
            )?;
            pipeline.set_upgrade_policy(listener.upgrade_policy.clone());
            configure_pipeline(
                pipeline,
                config,
                health_registry,
                kv_stores,
                &listener_session_stores,
                slow_start_registry,
                subrequest_client,
                listener_job_handle,
            )
            .map_err(|error| format!("listener '{}': {error}", listener.name))?;

            // Attach a fresh downstream extension per listener pipeline. Runs at
            // startup and on every reload, so extensions survive reloads. The
            // factories see the same validated services view as the filters,
            // and the references they declare are merged onto the listener's
            // ledger below.
            composition.apply_extensions(pipeline, &ext_ctx)?;
        }
        let (ext_refs, ext_usage) = ext_ctx.take_recorded_references();
        prepared.extend_references(ext_refs, ext_usage);

        let unsupported = prepared.pipeline.filters_unsupported_by(listener.protocol);
        if !unsupported.is_empty() {
            let lname = &listener.name;
            let proto = listener.protocol;
            return Err(format!(
                "listener '{lname}' ({proto:?}) has filter(s) not supported at its protocol level and \
                 would be silently skipped at runtime: {}",
                unsupported.join(", ")
            )
            .into());
        }

        #[cfg(feature = "udp-proxy")]
        if listener.protocol.is_udp() {
            prepared.pipeline.validate_udp_target(listener)?;
        }

        validate_pipeline(&prepared.pipeline, &entries, &listener.name, &config.insecure_options)?;

        // Read-only downstream validation against the completed pipeline. The
        // validator sees the pristine flattened entries, not the husks left by
        // the build.
        composition.validate(&ValidatorContext::new(
            config,
            listener,
            &entry_snapshot,
            &prepared.pipeline,
        ))?;

        listener_session_stores.prune_unused();
        session_stores.retain_used_from(&listener_session_stores);

        for service in &prepared.usage {
            usage.entry(service.clone()).or_default().insert(listener.name.clone());
        }
        pipelines.insert(listener.name.clone(), prepared);
    }
    Ok(PreparedPipelines {
        pipelines,
        validated,
        usage,
    })
}

/// Build a [`FilterPipeline`] for each listener, applying a downstream
/// [`ServerComposition`]'s pipeline extensions and read-only validators.
///
/// Delegates to [`resolve_prepared_pipelines_with_composition`] and activates
/// the prepared pipelines against an empty service generation: this path
/// owns no service runtime, so a listener whose filters or extensions
/// reference services fails deterministically here rather than serving
/// unbound references. The server lifecycle (which provisions a generation
/// and activates against it) calls the prepared variant directly.
///
/// # Errors
///
/// Returns an error when pipeline construction fails (unknown filter chain
/// referenced by listener, filter instantiation failure, branch chain
/// resolution error, body limit conflict, pipeline ordering violation, an
/// invalid `services:` section, a service-referencing listener on this
/// runtime-less path, or a composition factory/validator rejecting the
/// pipeline).
///
/// [`FilterPipeline`]: praxis_filter::FilterPipeline
/// [`ServerComposition`]: crate::ServerComposition
#[expect(
    clippy::too_many_arguments,
    reason = "pipeline wiring passes multiple registries; activation loop is part of the bridge contract"
)]
pub(crate) fn resolve_pipelines_with_composition(
    config: &Config,
    registry: &FilterRegistry,
    health_registry: &praxis_core::health::HealthRegistry,
    kv_stores: &praxis_core::kv::KvStoreRegistry,
    session_stores: &Arc<praxis_filter::SessionStoreRegistry>,
    slow_start_registry: &Arc<praxis_filter::SlowStartRegistry>,
    subrequest_client: &SubRequestClient,
    composition: &PipelineComposition,
    job_handle: Option<&praxis_filter::jobs::JobHandle>,
) -> Result<ListenerPipelines, Box<dyn std::error::Error + Send + Sync>> {
    let candidate = resolve_prepared_pipelines_with_composition(
        config,
        registry,
        health_registry,
        kv_stores,
        session_stores,
        slow_start_registry,
        subrequest_client,
        composition,
        job_handle,
    )?;
    let empty = Arc::new(ServiceGeneration::empty(0));
    let pipelines = activate_prepared(candidate.pipelines, config, &empty, |_| false)?;
    // Generation one carries the configured metadata so `GET /api/pipelines`
    // can describe every bound listener before the first reload. A pipeline
    // referencing services fails activation above, so usage is empty here.
    Ok(ListenerPipelines::with_serving_generation(
        pipelines,
        config
            .listeners
            .iter()
            .map(|listener| (listener.name.clone(), (listener.protocol, listener.http1_only)))
            .collect(),
        praxis_protocol::http::health::listener_meta_from_config(config),
        candidate.usage,
        empty,
    ))
}

/// Unique mutable access to a freshly built prepared pipeline.
///
/// The prepared pipeline's `Arc` was created for this build and is not yet
/// shared, so resource configuration and extension application mutate it in
/// place before activation.
///
/// # Errors
///
/// Returns an error if the pipeline `Arc` is somehow shared before
/// activation, which the build flow precludes.
fn prepared_pipeline_mut(
    prepared: &mut PreparedPipeline,
) -> Result<&mut FilterPipeline, Box<dyn std::error::Error + Send + Sync>> {
    Arc::get_mut(&mut prepared.pipeline).ok_or_else(|| {
        format!(
            "listener '{}': the built pipeline is shared before activation",
            prepared.listener
        )
        .into()
    })
}

/// Copy `registry` for one runtime, handing `subrequest_client`'s connector to
/// the policy filters it builds.
///
/// A policy filter needs the connector while it is constructed, too early for
/// [`FilterPipeline::set_subrequest_client`]. The copy keeps runtimes that
/// share a registry from picking up each other's connector. Unconditional:
/// gating it on this crate's `policy-engine` feature would miss builds where
/// a dependency turned the filter on through feature unification.
///
/// [`FilterPipeline::set_subrequest_client`]: praxis_filter::FilterPipeline::set_subrequest_client
fn runtime_registry(registry: &FilterRegistry, subrequest_client: &SubRequestClient) -> FilterRegistry {
    let mut runtime = registry.clone();
    runtime.set_policy_connector(subrequest_client.connector());
    runtime
}

/// Apply body limits, health registry, KV stores, pipeline extensions,
/// and insecure options to a pipeline.
#[expect(clippy::too_many_arguments, reason = "pipeline wiring passes multiple registries")]
fn configure_pipeline(
    pipeline: &mut FilterPipeline,
    config: &Config,
    health_registry: &praxis_core::health::HealthRegistry,
    kv_stores: &praxis_core::kv::KvStoreRegistry,
    session_stores: &Arc<praxis_filter::SessionStoreRegistry>,
    slow_start_registry: &Arc<praxis_filter::SlowStartRegistry>,
    subrequest_client: &SubRequestClient,
    job_handle: Option<&praxis_filter::jobs::JobHandle>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    pipeline.configure_body_limits(&config.body_limits, config.insecure_options.allow_unbounded_body)?;
    pipeline.set_record_filter_duration_metrics(config.metrics.filter_duration);
    pipeline.set_route_templates(Arc::new(praxis_core::config::RouteTemplates::compile(
        &config.metrics.route_templates,
    )));

    if !health_registry.is_empty() {
        pipeline.set_health_registry(Arc::clone(health_registry));
    }

    // Always inject the process-wide KV registry (even while empty): the
    // registry is a shared Arc handle, and filters create their stores in it
    // on demand at request time via `ctx.kv_stores`. Gating on `is_empty()`
    // left the registry unreachable forever (nothing ever populates it before
    // build), so `ctx.kv_stores` was always `None` — disabling the entire KV
    // extension surface and the admin KV API, and making `basic_auth` in
    // `kv_store` mode deny every request.
    pipeline.set_kv_stores(kv_stores.clone());

    // Each listener owns only its bound stores, including nested pipelines.
    // Identical configurations reuse Arcs from the publication candidate.
    pipeline.set_session_stores(Arc::clone(session_stores));
    pipeline.set_slow_start_registry(Arc::clone(slow_start_registry));
    pipeline.set_subrequest_client(subrequest_client.clone());

    if let Some(handle) = job_handle {
        pipeline.set_job_handle(handle.clone());
    }

    // Runtime SSRF / DNS-rebinding control for the HTTP upstream path: the
    // peer builders read this off the pipeline when they resolve a hostname.
    pipeline.set_allow_private_upstreams(config.insecure_options.allow_private_upstreams);
    pipeline.apply_insecure_options(&config.insecure_options);
    Ok(())
}

// -----------------------------------------------------------------------------
// Pipeline Validation
// -----------------------------------------------------------------------------

/// Reject terminal filters that are not last in the flattened
/// listener pipeline (after chain concatenation).
fn validate_terminal_position(
    entries: &[praxis_core::config::FilterEntry],
    listener_name: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let last_index = entries.len().saturating_sub(1);
    for (i, entry) in entries.iter().enumerate() {
        if praxis_core::config::TERMINAL_FILTERS.contains(&entry.filter_type.as_str()) && i != last_index {
            return Err(format!(
                "filter '{}' must be the last filter in the flattened pipeline \
                 for listener '{listener_name}' because it produces terminal responses \
                 (at position {}, pipeline has {} filters after chain concatenation)",
                entry.filter_type,
                i,
                entries.len()
            )
            .into());
        }
    }
    Ok(())
}

/// Run pipeline ordering validation; either fail or warn depending
/// on insecure option flags.
fn validate_pipeline(
    pipeline: &FilterPipeline,
    entries: &[praxis_core::config::FilterEntry],
    listener_name: &str,
    opts: &praxis_core::config::InsecureOptions,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let errors = pipeline.ordering_errors(entries, opts.allow_open_security_filters, &opts.skip_pipeline_checks);

    if opts.skip_pipeline_validation {
        for msg in &errors {
            tracing::warn!(listener = %listener_name, "{msg}");
        }
    } else if !errors.is_empty() {
        for msg in &errors {
            tracing::error!(listener = %listener_name, "{msg}");
        }
        return Err(format!(
            "pipeline validation failed for listener '{listener_name}': {}",
            errors.join("; ")
        )
        .into());
    }

    for warning in pipeline.ordering_warnings() {
        tracing::warn!(listener = %listener_name, "{warning}");
    }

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
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use praxis_core::health::HealthRegistry;
    use praxis_filter::{
        PipelineExtension, RequestExtensions, ServiceRef, TestService, TestServiceControl, TestServiceFactory,
    };

    use super::*;
    use crate::composition::{CompositionError, ServerComposition};

    /// A marker resource a composed extension injects into per-request state.
    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Marker(u8);

    impl PipelineExtension for Marker {
        fn prepare(&self, extensions: &mut RequestExtensions) {
            extensions.insert(self.clone());
        }
    }

    /// Explicit denials must reach the pipeline used to admit upgrades.
    #[test]
    fn resolve_pipelines_applies_explicit_upgrade_policy() {
        let mut config = valid_config();
        config.listeners[0].upgrade_policy = Some(serde_yaml::from_str("default: deny").unwrap());
        let result = resolve_pipelines(
            &config,
            &FilterRegistry::with_builtins(),
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        let pipelines = result.unwrap();
        assert!(!pipelines.get("web").unwrap().load().permits_upgrade("websocket"));
    }

    #[test]
    fn resolve_pipelines_builds_for_each_listener() {
        let config = valid_config();
        let registry = FilterRegistry::with_builtins();
        let pipelines = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        )
        .unwrap();
        assert!(
            pipelines.get("web").is_some(),
            "pipeline should exist for 'web' listener"
        );
    }

    #[cfg(not(feature = "udp-proxy"))]
    #[test]
    fn udp_listener_requires_the_server_feature() -> Result<(), &'static str> {
        let config = Config::from_yaml(
            "listeners: [{name: dns, protocol: udp, address: '127.0.0.1:1053', upstream: '8.8.8.8:53'}]",
        );
        match config {
            Ok(mut config) => {
                let Err(error) = crate::validate_config(&mut config) else {
                    return Err("server accepted a UDP listener without udp-proxy");
                };

                assert!(
                    error
                        .to_string()
                        .contains("UDP listener 'dns' requires the 'udp-proxy' server feature"),
                    "{error}"
                );
            },
            Err(error) => assert!(error.to_string().contains("unknown variant `udp`"), "{error}"),
        }

        Ok(())
    }

    #[cfg(feature = "udp-proxy")]
    #[test]
    fn reload_candidate_rejects_a_second_udp_selector_from_the_embedding_registry() -> Result<(), crate::StartupError> {
        let mut registry = FilterRegistry::with_builtins();
        registry.register(
            "embedded_selector",
            praxis_filter::FilterFactory::Udp(Arc::new(praxis_filter::builtins::UdpLoadBalancerFilter::from_config)),
        )?;
        let base = "listeners:
  - {name: dns, address: '127.0.0.1:1053', protocol: udp, cluster: pool, filter_chains: [select]}
clusters: [{name: pool, endpoints: ['8.8.8.8:53']}]
filter_chains:
  - name: select
    filters:
      - {filter: udp_load_balancer, clusters: [{name: pool}]}";
        let extra = "\n      - {filter: embedded_selector, clusters: [{name: pool, endpoints: ['8.8.8.8:53']}]}";
        for suffix in ["", extra] {
            let config = Config::from_yaml(&format!("{base}{suffix}"))?;
            let result = resolve_pipeline_candidate(
                &config,
                &registry,
                &empty_kv_stores(),
                &empty_session_stores(),
                &empty_slow_start_registry(),
                &empty_subrequest_client(),
                &PipelineComposition::default(),
                None,
            );
            if suffix.is_empty() {
                assert!(
                    result?.pipelines.contains_key("dns"),
                    "the original candidate must resolve"
                );
            } else {
                let error = result
                    .err()
                    .ok_or("a reload accepted two independent UDP pool selectors")?;
                assert!(error.to_string().contains("requires one udp_load_balancer"), "{error}");
            }
        }
        Ok(())
    }

    #[test]
    fn resolve_pipelines_rejects_http_filter_on_tcp_listener() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: db
    address: "127.0.0.1:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    filter_chains: [guard]
filter_chains:
  - name: guard
    filters:
      - filter: ip_acl
        deny: ["0.0.0.0/0"]
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        let err = result
            .err()
            .expect("an HTTP filter on a TCP listener must be rejected at build")
            .to_string();
        assert!(
            err.contains("ip_acl") && err.contains("silently skipped"),
            "the error must name the offending filter: {err}"
        );
    }

    #[test]
    fn resolve_pipelines_wires_kv_registry_even_when_empty() {
        let config = valid_config();
        let registry = FilterRegistry::with_builtins();
        let pipelines = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        )
        .unwrap();
        let pipeline = pipelines.get("web").expect("web pipeline exists").load();
        assert!(
            pipeline.kv_stores().is_some(),
            "the KV registry must be wired into the pipeline even when it holds no stores yet"
        );
    }

    #[test]
    fn config_rejects_unknown_filter_chain() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [nonexistent]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#,
        );
        assert!(
            config.is_err(),
            "config referencing nonexistent chain should fail to parse"
        );
    }

    #[test]
    fn resolve_pipelines_empty_chains_produces_empty_pipeline() {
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
        let registry = FilterRegistry::with_builtins();
        let pipelines = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        )
        .unwrap();
        let pipeline = pipelines.get("web").unwrap().load();
        assert!(
            pipeline.is_empty(),
            "pipeline with empty filter chain should have no filters"
        );
    }

    #[test]
    fn resolve_pipelines_multiple_chains_concatenated() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [observability, routing]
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
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let pipelines = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        )
        .unwrap();
        let pipeline = pipelines.get("web").unwrap().load();
        assert_eq!(pipeline.len(), 3, "two chains should produce 3 filters total");
    }

    #[test]
    fn resolve_pipelines_inherits_chain_conditions() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use praxis_core::config::{Condition, FilterEntry};

        /// Request-condition `path_prefix` values on one flattened entry, in order.
        fn entry_prefixes(entry: &FilterEntry) -> Vec<Option<String>> {
            entry
                .conditions
                .iter()
                .map(|condition| match condition {
                    Condition::When(matcher) => matcher.path_prefix.clone(),
                    Condition::Unless(_) => None,
                })
                .collect()
        }

        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [guarded]
filter_chains:
  - name: guarded
    conditions:
      - when:
          path_prefix: "/api"
    filters:
      - filter: request_id
      - filter: headers
        request_add:
          - name: "x-tag"
            value: "on"
        conditions:
          - when:
              path_prefix: "/api/v2"
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();

        let ran = Arc::new(AtomicUsize::new(0));
        let ran_in_validator = Arc::clone(&ran);
        let (_registry_factory, composition) = ServerComposition::standard()
            .add_pipeline_validator(move |ctx| {
                let entries = ctx.entries();
                assert_eq!(entries.len(), 2, "two filters expanded from the chain");
                assert_eq!(
                    entry_prefixes(&entries[0]),
                    vec![Some("/api".to_owned())],
                    "the first filter inherits only the chain condition"
                );
                assert_eq!(
                    entry_prefixes(&entries[1]),
                    vec![Some("/api".to_owned()), Some("/api/v2".to_owned())],
                    "the second filter inherits the chain condition first, then its own"
                );
                ran_in_validator.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .into_parts();

        resolve_pipelines_with_composition(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        )
        .unwrap();

        assert_eq!(ran.load(Ordering::SeqCst), 1, "the pipeline validator must run once");
    }

    #[test]
    fn resolve_pipelines_rejects_conditional_security_from_chain() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [guarded]
filter_chains:
  - name: guarded
    conditions:
      - when:
          path_prefix: "/api"
    filters:
      - filter: ip_acl
        allow: ["10.0.0.0/8"]
"#,
        )
        .unwrap();
        let result = resolve_pipelines(
            &config,
            &FilterRegistry::with_builtins(),
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        let err = result.err().unwrap().to_string();
        assert!(
            err.contains("security filter 'ip_acl'") && err.contains("request conditions"),
            "inherited conditions must trigger the conditional-security check: {err}"
        );
    }

    #[cfg(feature = "upstream-binding")]
    #[test]
    fn resolve_pipelines_rejects_chain_bound_gate_before_binding_router() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [early, routing]
filter_chains:
  - name: early
    conditions:
      - when:
          bound_upstream:
            application_provider: openai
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
            http:
              application_provider: openai
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap();
        let result = resolve_pipelines(
            &config,
            &FilterRegistry::with_builtins(),
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        let err = result.err().unwrap().to_string();
        assert!(
            err.contains("filter 'request_id' requires a bound logical upstream")
                && err.contains("no preceding filter is guaranteed to bind one"),
            "inherited bound_upstream gates must trigger the binding-order check: {err}"
        );
    }

    #[test]
    fn subrequest_client_obeys_buffer_cap_and_stricter_response_transfer_limit() {
        praxis_tls::provider::install();
        let mut config = Config::from_yaml("listeners:\n  - name: web\n    address: '127.0.0.1:8080'\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: static_response\n        status: 200\n").unwrap();
        for cap in [4, 67_108_865, 1_073_741_824] {
            for transfer in [None, Some(0), Some(3), Some(usize::MAX)] {
                config.body_limits.max_buffer_bytes = cap.try_into().unwrap();
                config.body_limits.max_response_bytes = transfer;
                let client = build_subrequest_client(&config).unwrap();
                assert_eq!(client.max_response_bytes(), cap.min(transfer.unwrap_or(cap)));
            }
        }
    }

    #[test]
    fn resolve_pipelines_rejects_incompatible_buffered_request_limits() {
        let mut config = Config::from_yaml(
            r#"
body_limits:
  max_buffer_bytes: 4096
  max_request_bytes: 8192
listeners:
  - name: other
    address: "127.0.0.1:8081"
    filter_chains: [unbuffered]
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: unbuffered
    filters:
      - filter: static_response
        status: 200
  - name: main
    filters:
      - filter: json_body_field
        field: model
        header: x-praxis-model
      - filter: static_response
        status: 200
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        for skip_validation in [false, true] {
            config.insecure_options.skip_pipeline_validation = skip_validation;
            config.insecure_options.allow_unbounded_body = skip_validation;
            let result = resolve_pipelines(
                &config,
                &registry,
                &empty_health_registry(),
                &empty_kv_stores(),
                &empty_session_stores(),
                &empty_subrequest_client(),
            );
            let message = result
                .err()
                .expect("conflicting request limits must fail startup")
                .to_string();
            assert!(message.contains("listener 'web':"), "{message}");
            assert!(message.contains("body_limits.max_request_bytes (8192)"), "{message}");
            assert!(message.contains("body_limits.max_buffer_bytes (4096)"), "{message}");
        }
    }

    #[test]
    fn resolve_pipelines_applies_body_limits() {
        let config = Config::from_yaml(
            r#"
body_limits:
  max_request_bytes: 1024
  max_response_bytes: 2048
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
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let pipelines = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        )
        .unwrap();
        let pipeline = pipelines.get("web").unwrap().load();
        let caps = pipeline.body_capabilities();
        assert!(caps.needs_request_body, "body limits should enable request body access");
        assert!(
            caps.needs_response_body,
            "body limits should enable response body access"
        );
        assert_eq!(
            caps.request_body_mode,
            praxis_filter::BodyMode::SizeLimit { max_bytes: 1024 },
            "default Stream should become SizeLimit for enforcement"
        );
        assert_eq!(
            caps.response_body_mode,
            praxis_filter::BodyMode::SizeLimit { max_bytes: 2048 },
            "default Stream should become SizeLimit for enforcement"
        );
    }

    #[test]
    fn resolve_pipelines_allows_router_without_lb() {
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
        routes:
          - path_prefix: "/"
            cluster: backend
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        assert!(result.is_ok(), "router without LB should be a warning, not an error");
    }

    #[test]
    fn resolve_pipelines_skip_validation_downgrades_to_warnings() {
        let config = Config::from_yaml(
            r#"
insecure_options:
  skip_pipeline_validation: true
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
            cluster: backend
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        assert!(result.is_ok(), "skip_pipeline_validation should allow startup");
    }

    #[test]
    fn resolve_pipelines_rejects_misaligned_clusters() {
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
        routes:
          - path_prefix: "/"
            cluster: missing
      - filter: load_balancer
        clusters:
          - name: other
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        assert!(result.is_err(), "misaligned clusters should fail validation");
        let err = result.err().unwrap().to_string();
        assert!(
            err.contains("missing") && err.contains("not defined"),
            "error should name the missing cluster: {err}"
        );
    }

    #[test]
    fn resolve_pipelines_rejects_open_security_filter() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: ip_acl
        allow: ["10.0.0.0/8"]
        failure_mode: open
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        assert!(result.is_err(), "open security filter should fail validation");
        let err = result.err().unwrap().to_string();
        assert!(
            err.contains("failure_mode: open") && err.contains("ip_acl"),
            "error should mention open ip_acl: {err}"
        );
    }

    #[test]
    fn resolve_pipelines_allows_open_security_with_insecure_flag() {
        let config = Config::from_yaml(
            r#"
insecure_options:
  allow_open_security_filters: true
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: ip_acl
        allow: ["10.0.0.0/8"]
        failure_mode: open
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        assert!(result.is_ok(), "allow_open_security_filters should permit open ip_acl");
    }

    #[test]
    fn resolve_pipelines_applies_filter_duration_config() {
        let config = Config::from_yaml(
            r#"
metrics:
  filter_duration: true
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
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let pipelines = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        )
        .unwrap();
        let pipeline = pipelines.get("web").unwrap().load();
        assert!(
            pipeline.records_filter_duration_metrics(),
            "filter_duration config should enable per-filter duration metrics"
        );
    }

    #[test]
    fn resolve_pipelines_threads_kv_stores() {
        let config = valid_config();
        let registry = FilterRegistry::with_builtins();
        let kv = make_kv_registry();
        let pipelines = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &kv,
            &empty_session_stores(),
            &empty_subrequest_client(),
        )
        .unwrap();
        let pipeline = pipelines.get("web").unwrap().load();
        assert!(pipeline.kv_stores().is_some(), "pipeline should have kv_stores set");
    }

    #[test]
    fn resolve_pipelines_granular_skip_suppresses_targeted_check() {
        let config = Config::from_yaml(
            r#"
insecure_options:
  skip_pipeline_checks:
    misaligned_clusters: true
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
            cluster: missing
      - filter: load_balancer
        clusters:
          - name: other
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        assert!(
            result.is_ok(),
            "skip_pipeline_checks.misaligned_clusters should suppress cluster mismatch error"
        );
    }

    #[test]
    fn resolve_pipelines_granular_skip_does_not_suppress_other_checks() {
        let config = Config::from_yaml(
            r#"
insecure_options:
  skip_pipeline_checks:
    duplicate_routers: true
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
            cluster: missing
      - filter: load_balancer
        clusters:
          - name: other
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        assert!(
            result.is_err(),
            "skipping duplicate_routers should not suppress misaligned cluster error"
        );
    }

    #[test]
    fn resolve_pipelines_rejects_terminal_filter_not_last_in_flattened_pipeline() {
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [irr_chain, trailing]
filter_chains:
  - name: irr_chain
    filters:
      - filter: iterative_request_router
        steps:
          - url: "http://example.com"
  - name: trailing
    filters:
      - filter: headers
"#,
        )
        .unwrap();
        let registry = FilterRegistry::with_builtins();
        let result = resolve_pipelines(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_subrequest_client(),
        );
        assert!(
            result.is_err(),
            "terminal filter not last in flattened pipeline should fail"
        );
        let err = result.err().unwrap().to_string();
        assert!(
            err.contains("flattened pipeline") && err.contains("iterative_request_router"),
            "error should mention flattened pipeline context: {err}"
        );
    }

    #[test]
    fn build_subrequest_client_wires_circuit_breaker_from_config() {
        // Tests skip the server bootstrap that installs the provider.
        praxis_tls::provider::install();
        let client = build_subrequest_client(&config_with_circuit_breaker()).expect("sub-request client");
        assert!(
            client.connector().has_circuit_breaker(),
            "a configured runtime.subrequest_circuit_breaker must be wired into the connector; \
             build_subrequest_client is the single path shared by server startup and the CLI \
             validate/dump path, which must not silently drop it (issue #994)"
        );
    }

    #[test]
    fn build_subrequest_client_omits_circuit_breaker_when_unset() {
        // Tests skip the server bootstrap that installs the provider.
        praxis_tls::provider::install();
        let client = build_subrequest_client(&valid_config()).expect("sub-request client");
        assert!(
            !client.connector().has_circuit_breaker(),
            "no circuit breaker should be wired when none is configured"
        );
    }

    #[test]
    fn build_subrequest_client_threads_max_connections_from_config() {
        // Tests skip the server bootstrap that installs the provider.
        praxis_tls::provider::install();
        let client = build_subrequest_client(&config_with_circuit_breaker()).expect("sub-request client");
        assert_eq!(
            client.connector().configured_max_connections(),
            Some(7),
            "runtime.subrequest_max_connections must reach the connector, not be hardcoded to None"
        );
    }

    // -------------------------------------------------------------------------
    // Server composition (issue #1085)
    // -------------------------------------------------------------------------

    #[test]
    fn composition_runs_extension_factory_once_per_listener() {
        let config = two_listener_config();
        let registry = FilterRegistry::with_builtins();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_in_factory = Arc::clone(&calls);
        let (_registry_factory, composition) = ServerComposition::standard()
            .add_pipeline_extension_factory(move |_ctx| {
                calls_in_factory.fetch_add(1, Ordering::SeqCst);
                let ext: Box<dyn PipelineExtension> = Box::new(Marker(9));
                Ok(ext)
            })
            .into_parts();

        let pipelines = resolve_pipelines_with_composition(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        )
        .unwrap();

        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the factory must run exactly once per listener pipeline"
        );

        for name in ["web", "api"] {
            let pipeline = pipelines.get(name).expect("listener pipeline exists").load();
            let mut request_extensions = RequestExtensions::new();
            pipeline.prepare_extensions(&mut request_extensions);
            assert_eq!(
                request_extensions.get::<Marker>(),
                Some(&Marker(9)),
                "listener '{name}' pipeline must inject the composed extension per request"
            );
        }
    }

    #[test]
    fn composition_factory_error_rejects_pipeline_build() {
        let config = valid_config();
        let registry = FilterRegistry::with_builtins();
        let (_registry_factory, composition) = ServerComposition::standard()
            .add_pipeline_extension_factory(|_ctx| Err(CompositionError::new("factory refused")))
            .into_parts();

        let result = resolve_pipelines_with_composition(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        );
        let err = result
            .err()
            .expect("a failing extension factory must reject the whole build")
            .to_string();
        assert!(
            err.contains("factory refused"),
            "the build error must surface the factory message: {err}"
        );
    }

    #[test]
    fn composition_validator_error_rejects_pipeline_build() {
        let config = valid_config();
        let registry = FilterRegistry::with_builtins();
        let (_registry_factory, composition) = ServerComposition::standard()
            .add_pipeline_validator(|_ctx| Err(CompositionError::new("validator refused")))
            .into_parts();

        let result = resolve_pipelines_with_composition(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        );
        let err = result
            .err()
            .expect("a failing validator must reject the whole build")
            .to_string();
        assert!(
            err.contains("validator refused"),
            "the build error must surface the validator message: {err}"
        );
    }

    #[test]
    fn composition_validator_sees_flattened_entries_and_pipeline() {
        let config = valid_config();
        let registry = FilterRegistry::with_builtins();
        let observed = Arc::new(AtomicUsize::new(0));
        let observed_in_validator = Arc::clone(&observed);
        let (_registry_factory, composition) = ServerComposition::standard()
            .add_pipeline_validator(move |ctx| {
                observed_in_validator.store(ctx.entries().len(), Ordering::SeqCst);
                assert_eq!(ctx.pipeline().len(), ctx.entries().len());
                assert_eq!(ctx.listener().name, "web");
                Ok(())
            })
            .into_parts();

        resolve_pipelines_with_composition(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        )
        .unwrap();
        assert_eq!(
            observed.load(Ordering::SeqCst),
            2,
            "the validator must see the flattened filter entries (router + load_balancer)"
        );
    }

    #[test]
    fn composition_validator_sees_entry_conditions_and_branch_chains() {
        const REQUEST_CONDITION: usize = 1 << 0;
        const RESPONSE_CONDITION: usize = 1 << 1;
        const BRANCH_CHAIN: usize = 1 << 2;

        let config = config_with_conditions_and_branch();
        let registry = FilterRegistry::with_builtins();
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_in_validator = Arc::clone(&seen);
        let (_registry_factory, composition) = ServerComposition::standard()
            .add_pipeline_validator(move |ctx| {
                let mut bits = 0;
                for entry in ctx.entries() {
                    if !entry.conditions.is_empty() {
                        bits |= REQUEST_CONDITION;
                    }
                    if !entry.response_conditions.is_empty() {
                        bits |= RESPONSE_CONDITION;
                    }
                    if entry.branch_chains.as_ref().is_some_and(|chains| !chains.is_empty()) {
                        bits |= BRANCH_CHAIN;
                    }
                }
                seen_in_validator.store(bits, Ordering::SeqCst);
                Ok(())
            })
            .into_parts();

        resolve_pipelines_with_composition(
            &config,
            &registry,
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        )
        .unwrap();

        assert_eq!(
            seen.load(Ordering::SeqCst),
            REQUEST_CONDITION | RESPONSE_CONDITION | BRANCH_CHAIN,
            "the validator must see request conditions, response conditions, and branch chains \
             on the flattened entries, not the husks left by build_with_chains"
        );
    }

    /// Extension holding a late-bound service reference, as a downstream
    /// pipeline extension would.
    struct ServiceBackedExtension {
        /// Reference declared through `ExtensionContext::reference`.
        service: ServiceRef<TestService>,
    }

    impl PipelineExtension for ServiceBackedExtension {
        fn prepare(&self, _extensions: &mut RequestExtensions) {
            // The reference resolves at request time; the extension only
            // holds it.
            let _active = self.service.get();
        }
    }

    #[test]
    fn add_service_factory_and_extension_context_reference_record_usage() {
        let config = Config::from_yaml(
            r#"
services:
  instances:
    svc:main:
      type: test_service
      label: main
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
        .unwrap();
        let (_registry_factory, composition) = ServerComposition::standard()
            .add_service_factory("test_service", TestServiceFactory::new(TestServiceControl::new()))
            .add_pipeline_extension_factory(|ctx| {
                let service = ctx.reference::<TestService>("svc:main")?;
                let ext: Box<dyn PipelineExtension> = Box::new(ServiceBackedExtension { service });
                Ok(ext)
            })
            .into_parts();

        let candidate = resolve_prepared_pipelines_with_composition(
            &config,
            &FilterRegistry::with_builtins(),
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        )
        .unwrap();

        let prepared = candidate.pipelines.get("web").expect("the listener pipeline resolves");
        assert!(
            prepared.usage.contains("svc:main"),
            "the extension's reference is recorded on the listener's usage set"
        );
        assert_eq!(
            candidate
                .usage
                .get("svc:main")
                .map(|listeners| listeners.contains("web")),
            Some(true),
            "the aggregated usage map maps the service to its referencing listener"
        );

        // The activated path owns no service runtime yet, so a
        // service-referencing listener fails closed there rather than
        // serving unbound references.
        let result = resolve_pipelines_with_composition(
            &config,
            &FilterRegistry::with_builtins(),
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        );
        let err = result
            .err()
            .expect("activation without a provisioned generation must fail closed")
            .to_string();
        assert!(
            err.contains("svc:main") && err.contains("listener 'web'"),
            "the failure names the listener and the unbindable service: {err}"
        );
    }

    #[test]
    fn duplicate_add_service_factory_surfaces_a_deterministic_error() {
        let config = valid_config();
        let control = TestServiceControl::new();
        let (_registry_factory, composition) = ServerComposition::standard()
            .add_service_factory("test_service", TestServiceFactory::new(control.clone()))
            .add_service_factory("test_service", TestServiceFactory::new(control))
            .into_parts();

        let result = resolve_pipelines_with_composition(
            &config,
            &FilterRegistry::with_builtins(),
            &empty_health_registry(),
            &empty_kv_stores(),
            &empty_session_stores(),
            &empty_slow_start_registry(),
            &empty_subrequest_client(),
            &composition,
            None,
        );
        let err = result
            .err()
            .expect("a duplicate factory registration must fail candidate resolution")
            .to_string();
        assert!(
            err.contains("already registered"),
            "the duplicate registration surfaces deterministically at resolution: {err}"
        );
    }

    #[test]
    fn each_runtime_hands_its_own_connector_to_policy_filters() {
        let shared = FilterRegistry::with_builtins();
        let client_a = empty_subrequest_client();
        let client_b = empty_subrequest_client();

        let registry_a = runtime_registry(&shared, &client_a);
        let registry_b = runtime_registry(&shared, &client_b);

        let held_a = registry_a
            .policy_connector()
            .expect("runtime A's connector must be handed to its policy filters");
        let held_b = registry_b
            .policy_connector()
            .expect("runtime B's connector must be handed to its policy filters");
        assert!(
            std::ptr::eq(held_a.connector(), client_a.connector().connector()),
            "runtime A's policy filters must share runtime A's pool"
        );
        assert!(
            std::ptr::eq(held_b.connector(), client_b.connector().connector()),
            "runtime B's policy filters must share runtime B's pool"
        );
        assert!(
            shared.policy_connector().is_none(),
            "the caller's registry must not pick up either runtime's connector"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Empty health registry for tests without health checks.
    fn empty_health_registry() -> HealthRegistry {
        Arc::new(HashMap::new())
    }

    /// Empty KV store registry for tests without KV stores.
    fn empty_kv_stores() -> praxis_core::kv::KvStoreRegistry {
        praxis_core::kv::KvStoreRegistry::new()
    }

    /// Empty session store registry for tests.
    fn empty_session_stores() -> Arc<praxis_filter::SessionStoreRegistry> {
        Arc::new(praxis_filter::SessionStoreRegistry::new())
    }

    /// Fresh slow-start registry for tests that do not exercise ramping.
    fn empty_slow_start_registry() -> Arc<praxis_filter::SlowStartRegistry> {
        Arc::new(praxis_filter::SlowStartRegistry::new())
    }

    /// Empty sub-request client for tests.
    fn empty_subrequest_client() -> SubRequestClient {
        SubRequestClient::new(crate::test_support::connector(8))
    }

    /// KV store registry with one test store.
    fn make_kv_registry() -> praxis_core::kv::KvStoreRegistry {
        let registry = praxis_core::kv::KvStoreRegistry::new();
        registry.get_or_create_memory("test");
        registry
    }

    /// Minimal valid config with one listener for pipeline tests.
    fn valid_config() -> Config {
        Config::from_yaml(
            r#"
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
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap()
    }

    /// Two-listener config for verifying per-listener composition behavior.
    fn two_listener_config() -> Config {
        Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
  - name: api
    address: "127.0.0.1:8081"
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

    /// Single-listener config whose chain carries request conditions,
    /// response conditions, and an (unconditional) branch chain. Used to prove
    /// the validator snapshot survives `build_with_chains()`, which drains all
    /// three off the entries while building the pipeline.
    fn config_with_conditions_and_branch() -> Config {
        Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: headers
        request_add:
          - name: "X-Conditional-Request"
            value: "on"
        conditions:
          - when:
              path_prefix: "/api/"
      - filter: headers
        response_set:
          - name: "X-Conditional-Response"
            value: "on"
        response_conditions:
          - when:
              status: [200]
      - filter: headers
        request_add:
          - name: "X-Branch-Parent"
            value: "on"
        branch_chains:
          - name: utility_branch
            chains:
              - name: utility_inline
                filters:
                  - filter: headers
                    request_add:
                      - name: "X-Branch-Applied"
                        value: "on"
      - filter: static_response
        status: 200
"#,
        )
        .unwrap()
    }

    /// Config that sets `runtime.subrequest_max_connections` and
    /// `runtime.subrequest_circuit_breaker`, for exercising the
    /// connector-wiring contract (issue #994).
    fn config_with_circuit_breaker() -> Config {
        Config::from_yaml(
            r#"
runtime:
  subrequest_max_connections: 7
  subrequest_circuit_breaker:
    consecutive_failures: 5
    recovery_window_secs: 30
    half_open_timeout_secs: 30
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
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["10.0.0.1:80"]
"#,
        )
        .unwrap()
    }
}
