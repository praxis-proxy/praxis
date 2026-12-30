// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Server bootstrap: protocol registration and startup.
//!
//! This module owns the server lifecycle from initial config load through protocol
//! registration to the blocking run call. Entry points expose progressively more
//! control: [`try_run_server`] uses built-in filters, [`try_run_server_with_registry`]
//! lets you inject custom filters, and [`try_run_server_with_composition`] exposes the
//! full composition API for downstream pipeline extensions and validators. Each returns
//! once the server has shut down so the caller's tracing guard can flush; the
//! `run_server*` counterparts exit the process instead.

use std::{
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use praxis_core::{
    ServerRuntime as _,
    backend::Runtime,
    config::{Config, ConfigFile, LogOutput, ProtocolKind, RuntimeConfig},
    health::HealthRegistry,
    logging::LogLevelState,
    server::ShutdownFuture,
    subrequest::SubRequestClient,
};
use praxis_filter::FilterRegistry;
use praxis_protocol::{
    CertWatcherShutdowns, ListenerPipelines, Protocol as _,
    backend::{Http, Tcp},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

pub use crate::startup_checks::check_root_privilege;
#[cfg(test)]
use crate::startup_checks::insecure_warn;
#[cfg(not(feature = "admin-api"))]
use crate::startup_checks::warn_admin_configured_without_feature;
#[cfg(feature = "experimental")]
use crate::startup_checks::warn_experimental_features;
#[cfg(not(feature = "policy-engine"))]
use crate::startup_checks::warn_policy_filter_without_feature;
#[cfg(feature = "path-normalization")]
use crate::startup_checks::{warn_kept_escaped_slashes, warn_unchecked_path_rules};
use crate::{
    composition::{PipelineComposition, RegistryContext, ServerComposition},
    pipelines::resolve_pipeline_candidate,
    startup_checks::{
        enforce_root_check, fips_blocker, warn_insecure_key_permissions, warn_insecure_log_file_permissions,
        warn_insecure_options, warn_insecure_sink_file_permissions, warn_overload_gauges_without_exporter,
    },
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// How often the sub-request circuit breaker eviction loop runs.
const CIRCUIT_EVICTION_INTERVAL: Duration = Duration::from_secs(300); // 5 min

/// How long a healthy breaker must sit idle before eviction.
const CIRCUIT_IDLE_THRESHOLD: Duration = Duration::from_secs(600); // 10 min

/// Maximum total wait for server-owned background threads during cleanup.
const BACKGROUND_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

// -----------------------------------------------------------------------------
// Crypto Provider
// -----------------------------------------------------------------------------

/// Install the rustls crypto provider and, when the deployment requires FIPS
/// mode (`PRAXIS_REQUIRE_FIPS`), refuse to start unless it is in effect.
///
/// Must run before anything constructs a listener or an upstream connector.
/// The backend builds its upstream connectors while the proxy *service* is
/// created, which is earlier than it looks, so this is the first statement of
/// server startup rather than something done just before serving.
///
/// Fails the process if no provider ends up installed. There is no fallback:
/// rustls' implicit one is compiled out by the Pingora fork's
/// `custom-provider` feature, and quietly substituting a provider nobody
/// selected is precisely the failure this guards against. A provider an
/// embedder installed first is only warned about, unless FIPS is required:
/// for a FIPS build the provider *is* the compliance boundary, so starting
/// without the intended one is worse than not starting.
pub fn install_crypto_provider() {
    try_install_crypto_provider().unwrap_or_else(|err| fatal(&err));
}

/// [`install_crypto_provider`], returning the refusal instead of exiting.
fn try_install_crypto_provider() -> Result<(), String> {
    praxis_tls::provider::install();
    check_provider_installed()?;

    let status = praxis_tls::provider::status();
    info!(
        provider = status.name,
        provider_fips = status.provider_fips,
        kernel_fips = ?status.kernel_fips,
        crypto_policy = ?status.crypto_policy,
        fips_required = praxis_tls::provider::required(),
        "installed rustls crypto provider"
    );

    if praxis_tls::provider::required() {
        let unmet = status.unmet();
        if !unmet.is_empty() {
            return Err(format!(
                "{} is set but FIPS mode is not in effect: {}",
                praxis_tls::provider::REQUIRE_FIPS_ENV,
                unmet.join("; ")
            ));
        }
    }
    Ok(())
}

/// Refuse when no provider is installed; warn when a provider other than the
/// compiled-in one serves TLS.
fn check_provider_installed() -> Result<(), String> {
    // No fallback: rustls' implicit provider is compiled out, so with none
    // installed every TLS config would fail to build.
    if !praxis_tls::provider::any_installed() {
        return Err(format!(
            "failed to install the {} crypto provider; refusing to start",
            praxis_tls::provider::name()
        ));
    }

    // An embedder may install its own provider first. That is its choice
    // unless FIPS is required, where `Status::unmet` refuses to start.
    if !praxis_tls::provider::installed() {
        warn!(
            expected = praxis_tls::provider::name(),
            "another crypto provider was installed first and will serve every TLS connection"
        );
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Startup Security Checks
// -----------------------------------------------------------------------------

/// Everything that must happen before any listener or connector exists: the
/// crypto provider install first, then the root, insecure-option and
/// file-permission checks.
fn run_startup_checks(config: &Config) -> Result<(), StartupError> {
    try_install_crypto_provider()?;
    run_startup_security_checks(config)
}

/// Root, insecure-option, and file-permission checks before the server starts.
///
/// Config validation already warned about each active insecure option, but
/// that ran before [`init_tracing`] could install the configured subscriber,
/// so the warning is repeated here so file, JSON and `OTel` sinks record it at
/// startup as well as on every reload. Listener path-rule warnings are
/// emitted here, after the subscriber is installed, and again on reload.
///
/// [`init_tracing`]: praxis_core::logging::init_tracing
fn run_startup_security_checks(config: &Config) -> Result<(), StartupError> {
    #[cfg(feature = "experimental")]
    warn_experimental_features();
    #[cfg(not(feature = "admin-api"))]
    warn_admin_configured_without_feature(config);
    enforce_root_check(config)?;
    warn_insecure_options(config);
    #[cfg(feature = "path-normalization")]
    warn_kept_escaped_slashes(config);
    #[cfg(feature = "path-normalization")]
    warn_unchecked_path_rules(config, "");
    init_runtime_limits(&config.runtime);
    if let Some(limit) = crate::fd_limit::apply(config) {
        praxis_core::fd::init(limit, config.runtime.shed_on_fd_pressure);
    }
    warn_insecure_key_permissions(config);
    warn_insecure_log_file_permissions(config);
    warn_insecure_sink_file_permissions(config);
    warn_overload_gauges_without_exporter(config);
    crate::startup_checks::warn_overload_memory_limit(
        config.runtime.max_memory_bytes,
        praxis_core::overload::finite_cgroup_memory_limit(),
    );
    Ok(())
}

// -----------------------------------------------------------------------------
// Config Path Resolution
// -----------------------------------------------------------------------------

/// Resolve the config file path without loading the config.
///
/// Returns `Some` if an explicit path was given or `praxis.yaml`
/// exists in the working directory. Returns `None` when using the
/// built-in default (no file to watch).
///
/// ```
/// let path = praxis::resolve_config_path(None);
/// // Returns None if ./praxis.yaml doesn't exist.
/// ```
pub fn resolve_config_path(explicit: Option<&str>) -> Option<PathBuf> {
    ConfigFile::resolve_path(explicit)
}

// -----------------------------------------------------------------------------
// Server
// -----------------------------------------------------------------------------

/// Error that stops the server from starting.
pub type StartupError = Box<dyn std::error::Error + Send + Sync>;

/// Standard server entry point with built-in filters only.
///
/// This convenience wrapper builds pipelines from the built-in filter registry and runs the
/// server. Use [`try_run_server_with_registry`] when you need custom filters beyond the
/// built-ins, or [`try_run_server_with_composition`] when you need downstream pipeline
/// extensions or validators.
///
/// # Security: Root Check
///
/// On Unix, this function refuses to start if the effective UID is 0 (root). Set
/// `insecure_options.allow_root: true` in the configuration to override. Prefer
/// `CAP_NET_BIND_SERVICE` or a reverse proxy for low-port binding.
///
/// Config is owned for the server's lifetime.
///
/// # Errors
///
/// See [`try_run_server_with_composition`].
#[expect(clippy::allow_attributes, reason = "lint is platform/config-dependent")]
#[allow(clippy::needless_pass_by_value, reason = "server owns config")]
pub fn try_run_server(
    config: Config,
    config_file: Option<ConfigFile>,
    log_level: Option<Arc<LogLevelState>>,
) -> Result<(), StartupError> {
    try_run_server_with_composition(config, ServerComposition::standard(), config_file, log_level)
}

/// Build filter pipelines from the given registry, register protocols and run the server.
///
/// Use this variant when you need custom filters beyond the built-ins (e.g. via [`register_filters!`]).
///
/// Assumes tracing is already initialized. Blocks until the server shuts down.
///
/// Config is owned for the server's lifetime.
///
/// # Errors
///
/// See [`try_run_server_with_composition`].
///
/// [`register_filters!`]: praxis_filter::register_filters
#[expect(clippy::allow_attributes, reason = "lint is platform/config-dependent")]
#[allow(clippy::needless_pass_by_value, reason = "server owns config")]
pub fn try_run_server_with_registry(
    config: Config,
    registry: FilterRegistry,
    config_file: Option<ConfigFile>,
    log_level: Option<Arc<LogLevelState>>,
) -> Result<(), StartupError> {
    try_run_server_with_composition(
        config,
        ServerComposition::with_registry(registry),
        config_file,
        log_level,
    )
}

/// Build filter pipelines from a [`ServerComposition`], register protocols and
/// run the server.
///
/// This is the composition-aware entry point that owns the full server
/// lifecycle; [`try_run_server`] and [`try_run_server_with_registry`] are thin
/// convenience wrappers over it. The composition describes how the downstream
/// filter registry is built, which pipeline extensions are attached to each
/// per-listener pipeline, and which read-only validators gate pipeline
/// construction. The same composition is carried into the hot-reload watcher so
/// downstream extensions and validators are re-applied on every reload.
///
/// Assumes tracing is already initialized. Blocks until the server shuts
/// down, then returns so the caller's tracing guard can flush buffered logs
/// and spans.
///
/// `config_file` is the file `config` was parsed from, as read by
/// [`ConfigFile::read`]; the watcher watches its path and baselines its
/// change detection on the text it carries, so an edit that lands while the
/// server is still starting is applied by the first watcher pass. Pass
/// `None` to run without hot reload.
///
/// Config validation warns about active `insecure_options` while the config
/// is loaded, which is before the configured subscriber can exist: load it
/// under [`with_bootstrap_logging`] so those warnings reach stderr. The
/// startup checks here repeat them under the configured subscriber so the
/// log sink records them too.
///
/// Config is owned for the server's lifetime.
///
/// # Errors
///
/// Returns an error, before any listener is served, if a startup check
/// fails (crypto provider, root privilege), the filter registry or pipelines
/// cannot be built, or a protocol cannot be registered.
///
/// [`with_bootstrap_logging`]: praxis_core::logging::with_bootstrap_logging
#[expect(clippy::allow_attributes, reason = "lint is platform/config-dependent")]
#[allow(clippy::needless_pass_by_value, reason = "server owns config")]
pub fn try_run_server_with_composition(
    config: Config,
    composition: ServerComposition,
    config_file: Option<ConfigFile>,
    log_level: Option<Arc<LogLevelState>>,
) -> Result<(), StartupError> {
    try_run_server_with_composition_and_shutdown(config, composition, config_file, log_level, None)
}

/// Run one server invocation with an optional caller-controlled shutdown.
#[expect(clippy::too_many_lines, reason = "startup registration and lifecycle orchestration")]
#[expect(clippy::allow_attributes, reason = "lint is platform/config-dependent")]
#[allow(clippy::needless_pass_by_value, reason = "server owns config")]
fn try_run_server_with_composition_and_shutdown(
    config: Config,
    composition: ServerComposition,
    config_file: Option<ConfigFile>,
    log_level: Option<Arc<LogLevelState>>,
    shutdown: Option<ShutdownFuture>,
) -> Result<(), StartupError> {
    run_startup_checks(&config)?;

    #[cfg(feature = "admin-api")]
    let stats_started_at = Instant::now();

    // Install before startup instrumentation emits metrics. `/api/stats` reads
    // this recorder even when only the admin API listener is configured.
    // Label selection is installed first and never changed: a gauge guard
    // acquired before a change and released after it would increment one
    // series and decrement another, stranding both.
    praxis_protocol::http::metrics::install_metric_labels(config.metrics.labels.clone());

    #[cfg(feature = "admin-api")]
    let prometheus_recorder = (config.admin.address.is_some() || config.admin.metrics_address.is_some())
        .then(praxis_protocol::backend::admin::install_prometheus_admin_recorder);

    #[cfg(feature = "runtime-services")]
    let (composition, runtime_services) = {
        let mut composition = composition;
        let runtime_services = composition.take_runtime_services();
        (composition, runtime_services)
    };
    let (mut state, registry) = build_server_state(&config, composition, log_level)?;
    let tasks = state
        .tasks
        .take()
        .ok_or_else(|| std::io::Error::other("server task owner missing"))?;
    #[cfg(feature = "config-reload")]
    let mut tasks = tasks;

    info!(backend = praxis_core::backend::NAME, "initializing server");
    let mut server = Runtime::from_config(&config);
    #[cfg(feature = "runtime-services")]
    server.add_runtime_services(runtime_services);
    let cert_shutdowns = register_protocols(&mut server, &config, &state.pipelines)?;
    #[cfg(feature = "admin-api")]
    register_admin_endpoints(
        &mut server,
        &config,
        Arc::clone(&state.health_registry),
        &state,
        prometheus_recorder,
        stats_started_at,
    );

    #[cfg(feature = "config-reload")]
    {
        tasks.watcher = spawn_watcher(config_file, config, registry, state);
    }
    // Without the config-reload feature there is no file watcher; consume the
    // now-unused startup values so the server still runs, just without reload.
    #[cfg(not(feature = "config-reload"))]
    drop((config_file, config, registry, state));

    info!("starting server");
    #[cfg(any(feature = "runtime-services", feature = "udp-proxy"))]
    let lifecycle = server.lifecycle();
    match shutdown {
        Some(signal) => server.run_with_shutdown(signal),
        None => server.run_until_shutdown(),
    }
    info!("server stopped");
    cert_shutdowns.shutdown();
    drop(tasks);
    // Request handling has stopped; give direct access-log sinks a brief,
    // bounded window to flush records still queued for their writer threads
    // before the process exits.
    praxis_filter::shutdown_access_log_sinks(ACCESS_LOG_SINK_DRAIN_TIMEOUT);
    #[cfg(any(feature = "runtime-services", feature = "udp-proxy"))]
    if let praxis_core::server::RuntimeServicesStatus::StartupFailed(name) = lifecycle.runtime_services_status() {
        return Err(format!("required runtime service '{name}' failed before startup completed").into());
    }
    Ok(())
}

/// Bounded time [`try_run_server_with_composition`] waits for access-log sink
/// writers to flush and exit at shutdown. Short so a stalled sink cannot hold
/// the process open, matching the sinks' best-effort, drop-on-overflow contract.
const ACCESS_LOG_SINK_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

// -----------------------------------------------------------------------------
// Never-Returning Entry Points
// -----------------------------------------------------------------------------

/// [`try_run_server`] for callers that never expect control back.
///
/// Exits the process with `0` after a graceful shutdown and, via [`fatal`],
/// with `1` on a startup failure, so the caller's destructors never run and a
/// tracing guard held by the caller does not flush. Prefer [`try_run_server`]
/// and return its result from `main` so buffered logs and spans are flushed.
///
/// `config_path` is read here, after `config` was parsed from it, to seed the
/// reload watcher's baseline; an edit that lands in between is adopted as the
/// baseline without being applied. Callers that want that window closed read
/// the file once with [`ConfigFile::read`] and pass it to the `try_` variant.
///
/// Config is owned for the server's lifetime (never returns).
pub fn run_server(config: Config, config_path: Option<PathBuf>, log_level: Option<Arc<LogLevelState>>) -> ! {
    exit_with(try_run_server(config, config_path.map(read_for_watch), log_level))
}

/// [`try_run_server_with_registry`] for callers that never expect control back.
///
/// Exits the process and reads `config_path` late as [`run_server`] does;
/// prefer the `try_` variant so the caller's tracing guard flushes.
///
/// Config is owned for the server's lifetime (never returns).
pub fn run_server_with_registry(
    config: Config,
    registry: FilterRegistry,
    config_path: Option<PathBuf>,
    log_level: Option<Arc<LogLevelState>>,
) -> ! {
    exit_with(try_run_server_with_registry(
        config,
        registry,
        config_path.map(read_for_watch),
        log_level,
    ))
}

/// [`try_run_server_with_composition`] for callers that never expect control
/// back.
///
/// Exits the process and reads `config_path` late as [`run_server`] does;
/// prefer the `try_` variant so the caller's tracing guard flushes.
///
/// Config is owned for the server's lifetime (never returns).
pub fn run_server_with_composition(
    config: Config,
    composition: ServerComposition,
    config_path: Option<PathBuf>,
    log_level: Option<Arc<LogLevelState>>,
) -> ! {
    exit_with(try_run_server_with_composition(
        config,
        composition,
        config_path.map(read_for_watch),
        log_level,
    ))
}

/// Read `path` for the watcher on behalf of the never-returning entry points,
/// which only have the path.
///
/// A file that cannot be read now is still watched: an empty baseline makes
/// the watcher's startup pre-check re-read and reload it, which is what the
/// zero hash of a failed late read used to do.
fn read_for_watch(path: PathBuf) -> ConfigFile {
    ConfigFile::read(&path).unwrap_or_else(|err| {
        warn!(
            path = %path.display(),
            error = %err,
            "config file could not be re-read for the reload watcher; the first watcher pass will retry"
        );
        ConfigFile {
            path,
            content: String::new(),
        }
    })
}

/// Exit the process with the outcome of a `try_run_server*` call: `0` after a
/// graceful shutdown, `1` through [`fatal`] on a startup failure.
#[expect(clippy::exit, reason = "the never-returning entry points exit here by contract")]
fn exit_with(outcome: Result<(), StartupError>) -> ! {
    match outcome {
        Ok(()) => std::process::exit(0),
        Err(err) => fatal(&err),
    }
}

// -----------------------------------------------------------------------------
// Server State
// -----------------------------------------------------------------------------

/// Owns every health-check thread, including generations started by reload.
pub(crate) struct HealthTaskLifecycle {
    /// Each omitted listener shares a cancellation guard with the other
    /// bound listeners still using the same generation.
    #[cfg(feature = "config-reload")]
    retained: Mutex<std::collections::BTreeMap<String, Arc<tokio_util::sync::DropGuard>>>,
    /// Cancels both current and future child generations on server return.
    root: CancellationToken,
    /// Handles retained until a bounded cleanup or reaped after reload.
    handles: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl HealthTaskLifecycle {
    /// Create the parent cancellation scope for health generations.
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(feature = "config-reload")]
            retained: Mutex::default(),
            root: CancellationToken::new(),
            handles: Mutex::new(Vec::new()),
        }
    }

    /// Create a health generation that inherits server shutdown.
    pub(crate) fn new_token(&self) -> CancellationToken {
        self.root.child_token()
    }

    /// Keep old probes until the last bound slot using them gets a replacement.
    #[cfg(feature = "config-reload")]
    pub(crate) fn retain_probes(
        &self,
        previous: CancellationToken,
        live: &ListenerPipelines,
        candidate: &ListenerPipelines,
    ) {
        let previous = Arc::new(previous.drop_guard());
        let mut retained = self.retained.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for name in live.listener_names() {
            if candidate.get(name).is_some() {
                retained.remove(name);
            } else if !retained.contains_key(name)
                && live
                    .get(name)
                    .is_some_and(|slot| slot.load().health_registry().is_some())
            {
                retained.insert(name.to_owned(), Arc::clone(&previous));
            }
        }
    }

    /// Retain a health thread and reap completed earlier generations.
    pub(crate) fn track(&self, handle: std::thread::JoinHandle<()>) {
        let finished = {
            let mut handles = self.handles.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.root.is_cancelled() {
                drop(handles);
                let deadline = Instant::now()
                    .checked_add(BACKGROUND_DRAIN_TIMEOUT)
                    .unwrap_or_else(Instant::now);
                join_background_thread(handle, deadline, "health check runtime after shutdown");
                return;
            }
            let (finished, mut running): (Vec<_>, Vec<_>) = std::mem::take(&mut *handles)
                .into_iter()
                .partition(std::thread::JoinHandle::is_finished);
            running.push(handle);
            *handles = running;
            finished
        };
        for old in finished {
            if old.join().is_err() {
                warn!(
                    runtime = "health check runtime",
                    "background runtime panicked after reload"
                );
            }
        }
    }

    /// Cancel every health generation and drain its recorded threads.
    fn stop_until(&self, deadline: Instant) {
        self.root.cancel();
        let handles = {
            let mut guard = self.handles.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            join_background_thread(handle, deadline, "health check runtime");
        }
    }
}

/// Cancels and joins work that belongs to one returning server invocation.
struct ServerBackgroundTasks {
    /// All startup and reloaded health threads.
    health: Arc<HealthTaskLifecycle>,
    /// Periodic samplers and circuit eviction runtime.
    housekeeping: Option<(CancellationToken, std::thread::JoinHandle<()>)>,
    /// Configuration watcher runtime, started after protocol registration.
    watcher: Option<ConfigWatcher>,
    /// Background job runtime, if `jobs:` is configured.
    #[cfg(feature = "jobs-config")]
    job_runtime: Option<crate::jobs::JobRuntime>,
}

impl Drop for ServerBackgroundTasks {
    fn drop(&mut self) {
        let deadline = Instant::now()
            .checked_add(BACKGROUND_DRAIN_TIMEOUT)
            .unwrap_or_else(Instant::now);
        self.health.root.cancel();
        if let Some((shutdown, _handle)) = self.housekeeping.as_ref() {
            shutdown.cancel();
        }
        if let Some(mut watcher) = self.watcher.take() {
            watcher.stop_until(deadline);
        }
        if let Some((shutdown, handle)) = self.housekeeping.take() {
            shutdown.cancel();
            join_background_thread(handle, deadline, "housekeeping runtime");
        }
        #[cfg(feature = "jobs-config")]
        if let Some(ref mut runtime) = self.job_runtime {
            runtime.stop(deadline);
        }
        self.health.stop_until(deadline);
    }
}

/// Join an already-stopped background thread without exceeding the deadline.
#[expect(
    clippy::disallowed_methods,
    reason = "synchronous Drop polls thread completion within one deadline"
)]
pub(crate) fn join_background_thread(handle: std::thread::JoinHandle<()>, deadline: Instant, name: &'static str) {
    while !handle.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())));
    }
    if handle.is_finished() {
        if handle.join().is_err() {
            warn!(runtime = name, "background runtime panicked during shutdown");
        }
    } else {
        warn!(
            runtime = name,
            "background runtime did not stop within cleanup deadline"
        );
    }
}

/// State built during server initialization and shared with the file watcher for hot reload.
///
/// This struct holds everything the hot-reload watcher needs to rebuild pipelines and swap them
/// atomically without restarting the server: the current pipeline set, health registries,
/// KV/session stores (preserved across reloads so filter state survives), and the downstream
/// composition that tells the watcher how to rebuild pipelines on each config change.
#[cfg_attr(
    not(feature = "config-reload"),
    expect(dead_code, reason = "several fields feed only the config-reload watcher")
)]
struct ServerState {
    /// Resolved filter pipelines per listener.
    pipelines: Arc<ListenerPipelines>,

    /// Hot-swappable listener metadata for admin `/api/pipelines`.
    listener_meta: praxis_protocol::http::health::ListenerMetaStore,

    /// Hot-swappable cluster metadata for admin `/api/stats`.
    cluster_meta: praxis_protocol::http::health::ClusterMetaStore,

    /// KV store registry.
    kv_stores: praxis_core::kv::KvStoreRegistry,

    /// Session store registry, preserved across reloads.
    session_stores: Arc<praxis_filter::SessionStoreRegistry>,

    /// Slow-start ramp registry, preserved across reloads.
    slow_start_registry: Arc<praxis_filter::SlowStartRegistry>,

    /// Shared sub-request client for iterative sub-requests.
    subrequest_client: SubRequestClient,

    /// Job submission handle shared with pipelines.
    #[cfg(feature = "jobs-config")]
    job_handle: Option<praxis_filter::jobs::JobHandle>,

    /// Health check cancellation token.
    health_shutdown: Arc<Mutex<CancellationToken>>,

    /// Root cancellation and handles for all health generations.
    health_lifecycle: Arc<HealthTaskLifecycle>,

    /// Startup task owner, moved out before the backend runtime runs.
    tasks: Option<ServerBackgroundTasks>,

    /// Runtime log-level overlay state for admin API and reload.
    log_level: Option<Arc<LogLevelState>>,

    /// Downstream pipeline extensions and validators, re-applied on reload.
    pipeline_composition: PipelineComposition,
    /// Startup health registry used by the admin service.
    #[cfg(feature = "admin-api")]
    health_registry: HealthRegistry,
}

/// Assemble the registry and pipeline rules for a startup or validation candidate.
fn resolve_composition(
    config: &Config,
    composition: ServerComposition,
    validation_only: bool,
) -> Result<(SubRequestClient, FilterRegistry, PipelineComposition), StartupError> {
    // Offline candidates need the serving circuit-breaker and admission settings, but never dial.
    let subrequest_client = if validation_only {
        crate::pipelines::build_subrequest_client_with(
            config,
            praxis_core::subrequest::SubRequestConnector::for_validation,
        )?
    } else {
        crate::pipelines::build_subrequest_client(config)?
    };

    // Build the downstream registry once, from immutable server context, then
    // reuse it across reloads. The factory is synchronous and side-effect-free.
    let (registry_factory, pipeline_composition) = composition.into_parts();
    let registry = registry_factory(&RegistryContext::new(&subrequest_client))?.with_validation_only(validation_only);
    if praxis_tls::provider::required()
        && let Some(reason) = fips_blocker(&registry)
    {
        return Err(reason.into());
    }

    Ok((subrequest_client, registry, pipeline_composition))
}

/// Validate a configuration using the standard server composition.
///
/// # Errors
///
/// Returns an error if the registry, pipelines, or listener groups are invalid.
pub fn validate_config(config: &mut Config) -> Result<(), StartupError> {
    validate_config_with_composition(config, ServerComposition::standard())
}

/// Normalize the supplied configuration in place, then validate the same pipeline candidate as startup without starting
/// server-owned runtime tasks or registering listeners.
///
/// Built-in policy filters compile policy documents without initializing
/// plugins or starting dispatch workers, and access-log filters do not open
/// their configured sinks. Registry, extension, and custom filter factories
/// still run and should perform no network I/O during validation.
///
/// # Errors
///
/// Returns an error if the composition, pipelines, or listener groups are invalid.
pub fn validate_config_with_composition(
    config: &mut Config,
    composition: ServerComposition,
) -> Result<(), StartupError> {
    config.validate()?;
    validate_parsed_config_pipelines(config, composition)
}

/// Validate pipeline construction for a configuration already checked by [`Config::validate`].
///
/// # Errors
///
/// Returns an error if a composition rule, pipeline or listener group is invalid.
pub fn validate_parsed_config_pipelines(config: &Config, composition: ServerComposition) -> Result<(), StartupError> {
    try_install_crypto_provider()?;
    let (client, registry, pipeline) = resolve_composition(config, composition, true)?;
    let slow_start_registry = Arc::new(praxis_filter::SlowStartRegistry::new());
    let _generation = slow_start_registry.enter_generation();
    resolve_pipeline_candidate(
        config,
        &registry,
        &praxis_core::kv::KvStoreRegistry::new(),
        &Arc::new(praxis_filter::SessionStoreRegistry::new()),
        &slow_start_registry,
        &client,
        &pipeline,
        None,
    )?;
    Ok(())
}

/// Build filter pipelines, health checks, and registries.
///
/// Returns the assembled [`ServerState`] together with the [`FilterRegistry`]
/// built from the composition. The registry is handed to the caller so it can
/// be carried into the reload watcher (which rebuilds pipelines from the same
/// registry).
#[expect(
    clippy::too_many_lines,
    reason = "pipeline resolution, health spawn, and state assembly"
)]
fn build_server_state(
    config: &Config,
    composition: ServerComposition,
    log_level: Option<Arc<LogLevelState>>,
) -> Result<(ServerState, FilterRegistry), StartupError> {
    info!("building filter pipelines");
    let kv_stores = praxis_core::kv::KvStoreRegistry::new();

    let (subrequest_client, registry, pipeline_composition) = resolve_composition(config, composition, false)?;
    #[cfg(not(feature = "policy-engine"))]
    warn_policy_filter_without_feature(&registry);

    #[cfg(feature = "jobs-config")]
    let (job_runtime, job_handle) = config
        .jobs
        .as_ref()
        .map(crate::jobs::JobRuntime::start)
        .transpose()?
        .unzip();

    let session_stores = Arc::new(praxis_filter::SessionStoreRegistry::new());
    let slow_start_registry = Arc::new(praxis_filter::SlowStartRegistry::new());
    let slow_start_generation = slow_start_registry.enter_generation();
    let candidate = resolve_pipeline_candidate(
        config,
        &registry,
        &kv_stores,
        &session_stores,
        &slow_start_registry,
        &subrequest_client,
        &pipeline_composition,
        #[cfg(feature = "jobs-config")]
        job_handle.as_ref(),
        #[cfg(not(feature = "jobs-config"))]
        None,
    )?;
    // First installed generation. A reload publishes its own only after the
    // last fallible step, immediately before the pipeline swap.
    slow_start_generation.commit();
    let pipelines = Arc::new(candidate.pipelines);

    let listener_meta = praxis_protocol::http::health::new_listener_meta_store(
        praxis_protocol::http::health::listener_meta_from_config(config),
    );
    let cluster_meta = praxis_protocol::http::health::new_cluster_meta_store(
        praxis_protocol::http::health::cluster_meta_from_config(config),
    );

    let health_lifecycle = Arc::new(HealthTaskLifecycle::new());
    let health_shutdown = Arc::new(Mutex::new(health_lifecycle.new_token()));
    if let Some(handle) = spawn_health_check_tasks(
        config,
        Arc::clone(&candidate.health_registry),
        &health_shutdown,
        subrequest_client.upstream_ca(),
    ) {
        health_lifecycle.track(handle);
    }
    let tasks = ServerBackgroundTasks {
        health: Arc::clone(&health_lifecycle),
        housekeeping: spawn_housekeeping_tasks(
            &config.runtime,
            &subrequest_client,
            praxis_core::fd::usage().is_some(),
            pipelines.overload(),
        ),
        watcher: None,
        #[cfg(feature = "jobs-config")]
        job_runtime,
    };

    let state = ServerState {
        pipelines,
        listener_meta,
        cluster_meta,
        kv_stores,
        session_stores,
        slow_start_registry,
        subrequest_client,
        #[cfg(feature = "jobs-config")]
        job_handle,
        health_shutdown,
        health_lifecycle,
        #[cfg(feature = "admin-api")]
        health_registry: candidate.health_registry,
        tasks: Some(tasks),
        log_level,
        pipeline_composition,
    };

    Ok((state, registry))
}

// -----------------------------------------------------------------------------
// Protocol Registration
// -----------------------------------------------------------------------------

/// Stops certificate watchers if a later protocol registration fails.
#[derive(Default)]
struct RegistrationWatcherRollback {
    /// Watchers started by successfully registered protocols.
    senders: Vec<tokio::sync::watch::Sender<bool>>,
    /// Disarmed only after every protocol registered successfully.
    committed: bool,
}

impl RegistrationWatcherRollback {
    /// Transfer successful registrations to the server lifetime owner.
    fn finish(mut self) -> CertWatcherShutdowns {
        self.committed = true;
        CertWatcherShutdowns::new(std::mem::take(&mut self.senders))
    }
}

impl Drop for RegistrationWatcherRollback {
    fn drop(&mut self) {
        if !self.committed {
            for sender in &self.senders {
                if sender.send(true).is_err() {
                    debug!("certificate watcher already stopped during registration rollback");
                }
            }
        }
    }
}

/// Register HTTP and TCP protocol handlers with the backend runtime.
///
/// Only registers the protocols actually used by the config (skips HTTP registration if no
/// HTTP listeners exist). Returns cert watcher shutdown handles so the server can stop file
/// watches on exit.
fn register_protocols(
    server: &mut Runtime,
    config: &Config,
    pipelines: &ListenerPipelines,
) -> Result<CertWatcherShutdowns, praxis_core::errors::ProxyError> {
    register_protocols_with(
        server,
        config,
        pipelines,
        |runtime, config, pipelines| Box::new(Http).register(runtime, config, pipelines),
        |runtime, config, pipelines| Box::new(Tcp).register(runtime, config, pipelines),
    )
}

/// Register both protocols while retaining the first protocol's watcher
/// senders if the second registration fails.
fn register_protocols_with<FHttp, FTcp>(
    server: &mut Runtime,
    config: &Config,
    pipelines: &ListenerPipelines,
    register_http: FHttp,
    register_tcp: FTcp,
) -> Result<CertWatcherShutdowns, praxis_core::errors::ProxyError>
where
    FHttp: FnOnce(
        &mut Runtime,
        &Config,
        &ListenerPipelines,
    ) -> Result<Vec<tokio::sync::watch::Sender<bool>>, praxis_core::errors::ProxyError>,
    FTcp: FnOnce(
        &mut Runtime,
        &Config,
        &ListenerPipelines,
    ) -> Result<Vec<tokio::sync::watch::Sender<bool>>, praxis_core::errors::ProxyError>,
{
    let mut rollback = RegistrationWatcherRollback::default();

    if config
        .listeners
        .iter()
        .any(|listener| listener.protocol == ProtocolKind::Http)
    {
        let shutdowns = register_http(server, config, pipelines)?;
        rollback.senders.extend(shutdowns);
    }

    if config
        .listeners
        .iter()
        .any(|listener| listener.protocol == ProtocolKind::Tcp)
    {
        let shutdowns = register_tcp(server, config, pipelines)?;
        rollback.senders.extend(shutdowns);
    }

    #[cfg(feature = "udp-proxy")]
    if config.listeners.iter().any(|listener| listener.protocol.is_udp()) {
        rollback
            .senders
            .extend(Box::new(praxis_protocol::udp::Udp).register(server, config, pipelines)?);
    }
    Ok(rollback.finish())
}

/// Spawn the config file watcher for hot reload if a config path is available.
///
/// The watcher monitors the config file and all referenced documents (external filter configs,
/// policy files, etc.), debounces writes, validates the new config, rebuilds pipelines, and
/// swaps them atomically via `ArcSwap` so in-flight requests see one consistent generation.
/// Listener topology changes cannot be applied dynamically and are logged as warnings; a
/// protocol switch on a bound listener rejects the whole reload.
#[cfg(feature = "config-reload")]
fn spawn_watcher(
    config_file: Option<ConfigFile>,
    config: Config,
    registry: FilterRegistry,
    state: ServerState,
) -> Option<ConfigWatcher> {
    let params = watcher_params(config_file, config, registry, state)?;
    let shutdown = params.shutdown.clone();
    Some(ConfigWatcher {
        shutdown,
        pipelines: Arc::clone(&params.pipelines),
        thread: Some(crate::watcher::spawn_config_watcher(params)),
    })
}

/// Revoke live state and bound shutdown even if downstream reload code stalls.
struct ConfigWatcher {
    /// Stop accepting reload events before joining the watcher.
    shutdown: CancellationToken,
    /// Publication gate cleared before waiting for the thread.
    #[cfg(feature = "config-reload")]
    pipelines: Arc<crate::reload::WatcherReloadTarget>,
    /// Thread whose staged build may outlive cancellation if downstream code stalls.
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ConfigWatcher {
    fn drop(&mut self) {
        self.stop_until(
            Instant::now()
                .checked_add(Duration::from_secs(1))
                .unwrap_or_else(Instant::now),
        );
    }
}

impl ConfigWatcher {
    /// Revoke publication before sharing the server owner's cleanup deadline.
    fn stop_until(&mut self, deadline: Instant) {
        self.shutdown.cancel();
        #[cfg(feature = "config-reload")]
        self.pipelines.stop();
        if let Some(thread) = self.thread.take() {
            join_background_thread(thread, deadline, "config watcher");
        }
    }
}

/// Assemble the watcher's parameters, or `None` when there is no config file to watch.
#[cfg(feature = "config-reload")]
fn watcher_params(
    config_file: Option<ConfigFile>,
    config: Config,
    registry: FilterRegistry,
    state: ServerState,
) -> Option<crate::watcher::WatcherParams> {
    let ConfigFile { path, content } = config_file?;
    // Documents the configured filters read, asked of the pipelines that were just
    // built rather than reconstructed here: building a filter to interrogate it
    // would load its document and open network connections as a side effect.
    let referenced_files = state.pipelines.referenced_files();

    // The startup hash must cover the same set the reload gate covers, or the first
    // event after startup would see a hash mismatch that is an artifact of the two
    // being computed differently.
    //
    // The main config is hashed from the text that was parsed, not re-read here:
    // building pipelines can take a while (JWKS fetches and the like), and an edit
    // landing meanwhile would otherwise become the baseline, so the watcher's
    // startup pre-check would find nothing to reload while the old config runs.
    // Referenced documents are still read here, because their set is only known
    // once the pipelines exist and filters do not report the bytes they loaded.
    // An edit to one between its filter loading it and this read is therefore
    // missed until the next change to any watched file triggers a reload.
    let initial_content_hash = crate::watcher::composite_hash(&content, &referenced_files);
    Some(crate::watcher::WatcherParams {
        config_path: path,
        health_shutdown: state.health_shutdown,
        health_lifecycle: Some(state.health_lifecycle),
        initial_content_hash,
        initial_config: config,
        kv_stores: state.kv_stores,
        listener_meta: state.listener_meta,
        cluster_meta: state.cluster_meta,
        session_stores: state.session_stores,
        slow_start_registry: state.slow_start_registry,
        pipelines: Arc::new(crate::reload::WatcherReloadTarget::new(state.pipelines)),
        referenced_files,
        registry: Arc::new(registry),
        shutdown: CancellationToken::new(),
        subrequest_client: state.subrequest_client,
        #[cfg(feature = "jobs-config")]
        job_handle: state.job_handle,
        #[cfg(not(feature = "jobs-config"))]
        job_handle: None,
        log_level: state.log_level,
        pipeline_composition: state.pipeline_composition,
    })
}

// -----------------------------------------------------------------------------
// Admin
// -----------------------------------------------------------------------------

/// Register admin/health endpoints on the backend runtime.
#[cfg(feature = "admin-api")]
#[expect(
    clippy::too_many_arguments,
    reason = "admin wiring needs registry, meta stores, and metrics"
)]
#[expect(clippy::too_many_lines, reason = "registering the independent management services")]
fn register_admin_endpoints(
    server: &mut Runtime,
    config: &Config,
    health_registry: HealthRegistry,
    state: &ServerState,
    prometheus_recorder: Option<praxis_protocol::backend::admin::PrometheusAdminRecorder>,
    stats_started_at: Instant,
) {
    use praxis_protocol::backend::admin;

    if let Some(admin_addr) = &config.admin.address {
        admin::add_admin_api(
            server,
            admin_addr,
            admin::AdminEndpointOptions {
                health_registry: Some(Arc::clone(&health_registry)),
                kv_registry: Some(state.kv_stores.clone()),
                pipelines: Some((Arc::clone(&state.pipelines), Arc::clone(&state.listener_meta))),
                log_level: state.log_level.clone(),
                stats: Some(admin::StatsAdminState {
                    started_at: stats_started_at,
                    version: crate::version::process_version_info(),
                    listener_meta: Arc::clone(&state.listener_meta),
                    cluster_meta: Arc::clone(&state.cluster_meta),
                }),
                verbose: config.admin.verbose,
            },
        );
    }

    if let Some(prometheus_recorder) = prometheus_recorder {
        admin::add_prometheus_upkeep(server, prometheus_recorder);
    }

    if let Some(metrics_addr) = &config.admin.metrics_address {
        let lifecycle = server.lifecycle();
        admin::add_health_endpoint_with_pipelines_and_policy(
            server,
            metrics_addr,
            Some(health_registry),
            config.admin.verbose,
            Some((Arc::clone(&state.pipelines), Arc::clone(&state.listener_meta))),
            config.admin.readiness,
            Some(lifecycle),
        );
    }
}

// -----------------------------------------------------------------------------
// Runtime Limits
// -----------------------------------------------------------------------------

/// Initialize global connection and memory limits from runtime config.
///
/// Called before pipeline construction so limits gate the entire server lifecycle. Connection
/// limits guard against resource exhaustion from too many concurrent clients; memory thresholds
/// enable pressure monitoring and backpressure. The memory monitor takes its first sample here;
/// [`spawn_housekeeping_tasks`] keeps it current once the server state is built.
fn init_runtime_limits(runtime: &RuntimeConfig) {
    if let Some(max) = runtime.max_connections {
        praxis_protocol::connections::init_global_limit(usize::try_from(max).unwrap_or(usize::MAX));
        info!(max_connections = max, "global connection limit enabled");
    }

    if let Some(threshold) = runtime.max_memory_bytes {
        praxis_core::memory::init(threshold);
        info!(
            threshold_mib = threshold / 1_048_576,
            "memory pressure monitoring enabled"
        );
    }
}

// -----------------------------------------------------------------------------
// Background Tasks
// -----------------------------------------------------------------------------

/// A periodic loop that runs until its server invocation stops.
type HousekeepingLoop = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Spawn `fut` on a dedicated thread running its own current-thread
/// tokio runtime.
///
/// Server startup runs before the backend runtime is built, so no
/// reactor is registered on the calling thread and a bare
/// `tokio::spawn` would panic; the health checks and the housekeeping
/// loops get their own thread and runtime instead.
fn spawn_on_dedicated_runtime<F>(runtime_name: &'static str, fut: F) -> std::thread::JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    #[cfg(test)]
    let observation = background_observation::capture();
    std::thread::spawn(move || {
        #[cfg(test)]
        let _observation = background_observation::start(runtime_name, observation);
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(err) => {
                tracing::error!(runtime = runtime_name, error = %err, "failed to start background runtime");
                return;
            },
        };
        rt.block_on(fut);
    })
}

/// Per-invocation observations inherited by actual background threads in tests.
#[cfg(test)]
pub(crate) mod background_observation {
    use std::{cell::RefCell, sync::mpsc::Sender};

    /// Actual background-thread entry and completion, after its runtime drops.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Event {
        /// The named background thread started executing.
        Started(&'static str),
        /// The named thread's runtime and tasks have been dropped.
        Stopped(&'static str),
    }

    thread_local! {
        /// Invocation-scoped observer, explicitly inherited across thread spawns.
        static CURRENT: RefCell<Option<Sender<Event>>> = const { RefCell::new(None) };
    }

    /// Restore the previous invocation observer when its scope ends.
    pub(crate) struct Scope(Option<Sender<Event>>);

    impl Drop for Scope {
        fn drop(&mut self) {
            CURRENT.with(|current| *current.borrow_mut() = self.0.take());
        }
    }

    /// Scope observations to this invocation and its spawned descendants.
    pub(crate) fn scope(observer: Option<Sender<Event>>) -> Scope {
        Scope(CURRENT.with(|current| current.replace(observer)))
    }

    /// Capture the caller's invocation observer before crossing a thread boundary.
    pub(crate) fn capture() -> Option<Sender<Event>> {
        CURRENT.with(|current| current.borrow().clone())
    }

    /// Report actual completion and restore the thread's previous observer.
    pub(crate) struct Observation {
        /// Runtime name used to match starts with completions.
        name: &'static str,
        /// Invocation receiving this thread's observations.
        observer: Option<Sender<Event>>,
        /// Keeps the observer installed for descendant health generations.
        _scope: Scope,
    }

    impl Drop for Observation {
        fn drop(&mut self) {
            if let Some(observer) = &self.observer {
                _ = observer.send(Event::Stopped(self.name));
            }
        }
    }

    /// Observe a real thread before creating its runtime, so completion follows teardown.
    pub(crate) fn start(name: &'static str, observer: Option<Sender<Event>>) -> Observation {
        let scoped = scope(observer.clone());
        if let Some(sender) = &observer {
            _ = sender.send(Event::Started(name));
        }
        Observation {
            name,
            observer,
            _scope: scoped,
        }
    }
}

/// Spawn background health check tasks on a dedicated tokio runtime.
///
/// The owner cancels the token on return and joins the thread within its
/// cleanup deadline. Reload replaces the token for each health generation.
///
/// [`CancellationToken`]: tokio_util::sync::CancellationToken
#[expect(clippy::expect_used, reason = "fatal")]
fn spawn_health_check_tasks(
    config: &Config,
    registry: HealthRegistry,
    health_shutdown: &Arc<Mutex<CancellationToken>>,
    upstream_ca: Option<Arc<praxis_tls::CachedCaCerts>>,
) -> Option<std::thread::JoinHandle<()>> {
    if registry.is_empty() {
        return None;
    }

    let shutdown = health_shutdown.lock().expect("health shutdown lock").clone();
    // The runner probes only health-checked clusters; routing-only
    // cluster trees need not be cloned into the health thread.
    let clusters: Vec<praxis_core::config::Cluster> = config
        .clusters
        .iter()
        .filter(|cluster| cluster.health_check.is_some())
        .cloned()
        .collect();

    Some(spawn_on_dedicated_runtime("health check runtime", async move {
        praxis_protocol::http::health::runner::spawn_health_checks_with_ca(
            &clusters,
            &registry,
            &shutdown,
            upstream_ca.as_deref(),
        );
        shutdown.cancelled().await;
    }))
}

/// Run the periodic loops `runtime` asks for on one shared dedicated runtime.
///
/// Descriptor tracking, memory limits, and the sub-request circuit breaker
/// are startup-only, so their loops share one owned runtime until shutdown.
/// Nothing is spawned when none of them is active.
fn spawn_housekeeping_tasks(
    runtime: &RuntimeConfig,
    client: &SubRequestClient,
    track_fds: bool,
    signal: Arc<praxis_core::overload::Signal>,
) -> Option<(CancellationToken, std::thread::JoinHandle<()>)> {
    if runtime.overload_gauges && runtime.overload_actions && cfg!(feature = "overload-actions") {
        signal.update(praxis_core::overload::EngagedActions::default(), 0.0);
    }
    let loops = housekeeping_loops(runtime, client, track_fds, Arc::clone(&signal));
    if loops.is_empty() {
        return None;
    }

    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let gauges_enabled = runtime.overload_gauges;
    let handle = spawn_on_dedicated_runtime("housekeeping runtime", async move {
        let mut tasks = tokio::task::JoinSet::new();
        for task in loops {
            tasks.spawn(task);
        }
        token.cancelled().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        reset_overload_actions(&signal, gauges_enabled);
    });
    Some((shutdown, handle))
}

/// The periodic loops `runtime` asks for: the descriptor sampler when
/// `track_fds` (the descriptor monitor is initialized), the memory pressure
/// sampler when `max_memory_bytes` is set, the circuit breaker eviction when
/// `subrequest_circuit_breaker` is, and overload pressure gauges when
/// `overload_gauges` is set.
fn housekeeping_loops(
    runtime: &RuntimeConfig,
    client: &SubRequestClient,
    track_fds: bool,
    signal: Arc<praxis_core::overload::Signal>,
) -> Vec<HousekeepingLoop> {
    let mut loops = Vec::new();
    if track_fds {
        loops.push(fd_sampler_loop());
    }
    if runtime.max_memory_bytes.is_some() {
        loops.push(memory_sampler_loop());
    }
    if runtime.subrequest_circuit_breaker.is_some() {
        loops.push(circuit_eviction_loop(client.clone()));
    }
    if runtime.overload_gauges {
        let actions_enabled = runtime.overload_actions && cfg!(feature = "overload-actions");
        loops.push(overload_gauge_loop(runtime, actions_enabled, signal));
    }
    loops
}

/// Keep the descriptor sample current, so the per-request check reads an
/// atomic instead of `/proc`, and publish it as gauges.
fn fd_sampler_loop() -> HousekeepingLoop {
    Box::pin(async {
        loop {
            praxis_core::fd::refresh();
            if let Some(usage) = praxis_core::fd::usage() {
                praxis_protocol::http::metrics::set_process_fd_gauges(usage);
            }
            tokio::time::sleep(praxis_core::fd::sample_interval()).await;
        }
    })
}

/// Sample and publish pressure, log transitions, and optionally apply actions.
fn overload_gauge_loop(
    runtime: &RuntimeConfig,
    actions_enabled: bool,
    signal: Arc<praxis_core::overload::Signal>,
) -> HousekeepingLoop {
    let bands = runtime.overload_thresholds;
    let heap_max_bytes = runtime.max_memory_bytes;
    let purge_enabled = runtime.overload_purge;
    Box::pin(async move {
        let mut monitor = praxis_core::overload::Monitor::with_bands(bands);
        let mut tracker = praxis_core::overload::TransitionTracker::default();
        let mut prev_actions = praxis_core::overload::EngagedActions::default();
        let mut purge = None;
        log_overload_mode(actions_enabled);

        loop {
            overload_sample_delay().await;
            prev_actions = sample_overload(
                &mut monitor,
                &mut tracker,
                prev_actions,
                heap_max_bytes,
                (signal.as_ref(), actions_enabled.then_some(&mut purge), purge_enabled),
            )
            .await;
        }
    })
}

/// Count observations at least one period apart after a delayed tick.
fn overload_sample_delay() -> tokio::time::Sleep {
    tokio::time::sleep(praxis_core::overload::SAMPLE_INTERVAL)
}

/// One overload sample: publish pressure, log transitions, and apply actions.
async fn sample_overload(
    monitor: &mut praxis_core::overload::Monitor,
    tracker: &mut praxis_core::overload::TransitionTracker,
    prev_actions: praxis_core::overload::EngagedActions,
    heap_max_bytes: Option<usize>,
    control: (
        &praxis_core::overload::Signal,
        Option<&mut Option<tokio::task::JoinHandle<bool>>>,
        bool,
    ),
) -> praxis_core::overload::EngagedActions {
    let (signal, purge, purge_enabled) = control;
    let pressures = monitor.observe(overload_inputs(heap_max_bytes));
    let action_pressures = monitor.action_pressures(pressures);
    tracker.track_cpu_source(action_pressures.cpu.is_some());
    for (resource, pressure) in pressures.iter() {
        praxis_protocol::http::metrics::set_overload_pressure(resource, pressure, signal.id());
    }
    for transition in tracker.update(pressures, monitor.raw_saturated()) {
        log_pressure_transition(&transition);
    }
    let Some(purge) = purge else {
        return prev_actions;
    };
    let callback: Option<fn() -> bool> =
        praxis_core::overload::heap_purge_available().then_some(praxis_core::overload::run_heap_purge);
    apply_overload_actions(
        action_pressures,
        tracker,
        prev_actions,
        (purge, purge_enabled, callback),
        signal,
    )
    .await
}

/// Counts the sampler already has. Kernel files are read inside `observe`.
fn overload_inputs(heap_max_bytes: Option<usize>) -> praxis_core::overload::Inputs {
    praxis_core::overload::Inputs {
        heap_max_bytes: heap_max_bytes.and_then(|bytes| u64::try_from(bytes).ok()),
        connections: praxis_protocol::connections::global_usage()
            .and_then(|(used, limit)| Some((u64::try_from(used).ok()?, u64::try_from(limit).ok()?))),
        file_descriptors: praxis_core::fd::usage().map(|usage| (usage.open, usage.limit)),
    }
}

/// In-flight task, runtime switch, and injected allocator callback availability.
type PurgeControl<'task> = (
    &'task mut Option<tokio::task::JoinHandle<bool>>,
    bool,
    Option<fn() -> bool>,
);

/// Update the request-path signal, publish action gauges, and purge the heap.
async fn apply_overload_actions(
    pressures: praxis_core::overload::Pressures,
    tracker: &praxis_core::overload::TransitionTracker,
    prev_actions: praxis_core::overload::EngagedActions,
    purge: PurgeControl<'_>,
    signal: &praxis_core::overload::Signal,
) -> praxis_core::overload::EngagedActions {
    let (purge, purge_enabled, callback) = purge;
    let mut actions = praxis_core::overload::EngagedActions::from_pressures(pressures, tracker, prev_actions);
    actions.purge_heap = poll_heap_purge(actions.purge_heap && purge_enabled, purge, callback).await;
    publish_overload_actions(actions, signal, tracker.action_pressures(pressures).peak());
    log_action_changes(prev_actions, actions);
    actions
}

/// Publish one consistent action state to request handlers and Prometheus.
fn publish_overload_actions(
    actions: praxis_core::overload::EngagedActions,
    signal: &praxis_core::overload::Signal,
    pressure: f64,
) {
    signal.update(actions, pressure);
    for action in ["scale_timeouts", "scale_idle_timeout"] {
        praxis_protocol::http::metrics::set_overload_action(action, signal.is_scaling(), signal.id());
    }
    praxis_protocol::http::metrics::set_overload_action("refuse_before_tls", actions.fail_readiness, signal.id());
    for (action, engaged) in actions.iter() {
        praxis_protocol::http::metrics::set_overload_action(action, engaged, signal.id());
    }
}

/// Clear the owning controller's gauges before its metric slot can be reused.
fn reset_overload_actions(signal: &praxis_core::overload::Signal, gauges_enabled: bool) {
    if gauges_enabled {
        for resource in ["cgroup_memory", "heap", "cpu", "connections", "file_descriptors"] {
            praxis_protocol::http::metrics::set_overload_pressure(resource, 0.0, signal.id());
        }
    }
    if signal.is_enabled() {
        publish_overload_actions(praxis_core::overload::EngagedActions::default(), signal, 0.0);
    }
    signal.clear();
}

/// Collect completed purge work without blocking samplers or queuing purges.
async fn poll_heap_purge(
    requested: bool,
    task: &mut Option<tokio::task::JoinHandle<bool>>,
    callback: Option<fn() -> bool>,
) -> bool {
    let mut succeeded = false;
    if task.as_ref().is_some_and(tokio::task::JoinHandle::is_finished)
        && let Some(completed) = task.take()
    {
        succeeded = completed.await.unwrap_or(false);
    }
    if requested
        && task.is_none()
        && let Some(callback) = callback
    {
        *task = Some(tokio::task::spawn_blocking(callback));
    }
    succeeded
}

/// Startup line so operators can see whether actions are on.
fn log_overload_mode(actions_enabled: bool) {
    if actions_enabled {
        info!("overload pressure gauges and actions enabled");
    } else {
        info!("overload pressure gauges enabled");
    }
}

/// Log when an action engages or disengages.
fn log_action_changes(prev: praxis_core::overload::EngagedActions, next: praxis_core::overload::EngagedActions) {
    for ((action, was_engaged), (_, is_engaged)) in prev.iter().zip(next.iter()) {
        if was_engaged == is_engaged {
            continue;
        }
        if is_engaged {
            warn!(action, "overload action engaged");
        } else {
            info!(action, "overload action disengaged");
        }
    }
}

/// Emit a log line for a pressure state transition.
fn log_pressure_transition(tr: &praxis_core::overload::Transition) {
    use praxis_core::overload::PressureState;
    match tr.to {
        PressureState::Saturated => {
            warn!(
                resource = tr.resource,
                pressure = %PressureDisplay(tr.pressure),
                "overload pressure saturated"
            );
        },
        PressureState::Scaling => {
            info!(
                resource = tr.resource,
                pressure = %PressureDisplay(tr.pressure),
                "overload pressure scaling"
            );
        },
        PressureState::Idle => {
            info!(
                resource = tr.resource,
                pressure = %PressureDisplay(tr.pressure),
                "overload pressure cleared"
            );
        },
    }
}

/// Format a pressure value to two decimal places without allocating.
struct PressureDisplay(f64);

impl std::fmt::Display for PressureDisplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:.2}", self.0)
    }
}

/// Keep the memory pressure sample current, so the per-request check reads
/// an atomic instead of `/proc`.
fn memory_sampler_loop() -> HousekeepingLoop {
    Box::pin(async {
        let mut interval = tokio::time::interval(praxis_core::memory::SAMPLE_INTERVAL);
        interval.tick().await; // init took the first sample

        loop {
            interval.tick().await;
            praxis_core::memory::refresh();
        }
    })
}

/// Evict sub-request circuit breakers that have been healthy and idle for
/// [`CIRCUIT_IDLE_THRESHOLD`], once every [`CIRCUIT_EVICTION_INTERVAL`], so
/// the breaker map does not grow without bound as sub-request targets shift.
fn circuit_eviction_loop(client: SubRequestClient) -> HousekeepingLoop {
    Box::pin(async move {
        let mut interval = tokio::time::interval(CIRCUIT_EVICTION_INTERVAL);
        interval.tick().await; // skip immediate first tick

        loop {
            interval.tick().await;
            let evicted = client.evict_idle_circuits(CIRCUIT_IDLE_THRESHOLD);
            if evicted > 0 {
                debug!(evicted, "circuit breaker: evicted idle entries");
            }
        }
    })
}

// -----------------------------------------------------------------------------
// Utility Functions
// -----------------------------------------------------------------------------

/// Print a fatal error to stderr and exit the process.
///
/// For failures before tracing is initialized, and for the never-returning
/// `run_server*` entry points that keep exit-on-failure as their contract:
/// exiting here skips the tracing guard's flush. Failures on the `try_` path
/// return to `main`, which reports them with [`report_fatal`].
#[expect(
    clippy::print_stderr,
    clippy::exit,
    reason = "fatal error output before runtime is available"
)]
pub fn fatal(err: &dyn std::fmt::Display) -> ! {
    eprintln!("fatal: {err}");
    std::process::exit(1)
}

/// Report a fatal error through tracing, returning the exit code for `main`
/// to return.
///
/// Unlike [`fatal`] this does not exit, so the caller's tracing guard still
/// drops and flushes the logged error. Only reachable once tracing is
/// initialized, so the error line already reaches the configured sink; it is
/// echoed to stderr as well only when that sink is a file, which the operator
/// cannot see from the terminal that started the process.
///
/// ```
/// use praxis_core::config::LogOutput;
///
/// let code = praxis::report_fatal(&"listener bind failed", LogOutput::Stderr);
/// assert_eq!(code, std::process::ExitCode::FAILURE);
/// ```
#[expect(clippy::print_stderr, reason = "fatal error output")]
pub fn report_fatal(err: &dyn std::fmt::Display, log_output: LogOutput) -> std::process::ExitCode {
    tracing::error!(error = %err, "fatal error; exiting");
    if log_output == LogOutput::File {
        eprintln!("fatal: {err}");
    }
    std::process::ExitCode::FAILURE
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
    use tracing_subscriber::Layer as _;

    use super::*;

    #[test]
    fn root_uid_without_override_returns_error() {
        let result = check_root_privilege(false, 0);
        assert!(result.is_some(), "UID 0 without allow_root should return an error");
        let msg = result.unwrap();
        assert!(
            msg.contains("refuses to run as root"),
            "error message should explain the refusal"
        );
    }

    #[test]
    fn root_uid_with_override_returns_none() {
        let result = check_root_privilege(true, 0);
        assert!(result.is_none(), "UID 0 with allow_root should be allowed");
    }

    #[test]
    fn non_root_uid_returns_none() {
        let result = check_root_privilege(false, 1000);
        assert!(result.is_none(), "non-root UID should always be allowed");
    }

    #[test]
    fn non_root_uid_with_override_returns_none() {
        let result = check_root_privilege(true, 1000);
        assert!(result.is_none(), "non-root UID with allow_root should be allowed");
    }

    #[test]
    fn error_message_suggests_alternatives() {
        let msg = check_root_privilege(false, 0).unwrap();
        assert!(
            msg.contains("CAP_NET_BIND_SERVICE"),
            "should suggest CAP_NET_BIND_SERVICE"
        );
        assert!(
            msg.contains("insecure_options.allow_root: true"),
            "should mention the config override"
        );
    }

    #[test]
    fn resolve_config_path_explicit() {
        let path = resolve_config_path(Some("/tmp/test.yaml"));
        assert_eq!(
            path,
            Some(PathBuf::from("/tmp/test.yaml")),
            "explicit path should be returned as-is"
        );
    }

    #[test]
    fn resolve_config_path_none_no_file() {
        let path = resolve_config_path(None);
        if std::path::Path::new("praxis.yaml")
            .symlink_metadata()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            assert!(path.is_none(), "should return None when praxis.yaml does not exist");
        }
    }

    // -------------------------------------------------------------------------
    // insecure_warn
    // -------------------------------------------------------------------------

    #[test]
    fn insecure_warn_inactive_does_not_panic() {
        insecure_warn(false, "test_option: this should not panic");
    }

    #[test]
    fn insecure_warn_active_does_not_panic() {
        insecure_warn(true, "test_option: active warning");
    }

    // -------------------------------------------------------------------------
    // Startup errors
    // -------------------------------------------------------------------------

    #[test]
    fn crypto_provider_installs_without_fips_requirement() {
        let result = try_install_crypto_provider();
        assert!(
            result.is_ok() || praxis_tls::provider::required(),
            "install should succeed unless FIPS is required: {result:?}"
        );
    }

    /// Serving must initialize sinks even if an embedder previously used its registry for validation.
    #[test]
    fn serving_reenables_access_log_sinks() {
        praxis_tls::provider::install();
        let dir = tempfile::tempdir().expect("temporary log directory");
        let path = dir.path().join("access.log");
        let registry = FilterRegistry::with_builtins().with_validation_only(true);
        let (_, serving, _) = resolve_composition(
            &minimal_config("static_response"),
            ServerComposition::with_registry(registry),
            false,
        )
        .expect("serving registry");
        let sink = serde_yaml::to_value(serde_json::json!({"sink": {"type": "file", "path": path}}))
            .expect("sink configuration");
        serving.create("access_log", &sink).expect("serving sink");
        assert!(path.exists(), "serving must open the configured sink");
    }

    #[test]
    fn build_server_state_returns_registry_factory_error() {
        praxis_tls::provider::install();
        let config = minimal_config("static_response");
        let composition = ServerComposition::with_registry_factory(|_| Err("registry unavailable".into()));
        let err = build_server_state(&config, composition, None)
            .err()
            .expect("a failing registry factory should be returned, not exit");
        assert!(
            err.to_string().contains("registry unavailable"),
            "factory error should propagate: {err}"
        );
    }

    #[test]
    fn build_server_state_returns_pipeline_error() {
        praxis_tls::provider::install();
        let config = minimal_config("no_such_filter");
        let err = build_server_state(&config, ServerComposition::standard(), None)
            .err()
            .expect("an unknown filter should be returned, not exit");
        assert!(
            err.to_string().contains("no_such_filter"),
            "pipeline error should name the filter: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn register_protocols_returns_tls_error() {
        praxis_tls::provider::install();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let key_path = dir.path().join("key.pem");
        let cert_path = dir.path().join("cert.pem");
        std::fs::write(&key_path, "fake-key").expect("write key");
        std::fs::write(&cert_path, "fake-cert").expect("write cert");
        let config = config_with_tls(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        let (state, _registry) =
            build_server_state(&config, ServerComposition::standard(), None).expect("pipelines should build");
        let mut server = Runtime::from_config(&config);
        let err = register_protocols(&mut server, &config, &state.pipelines)
            .err()
            .expect("an unloadable certificate should be returned, not exit");
        assert!(
            err.to_string().contains("TLS"),
            "registration error should come from TLS setup: {err}"
        );
    }

    #[test]
    fn http_then_tcp_registration_failure_stops_cert_watchers() {
        let mut config = minimal_config("static_response");
        let mut tcp = config.listeners.first().expect("HTTP listener").clone();
        tcp.name = "tcp".to_owned();
        tcp.protocol = ProtocolKind::Tcp;
        config.listeners.push(tcp);
        let pipelines = ListenerPipelines::new(std::collections::HashMap::new());
        let mut runtime = Runtime::from_config(&config);
        let (failed_sender, failed_receiver) = tokio::sync::watch::channel(false);

        let result = register_protocols_with(
            &mut runtime,
            &config,
            &pipelines,
            move |_, _, _| Ok(vec![failed_sender]),
            |_, _, _| {
                Err(praxis_core::errors::ProxyError::Config(
                    "TCP registration failed".to_owned(),
                ))
            },
        );
        assert!(result.is_err(), "the TCP registration error must propagate");
        assert!(
            *failed_receiver.borrow(),
            "HTTP watcher must receive shutdown when later TCP registration fails"
        );

        let (success_sender, success_receiver) = tokio::sync::watch::channel(false);
        let shutdowns = register_protocols_with(
            &mut runtime,
            &config,
            &pipelines,
            move |_, _, _| Ok(vec![success_sender]),
            |_, _, _| Ok(Vec::new()),
        )
        .expect("both protocol registrations should succeed");
        assert!(
            !*success_receiver.borrow(),
            "success transfers the live watcher unchanged"
        );
        shutdowns.shutdown();
        assert!(*success_receiver.borrow(), "returning-server cleanup stops the watcher");
    }

    #[test]
    fn try_run_server_returns_startup_error_instead_of_exiting() {
        let config = Config::from_yaml(&format!(
            "{}insecure_options:\n  allow_root: true\n",
            minimal_yaml("static_response")
        ))
        .expect("config should parse");
        let composition = ServerComposition::with_registry_factory(|_| Err("registry unavailable".into()));
        let err = try_run_server_with_composition(config, composition, None, None)
            .expect_err("startup failure should return to the caller");
        assert!(
            err.to_string().contains("registry unavailable") || praxis_tls::provider::required(),
            "startup error should propagate unless FIPS is required and unmet: {err}"
        );
    }

    #[test]
    fn report_fatal_logs_through_tracing_and_fails() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let errors = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&errors);
        let layer = tracing_subscriber::filter::filter_fn(|metadata| *metadata.level() == tracing::Level::ERROR);
        let subscriber = tracing_subscriber::registry().with(CountLayer(counter).with_filter(layer));
        let code =
            tracing::subscriber::with_default(subscriber, || report_fatal(&"listener bind failed", LogOutput::Stderr));
        assert_eq!(
            code,
            std::process::ExitCode::FAILURE,
            "fatal report should fail the process"
        );
        assert_eq!(
            errors.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "fatal error should be logged through tracing once"
        );
    }

    // -------------------------------------------------------------------------
    // init_runtime_limits
    // -------------------------------------------------------------------------

    #[test]
    fn init_runtime_limits_no_limits_does_not_panic() {
        init_runtime_limits(&RuntimeConfig::default());
    }

    #[test]
    fn init_runtime_limits_with_memory_does_not_panic() {
        init_runtime_limits(&memory_limited_runtime());
    }

    // -------------------------------------------------------------------------
    // warn_insecure_key_permissions (Unix)
    // -------------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn key_permissions_restrictive_no_warning() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::TempDir::new().expect("tempdir");
        let key_path = dir.path().join("key.pem");
        let cert_path = dir.path().join("cert.pem");
        std::fs::write(&key_path, "fake-key").expect("write key");
        std::fs::write(&cert_path, "fake-cert").expect("write cert");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

        let config = config_with_tls(cert_path.to_str().expect("cert"), key_path.to_str().expect("key"));
        warn_insecure_key_permissions(&config);
    }

    #[cfg(unix)]
    #[test]
    fn key_permissions_permissive_does_not_panic() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::TempDir::new().expect("tempdir");
        let key_path = dir.path().join("key.pem");
        let cert_path = dir.path().join("cert.pem");
        std::fs::write(&key_path, "fake-key").expect("write key");
        std::fs::write(&cert_path, "fake-cert").expect("write cert");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        let config = config_with_tls(cert_path.to_str().expect("cert"), key_path.to_str().expect("key"));
        warn_insecure_key_permissions(&config);
    }

    #[cfg(unix)]
    #[test]
    fn key_permissions_missing_file_does_not_panic() {
        let config = config_with_tls("/nonexistent/cert.pem", "/nonexistent/key.pem");
        warn_insecure_key_permissions(&config);
    }

    #[test]
    fn init_runtime_limits_with_max_connections_does_not_panic() {
        let runtime = RuntimeConfig {
            max_connections: Some(1024),
            ..Default::default()
        };
        init_runtime_limits(&runtime);
    }

    #[test]
    fn dedicated_runtime_runs_the_future() {
        let (tx, rx) = std::sync::mpsc::channel::<u8>();
        let handle = spawn_on_dedicated_runtime("test runtime", async move {
            tx.send(7).expect("send completion marker");
        });
        let received = rx.recv_timeout(Duration::from_secs(5));
        assert_eq!(received.ok(), Some(7), "the future must run on the dedicated runtime");
        handle.join().expect("test runtime must exit");
    }

    #[test]
    fn health_check_tasks_skip_empty_registry() {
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
"#;
        let config = Config::from_yaml(yaml).expect("test config should parse");
        let registry: HealthRegistry = Arc::new(std::collections::HashMap::new());
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let handle = spawn_health_check_tasks(&config, registry, &health_shutdown, None);
        assert!(handle.is_none(), "empty health registry must not spawn a thread");
    }

    #[test]
    fn health_check_tasks_spawn_for_health_checked_clusters() {
        let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
insecure_options:
  allow_private_endpoints: true
  allow_private_health_checks: true
clusters:
  - name: pool
    endpoints:
      - "127.0.0.1:1"
    health_check:
      type: tcp
      interval_ms: 60000
      timeout_ms: 1000
      healthy_threshold: 1
      unhealthy_threshold: 2
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: pool
      - filter: load_balancer
        clusters:
          - name: pool
            endpoints:
              - "127.0.0.1:1"
"#;
        let config = Config::from_yaml(yaml).expect("test config should parse");
        let registry = praxis_core::health::build_health_registry(&config.clusters);
        assert!(!registry.is_empty(), "health-checked clusters must register");
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let handle = spawn_health_check_tasks(&config, registry, &health_shutdown, None)
            .expect("health-checked cluster must spawn a runtime");
        health_shutdown.lock().expect("health shutdown lock").cancel();
        handle.join().expect("health runtime must exit on cancellation");
    }

    #[test]
    fn housekeeping_loops_follow_the_runtime_config() {
        let client = SubRequestClient::new(crate::test_support::connector(1));
        assert!(
            housekeeping_loops(&RuntimeConfig::default(), &client, false, Arc::default()).is_empty(),
            "no limit configured and no descriptor tracking means no housekeeping loop"
        );
        assert_eq!(
            housekeeping_loops(&RuntimeConfig::default(), &client, true, Arc::default()).len(),
            1,
            "descriptor tracking alone needs only its sampler"
        );
        assert_eq!(
            housekeeping_loops(&memory_limited_runtime(), &client, false, Arc::default()).len(),
            1,
            "a memory limit alone needs only the sampler"
        );
        assert_eq!(
            housekeeping_loops(&fully_limited_runtime(), &client, true, Arc::default()).len(),
            3,
            "descriptors, memory, and a circuit breaker each need their own loop"
        );
        let gauges = RuntimeConfig {
            overload_gauges: true,
            ..RuntimeConfig::default()
        };
        assert_eq!(
            housekeeping_loops(&gauges, &client, false, Arc::default()).len(),
            1,
            "overload gauges are their own loop and do not shed load"
        );
    }

    #[test]
    fn housekeeping_tasks_spawn_without_panicking() {
        let client = SubRequestClient::new(crate::test_support::connector(1));
        assert!(
            spawn_housekeeping_tasks(&RuntimeConfig::default(), &client, false, Arc::default()).is_none(),
            "default runtime needs no housekeeping thread"
        );
        let (shutdown, handle) = spawn_housekeeping_tasks(&fully_limited_runtime(), &client, true, Arc::default())
            .expect("limited runtime needs housekeeping");
        shutdown.cancel();
        handle.join().expect("housekeeping runtime must exit on cancellation");
    }

    #[test]
    fn server_shutdown_stops_owned_tasks() {
        let health = Arc::new(HealthTaskLifecycle::new());
        let late_generation = Arc::clone(&health);
        let (exited_tx, exited_rx) = std::sync::mpsc::channel::<&'static str>();
        let health_token = health.new_token();
        let health_exit = exited_tx.clone();
        health.track(spawn_on_dedicated_runtime("test health", async move {
            health_token.cancelled().await;
            health_exit.send("health").expect("health completion marker");
        }));
        let watcher_token = CancellationToken::new();
        let watcher_wait = watcher_token.clone();
        let watcher_exit = exited_tx.clone();
        let watcher = spawn_on_dedicated_runtime("test watcher", async move {
            watcher_wait.cancelled().await;
            watcher_exit.send("watcher").expect("watcher completion marker");
        });
        let housekeeping_token = CancellationToken::new();
        let housekeeping_wait = housekeeping_token.clone();
        let housekeeping = spawn_on_dedicated_runtime("test housekeeping", async move {
            housekeeping_wait.cancelled().await;
            exited_tx.send("housekeeping").expect("housekeeping completion marker");
        });
        drop(ServerBackgroundTasks {
            health,
            housekeeping: Some((housekeeping_token, housekeeping)),
            watcher: Some(ConfigWatcher {
                shutdown: watcher_token,
                #[cfg(feature = "config-reload")]
                pipelines: Arc::new(crate::reload::WatcherReloadTarget::new(Arc::new(
                    ListenerPipelines::new(std::collections::HashMap::default()),
                ))),
                thread: Some(watcher),
            }),
            #[cfg(feature = "jobs-config")]
            job_runtime: None,
        });

        let exited: std::collections::HashSet<_> = std::iter::repeat_with(|| {
            exited_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("owned runtime must exit")
        })
        .take(3)
        .collect();
        assert_eq!(
            exited,
            std::collections::HashSet::from(["health", "housekeeping", "watcher"])
        );
        assert!(
            late_generation.new_token().is_cancelled(),
            "health generations created after cleanup inherit cancellation"
        );
        let (late_exit, late_done) = std::sync::mpsc::channel();
        let late_token = late_generation.new_token();
        late_generation.track(spawn_on_dedicated_runtime("late health", async move {
            late_token.cancelled().await;
            late_exit.send(()).expect("late health completion marker");
        }));
        late_done
            .recv_timeout(Duration::from_secs(1))
            .expect("late health runtime must exit after inherited cancellation");
        drop(ServerBackgroundTasks {
            health: Arc::new(HealthTaskLifecycle::new()),
            housekeeping: None,
            watcher: None,
            #[cfg(feature = "jobs-config")]
            job_runtime: None,
        });
    }

    #[test]
    fn server_cancels_all_roots_before_joining_a_blocked_watcher() {
        let health = Arc::new(HealthTaskLifecycle::new());
        let observed_health = health.new_token();
        let housekeeping = CancellationToken::new();
        let observed_housekeeping = housekeeping.clone();
        let watcher_shutdown = CancellationToken::new();
        let waiting = watcher_shutdown.clone();
        let (entered, blocked) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let watcher = spawn_on_dedicated_runtime("blocked watcher", async move {
            waiting.cancelled().await;
            entered.send(()).unwrap();
            wait.recv().unwrap();
        });
        let owner = ServerBackgroundTasks {
            health,
            housekeeping: Some((housekeeping, std::thread::spawn(|| {}))),
            watcher: Some(ConfigWatcher {
                shutdown: watcher_shutdown,
                #[cfg(feature = "config-reload")]
                pipelines: Arc::new(crate::reload::WatcherReloadTarget::new(Arc::new(
                    ListenerPipelines::new(std::collections::HashMap::default()),
                ))),
                thread: Some(watcher),
            }),
            #[cfg(feature = "jobs-config")]
            job_runtime: None,
        };
        let cleanup = std::thread::spawn(move || drop(owner));
        let reached_join = blocked.recv_timeout(Duration::from_secs(1));
        let cancelled = observed_health.is_cancelled() && observed_housekeeping.is_cancelled();
        release.send(()).unwrap();
        cleanup.join().unwrap();
        assert!(
            reached_join.is_ok(),
            "the watcher must reach its deliberately blocked cleanup"
        );
        assert!(
            cancelled,
            "health and housekeeping must be cancelled before watcher joins consume the cleanup budget"
        );
    }

    #[test]
    fn server_registration_failure_stops_owned_tasks() {
        praxis_tls::provider::install();
        let (observer, events) = std::sync::mpsc::channel();
        let _scope = background_observation::scope(Some(observer));
        let config = Config::from_yaml(
            r#"
insecure_options:
  allow_root: true
  allow_private_endpoints: true
  allow_private_health_checks: true
listeners:
  - name: web
    address: 127.0.0.1:0
    filter_chains: [main]
    tls:
      certificates:
        - cert_path: /nonexistent/startup-cert.pem
          key_path: /nonexistent/startup-key.pem
clusters:
  - name: checked
    endpoints: ["127.0.0.1:1"]
    health_check:
      type: tcp
      interval_ms: 60000
filter_chains:
  - name: main
    filters: [{ filter: static_response, status: 200 }]
runtime:
  overload_gauges: true
"#,
        )
        .expect("startup config parses");
        let result =
            try_run_server_with_composition_and_shutdown(config, ServerComposition::standard(), None, None, None);
        let error = result.expect_err("invalid TLS certificate must fail registration");
        assert!(
            error.to_string().contains("TLS"),
            "registration must reach TLS setup: {error}"
        );
        assert_background_tasks_stopped(&events.try_iter().collect::<Vec<_>>(), 1, 0);
    }

    #[cfg(feature = "jobs-config")]
    struct SubmitExampleJob(std::sync::mpsc::Sender<()>);

    #[cfg(feature = "jobs-config")]
    #[async_trait::async_trait]
    impl praxis_filter::HttpFilter for SubmitExampleJob {
        fn name(&self) -> &'static str {
            "submit_example_job"
        }

        async fn on_request(
            &self,
            ctx: &mut praxis_filter::HttpFilterContext<'_>,
        ) -> Result<praxis_filter::FilterAction, praxis_filter::FilterError> {
            if let Some(handle) = ctx.job_handle {
                let completed = self.0.clone();
                handle
                    .submit(praxis_filter::jobs::JobSpec {
                        label: "example".to_owned(),
                        timeout: None,
                        task: Box::pin(async move { Ok(completed.send(())?) }),
                    })
                    .map_err(|error| error.to_string())?;
            }
            Ok(praxis_filter::FilterAction::Continue)
        }
    }

    #[cfg(feature = "jobs-config")]
    fn send_job_example_request(address: std::net::SocketAddr) {
        use std::io::{Read as _, Write as _};

        let deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("startup deadline");
        let mut socket = loop {
            match std::net::TcpStream::connect(address) {
                Ok(socket) => break socket,
                Err(error) => {
                    assert!(Instant::now() < deadline, "listener did not start: {error}");
                    std::thread::park_timeout(Duration::from_millis(10));
                },
            }
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .expect("write request");
        let mut response = String::new();
        socket.read_to_string(&mut response).expect("read response");
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }

    #[cfg(feature = "jobs-config")]
    #[test]
    fn background_jobs_example_runs_a_submitted_job() {
        praxis_tls::provider::install();
        let sockets = [
            std::net::TcpListener::bind("127.0.0.1:0").expect("opted-in socket"),
            std::net::TcpListener::bind("127.0.0.1:0").expect("opted-out socket"),
        ];
        let [enabled, disabled] = sockets.each_ref().map(|socket| socket.local_addr().expect("address"));
        let yaml = include_str!("../../../examples/configs/operations/background-jobs.yaml")
            .replace("127.0.0.1:8080", &enabled.to_string())
            .replace("127.0.0.1:8081", &disabled.to_string());
        let mut config = Config::from_yaml(&yaml).expect("example parses");
        let stub = Config::from_yaml(&minimal_yaml("static_response").replace(
            "      - filter: static_response",
            "      - filter: submit_example_job\n      - filter: static_response",
        ))
        .expect("test response chain parses");
        config.filter_chains = stub.filter_chains;
        let (completed, completion) = std::sync::mpsc::channel();
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "submit_example_job",
                praxis_filter::FilterFactory::Http(Arc::new(move |_| {
                    Ok(Box::new(SubmitExampleJob(completed.clone())))
                })),
            )
            .expect("register test filter");

        let shutdown = CancellationToken::new();
        let _guard = shutdown.clone().drop_guard();
        let signal = shutdown.clone();
        drop(sockets);
        let server = std::thread::spawn(move || {
            try_run_server_with_composition_and_shutdown(
                config,
                ServerComposition::with_registry(registry),
                None,
                None,
                Some(Box::pin(async move { signal.cancelled().await })),
            )
            .expect("server run succeeds");
        });
        send_job_example_request(disabled);
        assert!(completion.try_recv().is_err(), "opted-out listener submitted a job");
        send_job_example_request(enabled);
        completion
            .recv_timeout(Duration::from_secs(5))
            .expect("worker executed the submitted job");
        shutdown.cancel();
        server.join().expect("server stopped");
    }

    #[cfg(feature = "config-reload")]
    #[test]
    fn sequential_server_runs_release_owned_tasks() {
        praxis_tls::provider::install();
        let dir = tempfile::tempdir().expect("config directory");
        let path = dir.path().join("praxis.yaml");
        for _ in 0..2 {
            let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral listener");
            let port = socket.local_addr().expect("bound address").port();
            drop(socket);
            let yaml = lifecycle_config(port, 200);
            std::fs::write(&path, &yaml).expect("write config");
            let file = ConfigFile::read(&path).expect("read config");
            let config = Config::from_config_file(&file).expect("parse config");
            let (observer, events) = std::sync::mpsc::channel();
            let (completed, completion) = std::sync::mpsc::channel();
            let shutdown = CancellationToken::new();
            let _shutdown_on_failure = shutdown.clone().drop_guard();
            let signal = shutdown.clone();
            let server = std::thread::spawn(move || {
                let _scope = background_observation::scope(Some(observer));
                let result = try_run_server_with_composition_and_shutdown(
                    config,
                    ServerComposition::standard(),
                    Some(file),
                    None,
                    Some(Box::pin(async move { signal.cancelled().await })),
                );
                completed
                    .send(result.map_err(|error| error.to_string()))
                    .expect("server completion");
            });
            let mut observed = Vec::new();
            await_background_event(&events, &mut observed, |events| {
                started_count(events, "health check runtime") == 1
                    && started_count(events, "housekeeping runtime") == 1
                    && started_count(events, "config watcher") == 1
            });
            std::fs::write(&path, lifecycle_config(port, 201)).expect("write reload");
            await_background_event(&events, &mut observed, |events| {
                started_count(events, "health check runtime") == 2
            });
            shutdown.cancel();
            completion
                .recv_timeout(Duration::from_secs(10))
                .expect("server must return within its cleanup bounds")
                .expect("controlled server run must return successfully");
            server.join().expect("server invocation must exit");
            observed.extend(events.try_iter());
            assert_background_tasks_stopped(&observed, 2, 1);
        }
    }

    #[cfg(feature = "config-reload")]
    #[test]
    fn watcher_applies_an_edit_made_while_the_server_was_starting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("praxis.yaml");
        std::fs::write(&path, static_response_yaml(200)).unwrap();
        let config_file = ConfigFile::read(&path).unwrap();
        let config = Config::from_config_file(&config_file).unwrap();
        std::fs::write(&path, static_response_yaml(201)).unwrap();

        let (state, registry) = startup_state(&config);
        let pipelines = Arc::clone(&state.pipelines);
        let started_with = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        let params = watcher_params(Some(config_file), config, registry, state).expect("a config file must be watched");
        assert_eq!(
            params.initial_content_hash,
            crate::watcher::composite_hash(&static_response_yaml(200), &[]),
            "the baseline must be the text that was parsed, not the file as edited since"
        );

        let shutdown = params.shutdown.clone();
        let handle = crate::watcher::spawn_config_watcher(params);
        poll_until(|| Arc::as_ptr(&pipelines.get("web").unwrap().load()) != started_with);
        shutdown.cancel();
        handle.join().expect("watcher thread should exit cleanly");

        assert_ne!(
            Arc::as_ptr(&pipelines.get("web").unwrap().load()),
            started_with,
            "the startup pre-check must apply an edit made between load and watcher start"
        );
    }

    #[cfg(feature = "config-reload")]
    #[test]
    fn watcher_is_not_started_for_the_built_in_default_config() {
        let config = Config::from_config_file_or(None, praxis_core::config::DEFAULT_CONFIG).unwrap();
        let (state, registry) = startup_state(&config);

        assert!(
            watcher_params(None, config, registry, state).is_none(),
            "the built-in default has no file to watch"
        );
    }

    #[cfg(feature = "config-reload")]
    #[test]
    fn watcher_owner_releases_controller_between_embedded_runs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("praxis.yaml");
        std::fs::write(&path, static_response_yaml(200)).unwrap();
        for _ in 0..3 {
            let file = ConfigFile::read(&path).unwrap();
            let config = Config::from_config_file(&file).unwrap();
            let (state, registry) = startup_state(&config);
            let controller = Arc::downgrade(&state.pipelines.overload());
            let watcher = spawn_watcher(Some(file), config, registry, state).unwrap();
            assert!(controller.upgrade().is_some());
            drop(watcher);
            assert!(
                controller.upgrade().is_none(),
                "watcher must release its controller before returning"
            );
        }
    }

    #[cfg(feature = "config-reload")]
    #[test]
    fn watcher_shutdown_revokes_a_stalled_reload_without_waiting_for_validation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("praxis.yaml");
        std::fs::write(&path, static_response_yaml(200)).unwrap();
        let file = ConfigFile::read(&path).unwrap();
        let config = Config::from_config_file(&file).unwrap();
        let (mut state, registry) = startup_state(&config);
        let controller = Arc::downgrade(&state.pipelines.overload());
        // Keep the slot, not ListenerPipelines: it cannot pin the controller.
        let slot = Arc::clone(state.pipelines.get("web").unwrap());
        let original = slot.load_full();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let (_, composition) = ServerComposition::standard()
            .add_pipeline_validator(move |_| {
                started_tx.send(()).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(15))
                    .unwrap();
                Ok(())
            })
            .into_parts();
        state.pipeline_composition = composition;
        let params = watcher_params(Some(file), config, registry, state).unwrap();
        let weak_registry = Arc::downgrade(&params.registry);
        std::fs::write(&path, static_response_yaml(201)).unwrap();
        let watcher = ConfigWatcher {
            shutdown: params.shutdown.clone(),
            pipelines: Arc::clone(&params.pipelines),
            thread: Some(crate::watcher::spawn_config_watcher(params)),
        };
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let started = Instant::now();
        drop(watcher);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(
            controller.upgrade().is_none(),
            "stalled build must not retain the live controller"
        );
        assert!(weak_registry.upgrade().is_some(), "validator must still be blocked");
        release_tx.send(()).unwrap();
        poll_until(|| weak_registry.upgrade().is_none());
        assert!(
            weak_registry.upgrade().is_none(),
            "the released watcher must free its registry before the polling deadline"
        );
        assert!(
            Arc::ptr_eq(&original, &slot.load_full()),
            "late reload must never publish"
        );
    }

    #[test]
    fn read_for_watch_returns_the_file_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("praxis.yaml");
        std::fs::write(&path, "listeners: []\n").unwrap();

        let file = read_for_watch(path.clone());
        assert_eq!(file.path, path, "the watched path must be the one given");
        assert_eq!(file.content, "listeners: []\n", "the baseline must be the file text");
    }

    #[test]
    fn read_for_watch_keeps_watching_an_unreadable_file() {
        let path = PathBuf::from("/nonexistent/praxis.yaml");

        let file = read_for_watch(path.clone());
        assert_eq!(file.path, path, "an unreadable file must still be watched");
        assert!(
            file.content.is_empty(),
            "an empty baseline forces the first watcher pass to re-read the file"
        );
    }

    #[test]
    fn stopping_housekeeping_clears_the_signal_and_action_gauges() {
        praxis_protocol::http::metrics::install_prometheus_recorder();
        let client = SubRequestClient::new(crate::test_support::connector(1));
        let signal = Arc::new(praxis_core::overload::Signal::default());
        let other = praxis_core::overload::Signal::default();
        other.update(
            praxis_core::overload::EngagedActions {
                fail_readiness: true,
                ..Default::default()
            },
            1.0,
        );
        let task = spawn_housekeeping_tasks(&fully_limited_runtime(), &client, true, Arc::clone(&signal))
            .expect("housekeeping");
        let task = background_owner(Some(task));
        publish_overload_actions(
            praxis_core::overload::EngagedActions {
                disable_keepalive: true,
                fail_readiness: true,
                purge_heap: true,
            },
            &signal,
            1.0,
        );
        drop(task);
        assert!(other.is_saturated(), "stopping one server must not reset another");
        assert!(!signal.is_saturated());
        assert!(!signal.should_disable_keepalive());
        let scrape = praxis_protocol::http::metrics::render_prometheus().expect("render action gauges");
        for (action, _) in praxis_core::overload::EngagedActions::default().iter() {
            assert!(
                scrape.contains(&format!(
                    "praxis_overload_action{{action=\"{action}\",server=\"{}\"}} 0",
                    signal.id()
                )),
                "{scrape}"
            );
        }
    }

    #[test]
    #[cfg(feature = "overload-actions")]
    #[expect(
        clippy::disallowed_methods,
        reason = "synchronous lifecycle test waits on a separate runtime thread"
    )]
    fn stopping_actions_sampler_stops_publications() {
        let signal = Arc::new(praxis_core::overload::Signal::default());
        let runtime = RuntimeConfig {
            overload_gauges: true,
            overload_actions: true,
            ..Default::default()
        };
        let client = SubRequestClient::new(crate::test_support::connector(1));
        let task = spawn_housekeeping_tasks(&runtime, &client, false, Arc::clone(&signal)).unwrap();
        let task = background_owner(Some(task));
        let deadline = Instant::now() + Duration::from_secs(5);
        let baseline = signal.publications();
        while signal.publications() == baseline {
            assert!(Instant::now() < deadline, "real sampler must publish");
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(task);
        let stopped = signal.publications();
        std::thread::sleep(praxis_core::overload::SAMPLE_INTERVAL + Duration::from_millis(100));
        assert_eq!(signal.publications(), stopped, "no sampler survives owner drop");
    }

    #[tokio::test]
    async fn host_cpu_is_excluded_through_the_sampler_caller() {
        let signal = praxis_core::overload::Signal::default();
        let mut monitor = praxis_core::overload::Monitor::default();
        monitor.set_cpu_sample_for_test(Some((1.0, false)));
        let mut tracker = praxis_core::overload::TransitionTracker::default();
        let mut actions = praxis_core::overload::EngagedActions::default();
        let mut purge = None;
        for _ in 0..3 {
            actions = sample_overload(
                &mut monitor,
                &mut tracker,
                actions,
                None,
                (&signal, Some(&mut purge), true),
            )
            .await;
        }
        assert!(
            !signal.is_saturated(),
            "host CPU is observable but cannot refuse process work"
        );
        assert!(!signal.should_disable_keepalive());
        monitor.set_cpu_sample_for_test(Some((1.0, true)));
        for _ in 0..3 {
            actions = sample_overload(
                &mut monitor,
                &mut tracker,
                actions,
                None,
                (&signal, Some(&mut purge), true),
            )
            .await;
        }
        assert!(signal.is_saturated(), "the same local CPU sample must drive actions");
    }

    #[tokio::test]
    async fn different_server_bands_keep_distinct_pressure_gauges() {
        praxis_protocol::http::metrics::install_prometheus_recorder();
        let first = praxis_core::overload::Signal::default();
        let sibling = praxis_core::overload::Signal::default();
        let mut first_monitor = praxis_core::overload::Monitor::default();
        let bands = serde_yaml::from_str("cpu: {scaling: 0.7, saturation: 0.95}").unwrap();
        let mut sibling_monitor = praxis_core::overload::Monitor::with_bands(bands);
        for (monitor, signal) in [(&mut first_monitor, &first), (&mut sibling_monitor, &sibling)] {
            monitor.set_cpu_sample_for_test(Some((0.8, true)));
            sample_overload(
                monitor,
                &mut praxis_core::overload::TransitionTracker::default(),
                praxis_core::overload::EngagedActions::default(),
                None,
                (signal, None, true),
            )
            .await;
        }
        let scrape = praxis_protocol::http::metrics::render_prometheus().unwrap();
        let pressure = |metric_text: &str, signal: &praxis_core::overload::Signal| {
            let prefix = format!(
                "praxis_overload_pressure{{resource=\"cpu\",server=\"{}\"}} ",
                signal.id()
            );
            metric_text
                .lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .unwrap()
                .parse::<f64>()
                .unwrap()
        };
        let first_pressure = pressure(&scrape, &first);
        let sibling_pressure = pressure(&scrape, &sibling);
        assert!(sibling_pressure > 0.0);
        assert!(first_pressure > sibling_pressure);
        reset_overload_actions(&first, true);
        let after_stop = praxis_protocol::http::metrics::render_prometheus().unwrap();
        assert!(
            pressure(&after_stop, &first).abs() < f64::EPSILON,
            "shutdown must clear the pressure gauge"
        );
        assert!(
            (pressure(&after_stop, &sibling) - sibling_pressure).abs() < f64::EPSILON,
            "shutdown must preserve the sibling's pressure gauge"
        );
        reset_overload_actions(&sibling, true);
    }

    #[tokio::test]
    async fn missing_allocator_does_not_spawn_empty_purge_work() {
        let mut task = None;
        assert!(!poll_heap_purge(true, &mut task, None).await);
        assert!(task.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_overload_ticks_do_not_create_saturation_bursts() {
        use praxis_core::overload::{EngagedActions, Pressures, SAMPLE_INTERVAL, TransitionTracker};
        for delay_after_tick in [false, true] {
            let delay = overload_sample_delay();
            tokio::pin!(delay);
            if !delay_after_tick {
                tokio::time::advance(SAMPLE_INTERVAL.saturating_mul(10)).await;
            }
            delay.await;
            if delay_after_tick {
                tokio::time::advance(SAMPLE_INTERVAL.saturating_mul(10)).await;
            }
            let mut tracker = TransitionTracker::default();
            let high = Pressures {
                connections: Some(1.0),
                cgroup_memory: None,
                heap: None,
                cpu: None,
                file_descriptors: None,
            };
            drop(tracker.update(high, [None, None, None, Some(true), None]));
            assert!(
                !EngagedActions::from_pressures(high, &tracker, EngagedActions::default()).fail_readiness,
                "one delayed observation must not saturate"
            );
            let next = overload_sample_delay();
            tokio::pin!(next);
            assert!(
                tokio::time::timeout(Duration::ZERO, &mut next).await.is_err(),
                "no immediate second observation"
            );
            tokio::time::advance(SAMPLE_INTERVAL).await;
            next.await;
            drop(tracker.update(high, [None, None, None, Some(true), None]));
            overload_sample_delay().await;
            drop(tracker.update(high, [None, None, None, Some(true), None]));
            assert!(
                EngagedActions::from_pressures(high, &tracker, EngagedActions::default()).fail_readiness,
                "three genuinely spaced observations must saturate"
            );
        }
    }
    #[test]
    fn stopping_one_server_preserves_its_siblings_action_gauges() {
        praxis_protocol::http::metrics::install_prometheus_recorder();
        let first = praxis_core::overload::Signal::default();
        let sibling = praxis_core::overload::Signal::default();
        let engaged = praxis_core::overload::EngagedActions {
            fail_readiness: true,
            disable_keepalive: true,
            ..Default::default()
        };
        publish_overload_actions(engaged, &first, 1.0);
        publish_overload_actions(engaged, &sibling, 1.0);
        reset_overload_actions(&first, true);
        let scrape = praxis_protocol::http::metrics::render_prometheus().unwrap();
        assert!(!first.is_saturated());
        assert!(sibling.is_saturated());
        for action in [
            "fail_readiness",
            "disable_keepalive",
            "refuse_before_tls",
            "scale_timeouts",
            "scale_idle_timeout",
        ] {
            assert!(
                scrape.contains(&format!(
                    "praxis_overload_action{{action=\"{action}\",server=\"{}\"}} 0",
                    first.id()
                )),
                "{scrape}"
            );
            assert!(
                scrape.contains(&format!(
                    "praxis_overload_action{{action=\"{action}\",server=\"{}\"}} 1",
                    sibling.id()
                )),
                "{scrape}"
            );
        }
        reset_overload_actions(&sibling, true);
    }

    #[tokio::test]
    async fn disabling_heap_purge_preserves_other_overload_actions() {
        use praxis_core::overload::{EngagedActions, Pressures, TransitionTracker};
        let pressures = Pressures {
            cgroup_memory: Some(1.0),
            heap: None,
            cpu: None,
            connections: None,
            file_descriptors: None,
        };
        let mut tracker = TransitionTracker::default();
        for _ in 0..3 {
            drop(tracker.update(pressures, [Some(true), None, None, None, None]));
        }
        assert!(EngagedActions::from_pressures(pressures, &tracker, EngagedActions::default()).purge_heap);
        let signal = praxis_core::overload::Signal::default();
        let mut task = None;
        let actions = apply_overload_actions(
            pressures,
            &tracker,
            EngagedActions::default(),
            (&mut task, false, Some(|| true)),
            &signal,
        )
        .await;
        assert!(task.is_none(), "the disabled action must not spawn allocator work");
        assert!(!actions.purge_heap);
        assert!(actions.disable_keepalive);
        assert!(actions.fail_readiness);
        assert!(signal.is_saturated());
    }

    #[tokio::test]
    async fn an_in_flight_purge_does_not_block_sampling_or_queue_another() {
        let (release, wait) = std::sync::mpsc::channel();
        let mut task = Some(tokio::task::spawn_blocking(move || {
            wait.recv().expect("release blocking purge");
            true
        }));
        let original = task.as_ref().expect("purge task").id();
        assert!(!poll_heap_purge(true, &mut task, Some(|| true)).await);
        assert_eq!(task.as_ref().expect("same in-flight purge").id(), original);
        release.send(()).expect("complete purge");
        while !task.as_ref().expect("purge task").is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(poll_heap_purge(false, &mut task, None).await);
        assert!(task.is_none(), "completed purge must be reaped");
    }

    #[test]
    fn dropping_housekeeping_waits_for_an_in_flight_blocking_purge() {
        let (started, ready) = std::sync::mpsc::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let owner = blocked_purge_owner(started, blocked);
        ready.recv_timeout(Duration::from_secs(5)).expect("purge started");
        let (dropped, finished) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(owner);
            dropped.send(()).expect("owner dropped");
        });
        assert!(
            matches!(
                finished.recv_timeout(Duration::from_millis(50)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "owner must keep waiting while the allocator callback is running"
        );
        release.send(()).expect("release purge");
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("shutdown finishes after purge");
        dropper.join().expect("owner dropper exits");
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Wrap a housekeeping runtime in the same task owner used by serving calls.
    fn background_owner(
        housekeeping: Option<(CancellationToken, std::thread::JoinHandle<()>)>,
    ) -> ServerBackgroundTasks {
        ServerBackgroundTasks {
            health: Arc::new(HealthTaskLifecycle::new()),
            housekeeping,
            watcher: None,
            #[cfg(feature = "jobs-config")]
            job_runtime: None,
        }
    }

    /// Own a controlled blocking purge through the server's bounded cleanup path.
    fn blocked_purge_owner(
        started: std::sync::mpsc::Sender<()>,
        blocked: std::sync::mpsc::Receiver<()>,
    ) -> ServerBackgroundTasks {
        let shutdown = CancellationToken::new();
        let cancelled = shutdown.clone();
        let thread = spawn_on_dedicated_runtime("blocked-purge housekeeping", async move {
            let _purge = tokio::task::spawn_blocking(move || {
                started.send(()).expect("purge started");
                blocked.recv().expect("release purge");
            });
            cancelled.cancelled().await;
        });
        background_owner(Some((shutdown, thread)))
    }

    /// Number of actual thread starts for this invocation and runtime kind.
    fn started_count(events: &[background_observation::Event], name: &'static str) -> usize {
        events
            .iter()
            .filter(|event| **event == background_observation::Event::Started(name))
            .count()
    }

    /// Require every expected real task to have completed before the invocation returns.
    fn assert_background_tasks_stopped(events: &[background_observation::Event], health: usize, watcher: usize) {
        for (name, expected) in [
            ("health check runtime", health),
            ("housekeeping runtime", 1),
            ("config watcher", watcher),
        ] {
            let stopped = events
                .iter()
                .filter(|event| **event == background_observation::Event::Stopped(name))
                .count();
            assert_eq!(started_count(events, name), expected, "actual task starts: {events:?}");
            assert_eq!(
                stopped, expected,
                "all {name} tasks must finish before return: {events:?}"
            );
        }
    }

    /// Wait for an observed lifecycle transition with one bounded deadline.
    #[cfg(feature = "config-reload")]
    fn await_background_event(
        receiver: &std::sync::mpsc::Receiver<background_observation::Event>,
        events: &mut Vec<background_observation::Event>,
        reached: impl Fn(&[background_observation::Event]) -> bool,
    ) {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(10))
            .expect("test deadline");
        while !reached(events) {
            match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(event) => events.push(event),
                Err(error) => {
                    assert!(
                        reached(events),
                        "background transition missing: {error}; observed {events:?}"
                    );
                    return;
                },
            }
        }
    }

    /// Configure real health, housekeeping and watcher work without global resource limits.
    #[cfg(feature = "config-reload")]
    fn lifecycle_config(port: u16, status: u16) -> String {
        format!(
            r#"
insecure_options:
  allow_root: true
  allow_private_endpoints: true
  allow_private_health_checks: true
runtime:
  threads: 1
  overload_gauges: true
listeners:
  - name: web
    address: 127.0.0.1:{port}
    filter_chains: [main]
clusters:
  - name: checked
    endpoints: ["127.0.0.1:1"]
    health_check:
      type: tcp
      interval_ms: 60000
filter_chains:
  - name: main
    filters: [{{ filter: static_response, status: {status} }}]
"#
        )
    }

    /// Layer counting the events it sees.
    struct CountLayer(Arc<std::sync::atomic::AtomicUsize>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CountLayer {
        fn on_event(&self, _event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Single-listener config YAML whose only filter is `filter`.
    fn minimal_yaml(filter: &str) -> String {
        format!(
            "listeners:\n  - name: web\n    address: \"127.0.0.1:8080\"\n    filter_chains: [main]\n\
             filter_chains:\n  - name: main\n    filters:\n      - filter: {filter}\n        status: 200\n"
        )
    }

    /// Parsed [`minimal_yaml`] config.
    fn minimal_config(filter: &str) -> Config {
        Config::from_yaml(&minimal_yaml(filter)).expect("minimal config should parse")
    }

    /// Runtime config with a memory limit and nothing else.
    fn memory_limited_runtime() -> RuntimeConfig {
        RuntimeConfig {
            max_memory_bytes: Some(1_073_741_824),
            ..Default::default()
        }
    }

    /// Runtime config with a memory limit and a sub-request circuit breaker.
    fn fully_limited_runtime() -> RuntimeConfig {
        RuntimeConfig {
            subrequest_circuit_breaker: Some(praxis_core::config::runtime::SubRequestCircuitBreakerConfig {
                consecutive_failures: 5,
                recovery_window_secs: 30,
                half_open_timeout_secs: 30,
            }),
            ..memory_limited_runtime()
        }
    }

    /// Single-listener config whose `static_response` returns `status`.
    #[cfg(feature = "config-reload")]
    fn static_response_yaml(status: u16) -> String {
        format!(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: {status}
"#
        )
    }

    /// Poll `predicate` every 20 ms until it holds or 5 s elapse.
    #[cfg(feature = "config-reload")]
    #[expect(clippy::disallowed_methods, reason = "test thread polls a background watcher")]
    fn poll_until(predicate: impl Fn() -> bool) {
        for _ in 0..250 {
            // 250 polls x 20 ms = 5 s
            if predicate() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Build the server state for `config` as startup does.
    #[cfg(feature = "config-reload")]
    fn startup_state(config: &Config) -> (ServerState, FilterRegistry) {
        praxis_tls::provider::install();
        build_server_state(config, ServerComposition::standard(), None).expect("server state should build")
    }

    #[cfg(unix)]
    fn config_with_tls(cert_path: &str, key_path: &str) -> Config {
        let yaml = format!(
            r#"
listeners:
  - name: tls
    address: "127.0.0.1:0"
    filter_chains: [main]
    tls:
      certificates:
        - cert_path: "{cert_path}"
          key_path: "{key_path}"
          server_names: ["localhost"]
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
            endpoints:
              - "127.0.0.1:3000"
insecure_options:
  allow_private_endpoints: true
"#
        );
        Config::from_yaml(&yaml).expect("test config should parse")
    }
}
