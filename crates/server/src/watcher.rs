// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! File watcher for hot config reload.
//!
//! Monitors the config file for changes, debounces filesystem
//! events, and triggers [`reload_pipelines`] on each valid change.
//!
//! [`reload_pipelines`]: crate::reload::reload_pipelines

use std::{
    collections::hash_map::DefaultHasher,
    hash::Hasher as _,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher as _};
use praxis_core::config::Config;
use praxis_filter::FilterRegistry;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::{
    composition::PipelineComposition,
    reload::{ReloadError, ReloadTarget, WatcherReloadTarget, reload_pipelines},
    server::HealthTaskLifecycle,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Debounce window for filesystem events.
const DEBOUNCE_MS: u64 = 500;

/// Initial backoff delay (in seconds) after a config reload failure.
const BACKOFF_BASE_SECS: u64 = 1;

/// Maximum backoff delay (in seconds) between reload attempts.
const BACKOFF_MAX_SECS: u64 = 60;

/// Test-only startup wait for the background notify watcher.
#[cfg(test)]
const WATCHER_STARTUP_MS: u64 = 750;

// -----------------------------------------------------------------------------
// WatcherParams
// -----------------------------------------------------------------------------

/// Bundled parameters for the config file watcher.
pub(crate) struct WatcherParams {
    /// Path to the config file to watch.
    pub(crate) config_path: PathBuf,

    /// Health check shutdown token, swapped on each reload.
    pub(crate) health_shutdown: Arc<Mutex<CancellationToken>>,

    /// Health threads and root cancellation shared with the server owner.
    pub(crate) health_lifecycle: Option<Arc<HealthTaskLifecycle>>,

    /// [`composite_hash`] of the text `initial_config` was parsed from, used
    /// to detect changes that occurred before the watcher was ready.
    pub(crate) initial_content_hash: u64,

    /// Initial config for diffing against reloaded versions.
    pub(crate) initial_config: Config,

    /// KV store registry, preserved across reloads.
    pub(crate) kv_stores: praxis_core::kv::KvStoreRegistry,

    /// Session store registry, preserved across reloads.
    pub(crate) session_stores: Arc<praxis_filter::SessionStoreRegistry>,

    /// Slow-start ramp registry, preserved across reloads.
    pub(crate) slow_start_registry: Arc<praxis_filter::SlowStartRegistry>,

    /// Revocable live pipeline access; stalled downstream builders do not own live state.
    pub(crate) pipelines: Arc<WatcherReloadTarget>,

    /// Documents the live configuration reads beyond the main config:
    /// filter documents plus service `referenced_files`, watched and hashed
    /// alongside it, so editing any of them triggers a reload.
    ///
    /// This is the startup set. After each successful reload the event loop
    /// replaces it with the reload's updated list and refreshes the event
    /// filter and directory subscriptions to match, so a document only the
    /// new config references is watched from that reload on.
    pub(crate) referenced_files: Vec<PathBuf>,

    /// Listener metadata for admin `/api/pipelines`, swapped on reload.
    pub(crate) listener_meta: praxis_protocol::http::health::ListenerMetaStore,

    /// Cluster metadata for admin `/api/stats`, swapped on reload.
    pub(crate) cluster_meta: praxis_protocol::http::health::ClusterMetaStore,

    /// Filter registry for building new pipelines.
    pub(crate) registry: Arc<FilterRegistry>,

    /// Downstream pipeline composition (extension factories and validators),
    /// re-applied on every reload so downstream extensions survive reloads.
    pub(crate) pipeline_composition: PipelineComposition,

    /// Token for clean watcher shutdown; doubles as the cancellation the
    /// service registry's `prepare` observes, so process exit interrupts an
    /// in-flight reload immediately.
    pub(crate) shutdown: CancellationToken,

    /// The server's lazily-constructed service registry, shared with startup
    /// and shutdown.
    pub(crate) service_registry: Arc<crate::reload::ServiceRegistrySlot>,

    /// Shared sub-request client for iterative sub-requests.
    pub(crate) subrequest_client: praxis_core::subrequest::SubRequestClient,

    /// Background job submission handle, shared across reloads.
    pub(crate) job_handle: Option<praxis_filter::jobs::JobHandle>,

    /// Runtime log-level state refreshed after successful reload.
    pub(crate) log_level: Option<Arc<praxis_core::logging::LogLevelState>>,
}

// -----------------------------------------------------------------------------
// Watcher
// -----------------------------------------------------------------------------

/// Spawn a background thread that watches the config file and
/// triggers pipeline reloads on changes.
///
/// The thread runs until the `shutdown` token is cancelled or
/// the process exits.
pub(crate) fn spawn_config_watcher(params: WatcherParams) -> std::thread::JoinHandle<()> {
    let retained = params.pipelines.retain_pipelines();
    #[cfg(test)]
    let observation = crate::server::background_observation::capture();
    std::thread::spawn(move || {
        #[cfg(test)]
        let _observation = crate::server::background_observation::start("config watcher", observation);
        let _retained = retained;
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(err) => {
                tracing::error!(error = %err, "failed to start config watcher runtime; hot reload disabled");
                return;
            },
        };
        rt.block_on(watch_loop(params));
    })
}

/// Core watch loop: set up the notify watcher, debounce events,
/// and trigger reloads.
async fn watch_loop(mut params: WatcherParams) {
    let (tx, mut rx) = mpsc::channel::<()>(16);

    // The watch set only grows through reloads, so seed it with everything
    // the startup config references: filter documents and service files.
    let referenced_files = std::mem::take(&mut params.referenced_files);
    let watch_dirs = watch_dirs_for(&params.config_path, &referenced_files);
    let filter = Arc::new(RwLock::new(PathFilter::new(&params.config_path, &referenced_files)));

    let watcher = match setup_watcher(tx, &watch_dirs, &params.config_path, &filter) {
        Ok(watcher) => watcher,
        Err(err) => {
            error!(error = %err, "failed to start config file watcher");
            return;
        },
    };

    info!(
        path = %params.config_path.display(),
        referenced_documents = referenced_files.len(),
        watched_directories = watch_dirs.len(),
        "config file watcher started",
    );
    let mut subscriptions = WatchSubscriptions {
        watcher,
        filter,
        watched_dirs: watch_dirs,
        referenced_files,
    };
    Box::pin(run_event_loop(&mut rx, params, &mut subscriptions)).await;
}

/// Watch state the event loop mutates after each successful reload.
///
/// The filter is shared with the notify callback through the lock so events
/// arriving while a reload is in flight are judged against the live
/// document set, and the watcher gains directories for documents only the
/// new config references.
struct WatchSubscriptions {
    /// The notify watcher, extended with new directories after reloads.
    watcher: RecommendedWatcher,
    /// Event filter shared with the notify callback, swapped after reloads.
    filter: Arc<RwLock<PathFilter>>,
    /// Directories already registered with the watcher.
    watched_dirs: Vec<PathBuf>,
    /// Documents the live config references: filter documents plus service
    /// `referenced_files`, updated after each successful reload.
    referenced_files: Vec<PathBuf>,
}

impl WatchSubscriptions {
    /// Point the filter and watcher at the post-reload document set.
    ///
    /// Directories are only ever added: a document removed from the config
    /// keeps its directory watched (harmless, and a retained listener may
    /// still read it), while a newly referenced document's directory gains
    /// a watch so its next edit triggers a reload.
    fn refresh(&mut self, config_path: &std::path::Path) {
        // Build the replacement outside the write guard: `PathFilter::new`
        // touches the filesystem (symlink metadata, canonicalize), and the
        // notify callback should only ever wait on the read side for the
        // instant of the swap, not for filesystem probes.
        let next_filter = PathFilter::new(config_path, &self.referenced_files);
        *self.filter.write().unwrap_or_else(std::sync::PoisonError::into_inner) = next_filter;
        for dir in watch_dirs_for(config_path, &self.referenced_files) {
            if self.watched_dirs.contains(&dir) {
                continue;
            }
            match self.watcher.watch(&dir, RecursiveMode::NonRecursive) {
                Ok(()) => self.watched_dirs.push(dir),
                Err(err) => warn!(
                    dir = %dir.display(),
                    error = %err,
                    "failed to watch a directory added by reload; edits there will not trigger reload"
                ),
            }
        }
    }
}

/// How long remains before another reload attempt is allowed.
///
/// Returns `None` when no attempt is being held back, either because
/// nothing has failed yet or because the backoff window has elapsed.
fn backoff_remaining(consecutive_failures: u32, last_failure: Option<Instant>) -> Option<Duration> {
    let last = last_failure?;
    let remaining = backoff_duration(consecutive_failures).checked_sub(last.elapsed())?;
    if remaining.is_zero() { None } else { Some(remaining) }
}

/// Whether the backoff period has elapsed since the last failure.
fn should_skip_for_backoff(consecutive_failures: u32, last_failure: Option<Instant>) -> bool {
    let Some(remaining) = backoff_remaining(consecutive_failures, last_failure) else {
        return false;
    };
    warn!(
        consecutive_failures,
        backoff_secs = backoff_duration(consecutive_failures).as_secs(),
        remaining_secs = remaining.as_secs(),
        "config reload deferred, backing off after repeated failures",
    );
    true
}

/// Sleep for `delay`, or never resolve when there is nothing to wait for.
///
/// Lets the event loop keep one uniform `select!` arm whether or not a
/// deferred reload is pending.
async fn sleep_or_pending(delay: Option<Duration>) {
    match delay {
        Some(delay) => tokio::time::sleep(delay).await,
        None => std::future::pending().await,
    }
}

/// Result of one reload attempt, folded into the backoff state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReloadOutcome {
    /// The reload succeeded, or the content was already current: the
    /// pending edit, if any, is resolved.
    Applied,
    /// The reload failed for a reason that may resolve on its own — an
    /// `OverlapLimit` while a retiring instance drains, a `StartupFailed`
    /// blip, a file read race. The edit stays pending and the backoff
    /// timer retries it.
    TransientFailure,
    /// The reload was rejected for a reason retrying the same bytes cannot
    /// fix: a restart-required topology or service transition. The rejected
    /// content is recorded as the seen baseline, so the watcher waits for
    /// the next watched-file edit instead of retrying under backoff.
    RestartRequired,
}

/// Process filesystem events until shutdown is requested.
#[expect(clippy::too_many_lines, reason = "startup pre-check and reload orchestration")]
async fn run_event_loop(rx: &mut mpsc::Receiver<()>, params: WatcherParams, subscriptions: &mut WatchSubscriptions) {
    // Move the initial config into the working copy: it has no other
    // reader, and cloning it would pin a second full config tree in
    // memory for the watcher's (i.e. the process's) lifetime.
    let mut current_config = params.initial_config;
    let mut content_hash = params.initial_content_hash;
    let mut consecutive_failures: u32 = 0;
    let mut last_failure: Option<Instant> = None;

    // Check for changes that may have occurred between config load and watcher startup
    let precheck = handle_reload(
        &params.config_path,
        &mut subscriptions.referenced_files,
        &mut current_config,
        &mut content_hash,
        &params.registry,
        &params.pipelines,
        &params.listener_meta,
        &params.cluster_meta,
        &params.health_shutdown,
        params.health_lifecycle.as_deref(),
        &params.kv_stores,
        &params.session_stores,
        &params.slow_start_registry,
        &params.subrequest_client,
        params.log_level.as_ref(),
        &params.pipeline_composition,
        params.job_handle.as_ref(),
        &params.service_registry,
        &params.shutdown,
    )
    .await;
    // The pre-check may have applied an edit made after load, so its
    // document set already needs a refresh; a transiently failed
    // pre-check arms the same retry path below.
    if matches!(precheck, ReloadOutcome::Applied) {
        subscriptions.refresh(&params.config_path);
    }
    // A change seen while backing off is remembered rather than dropped,
    // and retried when the window expires. The filesystem will not
    // re-notify us about an edit we already consumed. A failed startup
    // pre-check arms the same retry path: the triggering edit happened
    // before the watch existed, so no new event will ever re-deliver it.
    let mut reload_pending = arm_startup_retry(precheck, &mut consecutive_failures, &mut last_failure);

    loop {
        let retry_in = if reload_pending {
            backoff_remaining(consecutive_failures, last_failure)
        } else {
            None
        };

        tokio::select! {
            Some(()) = rx.recv() => {
                tracing::debug!(debounce_ms = DEBOUNCE_MS, "config file change detected, debouncing");
                drain_and_debounce(rx).await;
                reload_pending = true;
            }
            () = sleep_or_pending(retry_in) => {
                tracing::debug!("backoff elapsed, retrying deferred config reload");
            }
            () = params.shutdown.cancelled() => {
                info!("config file watcher shutting down");
                return;
            }
        }

        if !reload_pending || should_skip_for_backoff(consecutive_failures, last_failure) {
            continue;
        }

        let outcome = handle_reload(
            &params.config_path,
            &mut subscriptions.referenced_files,
            &mut current_config,
            &mut content_hash,
            &params.registry,
            &params.pipelines,
            &params.listener_meta,
            &params.cluster_meta,
            &params.health_shutdown,
            params.health_lifecycle.as_deref(),
            &params.kv_stores,
            &params.session_stores,
            &params.slow_start_registry,
            &params.subrequest_client,
            params.log_level.as_ref(),
            &params.pipeline_composition,
            params.job_handle.as_ref(),
            &params.service_registry,
            &params.shutdown,
        )
        .await;
        // A successful reload may have added services or filters pointing
        // at documents in directories the watcher never watched.
        if matches!(outcome, ReloadOutcome::Applied) {
            subscriptions.refresh(&params.config_path);
        }
        let resolved = update_reload_backoff(outcome, &mut consecutive_failures, &mut last_failure);
        // Cleared when resolved; a transient failure stays pending so the
        // timer arm retries it once the (now longer) backoff window
        // elapses.
        reload_pending = !resolved;
    }
}

/// Convert the startup pre-check result into initial retry state.
///
/// A transiently failed pre-check must leave a reload pending with backoff
/// armed: the edit that triggered it happened before the watch existed, so
/// no filesystem event will ever re-deliver it and only the deferred-retry
/// timer can recover the operator's change. A restart-required rejection,
/// like one in the loop, records its content as seen and waits.
fn arm_startup_retry(
    precheck: ReloadOutcome,
    consecutive_failures: &mut u32,
    last_failure: &mut Option<Instant>,
) -> bool {
    !update_reload_backoff(precheck, consecutive_failures, last_failure)
}

/// Fold a reload outcome into the backoff state.
///
/// Returns whether the outcome resolves the pending edit: `Applied` clears
/// it, `RestartRequired` clears it (the rejected content is now the seen
/// baseline, so only a watched-file edit can reopen the gate), and
/// `TransientFailure` keeps it pending for the backoff timer.
fn update_reload_backoff(
    outcome: ReloadOutcome,
    consecutive_failures: &mut u32,
    last_failure: &mut Option<Instant>,
) -> bool {
    match outcome {
        ReloadOutcome::Applied | ReloadOutcome::RestartRequired => {
            *consecutive_failures = 0;
            *last_failure = None;
            true
        },
        ReloadOutcome::TransientFailure => {
            *consecutive_failures = consecutive_failures.saturating_add(1);
            *last_failure = Some(Instant::now());
            false
        },
    }
}

/// Read the config file and reload pipelines if content has changed.
///
/// Returns how the attempt ended: [`ReloadOutcome::Applied`] on success or
/// unchanged content, [`ReloadOutcome::TransientFailure`] for errors the
/// backoff timer should retry, and [`ReloadOutcome::RestartRequired`] when
/// the rejection can only be resolved by an operator edit or a process
/// restart. `service_registry` provisions the next service generation;
/// `watcher_shutdown` cancels an in-flight provisioning when the server
/// exits.
///
/// On success, `referenced_files` is replaced with the reload's combined
/// watch list (filter documents plus service `referenced_files`) and
/// `content_hash` is re-baselined against it, so the new documents' current
/// bytes count as seen.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "orchestration function"
)]
async fn handle_reload(
    config_path: &std::path::Path,
    referenced_files: &mut Vec<PathBuf>,
    current_config: &mut Config,
    content_hash: &mut u64,
    registry: &FilterRegistry,
    pipelines: &(impl ReloadTarget + Sync),
    listener_meta: &praxis_protocol::http::health::ListenerMetaStore,
    cluster_meta: &praxis_protocol::http::health::ClusterMetaStore,
    health_shutdown: &Arc<Mutex<CancellationToken>>,
    health_lifecycle: Option<&HealthTaskLifecycle>,
    kv_stores: &praxis_core::kv::KvStoreRegistry,
    session_stores: &Arc<praxis_filter::SessionStoreRegistry>,
    slow_start_registry: &Arc<praxis_filter::SlowStartRegistry>,
    subrequest_client: &praxis_core::subrequest::SubRequestClient,
    log_level: Option<&Arc<praxis_core::logging::LogLevelState>>,
    composition: &PipelineComposition,
    job_handle: Option<&praxis_filter::jobs::JobHandle>,
    service_registry: &Arc<crate::reload::ServiceRegistrySlot>,
    watcher_shutdown: &CancellationToken,
) -> ReloadOutcome {
    let content = match praxis_core::config::read_config_file(config_path) {
        Ok(contents) => contents,
        Err(err) => {
            error!(
                path = %config_path.display(),
                error = %err,
                "failed to read config file for reload"
            );
            praxis_protocol::http::metrics::record_config_reload_failure();
            return ReloadOutcome::TransientFailure;
        },
    };

    let new_hash = composite_hash(&content, referenced_files);
    if new_hash == *content_hash {
        tracing::debug!("config file content unchanged, skipping reload");
        return ReloadOutcome::Applied;
    }

    // The hash is recorded only once the reload succeeds. Recording it up front
    // would strand the operator's edit: a reload that fails for a transient
    // reason, such as an identity provider being briefly unreachable while a
    // policy document is validated, would leave the new content hashed as
    // already-seen, so the unchanged-content check would skip every subsequent
    // attempt and the edit would never take effect. Leaving the old hash in
    // place lets the existing consecutive-failure backoff retry the same
    // content until it succeeds. The one exception is a restart-required
    // rejection, handled below: retrying identical bytes can never succeed, so
    // the watcher records them as seen instead of looping.

    let new_config = match Config::from_yaml(&content) {
        Ok(config) => config,
        Err(err) => {
            error!(
                path = %config_path.display(),
                error = %err,
                "config reload failed: invalid config"
            );
            praxis_protocol::http::metrics::record_config_reload_failure();
            return ReloadOutcome::TransientFailure;
        },
    };

    match Box::pin(reload_pipelines(
        &new_config,
        current_config,
        registry,
        pipelines,
        listener_meta,
        cluster_meta,
        health_shutdown,
        health_lifecycle,
        kv_stores,
        session_stores,
        slow_start_registry,
        subrequest_client,
        log_level,
        composition,
        job_handle,
        service_registry,
        watcher_shutdown,
    ))
    .await
    {
        Ok(updated_referenced_files) => {
            *current_config = new_config;
            *referenced_files = updated_referenced_files;
            *content_hash = composite_hash(&content, referenced_files);
            praxis_protocol::http::metrics::record_config_reload_success();
            ReloadOutcome::Applied
        },
        Err(ReloadError::RestartRequired(err)) => {
            error!(
                error = %err,
                "config reload rejected: a process restart or config edit is required; \
                 retrying will not help until a watched file changes"
            );
            praxis_protocol::http::metrics::record_config_reload_failure();
            // Record the rejected content as seen: no retry of the same
            // bytes can succeed, so the watcher waits for the next edit
            // instead of looping on the backoff timer.
            *content_hash = new_hash;
            ReloadOutcome::RestartRequired
        },
        Err(ReloadError::Transient(err)) => {
            error!(error = %err, "config reload failed; the deferred retry will attempt it again");
            praxis_protocol::http::metrics::record_config_reload_failure();
            ReloadOutcome::TransientFailure
        },
    }
}

// -----------------------------------------------------------------------------
// PathFilter
// -----------------------------------------------------------------------------

/// Path-based event filter for the config file watcher.
///
/// When any watched path — the config file or a referenced document — is
/// itself a symlink (a file symlink, or the Kubernetes `ConfigMap`/`Secret`
/// `..data` layout), all directory events are accepted because
/// symlink-target rotations produce events for intermediate paths (e.g.
/// `..data`) that cannot be predicted at startup. The content-hash check in
/// [`handle_reload`] prevents unnecessary pipeline rebuilds.
///
/// Release-symlink layouts where a *directory* on the config path is
/// swapped (e.g. `/srv/current -> releases/v2`) are not detected: the
/// watched directory is resolved once at startup, so such swaps need a
/// restart.
///
/// When the config is a regular file, events are filtered against
/// both the original and canonical paths for cross-platform
/// compatibility (macOS `FSEvents` reports canonical paths; Linux
/// `inotify` reports lexical paths).
struct PathFilter {
    /// Absolute lexical config path (unresolved `..` components
    /// preserved) for matching `inotify`-reported paths on Linux.
    absolute: PathBuf,
    /// Accept all events without path filtering (a symlinked config or
    /// referenced document).
    accept_all: bool,
    /// Canonical config path for matching on platforms that report
    /// resolved paths.
    canonical: PathBuf,
    /// Original config path as supplied by the caller.
    original: PathBuf,
    /// Documents referenced by the config, in every spelling a platform might
    /// report: as given, made absolute, and canonicalized.
    ///
    /// A set rather than a list: `matches` runs in the notify callback on
    /// every raw event in every watched directory, before debouncing.
    referenced: std::collections::HashSet<PathBuf>,
}

impl PathFilter {
    /// Build a filter for the given config path.
    fn new(config_path: &std::path::Path, referenced: &[PathBuf]) -> Self {
        // A symlink anywhere in the watch set — the config itself or a
        // referenced document — switches the filter to accept-all:
        // rotations of the symlink's target produce events for
        // intermediate paths (`..data`) that no precomputed set can match.
        let is_symlink = std::iter::once(config_path)
            .chain(referenced.iter().map(PathBuf::as_path))
            .any(|path| path.symlink_metadata().is_ok_and(|meta| meta.is_symlink()));

        let canonical = std::fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());

        let absolute = if config_path.is_absolute() {
            config_path.to_path_buf()
        } else {
            std::env::current_dir().map_or_else(|_| config_path.to_path_buf(), |cwd| cwd.join(config_path))
        };

        // Each referenced document is matched in every spelling a platform might
        // report, the same way the main config is: macOS reports canonical paths,
        // Linux reports lexical ones.
        let mut expanded = std::collections::HashSet::with_capacity(referenced.len().saturating_mul(3));
        for path in referenced {
            expanded.insert(path.clone());
            if let Ok(resolved) = std::fs::canonicalize(path) {
                expanded.insert(resolved);
            }
            // An absolute path is already covered by the insert above; only a
            // relative one needs its cwd-joined spelling.
            if !path.is_absolute()
                && let Ok(cwd) = std::env::current_dir()
            {
                expanded.insert(cwd.join(path));
            }
        }

        Self {
            absolute,
            accept_all: is_symlink,
            canonical,
            original: config_path.to_path_buf(),
            referenced: expanded,
        }
    }

    /// Whether a filesystem event should trigger a reload attempt.
    fn matches(&self, event: &notify::Event) -> bool {
        self.accept_all
            || event.paths.iter().any(|path| {
                path == &self.canonical
                    || path == &self.absolute
                    || path == &self.original
                    || self.referenced.contains(path)
            })
    }
}

/// Set up a [`RecommendedWatcher`] that sends to the given channel
/// on relevant filesystem events targeting the config file.
///
/// Events for unrelated files in the same directory are ignored
/// (unless the config path is a symlink — see [`PathFilter`]). The
/// filter is read through the shared lock, so events arriving after a
/// reload that swapped in a new document set are judged against it.
///
/// [`RecommendedWatcher`]: notify::RecommendedWatcher
fn setup_watcher(
    tx: mpsc::Sender<()>,
    watch_dirs: &[PathBuf],
    config_path: &std::path::Path,
    filter: &Arc<RwLock<PathFilter>>,
) -> Result<RecommendedWatcher, notify::Error> {
    let event_filter = Arc::clone(filter);
    let mut watcher = notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| match res {
        Ok(event) => {
            let triggers = {
                let active = event_filter.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                should_trigger(&active, &event)
            };
            if triggers && tx.try_send(()).is_err() {
                tracing::trace!("config watcher channel full, event coalesced by debounce");
            }
        },
        Err(err) => {
            tracing::warn!(error = %err, "config file watcher error");
        },
    })?;

    // A referenced document commonly lives outside the main config's directory,
    // so one watch is not enough. Each directory is registered separately and
    // non-recursively, keeping the existing blast radius per directory.
    // Only the main config's directory is mandatory: a referenced document
    // whose directory cannot be watched must not disable hot reload for the
    // main config as well.
    let config_dir = watch_dir_for_path(config_path);
    for dir in watch_dirs {
        if *dir == config_dir {
            watcher.watch(dir, RecursiveMode::NonRecursive)?;
        } else if let Err(err) = watcher.watch(dir, RecursiveMode::NonRecursive) {
            tracing::warn!(
                dir = %dir.display(),
                error = %err,
                "failed to watch referenced document directory; edits there will not trigger reload"
            );
        }
    }
    Ok(watcher)
}

/// Whether a notify event should trigger a reload.
///
/// A rescan event (inotify queue overflow) carries no paths and may hide
/// an edit to a watched file, so it always triggers; the content-hash gate
/// discards it when nothing changed.
fn should_trigger(filter: &PathFilter, event: &notify::Event) -> bool {
    event.need_rescan() || (is_relevant_event(event.kind) && filter.matches(event))
}

/// Drain pending events and sleep for the debounce window.
async fn drain_and_debounce(rx: &mut mpsc::Receiver<()>) {
    tokio::time::sleep(Duration::from_millis(DEBOUNCE_MS)).await;
    while rx.try_recv().is_ok() {}
}

/// Whether a notify event kind is relevant for config reload.
fn is_relevant_event(kind: EventKind) -> bool {
    matches!(kind, EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_))
}

/// Resolve the directory to watch for a given config path.
///
/// Falls back to `.` when the path has no non-empty parent, covering
/// bare filenames like `praxis.yaml` where [`std::path::Path::parent`] returns
/// `Some("")` rather than `None`.
fn watch_dir_for_path(path: &std::path::Path) -> PathBuf {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .to_path_buf()
}

/// Directories to watch: the main config's, plus one per referenced document.
///
/// A referenced document commonly lives outside the main config's directory, so
/// one watch is not enough. Sorted and de-duplicated, since documents alongside
/// the config need no second watch.
fn watch_dirs_for(config_path: &std::path::Path, referenced: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs = vec![watch_dir_for_path(config_path)];
    for path in referenced {
        dirs.push(watch_dir_for_path(path));
    }
    dirs.sort();
    dirs.dedup();
    dirs
}

/// Compute the backoff duration for a given consecutive failure count.
///
/// Starts at [`BACKOFF_BASE_SECS`] and doubles with each subsequent
/// failure, capped at [`BACKOFF_MAX_SECS`].
///
/// ```
/// # use std::time::Duration;
/// // First failure → 1s, second → 2s, third → 4s, ...
/// ```
fn backoff_duration(consecutive_failures: u32) -> Duration {
    let exp = consecutive_failures.saturating_sub(1).min(63);
    let secs = BACKOFF_BASE_SECS
        .saturating_mul(1_u64.checked_shl(exp).unwrap_or(u64::MAX))
        .min(BACKOFF_MAX_SECS);
    Duration::from_secs(secs)
}

/// Combine filter-document and service `referenced_files` into one stable
/// watch list: sorted and deduplicated, so a given configuration hashes
/// identically at startup and after any reload.
pub(crate) fn merged_referenced_files(filter_documents: Vec<PathBuf>, service_files: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut files = filter_documents;
    files.extend(service_files);
    files.sort();
    files.dedup();
    files
}

/// Hash of the main config plus every document it references, for change detection.
///
/// Referenced documents have to be included, not just the main config. A filter
/// that loads an external document would otherwise never pick up edits to it: the
/// main config stays byte-identical, the unchanged-content check suppresses the
/// rebuild, and the filter keeps serving what it loaded at startup. The only trace
/// is a debug line saying the config was unchanged, which is true and misleading.
/// See praxis-proxy/praxis#900.
///
/// Paths are hashed in the order given, which the caller keeps stable, and the
/// path itself is folded in alongside the content so that swapping two documents'
/// contents still changes the hash. An unreadable document hashes as a distinct
/// marker rather than as empty, so a document disappearing is a change.
pub(crate) fn composite_hash(main: &str, referenced: &[PathBuf]) -> u64 {
    let mut hasher = DefaultHasher::new();
    hasher.write(main.as_bytes());
    for path in referenced {
        hasher.write(path.as_os_str().as_encoded_bytes());
        match std::fs::read(path) {
            Ok(bytes) => hasher.write(&bytes),
            Err(_) => hasher.write(b"<unreadable>"),
        }
    }
    hasher.finish()
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::disallowed_methods,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "tests"
)]
mod tests {
    use super::*;

    /// Drive the async [`super::handle_reload`] on a throwaway runtime, with
    /// a fresh service-registry slot and shutdown token.
    ///
    /// Mirrors the pre-services synchronous signature so existing watcher
    /// tests keep exercising the same seam.
    #[expect(clippy::too_many_arguments, reason = "mirrors handle_reload")]
    fn handle_reload(
        config_path: &std::path::Path,
        referenced_files: &mut Vec<PathBuf>,
        current_config: &mut Config,
        content_hash: &mut u64,
        registry: &FilterRegistry,
        pipelines: &(impl ReloadTarget + Sync),
        listener_meta: &praxis_protocol::http::health::ListenerMetaStore,
        cluster_meta: &praxis_protocol::http::health::ClusterMetaStore,
        health_shutdown: &Arc<Mutex<CancellationToken>>,
        health_lifecycle: Option<&HealthTaskLifecycle>,
        kv_stores: &praxis_core::kv::KvStoreRegistry,
        session_stores: &Arc<praxis_filter::SessionStoreRegistry>,
        slow_start_registry: &Arc<praxis_filter::SlowStartRegistry>,
        subrequest_client: &praxis_core::subrequest::SubRequestClient,
        log_level: Option<&Arc<praxis_core::logging::LogLevelState>>,
        composition: &PipelineComposition,
        job_handle: Option<&praxis_filter::jobs::JobHandle>,
    ) -> ReloadOutcome {
        let slot = fresh_service_slot();
        let token = CancellationToken::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(super::handle_reload(
            config_path,
            referenced_files,
            current_config,
            content_hash,
            registry,
            pipelines,
            listener_meta,
            cluster_meta,
            health_shutdown,
            health_lifecycle,
            kv_stores,
            session_stores,
            slow_start_registry,
            subrequest_client,
            log_level,
            composition,
            job_handle,
            &slot,
            &token,
        ))
    }

    /// A slot over an empty factory registry, for watcher tests without
    /// services.
    fn fresh_service_slot() -> Arc<crate::reload::ServiceRegistrySlot> {
        Arc::new(crate::reload::ServiceRegistrySlot::new(
            PipelineComposition::default().shared_service_factories(),
            2,
        ))
    }

    #[test]
    fn rescan_event_triggers_without_paths() {
        let filter = PathFilter::new(std::path::Path::new("/etc/praxis/config.yaml"), &[]);
        let event = notify::Event::new(EventKind::Other).set_flag(notify::event::Flag::Rescan);
        assert!(should_trigger(&filter, &event), "a rescan must trigger a reload check");
    }

    #[test]
    fn unrelated_other_event_does_not_trigger() {
        let filter = PathFilter::new(std::path::Path::new("/etc/praxis/config.yaml"), &[]);
        let event = notify::Event::new(EventKind::Other);
        assert!(!should_trigger(&filter, &event), "a plain other event is ignored");
    }

    #[test]
    fn unwatchable_referenced_dir_does_not_fail_setup() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.yaml");
        std::fs::write(&config_path, "listeners: []\n").unwrap();
        let missing = dir.path().join("missing").join("policy.yaml");
        let watch_dirs = vec![watch_dir_for_path(&config_path), watch_dir_for_path(&missing)];
        let (tx, _rx) = mpsc::channel(1);
        let filter = Arc::new(RwLock::new(PathFilter::new(
            &config_path,
            std::slice::from_ref(&missing),
        )));
        let result = setup_watcher(tx, &watch_dirs, &config_path, &filter);
        assert!(result.is_ok(), "a missing referenced dir must only warn");
    }

    #[test]
    fn is_relevant_event_create() {
        assert!(
            is_relevant_event(EventKind::Create(notify::event::CreateKind::File)),
            "Create events should be relevant"
        );
    }

    #[test]
    fn is_relevant_event_modify() {
        assert!(
            is_relevant_event(EventKind::Modify(notify::event::ModifyKind::Data(
                notify::event::DataChange::Content
            ))),
            "Modify events should be relevant"
        );
    }

    #[test]
    fn is_relevant_event_access_not_relevant() {
        assert!(
            !is_relevant_event(EventKind::Access(notify::event::AccessKind::Read)),
            "Access events should not be relevant"
        );
    }

    #[test]
    fn is_relevant_event_remove() {
        assert!(
            is_relevant_event(EventKind::Remove(notify::event::RemoveKind::File)),
            "remove events should be relevant"
        );
    }

    // -------------------------------------------------------------------------
    // PathFilter unit tests
    // -------------------------------------------------------------------------

    #[test]
    fn path_filter_matches_original_path() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "test").unwrap();

        let filter = PathFilter::new(&config, &[]);
        let event = make_event(vec![config.clone()]);
        assert!(filter.matches(&event), "should match original path");
    }

    #[test]
    fn path_filter_matches_canonical_path() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "test").unwrap();

        let filter = PathFilter::new(&config, &[]);
        let canonical = std::fs::canonicalize(&config).unwrap();
        let event = make_event(vec![canonical]);
        assert!(filter.matches(&event), "should match canonical path (macOS FSEvents)");
    }

    #[test]
    fn path_filter_rejects_unrelated_path() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "test").unwrap();

        let filter = PathFilter::new(&config, &[]);
        let event = make_event(vec![dir.path().join("other.txt")]);
        assert!(!filter.matches(&event), "should reject unrelated path");
    }

    #[test]
    fn path_filter_accepts_all_for_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real-config.yaml");
        std::fs::write(&target, "test").unwrap();
        let link = dir.path().join("config.yaml");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let filter = PathFilter::new(&link, &[]);
        assert!(filter.accept_all, "symlinked config should set accept_all");

        let event = make_event(vec![dir.path().join("..data")]);
        assert!(
            filter.matches(&event),
            "symlinked config should accept events for unrelated paths"
        );
    }

    #[test]
    fn path_filter_matches_absolute_lexical_path() {
        let _lock = CWD_MUTEX.get_or_init(Mutex::default).lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _cwd = CwdGuard::new(dir.path());

        let subdir_rel = PathBuf::from("conf");
        std::fs::create_dir(&subdir_rel).unwrap();
        let config_rel = subdir_rel.join("config.yaml");
        std::fs::write(&config_rel, "test").unwrap();

        let filter = PathFilter::new(&config_rel, &[]);

        tracing::info!("simulating inotify-reported cwd-joined absolute path");
        let cwd = std::env::current_dir().unwrap();
        let abs_lexical = cwd.join(&config_rel);
        let event = make_event(vec![abs_lexical]);
        assert!(
            filter.matches(&event),
            "should match absolute lexical path from inotify on Linux"
        );
    }

    #[test]
    fn path_filter_matches_parent_relative_path() {
        let _lock = CWD_MUTEX.get_or_init(Mutex::default).lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let subdir = dir.path().join("sub");
        std::fs::create_dir(&subdir).unwrap();
        let _cwd = CwdGuard::new(&subdir);

        let config_abs = dir.path().join("config.yaml");
        std::fs::write(&config_abs, "test").unwrap();

        let relative = PathBuf::from("..").join("config.yaml");
        let filter = PathFilter::new(&relative, &[]);

        tracing::info!("verifying canonical match: absolute field stores cwd + ../config.yaml with .. preserved");
        let canonical = std::fs::canonicalize(&config_abs).unwrap();
        let event = make_event(vec![canonical]);
        assert!(
            filter.matches(&event),
            "should match canonical path for parent-relative config"
        );

        tracing::info!("verifying cwd-joined form matches");
        let cwd = std::env::current_dir().unwrap();
        let abs_with_dotdot = cwd.join(&relative);
        let dotdot_event = make_event(vec![abs_with_dotdot]);
        assert!(
            filter.matches(&dotdot_event),
            "should match cwd-joined path retaining .. components"
        );
    }

    #[test]
    fn path_filter_regular_file_not_accept_all() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "test").unwrap();

        let filter = PathFilter::new(&config, &[]);
        assert!(!filter.accept_all, "regular file should not set accept_all");
    }

    // -------------------------------------------------------------------------
    // Integration tests
    // -------------------------------------------------------------------------

    #[test]
    fn referenced_document_change_is_detected_with_main_config_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let doc = dir.path().join("policy.yaml");
        std::fs::write(&doc, "plugins: []\n").unwrap();

        let refs = vec![doc.clone()];
        let before = composite_hash(VALID_YAML, &refs);

        std::fs::write(&doc, "plugins: [{name: added}]\n").unwrap();
        let after = composite_hash(VALID_YAML, &refs);

        assert_ne!(
            before, after,
            "editing a referenced document must change the gate's hash, or the reload is suppressed",
        );
    }

    #[test]
    fn referenced_document_removal_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let doc = dir.path().join("policy.yaml");
        std::fs::write(&doc, "plugins: []\n").unwrap();
        let refs = vec![doc.clone()];
        let present = composite_hash(VALID_YAML, &refs);

        std::fs::remove_file(&doc).unwrap();
        assert_ne!(
            present,
            composite_hash(VALID_YAML, &refs),
            "a removed document is a change"
        );
    }

    #[test]
    fn swapping_two_referenced_documents_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.yaml");
        let path_b = dir.path().join("b.yaml");
        std::fs::write(&path_a, "one\n").unwrap();
        std::fs::write(&path_b, "two\n").unwrap();
        let refs = vec![path_a.clone(), path_b.clone()];
        let before = composite_hash(VALID_YAML, &refs);

        std::fs::write(&path_a, "two\n").unwrap();
        std::fs::write(&path_b, "one\n").unwrap();
        assert_ne!(
            before,
            composite_hash(VALID_YAML, &refs),
            "swapped contents are a change"
        );
    }

    #[test]
    fn path_filter_matches_a_referenced_document() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("praxis.yaml");
        let doc = dir.path().join("policy.yaml");
        std::fs::write(&config, VALID_YAML).unwrap();
        std::fs::write(&doc, "plugins: []\n").unwrap();

        let filter = PathFilter::new(&config, std::slice::from_ref(&doc));
        let event = notify::Event {
            kind: EventKind::Modify(notify::event::ModifyKind::Data(notify::event::DataChange::Content)),
            paths: vec![doc],
            attrs: notify::event::EventAttributes::default(),
        };
        assert!(filter.matches(&event), "a referenced document's event must be accepted");
    }

    #[test]
    fn path_filter_matches_a_relative_referenced_document_by_absolute_spelling() {
        let _lock = CWD_MUTEX.get_or_init(Mutex::default).lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _cwd = CwdGuard::new(dir.path());

        let config = PathBuf::from("praxis.yaml");
        let doc_rel = PathBuf::from("policy.yaml");
        std::fs::write(&config, VALID_YAML).unwrap();
        std::fs::write(&doc_rel, "plugins: []\n").unwrap();

        let filter = PathFilter::new(&config, std::slice::from_ref(&doc_rel));

        let abs_lexical = std::env::current_dir().unwrap().join(&doc_rel);
        assert!(
            filter.matches(&make_event(vec![abs_lexical])),
            "a relative referenced document must match its cwd-joined spelling"
        );
    }

    #[test]
    fn path_filter_rejects_a_document_that_is_not_referenced() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("praxis.yaml");
        let doc = dir.path().join("policy.yaml");
        std::fs::write(&config, VALID_YAML).unwrap();
        std::fs::write(&doc, "plugins: []\n").unwrap();

        let filter = PathFilter::new(&config, std::slice::from_ref(&doc));
        let event = make_event(vec![dir.path().join("unrelated.yaml")]);
        assert!(
            !filter.matches(&event),
            "a file nobody references must not trigger a reload"
        );
    }

    #[test]
    fn watch_dirs_include_a_referenced_documents_own_directory() {
        let dirs = watch_dirs_for(
            std::path::Path::new("/etc/praxis/praxis.yaml"),
            &[PathBuf::from("/var/lib/praxis/policy.yaml")],
        );
        assert_eq!(
            dirs,
            vec![PathBuf::from("/etc/praxis"), PathBuf::from("/var/lib/praxis")],
            "both directories must be watched"
        );
    }

    #[test]
    fn watch_dirs_collapse_documents_in_the_config_directory() {
        let dirs = watch_dirs_for(
            std::path::Path::new("/etc/praxis/praxis.yaml"),
            &[
                PathBuf::from("/etc/praxis/policy.yaml"),
                PathBuf::from("/etc/praxis/other.yaml"),
            ],
        );
        assert_eq!(dirs, vec![PathBuf::from("/etc/praxis")], "one directory, watched once");
    }

    #[test]
    fn failed_reload_leaves_hash_unchanged_so_the_edit_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();

        let mut config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = FilterRegistry::with_builtins();
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let session_stores = Arc::new(praxis_filter::SessionStoreRegistry::new());
        let slow_start_registry = Arc::new(praxis_filter::SlowStartRegistry::new());
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = crate::pipelines::resolve_pipelines(
            &config,
            &registry,
            &health_registry,
            &kv_stores,
            &session_stores,
            &subrequest_client,
        )
        .unwrap();
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let listener_meta = praxis_protocol::http::health::new_listener_meta_store(
            praxis_protocol::http::health::listener_meta_from_config(&config),
        );
        let cluster_meta = praxis_protocol::http::health::new_cluster_meta_store(
            praxis_protocol::http::health::cluster_meta_from_config(&config),
        );

        let original_hash = composite_hash(VALID_YAML, &[]);
        let mut hash = original_hash;
        let mut referenced_files = Vec::new();

        std::fs::write(&config_path, "this: is: not: valid: praxis: config\n").unwrap();
        let outcome = handle_reload(
            &config_path,
            &mut referenced_files,
            &mut config,
            &mut hash,
            &registry,
            &pipelines,
            &listener_meta,
            &cluster_meta,
            &health_shutdown,
            None,
            &kv_stores,
            &session_stores,
            &slow_start_registry,
            &subrequest_client,
            None,
            &PipelineComposition::default(),
            None,
        );

        assert!(
            matches!(outcome, ReloadOutcome::TransientFailure),
            "an unparseable config must report failure"
        );
        assert_eq!(
            hash, original_hash,
            "a failed reload must leave the hash untouched, or the retry is skipped forever",
        );

        std::fs::write(&config_path, VALID_YAML).unwrap();
        let recovered = handle_reload(
            &config_path,
            &mut referenced_files,
            &mut config,
            &mut hash,
            &registry,
            &pipelines,
            &listener_meta,
            &cluster_meta,
            &health_shutdown,
            None,
            &kv_stores,
            &session_stores,
            &slow_start_registry,
            &subrequest_client,
            None,
            &PipelineComposition::default(),
            None,
        );
        assert!(
            matches!(recovered, ReloadOutcome::Applied),
            "a subsequent valid config must reload"
        );
    }

    #[test]
    fn reload_rejects_invalid_log_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();

        let mut config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = FilterRegistry::with_builtins();
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let session_stores = Arc::new(praxis_filter::SessionStoreRegistry::new());
        let slow_start_registry = Arc::new(praxis_filter::SlowStartRegistry::new());
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = crate::pipelines::resolve_pipelines(
            &config,
            &registry,
            &health_registry,
            &kv_stores,
            &session_stores,
            &subrequest_client,
        )
        .unwrap();
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let listener_meta = praxis_protocol::http::health::new_listener_meta_store(
            praxis_protocol::http::health::listener_meta_from_config(&config),
        );
        let cluster_meta = praxis_protocol::http::health::new_cluster_meta_store(
            praxis_protocol::http::health::cluster_meta_from_config(&config),
        );
        let original_hash = composite_hash(VALID_YAML, &[]);
        let mut hash = original_hash;
        let mut referenced_files = Vec::new();

        std::fs::write(
            &config_path,
            format!("{VALID_YAML}runtime:\n  log_overrides:\n    praxis_core: verbose\n"),
        )
        .unwrap();
        let outcome = handle_reload(
            &config_path,
            &mut referenced_files,
            &mut config,
            &mut hash,
            &registry,
            &pipelines,
            &listener_meta,
            &cluster_meta,
            &health_shutdown,
            None,
            &kv_stores,
            &session_stores,
            &slow_start_registry,
            &subrequest_client,
            None,
            &PipelineComposition::default(),
            None,
        );

        assert!(
            matches!(outcome, ReloadOutcome::TransientFailure),
            "a config with an invalid log_overrides level must not reload"
        );
        assert!(
            config.runtime.log_overrides.is_empty(),
            "a rejected reload must leave the running config untouched"
        );
        assert_eq!(hash, original_hash, "a rejected reload must leave the hash untouched");
    }

    #[test]
    fn startup_precheck_applies_an_edit_made_after_load() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();
        let file = praxis_core::config::ConfigFile::read(&config_path).unwrap();
        let config = Config::from_config_file(&file).unwrap();
        std::fs::write(&config_path, VALID_YAML_CHANGED).unwrap();

        let baseline = composite_hash(&file.content, &[]);
        let (outcome, hash, swapped) = run_precheck(&config_path, config, baseline);

        assert!(
            matches!(outcome, ReloadOutcome::Applied),
            "the edited config is valid and must reload"
        );
        assert!(swapped, "an edit made after load must be applied by the pre-check");
        assert_eq!(
            hash,
            composite_hash(VALID_YAML_CHANGED, &[]),
            "the applied edit becomes the new baseline"
        );
    }

    #[test]
    fn startup_precheck_is_a_noop_when_the_file_is_unchanged_since_load() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();
        let file = praxis_core::config::ConfigFile::read(&config_path).unwrap();
        let config = Config::from_config_file(&file).unwrap();

        let baseline = composite_hash(&file.content, &[]);
        let (outcome, hash, swapped) = run_precheck(&config_path, config, baseline);

        assert!(
            matches!(outcome, ReloadOutcome::Applied),
            "unchanged content is not a failure"
        );
        assert!(!swapped, "unchanged content must not rebuild pipelines");
        assert_eq!(hash, baseline, "the baseline must stay as loaded");
    }

    #[test]
    fn watcher_exits_on_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();

        let config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = Arc::new(FilterRegistry::with_builtins());
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = Arc::new(
            crate::pipelines::resolve_pipelines(
                &config,
                &registry,
                &health_registry,
                &kv_stores,
                &Arc::new(praxis_filter::SessionStoreRegistry::new()),
                &subrequest_client,
            )
            .unwrap(),
        );
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let shutdown = CancellationToken::new();

        let handle = spawn_config_watcher(WatcherParams {
            config_path,
            health_shutdown,
            health_lifecycle: None,
            initial_content_hash: composite_hash(VALID_YAML, &[]),
            initial_config: config.clone(),
            kv_stores: praxis_core::kv::KvStoreRegistry::new(),
            session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
            slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
            pipelines: Arc::new(WatcherReloadTarget::new(pipelines)),
            referenced_files: Vec::new(),
            listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                praxis_protocol::http::health::listener_meta_from_config(&config),
            ),
            cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                praxis_protocol::http::health::cluster_meta_from_config(&config),
            ),
            registry,
            shutdown: shutdown.clone(),
            service_registry: fresh_service_slot(),
            subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            log_level: None,
            pipeline_composition: PipelineComposition::default(),
            job_handle: None,
        });

        std::thread::sleep(Duration::from_millis(100));
        shutdown.cancel();
        let result = handle.join();
        assert!(result.is_ok(), "watcher thread should exit cleanly on cancel");
    }

    #[test]
    fn watcher_reloads_on_file_change() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();

        let config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = Arc::new(FilterRegistry::with_builtins());
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = Arc::new(
            crate::pipelines::resolve_pipelines(
                &config,
                &registry,
                &health_registry,
                &kv_stores,
                &Arc::new(praxis_filter::SessionStoreRegistry::new()),
                &subrequest_client,
            )
            .unwrap(),
        );
        let old_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let shutdown = CancellationToken::new();

        let _handle = spawn_config_watcher(WatcherParams {
            config_path: config_path.clone(),
            health_shutdown,
            health_lifecycle: None,
            initial_content_hash: composite_hash(VALID_YAML, &[]),
            initial_config: config.clone(),
            kv_stores: praxis_core::kv::KvStoreRegistry::new(),
            referenced_files: Vec::new(),
            session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
            slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
            pipelines: Arc::new(WatcherReloadTarget::new(Arc::clone(&pipelines))),
            listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                praxis_protocol::http::health::listener_meta_from_config(&config),
            ),
            cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                praxis_protocol::http::health::cluster_meta_from_config(&config),
            ),
            registry: Arc::clone(&registry),
            shutdown: shutdown.clone(),
            service_registry: fresh_service_slot(),
            subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            log_level: None,
            pipeline_composition: PipelineComposition::default(),
            job_handle: None,
        });

        std::thread::sleep(Duration::from_millis(WATCHER_STARTUP_MS));

        std::fs::write(&config_path, VALID_YAML_CHANGED).unwrap();

        poll_until(Duration::from_secs(5), || {
            Arc::as_ptr(&pipelines.get("web").unwrap().load()) != old_ptr
        });

        let new_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_ne!(old_ptr, new_ptr, "pipeline should be swapped after config file change");

        shutdown.cancel();
    }

    #[test]
    fn watcher_survives_invalid_config() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();

        let config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = Arc::new(FilterRegistry::with_builtins());
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = Arc::new(
            crate::pipelines::resolve_pipelines(
                &config,
                &registry,
                &health_registry,
                &kv_stores,
                &Arc::new(praxis_filter::SessionStoreRegistry::new()),
                &subrequest_client,
            )
            .unwrap(),
        );
        let old_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let shutdown = CancellationToken::new();

        let _handle = spawn_config_watcher(WatcherParams {
            config_path: config_path.clone(),
            health_shutdown,
            health_lifecycle: None,
            initial_content_hash: composite_hash(VALID_YAML, &[]),
            initial_config: config.clone(),
            kv_stores: praxis_core::kv::KvStoreRegistry::new(),
            referenced_files: Vec::new(),
            session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
            slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
            pipelines: Arc::new(WatcherReloadTarget::new(Arc::clone(&pipelines))),
            listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                praxis_protocol::http::health::listener_meta_from_config(&config),
            ),
            cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                praxis_protocol::http::health::cluster_meta_from_config(&config),
            ),
            registry: Arc::clone(&registry),
            shutdown: shutdown.clone(),
            service_registry: fresh_service_slot(),
            subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            log_level: None,
            pipeline_composition: PipelineComposition::default(),
            job_handle: None,
        });

        std::thread::sleep(Duration::from_millis(WATCHER_STARTUP_MS));

        std::fs::write(&config_path, "invalid: [[[yaml").unwrap();

        std::thread::sleep(Duration::from_millis(DEBOUNCE_MS + 200));

        let current_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_eq!(
            old_ptr, current_ptr,
            "pipeline should be untouched after invalid config"
        );

        std::thread::sleep(Duration::from_secs(BACKOFF_BASE_SECS));
        std::fs::write(&config_path, VALID_YAML_CHANGED).unwrap();

        poll_until(Duration::from_secs(5), || {
            Arc::as_ptr(&pipelines.get("web").unwrap().load()) != old_ptr
        });

        let new_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_ne!(old_ptr, new_ptr, "pipeline should recover after valid config");

        shutdown.cancel();
    }

    #[test]
    fn watch_dir_for_path_bare_filename() {
        assert_eq!(
            watch_dir_for_path(std::path::Path::new("praxis.yaml")),
            PathBuf::from("."),
            "bare filename should resolve to current directory"
        );
    }

    #[test]
    fn watch_dir_for_path_with_directory() {
        assert_eq!(
            watch_dir_for_path(std::path::Path::new("/etc/praxis/praxis.yaml")),
            PathBuf::from("/etc/praxis"),
            "absolute path should use its parent directory"
        );
    }

    #[test]
    fn watcher_starts_with_bare_filename() {
        let _lock = CWD_MUTEX.get_or_init(Mutex::default).lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let _cwd = CwdGuard::new(dir.path());

        std::fs::write("praxis.yaml", VALID_YAML).unwrap();

        let config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = Arc::new(FilterRegistry::with_builtins());
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = Arc::new(
            crate::pipelines::resolve_pipelines(
                &config,
                &registry,
                &health_registry,
                &kv_stores,
                &Arc::new(praxis_filter::SessionStoreRegistry::new()),
                &subrequest_client,
            )
            .unwrap(),
        );
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let shutdown = CancellationToken::new();

        let handle = spawn_config_watcher(WatcherParams {
            config_path: PathBuf::from("praxis.yaml"),
            health_shutdown,
            health_lifecycle: None,
            initial_content_hash: composite_hash(VALID_YAML, &[]),
            initial_config: config.clone(),
            kv_stores,
            session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
            slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
            pipelines: Arc::new(WatcherReloadTarget::new(pipelines)),
            referenced_files: Vec::new(),
            listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                praxis_protocol::http::health::listener_meta_from_config(&config),
            ),
            cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                praxis_protocol::http::health::cluster_meta_from_config(&config),
            ),
            registry,
            shutdown: shutdown.clone(),
            service_registry: fresh_service_slot(),
            subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            log_level: None,
            pipeline_composition: PipelineComposition::default(),
            job_handle: None,
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            assert!(
                !handle.is_finished(),
                "watcher exited early: bare filename caused empty-path notify error"
            );
        }
        shutdown.cancel();
        handle.join().unwrap();
    }

    #[test]
    fn hash_content_deterministic() {
        let first = composite_hash("hello world", &[]);
        let second = composite_hash("hello world", &[]);
        assert_eq!(first, second, "same content should produce the same hash");
    }

    #[test]
    fn hash_content_differs_for_different_input() {
        let first = composite_hash("status: 200", &[]);
        let second = composite_hash("status: 201", &[]);
        assert_ne!(first, second, "different content should produce different hashes");
    }

    #[test]
    fn watcher_skips_reload_on_unchanged_content() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();

        let config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = Arc::new(FilterRegistry::with_builtins());
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = Arc::new(
            crate::pipelines::resolve_pipelines(
                &config,
                &registry,
                &health_registry,
                &kv_stores,
                &Arc::new(praxis_filter::SessionStoreRegistry::new()),
                &subrequest_client,
            )
            .unwrap(),
        );
        let old_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let shutdown = CancellationToken::new();

        let _handle = spawn_config_watcher(WatcherParams {
            config_path: config_path.clone(),
            health_shutdown,
            health_lifecycle: None,
            initial_content_hash: composite_hash(VALID_YAML, &[]),
            initial_config: config.clone(),
            kv_stores: praxis_core::kv::KvStoreRegistry::new(),
            referenced_files: Vec::new(),
            session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
            slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
            pipelines: Arc::new(WatcherReloadTarget::new(Arc::clone(&pipelines))),
            listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                praxis_protocol::http::health::listener_meta_from_config(&config),
            ),
            cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                praxis_protocol::http::health::cluster_meta_from_config(&config),
            ),
            registry: Arc::clone(&registry),
            shutdown: shutdown.clone(),
            service_registry: fresh_service_slot(),
            subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            log_level: None,
            pipeline_composition: PipelineComposition::default(),
            job_handle: None,
        });

        std::thread::sleep(Duration::from_millis(WATCHER_STARTUP_MS));

        std::fs::write(&config_path, VALID_YAML).unwrap();

        std::thread::sleep(Duration::from_millis(DEBOUNCE_MS * 3));

        let current_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_eq!(
            old_ptr, current_ptr,
            "pipeline should not be swapped when content is unchanged"
        );

        std::fs::write(&config_path, VALID_YAML_CHANGED).unwrap();

        poll_until(Duration::from_secs(5), || {
            Arc::as_ptr(&pipelines.get("web").unwrap().load()) != old_ptr
        });

        let new_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_ne!(
            old_ptr, new_ptr,
            "pipeline should be swapped after actual content change"
        );

        shutdown.cancel();
    }

    #[test]
    fn watcher_ignores_unrelated_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();

        let config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = Arc::new(FilterRegistry::with_builtins());
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = Arc::new(
            crate::pipelines::resolve_pipelines(
                &config,
                &registry,
                &health_registry,
                &kv_stores,
                &Arc::new(praxis_filter::SessionStoreRegistry::new()),
                &subrequest_client,
            )
            .unwrap(),
        );
        let old_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let shutdown = CancellationToken::new();

        tracing::info!("seeding watcher with stale hash so any reload attempt rebuilds the pipeline");
        let _handle = spawn_config_watcher(WatcherParams {
            config_path: config_path.clone(),
            health_shutdown,
            health_lifecycle: None,
            initial_content_hash: 0,
            initial_config: config.clone(),
            kv_stores: praxis_core::kv::KvStoreRegistry::new(),
            referenced_files: Vec::new(),
            session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
            slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
            pipelines: Arc::new(WatcherReloadTarget::new(Arc::clone(&pipelines))),
            listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                praxis_protocol::http::health::listener_meta_from_config(&config),
            ),
            cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                praxis_protocol::http::health::cluster_meta_from_config(&config),
            ),
            registry: Arc::clone(&registry),
            shutdown: shutdown.clone(),
            service_registry: fresh_service_slot(),
            subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            log_level: None,
            pipeline_composition: PipelineComposition::default(),
            job_handle: None,
        });

        tracing::info!("waiting for startup pre-check reload (mismatched hash triggers swap)");
        poll_until(Duration::from_secs(5), || {
            Arc::as_ptr(&pipelines.get("web").unwrap().load()) != old_ptr
        });
        let after_startup = Arc::as_ptr(&pipelines.get("web").unwrap().load());

        tracing::info!("writing only unrelated files, no config touches");
        for i in 0..5 {
            let unrelated = dir.path().join(format!("unrelated-{i}.tmp"));
            std::fs::write(&unrelated, format!("noise {i}")).unwrap();
        }

        std::thread::sleep(Duration::from_millis(DEBOUNCE_MS * 3));

        let current_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_eq!(
            after_startup, current_ptr,
            "pipeline should not be swapped when only unrelated files change"
        );

        shutdown.cancel();
    }

    #[test]
    fn watcher_reloads_symlinked_config() {
        let dir = tempfile::tempdir().unwrap();

        let target_v1 = dir.path().join("config-v1.yaml");
        std::fs::write(&target_v1, VALID_YAML).unwrap();

        let link = dir.path().join("praxis.yaml");
        std::os::unix::fs::symlink(&target_v1, &link).unwrap();

        let config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = Arc::new(FilterRegistry::with_builtins());
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = Arc::new(
            crate::pipelines::resolve_pipelines(
                &config,
                &registry,
                &health_registry,
                &kv_stores,
                &Arc::new(praxis_filter::SessionStoreRegistry::new()),
                &subrequest_client,
            )
            .unwrap(),
        );
        let old_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        let health_shutdown = Arc::new(Mutex::new(CancellationToken::new()));
        let shutdown = CancellationToken::new();

        let _handle = spawn_config_watcher(WatcherParams {
            config_path: link.clone(),
            health_shutdown,
            health_lifecycle: None,
            initial_content_hash: composite_hash(VALID_YAML, &[]),
            initial_config: config.clone(),
            kv_stores: praxis_core::kv::KvStoreRegistry::new(),
            referenced_files: Vec::new(),
            session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
            slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
            pipelines: Arc::new(WatcherReloadTarget::new(Arc::clone(&pipelines))),
            listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                praxis_protocol::http::health::listener_meta_from_config(&config),
            ),
            cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                praxis_protocol::http::health::cluster_meta_from_config(&config),
            ),
            registry: Arc::clone(&registry),
            shutdown: shutdown.clone(),
            service_registry: fresh_service_slot(),
            subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            log_level: None,
            pipeline_composition: PipelineComposition::default(),
            job_handle: None,
        });

        std::thread::sleep(Duration::from_millis(WATCHER_STARTUP_MS));

        tracing::info!("rotating symlink target (simulates K8s ConfigMap rotation)");
        let target_v2 = dir.path().join("config-v2.yaml");
        std::fs::write(&target_v2, VALID_YAML_CHANGED).unwrap();
        let tmp_link = dir.path().join("praxis.yaml.tmp");
        std::os::unix::fs::symlink(&target_v2, &tmp_link).unwrap();
        std::fs::rename(&tmp_link, &link).unwrap();

        poll_until(Duration::from_secs(5), || {
            Arc::as_ptr(&pipelines.get("web").unwrap().load()) != old_ptr
        });

        let new_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_ne!(
            old_ptr, new_ptr,
            "pipeline should be swapped after symlink target rotation"
        );

        shutdown.cancel();
    }

    #[test]
    fn backoff_duration_starts_at_base() {
        assert_eq!(
            backoff_duration(1),
            Duration::from_secs(BACKOFF_BASE_SECS),
            "first failure should use base backoff"
        );
    }

    #[test]
    fn backoff_duration_doubles_each_failure() {
        assert_eq!(
            backoff_duration(2),
            Duration::from_secs(2),
            "second failure should double"
        );
        assert_eq!(
            backoff_duration(3),
            Duration::from_secs(4),
            "third failure should be 4s"
        );
        assert_eq!(
            backoff_duration(4),
            Duration::from_secs(8),
            "fourth failure should be 8s"
        );
    }

    #[test]
    fn backoff_duration_caps_at_max() {
        assert_eq!(
            backoff_duration(7),
            Duration::from_secs(BACKOFF_MAX_SECS),
            "large failure counts should cap at max"
        );
        assert_eq!(
            backoff_duration(100),
            Duration::from_secs(BACKOFF_MAX_SECS),
            "very large failure counts should cap at max"
        );
    }

    #[test]
    fn backoff_duration_zero_failures() {
        assert_eq!(
            backoff_duration(0),
            Duration::from_secs(BACKOFF_BASE_SECS),
            "zero failures should still use base backoff"
        );
    }

    #[test]
    fn backoff_remaining_is_none_without_a_failure() {
        assert!(
            backoff_remaining(0, None).is_none(),
            "nothing is being held back before the first failure"
        );
    }

    #[test]
    fn backoff_remaining_is_none_once_the_window_elapses() {
        let long_ago = Instant::now() - Duration::from_secs(BACKOFF_MAX_SECS * 2);
        assert!(
            backoff_remaining(10, Some(long_ago)).is_none(),
            "an elapsed window should not hold back a retry"
        );
    }

    #[test]
    fn backoff_remaining_reports_time_left_inside_the_window() {
        let remaining =
            backoff_remaining(1, Some(Instant::now())).expect("a fresh failure should hold back the next attempt");
        assert!(
            remaining <= Duration::from_secs(BACKOFF_BASE_SECS),
            "remaining must not exceed the window, got {remaining:?}"
        );
    }

    #[test]
    fn failed_startup_precheck_arms_deferred_retry() {
        let mut failures = 0;
        let mut last = None;
        let pending = arm_startup_retry(ReloadOutcome::TransientFailure, &mut failures, &mut last);
        assert!(pending, "a failed pre-check must leave a reload pending");
        assert_eq!(failures, 1, "a failed pre-check must arm backoff");
        assert!(last.is_some(), "a failed pre-check must record the failure time");
    }

    #[test]
    fn clean_startup_precheck_leaves_nothing_pending() {
        let mut failures = 0;
        let mut last = None;
        let pending = arm_startup_retry(ReloadOutcome::Applied, &mut failures, &mut last);
        assert!(!pending, "a clean pre-check must not schedule a retry");
        assert_eq!(failures, 0, "a clean pre-check must not count as a failure");
        assert!(last.is_none(), "a clean pre-check must not record a failure time");
    }

    #[test]
    fn restart_required_precheck_waits_for_the_next_edit() {
        let mut failures = 0;
        let mut last = None;
        let pending = arm_startup_retry(ReloadOutcome::RestartRequired, &mut failures, &mut last);
        assert!(!pending, "a restart-required pre-check must not loop on backoff");
        assert_eq!(failures, 0, "a restart-required rejection resets the failure count");
        assert!(last.is_none(), "a restart-required rejection records no failure time");
    }

    #[test]
    fn deferred_reload_is_retried_after_backoff_without_a_new_event() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        std::fs::write(&config_path, VALID_YAML).unwrap();

        let config = Config::from_yaml(VALID_YAML).unwrap();
        let registry = Arc::new(FilterRegistry::with_builtins());
        let health_registry = Arc::new(std::collections::HashMap::new());
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let session_stores = Arc::new(praxis_filter::SessionStoreRegistry::new());
        let pipelines = Arc::new(
            crate::pipelines::resolve_pipelines(
                &config,
                &registry,
                &health_registry,
                &kv_stores,
                &session_stores,
                &subrequest_client,
            )
            .unwrap(),
        );
        let old_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        let shutdown = CancellationToken::new();

        let _handle = spawn_config_watcher(WatcherParams {
            config_path: config_path.clone(),
            health_shutdown: Arc::new(Mutex::new(CancellationToken::new())),
            health_lifecycle: None,
            initial_content_hash: composite_hash(VALID_YAML, &[]),
            initial_config: config.clone(),
            kv_stores: praxis_core::kv::KvStoreRegistry::new(),
            session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
            slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
            pipelines: Arc::new(WatcherReloadTarget::new(Arc::clone(&pipelines))),
            referenced_files: Vec::new(),
            listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                praxis_protocol::http::health::listener_meta_from_config(&config),
            ),
            cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                praxis_protocol::http::health::cluster_meta_from_config(&config),
            ),
            registry: Arc::clone(&registry),
            shutdown: shutdown.clone(),
            service_registry: fresh_service_slot(),
            subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            log_level: None,
            pipeline_composition: PipelineComposition::default(),
            job_handle: None,
        });

        std::thread::sleep(Duration::from_millis(WATCHER_STARTUP_MS));

        std::fs::write(&config_path, "invalid: [[[yaml").unwrap();
        std::thread::sleep(Duration::from_millis(DEBOUNCE_MS + 200));

        std::fs::write(&config_path, VALID_YAML_CHANGED).unwrap();
        std::thread::sleep(Duration::from_millis(DEBOUNCE_MS + 200));

        std::thread::sleep(Duration::from_secs(BACKOFF_BASE_SECS + 1));

        let current_ptr = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        assert_ne!(
            old_ptr, current_ptr,
            "the corrected config should be applied once the backoff elapses, with no further file events"
        );

        shutdown.cancel();
    }

    // -------------------------------------------------------------------------
    // Service referenced_files and reload classification
    // -------------------------------------------------------------------------

    /// Shared observation and steering state for [`SecretServiceFactory`]
    /// instances.
    #[derive(Default)]
    struct SecretServiceState {
        /// `validate_config` invocations: one per reload attempt that
        /// reached candidate resolution.
        validate_calls: std::sync::atomic::AtomicUsize,
        /// `create` invocations, in order.
        creates: Mutex<Vec<String>>,
        /// Payload drops, in order.
        drops: Mutex<Vec<String>>,
        /// While set, every stop hook parks until cleared, letting a test
        /// control how long a retiring instance drains.
        stop_parked: std::sync::atomic::AtomicBool,
        /// Secret bytes loaded by the most recent `create`.
        loaded_secret: Mutex<Option<Vec<u8>>>,
    }

    impl SecretServiceState {
        /// The `create` labels recorded so far.
        fn creates(&self) -> Vec<String> {
            self.creates.lock().unwrap().clone()
        }

        /// The payload-drop labels recorded so far.
        fn drops(&self) -> Vec<String> {
            self.drops.lock().unwrap().clone()
        }

        /// `validate_config` invocations so far.
        fn validate_calls(&self) -> usize {
            self.validate_calls.load(std::sync::atomic::Ordering::Relaxed)
        }

        /// Park (`parked == true`) or release every stop hook.
        fn park_stops(&self, parked: bool) {
            self.stop_parked.store(parked, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Configuration of one `secret_service` instance.
    #[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
    struct SecretServiceConfig {
        /// Label the instance records lifecycle events under.
        label: String,
        /// Secret file the instance loads at creation and declares for
        /// watching.
        #[serde(default)]
        secret_path: Option<PathBuf>,
        /// Config epoch; changing it restarts the instance.
        #[serde(default)]
        epoch: u32,
    }

    /// The `secret_service` payload; records its drop.
    struct SecretService {
        /// Label this instance reports.
        label: String,
        /// Recorder this instance reports into.
        state: Arc<SecretServiceState>,
    }

    impl Drop for SecretService {
        fn drop(&mut self) {
            self.state.drops.lock().unwrap().push(self.label.clone());
        }
    }

    /// A `ServiceFactory` declaring a secret file, whose lifecycle the test
    /// observes through [`SecretServiceState`].
    struct SecretServiceFactory {
        /// Recorder every built instance reports into.
        state: Arc<SecretServiceState>,
    }

    impl SecretServiceFactory {
        /// A factory reporting into `state`.
        fn new(state: &Arc<SecretServiceState>) -> Self {
            Self {
                state: Arc::clone(state),
            }
        }

        /// Whether the secret file's current bytes differ from those the
        /// live instance loaded.
        fn secret_rotated(&self, cfg: &SecretServiceConfig) -> bool {
            let Some(path) = &cfg.secret_path else {
                return false;
            };
            let loaded = self.state.loaded_secret.lock().unwrap().clone();
            matches!((loaded, std::fs::read(path)), (Some(loaded), Ok(current)) if loaded != current)
        }
    }

    impl praxis_filter::ServiceFactory for SecretServiceFactory {
        type Config = SecretServiceConfig;
        type Service = SecretService;

        fn create<'cfg>(
            &'cfg self,
            cfg: &'cfg SecretServiceConfig,
            _build_ctx: &'cfg praxis_filter::ServiceCtx,
        ) -> impl Future<Output = Result<praxis_filter::Service<SecretService>, praxis_filter::ServiceError>> + Send + 'cfg
        {
            let state = Arc::clone(&self.state);
            let label = cfg.label.clone();
            let secret = cfg.secret_path.as_ref().map(std::fs::read);
            async move {
                *state.loaded_secret.lock().unwrap() = secret.and_then(Result::ok);
                state.creates.lock().unwrap().push(label.clone());
                let stop_state = Arc::clone(&state);
                Ok(
                    praxis_filter::Service::new(Arc::new(SecretService { label, state })).on_stop(
                        move |_payload, _stop_ctx| {
                            Box::pin(async move {
                                while stop_state.stop_parked.load(std::sync::atomic::Ordering::SeqCst) {
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                                Ok(())
                            })
                        },
                    ),
                )
            }
        }

        fn validate_config(
            &self,
            _cfg: &SecretServiceConfig,
            _deps: &mut praxis_filter::ServiceDeps<'_>,
        ) -> Result<(), praxis_filter::ServiceError> {
            self.state
                .validate_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }

        fn redact_config(&self, cfg: &SecretServiceConfig) -> SecretServiceConfig {
            cfg.clone()
        }

        fn referenced_files(&self, cfg: &SecretServiceConfig) -> Vec<PathBuf> {
            cfg.secret_path.clone().into_iter().collect()
        }

        fn classify_change(&self, old: &SecretServiceConfig, new: &SecretServiceConfig) -> praxis_filter::ConfigChange {
            if old != new || self.secret_rotated(new) {
                return praxis_filter::ConfigChange::Restart;
            }
            praxis_filter::ConfigChange::Unchanged
        }
    }

    /// A pipeline extension whose recorded reference leases `svc` at
    /// activation; the extension itself does no per-request work.
    struct ServiceLeaseExtension;

    impl praxis_filter::PipelineExtension for ServiceLeaseExtension {
        fn prepare(&self, _extensions: &mut praxis_filter::RequestExtensions) {}
    }

    /// Shared resources for a service-aware watcher test: one composition
    /// whose pipelines lease `svc` whenever the config declares it, one
    /// service-registry slot shared by startup and reloads, and the factory
    /// state the test observes.
    struct ServiceTestBed {
        /// Shared filter registry.
        registry: Arc<FilterRegistry>,
        /// Composition carrying the `secret_service` factory and the
        /// leasing extension.
        composition: PipelineComposition,
        /// The server's service-registry slot.
        slot: Arc<crate::reload::ServiceRegistrySlot>,
        /// KV stores for the startup build.
        kv_stores: praxis_core::kv::KvStoreRegistry,
        /// Session stores for the startup build.
        session_stores: Arc<praxis_filter::SessionStoreRegistry>,
        /// Slow-start registry for the startup build.
        slow_start_registry: Arc<praxis_filter::SlowStartRegistry>,
        /// Sub-request client for the startup build.
        subrequest_client: praxis_core::subrequest::SubRequestClient,
    }

    impl ServiceTestBed {
        /// A bed whose pipelines lease `svc` whenever the config declares it.
        fn new(state: &Arc<SecretServiceState>) -> Self {
            let composition = crate::composition::ServerComposition::standard()
                .add_service_factory("secret_service", SecretServiceFactory::new(state))
                .add_pipeline_extension_factory(|ctx| {
                    if ctx.config().services.instances.contains_key("svc") {
                        ctx.reference::<SecretService>("svc")?;
                    }
                    Ok(Box::new(ServiceLeaseExtension))
                })
                .into_parts()
                .1;
            let slot = Arc::new(crate::reload::ServiceRegistrySlot::new(
                composition.shared_service_factories(),
                2,
            ));
            Self {
                registry: Arc::new(FilterRegistry::with_builtins()),
                composition,
                slot,
                kv_stores: praxis_core::kv::KvStoreRegistry::new(),
                session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
                slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
                subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
            }
        }

        /// Build the startup pipelines with a real serving service
        /// generation, the way `build_server_state` does: resolve the
        /// candidate, provision and prepare the first generation, activate
        /// the pipelines against it, and commit.
        fn startup_pipelines(&self, config: &Config) -> Arc<praxis_protocol::ListenerPipelines> {
            let crate::pipelines::PipelineCandidate {
                pipelines: prepared_pipelines,
                validated,
                usage,
                ..
            } = crate::pipelines::resolve_pipeline_candidate(
                config,
                &self.registry,
                &self.kv_stores,
                &self.session_stores,
                &self.slow_start_registry,
                &self.subrequest_client,
                &self.composition,
                None,
            )
            .unwrap();
            let direct_refs: std::collections::BTreeSet<String> = usage.keys().cloned().collect();
            let topological_refs = validated.topological_closure(&direct_refs);
            let services = self.slot.ensure().unwrap();
            let prepared = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    services.provision_startup(&validated, &topological_refs).await.unwrap();
                    services
                        .prepare(
                            validated,
                            &topological_refs,
                            &std::collections::BTreeSet::new(),
                            &CancellationToken::new(),
                        )
                        .await
                        .unwrap()
                });
            let generation = Arc::clone(&prepared.candidate);
            let activated =
                crate::pipelines::activate_prepared(prepared_pipelines, config, &generation, |_| false).unwrap();
            let pipelines = Arc::new(crate::pipelines::serving_pipelines(
                config, activated, usage, generation,
            ));
            services.commit_and_retire(prepared);
            pipelines
        }

        /// Watcher parameters over `config_path`, whose on-disk text is
        /// `content`, with `referenced_files` as the startup watch list and
        /// the given shutdown token.
        #[expect(clippy::too_many_arguments, reason = "assembles the full WatcherParams")]
        fn watcher_params(
            &self,
            config_path: PathBuf,
            content: &str,
            pipelines: Arc<praxis_protocol::ListenerPipelines>,
            referenced_files: Vec<PathBuf>,
            shutdown: CancellationToken,
        ) -> WatcherParams {
            let config = Config::from_yaml(content).unwrap();
            WatcherParams {
                config_path,
                health_shutdown: Arc::new(Mutex::new(CancellationToken::new())),
                health_lifecycle: None,
                initial_content_hash: composite_hash(content, &referenced_files),
                initial_config: config.clone(),
                kv_stores: praxis_core::kv::KvStoreRegistry::new(),
                session_stores: Arc::new(praxis_filter::SessionStoreRegistry::new()),
                slow_start_registry: Arc::new(praxis_filter::SlowStartRegistry::new()),
                pipelines: Arc::new(WatcherReloadTarget::new(pipelines)),
                referenced_files,
                listener_meta: praxis_protocol::http::health::new_listener_meta_store(
                    praxis_protocol::http::health::listener_meta_from_config(&config),
                ),
                cluster_meta: praxis_protocol::http::health::new_cluster_meta_store(
                    praxis_protocol::http::health::cluster_meta_from_config(&config),
                ),
                registry: Arc::clone(&self.registry),
                shutdown,
                service_registry: Arc::clone(&self.slot),
                subrequest_client: praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8)),
                log_level: None,
                pipeline_composition: self.composition.clone(),
                job_handle: None,
            }
        }

        /// Drive one [`super::handle_reload`] against the bed's persistent
        /// service slot and startup resources.
        #[expect(clippy::too_many_arguments, reason = "mirrors handle_reload")]
        async fn reload_once(
            &self,
            config_path: &std::path::Path,
            referenced_files: &mut Vec<PathBuf>,
            current_config: &mut Config,
            content_hash: &mut u64,
            pipelines: &praxis_protocol::ListenerPipelines,
            listener_meta: &praxis_protocol::http::health::ListenerMetaStore,
            cluster_meta: &praxis_protocol::http::health::ClusterMetaStore,
        ) -> ReloadOutcome {
            super::handle_reload(
                config_path,
                referenced_files,
                current_config,
                content_hash,
                &self.registry,
                pipelines,
                listener_meta,
                cluster_meta,
                &Arc::new(Mutex::new(CancellationToken::new())),
                None,
                &self.kv_stores,
                &self.session_stores,
                &self.slow_start_registry,
                &self.subrequest_client,
                None,
                &self.composition,
                None,
                &self.slot,
                &CancellationToken::new(),
            )
            .await
        }
    }

    /// A `svc`-declaring config for watcher tests: one listener whose
    /// extension leases the service, with the given status, epoch, and
    /// `policy:` body.
    fn svc_config_yaml(secret_path: Option<&std::path::Path>, status: u32, epoch: u32, policy_body: &str) -> String {
        let secret = secret_path.map_or_else(String::new, |path| {
            format!("      secret_path: \"{}\"\n", path.display())
        });
        format!(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
services:
  instances:
    svc:
      type: secret_service
      label: main
{secret}      epoch: {epoch}
      policy:
{policy_body}
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: {status}
"#
        )
    }

    #[test]
    fn merged_referenced_files_sorts_and_dedupes() {
        let merged = merged_referenced_files(
            vec![PathBuf::from("/etc/praxis/b.yaml"), PathBuf::from("/etc/praxis/a.yaml")],
            vec![PathBuf::from("/etc/praxis/a.yaml"), PathBuf::from("/var/secrets/token")],
        );
        assert_eq!(
            merged,
            vec![
                PathBuf::from("/etc/praxis/a.yaml"),
                PathBuf::from("/etc/praxis/b.yaml"),
                PathBuf::from("/var/secrets/token"),
            ],
            "the combined watch list is stable: sorted and deduplicated"
        );
    }

    /// Rotating a secret file a service declares must pass the composite
    /// hash gate and restart the service while `praxis.yaml` is untouched.
    #[test]
    fn rotating_service_referenced_file_triggers_reload_without_config_edit() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        let secret = dir.path().join("token.txt");
        std::fs::write(&secret, "v1").unwrap();

        let state = Arc::new(SecretServiceState::default());
        let bed = ServiceTestBed::new(&state);
        let policy = "        max_overlapping_instances: 2";
        let initial_yaml = svc_config_yaml(Some(&secret), 200, 0, policy);
        std::fs::write(&config_path, &initial_yaml).unwrap();
        let config = Config::from_yaml(&initial_yaml).unwrap();
        let pipelines = bed.startup_pipelines(&config);
        assert_eq!(state.creates(), ["main"], "startup provisions the declared service");

        let listener_meta = praxis_protocol::http::health::new_listener_meta_store(
            praxis_protocol::http::health::listener_meta_from_config(&config),
        );
        let cluster_meta = praxis_protocol::http::health::new_cluster_meta_store(
            praxis_protocol::http::health::cluster_meta_from_config(&config),
        );
        let mut current = config;
        let mut referenced_files = vec![secret.clone()];
        let mut hash = composite_hash(&initial_yaml, &referenced_files);

        // A config edit reloads; the unchanged service is reused.
        let edited_yaml = svc_config_yaml(Some(&secret), 201, 0, policy);
        std::fs::write(&config_path, &edited_yaml).unwrap();
        let outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(bed.reload_once(
                &config_path,
                &mut referenced_files,
                &mut current,
                &mut hash,
                &pipelines,
                &listener_meta,
                &cluster_meta,
            ));
        assert!(matches!(outcome, ReloadOutcome::Applied), "the config edit must reload");
        assert_eq!(state.creates().len(), 1, "an unchanged service config is reused");
        assert!(
            referenced_files.contains(&secret),
            "the reload's watch list keeps the service file"
        );

        // Rotate the secret with an atomic rename (the Kubernetes symlink
        // rotation pattern); praxis.yaml is untouched.
        let rotated = dir.path().join("token.txt.tmp");
        std::fs::write(&rotated, "v2").unwrap();
        std::fs::rename(&rotated, &secret).unwrap();
        assert_ne!(
            composite_hash(&edited_yaml, &referenced_files),
            hash,
            "the rotated secret must change the composite hash"
        );

        let rotated_outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(bed.reload_once(
                &config_path,
                &mut referenced_files,
                &mut current,
                &mut hash,
                &pipelines,
                &listener_meta,
                &cluster_meta,
            ));
        assert!(
            matches!(rotated_outcome, ReloadOutcome::Applied),
            "the rotated secret must trigger a reload"
        );
        assert_eq!(
            std::fs::read_to_string(&config_path).unwrap(),
            edited_yaml,
            "praxis.yaml stays byte-identical"
        );
        assert_eq!(
            state.creates(),
            ["main", "main"],
            "the service restarts to reload its credential"
        );
        poll_until(Duration::from_secs(5), || !state.drops().is_empty());
        assert_eq!(state.drops(), ["main"], "the retired instance's payload drops");
    }

    /// A Kubernetes-style `..data` symlink swap on a service credential
    /// file must pass the event filter and restart the service, even though
    /// `praxis.yaml` itself is a regular file.
    #[test]
    fn kubernetes_symlink_rotation_of_service_file_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        let secrets = dir.path().join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        // Kubernetes Secret layout: version directories hold the payloads,
        // `..data` is a directory symlink atomically swapped between them,
        // and the watched file reaches its payload through `..data`.
        let v1 = secrets.join("..v1");
        let v2 = secrets.join("..v2");
        std::fs::create_dir(&v1).unwrap();
        std::fs::create_dir(&v2).unwrap();
        std::fs::write(v1.join("token.txt"), "v1").unwrap();
        std::fs::write(v2.join("token.txt"), "v2").unwrap();
        let data_link = secrets.join("..data");
        std::os::unix::fs::symlink(&v1, &data_link).unwrap();
        let secret = secrets.join("token.txt");
        std::os::unix::fs::symlink(std::path::Path::new("..data").join("token.txt"), &secret).unwrap();

        let state = Arc::new(SecretServiceState::default());
        let bed = ServiceTestBed::new(&state);
        let policy = "        max_overlapping_instances: 2";
        let initial_yaml = svc_config_yaml(Some(&secret), 200, 0, policy);
        std::fs::write(&config_path, &initial_yaml).unwrap();
        assert!(
            !config_path.symlink_metadata().unwrap().file_type().is_symlink(),
            "the main config is a regular file; only the service file is a symlink"
        );
        let config = Config::from_yaml(&initial_yaml).unwrap();
        let pipelines = bed.startup_pipelines(&config);
        assert_eq!(state.creates(), ["main"], "startup provisions the declared service");

        // The symlinked referenced document alone must open the filter's
        // accept-all path, so the `..data` swap event passes the gate.
        let filter = PathFilter::new(&config_path, std::slice::from_ref(&secret));
        assert!(
            should_trigger(&filter, &make_event(vec![secrets.join("..data")])),
            "the ..data symlink swap must pass the event filter"
        );

        let listener_meta = praxis_protocol::http::health::new_listener_meta_store(
            praxis_protocol::http::health::listener_meta_from_config(&config),
        );
        let cluster_meta = praxis_protocol::http::health::new_cluster_meta_store(
            praxis_protocol::http::health::cluster_meta_from_config(&config),
        );
        let mut current = config;
        let mut referenced_files = vec![secret.clone()];
        let mut hash = composite_hash(&initial_yaml, &referenced_files);

        // Rotate `..data` to `..v2` with a temporary symlink plus rename,
        // the way kubelet does it.
        let tmp_link = secrets.join("..data_tmp");
        std::os::unix::fs::symlink(&v2, &tmp_link).unwrap();
        std::fs::rename(&tmp_link, &data_link).unwrap();
        assert_ne!(
            composite_hash(&initial_yaml, &referenced_files),
            hash,
            "the symlink rotation must change the composite hash"
        );

        let outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(bed.reload_once(
                &config_path,
                &mut referenced_files,
                &mut current,
                &mut hash,
                &pipelines,
                &listener_meta,
                &cluster_meta,
            ));
        assert!(
            matches!(outcome, ReloadOutcome::Applied),
            "the symlink rotation must trigger a reload"
        );
        assert_eq!(
            std::fs::read_to_string(&config_path).unwrap(),
            initial_yaml,
            "praxis.yaml stays byte-identical"
        );
        assert_eq!(
            state.creates(),
            ["main", "main"],
            "the service restarts to reload its credential"
        );
    }

    /// A service added by Reload 1 whose secret lives in a new directory
    /// must have that directory watched, so editing the secret in Reload 2
    /// triggers a reload.
    #[test]
    fn reload_adding_service_with_new_referenced_file_subscribes_new_directory() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");
        let secrets = dir.path().join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        let secret = secrets.join("token.txt");
        std::fs::write(&secret, "v1").unwrap();

        let state = Arc::new(SecretServiceState::default());
        let bed = ServiceTestBed::new(&state);
        let base_yaml = r#"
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
        std::fs::write(&config_path, base_yaml).unwrap();
        let config = Config::from_yaml(base_yaml).unwrap();
        let pipelines = bed.startup_pipelines(&config);
        assert!(state.creates().is_empty(), "a services-free config provisions nothing");

        let shutdown = CancellationToken::new();
        let params = bed.watcher_params(
            config_path.clone(),
            base_yaml,
            Arc::clone(&pipelines),
            Vec::new(),
            shutdown.clone(),
        );
        let _handle = spawn_config_watcher(params);

        std::thread::sleep(Duration::from_millis(WATCHER_STARTUP_MS));

        // Reload 1 adds a service whose secret lives in a directory the
        // watcher has never watched.
        let with_service = svc_config_yaml(Some(&secret), 200, 0, "        max_overlapping_instances: 2");
        std::fs::write(&config_path, &with_service).unwrap();
        poll_until(Duration::from_secs(5), || state.creates().len() == 1);
        assert_eq!(state.creates(), ["main"], "the service added by reload is provisioned");

        // Reload 2 edits only the secret; the new directory must be watched.
        let rotated = secrets.join("token.txt.tmp");
        std::fs::write(&rotated, "v2").unwrap();
        std::fs::rename(&rotated, &secret).unwrap();
        poll_until(Duration::from_secs(5), || state.creates().len() == 2);
        assert_eq!(
            state.creates(),
            ["main", "main"],
            "editing the secret in the newly watched directory must restart the service"
        );
        assert_eq!(
            std::fs::read_to_string(&config_path).unwrap(),
            with_service,
            "only the secret changed; praxis.yaml is untouched"
        );
        shutdown.cancel();
    }

    /// An `OverlapLimit` rejection stays pending: the backoff timer retries
    /// it and succeeds once the retiring instance finishes draining.
    #[test]
    fn overlap_limit_schedules_backoff_retry_and_succeeds_after_drain() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");

        let state = Arc::new(SecretServiceState::default());
        let bed = ServiceTestBed::new(&state);
        let policy = "        max_overlapping_instances: 2\n        stop_deadline: \"30s\"";
        let v1 = svc_config_yaml(None, 200, 0, policy);
        std::fs::write(&config_path, &v1).unwrap();
        let config = Config::from_yaml(&v1).unwrap();
        let pipelines = bed.startup_pipelines(&config);
        assert_eq!(state.creates(), ["main"], "startup provisions the single instance");

        let shutdown = CancellationToken::new();
        let params = bed.watcher_params(
            config_path.clone(),
            &v1,
            Arc::clone(&pipelines),
            Vec::new(),
            shutdown.clone(),
        );
        let _handle = spawn_config_watcher(params);

        std::thread::sleep(Duration::from_millis(WATCHER_STARTUP_MS));

        // Reload 1 restarts svc with its retirement parked, so the old
        // instance keeps draining.
        state.park_stops(true);
        let v2 = svc_config_yaml(None, 200, 1, policy);
        std::fs::write(&config_path, &v2).unwrap();
        poll_until(Duration::from_secs(5), || state.creates().len() == 2);
        let overlap = || bed.slot.get().unwrap().overlap_counts("svc");
        poll_until(Duration::from_secs(5), || overlap() == (1, 0));

        // Reload 2 hits the overlap bound and must stay pending: the backoff
        // timer keeps retrying it (observable as fresh validate calls).
        let validates_before = state.validate_calls();
        let v3 = svc_config_yaml(None, 200, 2, policy);
        std::fs::write(&config_path, &v3).unwrap();
        std::thread::sleep(Duration::from_millis(2600));
        assert!(
            state.validate_calls() >= validates_before + 2,
            "an OverlapLimit rejection stays pending and is retried under backoff"
        );
        assert_eq!(
            state.creates().len(),
            2,
            "no new instance can start while the bound is hit"
        );
        assert_eq!(overlap(), (1, 0), "the old instance is still draining");

        // Release the drain: the parked stop completes and the deferred
        // retry applies the config.
        state.park_stops(false);
        poll_until(Duration::from_secs(10), || state.creates().len() == 3);
        assert_eq!(
            state.creates(),
            ["main", "main", "main"],
            "the deferred retry succeeds once the retiring instance drains"
        );
        poll_until(Duration::from_secs(5), || overlap() == (0, 0));
        shutdown.cancel();
    }

    /// A `RestartRequired` rejection is recorded as seen: no backoff retry
    /// fires until a watched file changes again, and that next edit applies.
    #[test]
    fn restart_required_suppresses_backoff_retry_until_watched_bytes_change() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("praxis.yaml");

        let state = Arc::new(SecretServiceState::default());
        let bed = ServiceTestBed::new(&state);
        let policy = "        max_overlapping_instances: 1";
        let v1 = svc_config_yaml(None, 200, 0, policy);
        std::fs::write(&config_path, &v1).unwrap();
        let config = Config::from_yaml(&v1).unwrap();
        let pipelines = bed.startup_pipelines(&config);
        assert_eq!(state.creates(), ["main"], "startup provisions the single instance");

        let shutdown = CancellationToken::new();
        let params = bed.watcher_params(
            config_path.clone(),
            &v1,
            Arc::clone(&pipelines),
            Vec::new(),
            shutdown.clone(),
        );
        let _handle = spawn_config_watcher(params);

        std::thread::sleep(Duration::from_millis(WATCHER_STARTUP_MS));
        let startup_generation = pipelines.snapshot_full().generation_id;

        // Restarting a single-instance service while it is live is
        // restart-required: the watcher must log it once and wait.
        let v2 = svc_config_yaml(None, 200, 1, policy);
        std::fs::write(&config_path, &v2).unwrap();
        poll_until(Duration::from_secs(5), || state.validate_calls() >= 2);
        let attempts = state.validate_calls();
        std::thread::sleep(Duration::from_millis(2600));
        assert_eq!(
            state.validate_calls(),
            attempts,
            "a restart-required rejection must not loop on the backoff timer"
        );
        assert_eq!(state.creates().len(), 1, "the live instance keeps serving");
        assert_eq!(
            pipelines.snapshot_full().generation_id,
            startup_generation,
            "the rejected reload must not publish"
        );
        assert_eq!(
            bed.slot.get().unwrap().overlap_counts("svc"),
            (0, 0),
            "the rejected reload retires nothing"
        );

        // The next watched-file edit reopens the gate: reverting the epoch
        // reuses the live instance and reloads cleanly.
        std::fs::write(&config_path, &v1).unwrap();
        poll_until(Duration::from_secs(5), || {
            pipelines.snapshot_full().generation_id > startup_generation
        });
        assert_eq!(state.creates().len(), 1, "the reverted config reuses the live instance");
        shutdown.cancel();
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Build a `notify::Event` with the given paths (for `PathFilter` unit tests).
    fn make_event(paths: Vec<PathBuf>) -> notify::Event {
        let mut event = notify::Event::new(EventKind::Modify(notify::event::ModifyKind::Data(
            notify::event::DataChange::Content,
        )));
        event.paths = paths;
        event
    }

    /// Poll `predicate` every 20ms until it returns `true` or `timeout` elapses.
    fn poll_until(timeout: Duration, predicate: impl Fn() -> bool) {
        #[expect(
            clippy::arithmetic_side_effects,
            reason = "Instant + Duration cannot overflow for realistic timeout values"
        )]
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if predicate() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Run the startup pre-check once for `config`, loaded from `config_path`,
    /// with `baseline` as the initial hash.
    ///
    /// Returns the outcome, the hash it left, and whether it swapped in a
    /// new pipeline.
    fn run_precheck(config_path: &std::path::Path, mut config: Config, baseline: u64) -> (ReloadOutcome, u64, bool) {
        let registry = FilterRegistry::with_builtins();
        let kv_stores = praxis_core::kv::KvStoreRegistry::new();
        let session_stores = Arc::new(praxis_filter::SessionStoreRegistry::new());
        let slow_start_registry = Arc::new(praxis_filter::SlowStartRegistry::new());
        let subrequest_client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(8));
        let pipelines = crate::pipelines::resolve_pipelines(
            &config,
            &registry,
            &Arc::new(std::collections::HashMap::new()),
            &kv_stores,
            &session_stores,
            &subrequest_client,
        )
        .unwrap();
        let started_with = Arc::as_ptr(&pipelines.get("web").unwrap().load());
        let listener_meta = praxis_protocol::http::health::new_listener_meta_store(
            praxis_protocol::http::health::listener_meta_from_config(&config),
        );
        let cluster_meta = praxis_protocol::http::health::new_cluster_meta_store(
            praxis_protocol::http::health::cluster_meta_from_config(&config),
        );

        let mut hash = baseline;
        let mut referenced_files = Vec::new();
        let outcome = handle_reload(
            config_path,
            &mut referenced_files,
            &mut config,
            &mut hash,
            &registry,
            &pipelines,
            &listener_meta,
            &cluster_meta,
            &Arc::new(Mutex::new(CancellationToken::new())),
            None,
            &kv_stores,
            &session_stores,
            &slow_start_registry,
            &subrequest_client,
            None,
            &PipelineComposition::default(),
            None,
        );
        let swapped = Arc::as_ptr(&pipelines.get("web").unwrap().load()) != started_with;
        (outcome, hash, swapped)
    }

    /// Serializes tests that mutate the process working directory.
    static CWD_MUTEX: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();

    /// RAII guard that restores the process working directory on drop.
    struct CwdGuard(PathBuf);

    impl CwdGuard {
        /// Change to `path` and capture the original directory for restore.
        fn new(path: &std::path::Path) -> Self {
            let original = std::env::current_dir().unwrap();
            std::env::set_current_dir(path).unwrap();
            Self(original)
        }
    }

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            std::env::set_current_dir(&self.0).expect("failed to restore working directory");
        }
    }

    /// Valid YAML config for watcher tests.
    const VALID_YAML: &str = r#"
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

    /// Modified valid YAML (different status) for watcher tests.
    const VALID_YAML_CHANGED: &str = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 201
"#;
}
