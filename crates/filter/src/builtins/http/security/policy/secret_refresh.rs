// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Re-reads a policy's declared secret values off the request path, so
//! requests after a successful refresh use a rotated value without rebuilding
//! the filter.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, channel, sync_channel},
    },
    thread::JoinHandle,
    time::{Duration, Instant, SystemTime},
};

use metrics::Label;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher as _, event::ModifyKind};
use parking_lot::Mutex;
use ppe::praxis_policy_core::{
    engine::PolicyEngine,
    secrets::{SecretsConfig, SecretsHealth},
};

use super::{
    config::{MIN_REFRESH_SECS, SecretRefreshConfig},
    dispatch::block_on_bounded,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The refresh thread's timings outside tests.
const TIMING: Timing = Timing {
    debounce: Duration::from_millis(500),           // 500 ms
    min_gap: Duration::from_secs(MIN_REFRESH_SECS), // 5 s
    stop_wait: Duration::from_secs(2),              // 2 s
};

/// First delay before retrying a directory that could not be watched.
const WATCH_RETRY_MIN: Duration = Duration::from_secs(1); // 1 s

/// Longest delay between attempts to watch a directory.
const WATCH_RETRY_MAX: Duration = Duration::from_secs(60); // 60 s

/// Pending wake-ups; extra directory events coalesce in the debounce.
const WAKE_QUEUE: usize = 16;

/// Gauge: `1` when a provider's last refresh read every value.
const HEALTHY: &str = "praxis_policy_secrets_healthy";

/// Counter: refreshes in which a provider failed.
const FAILURES: &str = "praxis_policy_secrets_refresh_failures_total";

/// Gauge: Unix time of a provider's oldest confirmation across engines.
const LAST_SUCCESS: &str = "praxis_policy_secrets_last_success_timestamp_seconds";

/// Tracing target for refresh events.
const TARGET: &str = "policy.filter";

/// The refresh that publishes each `config_path`'s series, and its providers.
/// A rebuilt filter claims its path before the old one is dropped, so the old
/// one neither overwrites nor clears the new one's series.
static PUBLISHERS: Mutex<Publishers> = Mutex::new(BTreeMap::new());

/// Each `config_path`'s publishing [`Refresh`] and its providers.
type Publishers = BTreeMap<String, (u64, BTreeSet<String>)>;

/// Source of [`Refresh`] identities.
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

// -----------------------------------------------------------------------------
// SecretRefresher
// -----------------------------------------------------------------------------

/// Owns the thread that refreshes one filter's engines. Dropping it stops the
/// thread, so a rebuilt filter never leaves one behind.
pub(super) struct SecretRefresher {
    /// Disconnects once the thread has released everything it owns.
    exited: Mutex<Receiver<()>>,
    /// The refresh thread, taken when it is joined.
    handle: Option<JoinHandle<()>>,
    /// Set to ask the thread to stop.
    stop: Arc<AtomicBool>,
    /// How long dropping waits for the thread to stop.
    stop_wait: Duration,
    /// Wakes the thread so it sees `stop` promptly.
    wake: SyncSender<()>,
}

impl SecretRefresher {
    /// Start refreshing `engines` as `settings` asks, bounding each engine's
    /// refresh by `limit` and labelling the metrics with `config_path`.
    ///
    /// Returns `None` when the document declares no secret values, or when
    /// neither the timer nor a watched directory could trigger a refresh.
    pub(super) fn start(
        settings: &SecretRefreshConfig,
        secrets: &SecretsConfig,
        config_path: &str,
        engines: Vec<Weak<PolicyEngine>>,
        limit: Duration,
    ) -> Option<Self> {
        if secrets.values.is_empty() {
            return None;
        }
        let dirs = if settings.watch_files {
            watch_dirs(secrets)
        } else {
            Vec::new()
        };
        let interval = settings.refresh_interval_secs.period();
        if interval.is_none() && dirs.is_empty() {
            tracing::info!(target: TARGET, "policy: secret refresh is off; values change on rebuild only");
            return None;
        }
        tracing::info!(target: TARGET, ?interval, watched_dirs = dirs.len(), "policy: refreshing declared secrets");
        let pass = Refresh::new(config_path, secrets, engines, limit);
        Self::spawn(dirs, interval, TIMING, move |stop| pass.run(stop))
    }

    /// Run `refresh` on its own thread whenever `interval` elapses or a directory in `dirs` changes, until
    /// `refresh` returns `false` or the refresher is dropped. `refresh` gets the stop flag to check.
    fn spawn<F>(dirs: Vec<PathBuf>, interval: Option<Duration>, timing: Timing, refresh: F) -> Option<Self>
    where
        F: FnMut(&AtomicBool) -> bool + Send + 'static,
    {
        let (exit, exited) = channel::<()>();
        let stop = Arc::new(AtomicBool::new(false));
        let (driver, wake) = Driver::new(dirs, interval, Arc::clone(&stop), timing);
        let handle = std::thread::Builder::new()
            .name("praxis-policy-secrets".to_owned())
            .spawn(move || {
                driver.run(refresh);
                drop(exit);
            })
            .inspect_err(|error| tracing::warn!(target: TARGET, %error, "policy: secret refresh did not start"))
            .ok()?;
        Some(Self {
            exited: Mutex::new(exited),
            handle: Some(handle),
            stop,
            stop_wait: timing.stop_wait,
            wake,
        })
    }
}

impl Drop for SecretRefresher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if self.wake.try_send(()).is_err() {
            tracing::trace!(target: TARGET, "secret refresh wake queue full; a queued event wakes it");
        }
        if let Err(RecvTimeoutError::Timeout) = self.exited.get_mut().recv_timeout(self.stop_wait) {
            // Left detached: it holds only weak engine references, publishes nothing once stopped, and exits after
            // the engine refresh in progress.
            tracing::warn!(target: TARGET, wait = ?self.stop_wait, "policy: secret refresh did not stop in time");
            return;
        }
        if let Some(handle) = self.handle.take()
            && handle.join().is_err()
        {
            tracing::warn!(target: TARGET, "policy: secret refresh thread panicked");
        }
    }
}

// -----------------------------------------------------------------------------
// Refresh
// -----------------------------------------------------------------------------

/// One filter's refresh pass and the series it publishes, labelled by the
/// filter's `config_path`. Dropping the last claimant of a path zeroes its
/// gauges, since the exporter cannot drop a series.
pub(super) struct Refresh {
    /// Gone once the filter is dropped.
    engines: Vec<Weak<PolicyEngine>>,
    /// This pass's entry in [`PUBLISHERS`].
    id: u64,
    /// The `config_path` label.
    label: String,
    /// Bounds each engine's refresh.
    limit: Duration,
    /// Providers backing at least one declared value.
    providers: BTreeSet<String>,
}

impl Refresh {
    /// Claim `config_path`'s series for refreshing `engines` over the
    /// providers that back `secrets`' values, zeroing the gauges of providers
    /// the previous claimant used and this one does not.
    pub(super) fn new(
        config_path: &str,
        secrets: &SecretsConfig,
        engines: Vec<Weak<PolicyEngine>>,
        limit: Duration,
    ) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let providers: BTreeSet<String> = secrets.values.values().map(|value| value.provider.clone()).collect();
        let mut publishers = PUBLISHERS.lock();
        if let Some((_, retired)) = publishers.insert(config_path.to_owned(), (id, providers.clone())) {
            retired
                .difference(&providers)
                .for_each(|provider| clear(config_path, provider));
        }
        drop(publishers);
        Self {
            engines,
            id,
            label: config_path.to_owned(),
            limit,
            providers,
        }
    }

    /// Refresh each engine in turn, then publish each provider's health,
    /// stopping early once `stop` is set. `false` once an engine is gone,
    /// which means the filter was dropped.
    pub(super) fn run(&self, stop: &AtomicBool) -> bool {
        let Some(live) = self.engines.iter().map(Weak::upgrade).collect::<Option<Vec<_>>>() else {
            return false;
        };
        let mut outcomes = Vec::with_capacity(live.len());
        for engine in live {
            if stop.load(Ordering::Acquire) {
                return true;
            }
            let before = self.health(&engine);
            let finished = refresh_one(&engine, self.limit);
            outcomes.push(Outcome {
                before,
                engine,
                finished,
            });
        }
        let publishers = PUBLISHERS.lock();
        if !stop.load(Ordering::Acquire) && self.publishes(&publishers) {
            for (index, provider) in self.providers.iter().enumerate() {
                self.record_health(&outcomes, index, provider);
            }
        }
        drop(publishers);
        true
    }

    /// Each provider's health in `engine`, in `providers` order.
    fn health(&self, engine: &PolicyEngine) -> Vec<SecretsHealth> {
        self.providers
            .iter()
            .map(|provider| engine.secrets_health(provider))
            .collect()
    }

    /// Publish the health of `provider`, the `index`th of `providers`, across
    /// `outcomes`.
    fn record_health(&self, outcomes: &[Outcome], index: usize, provider: &str) {
        let healthy = outcomes.iter().all(|outcome| {
            outcome
                .before
                .get(index)
                .is_some_and(|before| confirmed(before, &outcome.engine.secrets_health(provider), outcome.finished))
        });
        let labels = labels(&self.label, provider);
        metrics::gauge!(HEALTHY, labels.clone()).set(f64::from(u8::from(healthy)));
        if !healthy {
            metrics::counter!(FAILURES, labels.clone()).increment(1);
        }
        let last_success = outcomes
            .iter()
            .filter_map(|outcome| outcome.engine.secrets_last_success(provider))
            .min()
            .and_then(|at| SystemTime::from(at).duration_since(SystemTime::UNIX_EPOCH).ok());
        if let Some(since_epoch) = last_success {
            metrics::gauge!(LAST_SUCCESS, labels).set(since_epoch.as_secs_f64());
        }
    }

    /// Whether this pass still owns its `config_path` in `publishers`.
    fn publishes(&self, publishers: &Publishers) -> bool {
        publishers.get(&self.label).is_some_and(|(id, _)| *id == self.id)
    }
}

impl Drop for Refresh {
    fn drop(&mut self) {
        let mut publishers = PUBLISHERS.lock();
        if !self.publishes(&publishers) {
            return;
        }
        publishers.remove(&self.label);
        for provider in &self.providers {
            clear(&self.label, provider);
        }
        drop(publishers);
    }
}

/// The series labels for `provider` under `config_path`.
fn labels(config_path: &str, provider: &str) -> Vec<Label> {
    vec![
        Label::new("config_path", config_path.to_owned()),
        Label::new("provider", provider.to_owned()),
    ]
}

/// Zero `provider`'s gauges under `config_path`, since the exporter cannot
/// drop a series.
fn clear(config_path: &str, provider: &str) {
    metrics::gauge!(HEALTHY, labels(config_path, provider)).set(0.0);
    metrics::gauge!(LAST_SUCCESS, labels(config_path, provider)).set(0.0);
}

/// Refresh one engine on the dispatch runtime, logging names and references
/// but never a value. `false` when it did not finish.
fn refresh_one(engine: &Arc<PolicyEngine>, limit: Duration) -> bool {
    let engine = Arc::clone(engine);
    let report = match block_on_bounded(async move { engine.refresh_secrets().await }, limit) {
        Ok(report) => report,
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "policy: secret refresh did not finish; last good values stay");
            return false;
        },
    };
    for failure in &report.failed {
        tracing::warn!(
            target: TARGET,
            secret = %failure.secret,
            provider = %failure.provider,
            error = %failure.source,
            "policy: secret could not be re-read; its last good value stays"
        );
    }
    if !report.updated.is_empty() {
        tracing::info!(target: TARGET, secrets = ?report.updated, "policy: rotated secret values adopted");
    }
    true
}

/// One engine's refresh in a pass.
struct Outcome {
    /// Each provider's health before the refresh, in `providers` order.
    before: Vec<SecretsHealth>,
    /// The engine refreshed.
    engine: Arc<PolicyEngine>,
    /// Whether its refresh finished within the limit.
    finished: bool,
}

/// Whether a provider whose health went from `before` to `after` read every
/// value in this pass. When the engine's refresh did not `finish`, a provider
/// counts only if the pass recorded its outcome, which restamps its health.
/// Wall time is not compared, so a clock step cannot pass off an older
/// success as this pass's.
fn confirmed(before: &SecretsHealth, after: &SecretsHealth, finished: bool) -> bool {
    match after {
        SecretsHealth::Resolved(health) => !health.failing && (finished || before != after),
        SecretsHealth::Uninitialized | SecretsHealth::Undeclared => false,
    }
}

// -----------------------------------------------------------------------------
// Driver
// -----------------------------------------------------------------------------

/// The refresh thread's timings.
#[derive(Clone, Copy, Debug)]
struct Timing {
    /// Delay from the first change of a burst to its refresh, so an atomic
    /// swap that fires several events costs one refresh. Later events in the
    /// window join that refresh rather than extending it.
    debounce: Duration,
    /// Shortest gap between refreshes from any trigger, so steady writes in a
    /// watched directory cannot hammer a backend.
    min_gap: Duration,
    /// How long dropping the refresher waits for the thread to stop.
    stop_wait: Duration,
}

/// The refresh thread's schedule and the directories it watches.
///
/// A directory that cannot be watched yet, such as a volume mounted after
/// startup, or whose watch is lost, as when a rotation deletes the directory
/// it resolved to, is retried with backoff while the timer keeps refreshing.
struct Driver {
    /// When a debounced directory change is due.
    changed_at: Option<Instant>,
    /// Wake-ups from directory events and from dropping the refresher.
    events: Receiver<()>,
    /// Timer period, if the timer is on.
    interval: Option<Duration>,
    /// When the timer next fires.
    next_tick: Option<Instant>,
    /// No refresh starts before this.
    not_before: Option<Instant>,
    /// When to retry `unwatched`.
    retry_at: Option<Instant>,
    /// Delay before the retry after that.
    retry_delay: Duration,
    /// Shared with the watcher's callback.
    signals: Arc<Signals>,
    /// Asks the thread to stop.
    stop: Arc<AtomicBool>,
    /// Debounce and minimum gap.
    timing: Timing,
    /// Directories not watched yet.
    unwatched: Vec<PathBuf>,
    /// The watcher, once created.
    watcher: Option<RecommendedWatcher>,
}

impl Driver {
    /// A driver whose timer starts now, and the sender that wakes it.
    fn new(
        dirs: Vec<PathBuf>,
        interval: Option<Duration>,
        stop: Arc<AtomicBool>,
        timing: Timing,
    ) -> (Self, SyncSender<()>) {
        let (wake, events) = sync_channel(WAKE_QUEUE);
        let driver = Self {
            changed_at: None,
            events,
            interval,
            next_tick: interval.and_then(|period| Instant::now().checked_add(period)),
            not_before: None,
            retry_at: None,
            retry_delay: WATCH_RETRY_MIN,
            signals: Arc::new(Signals {
                dirs: dirs.clone(),
                lost: Mutex::new(Vec::new()),
                wake: wake.clone(),
            }),
            stop,
            timing,
            unwatched: dirs,
            watcher: None,
        };
        (driver, wake)
    }

    /// Refresh on each trigger until stopped or `refresh` returns `false`. A
    /// change made before a watch attaches has no event, so attaching refreshes.
    fn run<F: FnMut(&AtomicBool) -> bool>(mut self, mut refresh: F) {
        if self.attach() {
            self.changed_at = Some(Instant::now());
        }
        loop {
            let woke = self.wait();
            if self.stop.load(Ordering::Acquire) {
                return;
            }
            let now = Instant::now();
            if woke && self.changed_at.is_none() {
                self.changed_at = now.checked_add(self.timing.debounce);
            }
            self.requeue_lost(now);
            if self.retry_at.is_some_and(|at| at <= now) && self.attach() {
                self.changed_at = self.changed_at.or(Some(now));
            }
            if self.next_refresh().is_none_or(|at| at > now) {
                continue;
            }
            self.changed_at = None;
            if !refresh(&self.stop) {
                return;
            }
            let done = Instant::now();
            self.not_before = done.checked_add(self.timing.min_gap);
            self.next_tick = self.interval.and_then(|period| done.checked_add(period));
        }
    }

    /// When the next refresh is due, never sooner than the minimum gap after
    /// the last one.
    fn next_refresh(&self) -> Option<Instant> {
        let due = self.changed_at.into_iter().chain(self.next_tick).min()?;
        Some(self.not_before.map_or(due, |floor| due.max(floor)))
    }

    /// Block until a wake-up or the next deadline. `true` on a wake-up.
    fn wait(&self) -> bool {
        let deadline = self.next_refresh().into_iter().chain(self.retry_at).min();
        match deadline {
            Some(at) => self
                .events
                .recv_timeout(at.saturating_duration_since(Instant::now()))
                .is_ok(),
            None => self.events.recv().is_ok(),
        }
    }

    /// Move directories whose watch was lost back to `unwatched`, retrying
    /// them from `now`.
    fn requeue_lost(&mut self, now: Instant) {
        let lost = std::mem::take(&mut *self.signals.lost.lock());
        if lost.is_empty() {
            return;
        }
        for dir in lost {
            if let Some(watcher) = self.watcher.as_mut()
                && let Err(error) = watcher.unwatch(&dir)
            {
                tracing::trace!(target: TARGET, dir = %dir.display(), %error, "secret directory watch already gone");
            }
            if !self.unwatched.contains(&dir) {
                self.unwatched.push(dir);
            }
        }
        self.retry_at = Some(now);
        self.retry_delay = WATCH_RETRY_MIN;
    }

    /// Watch every unwatched directory, scheduling a retry for any that fail.
    /// `true` when a directory became watched.
    fn attach(&mut self) -> bool {
        if self.unwatched.is_empty() {
            return false;
        }
        if self.watcher.is_none() {
            let signals = Arc::clone(&self.signals);
            self.watcher = notify::recommended_watcher(move |event| forward_event(event, &signals))
                .inspect_err(
                    |error| tracing::warn!(target: TARGET, %error, "policy: secret file watcher did not start"),
                )
                .ok();
        }
        let before = self.unwatched.len();
        if let Some(watcher) = self.watcher.as_mut() {
            self.unwatched.retain(|dir| {
                let watched = watcher.watch(dir, RecursiveMode::NonRecursive);
                if let Err(error) = &watched {
                    tracing::warn!(target: TARGET, dir = %dir.display(), %error, "policy: secret directory not watchable yet");
                }
                watched.is_err()
            });
        }
        self.retry_at = (!self.unwatched.is_empty())
            .then(|| Instant::now().checked_add(self.retry_delay))
            .flatten();
        self.retry_delay = match self.retry_at {
            Some(_) => self.retry_delay.saturating_mul(2).min(WATCH_RETRY_MAX),
            None => WATCH_RETRY_MIN,
        };
        self.unwatched.len() < before
    }
}

/// What the watcher's callback shares with the refresh thread.
struct Signals {
    /// Every directory to watch.
    dirs: Vec<PathBuf>,
    /// Directories whose watch was lost, to watch again.
    lost: Mutex<Vec<PathBuf>>,
    /// Wakes the thread.
    wake: SyncSender<()>,
}

impl Signals {
    /// Wake the thread. A full queue already holds a wake-up.
    fn wake(&self) {
        if self.wake.try_send(()).is_err() {
            tracing::trace!(target: TARGET, "secret watch queue full; the debounce coalesces it");
        }
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// The directories to watch for values bound to `file` providers, sorted and
/// deduplicated: each value's parent directory and the provider's `base_dir`.
/// Directories are watched rather than files because Kubernetes rotates a
/// mounted secret by swapping a `..data` symlink in the mount's root.
fn watch_dirs(secrets: &SecretsConfig) -> Vec<PathBuf> {
    let dirs: BTreeSet<PathBuf> = secrets
        .values
        .values()
        .filter_map(|value| {
            let provider = secrets.providers.get(&value.provider).filter(|p| p.kind == "file")?;
            let base = provider
                .settings
                .get("base_dir")
                .and_then(serde_yaml::Value::as_str)
                .map(Path::new);
            let path = base.map_or_else(|| PathBuf::from(&value.reference), |base| base.join(&value.reference));
            let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty());
            let parent = parent.unwrap_or_else(|| Path::new(".")).to_path_buf();
            Some(base.map(Path::to_path_buf).into_iter().chain(std::iter::once(parent)))
        })
        .flatten()
        .collect();
    dirs.into_iter().collect()
}

/// Wake the thread for a create, modify, remove or rescan event. A watched
/// directory that is removed or moved is watched again by path, since the old
/// watch follows the moved directory, and so is every directory after a
/// watcher error.
fn forward_event(event: notify::Result<notify::Event>, signals: &Signals) {
    match event {
        Ok(event)
            if matches!(
                event.kind,
                EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_))
            ) =>
        {
            let gone = event.paths.into_iter().filter(|path| signals.dirs.contains(path));
            signals.lost.lock().extend(gone);
            signals.wake();
        },
        // A rescan, such as an inotify queue overflow, means events were lost.
        Ok(event) if event.need_rescan() || matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) => {
            signals.wake();
        },
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "policy: secret file watcher error; watching again");
            signals.lost.lock().clone_from(&signals.dirs);
            signals.wake();
        },
        _ => {},
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use std::{
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc::{self, Receiver, RecvTimeoutError},
        },
        time::{Duration, Instant},
    };

    use ppe::praxis_policy_core::secrets::{ProviderHealth, SecretsConfig, SecretsHealth};

    use super::{
        Driver, SecretRefresher, Signals, Timing, WATCH_RETRY_MAX, WATCH_RETRY_MIN, confirmed, forward_event,
        watch_dirs,
    };
    use crate::builtins::http::security::policy::config::{RefreshInterval, SecretRefreshConfig};

    #[test]
    fn a_nested_reference_also_watches_base_dir() {
        let dirs = watch_dirs(&secrets(
            "providers:\n  mounted: { kind: file, base_dir: /etc/secrets }\nvalues:\n  \
             nested: { provider: mounted, ref: llm/token }",
        ));

        assert_eq!(
            dirs,
            [PathBuf::from("/etc/secrets"), PathBuf::from("/etc/secrets/llm")],
            "base_dir, where `..data` is swapped, is watched beside the value's own directory"
        );
    }

    #[test]
    fn file_values_without_base_dir_watch_the_reference_parent() {
        let dirs = watch_dirs(&secrets(
            "providers:\n  local: { kind: file }\nvalues:\n  \
             api_key: { provider: local, ref: /run/keys/api }\n  bare: { provider: local, ref: token }",
        ));

        assert_eq!(
            dirs,
            [PathBuf::from("/run/keys"), PathBuf::from(".")],
            "a bare name resolves against the working directory"
        );
    }

    #[test]
    fn only_file_providers_are_watched() {
        let dirs = watch_dirs(&secrets(
            "providers:\n  shell: { kind: env }\n  vault: { kind: vault, address: https://vault }\nvalues:\n  \
             token: { provider: shell, ref: /not/a/dir/TOKEN }\n  key: { provider: vault, ref: kv/key }",
        ));

        assert!(
            dirs.is_empty(),
            "env and vault values have no directory to watch: {dirs:?}"
        );
    }

    #[test]
    fn values_sharing_a_directory_watch_it_once() {
        let dirs = watch_dirs(&secrets(
            "providers:\n  first: { kind: file, base_dir: /etc/secrets }\n  second: { kind: file }\nvalues:\n  \
             one: { provider: first, ref: one }\n  two: { provider: first, ref: two }\n  \
             three: { provider: second, ref: /etc/secrets/three }",
        ));

        assert_eq!(dirs, [PathBuf::from("/etc/secrets")], "one watch per directory");
    }

    #[test]
    fn a_document_without_values_starts_nothing() {
        let started = SecretRefresher::start(
            &SecretRefreshConfig::default(),
            &secrets("providers:\n  shell: { kind: env }"),
            "policy.yaml",
            Vec::new(),
            Duration::from_secs(1),
        );

        assert!(started.is_none(), "no declared value means nothing to refresh");
    }

    #[test]
    fn nothing_starts_with_the_timer_off_and_no_file_to_watch() {
        let settings = SecretRefreshConfig {
            refresh_interval_secs: RefreshInterval::try_from(0).expect("0 is accepted"),
            watch_files: true,
        };
        let started = SecretRefresher::start(
            &settings,
            &secrets("providers:\n  shell: { kind: env }\nvalues:\n  token: { provider: shell, ref: HOME }"),
            "policy.yaml",
            Vec::new(),
            Duration::from_secs(1),
        );

        assert!(started.is_none(), "nothing could trigger a refresh");
    }

    #[test]
    fn the_timer_refreshes_repeatedly() {
        let (refreshes, _refresher) = counting(Vec::new(), Some(Duration::from_millis(20)), FAST);

        for tick in 0..3 {
            assert!(
                refreshes.recv_timeout(Duration::from_secs(5)).is_ok(),
                "timer tick {tick} must refresh"
            );
        }
    }

    #[test]
    fn a_burst_of_changes_costs_one_refresh() {
        let (refreshes, refresher) = counting(Vec::new(), None, FAST);

        for _ in 0..5 {
            refresher.wake.try_send(()).expect("queue has room");
        }

        assert!(
            refreshes.recv_timeout(Duration::from_secs(5)).is_ok(),
            "a change refreshes after the debounce"
        );
        assert!(
            refreshes.recv_timeout(Duration::from_secs(1)).is_err(),
            "the burst is coalesced into that one refresh"
        );
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "a synchronous thread paces the changes")]
    fn steady_changes_refresh_no_more_often_than_the_minimum_gap() {
        let timing = Timing {
            min_gap: Duration::from_millis(400),
            ..FAST
        };
        let (tx, refreshes) = mpsc::channel();
        let refresher = SecretRefresher::spawn(Vec::new(), None, timing, move |_| tx.send(Instant::now()).is_ok())
            .expect("thread starts");

        let until = Instant::now() + Duration::from_millis(1_500);
        while Instant::now() < until {
            let _full = refresher.wake.try_send(());
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(refresher);
        let at: Vec<Instant> = refreshes.try_iter().collect();

        assert!(at.len() >= 2, "steady changes keep refreshing: {}", at.len());
        for pair in at.windows(2) {
            let gap = pair
                .last()
                .zip(pair.first())
                .map(|(later, earlier)| later.duration_since(*earlier));
            assert!(
                gap.is_some_and(|gap| gap >= timing.min_gap),
                "refreshes are at least the minimum gap apart: {gap:?}"
            );
        }
    }

    #[test]
    fn attaching_the_first_watch_refreshes_once() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let timing = Timing {
            min_gap: Duration::from_secs(60),
            ..FAST
        };
        let (refreshes, _refresher) = counting(vec![dir.path().to_path_buf()], None, timing);

        assert!(
            refreshes.recv_timeout(Duration::from_secs(5)).is_ok(),
            "a change made before the watch attached is picked up"
        );
        assert!(
            refreshes.recv_timeout(Duration::from_millis(500)).is_err(),
            "the minimum gap still holds after the catch-up"
        );
    }

    #[test]
    fn a_change_in_a_watched_directory_refreshes() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let (refreshes, _refresher) = counting(vec![dir.path().to_path_buf()], None, FAST);
        assert!(
            refreshes.recv_timeout(Duration::from_secs(5)).is_ok(),
            "attaching the watch refreshes"
        );

        assert!(
            poke_until_refreshed(&dir.path().join("..data"), &refreshes),
            "a write in the watched directory must refresh"
        );
    }

    #[test]
    fn a_directory_missing_at_start_is_watched_once_it_appears() {
        let parent = tempfile::TempDir::new().expect("tempdir");
        let mounted = parent.path().join("mounted");
        let (refreshes, _refresher) = counting(vec![mounted.clone()], None, FAST);

        std::fs::create_dir(&mounted).expect("create the late directory");
        assert!(
            refreshes.recv_timeout(Duration::from_secs(10)).is_ok(),
            "attaching the retried watch refreshes"
        );

        assert!(
            poke_until_refreshed(&mounted.join("api-key"), &refreshes),
            "a write in the late directory must refresh"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "waits out the re-watch on a synchronous thread"
    )]
    fn a_removed_directory_is_watched_again_once_recreated() {
        let parent = tempfile::TempDir::new().expect("tempdir");
        let mounted = parent.path().join("mounted");
        std::fs::create_dir(&mounted).expect("create the directory");
        let (refreshes, _refresher) = counting(vec![mounted.clone()], None, FAST);
        assert!(
            refreshes.recv_timeout(Duration::from_secs(5)).is_ok(),
            "attaching the watch refreshes"
        );
        assert!(
            poke_until_refreshed(&mounted.join("api-key"), &refreshes),
            "the directory is watched"
        );

        std::fs::remove_dir_all(&mounted).expect("remove the directory");
        std::fs::create_dir(&mounted).expect("recreate the directory");
        std::thread::sleep(Duration::from_secs(3));
        while refreshes.try_recv().is_ok() {}

        assert!(
            poke_until_refreshed(&mounted.join("api-key"), &refreshes),
            "a write in the recreated directory must refresh"
        );
    }

    #[test]
    fn a_failed_attach_backs_off_to_the_cap_and_resets_on_success() {
        let parent = tempfile::TempDir::new().expect("tempdir");
        let mounted = parent.path().join("mounted");
        let (mut driver, _wake) = Driver::new(vec![mounted.clone()], None, Arc::default(), FAST);

        let before = Instant::now();
        assert!(!driver.attach(), "a missing directory is not watched");
        assert!(
            driver
                .retry_at
                .is_some_and(|at| at >= before + WATCH_RETRY_MIN && at <= Instant::now() + WATCH_RETRY_MIN),
            "the first retry is the minimum delay away: {:?}",
            driver.retry_at
        );
        let mut delays = vec![driver.retry_delay];
        for _ in 0..6 {
            driver.attach();
            delays.push(driver.retry_delay);
        }
        assert_eq!(
            delays,
            [2, 4, 8, 16, 32, 60, 60].map(Duration::from_secs),
            "each failure doubles the delay up to the cap"
        );
        assert_eq!(WATCH_RETRY_MAX, Duration::from_secs(60), "the cap is a minute");

        std::fs::create_dir(&mounted).expect("create the directory");

        assert!(driver.attach(), "the directory is watched once it exists");
        assert_eq!(driver.retry_at, None, "nothing is left to retry");
        assert_eq!(driver.retry_delay, WATCH_RETRY_MIN, "the backoff resets");
    }

    #[test]
    fn a_lost_watch_is_retried_at_once() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let watched = dir.path().to_path_buf();
        let (mut driver, _wake) = Driver::new(vec![watched.clone()], None, Arc::default(), FAST);
        assert!(driver.attach(), "the directory is watched");

        driver.signals.lost.lock().push(watched.clone());
        let now = Instant::now();
        driver.requeue_lost(now);

        assert_eq!(driver.unwatched, [watched], "the lost directory is queued again");
        assert_eq!(driver.retry_at, Some(now), "its retry is due now");
        assert!(driver.attach(), "it is watched again");
    }

    #[test]
    fn a_rescan_event_wakes_the_thread_and_keeps_the_watches() {
        let (wake, events) = mpsc::sync_channel(4);
        let signals = Signals {
            dirs: vec![PathBuf::from("/mount")],
            lost: parking_lot::Mutex::new(Vec::new()),
            wake,
        };
        let overflow = notify::Event::new(notify::EventKind::Other).set_flag(notify::event::Flag::Rescan);

        forward_event(Ok(overflow), &signals);

        assert!(events.try_recv().is_ok(), "a queue overflow triggers a refresh");
        assert!(signals.lost.lock().is_empty(), "the watches themselves are intact");

        forward_event(Ok(notify::Event::new(notify::EventKind::Other)), &signals);
        assert!(events.try_recv().is_err(), "an unflagged other event does not");
    }

    #[test]
    fn a_moved_watched_directory_is_watched_again() {
        let (wake, events) = mpsc::sync_channel(4);
        let signals = Signals {
            dirs: vec![PathBuf::from("/mount")],
            lost: parking_lot::Mutex::new(Vec::new()),
            wake,
        };
        let rename = |path: &str| {
            notify::Event::new(notify::EventKind::Modify(notify::event::ModifyKind::Name(
                notify::event::RenameMode::From,
            )))
            .add_path(PathBuf::from(path))
        };

        forward_event(Ok(rename("/mount/token")), &signals);
        assert!(events.try_recv().is_ok(), "a rename inside the directory refreshes");
        assert!(signals.lost.lock().is_empty(), "and keeps the watch");

        forward_event(Ok(rename("/mount")), &signals);
        assert!(events.try_recv().is_ok(), "moving the directory refreshes");
        assert_eq!(
            *signals.lost.lock(),
            [PathBuf::from("/mount")],
            "and queues it to be watched again"
        );
    }

    #[test]
    fn an_unfinished_refresh_counts_only_providers_it_restamped() {
        let health = |seconds: i64, failing: bool| {
            SecretsHealth::Resolved(ProviderHealth {
                last_success: chrono::DateTime::from_timestamp(seconds, 0),
                last_failure: None,
                failing,
            })
        };
        // A success recorded before the clock stepped back reads as later than
        // the pass's start; untouched by the pass, it must not count.
        let stepped = health(4_000_000_000, false);

        assert!(!confirmed(&stepped, &stepped, false), "an untouched provider failed");
        assert!(
            confirmed(&stepped, &health(1, false), false),
            "a restamped provider read"
        );
        assert!(
            confirmed(&stepped, &stepped, true),
            "a finished refresh read every value"
        );
        assert!(
            !confirmed(&stepped, &health(1, true), true),
            "a failing provider did not"
        );
        assert!(
            !confirmed(&SecretsHealth::Uninitialized, &SecretsHealth::Uninitialized, true),
            "no store, no reads"
        );
    }

    #[test]
    fn removing_a_watched_directory_or_a_watcher_error_loses_its_watch() {
        let (wake, _events) = mpsc::sync_channel(4);
        let dirs = vec![PathBuf::from("/mount"), PathBuf::from("/mount/llm")];
        let signals = Signals {
            dirs: dirs.clone(),
            lost: parking_lot::Mutex::new(Vec::new()),
            wake,
        };
        let removed = |path: &str| {
            Ok(notify::Event::new(notify::EventKind::Remove(notify::event::RemoveKind::Any)).add_path(path.into()))
        };

        forward_event(removed("/mount/llm/token"), &signals);
        assert!(signals.lost.lock().is_empty(), "a removed file keeps the watch");

        forward_event(removed("/mount/llm"), &signals);
        assert_eq!(
            *signals.lost.lock(),
            [PathBuf::from("/mount/llm")],
            "a removed directory loses it"
        );

        forward_event(Err(notify::Error::generic("watch failed")), &signals);
        assert_eq!(*signals.lost.lock(), dirs, "a watcher error renews every watch");
    }

    #[test]
    fn dropping_the_refresher_stops_and_joins_its_thread() {
        let token = Arc::new(());
        let held = Arc::clone(&token);
        let refresher = SecretRefresher::spawn(Vec::new(), Some(Duration::from_secs(3_600)), FAST, move |_| {
            Arc::strong_count(&held) > 0
        })
        .expect("thread starts");

        drop(refresher);

        assert_eq!(
            Arc::strong_count(&token),
            1,
            "the joined thread has released everything it owned"
        );
    }

    #[test]
    fn dropping_during_a_refresh_waits_briefly_then_detaches() {
        let (started_tx, started) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (seen_tx, seen_stop) = mpsc::channel();
        let timing = Timing {
            stop_wait: Duration::from_millis(100),
            ..FAST
        };
        let refresher = SecretRefresher::spawn(Vec::new(), Some(Duration::from_millis(10)), timing, move |stop| {
            started_tx.send(()).is_ok() && released.recv().is_ok() && seen_tx.send(stop.load(Ordering::Acquire)).is_ok()
        })
        .expect("thread starts");
        started
            .recv_timeout(Duration::from_secs(5))
            .expect("a refresh is in flight");

        let dropping = Instant::now();
        drop(refresher);
        let waited = dropping.elapsed();
        release.send(()).expect("the refresh is still waiting");

        assert!(
            waited < Duration::from_secs(1),
            "drop waits only the stop wait for an in-flight refresh: {waited:?}"
        );
        assert_eq!(
            seen_stop.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "the detached refresh sees the stop flag when it resumes"
        );
    }

    #[test]
    fn the_thread_ends_when_refresh_reports_the_engines_gone() {
        let mut refresher = SecretRefresher::spawn(Vec::new(), Some(Duration::from_millis(10)), FAST, |_| false)
            .expect("thread starts");

        assert_eq!(
            refresher.exited.get_mut().recv_timeout(Duration::from_secs(5)),
            Err(RecvTimeoutError::Disconnected),
            "a refresh with no engine left ends the thread"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Short timings so tests run quickly.
    const FAST: Timing = Timing {
        debounce: Duration::from_millis(50),
        min_gap: Duration::ZERO,
        stop_wait: Duration::from_secs(2),
    };

    /// Parse a `secrets:` block.
    fn secrets(yaml: &str) -> SecretsConfig {
        serde_yaml::from_str(yaml).expect("valid secrets block")
    }

    /// A refresher that reports each refresh on the returned channel.
    fn counting(dirs: Vec<PathBuf>, interval: Option<Duration>, timing: Timing) -> (Receiver<()>, SecretRefresher) {
        let (tx, rx) = mpsc::channel();
        let refresher = SecretRefresher::spawn(dirs, interval, timing, move |_: &AtomicBool| tx.send(()).is_ok())
            .expect("thread starts");
        (rx, refresher)
    }

    /// Write `file` until a refresh is reported, since watch setup and event
    /// delivery are asynchronous. `true` once refreshed.
    fn poke_until_refreshed(file: &Path, refreshes: &Receiver<()>) -> bool {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut generation = 0_u32;
        while Instant::now() < deadline {
            generation = generation.saturating_add(1);
            std::fs::write(file, generation.to_string()).expect("write into the watched directory");
            if refreshes.recv_timeout(Duration::from_millis(750)).is_ok() {
                return true;
            }
        }
        false
    }
}
