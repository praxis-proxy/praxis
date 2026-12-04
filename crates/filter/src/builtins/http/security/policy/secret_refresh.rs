// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Re-reads a policy's declared secret values off the request path, so
//! requests after a successful refresh use a rotated value without rebuilding
//! the filter.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    time::{Duration, Instant, SystemTime},
};

use metrics::Label;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher as _, event::ModifyKind};
use parking_lot::Mutex;
use ppe::praxis_policy_core::{
    engine::PolicyEngine,
    secrets::{SecretError, SecretsConfig, SecretsHealth},
};
use tokio::runtime::Runtime;

use super::config::{MIN_REFRESH_SECS, SecretRefreshConfig};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The refresh thread's timings outside tests.
const TIMING: Timing = Timing {
    debounce: Duration::from_millis(500),           // 500 ms
    min_gap: Duration::from_secs(MIN_REFRESH_SECS), // 5 s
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

/// The live [`Refresh`]es behind each `config_path`'s series. Filters built
/// from one policy file, such as one chain on two listeners or a reload
/// candidate beside the filter it may replace, publish one aggregate series,
/// so neither hides the other's failures nor clears the other's series.
static PUBLISHERS: Mutex<Publishers> = Mutex::new(BTreeMap::new());

/// Each `config_path`'s claimants, by [`Refresh`] identity.
type Publishers = BTreeMap<String, BTreeMap<u64, Claimant>>;

/// Source of [`Refresh`] identities.
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Set on a refresh thread. Its runtime is idle between passes, so a
    /// connection pooled there would stall a later request-time call.
    static ON_REFRESH_THREAD: Cell<bool> = const { Cell::new(false) };
}

/// One live [`Refresh`]'s share of its `config_path`'s series.
struct Claimant {
    /// Each provider's outcome in its latest published pass.
    outcomes: BTreeMap<String, ProviderOutcome>,
    /// Providers backing at least one of its declared values.
    providers: BTreeSet<String>,
    /// Unix time it registered, its last success until a pass records one.
    registered_at: f64,
}

/// A provider's outcome in one claimant's pass.
#[derive(Clone, Copy)]
struct ProviderOutcome {
    /// Whether the pass read every value on every engine.
    healthy: bool,
    /// Unix time of the oldest confirmation across its engines.
    last_success: Option<f64>,
}

// -----------------------------------------------------------------------------
// SecretRefresher
// -----------------------------------------------------------------------------

/// What one filter holds for its declared secrets: its share of the series
/// and the thread refreshing its engines, if that thread started.
pub(super) struct SecretRefresher {
    /// This filter's share of its series, retired when the filter drops even
    /// if the thread is stuck in a refresh.
    claim: Option<Claim>,
    /// `None` when the thread or its runtime did not start.
    thread: Option<RefreshThread>,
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
        let (pass, claim) = Refresh::new(config_path, secrets, engines, limit);
        let spawned = RefreshThread::spawn(dirs, interval, TIMING, move |stop, runtime| pass.run(stop, runtime));
        let Some(thread) = spawned else {
            tracing::error!(target: TARGET, "policy: secret refresh not started; declared secrets change on rebuild only");
            return Some(Self::unrefreshed(claim));
        };
        Some(Self {
            claim: Some(claim),
            thread: Some(thread),
        })
    }

    /// A refresher without a thread, keeping `claim` published unhealthy with
    /// its registration as the last success, so the health and age alerts
    /// fire while the filter lives.
    fn unrefreshed(claim: Claim) -> Self {
        claim.publish_unrefreshed();
        Self {
            claim: Some(claim),
            thread: None,
        }
    }

    /// Whether a refresh thread started.
    #[cfg(test)]
    pub(super) fn is_running(&self) -> bool {
        self.thread.is_some()
    }

    /// Reports when the refresh thread exits, if one started.
    #[cfg(all(test, feature = "policy-builtins"))]
    pub(super) fn exited(&self) -> Option<Exited> {
        self.thread.as_ref().map(|thread| thread.exited.clone())
    }
}

impl Drop for SecretRefresher {
    fn drop(&mut self) {
        // Retire first: a thread stuck in a refresh must not keep a dropped
        // filter in the aggregate.
        drop(self.claim.take());
        drop(self.thread.take());
    }
}

/// The thread that refreshes one filter's engines. Dropping it asks the
/// thread to stop and detaches it without waiting: the last filter reference
/// can drop on a request worker. A stopped thread publishes nothing, and exits
/// after the engine refresh in progress.
struct RefreshThread {
    /// Set once the thread has released everything it owns.
    #[cfg(test)]
    exited: Exited,
    /// Set to ask the thread to stop.
    stop: Arc<AtomicBool>,
    /// Wakes the thread so it sees `stop` promptly.
    wake: SyncSender<()>,
}

impl RefreshThread {
    /// Run `refresh` on its own thread whenever `interval` elapses or a directory in `dirs` changes, until
    /// `refresh` returns `false` or the thread is dropped. `refresh` gets the stop flag to check and the thread's own
    /// runtime, so a provider that blocks, such as a `file` read on a stalled mount, ties up this thread and not the
    /// workers that run response hooks. `None` when the thread or its runtime did not start.
    fn spawn<F>(dirs: Vec<PathBuf>, interval: Option<Duration>, timing: Timing, refresh: F) -> Option<Self>
    where
        F: FnMut(&AtomicBool, &Runtime) -> bool + Send + 'static,
    {
        #[cfg(test)]
        let exited = Exited::default();
        #[cfg(test)]
        let guard = ExitGuard(exited.clone());
        let (ready_tx, ready) = sync_channel::<bool>(1);
        let stop = Arc::new(AtomicBool::new(false));
        let (driver, wake) = Driver::new(dirs, interval, Arc::clone(&stop), timing);
        let handle = std::thread::Builder::new()
            .name("praxis-policy-secrets".to_owned())
            .spawn(move || {
                // Dropped last, after the driver and `refresh`, even on a panic.
                #[cfg(test)]
                let _guard = guard;
                driver.run_on_own_runtime(refresh, &ready_tx);
            })
            .inspect_err(|error| tracing::warn!(target: TARGET, %error, "policy: secret refresh did not start"))
            .ok()?;
        if !ready.recv().unwrap_or(false) {
            if handle.join().is_err() {
                tracing::warn!(target: TARGET, "policy: secret refresh thread panicked");
            }
            return None;
        }
        Some(Self {
            #[cfg(test)]
            exited,
            stop,
            wake,
        })
    }
}

impl Drop for RefreshThread {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if self.wake.try_send(()).is_err() {
            tracing::trace!(target: TARGET, "secret refresh wake queue full; a queued event wakes it");
        }
    }
}

/// Set once a refresh thread has released everything it owns.
#[cfg(test)]
#[derive(Clone, Default)]
pub(super) struct Exited(Arc<(Mutex<bool>, parking_lot::Condvar)>);

#[cfg(test)]
impl Exited {
    /// Record the exit and wake every waiter.
    fn set(&self) {
        let (exited, changed) = &*self.0;
        *exited.lock() = true;
        changed.notify_all();
    }

    /// Whether the thread has exited, waiting up to `timeout` for it.
    pub(super) fn wait(&self, timeout: Duration) -> bool {
        let (exited, changed) = &*self.0;
        let mut done = exited.lock();
        if !*done {
            changed.wait_while_for(&mut done, |done| !*done, timeout);
        }
        *done
    }
}

/// Owned by a refresh thread. Dropping it as the thread exits, even by a
/// panic, reports the exit.
#[cfg(test)]
struct ExitGuard(Exited);

#[cfg(test)]
impl Drop for ExitGuard {
    fn drop(&mut self) {
        self.0.set();
    }
}

// -----------------------------------------------------------------------------
// Refresh
// -----------------------------------------------------------------------------

/// One filter's refresh pass over the series labelled by the filter's
/// `config_path`. It publishes only while its [`Claim`] is live.
pub(super) struct Refresh {
    /// Gone once the filter is dropped.
    engines: Vec<Weak<PolicyEngine>>,
    /// Its claim's entry in [`PUBLISHERS`].
    id: u64,
    /// The `config_path` label.
    label: String,
    /// Bounds each engine's refresh.
    limit: Duration,
    /// Providers backing at least one declared value.
    providers: BTreeSet<String>,
}

impl Refresh {
    /// Join `config_path`'s series for refreshing `engines` over the
    /// providers that back `secrets`' values. The pass publishes until the
    /// returned [`Claim`] is dropped.
    pub(super) fn new(
        config_path: &str,
        secrets: &SecretsConfig,
        engines: Vec<Weak<PolicyEngine>>,
        limit: Duration,
    ) -> (Self, Claim) {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let providers: BTreeSet<String> = secrets.values.values().map(|value| value.provider.clone()).collect();
        let claimant = Claimant {
            outcomes: BTreeMap::new(),
            providers: providers.clone(),
            registered_at: unix_now(),
        };
        let mut publishers = PUBLISHERS.lock();
        let claimants = publishers.entry(config_path.to_owned()).or_default();
        claimants.insert(id, claimant);
        // Publish the last-success baseline now, so a first refresh that
        // stalls still ages a series, even one a retired claim zeroed.
        for provider in &providers {
            publish(config_path, provider, claimants);
        }
        drop(publishers);
        let claim = Claim {
            id,
            label: config_path.to_owned(),
            providers: providers.clone(),
        };
        let pass = Self {
            engines,
            id,
            label: config_path.to_owned(),
            limit,
            providers,
        };
        (pass, claim)
    }

    /// Refresh each engine in turn, then publish each provider's health,
    /// stopping early once `stop` is set. `false` once an engine is gone,
    /// which means the filter was dropped.
    pub(super) fn run(&self, stop: &AtomicBool, runtime: &Runtime) -> bool {
        let Some(live) = self.engines.iter().map(Weak::upgrade).collect::<Option<Vec<_>>>() else {
            return false;
        };
        let mut outcomes = Vec::with_capacity(live.len());
        for engine in live {
            if stop.load(Ordering::Acquire) {
                return true;
            }
            let before = self.health(&engine);
            let finished = refresh_one(&engine, self.limit, runtime);
            outcomes.push(Outcome {
                before,
                engine,
                finished,
            });
        }
        // Checked under the lock, so a pass resuming after its claim was
        // retired cannot restore a dropped filter's result.
        let mut publishers = PUBLISHERS.lock();
        if !stop.load(Ordering::Acquire)
            && let Some(claimants) = publishers.get_mut(&self.label)
            && claimants.contains_key(&self.id)
        {
            self.publish_pass(&outcomes, claimants);
        }
        drop(publishers);
        true
    }

    /// Record this pass's outcome per provider among `claimants`, then
    /// publish each provider's aggregate.
    fn publish_pass(&self, outcomes: &[Outcome], claimants: &mut BTreeMap<u64, Claimant>) {
        for (index, provider) in self.providers.iter().enumerate() {
            let outcome = self.record_health(outcomes, index, provider);
            if let Some(claimant) = claimants.get_mut(&self.id) {
                claimant.outcomes.insert(provider.clone(), outcome);
            }
            publish(&self.label, provider, claimants);
        }
    }

    /// Each provider's health in `engine`, in `providers` order.
    fn health(&self, engine: &PolicyEngine) -> Vec<SecretsHealth> {
        self.providers
            .iter()
            .map(|provider| engine.secrets_health(provider))
            .collect()
    }

    /// The health of `provider`, the `index`th of `providers`, across
    /// `outcomes`, counting a failure when it is unhealthy.
    fn record_health(&self, outcomes: &[Outcome], index: usize, provider: &str) -> ProviderOutcome {
        let healthy = outcomes.iter().all(|outcome| {
            outcome
                .before
                .get(index)
                .is_some_and(|before| confirmed(before, &outcome.engine.secrets_health(provider), outcome.finished))
        });
        if !healthy {
            metrics::counter!(FAILURES, labels(&self.label, provider)).increment(1);
        }
        let last_success = outcomes
            .iter()
            .filter_map(|outcome| outcome.engine.secrets_last_success(provider))
            .min()
            .and_then(|at| SystemTime::from(at).duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|since_epoch| since_epoch.as_secs_f64());
        ProviderOutcome { healthy, last_success }
    }
}

/// A [`Refresh`]'s entry among its `config_path`'s claimants. Dropping it
/// retires the pass and zeroes the gauges of each provider no remaining
/// claimant uses, since the exporter cannot drop a series.
pub(super) struct Claim {
    /// Its entry in [`PUBLISHERS`].
    id: u64,
    /// The `config_path` label.
    label: String,
    /// Providers backing at least one declared value.
    providers: BTreeSet<String>,
}

impl Claim {
    /// Publish every provider unhealthy for a filter whose refresh never
    /// started, so the health and age alerts fire while it lives. The last
    /// success stays at registration.
    fn publish_unrefreshed(&self) {
        let mut publishers = PUBLISHERS.lock();
        let Some(claimants) = publishers.get_mut(&self.label) else {
            return;
        };
        if let Some(claimant) = claimants.get_mut(&self.id) {
            for provider in &self.providers {
                let unrefreshed = ProviderOutcome {
                    healthy: false,
                    last_success: None,
                };
                claimant.outcomes.insert(provider.clone(), unrefreshed);
            }
        }
        for provider in &self.providers {
            publish(&self.label, provider, claimants);
        }
        drop(publishers);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut publishers = PUBLISHERS.lock();
        let Some(claimants) = publishers.get_mut(&self.label) else {
            return;
        };
        claimants.remove(&self.id);
        for provider in &self.providers {
            if claimants.values().any(|claimant| claimant.providers.contains(provider)) {
                publish(&self.label, provider, claimants);
            } else {
                clear(&self.label, provider);
            }
        }
        if claimants.is_empty() {
            publishers.remove(&self.label);
        }
        drop(publishers);
    }
}

/// Publish `provider`'s gauges under `config_path` across the claimants
/// using it. `healthy` appears once any has finished a pass and reflects
/// finished passes only: a claimant yet to finish one neither fails nor
/// vouches for the series, so a reload does not flap it. The last success is
/// published from registration on, as the oldest of all of them, a claimant
/// with none counting from when it registered, so a stalled first refresh
/// ages the series.
fn publish(config_path: &str, provider: &str, claimants: &BTreeMap<u64, Claimant>) {
    let users: Vec<&Claimant> = claimants
        .values()
        .filter(|claimant| claimant.providers.contains(provider))
        .collect();
    let outcomes: Vec<ProviderOutcome> = users
        .iter()
        .filter_map(|claimant| claimant.outcomes.get(provider).copied())
        .collect();
    let labels = labels(config_path, provider);
    if !outcomes.is_empty() {
        let healthy = outcomes.iter().all(|outcome| outcome.healthy);
        metrics::gauge!(HEALTHY, labels.clone()).set(f64::from(u8::from(healthy)));
    }
    let last_success = users
        .iter()
        .map(|claimant| {
            claimant
                .outcomes
                .get(provider)
                .and_then(|outcome| outcome.last_success)
                .unwrap_or(claimant.registered_at)
        })
        .min_by(f64::total_cmp);
    if let Some(since_epoch) = last_success {
        metrics::gauge!(LAST_SUCCESS, labels).set(since_epoch);
    }
}

/// The current Unix time in seconds, or `0` before the epoch.
fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0.0, |since_epoch| since_epoch.as_secs_f64())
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

/// Refresh one engine on the refresh thread's `runtime`, logging names and
/// error classes but never a value or a backend's error text. `false` when it did not finish within
/// `limit`. The limit stops a provider that awaits; a synchronous read cannot
/// be interrupted, so it holds only this thread until it returns.
fn refresh_one(engine: &PolicyEngine, limit: Duration, runtime: &Runtime) -> bool {
    // The timer must be created inside the runtime, hence the async block.
    let Ok(report) = runtime.block_on(async { tokio::time::timeout(limit, engine.refresh_secrets()).await }) else {
        tracing::warn!(target: TARGET, ?limit, "policy: secret refresh did not finish; last good values stay");
        return false;
    };
    for failure in &report.failed {
        tracing::warn!(
            target: TARGET,
            secret = %failure.secret,
            provider = %failure.provider,
            error = error_class(&failure.source),
            "policy: secret could not be re-read; its last good value stays"
        );
    }
    if !report.updated.is_empty() {
        tracing::info!(target: TARGET, secrets = ?report.updated, "policy: rotated secret values adopted");
    }
    true
}

/// A log label for `error`. Its text is left out, since a backend such as
/// Vault supplies it and may echo anything.
const fn error_class(error: &SecretError) -> &'static str {
    match error {
        SecretError::Config { .. } => "config",
        SecretError::Reference { .. } => "reference",
        SecretError::NotFound { .. } => "not_found",
        SecretError::Malformed { .. } => "malformed",
        SecretError::Backend { .. } => "backend",
        _ => "other",
    }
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
    /// A driver whose timer starts now, and the sender that wakes it. It
    /// watches nothing yet, since a watch on a stalled mount could block:
    /// directories attach on the refresh thread.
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
            signals: Arc::new(Signals::new(dirs.clone(), wake.clone())),
            stop,
            timing,
            unwatched: dirs,
            watcher: None,
        };
        (driver, wake)
    }

    /// [`Self::run`] on a runtime built on, and dropped by, the calling thread,
    /// never inside an async context, reporting on `ready` whether it built.
    fn run_on_own_runtime<F: FnMut(&AtomicBool, &Runtime) -> bool>(self, mut refresh: F, ready: &SyncSender<bool>) {
        mark_refresh_thread();
        let built = tokio::runtime::Builder::new_current_thread().enable_all().build();
        let runtime =
            built.inspect_err(|error| tracing::warn!(target: TARGET, %error, "policy: secret refresh did not start"));
        if ready.send(runtime.is_ok()).is_err() {
            return;
        }
        if let Ok(runtime) = runtime {
            self.run(|stop| refresh(stop, &runtime));
        }
    }

    /// Refresh on each trigger until stopped or `refresh` returns `false`. A
    /// change made before a watch attaches has no event, so attaching refreshes.
    fn run<F: FnMut(&AtomicBool) -> bool>(mut self, refresh: F) {
        if self.attach() {
            self.changed_at = Some(Instant::now());
        }
        self.serve(refresh);
    }

    /// The refresh loop, once the first attach has been tried.
    fn serve<F: FnMut(&AtomicBool) -> bool>(mut self, mut refresh: F) {
        loop {
            let woke = self.wait();
            if self.stop.load(Ordering::Acquire) || !self.step(woke, Instant::now(), &mut refresh) {
                return;
            }
        }
    }

    /// Handle one wake-up, when `woke`, or deadline at `now`, refreshing if
    /// one is due. `false` once `refresh` reports the engine gone.
    fn step<F: FnMut(&AtomicBool) -> bool>(&mut self, woke: bool, now: Instant, refresh: &mut F) -> bool {
        if woke && self.changed_at.is_none() {
            self.changed_at = now.checked_add(self.timing.debounce);
        }
        self.requeue_lost(now);
        if self.retry_at.is_some_and(|at| at <= now) && self.attach() {
            self.changed_at = self.changed_at.or(Some(now));
        }
        if self.next_refresh().is_none_or(|at| at > now) {
            return true;
        }
        self.changed_at = None;
        if !refresh(&self.stop) {
            return false;
        }
        let done = Instant::now();
        self.not_before = done.checked_add(self.timing.min_gap);
        self.next_tick = self.interval.and_then(|period| done.checked_add(period));
        true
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
    /// `true` when one became watched, since a change made before then had no
    /// event.
    fn attach(&mut self) -> bool {
        if self.unwatched.is_empty() {
            return false;
        }
        self.start_watcher();
        let before = self.unwatched.len();
        if let Some(watcher) = self.watcher.as_mut() {
            self.unwatched.retain(|dir| !watch_dir(watcher, dir));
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

    /// Create the watcher unless it exists, logging a failure.
    fn start_watcher(&mut self) {
        if self.watcher.is_some() {
            return;
        }
        let signals = Arc::clone(&self.signals);
        self.watcher = notify::recommended_watcher(move |event| forward_event(event, &signals))
            .inspect_err(|error| tracing::warn!(target: TARGET, %error, "policy: secret file watcher did not start"))
            .ok();
    }
}

/// Watch `dir`, logging a failure. `true` once watched.
fn watch_dir(watcher: &mut RecommendedWatcher, dir: &Path) -> bool {
    let Err(error) = watcher.watch(dir, RecursiveMode::NonRecursive) else {
        return true;
    };
    tracing::warn!(target: TARGET, dir = %dir.display(), %error, "policy: secret directory not watchable yet");
    false
}

/// What the watcher's callback shares with the refresh thread.
struct Signals {
    /// Every directory to watch.
    dirs: Vec<PathBuf>,
    /// Directories whose watch was lost, to watch again. A set, so repeated
    /// events while a read blocks cannot grow it past the watched directories.
    lost: Mutex<BTreeSet<PathBuf>>,
    /// Wakes the thread.
    wake: SyncSender<()>,
}

impl Signals {
    /// Signals for watching `dirs`, waking on `wake`.
    const fn new(dirs: Vec<PathBuf>, wake: SyncSender<()>) -> Self {
        Self {
            dirs,
            lost: Mutex::new(BTreeSet::new()),
            wake,
        }
    }

    /// Queue every directory to be watched again and wake the thread.
    fn lose_all(&self) {
        self.lost.lock().extend(self.dirs.iter().cloned());
        self.wake();
    }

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

/// Mark the calling thread as a refresh thread for [`on_refresh_thread`].
pub(super) fn mark_refresh_thread() {
    ON_REFRESH_THREAD.set(true);
}

/// Whether the caller runs on a refresh thread.
pub(super) fn on_refresh_thread() -> bool {
    ON_REFRESH_THREAD.get()
}

/// The directories to watch for values bound to `file` providers, sorted and
/// deduplicated: each provider's `base_dir` and each value's own directory.
/// Directories are watched rather than files because Kubernetes rotates a
/// mounted secret by swapping a `..data` symlink in the mount's root, its
/// `base_dir`. Other layouts, such as a symlink higher in the path changing,
/// are left to the timer. They are made absolute, since the watcher reports
/// absolute paths and a replaced directory is recognized by comparing them.
fn watch_dirs(secrets: &SecretsConfig) -> Vec<PathBuf> {
    let cwd = std::env::current_dir()
        .inspect_err(|error| tracing::debug!(target: TARGET, %error, "relative secret directories stay relative"))
        .ok();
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
            Some(value_dirs(base, &value.reference))
        })
        .flatten()
        .map(|dir| match &cwd {
            // Collecting the components drops the `.` of a bare reference.
            Some(cwd) if dir.is_relative() => cwd.join(dir).components().collect(),
            _ => dir,
        })
        .collect();
    dirs.into_iter().collect()
}

/// The directories to watch for `reference`: `base`, if any, and the
/// reference's own directory.
fn value_dirs(base: Option<&Path>, reference: &str) -> Vec<PathBuf> {
    let path = base.map_or_else(|| PathBuf::from(reference), |base| base.join(reference));
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    base.into_iter()
        .chain(std::iter::once(parent))
        .map(Path::to_path_buf)
        .collect()
}

/// Wake the thread for a create, modify, remove or rename event. A watch
/// follows the directory it resolved to, such as the old target of a
/// Kubernetes `..data` swap, so a watched directory that is itself removed or
/// moved is watched again by path. Every directory is watched again after a
/// rescan or a watcher error.
fn forward_event(event: notify::Result<notify::Event>, signals: &Signals) {
    match event {
        // A rescan, such as an inotify queue overflow, means events were lost,
        // possibly the removal of a watched directory, so renew every watch.
        Ok(event) if event.need_rescan() => signals.lose_all(),
        Ok(event)
            if matches!(
                event.kind,
                EventKind::Create(_) | EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_))
            ) =>
        {
            let replaced = signals.dirs.iter().filter(|dir| event.paths.contains(dir));
            signals.lost.lock().extend(replaced.cloned());
            signals.wake();
        },
        Ok(event) if matches!(event.kind, EventKind::Modify(_)) => signals.wake(),
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "policy: secret file watcher error; watching again");
            signals.lose_all();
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
        collections::BTreeSet,
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc::{self, Receiver},
        },
        time::{Duration, Instant},
    };

    use ppe::praxis_policy_core::secrets::{ProviderHealth, SecretError, SecretsConfig, SecretsHealth};

    use super::{
        Claim, Driver, PUBLISHERS, Refresh, RefreshThread, SecretRefresher, Signals, Timing, WATCH_RETRY_MAX,
        WATCH_RETRY_MIN, confirmed, error_class, forward_event, mark_refresh_thread, on_refresh_thread, unix_now,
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
    fn a_deep_reference_watches_base_dir_and_its_own_directory_only() {
        let dirs = watch_dirs(&secrets(
            "providers:\n  mounted: { kind: file, base_dir: /etc/secrets }\nvalues:\n  \
             deep: { provider: mounted, ref: nested/current/token }\n  \
             near: { provider: mounted, ref: nested/current/other }",
        ));

        assert_eq!(
            dirs,
            [
                PathBuf::from("/etc/secrets"),
                PathBuf::from("/etc/secrets/nested/current")
            ],
            "directories in between are left to the timer"
        );
    }

    #[test]
    fn the_refresh_thread_is_marked_and_others_are_not() {
        assert!(!on_refresh_thread(), "a test thread is not a refresh thread");
        let marked = std::thread::spawn(|| {
            mark_refresh_thread();
            on_refresh_thread()
        })
        .join()
        .expect("the thread runs");
        assert!(marked, "a marked thread reports it");
        assert!(!on_refresh_thread(), "marking is per thread");
    }

    #[test]
    fn dropping_with_a_stuck_thread_retires_its_claim() {
        let label = "test-retire-stuck";
        let declared = secrets("providers:\n  shell: { kind: env }\nvalues:\n  token: { provider: shell, ref: HOME }");
        let (stuck, claim) = Refresh::new(label, &declared, Vec::new(), Duration::from_secs(1));
        let (survivor, _survivor_claim) = Refresh::new(label, &declared, Vec::new(), Duration::from_secs(1));
        let stuck_id = claim.id;
        let (refresher, release) = stuck_in_a_refresh(stuck, claim);

        drop(refresher);

        assert!(
            !claimed(label, stuck_id, ""),
            "the dropped filter's claim is gone while its thread is stuck"
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime builds");
        assert!(survivor.run(&AtomicBool::new(false), &runtime), "the survivor runs");
        assert!(
            claimed(label, survivor.id, "shell"),
            "the surviving claimant keeps publishing"
        );
        release.send(()).expect("the stuck refresh is still waiting");
    }


    #[test]
    fn file_values_without_base_dir_watch_the_reference_parent() {
        let dirs = watch_dirs(&secrets(
            "providers:\n  local: { kind: file }\nvalues:\n  \
             api_key: { provider: local, ref: /run/keys/api }\n  bare: { provider: local, ref: token }",
        ));

        let cwd = std::env::current_dir().expect("working directory");
        assert_eq!(dirs.len(), 2, "one directory per value: {dirs:?}");
        assert!(dirs.contains(&PathBuf::from("/run/keys")), "{dirs:?}");
        assert!(
            dirs.contains(&cwd),
            "a bare name resolves against the working directory: {dirs:?}"
        );
    }

    #[test]
    fn a_relative_reference_watches_an_absolute_directory() {
        let dirs = watch_dirs(&secrets(
            "providers:\n  local: { kind: file }\nvalues:\n  token: { provider: local, ref: keys/token }",
        ));

        let cwd = std::env::current_dir().expect("working directory");
        assert_eq!(
            dirs,
            [cwd.join("keys")],
            "the watcher reports absolute paths, so the watched directory is absolute too"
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
            assert!(refreshes.recv_timeout(SETTLE).is_ok(), "timer tick {tick} must refresh");
        }
    }

    #[test]
    fn a_burst_of_changes_costs_one_refresh() {
        let (mut driver, wake) = Driver::new(Vec::new(), None, Arc::default(), FAST);
        let refreshes = std::cell::Cell::new(0_u32);
        let mut count = |_: &AtomicBool| {
            refreshes.set(refreshes.get().saturating_add(1));
            true
        };
        let mut step = |driver: &mut Driver, woke: bool, at: Instant| {
            assert!(driver.step(woke, at, &mut count), "the engine is live");
        };
        let start = Instant::now();

        for _ in 0..5 {
            wake.try_send(()).expect("queue has room");
        }
        // Each wake of the burst is consumed inside the debounce window.
        while driver.events.try_recv().is_ok() {
            step(&mut driver, true, start);
        }
        assert_eq!(refreshes.get(), 0, "nothing refreshes before the debounce ends");

        step(&mut driver, false, start + FAST.debounce);
        assert_eq!(refreshes.get(), 1, "a change refreshes after the debounce");
        step(&mut driver, false, start + FAST.debounce * 4);
        assert_eq!(refreshes.get(), 1, "the burst is coalesced into that one refresh");

        let later = start + FAST.debounce * 5;
        step(&mut driver, true, later);
        step(&mut driver, false, later + FAST.debounce);
        assert_eq!(refreshes.get(), 2, "a wake after that refresh starts a new one");
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "a synchronous thread paces the changes")]
    fn steady_changes_refresh_no_more_often_than_the_minimum_gap() {
        let timing = Timing {
            min_gap: Duration::from_millis(400),
            ..FAST
        };
        let (tx, refreshes) = mpsc::channel();
        let refresher = RefreshThread::spawn(Vec::new(), None, timing, move |_, _| tx.send(Instant::now()).is_ok())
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
        let root = tempfile::TempDir::new().expect("tempdir");
        let timing = Timing {
            min_gap: Duration::from_secs(60),
            ..FAST
        };
        let (refreshes, _refresher) = counting(vec![quiet_dir(&root)], None, timing);

        assert!(
            refreshes.recv_timeout(SETTLE).is_ok(),
            "a change made before the watch attached is picked up"
        );
        assert!(
            refreshes.recv_timeout(Duration::from_millis(500)).is_err(),
            "the minimum gap still holds after the catch-up"
        );
    }

    #[test]
    fn a_change_in_a_watched_directory_refreshes() {
        let root = tempfile::TempDir::new().expect("tempdir");
        let dir = quiet_dir(&root);
        let (refreshes, _refresher) = counting(vec![dir.clone()], None, FAST);
        assert!(refreshes.recv_timeout(SETTLE).is_ok(), "attaching the watch refreshes");

        assert!(
            poke_until_refreshed(&dir.join("..data"), &refreshes),
            "a write in the watched directory must refresh"
        );
    }

    #[test]
    fn a_directory_missing_at_start_is_watched_once_it_appears() {
        let parent = tempfile::TempDir::new().expect("tempdir");
        let mounted = parent.path().join("mounted");
        let stop = Arc::new(AtomicBool::new(false));
        let (mut driver, wake) = Driver::new(vec![mounted.clone()], None, Arc::clone(&stop), FAST);
        assert!(
            !driver.attach(),
            "the first attach fails while the directory is missing"
        );
        assert!(driver.retry_at.is_some(), "and schedules a retry");

        std::fs::create_dir(&mounted).expect("create the late directory");
        let (tx, refreshes) = mpsc::channel();
        let thread = std::thread::spawn(move || driver.serve(move |_: &AtomicBool| tx.send(()).is_ok()));
        assert!(
            drain_until_quiet(&refreshes, Duration::from_millis(300)),
            "attaching the retried watch refreshes"
        );

        assert!(
            poke_until_refreshed(&mounted.join("api-key"), &refreshes),
            "a write in the late directory must refresh"
        );
        stop.store(true, Ordering::Release);
        wake.send(()).expect("the thread is waiting");
        thread.join().expect("the thread stops");
    }

    #[test]
    fn a_removed_directory_is_watched_again_once_recreated() {
        let parent = tempfile::TempDir::new().expect("tempdir");
        let mounted = parent.path().join("mounted");
        std::fs::create_dir(&mounted).expect("create the directory");
        let (refreshes, _refresher) = counting(vec![mounted.clone()], None, FAST);
        assert!(refreshes.recv_timeout(SETTLE).is_ok(), "attaching the watch refreshes");
        assert!(
            poke_until_refreshed(&mounted.join("api-key"), &refreshes),
            "the directory is watched"
        );

        std::fs::remove_dir_all(&mounted).expect("remove the directory");
        std::fs::create_dir(&mounted).expect("recreate the directory");
        assert!(
            drain_until_quiet(&refreshes, WATCH_RETRY_MIN * 3),
            "the removal and the reattachment refresh, then go quiet"
        );

        assert!(
            poke_until_refreshed(&mounted.join("api-key"), &refreshes),
            "a write in the recreated directory must refresh"
        );
    }

    #[test]
    fn repeated_events_queue_each_renewal_once() {
        let signals = mount_signals();
        let created = || {
            Ok(
                notify::Event::new(notify::EventKind::Create(notify::event::CreateKind::Any))
                    .add_path("/mount/active".into()),
            )
        };

        for _ in 0..100 {
            forward_event(created(), &signals);
        }

        assert_eq!(
            *signals.lost.lock(),
            paths(&["/mount/active"]),
            "a renewal is queued once however often its directory is replaced"
        );
    }

    #[test]
    fn repeated_rescans_queue_every_directory_once() {
        let signals = mount_signals();
        let rescan = notify::Event::new(notify::EventKind::Other).set_flag(notify::event::Flag::Rescan);

        forward_event(Ok(rescan.clone()), &signals);
        forward_event(Ok(rescan), &signals);

        assert_eq!(
            *signals.lost.lock(),
            paths(&["/mount", "/mount/active", "/mount/active/nested"]),
            "a rescan queues every watched directory once"
        );
    }

    #[test]
    fn the_driver_renews_each_lost_directory_once() {
        let root = tempfile::TempDir::new().expect("tempdir");
        let dirs = vec![root.path().join("a"), root.path().join("b")];
        for dir in &dirs {
            std::fs::create_dir(dir).expect("create a directory");
        }
        let (mut driver, _wake) = Driver::new(dirs.clone(), None, Arc::default(), FAST);
        assert!(driver.attach(), "the directories are watched");

        driver
            .signals
            .lost
            .lock()
            .extend(dirs.iter().cloned().chain(dirs.iter().cloned()));
        driver.requeue_lost(Instant::now());

        assert_eq!(driver.unwatched, dirs, "each distinct directory is queued once");
        assert!(driver.signals.lost.lock().is_empty(), "the queue is drained");
    }

    #[test]
    fn replacing_a_watched_directory_renews_only_its_own_watch() {
        let (wake, events) = mpsc::sync_channel(4);
        let dirs = vec![
            PathBuf::from("/mount"),
            PathBuf::from("/mount/active"),
            PathBuf::from("/mount/active/nested"),
        ];
        let signals = Signals::new(dirs, wake);
        let created = |path: &str| {
            Ok(notify::Event::new(notify::EventKind::Create(notify::event::CreateKind::Any)).add_path(path.into()))
        };

        forward_event(created("/mount/active"), &signals);
        assert!(events.try_recv().is_ok(), "replacing a watched directory refreshes");
        assert_eq!(
            *signals.lost.lock(),
            paths(&["/mount/active"]),
            "and renews its watch by path, leaving those below it to their own events"
        );
    }

    #[test]
    fn a_file_change_refreshes_without_renewing_a_watch() {
        let (wake, events) = mpsc::sync_channel(4);
        let signals = Signals::new(
            vec![PathBuf::from("/mount/active"), PathBuf::from("/mount/active/nested")],
            wake,
        );
        let created = notify::Event::new(notify::EventKind::Create(notify::event::CreateKind::Any))
            .add_path(PathBuf::from("/mount/active/nested/token"));

        forward_event(Ok(created), &signals);
        let written = notify::Event::new(notify::EventKind::Modify(notify::event::ModifyKind::Data(
            notify::event::DataChange::Content,
        )))
        .add_path(PathBuf::from("/mount/active"));
        forward_event(Ok(written), &signals);
        assert!(
            events.try_recv().is_ok() && events.try_recv().is_ok(),
            "file changes still refresh"
        );
        assert!(signals.lost.lock().is_empty(), "without renewing a watch");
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
        let root = tempfile::TempDir::new().expect("tempdir");
        let watched = quiet_dir(&root);
        let (mut driver, _wake) = Driver::new(vec![watched.clone()], None, Arc::default(), FAST);
        assert!(driver.attach(), "the directory is watched");

        driver.signals.lost.lock().insert(watched.clone());
        let now = Instant::now();
        driver.requeue_lost(now);

        assert_eq!(driver.unwatched, [watched], "the lost directory is queued again");
        assert_eq!(driver.retry_at, Some(now), "its retry is due now");
        assert!(driver.attach(), "it is watched again");
    }

    #[test]
    fn a_rescan_event_wakes_the_thread_and_renews_every_watch() {
        let (wake, events) = mpsc::sync_channel(4);
        let signals = Signals::new(vec![PathBuf::from("/mount")], wake);
        let overflow = notify::Event::new(notify::EventKind::Other).set_flag(notify::event::Flag::Rescan);

        forward_event(Ok(overflow), &signals);

        assert!(events.try_recv().is_ok(), "a queue overflow triggers a refresh");
        assert_eq!(*signals.lost.lock(), paths(&["/mount"]), "and renews every watch");

        signals.lost.lock().clear();
        forward_event(Ok(notify::Event::new(notify::EventKind::Other)), &signals);
        assert!(events.try_recv().is_err(), "an unflagged other event does not");
    }

    #[test]
    fn a_moved_watched_directory_is_watched_again() {
        let (wake, events) = mpsc::sync_channel(4);
        let signals = Signals::new(vec![PathBuf::from("/mount")], wake);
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
            paths(&["/mount"]),
            "and queues it to be watched again"
        );
    }

    #[test]
    fn a_failure_is_logged_by_class_without_backend_text() {
        let backend = SecretError::backend("vault said: token=hunter2");
        assert_eq!(error_class(&backend), "backend", "the class names the failure");
        assert_eq!(error_class(&SecretError::not_found("kv/app")), "not_found");
        assert_eq!(error_class(&SecretError::malformed("kv/app", "empty")), "malformed");
        assert_eq!(error_class(&SecretError::reference("kv/app", "bad")), "reference");
        assert_eq!(error_class(&SecretError::config("bad")), "config");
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
        let signals = Signals::new(dirs.clone(), wake);
        let removed = |path: &str| {
            Ok(notify::Event::new(notify::EventKind::Remove(notify::event::RemoveKind::Any)).add_path(path.into()))
        };

        forward_event(removed("/mount/llm/token"), &signals);
        assert!(signals.lost.lock().is_empty(), "a removed file keeps the watch");

        forward_event(removed("/mount/llm"), &signals);
        assert_eq!(
            *signals.lost.lock(),
            paths(&["/mount/llm"]),
            "a removed directory loses it"
        );

        forward_event(Err(notify::Error::generic("watch failed")), &signals);
        assert_eq!(
            *signals.lost.lock(),
            dirs.into_iter().collect::<BTreeSet<_>>(),
            "a watcher error renews every watch"
        );
    }

    #[test]
    fn dropping_the_refresher_stops_its_thread() {
        let token = Arc::new(());
        let held = Arc::clone(&token);
        let refresher = RefreshThread::spawn(Vec::new(), Some(Duration::from_secs(3_600)), FAST, move |_, _| {
            Arc::strong_count(&held) > 0
        })
        .expect("thread starts");
        let exited = refresher.exited.clone();

        drop(refresher);

        assert!(exited.wait(SETTLE), "the stopped thread exits");
        assert_eq!(
            Arc::strong_count(&token),
            1,
            "the exited thread has released everything it owned"
        );
    }

    #[test]
    fn dropping_during_a_refresh_returns_without_waiting() {
        let (started_tx, started) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let (seen_tx, seen_stop) = mpsc::channel();
        let refresher = RefreshThread::spawn(Vec::new(), Some(Duration::from_millis(10)), FAST, move |stop, _| {
            started_tx.send(()).is_ok() && released.recv().is_ok() && seen_tx.send(stop.load(Ordering::Acquire)).is_ok()
        })
        .expect("thread starts");
        started
            .recv_timeout(Duration::from_secs(5))
            .expect("a refresh is in flight");
        let exited = refresher.exited.clone();

        let (dropped_tx, dropped) = mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(refresher);
            dropped_tx.send(()).is_ok()
        });
        let returned = dropped.recv_timeout(Duration::from_secs(5)).is_ok();
        let still_running = !exited.wait(Duration::ZERO);
        // Released before any assertion, so a failing run cleans up too.
        release.send(()).expect("the refresh is still waiting");

        assert!(returned, "drop returned without waiting for the blocked refresh");
        assert!(still_running, "drop returned while the refresh was still in flight");
        assert_eq!(
            seen_stop.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "the refresh sees the stop flag when it resumes"
        );
        assert!(exited.wait(SETTLE), "and the thread then exits");
        assert!(dropper.join().is_ok(), "the dropping thread finishes");
    }

    #[test]
    fn the_thread_ends_when_refresh_reports_the_engines_gone() {
        let refresher = RefreshThread::spawn(Vec::new(), Some(Duration::from_millis(10)), FAST, |_, _| false)
            .expect("thread starts");

        assert!(
            refresher.exited.wait(SETTLE),
            "a refresh with no engine left ends the thread"
        );
    }

    #[test]
    fn a_filter_left_unrefreshed_reads_unhealthy_and_ages() {
        let label = "test-refresh-unstarted";
        let declared = secrets("providers:\n  shell: { kind: env }\nvalues:\n  token: { provider: shell, ref: HOME }");
        let registering = unix_now();
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let (refresher, rendered) = metrics::with_local_recorder(&recorder, || {
            let (_, claim) = Refresh::new(label, &declared, Vec::new(), Duration::from_secs(1));
            (SecretRefresher::unrefreshed(claim), recorder.handle().render())
        });
        assert!(!refresher.is_running(), "no thread runs");
        let series = |name: &str| format!("{name}{{config_path=\"{label}\",provider=\"shell\"}} ");
        let sample = |name: &str| {
            rendered
                .lines()
                .find_map(|line| line.strip_prefix(series(name).as_str())?.parse::<f64>().ok())
        };
        assert_eq!(
            sample("praxis_policy_secrets_healthy"),
            Some(0.0),
            "a filter left unrefreshed reads unhealthy: {rendered}"
        );
        assert!(
            sample("praxis_policy_secrets_last_success_timestamp_seconds").is_some_and(|at| at >= registering),
            "the last success stays at registration, so the series ages: {rendered}"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Short timings so tests run quickly.
    /// How long a test waits for a refresh it expects. Generous because watcher
    /// setup slows down when the whole suite runs in parallel; a refresh that
    /// arrives returns at once, so only a failing run pays it.
    const SETTLE: Duration = Duration::from_secs(20);

    const FAST: Timing = Timing {
        debounce: Duration::from_millis(50),
        min_gap: Duration::ZERO,
    };

    /// A refresher holding `claim` whose thread is inside a refresh of `pass`
    /// until the returned sender releases it.
    fn stuck_in_a_refresh(pass: Refresh, claim: Claim) -> (SecretRefresher, mpsc::Sender<()>) {
        let (started_tx, started) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let thread = RefreshThread::spawn(
            Vec::new(),
            Some(Duration::from_millis(10)),
            FAST,
            move |stop, runtime| started_tx.send(()).is_ok() && released.recv().is_ok() && pass.run(stop, runtime),
        )
        .expect("thread starts");
        let refresher = SecretRefresher {
            claim: Some(claim),
            thread: Some(thread),
        };
        started
            .recv_timeout(Duration::from_secs(5))
            .expect("a refresh is in flight");
        (refresher, release)
    }

    /// Whether claim `id` is live under `label`, and, unless `provider` is
    /// empty, has published an outcome for it.
    fn claimed(label: &str, id: u64, provider: &str) -> bool {
        PUBLISHERS
            .lock()
            .get(label)
            .and_then(|claimants| claimants.get(&id))
            .is_some_and(|claimant| provider.is_empty() || claimant.outcomes.contains_key(provider))
    }

    /// A directory inside `root`, canonical so event paths match it, away
    /// from the shared temporary directory's churn from other tests.
    fn quiet_dir(root: &tempfile::TempDir) -> PathBuf {
        let dir = root.path().canonicalize().expect("canonical tempdir").join("watched");
        std::fs::create_dir(&dir).expect("create the watched directory");
        dir
    }

    /// Signals for `/mount`, `/mount/active` and `/mount/active/nested`.
    fn mount_signals() -> Signals {
        Signals::new(
            vec![
                PathBuf::from("/mount"),
                PathBuf::from("/mount/active"),
                PathBuf::from("/mount/active/nested"),
            ],
            mpsc::sync_channel(4).0,
        )
    }

    /// `paths` as the set [`Signals::lost`] holds.
    fn paths(paths: &[&str]) -> BTreeSet<PathBuf> {
        paths.iter().map(PathBuf::from).collect()
    }

    /// Parse a `secrets:` block.
    fn secrets(yaml: &str) -> SecretsConfig {
        serde_yaml::from_str(yaml).expect("valid secrets block")
    }

    /// A refresher that reports each refresh on the returned channel.
    fn counting(dirs: Vec<PathBuf>, interval: Option<Duration>, timing: Timing) -> (Receiver<()>, RefreshThread) {
        let (tx, rx) = mpsc::channel();
        let refresher = RefreshThread::spawn(dirs, interval, timing, move |_: &AtomicBool, _: &_| tx.send(()).is_ok())
            .expect("thread starts");
        (rx, refresher)
    }

    /// Consume refreshes until none arrives for `quiet`, after at least one.
    /// A quiet window longer than the watch retry means a reattachment and its
    /// catch-up refresh are behind us. `false` if nothing settles in time.
    fn drain_until_quiet(refreshes: &Receiver<()>, quiet: Duration) -> bool {
        let deadline = Instant::now() + SETTLE;
        let mut seen = false;
        while Instant::now() < deadline {
            match refreshes.recv_timeout(quiet) {
                Ok(()) => seen = true,
                Err(_) if seen => return true,
                Err(_) => {},
            }
        }
        false
    }

    /// Write `file` until a refresh is reported, since watch setup and event
    /// delivery are asynchronous. `true` once refreshed.
    fn poke_until_refreshed(file: &Path, refreshes: &Receiver<()>) -> bool {
        let deadline = Instant::now() + SETTLE;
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
