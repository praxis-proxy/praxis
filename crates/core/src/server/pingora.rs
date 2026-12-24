// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Pingora-specific server factory and lifecycle management.

use std::{
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use async_trait::async_trait;
#[cfg(unix)]
use pingora_core::server::UnixShutdownSignalWatch;
use pingora_core::{
    server::{
        ExecutionPhase, RunArgs, Server, ShutdownSignal, ShutdownSignalWatch, ShutdownWatch, configuration::ServerConf,
    },
    services::background::{BackgroundService, background_service},
};
use tracing::info;

use super::{
    LifecycleHandle, RuntimeOptions, RuntimeServiceRegistration, ServerRuntime, ShutdownFuture, resolve_thread_count,
    service,
};
use crate::config::Config;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Check that the server stays idle across two observations.
const IDLE_CHECK_INTERVAL: Duration = Duration::from_millis(50);

/// First second of the five-second shutdown allowance, only for active TCP disconnects.
const TCP_CLEANUP_SECS: u64 = 1;
/// Remaining time allowed for blocking work after async tasks stop.
const RUNTIME_SHUTDOWN_SECS: u64 = 4;

// -----------------------------------------------------------------------------
// PingoraServerRuntime
// -----------------------------------------------------------------------------

/// Wraps the Pingora server lifecycle. Protocols register
/// services onto the runtime, then `run()` starts all services.
pub struct PingoraServerRuntime {
    /// Embedding services installed once when the runtime starts.
    embedding_services: Vec<RuntimeServiceRegistration>,

    /// Shared lifecycle state for management services and handlers.
    lifecycle: LifecycleHandle,

    /// Required data-plane listeners whose activation precedes process readiness.
    required_listeners: Vec<pingora_core::services::ServiceHandle>,

    /// The underlying Pingora server instance.
    server: Server,

    /// Readiness-first handoff delay before Pingora begins graceful shutdown.
    shutdown_drain_delay: Duration,
}

impl std::fmt::Debug for PingoraServerRuntime {
    /// Format the runtime's worker-thread count.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PingoraServerRuntime")
            .field("threads", &self.server.configuration.threads)
            .finish_non_exhaustive()
    }
}

impl PingoraServerRuntime {
    /// Create a new server runtime from config.
    #[must_use]
    pub fn new(config: &Config) -> Self {
        let opts = RuntimeOptions::from(&config.runtime);
        let mut server = build_http_server(config.shutdown_timeout_secs, &opts);
        let lifecycle = LifecycleHandle::new();
        let drain = lifecycle.clone();
        server.set_graceful_shutdown_idle(Arc::new(move |remaining| wait_for_idle(&drain, remaining)));

        Self {
            embedding_services: Vec::new(),
            lifecycle,
            required_listeners: Vec::new(),
            server,
            shutdown_drain_delay: Duration::from_secs(config.shutdown_drain_delay_secs),
        }
    }

    /// Register a data-plane listener gated on required embedding services.
    pub fn add_proxy_service<S>(&mut self, service: S)
    where
        S: pingora_core::services::ServiceWithDependents + 'static,
    {
        self.register_proxy_service(service);
    }

    /// Publish process readiness only after this listener signals successful activation.
    ///
    /// The listener can start as soon as its required embedding services are ready.
    /// Pingora signals dependents when the listener drops its notifier. A listener that
    /// fails to activate must report startup failure and hold its notifier until shutdown.
    pub fn add_required_proxy_service<S>(&mut self, service: S)
    where
        S: pingora_core::services::ServiceWithDependents + 'static,
    {
        let listener = self.register_proxy_service(service);
        self.required_listeners.push(listener);
    }

    /// Install embedding services on the serving backend.
    pub fn add_runtime_services(&mut self, services: Vec<RuntimeServiceRegistration>) {
        if !services.is_empty() {
            service::prepare(&self.lifecycle);
            self.embedding_services.extend(services);
        }
    }

    /// Start all registered services. Blocks forever.
    ///
    /// Ends in `process::exit(0)` once a graceful shutdown or an upgrade
    /// hand-off completes, so the caller's destructors never run. Prefer
    /// [`run_until_shutdown`] when something held by the caller, such as the
    /// tracing guard that flushes buffered logs and spans, must run on the
    /// way out.
    ///
    /// [`run_until_shutdown`]: ServerRuntime::run_until_shutdown
    pub fn run(self) -> ! {
        let args = self.delayed_run_args();
        self.run_with_args(args);
        std::process::exit(0)
    }

    /// Start all registered services with Pingora's own run arguments.
    ///
    /// Returns when the [`RunArgs`] shutdown signal fires. The backend
    /// contract's [`run_until_shutdown`] and [`run_with_shutdown`] are the
    /// two shapes of this that the server and the test harness use.
    ///
    /// [`run_until_shutdown`]: ServerRuntime::run_until_shutdown
    /// [`run_with_shutdown`]: ServerRuntime::run_with_shutdown
    /// [`RunArgs`]: pingora_core::server::RunArgs
    pub fn run_with_args(mut self, args: RunArgs) {
        ensure_sighup_ignored();
        self.register_lifecycle_monitor();
        let has_embedding_services = !self.embedding_services.is_empty();
        if has_embedding_services {
            self.server.add_service(background_service(
                "embedding services",
                EmbeddingServices {
                    contributions: Mutex::new(self.embedding_services),
                    lifecycle: self.lifecycle.clone(),
                },
            ));
        }
        #[cfg(unix)]
        let supervise_drain = has_embedding_services || !self.required_listeners.is_empty();
        #[cfg(unix)]
        let args = if supervise_drain || cfg!(feature = "udp-proxy") {
            RunArgs {
                shutdown_signal: Box::new(StartupShutdownWatch {
                    lifecycle: self.lifecycle.clone(),
                    original: args.shutdown_signal,
                    supervise_drain,
                }),
            }
        } else {
            args
        };
        self.server.run(args);
        self.lifecycle.begin_drain();
        self.lifecycle.mark_stopped();
    }

    /// Access Pingora directly. Raw registrations bypass embedding-service readiness.
    pub fn server_mut(&mut self) -> &mut Server {
        &mut self.server
    }

    /// Build Pingora's signal arguments with readiness-first handoff.
    #[cfg(unix)]
    fn delayed_run_args(&self) -> RunArgs {
        RunArgs {
            shutdown_signal: Box::new(DelayedShutdownWatch {
                delay: self.shutdown_drain_delay,
                lifecycle: self.lifecycle.clone(),
            }),
        }
    }

    /// Build default arguments on platforms without Unix signals.
    #[cfg(not(unix))]
    fn delayed_run_args(&self) -> RunArgs {
        RunArgs::default()
    }

    /// Keep the phase stream subscribed while Pingora awaits every listener's native notifier.
    fn register_lifecycle_monitor(&mut self) {
        let phases = self.server.watch_execution_phase();
        self.server
            .add_service(background_service(
                "lifecycle monitor",
                LifecycleMonitor::new(phases, self.lifecycle.clone()),
            ))
            .add_dependencies(&self.required_listeners);
    }

    /// Register a gated listener and retain Pingora's native readiness dependency handle.
    fn register_proxy_service<S>(&mut self, service: S) -> pingora_core::services::ServiceHandle
    where
        S: pingora_core::services::ServiceWithDependents + 'static,
    {
        self.server.add_service(GatedService {
            inner: service,
            lifecycle: self.lifecycle.clone(),
        })
    }
}

/// Supervise contributed services on Pingora's background runtime.
struct EmbeddingServices {
    /// Contributions taken exactly once at startup.
    contributions: Mutex<Vec<RuntimeServiceRegistration>>,
    /// Readiness and beginning-of-drain notification.
    lifecycle: LifecycleHandle,
}

#[async_trait]
impl BackgroundService for EmbeddingServices {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        // Readiness can drop before a contributed worker finishes flushing.
        let _drain = self.lifecycle.track_work();
        let contributions = std::mem::take(&mut *self.contributions.lock().unwrap_or_else(PoisonError::into_inner));
        let lifecycle = self.lifecycle.clone();
        let mut work = std::pin::pin!(service::supervise(contributions, lifecycle.clone()));
        tokio::select! {
            () = &mut work => {},
            () = service::wait_for_backend_shutdown(&mut shutdown) => {
                lifecycle.begin_drain();
                work.await;
            },
        }
    }
}

/// Observe external shutdown and supervised errors using Pingora's shutdown path.
#[cfg(unix)]
struct StartupShutdownWatch {
    /// Service readiness and drain state.
    lifecycle: LifecycleHandle,
    /// The runtime's original shutdown signal.
    original: Box<dyn ShutdownSignalWatch>,
    /// Wake workers and pending listener activations when an external signal wins.
    supervise_drain: bool,
}

#[cfg(unix)]
impl ShutdownSignalWatch for StartupShutdownWatch {
    fn recv<'watch, 'fut>(&'watch self) -> Pin<Box<dyn Future<Output = ShutdownSignal> + Send + 'fut>>
    where
        'watch: 'fut,
        Self: 'fut,
    {
        let original = self.original.recv();
        let lifecycle = self.lifecycle.clone();
        let supervise_drain = self.supervise_drain;
        Box::pin(async move {
            let failure = lifecycle.runtime_services_gate().startup_failed();
            let signal = tokio::select! {
                signal = original => signal,
                () = failure => ShutdownSignal::GracefulTerminate,
            };
            if supervise_drain {
                lifecycle.begin_drain();
            }
            signal
        })
    }
}

/// Gate a listener before Pingora binds or accepts its sockets.
struct GatedService<S> {
    /// The original listener service.
    inner: S,
    /// The process lifecycle, including required-service readiness.
    lifecycle: LifecycleHandle,
}

#[async_trait]
impl<S: pingora_core::services::ServiceWithDependents> pingora_core::services::ServiceWithDependents
    for GatedService<S>
{
    async fn start_service(
        &mut self,
        #[cfg(unix)] fds: Option<pingora_core::server::ListenFds>,
        mut shutdown: ShutdownWatch,
        listeners_per_fd: usize,
        ready_notifier: pingora_core::services::ServiceReadyNotifier,
    ) {
        let gate = self.lifecycle.runtime_services_gate();
        let started = tokio::select! {
            biased;
            () = service::wait_for_backend_shutdown(&mut shutdown) => false,
            ready = gate.wait_for_initialization() => ready,
        };
        if started
            && !matches!(
                self.lifecycle.phase(),
                super::LifecyclePhase::Draining | super::LifecyclePhase::Stopped
            )
        {
            self.inner
                .start_service(
                    #[cfg(unix)]
                    fds,
                    shutdown,
                    listeners_per_fd,
                    ready_notifier,
                )
                .await;
        } else {
            // Pingora wakes dependent services when the unused notifier is dropped.
            self.lifecycle.begin_drain();
        }
    }

    fn name(&self) -> &str {
        self.inner.name()
    }

    fn threads(&self) -> Option<usize> {
        self.inner.threads()
    }

    fn runtime_opts_override(
        &self,
        global: &pingora_core::server::RuntimeOpts,
    ) -> Option<pingora_core::server::RuntimeOpts> {
        self.inner.runtime_opts_override(global)
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        self.inner.listen_addresses()
    }

    fn is_listening(&self) -> bool {
        self.inner.is_listening()
    }
}

/// Pingora background service that starts the lifecycle monitor thread.
///
/// Pingora forks for daemon mode inside [`Server::run`] and discards threads
/// created before the fork, so starting the monitor from a service keeps it in
/// the daemon child.
struct LifecycleMonitor {
    /// Pingora's execution-phase stream, taken when the service starts.
    phases: Mutex<Option<tokio::sync::broadcast::Receiver<ExecutionPhase>>>,
    /// Process lifecycle the monitor thread publishes into.
    lifecycle: LifecycleHandle,
}

impl LifecycleMonitor {
    /// Build the service around Pingora's phase stream.
    fn new(phases: tokio::sync::broadcast::Receiver<ExecutionPhase>, lifecycle: LifecycleHandle) -> Self {
        Self {
            phases: Mutex::new(Some(phases)),
            lifecycle,
        }
    }
}

#[async_trait]
impl BackgroundService for LifecycleMonitor {
    /// Start the monitor thread in the process Pingora runs services in.
    async fn start(&self, shutdown: ShutdownWatch) {
        if *shutdown.borrow() {
            self.lifecycle.begin_drain();
        }

        let Some(phases) = self.phases.lock().unwrap_or_else(PoisonError::into_inner).take() else {
            return;
        };
        drop(monitor_lifecycle(phases, self.lifecycle.clone()));
    }
}

/// Mirror Pingora's execution phases into the process lifecycle.
fn monitor_lifecycle(
    mut phases: tokio::sync::broadcast::Receiver<ExecutionPhase>,
    lifecycle: LifecycleHandle,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while let Ok(phase) = phases.blocking_recv() {
            if matches!(phase, ExecutionPhase::Running) {
                _ = lifecycle.mark_serving();
            } else if matches!(
                phase,
                ExecutionPhase::GracefulTerminate | ExecutionPhase::ShutdownStarted
            ) {
                lifecycle.begin_drain();
            } else if matches!(phase, ExecutionPhase::Terminated) {
                lifecycle.mark_stopped();
                return;
            }
        }
        lifecycle.mark_stopped();
    })
}

/// Installs a process-wide SIGHUP ignore before any service starts.
///
/// The handler lives on its own thread and runtime so it is in place before
/// Pingora can fork for daemon mode; the OS disposition is inherited by the
/// child, and the thread drains signals in the foreground process.
#[expect(
    clippy::too_many_lines,
    reason = "one function installs the handler and keeps its runtime alive for the process lifetime"
)]
fn ensure_sighup_ignored() {
    #[cfg(unix)]
    {
        use std::sync::OnceLock;

        static INSTALLED: OnceLock<()> = OnceLock::new();
        INSTALLED.get_or_init(|| {
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            let spawned = std::thread::Builder::new()
                .name("sighup-ignore".to_owned())
                .spawn(move || {
                    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                        Ok(runtime) => runtime,
                        Err(error) => {
                            tracing::warn!(%error, "failed to start the SIGHUP handler runtime");
                            let _started = ready_tx.send(false);
                            return;
                        },
                    };
                    runtime.block_on(async move {
                        let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                            Ok(signal) => signal,
                            Err(error) => {
                                tracing::warn!(%error, "failed to install the SIGHUP handler");
                                let _started = ready_tx.send(false);
                                return;
                            },
                        };
                        let _started = ready_tx.send(true);
                        while hangup.recv().await.is_some() {}
                    });
                });
            if let Err(error) = spawned {
                tracing::warn!(%error, "failed to spawn the SIGHUP handler thread");
                return;
            }
            if !ready_rx.recv().unwrap_or(false) {
                tracing::warn!("SIGHUP handler did not install; a hangup may stop the proxy");
            }
        });
    }
}

impl ServerRuntime for PingoraServerRuntime {
    /// Build the runtime from `config`; the same as [`PingoraServerRuntime::new`].
    fn from_config(config: &Config) -> Self {
        Self::new(config)
    }

    /// Returns once a graceful shutdown (or an upgrade hand-off to a new
    /// process) completes; daemon and upgrade handling are unchanged from
    /// [`run`], which exits the process at that point instead.
    ///
    /// [`run`]: PingoraServerRuntime::run
    fn run_until_shutdown(self) {
        let args = self.delayed_run_args();
        self.run_with_args(args);
    }

    /// Stop as soon as `shutdown` resolves, by requesting a fast shutdown.
    fn run_with_shutdown(self, shutdown: ShutdownFuture) {
        self.run_with_args(RunArgs {
            shutdown_signal: Box::new(FutureShutdown::new(shutdown)),
        });
    }

    /// Return the lifecycle handle shared with registered protocol services.
    fn lifecycle(&self) -> LifecycleHandle {
        self.lifecycle.clone()
    }
}

/// Pingora signal watcher that fails readiness before delayed graceful stop.
#[cfg(unix)]
struct DelayedShutdownWatch {
    /// Delay before returning the graceful termination signal.
    delay: Duration,

    /// Lifecycle shared with readiness handlers.
    lifecycle: LifecycleHandle,
}

#[cfg(unix)]
impl ShutdownSignalWatch for DelayedShutdownWatch {
    /// Wait for the next shutdown signal.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "ShutdownSignal is non_exhaustive; unknown signals pass through unchanged"
    )]
    fn recv<'watch, 'fut>(&'watch self) -> Pin<Box<dyn Future<Output = ShutdownSignal> + Send + 'fut>>
    where
        'watch: 'fut,
        Self: 'fut,
    {
        let delay = self.delay;
        let lifecycle = self.lifecycle.clone();
        Box::pin(async move {
            match UnixShutdownSignalWatch.recv().await {
                ShutdownSignal::GracefulTerminate => {
                    _ = lifecycle.begin_drain();
                    wait_for_pingora_drain_delay(delay).await
                },
                signal => signal,
            }
        })
    }
}

/// Wait for the handoff delay while retaining Pingora's fast-stop signals.
#[cfg(unix)]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "the pre-drain delay is capped by the shutdown grace period"
)]
async fn wait_for_pingora_drain_delay(delay: Duration) -> ShutdownSignal {
    let deadline = tokio::time::Instant::now() + delay;
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => return ShutdownSignal::GracefulTerminate,
            signal = UnixShutdownSignalWatch.recv() => match signal {
                ShutdownSignal::FastShutdown => return ShutdownSignal::FastShutdown,
                ShutdownSignal::GracefulUpgrade => return ShutdownSignal::GracefulUpgrade,
                ShutdownSignal::GracefulTerminate => tracing::warn!("repeated SIGTERM received during shutdown drain delay; continuing"),
            },
        }
    }
}

// -----------------------------------------------------------------------------
// Server Factory
// -----------------------------------------------------------------------------

/// Build a raw Pingora server with the given request drain window.
///
/// Use [`PingoraServerRuntime`] to end the wait when its listeners are idle.
///
/// ```no_run
/// use praxis_core::server::RuntimeOptions;
///
/// let server = praxis_core::server::build_http_server(30, &RuntimeOptions::default());
/// // praxis_protocol::http::pingora::handler::load_http_handler(&mut server, &listener, pipeline);
/// // server.run_forever();
/// ```
pub fn build_http_server(shutdown_timeout_secs: u64, runtime: &RuntimeOptions) -> Server {
    let threads = resolve_thread_count(runtime.threads);
    let conf = build_server_conf(shutdown_timeout_secs, threads, runtime);

    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    info!(
        shutdown_timeout_secs, threads,
        work_stealing = runtime.work_stealing,
        upstream_ca_file = ?runtime.upstream_ca_file,
        upstream_keepalive_pool_size = ?runtime.upstream_keepalive_pool_size,
        "server configured"
    );

    server
}

// -----------------------------------------------------------------------------
// FutureShutdown
// -----------------------------------------------------------------------------

/// Adapts a shutdown future to Pingora's signal watch.
///
/// Pingora polls the watch once; the future is handed over on that call and
/// a fast shutdown is requested when it resolves, which is what a harness
/// stopping the server wants.
struct FutureShutdown {
    /// The future to wait on, taken by the first `recv` call.
    shutdown: Mutex<Option<ShutdownFuture>>,
}

impl FutureShutdown {
    /// Wrap `shutdown` for Pingora.
    fn new(shutdown: ShutdownFuture) -> Self {
        Self {
            shutdown: Mutex::new(Some(shutdown)),
        }
    }
}

impl ShutdownSignalWatch for FutureShutdown {
    /// Hand the shutdown future to Pingora and request a fast shutdown when it
    /// resolves.
    fn recv<'watch, 'fut>(&'watch self) -> Pin<Box<dyn Future<Output = ShutdownSignal> + Send + 'fut>>
    where
        'watch: 'fut,
        Self: 'fut,
    {
        let pending = self.shutdown.lock().unwrap_or_else(PoisonError::into_inner).take();
        Box::pin(async move {
            if let Some(shutdown) = pending {
                shutdown.await;
            }
            ShutdownSignal::FastShutdown
        })
    }
}

// -----------------------------------------------------------------------------
// Server Configuration
// -----------------------------------------------------------------------------

/// Wait for an idle interval after Pingora stops accepting connections.
#[expect(
    clippy::disallowed_methods,
    reason = "Pingora runs the idle callback on a dedicated synchronous thread"
)]
fn wait_for_idle(lifecycle: &LifecycleHandle, budget: Duration) -> bool {
    let drain = lifecycle.drain_signal();
    let tcp = lifecycle.tcp_drain_signal();
    let started = Instant::now();
    let forwarding = budget.saturating_sub(Duration::from_secs(TCP_CLEANUP_SECS));
    let mut idle = drain.is_closed() && tcp.is_closed();
    loop {
        let remaining = forwarding.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            drain.send_replace(true);
            tcp.send_replace(true);
            // Pingora stops the runtime at the hard deadline even if this
            // callback is still running. Leave one poll for the callback to return.
            while !tcp.is_closed() && budget.saturating_sub(started.elapsed()) > IDLE_CHECK_INTERVAL {
                std::thread::sleep(IDLE_CHECK_INTERVAL);
            }
            return false;
        }

        std::thread::sleep(remaining.min(IDLE_CHECK_INTERVAL));
        let now_idle = drain.is_closed() && tcp.is_closed();
        if idle && now_idle {
            return true;
        }
        idle = now_idle;
    }
}

/// Keep the full drain window before runtime shutdown cancels async tasks.
fn build_server_conf(shutdown_timeout_secs: u64, threads: usize, runtime: &RuntimeOptions) -> ServerConf {
    let mut conf = ServerConf {
        grace_period_seconds: Some(shutdown_timeout_secs.saturating_add(TCP_CLEANUP_SECS)),
        graceful_shutdown_timeout_seconds: Some(RUNTIME_SHUTDOWN_SECS),
        // Every dial is one turn of Pingora's proxy loop, so the loop is
        // sized for the address fallbacks within each allowed attempt. The
        // handler still starts at most `MAX_ATTEMPTS_PER_REQUEST` attempts.
        max_retries: usize::try_from(crate::connectivity::dial::MAX_UPSTREAM_ATTEMPTS).unwrap_or(usize::MAX),
        threads,
        work_stealing: runtime.work_stealing,
        ..ServerConf::default()
    };

    if let Some(pool_size) = runtime.upstream_keepalive_pool_size {
        conf.upstream_keepalive_pool_size = pool_size;
    }

    apply_upstream_ca(&mut conf, runtime);
    warn_unsupported_global_queue_interval(runtime);

    conf
}

/// Apply the upstream CA file to the server config, if configured.
fn apply_upstream_ca(conf: &mut ServerConf, runtime: &RuntimeOptions) {
    if let Some(ca_file) = &runtime.upstream_ca_file {
        info!(ca_file, "setting global upstream CA file (replaces system trust store)");
        conf.ca_file = Some(ca_file.clone());
    }
}

/// Warn if `global_queue_interval` is set, since it is a no-op.
///
/// Pingora owns the Tokio runtime and exposes no seam to apply
/// this interval, so a configured value is silently ineffective.
/// The default is unset, so a stock config never triggers this.
fn warn_unsupported_global_queue_interval(runtime: &RuntimeOptions) {
    if let Some(interval) = runtime.global_queue_interval {
        tracing::warn!(
            interval,
            "global_queue_interval is set but has no effect: the async runtime is \
             managed by Pingora, which does not expose this setting; the value is ignored"
        );
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "tests use expect/unwrap for brevity"
)]
mod tests {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        thread,
    };

    use super::*;
    use crate::server::LifecyclePhase;

    /// Window for the native scheduler to expose a premature readiness transition.
    const PENDING_ACTIVATION_WINDOW: Duration = Duration::from_millis(200); // 200 ms

    /// How long a test waits for the lifecycle to reach a phase.
    const PHASE_DEADLINE: Duration = Duration::from_secs(10); // 10 s

    #[test]
    fn full_drain_window_precedes_a_fixed_runtime_timeout() {
        for (timeout, grace) in [(1, 2), (5, 6), (30, 31), (3_600, 3_601)] {
            let conf = build_server_conf(timeout, 1, &RuntimeOptions::default());
            assert_eq!(conf.grace_period_seconds, Some(grace), "drain plus TCP cleanup");
            assert_eq!(conf.graceful_shutdown_timeout_seconds, Some(4), "bounded blocking work");
        }
    }

    #[test]
    fn readiness_handoff_is_separate_from_the_drain_window() -> Result<(), crate::ProxyError> {
        let mut config = Config::from_yaml(crate::config::DEFAULT_CONFIG)?;
        config.shutdown_drain_delay_secs = 10;

        let runtime = PingoraServerRuntime::new(&config);
        assert_eq!(runtime.shutdown_drain_delay, Duration::from_secs(10), "readiness delay");
        assert_eq!(
            runtime.server.configuration.grace_period_seconds,
            Some(31),
            "default drain plus the disconnect allowance"
        );
        assert_eq!(
            runtime.server.configuration.graceful_shutdown_timeout_seconds,
            Some(4),
            "runtime timeout is independent of the readiness delay"
        );
        Ok(())
    }

    #[test]
    fn drain_tracks_work_per_runtime_until_the_last_receiver_drops() {
        let lifecycle = LifecycleHandle::new();
        let first = lifecycle.track_work();
        let second = lifecycle.clone().track_work();
        lifecycle.begin_drain();

        assert!(
            wait_for_idle(&LifecycleHandle::new(), PHASE_DEADLINE),
            "independent runtime"
        );
        drop(first);
        assert!(!lifecycle.drain_signal().is_closed(), "another operation is active");
        drop(second);
        assert!(wait_for_idle(&lifecycle, PHASE_DEADLINE), "all work completed");
    }

    #[test]
    fn idle_drain_skips_the_disconnect_allowance() {
        let lifecycle = LifecycleHandle::new();
        let started = Instant::now();
        assert!(wait_for_idle(&lifecycle, Duration::from_secs(2)));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn tcp_disconnects_get_time_after_forwarding_stops() {
        let lifecycle = LifecycleHandle::new();
        let mut session = lifecycle.track_tcp_session();
        let stopping = tokio::task::spawn_blocking(move || wait_for_idle(&lifecycle, Duration::from_secs(1)));
        session.changed().await.unwrap();
        assert!(*session.borrow());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!stopping.is_finished(), "the disconnect hook is still active");
        drop(session);
        assert!(!stopping.await.unwrap(), "the forwarding deadline expired");
    }

    #[test]
    fn exhausted_drain_budget_signals_remaining_work() {
        let lifecycle = LifecycleHandle::new();
        let session = lifecycle.track_work();
        assert!(!wait_for_idle(&lifecycle, Duration::ZERO), "no budget remains");
        assert!(*session.borrow(), "a session outliving the drain should stop");
    }

    #[test]
    fn build_http_server_with_explicit_threads() {
        let runtime = RuntimeOptions {
            threads: 4,
            work_stealing: false,
            ..RuntimeOptions::default()
        };

        let server = build_http_server(10, &runtime);
        assert_eq!(
            server.configuration.threads, 4,
            "thread count should match configured value"
        );
        assert!(!server.configuration.work_stealing, "work stealing should be disabled");
    }

    #[test]
    fn stock_config_does_not_warn_about_global_queue_interval() {
        let opts = RuntimeOptions::from(&crate::config::RuntimeConfig::default());

        let (_conf, logs) = capture_warnings(|| build_server_conf(30, 1, &opts));

        assert!(
            !logs.contains("global_queue_interval"),
            "a stock config must not warn about the no-op global_queue_interval knob: {logs}"
        );
    }

    #[test]
    fn explicit_global_queue_interval_warns_it_has_no_effect() {
        let opts = RuntimeOptions {
            global_queue_interval: Some(128),
            ..RuntimeOptions::default()
        };

        let (_conf, logs) = capture_warnings(|| build_server_conf(30, 1, &opts));

        assert!(
            logs.contains("global_queue_interval") && logs.contains("no effect"),
            "explicitly setting global_queue_interval should warn it is ignored: {logs}"
        );
    }

    #[test]
    /// Pingora's run loop returns after a shutdown signal.
    fn run_with_args_returns_after_shutdown() {
        let config = Config::from_yaml(crate::config::DEFAULT_CONFIG).unwrap();
        let runtime = PingoraServerRuntime::new(&config);
        runtime.run_with_args(RunArgs {
            shutdown_signal: Box::new(ImmediateShutdown),
        });
    }

    /// Required worker can fail before readiness or signal and serve until drain.
    struct TestWorker(bool);

    impl crate::server::RuntimeService for TestWorker {
        fn run(self: Arc<Self>, context: crate::server::RuntimeServiceContext) -> crate::server::RuntimeServiceFuture {
            Box::pin(async move {
                if self.0 {
                    let (mut shutdown, ready) = context.into_parts();
                    ready.notify_ready();
                    shutdown.requested().await;
                }
            })
        }
    }

    #[tokio::test]
    async fn embedding_supervision_holds_the_drain_until_workers_finish() {
        let lifecycle = LifecycleHandle::new();
        service::prepare(&lifecycle);
        let services = EmbeddingServices {
            lifecycle: lifecycle.clone(),
            contributions: Mutex::new(vec![(Arc::from("worker"), Arc::new(TestWorker(true)))]),
        };
        let (shutdown, receiver) = tokio::sync::watch::channel(false);
        let stop = async {
            assert!(lifecycle.runtime_services_gate().wait_for_initialization().await);
            assert!(!lifecycle.drain_signal().is_closed());
            shutdown.send(true).unwrap();
        };
        tokio::join!(services.start(receiver), stop);
        assert!(lifecycle.drain_signal().is_closed());
    }

    /// Serves as the proxy listener and records whether Pingora started it.
    struct ListenerProbe(tokio::sync::mpsc::UnboundedSender<()>);

    #[async_trait]
    impl BackgroundService for ListenerProbe {
        async fn start(&self, mut shutdown: ShutdownWatch) {
            self.0.send(()).expect("listener probe receiver");
            service::wait_for_backend_shutdown(&mut shutdown).await;
        }
    }

    #[test]
    fn pingora_readiness_waits_for_every_required_listener() {
        let config = Config::from_yaml(crate::config::DEFAULT_CONFIG).unwrap();
        for reverse in [false, true] {
            let mut runtime = PingoraServerRuntime::new(&config);
            let mut phases = runtime.lifecycle().subscribe();
            let dns = register_activation_probe(&mut runtime, "dns");
            let telemetry = register_activation_probe(&mut runtime, "telemetry");
            let (mut first, mut last) = if reverse { (telemetry, dns) } else { (dns, telemetry) };

            runtime.run_with_shutdown(Box::pin(async move {
                tokio::time::timeout(PHASE_DEADLINE, async {
                    let first = first.recv().await.expect("first listener must start");
                    let last = last.recv().await.expect("last listener must start");
                    first.notify_ready();

                    assert!(
                        tokio::time::timeout(PENDING_ACTIVATION_WINDOW, phases.changed())
                            .await
                            .is_err(),
                        "a single activation changed process readiness to {:?}",
                        *phases.borrow()
                    );

                    last.notify_ready();
                    let serving = phases.wait_for(|phase| *phase == LifecyclePhase::Serving);
                    drop(serving.await.unwrap());
                })
                .await
                .expect("all activated listeners must publish readiness");
            }));
        }
    }

    #[tokio::test]
    async fn failed_embedding_gate_starts_drain_before_listener_notifies_its_dependents() {
        use pingora_core::services::{ServiceReadyNotifier, ServiceWithDependents as _};

        let lifecycle = failed_embedding_lifecycle().await;
        assert_eq!(lifecycle.phase(), LifecyclePhase::Initializing);

        let (started, mut events) = tokio::sync::mpsc::unbounded_channel();
        let mut gated = GatedService {
            inner: background_service("listener", ListenerProbe(started)),
            lifecycle: lifecycle.clone(),
        };
        let (_stop, shutdown) = tokio::sync::watch::channel(false);
        let (notifier, native_ready) = tokio::sync::watch::channel(false);
        let activation = gated.start_service(
            #[cfg(unix)]
            None,
            shutdown,
            1,
            ServiceReadyNotifier::new(notifier),
        );
        tokio::time::timeout(PHASE_DEADLINE, activation).await.unwrap();

        assert!(
            *native_ready.borrow(),
            "Pingora must have released the dependent monitor"
        );
        assert!(matches!(
            events.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(
            lifecycle.mark_serving(),
            Err(crate::server::LifecycleError::ShutdownStarted)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_wakes_subscribers_before_required_listener_activation() {
        let lifecycle = LifecycleHandle::new();
        let mut phases = lifecycle.subscribe();
        let shutdown = StartupShutdownWatch {
            lifecycle: lifecycle.clone(),
            original: Box::new(ImmediateShutdown),
            supervise_drain: true,
        };

        assert!(matches!(shutdown.recv().await, ShutdownSignal::FastShutdown));
        assert!(phases.has_changed().unwrap());
        assert_eq!(*phases.borrow_and_update(), LifecyclePhase::Draining);
        assert_eq!(
            lifecycle.mark_serving(),
            Err(crate::server::LifecycleError::ShutdownStarted)
        );
    }

    /// Exercise the actual Pingora runtime with both readiness outcomes.
    #[test]
    fn required_services_gate_pingora_listeners() {
        for ready in [true, false] {
            let config = Config::from_yaml(crate::config::DEFAULT_CONFIG).unwrap();
            let mut runtime = PingoraServerRuntime::new(&config);
            let lifecycle = runtime.lifecycle();
            runtime.add_runtime_services(vec![(Arc::from("test worker"), Arc::new(TestWorker(ready)))]);
            let (started, mut listener) = tokio::sync::mpsc::unbounded_channel();
            runtime.add_proxy_service(background_service("listener probe", ListenerProbe(started)));
            let observed = Arc::new(AtomicBool::new(false));
            let probe = Arc::clone(&observed);
            runtime.run_with_shutdown(Box::pin(async move {
                if tokio::time::timeout(PHASE_DEADLINE, listener.recv())
                    .await
                    .is_ok_and(|event| event.is_some())
                {
                    probe.store(true, Ordering::SeqCst);
                }
            }));
            assert_eq!(
                observed.load(Ordering::SeqCst),
                ready,
                "worker readiness controls listener startup"
            );
            assert_eq!(lifecycle.phase(), LifecyclePhase::Stopped);
        }
    }

    #[test]
    /// The harness shutdown future stops Pingora.
    fn run_with_shutdown_returns_once_the_future_resolves() {
        let config = Config::from_yaml(crate::config::DEFAULT_CONFIG).unwrap();
        let runtime = PingoraServerRuntime::from_config(&config);

        runtime.run_with_shutdown(Box::pin(std::future::ready(())));
    }

    #[test]
    /// The lifecycle becomes serving while Pingora runs.
    fn run_with_args_marks_serving_while_pingora_runs() {
        let config = Config::from_yaml(crate::config::DEFAULT_CONFIG).unwrap();
        let runtime = PingoraServerRuntime::new(&config);
        let lifecycle = runtime.lifecycle();
        let observed_serving = Arc::new(AtomicBool::new(false));

        runtime.run_with_args(RunArgs {
            shutdown_signal: Box::new(WaitForServing {
                lifecycle: lifecycle.subscribe(),
                observed_serving: Arc::clone(&observed_serving),
            }),
        });

        assert!(
            observed_serving.load(Ordering::SeqCst),
            "the lifecycle must report serving while Pingora is running"
        );
        assert_eq!(
            lifecycle.phase(),
            LifecyclePhase::Stopped,
            "the lifecycle must report stopped after Pingora returns"
        );
    }


    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one test covers every phase the monitor recognises"
    )]
    /// The monitor publishes each Pingora execution phase.
    fn lifecycle_monitor_publishes_each_phase() {
        let lifecycle = LifecycleHandle::new();
        let (sender, receiver) = tokio::sync::broadcast::channel(8);
        let monitor = monitor_lifecycle(receiver, lifecycle.clone());
        sender.send(ExecutionPhase::Running).unwrap();
        wait_for_phase(&lifecycle, LifecyclePhase::Serving);
        sender.send(ExecutionPhase::Terminated).unwrap();
        drop(sender);
        monitor.join().unwrap();
        assert_eq!(
            lifecycle.phase(),
            LifecyclePhase::Stopped,
            "terminated Pingora must stop the lifecycle"
        );

        for phase in [ExecutionPhase::GracefulTerminate, ExecutionPhase::ShutdownStarted] {
            let shutdown_lifecycle = LifecycleHandle::new();
            let (shutdown_sender, shutdown_receiver) = tokio::sync::broadcast::channel(8);
            let shutdown_monitor = monitor_lifecycle(shutdown_receiver, shutdown_lifecycle.clone());
            shutdown_sender.send(phase).unwrap();
            wait_for_phase(&shutdown_lifecycle, LifecyclePhase::Draining);
            shutdown_sender.send(ExecutionPhase::Terminated).unwrap();
            drop(shutdown_sender);
            shutdown_monitor.join().unwrap();
            assert_eq!(
                shutdown_lifecycle.phase(),
                LifecyclePhase::Stopped,
                "Pingora shutdown must stop the lifecycle"
            );
        }

        let closed_lifecycle = LifecycleHandle::new();
        let (closed_sender, closed_receiver) = tokio::sync::broadcast::channel(8);
        let closed_monitor = monitor_lifecycle(closed_receiver, closed_lifecycle.clone());
        drop(closed_sender);
        closed_monitor.join().unwrap();
        assert_eq!(
            closed_lifecycle.phase(),
            LifecyclePhase::Stopped,
            "a closed Pingora phase stream must stop the lifecycle"
        );
    }

    /// Wait for the monitor thread to publish `expected` without racing it.
    #[expect(
        clippy::disallowed_methods,
        reason = "the monitor runs on its own thread; poll it from this synchronous test"
    )]
    fn wait_for_phase(lifecycle: &LifecycleHandle, expected: LifecyclePhase) {
        let start = Instant::now();
        while lifecycle.phase() != expected && start.elapsed() < PHASE_DEADLINE {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            lifecycle.phase(),
            expected,
            "Pingora lifecycle monitor did not publish the expected phase"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Start an embedding service that abandons readiness before the gated listener is polled.
    async fn failed_embedding_lifecycle() -> LifecycleHandle {
        let lifecycle = LifecycleHandle::new();
        service::prepare(&lifecycle);
        service::supervise(
            vec![(Arc::from("worker"), Arc::new(TestWorker(false)))],
            lifecycle.clone(),
        )
        .await;
        lifecycle
    }

    /// Hand the native notifier to the test so it controls the activation point.
    struct ActivationProbe(tokio::sync::mpsc::UnboundedSender<pingora_core::services::ServiceReadyNotifier>);

    #[async_trait]
    impl BackgroundService for ActivationProbe {
        async fn start_with_ready_notifier(
            &self,
            mut shutdown: ShutdownWatch,
            ready_notifier: pingora_core::services::ServiceReadyNotifier,
        ) {
            self.0.send(ready_notifier).expect("activation probe receiver");
            service::wait_for_backend_shutdown(&mut shutdown).await;
        }
    }

    /// Register one required listener and give the test sole control of its native notifier.
    fn register_activation_probe(
        runtime: &mut PingoraServerRuntime,
        name: &str,
    ) -> tokio::sync::mpsc::UnboundedReceiver<pingora_core::services::ServiceReadyNotifier> {
        let (started, listener) = tokio::sync::mpsc::unbounded_channel();
        runtime.add_required_proxy_service(background_service(name, ActivationProbe(started)));
        listener
    }

    /// Shutdown watch that requests a fast shutdown as soon as it is polled.
    struct ImmediateShutdown;

    impl ShutdownSignalWatch for ImmediateShutdown {
        /// Wait for the next shutdown signal.
        fn recv<'watch, 'fut>(&'watch self) -> Pin<Box<dyn Future<Output = ShutdownSignal> + Send + 'fut>>
        where
            'watch: 'fut,
            Self: 'fut,
        {
            Box::pin(std::future::ready(ShutdownSignal::FastShutdown))
        }
    }

    /// Shutdown watch that waits for the serving phase, records the
    /// observation, then asks for a fast shutdown.
    struct WaitForServing {
        /// Lifecycle phases to observe.
        lifecycle: tokio::sync::watch::Receiver<LifecyclePhase>,

        /// Set when serving was observed before the deadline.
        observed_serving: Arc<AtomicBool>,
    }

    impl ShutdownSignalWatch for WaitForServing {
        /// Wait for the next shutdown signal.
        fn recv<'watch, 'fut>(&'watch self) -> Pin<Box<dyn Future<Output = ShutdownSignal> + Send + 'fut>>
        where
            'watch: 'fut,
            Self: 'fut,
        {
            let mut lifecycle = self.lifecycle.clone();
            let observed_serving = Arc::clone(&self.observed_serving);
            Box::pin(async move {
                let serving = tokio::time::timeout(PHASE_DEADLINE, async move {
                    while *lifecycle.borrow() != LifecyclePhase::Serving {
                        if lifecycle.changed().await.is_err() {
                            return false;
                        }
                    }
                    true
                })
                .await
                .unwrap_or(false);
                observed_serving.store(serving, Ordering::SeqCst);
                ShutdownSignal::FastShutdown
            })
        }
    }

    /// Run `func` under a thread-local subscriber that records everything
    /// logged at WARN or above, returning the value and captured output.
    fn capture_warnings<T, F: FnOnce() -> T>(func: F) -> (T, String) {
        #[derive(Clone)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for Buffer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("buffer lock").extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buffer = Buffer(Arc::new(Mutex::new(Vec::new())));
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let out = tracing::subscriber::with_default(subscriber, func);
        let bytes = buffer.0.lock().expect("buffer lock").clone();

        (out, String::from_utf8_lossy(&bytes).into_owned())
    }
}
