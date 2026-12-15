// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The hyper backend's server runtime.
//!
//! [`HyperRuntime`] owns the process's tokio runtime, the services the
//! protocol adapters and the admin glue register on it, and shutdown. It
//! keeps the [`ServerRuntime`] contract the same way the Pingora runtime
//! does, so the server bootstrap and the test harness drive it unchanged.

use std::{
    fmt, io,
    pin::{Pin, pin},
    sync::Arc,
    time::Duration,
};

use praxis_tls::CachedCaCerts;
use tokio::{
    runtime::{Builder, Runtime as TokioRuntime},
    signal::unix::{Signal, SignalKind, signal},
    sync::{oneshot, watch},
    task::{Id, JoinError, JoinSet},
};
use tracing::{error, info, warn};

use super::{
    LifecycleHandle, RuntimeOptions, RuntimeServiceRegistration, ServerRuntime, ShutdownFuture, resolve_thread_count,
    service,
};
use crate::config::Config;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Idle upstream connections the egress pool keeps when
/// `runtime.upstream_keepalive_pool_size` is `null`: Pingora's built-in default.
const DEFAULT_KEEPALIVE_POOL_SIZE: usize = 128; // idle connections

/// How long a fast shutdown (`SIGINT`, or a harness stop) waits for services.
const FAST_SHUTDOWN_BOUND: Duration = Duration::from_secs(1); // 1 s

/// How long dropping the tokio runtime waits for blocking work to stop.
const RUNTIME_DROP_TIMEOUT: Duration = Duration::from_secs(1); // 1 s

/// How long an aborted service gets to finish before shutdown proceeds.
const ABORT_JOIN_BOUND: Duration = Duration::from_secs(1); // 1 s

/// Name of every tokio worker thread.
const WORKER_THREAD_NAME: &str = "praxis-worker";

// -----------------------------------------------------------------------------
// ShutdownWatch
// -----------------------------------------------------------------------------

/// A service's view of shutdown: flips to `true` once, when the runtime
/// starts shutting down.
///
/// On the flip a service stops taking new work and finishes what it has in
/// flight; [`HyperRuntime`] bounds how long that may take. It is the same
/// type Pingora hands its services.
pub type ShutdownWatch = watch::Receiver<bool>;

// -----------------------------------------------------------------------------
// Readiness
// -----------------------------------------------------------------------------

/// A required service's handle for reporting that it can accept work.
///
/// Call [`ready`](Self::ready) after every socket is listening. Dropping it
/// without calling `ready` leaves the service unready, so startup fails.
pub struct Readiness(oneshot::Sender<()>);

impl Readiness {
    /// Report that every socket the service owns is listening.
    pub fn ready(self) {
        _ = self.0.send(());
    }
}

// -----------------------------------------------------------------------------
// HyperRuntime
// -----------------------------------------------------------------------------

/// The hyper backend's runtime: a tokio runtime, its services and shutdown.
///
/// Building it from a [`Config`] binds nothing and starts no threads.
/// Protocol adapters bind their listeners when they register and move the
/// bound sockets into [`add_service`]; one of the [`ServerRuntime`] `run_*`
/// methods then builds the tokio runtime, starts every service and blocks
/// until the server has stopped.
///
/// ```
/// use praxis_core::{
///     config::{Config, DEFAULT_CONFIG},
///     server::{HyperRuntime, ServerRuntime as _},
/// };
///
/// let config = Config::from_yaml(DEFAULT_CONFIG).unwrap();
/// let mut runtime = HyperRuntime::new(&config);
/// runtime.add_service("example", |mut shutdown| async move {
///     _ = shutdown.changed().await;
/// });
/// runtime.run_with_shutdown(Box::pin(std::future::ready(())));
/// ```
///
/// [`add_service`]: Self::add_service
pub struct HyperRuntime {
    /// Runtime tuning from the `runtime` section of the configuration.
    options: RuntimeOptions,

    /// Services to start, in registration order.
    services: Vec<Service>,

    /// How long a graceful shutdown waits for services to finish.
    shutdown_timeout: Duration,

    /// How long readiness-first handoff waits before stopping listeners.
    shutdown_drain_delay: Duration,

    /// Worker threads the tokio runtime runs.
    threads: usize,

    /// Trust anchors loaded from `runtime.upstream_ca_file`.
    trust_anchors: Option<Arc<CachedCaCerts>>,

    /// Shared lifecycle state for management services and handlers.
    lifecycle: LifecycleHandle,
    /// Embedding services installed once when the runtime starts.
    embedding_services: Vec<RuntimeServiceRegistration>,
}

impl fmt::Debug for HyperRuntime {
    /// Format the runtime's tuning and registered services.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HyperRuntime")
            .field("services", &self.services)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("threads", &self.threads)
            .finish_non_exhaustive()
    }
}

impl HyperRuntime {
    /// Build the runtime from the loaded configuration, the same as
    /// [`ServerRuntime::from_config`].
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use praxis_core::{
    ///     config::{Config, DEFAULT_CONFIG},
    ///     server::HyperRuntime,
    /// };
    ///
    /// let config = Config::from_yaml(DEFAULT_CONFIG).unwrap();
    /// let runtime = HyperRuntime::new(&config);
    /// assert_eq!(runtime.shutdown_timeout(), Duration::from_secs(30));
    /// assert!(runtime.trust_anchors().is_none());
    /// ```
    #[must_use]
    pub fn new(config: &Config) -> Self {
        let options = RuntimeOptions::from(&config.runtime);
        let threads = resolve_thread_count(options.threads);
        let trust_anchors = load_trust_anchors(options.upstream_ca_file.as_deref());
        log_configured(config.shutdown_timeout_secs, threads, &options);

        Self {
            options,
            services: Vec::new(),
            shutdown_timeout: Duration::from_secs(config.shutdown_timeout_secs),
            shutdown_drain_delay: Duration::from_secs(config.shutdown_drain_delay_secs),
            threads,
            trust_anchors,
            lifecycle: LifecycleHandle::new(),
            embedding_services: Vec::new(),
        }
    }

    /// Register a named service.
    ///
    /// `service` is called once, inside the tokio runtime, when the runtime
    /// starts; the future it returns is spawned and runs until it completes
    /// or the runtime shuts down. Services start in registration order and
    /// run concurrently. They stop accepting work when the [`ShutdownWatch`]
    /// flips and finish in-flight work themselves; the runtime waits for them
    /// up to the shutdown bound, then aborts whatever is left. A service that
    /// panics is logged with its name and the others keep running.
    pub fn add_service<F, Fut>(&mut self, name: &str, service: F)
    where
        F: FnOnce(ShutdownWatch) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.services.push(Service {
            name: name.to_owned(),
            required: false,
            start: Box::new(move |shutdown, ready| {
                let running = service(shutdown);
                Box::pin(async move {
                    _ = ready.send(());
                    running.await;
                })
            }),
        });
    }

    /// Register a listener that must run until shutdown.
    ///
    /// An early return or panic shuts down every service, then fails the
    /// runtime so another listener cannot mask the outage with healthy probes.
    pub fn add_required_service<F, Fut>(&mut self, name: &str, service: F)
    where
        F: FnOnce(ShutdownWatch, Readiness) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.services.push(Service {
            name: name.to_owned(),
            required: true,
            start: Box::new(move |shutdown, ready| Box::pin(service(shutdown, Readiness(ready)))),
        });
    }

    /// Install embedding services on the serving backend.
    pub fn add_runtime_services(&mut self, services: Vec<RuntimeServiceRegistration>) {
        if !services.is_empty() {
            service::prepare(&self.lifecycle);
            self.embedding_services.extend(services);
        }
    }

    /// Register a data-plane listener gated on required embedding services.
    pub fn add_proxy_service<F, Fut>(&mut self, name: &str, service: F)
    where
        F: FnOnce(ShutdownWatch, Readiness) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let lifecycle = self.lifecycle.clone();
        self.add_required_service(name, move |mut shutdown, ready| async move {
            tokio::select! {
                biased;
                () = service::wait_for_backend_shutdown(&mut shutdown) => {},
                initialized = lifecycle.runtime_services_gate().wait_for_initialization() => {
                    if initialized
                        && !matches!(lifecycle.phase(), super::LifecyclePhase::Draining | super::LifecyclePhase::Stopped)
                    {
                        service(shutdown, ready).await;
                    } else {
                        service::wait_for_backend_shutdown(&mut shutdown).await;
                    }
                },
            }
        });
    }

    /// Idle upstream connections the egress pool may keep
    /// (`runtime.upstream_keepalive_pool_size`, 128 like Pingora when `null`).
    ///
    /// ```
    /// use praxis_core::{config::Config, server::HyperRuntime};
    ///
    /// let config = Config::from_yaml(&format!(
    ///     "{}\nruntime:\n  upstream_keepalive_pool_size: 32\n",
    ///     praxis_core::config::DEFAULT_CONFIG
    /// ))
    /// .unwrap();
    /// assert_eq!(HyperRuntime::new(&config).keepalive_pool_size(), 32);
    /// ```
    #[must_use]
    pub fn keepalive_pool_size(&self) -> usize {
        self.options
            .upstream_keepalive_pool_size
            .unwrap_or(DEFAULT_KEEPALIVE_POOL_SIZE)
    }

    /// The runtime tuning the server was configured with.
    #[must_use]
    pub fn options(&self) -> &RuntimeOptions {
        &self.options
    }

    /// Serve every registered service until the future `make_stop` builds
    /// resolves, then shut them down within the bound its [`ShutdownMode`]
    /// allows. `make_stop` runs inside the runtime before any service
    /// starts, so a stop condition that installs signal handlers has them
    /// in place before a listener accepts its first connection.
    ///
    /// A tokio runtime that cannot be built is fatal after the error is
    /// logged, as it is on Pingora: returning would let the server report a
    /// clean shutdown with nothing ever served.
    ///
    /// # Panics
    ///
    /// Panics when the tokio runtime cannot be built or a required service exits early.
    #[expect(
        clippy::too_many_lines,
        reason = "startup supervision, serving, drain, and stop ordering stay together"
    )]
    fn run<Stop, MakeStop>(mut self, make_stop: MakeStop)
    where
        Stop: Future<Output = ShutdownMode> + Send,
        MakeStop: FnOnce() -> Stop + Send,
    {
        if !self.embedding_services.is_empty() {
            let services = std::mem::take(&mut self.embedding_services);
            let lifecycle = self.lifecycle.clone();
            self.add_service("embedding services", move |_| service::supervise(services, lifecycle));
        }
        let runtime = self.runtime_or_panic();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let graceful = self.shutdown_timeout.saturating_sub(self.shutdown_drain_delay);
        let lifecycle = self.lifecycle.clone();
        info!(
            services = self.services.len(),
            threads = self.threads,
            "starting services"
        );

        let (mode, aborted) = runtime.block_on(async move {
            /// Which event ended startup.
            enum Startup {
                /// Required services reported readiness, or one exited.
                Ready(bool),
                /// The stop future resolved before readiness.
                Stop(ShutdownMode),
            }

            let mut stop = Box::pin(make_stop());
            let mut services = ServiceSet::start(self.services, &shutdown_rx);
            let mut readiness = Box::pin(services.wait_for_required_ready());
            let startup = tokio::select! {
                ready = &mut readiness => Startup::Ready(ready),
                requested = &mut stop => Startup::Stop(requested),
                () = lifecycle.runtime_services_gate().startup_failed() => Startup::Stop(ShutdownMode::Graceful),
            };
            drop(readiness);
            let mode = match startup {
                Startup::Ready(true) => {
                    if let Err(error) = lifecycle.mark_serving() {
                        warn!(%error, "lifecycle shutdown began before hyper startup completed");
                    }
                    services.serve_until(stop).await
                },
                Startup::Ready(false) => {
                    error!("required service failed before becoming ready");
                    ShutdownMode::Failed
                },
                Startup::Stop(mode) => mode,
            };
            lifecycle.begin_drain();
            let result = services.stop(&shutdown_tx, mode.bound(graceful)).await;
            lifecycle.mark_stopped();
            (mode, result)
        });

        runtime.shutdown_timeout(RUNTIME_DROP_TIMEOUT);
        info!(aborted, "server stopped");
        assert_ne!(mode, ShutdownMode::Failed, "required service exited before shutdown");
    }

    /// Build the service runtime, failing the process when it cannot start.
    ///
    /// # Panics
    ///
    /// Panics when the tokio runtime cannot be built; returning would let the
    /// server report a clean shutdown with nothing ever served.
    #[expect(
        clippy::panic,
        reason = "a proxy without a runtime must not look like a clean shutdown"
    )]
    fn runtime_or_panic(&self) -> TokioRuntime {
        match build_tokio(self.threads, &self.options) {
            Ok(runtime) => runtime,
            Err(err) => {
                error!(error = %err, threads = self.threads, "failed to build the tokio runtime; nothing to serve");
                panic!("failed to build the tokio runtime: {err}");
            },
        }
    }

    /// How long a graceful shutdown may take (`shutdown_timeout_secs`).
    #[must_use]
    pub fn shutdown_timeout(&self) -> Duration {
        self.shutdown_timeout
    }

    /// Readiness-first delay before graceful connection shutdown.
    #[must_use]
    pub fn shutdown_drain_delay(&self) -> Duration {
        self.shutdown_drain_delay
    }

    /// Trust anchors from `runtime.upstream_ca_file`, for the egress
    /// connector's `PeerSpec::trust_anchors`; `None` when unset.
    ///
    /// The file is loaded once, when the runtime is built. A file that fails
    /// to load is logged as an error and becomes an empty set of anchors, so
    /// verified TLS upstreams are refused rather than trusted through the
    /// system store.
    #[must_use]
    pub fn trust_anchors(&self) -> Option<Arc<CachedCaCerts>> {
        self.trust_anchors.as_ref().map(Arc::clone)
    }
}

impl ServerRuntime for HyperRuntime {
    /// Build the runtime from `config`; the same as [`HyperRuntime::new`].
    fn from_config(config: &Config) -> Self {
        Self::new(config)
    }

    /// `SIGTERM` begins the readiness-first handoff and then stops gracefully,
    /// giving services up to `shutdown_timeout_secs`; `SIGHUP` is ignored and
    /// `SIGINT` stops fast, giving them a second.
    /// The handlers are installed before any listener accepts, so a signal
    /// that lands during startup is honoured.
    fn run_until_shutdown(self) {
        let delay = self.shutdown_drain_delay;
        let lifecycle = self.lifecycle.clone();
        self.run(move || signal_stop(SignalListeners::install(), delay, lifecycle));
    }

    /// Stops fast once `shutdown` resolves, giving services a second.
    fn run_with_shutdown(self, shutdown: ShutdownFuture) {
        self.run(move || future_stop(shutdown));
    }

    /// Return the lifecycle handle shared with registered protocol services.
    fn lifecycle(&self) -> LifecycleHandle {
        self.lifecycle.clone()
    }
}

// -----------------------------------------------------------------------------
// Service
// -----------------------------------------------------------------------------

/// A running service's future.
type ServiceFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Turns a service's shutdown watch into the future to spawn.
type ServiceStart = Box<dyn FnOnce(ShutdownWatch, oneshot::Sender<()>) -> ServiceFuture + Send>;

/// A registered service, waiting for the runtime to start it.
struct Service {
    /// Name the service appears under in logs.
    name: String,

    /// Whether an early exit must stop the server.
    required: bool,

    /// Called once, inside the runtime, to start the service.
    start: ServiceStart,
}

impl fmt::Debug for Service {
    /// Format the service's registered name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Service")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

// -----------------------------------------------------------------------------
// ServiceSet
// -----------------------------------------------------------------------------

/// The running service tasks, with each one's name for logging.
struct ServiceSet {
    /// Task ids and names of the services still running, in registration order.
    names: Vec<(Id, String)>,

    /// Tasks whose early exit must stop the server.
    required: Vec<Id>,

    /// Whether the shutdown watch has flipped.
    stopping: bool,

    /// The service tasks.
    tasks: JoinSet<()>,

    /// Readiness signals for required services.
    ready: Vec<oneshot::Receiver<()>>,
}

impl ServiceSet {
    /// Abort every service still running and return how many there were.
    async fn abort_remaining(&mut self) -> usize {
        while let Some(joined) = self.tasks.try_join_next_with_id() {
            self.record(&joined);
        }
        self.tasks.abort_all();

        let aborted = self.names.iter().map(|(_, name)| name.clone()).collect::<Vec<_>>();
        if tokio::time::timeout(ABORT_JOIN_BOUND, self.join_all()).await.is_err() {
            warn!("aborted services did not finish before the abort join bound");
        }
        if !aborted.is_empty() {
            warn!(aborted = aborted.len(), services = ?aborted, "aborted services that outlived the shutdown bound");
        }
        aborted.len()
    }

    /// Wait until every required service has started accepting work.
    async fn wait_for_required_ready(&mut self) -> bool {
        let mut ready = true;
        for signal in self.ready.drain(..) {
            if signal.await.is_err() {
                ready = false;
            }
        }
        ready
    }

    /// Wait for every service to finish.
    async fn join_all(&mut self) {
        while self.join_next().await.is_some() {}
    }

    /// Log the next completed service and report whether it was required.
    async fn join_next(&mut self) -> Option<bool> {
        let joined = self.tasks.join_next_with_id().await?;
        let id = joined.as_ref().map_or_else(JoinError::id, |(id, ())| *id);
        let required = self.required.contains(&id);
        self.required.retain(|task| *task != id);
        self.record(&joined);
        Some(required)
    }

    /// Log how a service task ended and forget its name.
    fn record(&mut self, joined: &Result<(Id, ()), JoinError>) {
        match joined {
            Ok((id, ())) => {
                let name = self.take_name(*id);
                if self.stopping {
                    info!(service = name.as_str(), "service stopped");
                } else {
                    warn!(service = name.as_str(), "service exited before shutdown");
                }
            },
            Err(err) => {
                let name = self.take_name(err.id());
                error!(service = name.as_str(), error = %err, "service failed");
            },
        }
    }

    /// Serve until shutdown or a required service exits early.
    async fn serve_until<Stop>(&mut self, stop: Stop) -> ShutdownMode
    where
        Stop: Future<Output = ShutdownMode> + Send,
    {
        let mut stop = pin!(stop);
        loop {
            tokio::select! {
                biased;
                mode = &mut stop => return mode,
                Some(required) = self.join_next() => if required {
                    error!("required service exited; stopping the server");
                    return ShutdownMode::Failed;
                },
            }
        }
    }

    /// Start `services` in registration order, each with its own `shutdown`
    /// watch. Must be called inside the runtime.
    fn start(services: Vec<Service>, shutdown: &ShutdownWatch) -> Self {
        let mut set = Self {
            names: Vec::with_capacity(services.len()),
            required: Vec::new(),
            stopping: false,
            tasks: JoinSet::new(),
            ready: Vec::new(),
        };

        for service in services {
            info!(service = service.name.as_str(), "starting service");
            let (ready_tx, ready_rx) = oneshot::channel();
            let task = set.tasks.spawn((service.start)(shutdown.clone(), ready_tx));
            if service.required {
                set.required.push(task.id());
                set.ready.push(ready_rx);
            }
            set.names.push((task.id(), service.name));
        }

        set
    }

    /// Flip the shutdown watch, wait up to `bound` for every service to
    /// finish, then abort the rest. Returns how many were aborted.
    async fn stop(&mut self, shutdown: &watch::Sender<bool>, bound: Duration) -> usize {
        self.stopping = true;
        shutdown.send_modify(|stopping| *stopping = true);
        info!(services = self.names.len(), shutdown_bound = ?bound, "stopping services");

        if tokio::time::timeout(bound, self.join_all()).await.is_ok() {
            return 0;
        }
        self.abort_remaining().await
    }

    /// Remove and return the name of the service running as task `id`.
    fn take_name(&mut self, id: Id) -> String {
        self.names
            .iter()
            .position(|(task, _)| *task == id)
            .map_or_else(String::new, |idx| self.names.remove(idx).1)
    }
}

// -----------------------------------------------------------------------------
// Shutdown Modes
// -----------------------------------------------------------------------------

/// How the runtime stops, which decides how long services get to finish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShutdownMode {
    /// A required service exited before shutdown; fail after stopping its peers.
    Failed,

    /// Services get [`FAST_SHUTDOWN_BOUND`].
    Fast,

    /// Services get up to `shutdown_timeout_secs`.
    Graceful,
}

impl ShutdownMode {
    /// The mode's name, for logs.
    fn name(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Fast => "fast",
            Self::Graceful => "graceful",
        }
    }

    /// How long services may take to finish, given the graceful timeout.
    fn bound(self, graceful: Duration) -> Duration {
        match self {
            Self::Fast | Self::Failed => FAST_SHUTDOWN_BOUND,
            Self::Graceful => graceful,
        }
    }
}

/// A process signal that stops the runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopSignal {
    /// `SIGHUP`.
    Hangup,

    /// `SIGINT`.
    Interrupt,

    /// `SIGTERM`.
    Terminate,
}

impl StopSignal {
    /// The signal's conventional name, for logs.
    fn name(self) -> &'static str {
        match self {
            Self::Hangup => "SIGHUP",
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
        }
    }

    /// The tokio kind to listen for.
    fn kind(self) -> SignalKind {
        match self {
            Self::Hangup => SignalKind::hangup(),
            Self::Interrupt => SignalKind::interrupt(),
            Self::Terminate => SignalKind::terminate(),
        }
    }
}

// -----------------------------------------------------------------------------
// SignalListeners
// -----------------------------------------------------------------------------

/// The listeners for the three stop signals, installed at once.
struct SignalListeners {
    /// `SIGHUP`, when its handler could be installed.
    hangup: Option<Signal>,

    /// `SIGINT`, when its handler could be installed.
    interrupt: Option<Signal>,

    /// `SIGTERM`, when its handler could be installed.
    terminate: Option<Signal>,
}

impl SignalListeners {
    /// Install the handlers now, inside the runtime, so a signal delivered
    /// from this point on is queued for [`wait`] rather than taking its
    /// default action.
    ///
    /// [`wait`]: Self::wait
    fn install() -> Self {
        Self {
            hangup: listen(StopSignal::Hangup),
            interrupt: listen(StopSignal::Interrupt),
            terminate: listen(StopSignal::Terminate),
        }
    }

    /// Wait for `SIGHUP`, `SIGINT` or `SIGTERM`, whichever arrives first.
    async fn wait(&mut self) -> StopSignal {
        tokio::select! {
            () = next_signal(self.hangup.as_mut()) => StopSignal::Hangup,
            () = next_signal(self.interrupt.as_mut()) => StopSignal::Interrupt,
            () = next_signal(self.terminate.as_mut()) => StopSignal::Terminate,
        }
    }
}

// -----------------------------------------------------------------------------
// Private Utilities
// -----------------------------------------------------------------------------

/// Load `ca_file` (`runtime.upstream_ca_file`). A file that fails to load
/// is logged and becomes an empty set of anchors, so every verified TLS
/// upstream is refused rather than quietly trusted through the system store
/// the operator meant to replace.
fn load_trust_anchors(ca_file: Option<&str>) -> Option<Arc<CachedCaCerts>> {
    let ca_file = ca_file?;
    info!(ca_file, "setting global upstream CA file (replaces system trust store)");

    match CachedCaCerts::from_pem_file(ca_file) {
        Ok(certs) => Some(Arc::new(certs)),
        Err(err) => {
            error!(
                ca_file, error = %err,
                "failed to load the upstream CA file; every verified TLS upstream will be refused"
            );
            Some(Arc::new(CachedCaCerts::new(Vec::new())))
        },
    }
}

/// Log the runtime's configuration with the fields Pingora logs.
fn log_configured(shutdown_timeout_secs: u64, threads: usize, options: &RuntimeOptions) {
    if !options.work_stealing {
        info!(
            work_stealing = false,
            "the hyper backend always uses a work-stealing runtime; work_stealing: false has no effect"
        );
    }

    info!(
        shutdown_timeout_secs, threads,
        work_stealing = options.work_stealing,
        global_queue_interval = ?options.global_queue_interval,
        upstream_ca_file = ?options.upstream_ca_file,
        upstream_keepalive_pool_size = ?options.upstream_keepalive_pool_size,
        "server configured"
    );
}

/// Build the multi-thread tokio runtime the services run on.
fn build_tokio(threads: usize, options: &RuntimeOptions) -> io::Result<TokioRuntime> {
    let mut builder = Builder::new_multi_thread();
    builder
        .worker_threads(threads)
        .thread_name(WORKER_THREAD_NAME)
        .enable_all();

    // tokio panics on a zero interval. Validation rejects zero, but a
    // hand-built `Config` never went through validation.
    if let Some(interval) = options.global_queue_interval.filter(|interval| *interval > 0) {
        builder.global_queue_interval(interval);
    }

    builder.build()
}

/// Wait for a stop signal and return the shutdown mode it asks for.
async fn signal_stop(mut listeners: SignalListeners, delay: Duration, lifecycle: LifecycleHandle) -> ShutdownMode {
    loop {
        let received = listeners.wait().await;
        match received {
            StopSignal::Hangup => {
                warn!("SIGHUP received during shutdown wait; ignoring because file watching owns reload");
            },
            StopSignal::Interrupt => {
                info!(
                    signal = received.name(),
                    mode = ShutdownMode::Fast.name(),
                    "shutdown signal received"
                );
                return ShutdownMode::Fast;
            },
            StopSignal::Terminate => {
                let _ = lifecycle.begin_drain();
                info!(signal = received.name(), "shutdown drain delay started");
                let mode = wait_for_drain_delay(&mut listeners, delay).await;
                info!(signal = received.name(), mode = mode.name(), "shutdown signal received");
                return mode;
            },
        }
    }
}

/// Wait for readiness-first handoff while retaining the fast-stop signal.
async fn wait_for_drain_delay(listeners: &mut SignalListeners, delay: Duration) -> ShutdownMode {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = &mut sleep => return ShutdownMode::Graceful,
            received = listeners.wait() => match received {
                StopSignal::Interrupt => return ShutdownMode::Fast,
                StopSignal::Hangup => warn!("SIGHUP received during shutdown drain delay; ignoring"),
                StopSignal::Terminate => warn!("repeated SIGTERM received during shutdown drain delay; continuing"),
            },
        }
    }
}

/// Install a listener for `stop`; `None`, logged, when that fails.
fn listen(stop: StopSignal) -> Option<Signal> {
    match signal(stop.kind()) {
        Ok(listener) => Some(listener),
        Err(err) => {
            error!(
                signal = stop.name(), error = %err,
                "failed to install the signal handler; the signal keeps its default action"
            );
            None
        },
    }
}

/// Resolve on the next delivery to `listener`; never when there is none.
async fn next_signal(listener: Option<&mut Signal>) {
    if let Some(listener) = listener
        && listener.recv().await.is_some()
    {
        return;
    }
    std::future::pending::<()>().await;
}

/// Wait for a harness's `shutdown` future; a harness stop is always fast.
async fn future_stop(shutdown: ShutdownFuture) -> ShutdownMode {
    shutdown.await;
    info!(mode = ShutdownMode::Fast.name(), "shutdown requested");
    ShutdownMode::Fast
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use std::{
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Instant,
    };

    use tokio::{runtime::Handle, sync::Barrier};
    use tracing::Level;

    use super::*;
    use crate::{config::DEFAULT_CONFIG, server::LifecyclePhase};

    #[test]
    fn run_with_shutdown_flips_the_watch_once_the_future_resolves() {
        let observed = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&observed);
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let mut runtime = HyperRuntime::new(&config_with("runtime:\n  threads: 2\n"));
        runtime.add_service("watcher", move |mut shutdown| async move {
            _ = started_tx.send(());
            if shutdown.wait_for(|stopping| *stopping).await.is_ok() {
                seen.store(true, Ordering::SeqCst);
            }
        });

        runtime.run_with_shutdown(Box::pin(async move {
            _ = started_rx.await;
        }));

        assert!(
            observed.load(Ordering::SeqCst),
            "the service should see the watch flip before run_with_shutdown returns"
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one test covers every lifecycle phase the runtime publishes"
    )]
    /// Serve, drain, and stop publish the expected lifecycle phases.
    fn run_with_shutdown_reports_serving_draining_and_stopped() {
        let mut runtime = HyperRuntime::new(&config_with("runtime:\n  threads: 2\n"));
        let lifecycle = runtime.lifecycle();
        let serving = Arc::new(Mutex::new(None));
        let serving_seen = Arc::clone(&serving);
        let shutdown_lifecycle = lifecycle.clone();
        let draining = Arc::new(Mutex::new(None));
        let draining_seen = Arc::clone(&draining);
        let service_lifecycle = lifecycle.clone();
        runtime.add_required_service("probe", move |mut shutdown, ready| async move {
            ready.ready();
            drop(shutdown.wait_for(|stopping| *stopping).await);
            *draining_seen.lock().unwrap() = Some(service_lifecycle.phase());
        });
        runtime.run_with_shutdown(Box::pin(async move {
            for _ in 0..100 {
                if shutdown_lifecycle.phase() == LifecyclePhase::Serving {
                    *serving_seen.lock().unwrap() = Some(LifecyclePhase::Serving);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }));
        assert_eq!(
            *serving.lock().unwrap(),
            Some(LifecyclePhase::Serving),
            "required services must reach serving"
        );
        assert_eq!(
            *draining.lock().unwrap(),
            Some(LifecyclePhase::Draining),
            "drain must precede service stop"
        );
        assert_eq!(
            lifecycle.phase(),
            LifecyclePhase::Stopped,
            "runtime must be stopped after return"
        );
    }

    #[tokio::test]
    async fn required_services_gate_readiness_until_they_report_listening() {
        let mut runtime = HyperRuntime::new(&config_with(""));
        runtime.add_required_service("silent", |_shutdown, ready| async move {
            std::future::pending::<()>().await;
            ready.ready();
        });
        let (_sender, receiver) = watch::channel(false);
        let mut services = ServiceSet::start(runtime.services, &receiver);

        assert!(
            tokio::time::timeout(Duration::from_millis(100), services.wait_for_required_ready())
                .await
                .is_err(),
            "serving must wait while the required service holds back readiness"
        );
    }

    #[tokio::test]
    async fn required_service_readiness_completes_startup() {
        let mut runtime = HyperRuntime::new(&config_with(""));
        runtime.add_required_service("listening", |_shutdown, ready| async move {
            ready.ready();
            std::future::pending::<()>().await;
        });
        let (_sender, receiver) = watch::channel(false);
        let mut services = ServiceSet::start(runtime.services, &receiver);

        assert!(
            tokio::time::timeout(Duration::from_secs(1), services.wait_for_required_ready())
                .await
                .is_ok_and(|ready| ready),
            "a required service that reports readiness should complete startup"
        );
    }

    #[test]
    fn service_that_ignores_the_watch_is_aborted_within_the_fast_bound() {
        let dropped = Arc::new(AtomicBool::new(false));
        let guard = DropFlag(Arc::clone(&dropped));
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let mut runtime = HyperRuntime::new(&config_with("runtime:\n  threads: 1\n"));
        runtime.add_service("stubborn", move |_shutdown| async move {
            _ = started_tx.send(());
            std::future::pending::<()>().await;
            drop(guard);
        });

        let started = Instant::now();
        runtime.run_with_shutdown(Box::pin(async move {
            _ = started_rx.await;
        }));
        let elapsed = started.elapsed();

        assert!(dropped.load(Ordering::SeqCst), "the stubborn service should be aborted");
        assert!(
            elapsed >= FAST_SHUTDOWN_BOUND,
            "a fast shutdown should still give services the whole bound: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "run_with_shutdown should return soon after the fast bound: {elapsed:?}"
        );
    }

    #[test]
    fn two_services_run_concurrently_and_both_see_the_watch() {
        let ready = Arc::new(Barrier::new(3));
        let seen = Arc::new(AtomicUsize::new(0));
        let mut runtime = HyperRuntime::new(&config_with("runtime:\n  threads: 2\n"));
        for name in ["first", "second"] {
            let ready = Arc::clone(&ready);
            let seen = Arc::clone(&seen);
            runtime.add_service(name, move |mut shutdown| async move {
                ready.wait().await;
                if shutdown.wait_for(|stopping| *stopping).await.is_ok() {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
            });
        }

        runtime.run_with_shutdown(Box::pin(async move {
            _ = tokio::time::timeout(Duration::from_secs(5), ready.wait()).await;
        }));

        assert_eq!(
            seen.load(Ordering::SeqCst),
            2,
            "both services should be running at once and both should see the watch"
        );
    }

    #[test]
    fn services_start_in_registration_order() {
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut runtime = HyperRuntime::new(&config_with("runtime:\n  threads: 2\n"));
        for name in ["alpha", "beta", "gamma"] {
            let order = Arc::clone(&order);
            runtime.add_service(name, move |_shutdown| {
                order.lock().unwrap().push(name);
                std::future::ready(())
            });
        }

        runtime.run_with_shutdown(Box::pin(std::future::ready(())));

        assert_eq!(
            *order.lock().unwrap(),
            ["alpha", "beta", "gamma"],
            "services should start in the order they were registered"
        );
    }

    #[test]
    #[expect(clippy::panic, reason = "the test needs a service that panics")]
    fn a_panicking_service_is_logged_and_the_others_keep_running() {
        let observed = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&observed);
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let mut runtime = HyperRuntime::new(&config_with("runtime:\n  threads: 2\n"));
        runtime.add_service("doomed", |_shutdown| async { panic!("service blew up") });
        runtime.add_service("survivor", move |mut shutdown| async move {
            _ = started_tx.send(());
            if shutdown.wait_for(|stopping| *stopping).await.is_ok() {
                seen.store(true, Ordering::SeqCst);
            }
        });

        let ((), logs) = capture_logs(Level::ERROR, || {
            runtime.run_with_shutdown(Box::pin(async move {
                _ = started_rx.await;
            }));
        });

        assert!(
            logs.contains("service failed") && logs.contains("doomed") && logs.contains("panicked"),
            "the panic should be logged with the service name: {logs}"
        );
        assert!(observed.load(Ordering::SeqCst), "the other service should keep running");
    }

    #[test]
    fn required_service_exit_stops_its_peers_and_fails_the_runtime() {
        let observed = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&observed);
        let mut runtime = HyperRuntime::new(&config_with("runtime:\n  threads: 2\n"));
        runtime.add_required_service("failed-listener", |_shutdown, _ready| std::future::ready(()));
        runtime.add_required_service("health", move |mut shutdown, ready| async move {
            ready.ready();
            drop(shutdown.wait_for(|stopping| *stopping).await);
            seen.store(true, Ordering::SeqCst);
        });
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            runtime.run_with_shutdown(Box::pin(async { tokio::time::sleep(Duration::from_secs(2)).await }));
        }));
        assert!(
            failed.is_err(),
            "an unavailable required listener must fail the runtime"
        );
        assert!(
            observed.load(Ordering::SeqCst),
            "the health listener must shut down too"
        );
    }

    #[tokio::test]
    #[expect(clippy::panic, reason = "exercise required-service panic supervision")]
    async fn required_service_panic_stops_supervision() {
        let mut runtime = HyperRuntime::new(&config_with(""));
        runtime.add_required_service("failed-listener", |_shutdown, _ready| async { panic!("failed") });
        let (_sender, receiver) = watch::channel(false);
        let mut services = ServiceSet::start(runtime.services, &receiver);
        let mode = tokio::time::timeout(Duration::from_secs(2), services.serve_until(std::future::pending()))
            .await
            .unwrap();
        assert_eq!(mode, ShutdownMode::Failed, "a required task panic is fatal");
    }

    #[test]
    fn stop_waits_for_cooperative_services_and_aborts_the_rest() {
        let mut runtime = HyperRuntime::new(&config_with(""));
        runtime.add_service("polite", |mut shutdown| async move {
            _ = shutdown.changed().await;
        });
        runtime.add_service("stubborn", |_shutdown| std::future::pending::<()>());
        let services = runtime.services;
        let executor = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let started = Instant::now();
        let aborted = executor.block_on(async move {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let mut set = ServiceSet::start(services, &shutdown_rx);
            set.stop(&shutdown_tx, Duration::from_millis(200)).await
        });
        let elapsed = started.elapsed();
        executor.shutdown_timeout(Duration::from_secs(1));

        assert_eq!(aborted, 1, "only the service that ignores the watch should be aborted");
        assert!(
            elapsed < Duration::from_secs(2),
            "stop should return soon after its bound: {elapsed:?}"
        );
    }

    #[test]
    /// Map each stop signal to its configured kind.
    fn stop_signal_kind_maps_sigterm_sighup_and_sigint() {
        assert_eq!(
            StopSignal::Terminate.kind(),
            SignalKind::terminate(),
            "Terminate listens for SIGTERM"
        );
        assert_eq!(
            StopSignal::Hangup.kind(),
            SignalKind::hangup(),
            "Hangup listens for SIGHUP"
        );
        assert_eq!(
            StopSignal::Interrupt.kind(),
            SignalKind::interrupt(),
            "Interrupt listens for SIGINT"
        );
    }

    #[test]
    fn graceful_shutdown_is_bounded_by_the_shutdown_timeout_and_fast_by_one_second() {
        let graceful = Duration::from_secs(9);
        assert_eq!(
            ShutdownMode::Graceful.bound(graceful),
            graceful,
            "a graceful shutdown waits up to shutdown_timeout_secs"
        );
        assert_eq!(
            ShutdownMode::Fast.bound(graceful),
            Duration::from_secs(1),
            "a fast shutdown waits at most one second"
        );
    }

    #[test]
    /// New runtimes read threads and the shutdown timeout.
    fn new_reads_threads_and_shutdown_timeout() {
        let runtime = HyperRuntime::new(&config_with(
            "shutdown_timeout_secs: 7\nshutdown_drain_delay_secs: 2\nruntime:\n  threads: 3\n",
        ));

        assert_eq!(runtime.options().threads, 3, "options should carry runtime.threads");
        assert_eq!(runtime.threads, 3, "the worker count should follow runtime.threads");
        assert_eq!(
            runtime.shutdown_timeout(),
            Duration::from_secs(7),
            "shutdown_timeout should follow shutdown_timeout_secs"
        );
        assert_eq!(runtime.shutdown_drain_delay, Duration::from_secs(2));
    }

    #[test]
    fn services_run_on_the_configured_named_worker_threads() {
        let probe = Arc::new(Mutex::new(None));
        let recorded = Arc::clone(&probe);
        let mut runtime = HyperRuntime::new(&config_with("runtime:\n  threads: 3\n  global_queue_interval: 31\n"));
        runtime.add_service("probe", move |_shutdown| async move {
            let workers = Handle::current().metrics().num_workers();
            let thread = std::thread::current().name().map(str::to_owned);
            *recorded.lock().unwrap() = Some((workers, thread));
        });

        runtime.run_with_shutdown(Box::pin(std::future::ready(())));

        let (workers, thread) = probe.lock().unwrap().take().expect("the probe service should run");
        assert_eq!(workers, 3, "the tokio runtime should run runtime.threads workers");
        assert_eq!(
            thread.as_deref(),
            Some(WORKER_THREAD_NAME),
            "services should run on praxis-worker threads"
        );
    }

    #[test]
    fn keepalive_pool_size_honours_the_config() {
        let stock = HyperRuntime::new(&config_with(""));
        let explicit = HyperRuntime::new(&config_with("runtime:\n  upstream_keepalive_pool_size: 32\n"));

        assert_eq!(stock.keepalive_pool_size(), 64, "the stock config asks for 64");
        assert_eq!(
            explicit.keepalive_pool_size(),
            32,
            "an explicit size should be honoured"
        );
    }

    #[test]
    fn keepalive_pool_size_defaults_to_128_when_unset() {
        let runtime = HyperRuntime::new(&config_with("runtime:\n  upstream_keepalive_pool_size: null\n"));

        assert_eq!(
            runtime.keepalive_pool_size(),
            128,
            "an unset pool size should fall back to Pingora's default"
        );
    }

    #[test]
    fn trust_anchors_are_none_without_a_ca_file() {
        let runtime = HyperRuntime::new(&config_with(""));

        assert!(runtime.trust_anchors().is_none(), "no CA file means no trust anchors");
    }

    #[test]
    fn missing_ca_file_is_logged_and_fails_closed() {
        let mut config = config_with("");
        config.runtime.upstream_ca_file = Some("/nonexistent/praxis-hyper-runtime-ca.pem".to_owned());

        let (runtime, logs) = capture_logs(Level::ERROR, || HyperRuntime::new(&config));

        assert!(
            runtime
                .trust_anchors()
                .is_some_and(|anchors| anchors.der_certs().is_empty()),
            "an unloadable CA file means an empty set of anchors, not the system store"
        );
        assert!(
            logs.contains("failed to load the upstream CA file") && logs.contains("praxis-hyper-runtime-ca.pem"),
            "the failure should be logged with the path: {logs}"
        );
    }

    #[test]
    fn ca_file_without_certificates_is_logged_and_fails_closed() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("not-a-ca.pem");
        std::fs::write(&path, "not a certificate\n").unwrap();
        let config = config_with(&format!("runtime:\n  upstream_ca_file: \"{}\"\n", path.display()));

        let (runtime, logs) = capture_logs(Level::ERROR, || HyperRuntime::new(&config));

        assert!(
            runtime
                .trust_anchors()
                .is_some_and(|anchors| anchors.der_certs().is_empty()),
            "a CA file with no certificates means an empty set of anchors"
        );
        assert!(
            logs.contains("failed to load the upstream CA file"),
            "the failure should be logged: {logs}"
        );
    }

    #[test]
    fn trust_anchors_load_a_real_ca_file() {
        let certs = praxis_tls::test_utils::gen_test_certs();
        let config = config_with(&format!(
            "runtime:\n  upstream_ca_file: \"{}\"\n",
            certs.ca_cert_path.display()
        ));

        let anchors = HyperRuntime::new(&config)
            .trust_anchors()
            .expect("a valid CA file should load");

        assert_eq!(anchors.der_certs().len(), 1, "the test CA file holds one certificate");
    }

    #[test]
    fn work_stealing_false_is_logged_as_ignored() {
        let config = config_with("runtime:\n  work_stealing: false\n");

        let (_runtime, logs) = capture_logs(Level::INFO, || HyperRuntime::new(&config));

        assert!(
            logs.contains("always uses a work-stealing runtime"),
            "work_stealing: false should be logged as having no effect: {logs}"
        );
    }

    #[test]
    fn global_queue_interval_takes_effect_without_a_warning() {
        let config = config_with("runtime:\n  global_queue_interval: 31\n");

        let (runtime, logs) = capture_logs(Level::WARN, || HyperRuntime::new(&config));

        assert_eq!(
            runtime.options().global_queue_interval,
            Some(31),
            "the interval should reach the runtime options"
        );
        assert!(
            !logs.contains("global_queue_interval"),
            "the hyper runtime applies the interval, so it must not warn about it: {logs}"
        );
    }

    #[test]
    fn global_queue_interval_is_logged_with_the_server_configuration() {
        let config = config_with("runtime:\n  global_queue_interval: 31\n");

        let (_runtime, logs) = capture_logs(Level::INFO, || HyperRuntime::new(&config));

        assert!(
            logs.lines()
                .any(|line| line.contains("server configured") && line.contains("global_queue_interval=Some(31)")),
            "the interval should be logged with the server configuration: {logs}"
        );
        assert!(
            !logs.contains("no effect"),
            "nothing should call the interval ignored: {logs}"
        );
    }

    #[test]
    fn debug_names_the_registered_services() {
        let mut runtime = HyperRuntime::new(&config_with(""));
        runtime.add_service("http:default", |_shutdown| std::future::ready(()));

        let debug = format!("{runtime:?}");

        assert!(
            debug.contains("HyperRuntime") && debug.contains("http:default"),
            "Debug should name the runtime and its services: {debug}"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Parse the default config with `extra` YAML appended.
    fn config_with(extra: &str) -> Config {
        Config::from_yaml(&format!("{DEFAULT_CONFIG}\n{extra}")).expect("test config should parse")
    }

    /// Run `func` under a thread-local subscriber that records everything at
    /// `level` or above, returning the value and the captured output.
    fn capture_logs<T, F: FnOnce() -> T>(level: Level, func: F) -> (T, String) {
        let buffer = LogBuffer(Arc::new(Mutex::new(Vec::new())));
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(level)
            .finish();

        let out = tracing::subscriber::with_default(subscriber, func);
        let bytes = buffer.0.lock().expect("log buffer lock").clone();

        (out, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// In-memory log sink shared with the capturing subscriber.
    #[derive(Clone)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl io::Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("log buffer lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Sets its flag when dropped, to observe a service's
    /// future being dropped by an abort.
    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
}
