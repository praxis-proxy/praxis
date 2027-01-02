// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The core test-only service.
//!
//! [`TestServiceFactory`] builds [`TestService`] instances whose
//! [`TestServiceConfig`] selects the behavior under test — startup
//! migration, state-driven or heartbeat health, spawned background tasks,
//! and stop hooks that complete, fail, extend their deadline through
//! progress, or hang. Every instance reports its lifecycle into a
//! [`TestServiceControl`] the test keeps, so ordering and completion are
//! observable without touching registry internals. Register the factory
//! under `"test_service"` on a [`ServiceFactoryRegistry`](super::factory::ServiceFactoryRegistry) to use it from
//! filter unit tests and server integration tests alike.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::{
    cleanup::ServiceCtx,
    factory::{ConfigChange, NamespaceKey, ServiceDeps, ServiceError, ServiceFactory, StartupMigration},
    handle::{Service, ServiceHandle},
    health::{ServiceHealth, ServiceReason},
    stop::{StopContext, StopError},
};

// -----------------------------------------------------------------------------
// TestEvent, shared recorder
// -----------------------------------------------------------------------------

/// One recorded lifecycle event of a [`TestService`] (test-only).
///
/// Events land in creation or stop order on the owning
/// [`TestServiceControl`], so tests assert both completion and ordering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TestEvent {
    /// The startup migration ran for the instance's namespace.
    MigrationRan(String),
    /// The instance was created.
    Created(String),
    /// A spawned background task observed cancellation and exited.
    TaskDrained(String),
    /// The stop hook started.
    StopStarted(String),
    /// The stop hook completed successfully.
    StopOk(String),
    /// The stop hook returned `Err(StopError)`.
    StopFailed(String),
    /// The payload dropped: the live payload was cleared and every
    /// reference to it went away.
    PayloadDropped(String),
    /// A stop hook observed whether its dependency's stop had already
    /// started, proving the two retirements' relative order.
    StopSawDependencyStopped {
        /// Label of the instance whose stop hook ran.
        stopper: String,
        /// Label of the dependency it observed.
        dependency: String,
        /// Whether the dependency's stop hook had already started.
        dependency_stopped: bool,
    },
}

/// The last heartbeat sample recorded for a label, or `None` before the
/// first sample lands (private).
type Heartbeat = Option<(ServiceHealth, Instant)>;

/// Recorder shared by one control's instances (private).
#[derive(Default)]
struct TestShared {
    /// Lifecycle events in order.
    events: Mutex<Vec<TestEvent>>,
    /// Degraded flags by label, for state-driven health.
    degraded: Mutex<BTreeMap<String, bool>>,
    /// Last heartbeat sample by label, for heartbeat health.
    heartbeats: Mutex<BTreeMap<String, Heartbeat>>,
}

impl TestShared {
    /// Append one event.
    fn push(&self, event: TestEvent) {
        self.events.lock().push(event);
    }

    /// Whether the recorded events contain `event`.
    fn contains(&self, event: &TestEvent) -> bool {
        self.events.lock().contains(event)
    }
}

/// Test-side control over every [`TestService`] built from a factory sharing
/// this control (test-only).
///
/// Cloneable and shareable: hand one to a [`TestServiceFactory`] before
/// registering it, keep another in the test, and read (or steer) the built
/// services through it.
#[derive(Clone, Default)]
pub struct TestServiceControl {
    /// Recorder the services report into.
    shared: Arc<TestShared>,
}

impl TestServiceControl {
    /// A control bound to a fresh recorder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The recorded lifecycle events, in order.
    #[must_use]
    pub fn events(&self) -> Vec<TestEvent> {
        self.shared.events.lock().clone()
    }

    /// Mark the labeled service degraded or ready (state-driven health).
    pub fn set_degraded(&self, label: &str, degraded: bool) {
        self.shared.degraded.lock().insert(label.to_owned(), degraded);
    }

    /// Record a heartbeat sample for the labeled service (heartbeat health).
    pub fn record_heartbeat(&self, label: &str, health: ServiceHealth) {
        self.shared
            .heartbeats
            .lock()
            .insert(label.to_owned(), Some((health, Instant::now())));
    }

    /// Wait until the events contain `event`, polling for about five
    /// seconds; `false` when it never landed.
    pub async fn wait_for(&self, event: &TestEvent) -> bool {
        for _ in 0..1_000 {
            if self.shared.contains(event) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.shared.contains(event)
    }
}

// -----------------------------------------------------------------------------
// TestService and its configuration
// -----------------------------------------------------------------------------

/// How a [`TestService`] samples health (test-only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestHealthKind {
    /// State-driven health, toggled through [`TestServiceControl`].
    #[default]
    State,
    /// Heartbeat-backed health; fails closed until a sample is recorded.
    Heartbeat,
}

/// How a [`TestService`]'s stop hook behaves (test-only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStopKind {
    /// Stop completes immediately.
    #[default]
    Ok,
    /// Stop fails with `Err(StopError::new(ServiceReason::BackendUnreachable))`.
    Fail,
    /// Stop reports progress (extending the stop deadline once), sleeps past
    /// the original deadline, then completes.
    Progress,
    /// Stop never completes: exercises the stop budget's timeout.
    Hang,
}

/// Configuration of one [`TestService`] (test-only).
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TestServiceConfig {
    /// Label the instance records lifecycle events under.
    pub label: String,
    /// Name of another `test_service` instance this one depends on; the
    /// resolved handle is held until this instance's stop hook concludes.
    #[serde(default)]
    pub depends_on: Option<String>,
    /// Startup-migration namespace; `None` declares no migration.
    #[serde(default)]
    pub migration_namespace: Option<String>,
    /// Health model to sample.
    #[serde(default)]
    pub health: TestHealthKind,
    /// Stop-hook behavior.
    #[serde(default)]
    pub stop: TestStopKind,
    /// Whether `create` spawns a background task that exits on cancellation.
    #[serde(default)]
    pub spawn_task: bool,
    /// Config epoch; changing it (or any other field) restarts the instance.
    #[serde(default)]
    pub epoch: u32,
}

/// The test service payload (test-only).
///
/// Records [`TestEvent::PayloadDropped`] when it drops, so tests can tell a
/// cleared live payload from a still-live one. The resolved upstream
/// dependency handle lives here: while this payload is live the upstream
/// stays leased, so a hung stop (whose live payload is never cleared) keeps
/// the upstream leased too.
pub struct TestService {
    /// Label this instance records events under.
    label: String,
    /// Recorder this instance reports into.
    control: TestServiceControl,
    /// The resolved upstream dependency handle, dropped with the payload.
    dependency: Option<ServiceHandle<TestService>>,
    /// Set when this instance's stop hook starts, so dependents can observe
    /// the actual dependency instance rather than event history.
    stop_started: Arc<AtomicBool>,
}

impl Drop for TestService {
    fn drop(&mut self) {
        self.control
            .shared
            .push(TestEvent::PayloadDropped(std::mem::take(&mut self.label)));
    }
}

// -----------------------------------------------------------------------------
// TestServiceFactory
// -----------------------------------------------------------------------------

/// Builds [`TestService`] instances; register under `"test_service"`
/// (test-only).
pub struct TestServiceFactory {
    /// Recorder every built instance reports into.
    control: TestServiceControl,
}

impl TestServiceFactory {
    /// A factory reporting into `control`.
    #[must_use]
    pub fn new(control: TestServiceControl) -> Self {
        Self { control }
    }
}

impl ServiceFactory for TestServiceFactory {
    type Config = TestServiceConfig;
    type Service = TestService;

    fn startup_migration<'a>(
        &'a self,
        cfg: &'a TestServiceConfig,
    ) -> Result<Option<StartupMigration<'a>>, ServiceError> {
        let Some(namespace) = &cfg.migration_namespace else {
            return Ok(None);
        };
        let control = self.control.clone();
        let label = cfg.label.clone();
        Ok(Some(StartupMigration {
            namespace: NamespaceKey::new(namespace.clone())?,
            run: Box::pin(async move {
                control.shared.push(TestEvent::MigrationRan(label));
                Ok(())
            }),
        }))
    }

    fn create<'a>(
        &'a self,
        cfg: &'a TestServiceConfig,
        ctx: &'a ServiceCtx,
    ) -> impl Future<Output = Result<Service<TestService>, ServiceError>> + Send + 'a {
        let control = self.control.clone();
        async move {
            let dependency = dependency_handle(cfg, ctx)?;
            control.shared.push(TestEvent::Created(cfg.label.clone()));
            if cfg.spawn_task {
                spawn_background_task(cfg, ctx, &control);
            }
            Ok(build_test_service(cfg, &control, dependency))
        }
    }

    fn validate_config(&self, cfg: &TestServiceConfig, deps: &mut ServiceDeps<'_>) -> Result<(), ServiceError> {
        if let Some(dep) = &cfg.depends_on {
            deps.require::<TestService>(dep)?;
        }
        Ok(())
    }

    fn redact_config(&self, cfg: &TestServiceConfig) -> TestServiceConfig {
        cfg.clone()
    }

    fn classify_change(&self, old: &TestServiceConfig, new: &TestServiceConfig) -> ConfigChange {
        if old == new {
            ConfigChange::Unchanged
        } else {
            ConfigChange::Restart
        }
    }
}

/// Resolve the configured dependency to a typed handle (private).
///
/// The handle keeps the upstream leased until this instance's stop hook
/// concludes, which is what forces dependent retirements to drain in reverse
/// topological order.
fn dependency_handle(
    cfg: &TestServiceConfig,
    ctx: &ServiceCtx,
) -> Result<Option<ServiceHandle<TestService>>, ServiceError> {
    match &cfg.depends_on {
        Some(dep) => ctx.service::<TestService>(dep).map(Some),
        None => Ok(None),
    }
}

/// Spawn the configured background task (private).
///
/// The task parks until the instance's scope is cancelled, then records
/// [`TestEvent::TaskDrained`], so tests can prove the drain happens before
/// the stop hook runs.
fn spawn_background_task(cfg: &TestServiceConfig, ctx: &ServiceCtx, control: &TestServiceControl) {
    let control = control.clone();
    let label = cfg.label.clone();
    let task_ctx = ctx.clone();
    ctx.spawn(async move {
        task_ctx.cancelled().await;
        control.shared.push(TestEvent::TaskDrained(label));
    });
}

/// Build the configured service: payload, health model, stop hook (private).
fn build_test_service(
    cfg: &TestServiceConfig,
    control: &TestServiceControl,
    dependency: Option<ServiceHandle<TestService>>,
) -> Service<TestService> {
    let payload = Arc::new(TestService {
        label: cfg.label.clone(),
        control: control.clone(),
        dependency,
        stop_started: Arc::new(AtomicBool::new(false)),
    });
    let service = with_health_model(Service::new(payload), cfg.health, control);
    with_stop_behavior(service, cfg, control)
}

/// Apply the configured health model (private).
fn with_health_model(
    service: Service<TestService>,
    kind: TestHealthKind,
    control: &TestServiceControl,
) -> Service<TestService> {
    match kind {
        TestHealthKind::State => {
            let control = control.clone();
            service.with_state_health(move |inner: &TestService| {
                let degraded = control
                    .shared
                    .degraded
                    .lock()
                    .get(&inner.label)
                    .copied()
                    .unwrap_or(false);
                if degraded {
                    ServiceHealth::Degraded(ServiceReason::BackendUnreachable)
                } else {
                    ServiceHealth::Ready
                }
            })
        },
        TestHealthKind::Heartbeat => {
            let control = control.clone();
            service.with_heartbeat_health(move |inner: &TestService| {
                control.shared.heartbeats.lock().get(&inner.label).copied().flatten()
            })
        },
    }
}

/// Run the configured stop behavior (private).
///
/// `Progress` reports progress first: within the grace window of a short
/// stop deadline it extends the deadline once, and the 150ms sleep then
/// finishes past the original deadline — only the extension allows it.
async fn run_stop_behavior(
    kind: TestStopKind,
    label: &str,
    control: &TestServiceControl,
    ctx: &StopContext,
) -> Result<(), StopError> {
    match kind {
        TestStopKind::Ok => {
            control.shared.push(TestEvent::StopOk(label.to_owned()));
            Ok(())
        },
        TestStopKind::Fail => {
            control.shared.push(TestEvent::StopFailed(label.to_owned()));
            Err(StopError::new(ServiceReason::BackendUnreachable))
        },
        TestStopKind::Progress => {
            ctx.progress("test service draining");
            tokio::time::sleep(Duration::from_millis(150)).await;
            control.shared.push(TestEvent::StopOk(label.to_owned()));
            Ok(())
        },
        TestStopKind::Hang => std::future::pending::<Result<(), StopError>>().await,
    }
}

/// Attach the configured stop hook (private).
///
/// The hook holds its own payload reference and releases it only after the
/// stop work concludes: a clean stop drops it right after the work finishes
/// (so `clear_payload` then ends the payload — and its upstream lease),
/// while a hung stop keeps it held across the `pending` wait, keeping the
/// upstream leased until the stop budget drops the future.
fn with_stop_behavior(
    service: Service<TestService>,
    cfg: &TestServiceConfig,
    control: &TestServiceControl,
) -> Service<TestService> {
    let label = cfg.label.clone();
    let control = control.clone();
    let kind = cfg.stop;
    service.on_stop(move |service: Arc<TestService>, ctx: StopContext| {
        let control = control.clone();
        let label = label.clone();
        Box::pin(async move {
            service.stop_started.store(true, Ordering::SeqCst);
            control.shared.push(TestEvent::StopStarted(label.clone()));
            if let Some(dependency) = service.dependency.as_ref() {
                let dependency_stopped = dependency.stop_started.load(Ordering::SeqCst);
                control.shared.push(TestEvent::StopSawDependencyStopped {
                    stopper: label.clone(),
                    dependency: dependency.label.clone(),
                    dependency_stopped,
                });
            }
            let outcome = run_stop_behavior(kind, &label, &control, &ctx).await;
            // Release this hook's payload reference only once the stop work
            // concluded; the live payload's own reference ends at
            // clear_payload, which is what releases the upstream lease.
            drop(service);
            outcome
        })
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
    clippy::panic,
    clippy::too_many_lines,
    reason = "tests use unwrap/expect/indexing/panic for brevity"
)]
mod tests {
    use std::collections::BTreeSet;

    use praxis_core::config::{ServiceInstanceConfig, ServicePolicyOverrides, ServicesConfig};
    use tokio::runtime::Handle;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::service::{HealthFreshness, RuntimeMode, ServiceFactoryRegistry, ServiceRegistry, ServiceRuntime};

    /// A services config with default bounds and the given instances.
    fn services_config(instances: Vec<(String, ServiceInstanceConfig)>) -> ServicesConfig {
        ServicesConfig {
            instances: instances.into_iter().collect(),
            ..ServicesConfig::default()
        }
    }

    /// One `test_service` instance entry from a YAML body.
    fn instance(name: &str, body: &str) -> (String, ServiceInstanceConfig) {
        (
            name.to_owned(),
            ServiceInstanceConfig {
                service_type: "test_service".to_owned(),
                policy: ServicePolicyOverrides::default(),
                config: serde_yaml::from_str(body).unwrap(),
            },
        )
    }

    #[test]
    fn state_and_heartbeat_health_models_sample_the_control() {
        let control = TestServiceControl::new();

        // State-driven health reads the control's degraded flag.
        let state_cfg: TestServiceConfig = serde_yaml::from_str("label: s").unwrap();
        let (state_handle, ..) = build_test_service(&state_cfg, &control, None).activate();
        assert_eq!(
            state_handle.health(),
            ServiceHealth::Ready,
            "a fresh state-driven service reports ready"
        );
        control.set_degraded("s", true);
        assert_eq!(
            state_handle.health(),
            ServiceHealth::Degraded(ServiceReason::BackendUnreachable),
            "the degraded flag flows into the state probe"
        );

        // Heartbeat health fails closed until a sample is recorded.
        let heartbeat_cfg: TestServiceConfig = serde_yaml::from_str("label: t\nhealth: heartbeat").unwrap();
        let (heartbeat_handle, ..) = build_test_service(&heartbeat_cfg, &control, None).activate();
        assert_eq!(
            heartbeat_handle.health(),
            ServiceHealth::Degraded(ServiceReason::BackendUnreachable),
            "a heartbeat service with no sample yet fails closed"
        );
        assert_eq!(
            heartbeat_handle.snapshot().freshness,
            HealthFreshness::NeverObserved,
            "no heartbeat sample has been observed yet"
        );
        control.record_heartbeat("t", ServiceHealth::Ready);
        assert_eq!(
            heartbeat_handle.health(),
            ServiceHealth::Ready,
            "the recorded sample reports ready"
        );
        assert!(
            matches!(heartbeat_handle.snapshot().freshness, HealthFreshness::Observed(_)),
            "the recorded sample marks the health observed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lifecycle_runs_migration_task_drain_and_progress_extended_stop() {
        let control = TestServiceControl::new();
        let mut factories = ServiceFactoryRegistry::new();
        factories
            .register("test_service", TestServiceFactory::new(control.clone()))
            .unwrap();

        let mut inst = instance(
            "s",
            "label: s\nmigration_namespace: ns\nspawn_task: true\nstop: progress\nepoch: 0",
        );
        inst.1.policy.stop_deadline = Some(Duration::from_millis(100));
        inst.1.policy.stop_progress_grace = Some(Duration::from_secs(1));
        let cfg = services_config(vec![inst]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let direct = BTreeSet::from(["s".to_owned()]);
        let refs = validated.topological_closure(&direct);

        let runtime = ServiceRuntime::new(RuntimeMode::Shared(Handle::current())).unwrap();
        let registry = ServiceRegistry::new(runtime, factories);
        registry.provision_startup(&validated, &refs).await.unwrap();
        let prepared = registry
            .prepare(validated, &refs, &BTreeSet::new(), &CancellationToken::new())
            .await
            .unwrap();
        registry.commit_and_retire(prepared);

        // A short stop budget with a wide grace window: the 150ms progress
        // sleep only completes because progress() extended the deadline.
        registry.shutdown(Duration::from_secs(5)).await;

        let events = control.events();
        let position = |event: &TestEvent| events.iter().position(|recorded| recorded == event);
        let (Some(migration), Some(created), Some(drained), Some(stop_started), Some(stop_ok)) = (
            position(&TestEvent::MigrationRan("s".to_owned())),
            position(&TestEvent::Created("s".to_owned())),
            position(&TestEvent::TaskDrained("s".to_owned())),
            position(&TestEvent::StopStarted("s".to_owned())),
            position(&TestEvent::StopOk("s".to_owned())),
        ) else {
            panic!("every lifecycle event must be recorded: {events:?}");
        };
        assert!(
            migration < created && created < drained && drained < stop_started && stop_started < stop_ok,
            "migration runs once before creation, and the spawned task drains before the stop hook: {events:?}"
        );
        assert!(
            events
                .iter()
                .all(|event| *event != TestEvent::StopFailed("s".to_owned())),
            "the progress-extended stop completes without failing: {events:?}"
        );
        assert_eq!(
            registry.overlap_counts("s"),
            (0, 0),
            "the progress-extended stop concludes without abandoning the instance"
        );
    }
}
