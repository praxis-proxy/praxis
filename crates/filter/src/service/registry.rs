// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The service registry: startup provisioning and transactional reloads.
//!
//! [`ServiceRegistry::provision_startup`] runs each referenced factory's
//! startup migration exactly once, keyed by `(factory, namespace)`, before
//! any instance of the owning service starts.
//! [`ServiceRegistry::prepare`] builds the next generation leaf-first
//! against the committed one: unchanged instances are reused as the same
//! `Arc`, a config, `type:`, or dependency change restarts a service and
//! cascades to every dependent, and the retained closure plus the overlap
//! and abandonment bounds gate what a reload may do in place. A failed or
//! cancelled `prepare` — or an uncommitted [`PreparedServiceGeneration`]
//! dropped by its caller — rolls back every instance the call created, in
//! reverse creation order (dependents before leaves), on the retire task
//! sink.

use std::{
    any::TypeId,
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use dashmap::DashMap;
use parking_lot::Mutex;
use praxis_core::config::{ServicePolicy, ServicesConfig};
use tokio::{runtime::Handle, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use super::{
    cleanup::{CleanupAbortGuard, CleanupScope, ServiceCtx},
    factory::{
        ConfigChange, DependencyInstances, ErasedFactory, ErasedService, NamespaceKey, ServiceError,
        ServiceFactoryRegistry, StartupMigration,
    },
    health::{HealthSnapshot, ServiceReason},
    registry_validate::{ValidatedEntry, ValidatedServices},
    retire,
    runtime::ServiceRuntime,
    stop::{StopContext, StopError, StopOutcome, add_clamped_duration},
};

// -----------------------------------------------------------------------------
// Service Metric Events
// -----------------------------------------------------------------------------

/// Secret-free metric events a registry run reports to an installed
/// [`ServiceMetricObserver`].
///
/// Events carry configured service names, static factory ids, and fixed
/// outcome tokens — never client input, raw error text, or configuration
/// values — so an observer can forward them straight to metric labels
/// (SEC-SECRET-LEAK).
#[derive(Clone, Copy, Debug)]
pub enum ServiceMetricEvent<'a> {
    /// One startup-migration execution finished.
    Provision {
        /// The service whose migration ran.
        service: &'a str,
        /// The factory's registered `type:` name.
        factory: &'static str,
        /// Whether the migration succeeded within its deadline.
        success: bool,
        /// Wall-clock duration of the execution, in seconds.
        duration_secs: f64,
    },
    /// One service `create` invocation finished (`result`: `success` |
    /// `failure` | `cancelled`).
    Startup {
        /// The service that was created.
        service: &'a str,
        /// The factory's registered `type:` name.
        factory: &'static str,
        /// Fixed outcome token.
        result: &'static str,
        /// Wall-clock duration of the create, in seconds.
        duration_secs: f64,
    },
    /// A reload reused an unchanged live instance.
    Reused {
        /// The reused service.
        service: &'a str,
        /// The factory's registered `type:` name.
        factory: &'static str,
    },
    /// A reload was rejected for this service (`reason`: `overlap` |
    /// `restart_required`).
    RestartBlocked {
        /// The blocked service.
        service: &'a str,
        /// Fixed rejection-reason token.
        reason: &'static str,
    },
    /// A retirement transition changed a service's overlap counters
    /// (`draining` / `abandoned` instances).
    Overlap {
        /// The service whose counters changed.
        service: &'a str,
        /// Old-generation instances currently retiring.
        draining: usize,
        /// Instances abandoned by an exhausted stop budget.
        abandoned: usize,
    },
    /// A retirement concluded (`outcome`: `stopped` | `failed` | `timed_out`
    /// | `cancelled`).
    Stopped {
        /// The retired service.
        service: &'a str,
        /// Fixed stop-outcome token.
        outcome: &'static str,
        /// Fixed stop-reason token; `"none"` unless the stop failed.
        reason: &'static str,
    },
}

/// Observer receiving [`ServiceMetricEvent`]s, installed through
/// [`ServiceRegistry::set_metric_observer`].
pub type ServiceMetricObserver = Arc<dyn Fn(&ServiceMetricEvent<'_>) + Send + Sync>;

// -----------------------------------------------------------------------------
// OverlapTracker, RegistryState
// -----------------------------------------------------------------------------

/// Bookkeeping for one service name's overlapping instances across reloads
/// (crate-internal).
///
/// The counters are atomics so `prepare` reads them without the registry
/// state lock; only the serialized control plane mutates them.
#[derive(Default)]
pub(crate) struct OverlapTracker {
    /// Old-generation instances currently retiring (retired but not yet
    /// fully stopped).
    pub(crate) draining_instances: AtomicUsize,
    /// Retiring instances that hit their stop budget without progress and
    /// are kept alive only by outstanding leases.
    pub(crate) abandoned_instances: AtomicUsize,
}

impl OverlapTracker {
    /// A consistent `(abandoned, draining)` snapshot.
    ///
    /// Retirement publishes abandonment before releasing the draining
    /// reservation, so a reader that sees `abandoned` change across the two
    /// loads retries rather than combining a stale abandoned count with a
    /// fresh draining count.
    fn snapshot(&self) -> (usize, usize) {
        loop {
            let abandoned_before = self.abandoned_instances.load(Ordering::Acquire);
            let draining = self.draining_instances.load(Ordering::Acquire);
            let abandoned_after = self.abandoned_instances.load(Ordering::Acquire);
            if abandoned_before == abandoned_after {
                return (abandoned_before, draining);
            }
        }
    }
}

/// Releases one retirement's `draining_instances` reservation exactly once
/// (crate-internal).
///
/// Normal completion calls [`Self::finish`] (or [`Self::abandon`] when the
/// retirement timed out or was cancelled) so the abandoned count is
/// published before the draining count drops. If the retirement future is
/// dropped or panics, `Drop` still releases the reservation and records the
/// abandonment, keeping the guards' view fail-closed.
pub(crate) struct DrainingGuard {
    /// Tracker holding the reservation.
    tracker: Arc<OverlapTracker>,
    /// Whether the outcome was already accounted for.
    completed: bool,
}

impl DrainingGuard {
    /// Take ownership of one already-incremented draining reservation.
    pub(crate) fn new(tracker: Arc<OverlapTracker>) -> Self {
        Self {
            tracker,
            completed: false,
        }
    }

    /// The tracker holding this reservation.
    pub(crate) fn tracker(&self) -> &Arc<OverlapTracker> {
        &self.tracker
    }

    /// Account a concluded retirement and release the reservation.
    pub(crate) fn finish(mut self) {
        self.completed = true;
    }

    /// Publish an abandoned instance, then release the reservation.
    pub(crate) fn abandon(mut self) {
        self.tracker.abandoned_instances.fetch_add(1, Ordering::SeqCst);
        self.completed = true;
    }
}

impl Drop for DrainingGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.tracker.abandoned_instances.fetch_add(1, Ordering::SeqCst);
        }
        self.tracker.draining_instances.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Mutable registry state, touched only by the serialized control plane
/// (crate-internal).
#[derive(Default)]
pub(crate) struct RegistryState {
    /// Startup-migration namespaces already provisioned, by owning factory.
    pub(crate) provisioned_namespaces: BTreeSet<(&'static str, NamespaceKey)>,
    /// The serving generation; `None` until the first commit.
    pub(crate) committed: Option<Arc<ServiceGeneration>>,
    /// Rollback and retirement teardown tasks, so shutdown (S2-2) can bound
    /// them.
    pub(crate) retire_tasks: JoinSet<()>,
}

// -----------------------------------------------------------------------------
// ServiceEntry, ServiceGeneration
// -----------------------------------------------------------------------------

/// One named service instance in a [`ServiceGeneration`].
#[derive(Clone)]
pub struct ServiceEntry {
    /// The activated instance this generation serves.
    pub(crate) instance: Arc<ErasedService>,
    /// The effective operating policy for this instance.
    pub policy: ServicePolicy,
    /// Generation id in which this instance was created.
    pub created_generation: u64,
}

impl ServiceEntry {
    /// The service's current health and how fresh that answer is.
    ///
    /// Fails closed to `Degraded(ShuttingDown)` once the instance's live
    /// payload has been cleared at retirement.
    #[must_use]
    pub fn snapshot(&self) -> HealthSnapshot {
        self.instance.snapshot()
    }

    /// The registered `type:` name of the factory that built the instance.
    #[must_use]
    pub fn factory_id(&self) -> &'static str {
        self.instance.factory_id
    }

    /// The payload type name, for diagnostics.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        self.instance.type_name
    }

    /// The dependency names the instance declared in `validate_config`.
    #[must_use]
    pub fn dependencies(&self) -> &BTreeSet<String> {
        &self.instance.dependencies
    }

    /// Whether both entries carry the exact same activated instance.
    #[must_use]
    pub fn same_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.instance, &other.instance)
    }
}

/// One generation of service instances, committed or candidate.
pub struct ServiceGeneration {
    /// Monotonic generation id, starting at `0`.
    pub id: u64,
    /// The named instances in this generation (crate-internal: the read API
    /// below wraps it; iterate via [`Self::iter`] and sort when order
    /// matters).
    pub(crate) entries: HashMap<String, ServiceEntry>,
}

impl ServiceGeneration {
    /// An empty generation with the given id.
    #[must_use]
    pub fn empty(id: u64) -> Self {
        Self {
            id,
            entries: HashMap::new(),
        }
    }

    /// The named entry, if this generation serves it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&ServiceEntry> {
        self.entries.get(name)
    }

    /// Iterate `(name, entry)` pairs. The order is unspecified: sort by name
    /// wherever the result feeds an API or an assertion.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &ServiceEntry)> {
        self.entries.iter().map(|(name, entry)| (name.as_str(), entry))
    }

    /// Whether this generation serves the named service.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// How many named instances this generation serves.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether this generation serves no services at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// -----------------------------------------------------------------------------
// PreparedServiceGeneration
// -----------------------------------------------------------------------------

/// Receivers a dependency waits on for its retiring dependents (crate-internal).
type RetireReceivers = Vec<tokio::sync::oneshot::Receiver<()>>;
/// Senders a dependent drops when its retirement concludes (crate-internal).
type RetireSenders = Vec<tokio::sync::oneshot::Sender<()>>;
/// One retirement's ordering edges: dependents to wait for, dependencies to signal.
type RetirementOrder = (RetireReceivers, RetireSenders);
/// Per-name ordering edges for a batch of retirements (crate-internal).
type RetirementChannels = (BTreeMap<String, RetireReceivers>, BTreeMap<String, RetireSenders>);

/// What an uncommitted [`PreparedServiceGeneration`] needs to roll itself
/// back (crate-internal).
struct Rollback {
    /// Registry state whose retire task sink the teardown spawns onto.
    state: Arc<Mutex<RegistryState>>,
    /// Runtime handle the teardown task is scheduled onto.
    runtime: Handle,
}

/// A complete next service generation, ready to commit.
///
/// Dropping an uncommitted instance of this type rolls the generation back:
/// every instance it created is stopped and cleared in reverse creation
/// order (dependents before leaves) on the registry's retire task sink.
/// [`ServiceRegistry::commit_and_retire`] disarms that rollback.
pub struct PreparedServiceGeneration {
    /// The candidate generation: every service named by the prepare call.
    pub candidate: Arc<ServiceGeneration>,
    /// Services this generation restarted (including newly referenced ones).
    pub restarted: BTreeSet<String>,
    /// Instances this generation created, in leaf-first creation order
    /// (crate-internal; the rollback and commit paths own them until then).
    pub(crate) newly_created: Vec<Arc<ErasedService>>,
    /// The stop policy for each entry of `newly_created`, index-aligned
    /// (crate-internal).
    pub(crate) newly_created_policies: Vec<ServicePolicy>,
    /// The overlap tracker for each entry of `newly_created`, index-aligned
    /// (crate-internal).
    pub(crate) newly_created_trackers: Vec<Arc<OverlapTracker>>,
    /// Instances this generation replaces, retired when it commits
    /// (crate-internal).
    pub(crate) retired_on_commit: Vec<(String, Arc<ErasedService>)>,
    /// Whether commit consumed this generation, disarming the drop rollback.
    committed: bool,
    /// The rollback sink, taken when the rollback spawns.
    rollback: Option<Rollback>,
}

impl PreparedServiceGeneration {
    /// An empty prepared generation for `next_id`, armed with the rollback
    /// sink (crate-internal).
    fn fresh(next_id: u64, state: Arc<Mutex<RegistryState>>, runtime: Handle) -> Self {
        Self {
            candidate: Arc::new(ServiceGeneration::empty(next_id)),
            restarted: BTreeSet::new(),
            newly_created: Vec::new(),
            newly_created_policies: Vec::new(),
            newly_created_trackers: Vec::new(),
            retired_on_commit: Vec::new(),
            committed: false,
            rollback: Some(Rollback { state, runtime }),
        }
    }

    /// Spawn reverse-order rollback of `newly_created` onto the retire task
    /// sink, reserving `draining_instances` synchronously before spawning.
    #[expect(
        clippy::too_many_lines,
        reason = "rollback reserves every counter and cleanup guard before spawning"
    )]
    fn spawn_rollback(&mut self) -> Option<tokio::sync::oneshot::Receiver<()>> {
        if self.committed || self.newly_created.is_empty() {
            return None;
        }
        let rollback = self.rollback.take()?;
        let instances = std::mem::take(&mut self.newly_created);
        let policies = std::mem::take(&mut self.newly_created_policies);
        let trackers = std::mem::take(&mut self.newly_created_trackers);
        for (instance, tracker) in instances.iter().zip(&trackers) {
            tracker.draining_instances.fetch_add(1, Ordering::SeqCst);
            instance.tracker.retire();
        }
        let guards: Vec<DrainingGuard> = trackers.into_iter().map(DrainingGuard::new).collect();
        let cleanup_guards: Vec<CleanupAbortGuard> = instances
            .iter()
            .map(|instance| CleanupAbortGuard::new(&instance.cleanup))
            .collect();
        let (tx, rx) = tokio::sync::oneshot::channel();
        rollback.state.lock().retire_tasks.spawn_on(
            async move {
                // Dependents before leaves: creation ran leaf-first, so the
                // reverse order releases upstream leases in order. Guards
                // are created before spawning so an abort cannot leak a
                // reservation or leave background tasks running; lease
                // draining is bounded, but the stop hook keeps its own
                // progress-extension budget.
                for (((instance, policy), draining), cleanup_guard) in instances
                    .into_iter()
                    .zip(policies)
                    .zip(guards)
                    .zip(cleanup_guards)
                    .rev()
                {
                    let drain_ceiling = add_clamped_duration(Instant::now(), policy.stop_deadline);
                    let outcome =
                        retire::retire_instance(&instance, policy, Some(drain_ceiling), None, cleanup_guard).await;
                    match outcome {
                        StopOutcome::TimedOut { .. } | StopOutcome::Cancelled => draining.abandon(),
                        StopOutcome::Stopped | StopOutcome::Failed(_) => draining.finish(),
                    }
                }
                let _sent = tx.send(());
            },
            &rollback.runtime,
        );
        Some(rx)
    }
}

impl Drop for PreparedServiceGeneration {
    fn drop(&mut self) {
        drop(self.spawn_rollback());
    }
}

/// What `prepare` snapshots from the registry state under the state lock,
/// before any `await` (crate-internal).
struct StateSnapshot {
    /// The committed generation; `None` until the first commit.
    committed: Option<Arc<ServiceGeneration>>,
    /// Startup-migration namespaces already provisioned.
    provisioned: BTreeSet<(&'static str, NamespaceKey)>,
}

/// Per-`prepare` working state (crate-internal).
struct PrepareCtx<'a> {
    /// Snapshot of the committed generation, taken under the state lock
    /// before any `await`.
    committed: Option<Arc<ServiceGeneration>>,
    /// Snapshot of the already-provisioned startup-migration namespaces.
    provisioned: BTreeSet<(&'static str, NamespaceKey)>,
    /// Services whose restart the caller forbids (live request paths).
    retained_closure: &'a BTreeSet<String>,
    /// Cancellation shared with the whole prepare run.
    cancel: &'a CancellationToken,
    /// The candidate generation being built.
    candidate: ServiceGeneration,
    /// The prepared result being accumulated; drives rollback when a failed
    /// prepare drops it.
    prepared: PreparedServiceGeneration,
}

// -----------------------------------------------------------------------------
// ServiceRegistry
// -----------------------------------------------------------------------------

/// The registry that provisions, reloads, and retires service instances.
///
/// Control-plane operations (`provision_startup`, `prepare`, `commit_and_retire`)
/// are serialized by the caller; this type never holds its state lock across
/// an `await` and does not serve requests — the serving generation is read
/// through the handle-bearing types from `handle`.
pub struct ServiceRegistry {
    /// Executor every instance task and retire task is scheduled onto.
    runtime: ServiceRuntime,
    /// Every registered service factory, keyed by its `type:` name, shared
    /// with the caller that registered them (the server composition keeps
    /// the same handle for pipeline-side validation, so each factory object
    /// exists exactly once).
    factories: Arc<ServiceFactoryRegistry>,
    /// Per-service-name overlap bookkeeping, shared with
    /// [`ServiceOverlapView`] clones so serving-path readers never hold the
    /// registry itself.
    overlap: Arc<DashMap<String, Arc<OverlapTracker>>>,
    /// Mutable control-plane state. Shared (`Arc`) so an uncommitted
    /// [`PreparedServiceGeneration`] can spawn its rollback onto the state's
    /// retire task sink when dropped outside a registry method.
    state: Arc<Mutex<RegistryState>>,
    /// The installed metric observer; the first install wins.
    metric_observer: OnceLock<ServiceMetricObserver>,
}

impl ServiceRegistry {
    /// A registry running instance and retire tasks on `runtime`.
    #[must_use]
    pub fn new(runtime: ServiceRuntime, factories: ServiceFactoryRegistry) -> Self {
        Self::shared(runtime, Arc::new(factories))
    }

    /// [`Self::new`], sharing `factories` with its caller instead of taking
    /// exclusive ownership.
    ///
    /// The server composition keeps the same [`Arc<ServiceFactoryRegistry>`]
    /// for pipeline-side `services:` validation while this registry creates
    /// instances through it, so registered factory objects are never
    /// duplicated or lost to a move.
    ///
    /// [`Arc<ServiceFactoryRegistry>`]: std::sync::Arc
    #[must_use]
    pub fn shared(runtime: ServiceRuntime, factories: Arc<ServiceFactoryRegistry>) -> Self {
        Self::shared_with_overlap(runtime, factories, ServiceOverlapView::default())
    }

    /// [`Self::shared`], carrying a caller-owned overlap view instead of a
    /// fresh one.
    ///
    /// The server constructs the view before any registry exists, so admin
    /// endpoints serve it on a services-free server and observe the
    /// counters the lazily constructed registry then shares with it.
    #[must_use]
    pub fn shared_with_overlap(
        runtime: ServiceRuntime,
        factories: Arc<ServiceFactoryRegistry>,
        overlap: ServiceOverlapView,
    ) -> Self {
        Self {
            runtime,
            factories,
            overlap: overlap.overlap,
            state: Arc::new(Mutex::new(RegistryState::default())),
            metric_observer: OnceLock::new(),
        }
    }

    /// Install the metric observer; the first call wins and later calls are
    /// ignored, so repeated wiring from idempotent startup paths cannot
    /// strand events recorded under an earlier observer.
    pub fn set_metric_observer(&self, observer: ServiceMetricObserver) {
        let _existing = self.metric_observer.set(observer);
    }

    /// Report one metric event when an observer is installed.
    fn emit_metric(&self, event: ServiceMetricEvent<'_>) {
        if let Some(observer) = self.metric_observer.get() {
            observer(&event);
        }
    }

    /// Validate a `services:` section against the registered factories,
    /// side-effect-free.
    ///
    /// Delegates to [`ValidatedServices::validate`]; see its documentation
    /// for the full contract.
    ///
    /// # Errors
    ///
    /// Returns the [`ServiceError`] naming the offending instance on any
    /// parse, validation, type, cycle, or depth failure.
    pub fn validate(
        cfg: &ServicesConfig,
        factories: &ServiceFactoryRegistry,
    ) -> Result<ValidatedServices, ServiceError> {
        ValidatedServices::validate(cfg, factories)
    }

    /// Run every referenced service's startup migration, each namespace
    /// exactly once.
    ///
    /// Walks `topological_refs` (the leaf-first closure of what the caller
    /// references); unreferenced declarations in `validated` are skipped.
    /// For each service whose factory declares a
    /// [`StartupMigration`], the migration
    /// runs bounded by the service's `startup_deadline` the first time its
    /// `(factory, namespace)` pair is seen; later services sharing the same
    /// namespace skip it. The migration future borrows its factory-owned
    /// config (frozen `BoxFuture<'_>`), so the control plane polls it inline
    /// under the service runtime's handle (entered on every poll) rather
    /// than spawning it: timers and `Handle::current()` inside the migration
    /// bind to the service runtime, not the caller's ambient context.
    ///
    /// # Errors
    ///
    /// Propagates the factory's [`ServiceError`] when building a migration
    /// fails, the migration's own error when it runs, and
    /// [`ServiceError::StartupFailed`] when it exceeds its deadline.
    pub async fn provision_startup(
        &self,
        validated: &ValidatedServices,
        topological_refs: &[String],
    ) -> Result<(), ServiceError> {
        for name in topological_refs {
            let Some(entry) = validated.entries.get(name) else {
                continue;
            };
            let factory = self.factory_for(entry)?;
            let Some(migration) = factory.startup_migration_erased(entry.config.as_ref())? else {
                continue;
            };
            let namespace = migration.namespace.clone();
            if self.namespace_provisioned(entry.factory_id, &namespace) {
                continue;
            }
            let started = Instant::now();
            let outcome = run_migration(self.runtime.handle(), name, entry.policy.startup_deadline, migration).await;
            self.emit_metric(ServiceMetricEvent::Provision {
                service: name,
                factory: entry.factory_id,
                success: outcome.is_ok(),
                duration_secs: started.elapsed().as_secs_f64(),
            });
            outcome?;
            self.mark_provisioned(entry.factory_id, namespace);
        }
        Ok(())
    }

    /// Build the next service generation against the committed one.
    ///
    /// Walks `topological_refs` leaf-first (the caller passes
    /// [`ValidatedServices::topological_closure`] output). For each service:
    /// startup migrations never run here — a migration-bearing service whose
    /// namespace was never provisioned fails with
    /// [`ServiceError::RestartRequired`]. A service that was live in the
    /// committed generation is reused as the same instance whenever the
    /// factory and config are unchanged and no declared dependency was
    /// restarted; anything else is rebuilt, which cascades restarts to
    /// dependents and respects `retained_closure` plus the overlap and
    /// abandonment bounds. On any failure — or when the returned
    /// [`PreparedServiceGeneration`] is dropped without committing — every
    /// instance this call created is stopped and cleared in reverse creation
    /// order (dependents before leaves).
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::RestartRequired`] for an unprovisioned
    /// migration namespace, a reached `max_abandoned_instances` cap, a
    /// restart inside `retained_closure`, or a live restart at
    /// `max_overlapping_instances` of one; [`ServiceError::OverlapLimit`]
    /// when the overlapping-instance bound is hit;
    /// [`ServiceError::Cancelled`] when `cancel` fires (including during a
    /// create, whose cleanup scope is cancelled immediately); and the
    /// factory's error when a create fails or exceeds `startup_deadline`.
    pub async fn prepare(
        &self,
        validated: ValidatedServices,
        topological_refs: &[String],
        retained_closure: &BTreeSet<String>,
        cancel: &CancellationToken,
    ) -> Result<PreparedServiceGeneration, ServiceError> {
        let snapshot = self.snapshot();
        let next_id = snapshot.committed.as_ref().map_or(0, |generation| generation.id + 1);
        let mut ctx = PrepareCtx {
            committed: snapshot.committed,
            provisioned: snapshot.provisioned,
            retained_closure,
            cancel,
            candidate: ServiceGeneration::empty(next_id),
            prepared: PreparedServiceGeneration::fresh(next_id, Arc::clone(&self.state), self.runtime.handle().clone()),
        };
        let mut remaining = validated.entries;
        for name in topological_refs {
            let Some(entry) = remaining.remove(name) else {
                continue;
            };
            if let Err(err) = self.prepare_one(&mut ctx, name, entry).await {
                if let Some(done) = ctx.prepared.spawn_rollback() {
                    let _waited = done.await;
                }
                return Err(err);
            }
        }
        ctx.prepared.candidate = Arc::new(ctx.candidate);
        Ok(ctx.prepared)
    }

    /// Commit `prepared` as the serving generation and retire what it
    /// replaced or removed.
    ///
    /// Disarms the drop rollback first, then swaps the committed generation
    /// under the state lock. Reuse is recorded here — for every candidate
    /// entry that was not restarted and was already live — so a failed or
    /// rolled-back reload never increments the reuse metric. Every committed
    /// service's overlap counts are published, then every instance the
    /// candidate replaced (recorded in `prepared.retired_on_commit`) and
    /// every name that left the serving generation entirely starts its
    /// drain-gated retirement on the retire task sink: the overlap counter
    /// marks it draining synchronously (so an immediately following
    /// [`Self::prepare`] sees the overlap), its lease tracker retires, and
    /// the spawned task waits for the last handle to drop before running the
    /// stop hook inside the instance's stop budget. A replaced instance's
    /// own dependencies stay live until its payload clears, so retirements
    /// drain in reverse topological order without a topological pass here.
    pub fn commit_and_retire(&self, mut prepared: PreparedServiceGeneration) {
        prepared.committed = true;
        let replaced = std::mem::take(&mut prepared.retired_on_commit);
        let old = self.swap_committed(Arc::clone(&prepared.candidate));
        let retiring = retiring_instances(replaced, old.as_deref(), &prepared.candidate);
        let (mut waiters, mut senders) = retirement_channels(&retiring, old.as_deref());
        for (name, entry) in prepared.candidate.iter() {
            if old.as_ref().is_some_and(|generation| generation.contains(name)) && !prepared.restarted.contains(name) {
                self.emit_metric(ServiceMetricEvent::Reused {
                    service: name,
                    factory: entry.factory_id(),
                });
            }
            let (draining, abandoned) = self.overlap_counts(name);
            self.emit_metric(ServiceMetricEvent::Overlap {
                service: name,
                draining,
                abandoned,
            });
        }
        for (name, instance, policy) in retiring {
            let waiters = waiters.remove(&name).unwrap_or_default();
            let done = senders.remove(&name).unwrap_or_default();
            self.spawn_retire(&name, instance, policy, None, (waiters, done));
        }
    }

    /// Retire the committed generation and await every pending retirement,
    /// bounded by `remaining`.
    ///
    /// Marks every live instance retired — its overlap counter draining
    /// synchronously and its lease tracker retired — with the process
    /// shutdown deadline as each retirement's ceiling: both the lease drain
    /// and the stop sequence are clamped to it. Joining the retire task sink
    /// (including tasks an earlier reload or rollback left in it) is bounded
    /// by the same deadline, so a leaked handle or a hung stop can never
    /// wedge process exit.
    pub async fn shutdown(&self, remaining: Duration) {
        let deadline = add_clamped_duration(Instant::now(), remaining);
        let committed = self.state.lock().committed.take();
        if let Some(generation) = committed {
            let mut retiring: Vec<(String, Arc<ErasedService>, ServicePolicy)> = generation
                .entries
                .iter()
                .map(|(name, entry)| (name.clone(), Arc::clone(&entry.instance), entry.policy))
                .collect();
            sort_retiring(&mut retiring, Some(&generation));
            let (mut waiters, mut senders) = retirement_channels(&retiring, Some(&generation));
            for (name, instance, policy) in retiring {
                let waiters = waiters.remove(&name).unwrap_or_default();
                let done = senders.remove(&name).unwrap_or_default();
                self.spawn_retire(&name, instance, policy, Some(deadline), (waiters, done));
            }
        }
        poll_on_runtime(self.runtime.handle(), retire::join_retire_tasks(&self.state, deadline)).await;
    }

    /// Prepare one service: guards, classification against the committed
    /// generation, and (re)creation.
    #[expect(
        clippy::too_many_lines,
        reason = "the guard snapshot, metric emission, and classification stay in one linear path"
    )]
    async fn prepare_one(
        &self,
        ctx: &mut PrepareCtx<'_>,
        name: &str,
        entry: ValidatedEntry,
    ) -> Result<(), ServiceError> {
        let factory = self.factory_for(&entry)?;
        migration_guard(&ctx.provisioned, name, &entry, factory)
            .inspect_err(|_| self.emit_restart_blocked(name, "restart_required"))?;
        let tracker = self.tracker_for(name);
        let (abandoned, draining) = tracker.snapshot();
        self.abandoned_guard(name, entry.policy, abandoned)?;
        let old = ctx
            .committed
            .as_ref()
            .and_then(|generation| generation.entries.get(name))
            .cloned();
        let restart = old
            .as_ref()
            .is_none_or(|live| needs_restart(&entry, live, factory, &ctx.prepared.restarted));
        if let Some(old_entry) = &old
            && !restart
        {
            record_reuse(ctx, name, &entry, old_entry);
            return Ok(());
        }
        if old.is_some() {
            retained_guard(ctx.retained_closure, name)
                .inspect_err(|_| self.emit_restart_blocked(name, "restart_required"))?;
        }
        self.overlap_guard(name, entry.policy, usize::from(old.is_some()), draining)?;
        let policy = entry.policy;
        let instance = self.create_instance(name, entry, &ctx.candidate, ctx.cancel).await?;
        record_created(ctx, name, (instance, policy, tracker), old.as_ref());
        Ok(())
    }

    /// Report a blocked reload for `name` with the fixed `reason` token.
    fn emit_restart_blocked(&self, service: &str, reason: &'static str) {
        self.emit_metric(ServiceMetricEvent::RestartBlocked { service, reason });
    }

    /// Build one service instance, racing the factory against the policy's
    /// startup deadline and `cancel`.
    ///
    /// On cancellation, failure, timeout, or future drop the instance's
    /// cleanup scope is cancelled immediately, so tasks a factory spawned
    /// inside `create` cannot outlive the interrupted attempt.
    async fn create_instance(
        &self,
        name: &str,
        entry: ValidatedEntry,
        candidate: &ServiceGeneration,
        cancel: &CancellationToken,
    ) -> Result<Arc<ErasedService>, ServiceError> {
        let deps = dependency_table(&entry.deps, &candidate.entries);
        let ctx = ServiceCtx::new(self.runtime.handle().clone(), CleanupScope::new()).with_dependencies(deps);
        let created = self.race_create(name, &entry, &ctx, cancel).await?;
        let dep_names: BTreeSet<String> = entry.deps.keys().cloned().collect();
        Ok(Arc::new(created.with_metadata(entry.config, dep_names)))
    }

    /// Race one factory `create` against the startup deadline and
    /// cancellation, polling both futures under the service runtime's
    /// handle so timers and `Handle::current()` inside `create` bind to it,
    /// not the caller's ambient context.
    #[expect(
        clippy::too_many_lines,
        reason = "the timed select keeps create, deadline, cancellation, and drop cleanup in one place"
    )]
    async fn race_create(
        &self,
        name: &str,
        entry: &ValidatedEntry,
        ctx: &ServiceCtx,
        cancel: &CancellationToken,
    ) -> Result<ErasedService, ServiceError> {
        let factory = self.factory_for(entry)?;
        let mut cleanup_guard = CreateCleanupGuard {
            cleanup: Some(ctx.cleanup().clone()),
            runtime: self.runtime.handle().clone(),
            policy: entry.policy,
            state: Arc::clone(&self.state),
        };
        let deadline = entry.policy.startup_deadline;
        let create_fut = factory.create_erased(entry.config.as_ref(), ctx);
        let started = Instant::now();
        let outcome = tokio::select! {
            biased;
            () = poll_on_runtime(self.runtime.handle(), cancel.cancelled()) => {
                Err(ServiceError::Cancelled)
            }
            created = poll_on_runtime(
                self.runtime.handle(),
                async move { timeout(deadline, create_fut).await },
            ) => match created {
                Ok(Ok(instance)) => Ok(instance),
                Ok(Err(err)) => Err(err),
                Err(_elapsed) => Err(ServiceError::StartupFailed {
                    name: name.to_owned(),
                    reason: ServiceReason::Other,
                }),
            }
        };
        if outcome.is_ok() {
            cleanup_guard.cleanup = None;
        }
        self.emit_metric(ServiceMetricEvent::Startup {
            service: name,
            factory: entry.factory_id,
            result: match &outcome {
                Ok(_) => "success",
                Err(ServiceError::Cancelled) => "cancelled",
                Err(_) => "failure",
            },
            duration_secs: started.elapsed().as_secs_f64(),
        });
        outcome
    }

    /// Reject a service whose abandoned instances reached the configured cap.
    fn abandoned_guard(&self, name: &str, policy: ServicePolicy, abandoned: usize) -> Result<(), ServiceError> {
        if abandoned >= policy.max_abandoned_instances {
            self.emit_restart_blocked(name, "restart_required");
            return Err(ServiceError::RestartRequired {
                reason: format!("service '{name}' is at max_abandoned_instances ({abandoned})"),
            });
        }
        Ok(())
    }

    /// Enforce the overlap bound before constructing a new instance of
    /// `name`, where `live` counts the instance still serving in the
    /// committed generation.
    fn overlap_guard(
        &self,
        name: &str,
        policy: ServicePolicy,
        live: usize,
        draining: usize,
    ) -> Result<(), ServiceError> {
        if live == 1 && policy.max_overlapping_instances == 1 {
            self.emit_restart_blocked(name, "restart_required");
            return Err(ServiceError::RestartRequired {
                reason: format!("service '{name}' allows one instance; a live restart needs a process restart"),
            });
        }
        if live + draining >= policy.max_overlapping_instances {
            self.emit_restart_blocked(name, "overlap");
            return Err(ServiceError::OverlapLimit {
                name: name.to_owned(),
                max: policy.max_overlapping_instances,
            });
        }
        Ok(())
    }

    /// The overlap tracker for `name`, creating an empty one on first use.
    fn tracker_for(&self, name: &str) -> Arc<OverlapTracker> {
        let entry = self
            .overlap
            .entry(name.to_owned())
            .or_insert_with(|| Arc::new(OverlapTracker::default()));
        Arc::clone(entry.value())
    }

    /// The erased factory for `entry`, failing closed when it is no longer
    /// registered.
    fn factory_for(&self, entry: &ValidatedEntry) -> Result<&dyn ErasedFactory, ServiceError> {
        self.factories.get(entry.factory_id).ok_or_else(|| {
            ServiceError::Config(format!(
                "service factory '{}' is no longer registered",
                entry.factory_id
            ))
        })
    }

    /// Briefly lock the state and snapshot what `prepare` needs: the
    /// committed generation and the provisioned namespaces. The lock is
    /// never held across an `await`.
    fn snapshot(&self) -> StateSnapshot {
        let state = self.state.lock();
        StateSnapshot {
            committed: state.committed.clone(),
            provisioned: state.provisioned_namespaces.clone(),
        }
    }

    /// Whether `(factory_id, namespace)` was already provisioned.
    fn namespace_provisioned(&self, factory_id: &'static str, namespace: &NamespaceKey) -> bool {
        self.state
            .lock()
            .provisioned_namespaces
            .contains(&(factory_id, namespace.clone()))
    }

    /// Record `(factory_id, namespace)` as provisioned.
    fn mark_provisioned(&self, factory_id: &'static str, namespace: NamespaceKey) {
        self.state.lock().provisioned_namespaces.insert((factory_id, namespace));
    }

    /// Swap `candidate` in as the committed generation, returning the old one.
    fn swap_committed(&self, candidate: Arc<ServiceGeneration>) -> Option<Arc<ServiceGeneration>> {
        self.state.lock().committed.replace(candidate)
    }

    /// Spawn one instance's retirement onto the retire task sink: mark it
    /// draining synchronously (so an immediately following prepare sees the
    /// overlap), retire its lease tracker, wait for any retiring dependents
    /// to finish, then run the drain-gated teardown bounded by
    /// `outer_ceiling` (the process shutdown deadline, or `None` for reload
    /// retirement, which waits for leases unbounded).
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "the retirement task carries its ordering edges, cleanup guard, deadline, and observer"
    )]
    fn spawn_retire(
        &self,
        name: &str,
        instance: Arc<ErasedService>,
        policy: ServicePolicy,
        outer_ceiling: Option<Instant>,
        order: RetirementOrder,
    ) {
        let (waiters, done) = order;
        let tracker = self.tracker_for(name);
        tracker.draining_instances.fetch_add(1, Ordering::SeqCst);
        self.emit_metric(ServiceMetricEvent::Overlap {
            service: name,
            draining: tracker.draining_instances.load(Ordering::SeqCst),
            abandoned: tracker.abandoned_instances.load(Ordering::SeqCst),
        });
        let draining = DrainingGuard::new(tracker);
        let cleanup_guard = CleanupAbortGuard::new(&instance.cleanup);
        instance.tracker.retire();
        let observer = self.metric_observer.get().cloned();
        let handle = self.runtime.handle().clone();
        let name = name.to_owned();
        self.state.lock().retire_tasks.spawn_on(
            async move {
                // Declared dependents retire first even when they hold no
                // lease on this instance; a dropped sender means the
                // dependent finished or was aborted at the deadline.
                for waiter in waiters {
                    if let Some(deadline) = outer_ceiling {
                        let _waited = tokio::time::timeout_at(deadline.into(), waiter).await;
                    } else {
                        let _waited = waiter.await;
                    }
                }
                retire::retire_with_accounting(
                    name,
                    instance,
                    policy,
                    draining,
                    outer_ceiling,
                    cleanup_guard,
                    observer,
                )
                .await;
                drop(done);
            },
            &handle,
        );
    }

    /// The `(draining, abandoned)` overlap counts for the service `name`.
    ///
    /// Lock-free — the counters are atomics, so serving-path readers
    /// (readiness, the services API) never contend on registry state.
    /// Unknown names report `(0, 0)`.
    #[must_use]
    pub fn overlap_counts(&self, name: &str) -> (usize, usize) {
        overlap_counts(&self.overlap, name)
    }

    /// Overlap views for service names that are absent from `generation` but
    /// still have draining or abandoned instances, sorted by name.
    ///
    /// A name only in the overlap map is a removed or fully replaced service
    /// whose old instances have not finished retiring yet.
    #[must_use]
    pub fn retiring_only_views(&self, generation: &ServiceGeneration) -> Vec<RetiringServiceView> {
        retiring_only_views(&self.overlap, generation)
    }

    /// A cloneable, lock-free view of this registry's overlap counters, for
    /// serving-path readers (readiness, the services API) that must not hold
    /// the registry itself.
    #[must_use]
    pub fn overlap_view(&self) -> ServiceOverlapView {
        ServiceOverlapView {
            overlap: Arc::clone(&self.overlap),
        }
    }
}

// -----------------------------------------------------------------------------
// ServiceOverlapView, ServiceView, ServiceSnapshot
// -----------------------------------------------------------------------------

/// Cloneable, lock-free view of the registry's per-service overlap counters:
/// draining and abandoned instances across reloads and shutdown (crate-internal
/// shared with `ServiceRegistry` through one map).
///
/// Serving-path readers hold one of these (via
/// [`ServiceRegistry::overlap_view`]) instead of the registry: the counters
/// are atomics in a sharded map, so reads never contend on registry state and
/// never observe a lock.
#[derive(Clone)]
pub struct ServiceOverlapView {
    /// The registry's overlap counters, shared by reference.
    overlap: Arc<DashMap<String, Arc<OverlapTracker>>>,
}

impl ServiceOverlapView {
    /// An empty view over its own overlap map, ready to share with a
    /// [`ServiceRegistry`] through [`ServiceRegistry::shared_with_overlap`].
    ///
    /// Serving-path holders (the server's admin wiring) can keep this before
    /// any registry exists, so `GET /api/services` works on a services-free
    /// server and observes counters the first-constructed registry creates.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The `(draining, abandoned)` overlap counts for the service `name`;
    /// `(0, 0)` for unknown names.
    #[must_use]
    pub fn counts(&self, name: &str) -> (usize, usize) {
        overlap_counts(&self.overlap, name)
    }

    /// Overlap views for service names that are absent from `generation` but
    /// still have draining or abandoned instances, sorted by name.
    #[must_use]
    pub fn retiring_only_views(&self, generation: &ServiceGeneration) -> Vec<RetiringServiceView> {
        retiring_only_views(&self.overlap, generation)
    }

    /// One serving-wide snapshot of `generation`, as the services API and
    /// readiness report it.
    ///
    /// `usage` maps a service name to the pipeline names that reference it;
    /// a service no pipeline references reports an empty set. `now` stamps
    /// heartbeat staleness against each entry's `health_max_age`.
    #[must_use]
    pub fn snapshot(
        &self,
        generation: &ServiceGeneration,
        usage: &BTreeMap<String, BTreeSet<String>>,
        now: Instant,
    ) -> ServiceSnapshot {
        let inputs = SnapshotInputs {
            dependents: &dependents_by_name(generation),
            usage,
            now,
        };
        let mut services: Vec<ServiceView> = generation
            .iter()
            .map(|(name, entry)| self.service_view(name, entry, &inputs))
            .collect();
        services.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        ServiceSnapshot {
            generation: generation.id,
            services,
            retiring_only: self.retiring_only_views(generation),
        }
    }

    /// One entry's serving view (crate-internal).
    fn service_view(&self, name: &str, entry: &ServiceEntry, inputs: &SnapshotInputs<'_>) -> ServiceView {
        let health = entry.snapshot();
        let (draining_instances, abandoned_instances) = self.counts(name);
        ServiceView {
            name: name.to_owned(),
            type_name: entry.type_name().to_owned(),
            health,
            stale: health.is_stale(inputs.now, entry.policy.health_max_age),
            policy: entry.policy,
            created_generation: entry.created_generation,
            pipelines: inputs.usage.get(name).cloned().unwrap_or_default(),
            dependencies: entry.dependencies().clone(),
            dependents: inputs.dependents.get(name).cloned().unwrap_or_default(),
            draining_instances,
            abandoned_instances,
        }
    }
}

impl Default for ServiceOverlapView {
    /// An empty view over a fresh overlap map.
    fn default() -> Self {
        Self {
            overlap: Arc::new(DashMap::new()),
        }
    }
}

/// What one snapshot build reads besides the generation itself
/// (crate-internal).
struct SnapshotInputs<'a> {
    /// Dependents by service name: for every live entry, each declared
    /// dependency maps to the set of names that declared it.
    dependents: &'a BTreeMap<String, BTreeSet<String>>,
    /// Pipeline names by referencing service name.
    usage: &'a BTreeMap<String, BTreeSet<String>>,
    /// The instant heartbeat staleness is measured against.
    now: Instant,
}

/// Read-only observability view of one live service, as the services API
/// reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceView {
    /// The service's configured name.
    pub name: String,
    /// The payload type name, for diagnostics.
    pub type_name: String,
    /// The service's current health and how fresh that answer is.
    pub health: HealthSnapshot,
    /// Whether `health` is stale against the entry's `health_max_age`.
    pub stale: bool,
    /// The effective operating policy for this instance.
    pub policy: ServicePolicy,
    /// Generation id in which this instance was created.
    pub created_generation: u64,
    /// Pipeline names referencing this service.
    pub pipelines: BTreeSet<String>,
    /// Dependency names this instance declared in `validate_config`.
    pub dependencies: BTreeSet<String>,
    /// Live services that declared this one as a dependency.
    pub dependents: BTreeSet<String>,
    /// Old-generation instances currently draining (retired but not yet
    /// fully stopped).
    pub draining_instances: usize,
    /// Retiring instances that hit their stop budget without finishing and
    /// are kept alive only by outstanding leases.
    pub abandoned_instances: usize,
}

/// One serving-wide snapshot of the service registry: every live service's
/// view plus the retiring-only overlap views, as the services API and
/// readiness report them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServiceSnapshot {
    /// The snapshot's serving generation id.
    pub generation: u64,
    /// Views of the live services, sorted by name.
    pub services: Vec<ServiceView>,
    /// Removed services absent from the serving generation that still have
    /// draining or abandoned instances.
    pub retiring_only: Vec<RetiringServiceView>,
}

// -----------------------------------------------------------------------------
// Free helpers
// -----------------------------------------------------------------------------

/// Cancels a creation [`CleanupScope`] and drains its tasks on drop unless
/// disarmed after `create_erased` succeeds.
///
/// Dropping `prepare` mid-`create` must not leak a factory's background
/// tasks: the guard schedules the scope's bounded `cancel → drain → stop`
/// teardown on the registry's retire task sink, so an uncooperative task is
/// aborted at the policy's stop deadline and shutdown can still join the
/// cleanup.
struct CreateCleanupGuard {
    /// Scope to tear down on drop; `None` once ownership transfers to
    /// [`ErasedService`].
    cleanup: Option<CleanupScope>,
    /// Runtime the cleanup task runs on.
    runtime: Handle,
    /// Policy bounding the cleanup drain and stop.
    policy: ServicePolicy,
    /// Registry state whose retire task sink tracks the cleanup task.
    state: Arc<Mutex<RegistryState>>,
}

impl Drop for CreateCleanupGuard {
    fn drop(&mut self) {
        let Some(cleanup) = self.cleanup.take() else {
            return;
        };
        let runtime = self.runtime.clone();
        let policy = self.policy;
        self.state.lock().retire_tasks.spawn_on(
            async move {
                let outer = CancellationToken::new();
                let _outcome = cleanup
                    .shutdown_and_stop(
                        |_ctx: StopContext| async { Ok::<(), StopError>(()) },
                        policy,
                        &outer,
                        None,
                    )
                    .await;
            },
            &runtime,
        );
    }
}

/// The lock-free `(draining, abandoned)` overlap counts for `name` in
/// `overlap`; `(0, 0)` for unknown names (crate-internal).
fn overlap_counts(overlap: &DashMap<String, Arc<OverlapTracker>>, name: &str) -> (usize, usize) {
    overlap.get(name).map_or((0, 0), |tracker| {
        (
            tracker.draining_instances.load(Ordering::SeqCst),
            tracker.abandoned_instances.load(Ordering::SeqCst),
        )
    })
}

/// Overlap views for names in `overlap` that are absent from `generation` but
/// still have draining or abandoned instances, sorted by name
/// (crate-internal).
fn retiring_only_views(
    overlap: &DashMap<String, Arc<OverlapTracker>>,
    generation: &ServiceGeneration,
) -> Vec<RetiringServiceView> {
    let mut views: Vec<RetiringServiceView> = overlap
        .iter()
        .filter_map(|entry| {
            let name = entry.key();
            if generation.contains(name) {
                return None;
            }
            let tracker = entry.value();
            let (draining_instances, abandoned_instances) = (
                tracker.draining_instances.load(Ordering::SeqCst),
                tracker.abandoned_instances.load(Ordering::SeqCst),
            );
            (draining_instances > 0 || abandoned_instances > 0).then(|| RetiringServiceView {
                name: name.clone(),
                draining_instances,
                abandoned_instances,
            })
        })
        .collect();
    views.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    views
}

/// Dependents by service name: for every live entry, each declared dependency
/// maps to the set of names that declared it (crate-internal).
fn dependents_by_name(generation: &ServiceGeneration) -> BTreeMap<String, BTreeSet<String>> {
    let mut dependents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, entry) in generation.iter() {
        for dependency in entry.dependencies() {
            dependents
                .entry(dependency.clone())
                .or_default()
                .insert(name.to_owned());
        }
    }
    dependents
}

/// Poll `fut` with `handle` entered on every poll (crate-internal).
///
/// `tokio::time::timeout` registers its timer and any `Handle::current()`
/// inside a factory's future bind to whatever runtime context is entered
/// when the future is first polled. During hot reload the caller may be a
/// temporary watcher runtime, and CLI startup may poll from a non-Tokio
/// thread, so every registry-driven future is polled under the
/// [`ServiceRuntime`] handle instead of the
/// caller's ambient context.
async fn poll_on_runtime<F: Future + Send>(handle: &Handle, fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    std::future::poll_fn(|cx| {
        let _guard = handle.enter();
        fut.as_mut().poll(cx)
    })
    .await
}

/// Reject a service whose startup-migration namespace was never provisioned.
///
/// `prepare` never runs migrations: it only checks that `provision_startup`
/// already provisioned the namespace the factory declares.
fn migration_guard(
    provisioned: &BTreeSet<(&'static str, NamespaceKey)>,
    name: &str,
    entry: &ValidatedEntry,
    factory: &dyn ErasedFactory,
) -> Result<(), ServiceError> {
    let Some(migration) = factory.startup_migration_erased(entry.config.as_ref())? else {
        return Ok(());
    };
    if !provisioned.contains(&(entry.factory_id, migration.namespace.clone())) {
        return Err(ServiceError::RestartRequired {
            reason: format!(
                "service '{name}' declares startup migration namespace '{}' that was never provisioned",
                migration.namespace.as_str()
            ),
        });
    }
    Ok(())
}

/// Reject restarting a service the caller must keep serving.
fn retained_guard(retained_closure: &BTreeSet<String>, name: &str) -> Result<(), ServiceError> {
    if retained_closure.contains(name) {
        return Err(ServiceError::RestartRequired {
            reason: format!("service '{name}' must be restarted but is in the retained closure"),
        });
    }
    Ok(())
}

/// Whether the live `old` entry must be rebuilt for the new `entry`.
///
/// A `type:` change restarts without consulting `classify_change` (two
/// factories may share a payload type); a restarted declared dependency
/// cascades; anything else defers to the factory's classification, failing
/// closed to a restart when the old instance carries no factory config.
fn needs_restart(
    entry: &ValidatedEntry,
    old: &ServiceEntry,
    factory: &dyn ErasedFactory,
    restarted: &BTreeSet<String>,
) -> bool {
    if old.instance.factory_id != entry.factory_id {
        return true;
    }
    if entry.deps.keys().any(|dep| restarted.contains(dep)) {
        return true;
    }
    old.instance
        .factory_config
        .as_ref()
        .is_none_or(|config| factory.classify_erased(config.as_ref(), entry.config.as_ref()) == ConfigChange::Restart)
}

/// Record an unchanged service: reuse the committed instance under the new
/// policy, keeping its original creation generation.
fn record_reuse(ctx: &mut PrepareCtx<'_>, name: &str, entry: &ValidatedEntry, old: &ServiceEntry) {
    ctx.candidate.entries.insert(
        name.to_owned(),
        ServiceEntry {
            instance: Arc::clone(&old.instance),
            policy: entry.policy,
            created_generation: old.created_generation,
        },
    );
}

/// Record a newly built service in the candidate and the prepared result:
/// it is owned by the rollback until committed, and the instance it replaces
/// is retired on commit.
fn record_created(
    ctx: &mut PrepareCtx<'_>,
    name: &str,
    created: (Arc<ErasedService>, ServicePolicy, Arc<OverlapTracker>),
    old: Option<&ServiceEntry>,
) {
    let (instance, policy, tracker) = created;
    ctx.prepared.newly_created.push(Arc::clone(&instance));
    ctx.prepared.newly_created_policies.push(policy);
    ctx.prepared.newly_created_trackers.push(tracker);
    ctx.candidate.entries.insert(
        name.to_owned(),
        ServiceEntry {
            instance,
            policy,
            created_generation: ctx.candidate.id,
        },
    );
    ctx.prepared.restarted.insert(name.to_owned());
    if let Some(old) = old {
        ctx.prepared
            .retired_on_commit
            .push((name.to_owned(), Arc::clone(&old.instance)));
    }
}

/// Build the per-`create` dependency table: the candidate's instances for
/// exactly the declared dependencies.
fn dependency_table(
    deps: &BTreeMap<String, (TypeId, &'static str)>,
    entries: &HashMap<String, ServiceEntry>,
) -> DependencyInstances {
    deps.keys()
        .filter_map(|dep| entries.get(dep).map(|entry| (dep.clone(), Arc::clone(&entry.instance))))
        .collect()
}

/// Drive one startup migration inside its policy's startup deadline, polling
/// under the service runtime's handle so timers and `Handle::current()`
/// inside the migration bind to it.
async fn run_migration(
    handle: &Handle,
    name: &str,
    deadline: Duration,
    migration: StartupMigration<'_>,
) -> Result<(), ServiceError> {
    let run = migration.run;
    match poll_on_runtime(handle, async move { timeout(deadline, run).await }).await {
        Ok(result) => result,
        Err(_elapsed) => Err(ServiceError::StartupFailed {
            name: name.to_owned(),
            reason: ServiceReason::Other,
        }),
    }
}

/// The instances a commit retires, with the policy that governed them
/// (crate-internal): those `replaced` (the candidate rebuilt them, recorded
/// by prepare) plus every name that left the serving generation entirely
/// (absent from the candidate), ordered dependents before dependencies.
fn retiring_instances(
    replaced: Vec<(String, Arc<ErasedService>)>,
    old: Option<&ServiceGeneration>,
    candidate: &ServiceGeneration,
) -> Vec<(String, Arc<ErasedService>, ServicePolicy)> {
    let mut retiring: Vec<(String, Arc<ErasedService>, ServicePolicy)> = Vec::new();
    for (name, instance) in replaced {
        let policy = old
            .and_then(|generation| generation.entries.get(&name).map(|entry| entry.policy))
            .unwrap_or_default();
        retiring.push((name, instance, policy));
    }
    if let Some(generation) = old {
        for (name, entry) in &generation.entries {
            if !candidate.entries.contains_key(name) {
                retiring.push((name.clone(), Arc::clone(&entry.instance), entry.policy));
            }
        }
    }
    sort_retiring(&mut retiring, old);
    retiring
}

/// Order `retiring` dependents before their dependencies using the declared
/// dependency graph, independent of retained handles (crate-internal).
///
/// Depth is the longest path to a dependency; dependents have a greater
/// depth than their dependencies, so sorting by descending depth stops
/// dependents first. Names absent from `generation` sort last.
fn sort_retiring(retiring: &mut [(String, Arc<ErasedService>, ServicePolicy)], generation: Option<&ServiceGeneration>) {
    let Some(generation) = generation else {
        retiring.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        return;
    };
    let mut memo = HashMap::new();
    let mut depths = BTreeMap::new();
    for (name, ..) in retiring.iter() {
        let depth = retirement_depth(name, &generation.entries, &mut memo);
        depths.insert(name.clone(), depth);
    }
    retiring.sort_by(|left, right| {
        let left_depth = depths.get(&left.0).copied().unwrap_or(0);
        let right_depth = depths.get(&right.0).copied().unwrap_or(0);
        right_depth.cmp(&left_depth).then_with(|| left.0.cmp(&right.0))
    });
}

/// Build dependent-completion channels for `retiring` (crate-internal).
///
/// For every declared edge from a retiring dependent to a retiring
/// dependency, one oneshot sender is held by the dependent's retirement task
/// and its receiver by the dependency's task. The dependency waits for all
/// such receivers before stopping, so declared ordering holds even when the
/// dependent dropped its handle after `create`.
fn retirement_channels(
    retiring: &[(String, Arc<ErasedService>, ServicePolicy)],
    generation: Option<&ServiceGeneration>,
) -> RetirementChannels {
    let names: BTreeSet<String> = retiring.iter().map(|(name, ..)| name.clone()).collect();
    let mut waiters: BTreeMap<String, RetireReceivers> = BTreeMap::new();
    let mut senders: BTreeMap<String, RetireSenders> = BTreeMap::new();
    let Some(generation) = generation else {
        return (waiters, senders);
    };
    for (name, ..) in retiring {
        let Some(entry) = generation.entries.get(name) else {
            continue;
        };
        for dependency in entry.dependencies() {
            if !names.contains(dependency) {
                continue;
            }
            let (tx, rx) = tokio::sync::oneshot::channel();
            senders.entry(name.clone()).or_default().push(tx);
            waiters.entry(dependency.clone()).or_default().push(rx);
        }
    }
    (waiters, senders)
}

/// Longest dependency path from `name` within `entries` (crate-internal).
fn retirement_depth(name: &str, entries: &HashMap<String, ServiceEntry>, memo: &mut HashMap<String, usize>) -> usize {
    if let Some(depth) = memo.get(name) {
        return *depth;
    }
    let depth = entries.get(name).map_or(0, |entry| {
        entry
            .dependencies()
            .iter()
            .filter(|dependency| entries.contains_key(*dependency))
            .map(|dependency| 1 + retirement_depth(dependency, entries, memo))
            .max()
            .unwrap_or(0)
    });
    memo.insert(name.to_owned(), depth);
    depth
}

/// Read-only observability view of one service name whose old instances are
/// retiring outside the serving generation.
///
/// Sourced from the registry's lock-free overlap counters, so serving-path
/// readers never contend on registry state. A name appears here (through
/// [`ServiceRegistry::retiring_only_views`] or
/// [`ServiceOverlapView::retiring_only_views`]) only while it has draining or
/// abandoned instances and is absent from the live serving view.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct RetiringServiceView {
    /// The retiring service's configured name.
    pub name: String,
    /// Old-generation instances currently draining (retired but not yet
    /// fully stopped).
    pub draining_instances: usize,
    /// Retiring instances that hit their stop budget without finishing and
    /// are kept alive only by outstanding leases.
    pub abandoned_instances: usize,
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
    clippy::too_many_lines,
    reason = "tests use unwrap/expect/indexing/panic for brevity; `create` keeps the frozen RPITIT signature and tests exceed the function-size lint"
)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use praxis_core::config::{ServiceInstanceConfig, ServicePolicyOverrides};
    use serde::{Deserialize, Serialize};
    use tokio::time::sleep;

    use super::*;
    use crate::service::{
        RuntimeMode, Service, ServiceDeps, ServiceFactory, ServiceHandle, ServiceHealth,
        test_service::{TestEvent, TestService, TestServiceControl, TestServiceFactory},
    };

    /// Recorder shared by the `probe` factories.
    #[derive(Default)]
    struct ProbeShared {
        /// Config values in creation order.
        created: Mutex<Vec<u32>>,
        /// Config values in stop order.
        stopped: Mutex<Vec<u32>>,
        /// Config values in payload-drop order.
        dropped: Mutex<Vec<u32>>,
        /// Payload addresses by `(dependent value, dependency name)`.
        dep_addresses: Mutex<BTreeMap<(u32, String), usize>>,
        /// Errors from resolving the never-declared `undeclared` dependency.
        undeclared: Mutex<Vec<ServiceError>>,
        /// Set when a hanging `create`'s [`ServiceCtx`] cancellation token fires.
        hang_cancelled: AtomicBool,
    }

    /// Payload of the `probe` and `alt_probe` factories: records its own drop.
    struct ProbePayload {
        /// Config value carried into the payload, used as its label.
        value: u32,
        /// Shared recorder the drop lands in.
        shared: Arc<ProbeShared>,
    }

    impl Drop for ProbePayload {
        fn drop(&mut self) {
            self.shared.dropped.lock().push(self.value);
        }
    }

    /// Config of the `probe` and `alt_probe` factories.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct ProbeConfig {
        /// Value that classifies changes and labels payloads.
        value: u32,
        /// Names of the instances this one depends on.
        #[serde(default)]
        deps: Vec<String>,
        /// Makes `create` fail.
        #[serde(default)]
        fail: bool,
        /// Makes `create` never complete.
        #[serde(default)]
        hang: bool,
    }

    /// The `probe` factory: records creation, stops, drops, and dependency
    /// resolution into a shared recorder.
    struct ProbeFactory {
        /// Shared recorder.
        shared: Arc<ProbeShared>,
        /// Set whenever `classify_change` runs.
        classify_called: Arc<AtomicBool>,
    }

    impl ServiceFactory for ProbeFactory {
        type Config = ProbeConfig;
        type Service = ProbePayload;

        fn create<'a>(
            &'a self,
            cfg: &'a ProbeConfig,
            ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<ProbePayload>, ServiceError>> + Send + 'a {
            let shared = Arc::clone(&self.shared);
            async move {
                if cfg.hang {
                    let ctx_clone = ctx.clone();
                    let flag = Arc::clone(&shared);
                    let _task = ctx.spawn(async move {
                        ctx_clone.cancelled().await;
                        flag.hang_cancelled.store(true, Ordering::SeqCst);
                    });
                    // Never completes: prepare's select or future drop cancels the scope.
                    std::future::pending::<()>().await;
                    return Err(ServiceError::Cancelled);
                }
                if cfg.fail {
                    return Err(ServiceError::StartupFailed {
                        name: format!("probe-{}", cfg.value),
                        reason: ServiceReason::Other,
                    });
                }
                for dep in &cfg.deps {
                    let handle = ctx.service::<ProbePayload>(dep)?;
                    let address = std::ptr::from_ref::<ProbePayload>(&*handle) as usize;
                    shared.dep_addresses.lock().insert((cfg.value, dep.clone()), address);
                }
                if let Err(err) = ctx.service::<ProbePayload>("undeclared") {
                    shared.undeclared.lock().push(err);
                }
                shared.created.lock().push(cfg.value);
                let value = cfg.value;
                let stop_shared = Arc::clone(&shared);
                Ok(Service::new(Arc::new(ProbePayload {
                    value,
                    shared: Arc::clone(&shared),
                }))
                .on_stop(move |_payload, _ctx| {
                    Box::pin(async move {
                        stop_shared.stopped.lock().push(value);
                        Ok::<(), StopError>(())
                    })
                }))
            }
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

        fn classify_change(&self, old: &ProbeConfig, new: &ProbeConfig) -> ConfigChange {
            self.classify_called.store(true, Ordering::SeqCst);
            if old == new {
                ConfigChange::Unchanged
            } else {
                ConfigChange::Restart
            }
        }
    }

    /// A factory whose `create` spawns a task that ignores cancellation and
    /// then never completes, exercising the drop-time bounded cleanup.
    struct UncooperativeFactory {
        /// Shared recorder the spawned task's payload drop lands in.
        shared: Arc<ProbeShared>,
    }

    impl ServiceFactory for UncooperativeFactory {
        type Config = ProbeConfig;
        type Service = HandleProbePayload;

        fn create<'a>(
            &'a self,
            _cfg: &'a ProbeConfig,
            ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<HandleProbePayload>, ServiceError>> + Send + 'a {
            let shared = Arc::clone(&self.shared);
            let ctx = ctx.clone();
            async move {
                let task_ctx = ctx.clone();
                let _task = ctx.spawn(async move {
                    let _keepalive = task_ctx;
                    shared.created.lock().push(99);
                    let _payload = ProbePayload { value: 99, shared };
                    sleep(Duration::from_secs(60)).await;
                });
                std::future::pending::<()>().await;
                Err(ServiceError::Cancelled)
            }
        }

        fn redact_config(&self, cfg: &ProbeConfig) -> ProbeConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &ProbeConfig, _new: &ProbeConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    /// The `alt_probe` factory: same payload type as `probe`, registered
    /// under a different `type:` name.
    struct AltProbeFactory {
        /// Shared recorder for its own payloads' drops.
        shared: Arc<ProbeShared>,
        /// Set whenever `classify_change` runs.
        classify_called: Arc<AtomicBool>,
    }

    impl ServiceFactory for AltProbeFactory {
        type Config = ProbeConfig;
        type Service = ProbePayload;

        fn create<'a>(
            &'a self,
            cfg: &'a ProbeConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<ProbePayload>, ServiceError>> + Send + 'a {
            let shared = Arc::clone(&self.shared);
            let value = cfg.value;
            async move { Ok(Service::new(Arc::new(ProbePayload { value, shared }))) }
        }

        fn redact_config(&self, cfg: &ProbeConfig) -> ProbeConfig {
            cfg.clone()
        }

        fn classify_change(&self, old: &ProbeConfig, new: &ProbeConfig) -> ConfigChange {
            self.classify_called.store(true, Ordering::SeqCst);
            if old == new {
                ConfigChange::Unchanged
            } else {
                ConfigChange::Restart
            }
        }
    }

    /// Payload of the `mig` factory.
    struct MigrationPayload;

    /// Config of the `mig` factory: the migration namespace.
    #[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct MigConfig {
        /// Namespace its startup migration owns.
        namespace: String,
    }

    /// The `mig` factory: runs a startup migration recording its namespace.
    struct MigrationFactory {
        /// Namespaces in migration-run order.
        runs: Arc<Mutex<Vec<String>>>,
    }

    impl ServiceFactory for MigrationFactory {
        type Config = MigConfig;
        type Service = MigrationPayload;

        fn startup_migration<'a>(&'a self, cfg: &'a MigConfig) -> Result<Option<StartupMigration<'a>>, ServiceError> {
            let runs = Arc::clone(&self.runs);
            let namespace = cfg.namespace.clone();
            Ok(Some(StartupMigration {
                namespace: NamespaceKey::new(cfg.namespace.clone())?,
                run: Box::pin(async move {
                    runs.lock().push(namespace);
                    Ok(())
                }),
            }))
        }

        fn create<'a>(
            &'a self,
            _cfg: &'a MigConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<MigrationPayload>, ServiceError>> + Send + 'a {
            async { Ok(Service::new(Arc::new(MigrationPayload))) }
        }

        fn redact_config(&self, cfg: &MigConfig) -> MigConfig {
            cfg.clone()
        }

        fn classify_change(&self, old: &MigConfig, new: &MigConfig) -> ConfigChange {
            if old == new {
                ConfigChange::Unchanged
            } else {
                ConfigChange::Restart
            }
        }
    }

    /// Payload of the `handle_probe` factory.
    struct HandleProbePayload;

    /// Where the `handle_probe` factory records the runtime handles it observes.
    #[derive(Default)]
    struct HandleRecorder {
        /// Handles observed inside `startup_migration` and `create`.
        handles: Mutex<Vec<Handle>>,
    }

    /// The `handle_probe` factory: records `Handle::current()` from inside
    /// its startup migration and `create`.
    struct HandleProbeFactory {
        /// Where the observed handles land.
        seen: Arc<HandleRecorder>,
    }

    impl ServiceFactory for HandleProbeFactory {
        type Config = ProbeConfig;
        type Service = HandleProbePayload;

        fn startup_migration<'a>(
            &'a self,
            _cfg: &'a ProbeConfig,
        ) -> Result<Option<StartupMigration<'a>>, ServiceError> {
            let seen = Arc::clone(&self.seen);
            Ok(Some(StartupMigration {
                namespace: NamespaceKey::new("handle_probe:ns")?,
                run: Box::pin(async move {
                    seen.handles.lock().push(Handle::current());
                    Ok(())
                }),
            }))
        }

        fn create<'a>(
            &'a self,
            _cfg: &'a ProbeConfig,
            _ctx: &'a ServiceCtx,
        ) -> impl Future<Output = Result<Service<HandleProbePayload>, ServiceError>> + Send + 'a {
            let seen = Arc::clone(&self.seen);
            async move {
                seen.handles.lock().push(Handle::current());
                Ok(Service::new(Arc::new(HandleProbePayload)))
            }
        }

        fn redact_config(&self, cfg: &ProbeConfig) -> ProbeConfig {
            cfg.clone()
        }

        fn classify_change(&self, _old: &ProbeConfig, _new: &ProbeConfig) -> ConfigChange {
            ConfigChange::Restart
        }
    }

    /// A registry on the current runtime handle.
    fn shared_registry(factories: ServiceFactoryRegistry) -> ServiceRegistry {
        let runtime = ServiceRuntime::new(RuntimeMode::Shared(Handle::current())).unwrap();
        ServiceRegistry::new(runtime, factories)
    }

    /// A `probe` plus `alt_probe` factory set with a fresh shared recorder;
    /// both factories share the `classify_called` flag.
    fn probe_factories() -> (ServiceFactoryRegistry, Arc<ProbeShared>, Arc<AtomicBool>) {
        let shared = Arc::new(ProbeShared::default());
        let classify_called = Arc::new(AtomicBool::new(false));
        let mut factories = ServiceFactoryRegistry::new();
        factories
            .register(
                "probe",
                ProbeFactory {
                    shared: Arc::clone(&shared),
                    classify_called: Arc::clone(&classify_called),
                },
            )
            .unwrap();
        factories
            .register(
                "alt_probe",
                AltProbeFactory {
                    shared: Arc::new(ProbeShared::default()),
                    classify_called: Arc::clone(&classify_called),
                },
            )
            .unwrap();
        (factories, shared, classify_called)
    }

    /// Build a `ServicesConfig` with default bounds and the given instances.
    fn services_config(instances: Vec<(String, ServiceInstanceConfig)>) -> ServicesConfig {
        ServicesConfig {
            instances: instances.into_iter().collect(),
            ..ServicesConfig::default()
        }
    }

    /// Build one instance entry from its type and a YAML config body.
    fn instance(name: &str, service_type: &str, config_yaml: &str) -> (String, ServiceInstanceConfig) {
        (
            name.to_owned(),
            ServiceInstanceConfig {
                service_type: service_type.to_owned(),
                policy: ServicePolicyOverrides::default(),
                config: serde_yaml::from_str(config_yaml).unwrap(),
            },
        )
    }

    /// The leaf-first closure of `direct`, via the validated DAG.
    fn closure(validated: &ValidatedServices, direct: &[&str]) -> Vec<String> {
        validated.topological_closure(&direct.iter().map(|name| (*name).to_owned()).collect())
    }

    /// Poll `condition` until it holds, failing after about five seconds.
    async fn wait_until(condition: impl Fn() -> bool, description: &str) {
        for _ in 0..6_000 {
            if condition() {
                return;
            }
            sleep(Duration::from_millis(5)).await;
        }
        panic!("timed out waiting for {description}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provision_startup_migrates_each_referenced_namespace_once_and_skips_unreferenced() {
        let runs = Arc::new(Mutex::new(Vec::new()));
        let mut factories = ServiceFactoryRegistry::new();
        factories
            .register(
                "mig",
                MigrationFactory {
                    runs: Arc::clone(&runs),
                },
            )
            .unwrap();
        let cfg = services_config(vec![
            instance("s1", "mig", "namespace: db_a"),
            instance("s2", "mig", "namespace: db_b"),
            instance("s3", "mig", "namespace: db_a"),
            instance("unused", "mig", "namespace: db_c"),
        ]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s1", "s2", "s3"]);
        let registry = shared_registry(factories);

        registry.provision_startup(&validated, &refs).await.unwrap();
        registry.provision_startup(&validated, &refs).await.unwrap();
        assert_eq!(
            *runs.lock(),
            vec!["db_a".to_owned(), "db_b".to_owned()],
            "each referenced namespace migrates exactly once, shared namespaces deduplicate, and db_c never runs"
        );
    }

    /// One installed observer sees every lifecycle event the registry emits:
    /// migration, create, reload reuse, a blocked restart, and stop outcomes
    /// — with fixed, secret-free tokens only.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metric_observer_sees_provision_startup_reuse_blocks_and_stop_outcomes() {
        let runs = Arc::new(Mutex::new(Vec::new()));
        let mut factories = ServiceFactoryRegistry::new();
        factories
            .register(
                "mig",
                MigrationFactory {
                    runs: Arc::clone(&runs),
                },
            )
            .unwrap();
        let factories = Arc::new(factories);
        let runtime = ServiceRuntime::new(RuntimeMode::Shared(Handle::current())).unwrap();
        let registry = ServiceRegistry::shared(runtime, Arc::clone(&factories));

        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let observer_seen = Arc::clone(&seen);
        registry.set_metric_observer(Arc::new(move |event: &ServiceMetricEvent<'_>| {
            let rendered = match *event {
                ServiceMetricEvent::Provision { service, success, .. } => {
                    format!("provision {service} {success}")
                },
                ServiceMetricEvent::Startup { service, result, .. } => format!("startup {service} {result}"),
                ServiceMetricEvent::Reused { service, .. } => format!("reused {service}"),
                ServiceMetricEvent::RestartBlocked { service, reason } => format!("blocked {service} {reason}"),
                ServiceMetricEvent::Overlap {
                    service,
                    draining,
                    abandoned,
                } => {
                    format!("overlap {service} {draining} {abandoned}")
                },
                ServiceMetricEvent::Stopped {
                    service,
                    outcome,
                    reason,
                } => {
                    format!("stopped {service} {outcome} {reason}")
                },
            };
            observer_seen.lock().push(rendered);
        }));

        // Generation 1: the migration runs, then the instance starts.
        let cfg = services_config(vec![instance("s", "mig", "namespace: db_a")]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s"]);
        registry.provision_startup(&validated, &refs).await.unwrap();
        let prepared = registry
            .prepare(validated, &refs, &BTreeSet::new(), &CancellationToken::new())
            .await
            .unwrap();
        registry.commit_and_retire(prepared);
        assert_eq!(
            *seen.lock(),
            vec![
                "provision s true".to_owned(),
                "startup s success".to_owned(),
                "overlap s 0 0".to_owned(),
            ],
            "startup emits one migration, one create, and the committed overlap counts"
        );

        // Generation 2: an unchanged config reuses the live instance, recorded
        // at commit so a rolled-back reload would never count it.
        let cfg = services_config(vec![instance("s", "mig", "namespace: db_a")]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s"]);
        let prepared = registry
            .prepare(validated, &refs, &BTreeSet::new(), &CancellationToken::new())
            .await
            .unwrap();
        registry.commit_and_retire(prepared);
        assert_eq!(
            seen.lock().last(),
            Some(&"overlap s 0 0".to_owned()),
            "commit republishes the committed overlap counts after the reuse event"
        );
        assert!(
            seen.lock().contains(&"reused s".to_owned()),
            "the unchanged reload emits its reuse at commit"
        );

        // Generation 3: a changed config blocked by the retained closure.
        let cfg = services_config(vec![instance("s", "mig", "namespace: db_b")]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s"]);
        let retained = BTreeSet::from(["s".to_owned()]);
        let blocked = registry
            .prepare(validated, &refs, &retained, &CancellationToken::new())
            .await;
        assert!(
            matches!(blocked, Err(ServiceError::RestartRequired { .. })),
            "the retained closure blocks the restart"
        );
        assert_eq!(
            seen.lock().last(),
            Some(&"blocked s restart_required".to_owned()),
            "the blocked reload emits the fixed restart_required token"
        );

        // Shutdown: the committed instance stops and the overlap counters
        // return to zero.
        registry.shutdown(Duration::from_secs(5)).await;
        wait_until(
            || {
                let events = seen.lock();
                events.contains(&"stopped s stopped none".to_owned())
                    && events.last().is_some_and(|event| event == "overlap s 0 0")
            },
            "the retirement outcome and final overlap events",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn provision_startup_and_prepare_bind_to_the_service_runtime_handle() {
        let runtime = ServiceRuntime::new(RuntimeMode::Owned { threads: 2 }).unwrap();
        let expected = runtime.handle().id();
        let seen = Arc::new(HandleRecorder::default());
        let mut factories = ServiceFactoryRegistry::new();
        factories
            .register(
                "handle_probe",
                HandleProbeFactory {
                    seen: Arc::clone(&seen),
                },
            )
            .unwrap();
        let cfg = services_config(vec![instance("s", "handle_probe", "value: 7")]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s"]);
        let registry = ServiceRegistry::new(runtime, factories);
        let cancel = CancellationToken::new();

        std::thread::spawn(move || {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let std::task::Poll::Ready(Ok(())) =
                std::pin::pin!(registry.provision_startup(&validated, &refs)).poll(&mut cx)
            else {
                panic!("provision_startup must complete on a non-Tokio thread via ServiceRuntime");
            };
            let retained = BTreeSet::new();
            let std::task::Poll::Ready(Ok(prepared)) =
                std::pin::pin!(registry.prepare(validated, &refs, &retained, &cancel)).poll(&mut cx)
            else {
                panic!("prepare must complete on a non-Tokio thread via ServiceRuntime");
            };
            registry.commit_and_retire(prepared);
        })
        .join()
        .unwrap();

        let handles = seen.handles.lock();
        assert_eq!(
            handles.len(),
            2,
            "the startup migration and the create must each record their runtime handle"
        );
        for handle in &*handles {
            assert_eq!(
                handle.id(),
                expected,
                "startup_migration and create must run on the ServiceRuntime's handle, not the caller's context"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepare_reuses_unchanged_instance_including_policy_only_update() {
        let (factories, shared, _classify_called) = probe_factories();
        let cfg = services_config(vec![instance("s", "probe", "value: 1")]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s"]);
        let registry = shared_registry(factories);
        let retained = BTreeSet::new();
        let cancel = CancellationToken::new();

        let prepared = registry.prepare(validated, &refs, &retained, &cancel).await.unwrap();
        let first = prepared.candidate.entries.get("s").unwrap().clone();
        assert_eq!(first.created_generation, 0, "the first generation is id 0");
        assert_eq!(
            *shared.created.lock(),
            vec![1],
            "the first prepare creates the instance"
        );
        registry.commit_and_retire(prepared);

        let mut inst = instance("s", "probe", "value: 1");
        inst.1.policy.stop_deadline = Some(Duration::from_millis(100));
        let cfg2 = services_config(vec![inst]);
        let validated2 = ServiceRegistry::validate(&cfg2, &registry.factories).unwrap();
        let refs2 = closure(&validated2, &["s"]);
        let prepared2 = registry.prepare(validated2, &refs2, &retained, &cancel).await.unwrap();
        let second = prepared2.candidate.entries.get("s").unwrap();
        assert!(
            Arc::ptr_eq(&second.instance, &first.instance),
            "a policy-only update reuses the exact committed instance"
        );
        assert_eq!(
            second.policy.stop_deadline,
            Duration::from_millis(100),
            "the policy-only update still applies"
        );
        assert_eq!(
            second.created_generation, 0,
            "reuse keeps the original creation generation"
        );
        assert!(
            prepared2.restarted.is_empty(),
            "no restart is classified for an unchanged service"
        );
        assert_eq!(*shared.created.lock(), vec![1], "the reused instance is not re-created");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepare_cascades_restart_across_dag_and_enforces_declared_deps() {
        let (factories, shared, _classify_called) = probe_factories();
        let cfg = services_config(vec![
            instance("a", "probe", "value: 10\ndeps: [c]"),
            instance("b", "probe", "value: 20\ndeps: [c]"),
            instance("c", "probe", "value: 30"),
        ]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["a", "b"]);
        let registry = shared_registry(factories);
        let retained = BTreeSet::new();
        let cancel = CancellationToken::new();

        let prepared = registry.prepare(validated, &refs, &retained, &cancel).await.unwrap();
        let gen1: BTreeMap<String, ServiceEntry> = ["a", "b", "c"]
            .into_iter()
            .map(|name| (name.to_owned(), prepared.candidate.entries.get(name).unwrap().clone()))
            .collect();
        {
            let addrs = shared.dep_addresses.lock();
            let (Some(first), Some(second)) = (addrs.get(&(10, "c".to_owned())), addrs.get(&(20, "c".to_owned())))
            else {
                panic!("both diamond arms must resolve their c dependency");
            };
            assert_eq!(
                first, second,
                "the shared diamond dependency resolves to one Arc::ptr_eq instance"
            );
            drop(addrs);
        }
        assert!(
            matches!(
                shared.undeclared.lock().first(),
                Some(ServiceError::UndeclaredDependency { name }) if name == "undeclared"
            ),
            "resolving a name that validate_config never declared fails with UndeclaredDependency"
        );
        registry.commit_and_retire(prepared);

        let cfg2 = services_config(vec![
            instance("a", "probe", "value: 10\ndeps: [c]"),
            instance("b", "probe", "value: 20\ndeps: [c]"),
            instance("c", "probe", "value: 31"),
        ]);
        let validated2 = ServiceRegistry::validate(&cfg2, &registry.factories).unwrap();
        let refs2 = closure(&validated2, &["a", "b"]);
        let prepared2 = registry.prepare(validated2, &refs2, &retained, &cancel).await.unwrap();
        assert_eq!(
            prepared2.restarted,
            BTreeSet::from(["a".to_owned(), "b".to_owned(), "c".to_owned()]),
            "restarting c cascades restarts to its dependents a and b"
        );
        for name in ["a", "b", "c"] {
            let entry = prepared2.candidate.entries.get(name).unwrap();
            let old = gen1.get(name).unwrap();
            assert!(
                !Arc::ptr_eq(&entry.instance, &old.instance),
                "the cascade must rebuild {name} as a fresh instance"
            );
        }
        {
            let addrs = shared.dep_addresses.lock();
            let (Some(first), Some(second)) = (addrs.get(&(10, "c".to_owned())), addrs.get(&(20, "c".to_owned())))
            else {
                panic!("both diamond arms must resolve their new c dependency");
            };
            assert_eq!(first, second, "the rebuilt diamond still shares one c instance");
            drop(addrs);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepare_enforces_migration_namespace_and_retained_closure_guards() {
        let runs = Arc::new(Mutex::new(Vec::new()));
        let (mut factories, _shared, classify_called) = probe_factories();
        factories
            .register(
                "mig",
                MigrationFactory {
                    runs: Arc::clone(&runs),
                },
            )
            .unwrap();
        let cfg = services_config(vec![instance("s", "probe", "value: 1")]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s"]);
        let registry = shared_registry(factories);
        let cancel = CancellationToken::new();

        let prepared = registry
            .prepare(validated, &refs, &BTreeSet::new(), &cancel)
            .await
            .unwrap();
        registry.commit_and_retire(prepared);

        // A migration-free service joins the reload cleanly.
        let cfg2 = services_config(vec![
            instance("s", "probe", "value: 1"),
            instance("t", "probe", "value: 2"),
        ]);
        let validated2 = ServiceRegistry::validate(&cfg2, &registry.factories).unwrap();
        let refs2 = closure(&validated2, &["s", "t"]);
        let prepared2 = registry
            .prepare(validated2, &refs2, &BTreeSet::new(), &cancel)
            .await
            .unwrap();
        assert!(
            prepared2.candidate.entries.contains_key("t"),
            "adding a migration-free service on reload succeeds"
        );
        registry.commit_and_retire(prepared2);

        // An unprovisioned migration namespace needs a process restart.
        let cfg3 = services_config(vec![
            instance("s", "probe", "value: 1"),
            instance("t", "probe", "value: 2"),
            instance("m", "mig", "namespace: ns_x"),
        ]);
        let validated3 = ServiceRegistry::validate(&cfg3, &registry.factories).unwrap();
        let refs3 = closure(&validated3, &["s", "t", "m"]);
        let Err(err) = registry.prepare(validated3, &refs3, &BTreeSet::new(), &cancel).await else {
            panic!("an unprovisioned migration namespace must fail the prepare");
        };
        assert!(
            matches!(err, ServiceError::RestartRequired { .. }),
            "the unprovisioned namespace fails as RestartRequired, got: {err:?}"
        );
        assert!(
            runs.lock().is_empty(),
            "prepare never runs a startup migration, so the migration recorder stays empty"
        );
        assert!(
            registry.state.lock().committed.is_some(),
            "a failed prepare leaves the committed generation untouched"
        );

        // Restarting a retained-closure service needs a process restart.
        let cfg4 = services_config(vec![
            instance("s", "probe", "value: 9"),
            instance("t", "probe", "value: 2"),
        ]);
        let validated4 = ServiceRegistry::validate(&cfg4, &registry.factories).unwrap();
        let refs4 = closure(&validated4, &["s", "t"]);
        let retained = BTreeSet::from(["s".to_owned()]);
        let Err(err) = registry.prepare(validated4, &refs4, &retained, &cancel).await else {
            panic!("restarting a retained-closure service must fail the prepare");
        };
        assert!(
            matches!(err, ServiceError::RestartRequired { .. }),
            "a restart inside the retained closure fails as RestartRequired, got: {err:?}"
        );

        // A `type:` change restarts without consulting classify_change.
        classify_called.store(false, Ordering::SeqCst);
        let cfg5 = services_config(vec![
            instance("s", "alt_probe", "value: 9"),
            instance("t", "probe", "value: 2"),
        ]);
        let validated5 = ServiceRegistry::validate(&cfg5, &registry.factories).unwrap();
        let refs5 = closure(&validated5, &["s"]);
        let prepared5 = registry
            .prepare(validated5, &refs5, &BTreeSet::new(), &cancel)
            .await
            .unwrap();
        assert!(
            prepared5.restarted.contains("s"),
            "the type change restarts the service"
        );
        assert!(
            !classify_called.load(Ordering::SeqCst),
            "a type change must restart without calling classify_change"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepare_enforces_overlap_limit_one_as_restart_required_and_two_as_overlap_limit() {
        let (factories, _shared, _classify_called) = probe_factories();
        let mut inst = instance("s", "probe", "value: 1");
        inst.1.policy.max_overlapping_instances = Some(1);
        let cfg = services_config(vec![inst]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s"]);
        let registry = shared_registry(factories);
        let retained = BTreeSet::new();
        let cancel = CancellationToken::new();

        let prepared = registry.prepare(validated, &refs, &retained, &cancel).await.unwrap();
        registry.commit_and_retire(prepared);

        let mut inst = instance("s", "probe", "value: 2");
        inst.1.policy.max_overlapping_instances = Some(1);
        let cfg2 = services_config(vec![inst]);
        let validated2 = ServiceRegistry::validate(&cfg2, &registry.factories).unwrap();
        let Err(err) = registry.prepare(validated2, &refs, &retained, &cancel).await else {
            panic!("a live restart at max_overlapping_instances == 1 must fail");
        };
        assert!(
            matches!(err, ServiceError::RestartRequired { .. }),
            "max == 1 makes a live restart non-retryable, got: {err:?}"
        );

        let mut inst = instance("s", "probe", "value: 1");
        inst.1.policy.max_overlapping_instances = Some(1);
        let cfg2b = services_config(vec![inst]);
        let validated2b = ServiceRegistry::validate(&cfg2b, &registry.factories).unwrap();
        let prepared2b = registry.prepare(validated2b, &refs, &retained, &cancel).await.unwrap();
        assert!(
            Arc::ptr_eq(
                &prepared2b.candidate.entries.get("s").unwrap().instance,
                &registry
                    .state
                    .lock()
                    .committed
                    .as_ref()
                    .unwrap()
                    .entries
                    .get("s")
                    .unwrap()
                    .instance
            ),
            "an unchanged reload at max == 1 still reuses the live instance"
        );
        drop(prepared2b);

        registry
            .overlap
            .get("s")
            .unwrap()
            .draining_instances
            .store(1, Ordering::SeqCst);
        let mut inst = instance("s", "probe", "value: 2");
        inst.1.policy.max_overlapping_instances = Some(2);
        let cfg3 = services_config(vec![inst]);
        let validated3 = ServiceRegistry::validate(&cfg3, &registry.factories).unwrap();
        let Err(err) = registry.prepare(validated3, &refs, &retained, &cancel).await else {
            panic!("one draining instance at max == 2 must fail the overlap bound");
        };
        assert!(
            matches!(&err, ServiceError::OverlapLimit { name, max } if name == "s" && *max == 2),
            "one draining instance at max == 2 reports the transient OverlapLimit, got: {err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prepare_failure_or_cancellation_rolls_back_newly_created_in_reverse_order() {
        // Scenario A: the root's create fails after its dependencies built.
        let (factories, shared, _classify_called) = probe_factories();
        let cfg = services_config(vec![
            instance("a", "probe", "value: 1\ndeps: [b]\nfail: true"),
            instance("b", "probe", "value: 2\ndeps: [c]"),
            instance("c", "probe", "value: 3"),
        ]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["a"]);
        let registry = shared_registry(factories);
        let Err(err) = registry
            .prepare(validated, &refs, &BTreeSet::new(), &CancellationToken::new())
            .await
        else {
            panic!("a failing root must fail the whole prepare");
        };
        assert!(
            matches!(err, ServiceError::StartupFailed { .. }),
            "the create error propagates, got: {err:?}"
        );
        assert_eq!(
            *shared.stopped.lock(),
            vec![2, 3],
            "newly created instances finish stopping in .rev() order before prepare returns Err"
        );
        assert_eq!(
            *shared.dropped.lock(),
            vec![2, 3],
            "payloads clear after each stop before prepare returns Err"
        );
        assert!(
            registry.state.lock().committed.is_none(),
            "a failed prepare never commits"
        );
        wait_until(
            || {
                let mut state = registry.state.lock();
                while let Some(joined) = state.retire_tasks.try_join_next() {
                    assert!(joined.is_ok(), "the rollback task must not panic");
                }
                state.retire_tasks.is_empty()
            },
            "the rollback task to leave the retire sink",
        )
        .await;

        // Scenario B: cancellation fires while the root's create hangs.
        let (factories_b, shared_b, _classify_b) = probe_factories();
        let cfg_b = services_config(vec![
            instance("a", "probe", "value: 1\ndeps: [b]\nhang: true"),
            instance("b", "probe", "value: 2\ndeps: [c]"),
            instance("c", "probe", "value: 3"),
        ]);
        let validated_b = ServiceRegistry::validate(&cfg_b, &factories_b).unwrap();
        let refs_b = closure(&validated_b, &["a"]);
        let registry_b = shared_registry(factories_b);
        let cancel = CancellationToken::new();
        let watch_cancel = cancel.clone();
        let watch_shared = Arc::clone(&shared_b);
        tokio::spawn(async move {
            wait_until(|| watch_shared.created.lock().contains(&2), "b to be created").await;
            watch_cancel.cancel();
        });
        let Err(err) = registry_b
            .prepare(validated_b, &refs_b, &BTreeSet::new(), &cancel)
            .await
        else {
            panic!("cancelling prepare must fail it");
        };
        assert_eq!(err, ServiceError::Cancelled, "cancelling prepare surfaces Cancelled");
        assert_eq!(
            *shared_b.stopped.lock(),
            vec![2, 3],
            "a cancelled prepare rolls back its created instances in .rev() order before returning Err"
        );
        assert_eq!(
            *shared_b.dropped.lock(),
            vec![2, 3],
            "a cancelled prepare clears the payloads after each stop before returning Err"
        );
        wait_until(
            || shared_b.hang_cancelled.load(Ordering::SeqCst),
            "the cancelled create's ServiceCtx token to fire",
        )
        .await;
        assert!(
            registry_b.state.lock().committed.is_none(),
            "a cancelled prepare never commits"
        );

        // Scenario C: dropping the prepare future mid-poll cancels the in-flight
        // create scope and rolls back already-created dependencies.
        let (factories_c, shared_c, _classify_c) = probe_factories();
        let validated_c = ServiceRegistry::validate(&cfg_b, &factories_c).unwrap();
        let refs_c = closure(&validated_c, &["a"]);
        let registry_c = shared_registry(factories_c);
        let cancel_c = CancellationToken::new();
        let empty_retained = BTreeSet::new();
        {
            let mut fut = std::pin::pin!(registry_c.prepare(validated_c, &refs_c, &empty_retained, &cancel_c));
            tokio::select! {
                _ = &mut fut => panic!("hanging prepare must not finish before drop"),
                () = wait_until(|| shared_c.created.lock().contains(&2), "b to be created before dropping prepare") => {}
            }
            // Yield once so `a`'s create enters `hang` and registers its token watcher before `fut` drops.
            tokio::task::yield_now().await;
        }
        wait_until(
            || shared_c.hang_cancelled.load(Ordering::SeqCst),
            "dropping prepare to cancel the in-flight create's ServiceCtx scope",
        )
        .await;
        wait_until(
            || *shared_c.stopped.lock() == vec![2, 3],
            "dropping prepare to roll back b and c in .rev() order",
        )
        .await;
        assert!(
            ServiceGeneration::empty(0).entries.is_empty(),
            "an empty generation reports empty entries"
        );
        let pcfg = ProbeConfig {
            value: 1,
            deps: Vec::new(),
            fail: false,
            hang: false,
        };
        let mut pcfg2 = pcfg.clone();
        pcfg2.value = 2;
        let pfac = ProbeFactory {
            shared: Arc::clone(&shared),
            classify_called: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(pfac.redact_config(&pcfg), pcfg);
        let afac = AltProbeFactory {
            shared: Arc::clone(&shared),
            classify_called: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(afac.redact_config(&pcfg), pcfg);
        assert_eq!(afac.classify_change(&pcfg, &pcfg), ConfigChange::Unchanged);
        assert_eq!(afac.classify_change(&pcfg, &pcfg2), ConfigChange::Restart);
        let mcfg = MigConfig {
            namespace: "ns".to_owned(),
        };
        let mut mcfg2 = mcfg.clone();
        mcfg2.namespace = "ns2".to_owned();
        let mfac = MigrationFactory {
            runs: Arc::new(Mutex::new(Vec::new())),
        };
        assert_eq!(mfac.redact_config(&mcfg), mcfg);
        assert_eq!(mfac.classify_change(&mcfg, &mcfg), ConfigChange::Unchanged);
        assert_eq!(mfac.classify_change(&mcfg, &mcfg2), ConfigChange::Restart);
        let hfac = HandleProbeFactory {
            seen: Arc::new(HandleRecorder::default()),
        };
        assert_eq!(hfac.redact_config(&pcfg), pcfg);
        assert_eq!(hfac.classify_change(&pcfg, &pcfg), ConfigChange::Restart);

        // Create exceeding startup_deadline maps to StartupFailed.
        let (factories_t, _shared_t, _classify_t) = probe_factories();
        let mut timeout_inst = instance("slow", "probe", "value: 1\nhang: true");
        timeout_inst.1.policy.startup_deadline = Some(Duration::from_millis(10));
        let cfg_t = services_config(vec![timeout_inst]);
        let validated_t = ServiceRegistry::validate(&cfg_t, &factories_t).unwrap();
        let refs_t = closure(&validated_t, &["slow"]);
        let registry_t = shared_registry(factories_t);
        registry_t
            .provision_startup(&validated_t, &["nonexistent".to_owned()])
            .await
            .expect("unvalidated ref name is skipped in provision_startup");
        let empty_reg = ServiceRegistry::new(
            ServiceRuntime::new(RuntimeMode::Shared(Handle::current())).unwrap(),
            ServiceFactoryRegistry::new(),
        );
        assert!(
            empty_reg.provision_startup(&validated_t, &refs_t).await.is_err(),
            "missing factory in provision_startup fails closed"
        );
        let err_t = registry_t
            .prepare(
                validated_t,
                &["nonexistent".to_owned(), "slow".to_owned()],
                &BTreeSet::new(),
                &CancellationToken::new(),
            )
            .await
            .err()
            .expect("hanging create must time out at startup_deadline");
        assert!(
            matches!(err_t, ServiceError::StartupFailed { .. }),
            "create timeout surfaces StartupFailed: {err_t:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_prepare_aborts_uncooperative_create_tasks_within_stop_budget() {
        let shared = Arc::new(ProbeShared::default());
        let mut factories = ServiceFactoryRegistry::new();
        factories
            .register(
                "uncooperative",
                UncooperativeFactory {
                    shared: Arc::clone(&shared),
                },
            )
            .unwrap();
        let mut inst = instance("s", "uncooperative", "value: 1");
        inst.1.policy.stop_deadline = Some(Duration::from_millis(100));
        let cfg = services_config(vec![inst]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["s"]);
        let registry = shared_registry(factories);
        let cancel = CancellationToken::new();
        let retained = BTreeSet::new();
        let started = Instant::now();
        {
            let mut fut = std::pin::pin!(registry.prepare(validated, &refs, &retained, &cancel));
            tokio::select! {
                _ = &mut fut => panic!("the uncooperative create must not finish"),
                () = wait_until(
                    || shared.created.lock().contains(&99),
                    "the uncooperative task to start",
                ) => {}
            }
        }
        wait_until(
            || shared.dropped.lock().contains(&99),
            "the uncooperative task to be aborted and its payload dropped",
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "drop-time cleanup must stay bounded by the policy stop budget"
        );
        wait_until(
            || {
                let mut state = registry.state.lock();
                while let Some(joined) = state.retire_tasks.try_join_next() {
                    assert!(joined.is_ok(), "the cleanup task must not panic");
                }
                state.retire_tasks.is_empty()
            },
            "the bounded cleanup task to leave the retire sink",
        )
        .await;
    }
    // -------------------------------------------------------------------------
    // S2-2: commit_and_retire, bounded shutdown (TestServiceFactory slices)
    // -------------------------------------------------------------------------

    /// A registry with one `test_service` factory, plus its control.
    fn test_service_registry() -> (ServiceRegistry, TestServiceControl) {
        let control = TestServiceControl::new();
        let mut factories = ServiceFactoryRegistry::new();
        factories
            .register("test_service", TestServiceFactory::new(control.clone()))
            .unwrap();
        (shared_registry(factories), control)
    }

    /// One `test_service` instance entry from a YAML body.
    fn test_instance(name: &str, body: &str) -> (String, ServiceInstanceConfig) {
        instance(name, "test_service", body)
    }

    /// Validate and prepare the next generation for `cfg` against `registry`.
    async fn reload(
        registry: &ServiceRegistry,
        cfg: &ServicesConfig,
        direct: &[&str],
    ) -> Result<PreparedServiceGeneration, ServiceError> {
        let validated = ServiceRegistry::validate(cfg, &registry.factories)?;
        let refs = closure(&validated, direct);
        let retained = BTreeSet::new();
        registry
            .prepare(validated, &refs, &retained, &CancellationToken::new())
            .await
    }

    /// Mint a leased handle to the committed instance `name`, the way a
    /// serving pipeline's activation slot holds one.
    fn committed_handle(registry: &ServiceRegistry, name: &str) -> ServiceHandle<TestService> {
        let state = registry.state.lock();
        state
            .committed
            .as_ref()
            .and_then(|generation| generation.entries.get(name))
            .map(|entry| entry.instance.handle::<TestService>(name))
            .unwrap()
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn long_lived_handle_from_older_generation_keeps_reused_instance_alive() {
        let (registry, control) = test_service_registry();

        // Generation 1 creates the instance.
        let cfg = services_config(vec![test_instance("s", "label: s\nepoch: 0")]);
        registry.commit_and_retire(reload(&registry, &cfg, &["s"]).await.unwrap());
        let gen1_handle = committed_handle(&registry, "s");

        // Generation 2 reuses the exact instance.
        let prepared = reload(&registry, &cfg, &["s"]).await.unwrap();
        assert!(prepared.restarted.is_empty(), "an unchanged reload reuses the instance");
        registry.commit_and_retire(prepared);
        let reused_handle = committed_handle(&registry, "s");

        // Generation 3 removes the name entirely.
        let removed = services_config(vec![]);
        registry.commit_and_retire(reload(&registry, &removed, &[]).await.unwrap());

        // Dropping the newer handle must not stop the instance while the
        // older handle still holds a lease.
        drop(reused_handle);
        sleep(Duration::from_millis(100)).await;
        assert!(
            !control
                .events()
                .iter()
                .any(|event| *event == TestEvent::StopStarted("s".to_owned())),
            "the reused instance must not stop while its generation-1 handle is still held"
        );

        drop(gen1_handle);
        assert!(
            control.wait_for(&TestEvent::StopOk("s".to_owned())).await,
            "on_stop runs immediately once the last handle drops"
        );
        wait_until(
            || registry.overlap_counts("s") == (0, 0),
            "the removal retirement to finish",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dependent_services_drain_in_reverse_topological_order() {
        let (registry, control) = test_service_registry();
        let cfg = services_config(vec![
            test_instance("a", "label: a\ndepends_on: b\nepoch: 0"),
            test_instance("b", "label: b\nepoch: 0"),
        ]);
        registry.commit_and_retire(reload(&registry, &cfg, &["a"]).await.unwrap());
        let handle_a = committed_handle(&registry, "a");
        let handle_b = committed_handle(&registry, "b");

        // Restarting b cascades a restart to its dependent a; both old
        // instances retire together.
        let cfg2 = services_config(vec![
            test_instance("a", "label: a\ndepends_on: b\nepoch: 0"),
            test_instance("b", "label: b\nepoch: 1"),
        ]);
        let prepared = reload(&registry, &cfg2, &["a"]).await.unwrap();
        assert_eq!(
            prepared.restarted,
            BTreeSet::from(["a".to_owned(), "b".to_owned()]),
            "restarting b cascades a restart to its dependent a"
        );
        registry.commit_and_retire(prepared);
        drop((handle_a, handle_b));

        assert!(
            control.wait_for(&TestEvent::StopOk("b".to_owned())).await,
            "both retirements must conclude"
        );
        let saw = TestEvent::StopSawDependencyStopped {
            stopper: "a".to_owned(),
            dependency: "b".to_owned(),
            dependency_stopped: false,
        };
        let events = control.events();
        let position = |event: &TestEvent| events.iter().position(|recorded| recorded == event);
        let (Some(stop_a), Some(saw_dep), Some(stop_ok_a), Some(stop_b), Some(stop_ok_b)) = (
            position(&TestEvent::StopStarted("a".to_owned())),
            position(&saw),
            position(&TestEvent::StopOk("a".to_owned())),
            position(&TestEvent::StopStarted("b".to_owned())),
            position(&TestEvent::StopOk("b".to_owned())),
        ) else {
            panic!("every lifecycle event must be recorded: {events:?}");
        };
        assert!(
            stop_a < saw_dep && saw_dep < stop_ok_a && stop_ok_a < stop_b && stop_b < stop_ok_b,
            "a stops against a still-live b, and b stops only after a's payload cleared: {events:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn draining_instances_blocks_overlap_and_clears_on_stop_completion() {
        let (registry, _control) = test_service_registry();
        let mut inst = test_instance("s", "label: s\nepoch: 0");
        inst.1.policy.max_overlapping_instances = Some(2);
        let cfg = services_config(vec![inst]);
        registry.commit_and_retire(reload(&registry, &cfg, &["s"]).await.unwrap());
        assert_eq!(
            registry.overlap_counts("s"),
            (0, 0),
            "steady state has no draining instances"
        );
        let handle = committed_handle(&registry, "s");

        // A restart replaces the instance, which drains while the handle lives.
        let mut inst = test_instance("s", "label: s\nepoch: 1");
        inst.1.policy.max_overlapping_instances = Some(2);
        let cfg2 = services_config(vec![inst]);
        registry.commit_and_retire(reload(&registry, &cfg2, &["s"]).await.unwrap());
        assert_eq!(
            registry.overlap_counts("s"),
            (1, 0),
            "the replaced instance is draining"
        );

        // A second restart at max_overlapping_instances == 2 must fail while
        // one live and one draining instance exist.
        let mut inst = test_instance("s", "label: s\nepoch: 2");
        inst.1.policy.max_overlapping_instances = Some(2);
        let cfg3 = services_config(vec![inst]);
        let Err(err) = reload(&registry, &cfg3, &["s"]).await else {
            panic!("the overlap bound must reject the second restart");
        };
        assert!(
            matches!(&err, ServiceError::OverlapLimit { name, max } if name == "s" && *max == 2),
            "one live plus one draining instance reports the transient OverlapLimit, got: {err:?}"
        );

        // Once the lease drops and the stop completes, the retry succeeds.
        drop(handle);
        wait_until(
            || registry.overlap_counts("s") == (0, 0),
            "the first replacement's retirement to finish",
        )
        .await;
        registry.commit_and_retire(reload(&registry, &cfg3, &["s"]).await.unwrap());
        wait_until(
            || registry.overlap_counts("s") == (0, 0),
            "the second replacement's retirement to finish",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_error_clears_payload_and_decrements_draining_without_abandoning() {
        let (registry, control) = test_service_registry();
        let cfg = services_config(vec![test_instance("s", "label: s\nstop: fail\nepoch: 0")]);
        registry.commit_and_retire(reload(&registry, &cfg, &["s"]).await.unwrap());

        let cfg2 = services_config(vec![test_instance("s", "label: s\nstop: fail\nepoch: 1")]);
        registry.commit_and_retire(reload(&registry, &cfg2, &["s"]).await.unwrap());

        assert!(
            control.wait_for(&TestEvent::StopFailed("s".to_owned())).await,
            "the replaced instance's stop hook runs and fails"
        );
        assert!(
            control.wait_for(&TestEvent::PayloadDropped("s".to_owned())).await,
            "a failed stop still clears the live payload"
        );
        wait_until(
            || registry.overlap_counts("s") == (0, 0),
            "the retirement accounting to finish",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hung_stop_moves_to_abandoned_and_trips_restart_required() {
        let (registry, control) = test_service_registry();
        let mut inst = test_instance("s", "label: s\nstop: hang\nepoch: 0");
        inst.1.policy.stop_deadline = Some(Duration::from_millis(100));
        let cfg = services_config(vec![inst]);
        registry.commit_and_retire(reload(&registry, &cfg, &["s"]).await.unwrap());

        let mut inst = test_instance("s", "label: s\nstop: hang\nepoch: 1");
        inst.1.policy.stop_deadline = Some(Duration::from_millis(100));
        let cfg2 = services_config(vec![inst]);
        registry.commit_and_retire(reload(&registry, &cfg2, &["s"]).await.unwrap());

        wait_until(
            || registry.overlap_counts("s") == (0, 1),
            "the hung stop to move from draining to abandoned",
        )
        .await;
        let events = control.events();
        assert!(
            events
                .iter()
                .any(|event| *event == TestEvent::StopStarted("s".to_owned())),
            "the hung stop hook did start: {events:?}"
        );
        assert!(
            !events.iter().any(|event| *event == TestEvent::StopOk("s".to_owned())),
            "a hung stop never concludes: it is abandoned at the stop deadline, not completed: {events:?}"
        );

        // The next restart must refuse while the abandoned instance counts
        // against max_abandoned_instances (default 1).
        let mut inst = test_instance("s", "label: s\nstop: hang\nepoch: 2");
        inst.1.policy.stop_deadline = Some(Duration::from_millis(100));
        let cfg3 = services_config(vec![inst]);
        let Err(err) = reload(&registry, &cfg3, &["s"]).await else {
            panic!("the abandonment bound must reject the restart");
        };
        assert!(
            matches!(err, ServiceError::RestartRequired { .. }),
            "one abandoned instance at max_abandoned_instances == 1 trips RestartRequired, got: {err:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_retires_never_reloaded_dag_and_bounds_leaked_lease_or_hung_stop() {
        // A never-reloaded A -> B registry retires in reverse topological order.
        let (registry, control) = test_service_registry();
        let cfg = services_config(vec![
            test_instance("a", "label: a\ndepends_on: b\nepoch: 0"),
            test_instance("b", "label: b\nepoch: 0"),
        ]);
        registry.commit_and_retire(reload(&registry, &cfg, &["a"]).await.unwrap());
        let handle_a = committed_handle(&registry, "a");
        let handle_b = committed_handle(&registry, "b");
        drop((handle_a, handle_b));
        let started = Instant::now();
        registry.shutdown(Duration::from_secs(5)).await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "shutdown returns as soon as every stop concludes"
        );
        let events = control.events();
        let position = |event: &TestEvent| events.iter().position(|recorded| recorded == event);
        let (Some(stop_a), Some(stop_b)) = (
            position(&TestEvent::StopStarted("a".to_owned())),
            position(&TestEvent::StopStarted("b".to_owned())),
        ) else {
            panic!("both stops must run under shutdown: {events:?}");
        };
        assert!(
            stop_a < stop_b,
            "the dependent a stops before its dependency b: {events:?}"
        );

        // A leaked handle holds wait_drained past the shutdown budget.
        let (registry, control) = test_service_registry();
        let cfg = services_config(vec![test_instance("s", "label: s\nepoch: 0")]);
        registry.commit_and_retire(reload(&registry, &cfg, &["s"]).await.unwrap());
        let instance = {
            let state = registry.state.lock();
            Arc::clone(&state.committed.as_ref().unwrap().entries.get("s").unwrap().instance)
        };
        let leaked = committed_handle(&registry, "s");
        let started = Instant::now();
        registry.shutdown(Duration::from_millis(100)).await;
        assert!(
            started.elapsed() < Duration::from_millis(1_000),
            "shutdown must never exceed its budget on a leaked handle"
        );
        wait_until(
            || registry.overlap_counts("s") == (0, 1),
            "the detached retirement to record the abandonment",
        )
        .await;
        assert!(
            !control
                .events()
                .iter()
                .any(|event| *event == TestEvent::StopStarted("s".to_owned())),
            "a leaked lease skips on_stop entirely: never close a resource under an active holder"
        );
        assert!(
            !control
                .events()
                .iter()
                .any(|event| *event == TestEvent::PayloadDropped("s".to_owned())),
            "the live payload is never cleared while the leaked handle still holds it"
        );
        assert_eq!(
            instance.snapshot().state,
            ServiceHealth::Ready,
            "the abandoned instance keeps its live payload under the active lease"
        );
        drop((leaked, instance));

        // A hung stop is bounded by the same ceiling.
        let (registry, _control) = test_service_registry();
        let cfg = services_config(vec![test_instance("s", "label: s\nstop: hang\nepoch: 0")]);
        registry.commit_and_retire(reload(&registry, &cfg, &["s"]).await.unwrap());
        let started = Instant::now();
        registry.shutdown(Duration::from_millis(100)).await;
        assert!(
            started.elapsed() < Duration::from_millis(1_000),
            "shutdown must never exceed its budget on a hung stop"
        );
        wait_until(
            || registry.overlap_counts("s") == (0, 1),
            "the hung stop to be recorded as abandoned",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hung_dependent_gates_its_dependency_until_the_ceiling_bounds_it() {
        let (registry, control) = test_service_registry();
        let mut a = test_instance("a", "label: a\ndepends_on: b\nstop: hang\nepoch: 0");
        a.1.policy.stop_deadline = Some(Duration::from_millis(100));
        // b hangs too, so its stop can only conclude through the shutdown
        // ceiling: the order of the two stop-start events is what proves a
        // kept b leased while a's stop was pending.
        let b = test_instance("b", "label: b\nstop: hang\nepoch: 0");
        let cfg = services_config(vec![a, b]);
        registry.commit_and_retire(reload(&registry, &cfg, &["a"]).await.unwrap());
        let handle_a = committed_handle(&registry, "a");
        let handle_b = committed_handle(&registry, "b");
        drop((handle_a, handle_b));

        let started = Instant::now();
        registry.shutdown(Duration::from_millis(200)).await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "shutdown stays inside its budget even with a hung dependent chain"
        );

        wait_until(
            || registry.overlap_counts("a") == (0, 1),
            "the hung dependent to be abandoned",
        )
        .await;
        wait_until(
            || registry.overlap_counts("b") == (0, 1),
            "the dependency to be abandoned at the same ceiling",
        )
        .await;
        let events = control.events();
        let position = |event: &TestEvent| events.iter().position(|recorded| recorded == event);
        let (Some(stop_a), Some(stop_b)) = (
            position(&TestEvent::StopStarted("a".to_owned())),
            position(&TestEvent::StopStarted("b".to_owned())),
        ) else {
            panic!("both stop hooks must start: {events:?}");
        };
        assert!(
            stop_a < stop_b,
            "b's stop starts only after a's hung stop gave up and released the lease: {events:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn overlap_view_snapshot_reports_live_services_and_retiring_only_overlap() {
        let (registry, _control) = test_service_registry();
        let cfg = services_config(vec![
            test_instance("s", "label: s\nepoch: 0"),
            test_instance("t", "label: t\ndepends_on: s\nepoch: 0"),
        ]);
        registry.commit_and_retire(reload(&registry, &cfg, &["t"]).await.unwrap());
        let handle = committed_handle(&registry, "s");
        let committed = {
            let state = registry.state.lock();
            Arc::clone(state.committed.as_ref().unwrap())
        };

        // The cross-crate read API on the committed generation.
        assert_eq!(committed.len(), 2, "the committed generation serves both instances");
        assert!(
            committed.contains("s") && committed.contains("t"),
            "contains answers by name"
        );
        assert_eq!(committed.iter().count(), 2, "iter visits every entry once");
        let s_entry = committed.get("s").unwrap();
        let t_entry = committed.get("t").unwrap();
        assert_eq!(
            s_entry.factory_id(),
            "test_service",
            "factory_id exposes the registered type"
        );
        assert!(
            s_entry.type_name().contains("TestService"),
            "type_name exposes the payload type, got: {}",
            s_entry.type_name()
        );
        assert!(s_entry.dependencies().is_empty(), "s declares no dependencies");
        assert_eq!(
            t_entry.dependencies(),
            &BTreeSet::from(["s".to_owned()]),
            "t declares its s dependency"
        );
        assert_eq!(
            s_entry.snapshot().state,
            ServiceHealth::Ready,
            "entry snapshot reports health"
        );
        assert!(
            !s_entry.same_instance(t_entry),
            "distinct instances are not pointer-equal"
        );
        assert!(
            s_entry.same_instance(committed.get("s").unwrap()),
            "the same entry is pointer-equal"
        );

        // Remove s and t; the held handle keeps s draining past the commit.
        let cfg2 = services_config(vec![test_instance("t2", "label: t2\nepoch: 0")]);
        registry.commit_and_retire(reload(&registry, &cfg2, &["t2"]).await.unwrap());
        let committed2 = {
            let state = registry.state.lock();
            Arc::clone(state.committed.as_ref().unwrap())
        };

        let view = registry.overlap_view();
        assert_eq!(
            view.counts("s"),
            (1, 0),
            "the overlap view shares the registry's counters"
        );
        wait_until(|| view.counts("t") == (0, 0), "t's unheld retirement to finish").await;
        let usage = BTreeMap::from([
            ("s".to_owned(), BTreeSet::from(["pipe_s".to_owned()])),
            ("t2".to_owned(), BTreeSet::from(["pipe_t".to_owned()])),
        ]);
        let snapshot = view.snapshot(&committed2, &usage, Instant::now());
        assert_eq!(snapshot.generation, 1, "the snapshot carries the serving generation id");
        assert_eq!(
            snapshot.services.len(),
            1,
            "only t2 is live in the committed generation"
        );
        let t2_view = snapshot.services.iter().find(|service| service.name == "t2").unwrap();
        assert_eq!(
            t2_view.pipelines,
            BTreeSet::from(["pipe_t".to_owned()]),
            "usage maps pipelines onto the view"
        );
        assert!(
            t2_view.dependencies.is_empty() && t2_view.dependents.is_empty(),
            "t2 has no dependency edges"
        );
        assert_eq!(t2_view.health.state, ServiceHealth::Ready, "health flows into the view");
        assert!(!t2_view.stale, "state-driven health is never stale");
        assert_eq!(
            snapshot.retiring_only,
            vec![RetiringServiceView {
                name: "s".to_owned(),
                draining_instances: 1,
                abandoned_instances: 0,
            }],
            "the removed, still-draining s shows as retiring-only"
        );

        drop(handle);
        wait_until(|| view.counts("s") == (0, 0), "the removal retirement to finish").await;
        let settled = view.snapshot(&committed2, &usage, Instant::now());
        assert!(
            settled.retiring_only.is_empty(),
            "nothing is retiring once the drain finishes: {:?}",
            settled.retiring_only
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_orders_dependents_before_dependencies_without_retained_handles() {
        let (factories, shared, _classify_called) = probe_factories();
        let cfg = services_config(vec![
            instance("a", "probe", "value: 1\ndeps: [b]"),
            instance("b", "probe", "value: 2"),
        ]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["a"]);
        let registry = shared_registry(factories);
        let prepared = registry
            .prepare(validated, &refs, &BTreeSet::new(), &CancellationToken::new())
            .await
            .unwrap();
        registry.commit_and_retire(prepared);

        // ProbeFactory resolves its dependency handle during create and drops
        // it immediately, so no lease enforces the order; the declared graph
        // must.
        registry.shutdown(Duration::from_secs(5)).await;
        assert_eq!(
            *shared.stopped.lock(),
            vec![1, 2],
            "the dependent a stops before its dependency b"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_with_extreme_duration_does_not_panic() {
        let registry = shared_registry(ServiceFactoryRegistry::new());
        registry.shutdown(Duration::from_secs(u64::MAX)).await;
    }

    #[test]
    fn shutdown_polls_from_a_thread_without_a_tokio_runtime() {
        let runtime = ServiceRuntime::new(RuntimeMode::Owned { threads: 1 }).unwrap();
        let registry = ServiceRegistry::new(runtime, ServiceFactoryRegistry::new());
        std::thread::spawn(move || {
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let std::task::Poll::Ready(()) = std::pin::pin!(registry.shutdown(Duration::from_secs(1))).poll(&mut cx)
            else {
                panic!("shutdown must complete on a non-Tokio thread via ServiceRuntime");
            };
        })
        .join()
        .unwrap();
    }

    #[test]
    fn draining_guard_drop_publishes_abandonment_before_releasing() {
        let tracker = Arc::new(OverlapTracker::default());
        tracker.draining_instances.store(1, Ordering::SeqCst);
        let guard = DrainingGuard::new(Arc::clone(&tracker));
        drop(guard);
        assert_eq!(
            tracker.draining_instances.load(Ordering::SeqCst),
            0,
            "the reservation is released"
        );
        assert_eq!(
            tracker.abandoned_instances.load(Ordering::SeqCst),
            1,
            "an interrupted retirement is accounted as abandoned"
        );
    }

    #[test]
    fn overlap_snapshot_never_combines_stale_abandoned_with_released_draining() {
        for _ in 0..1_000 {
            let tracker = Arc::new(OverlapTracker::default());
            tracker.draining_instances.store(1, Ordering::SeqCst);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let writer = {
                let tracker = Arc::clone(&tracker);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let guard = DrainingGuard::new(Arc::clone(&tracker));
                    guard.abandon();
                })
            };
            let reader = {
                let tracker = Arc::clone(&tracker);
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..100 {
                        let (abandoned, draining) = tracker.snapshot();
                        assert!(
                            !(abandoned == 0 && draining == 0),
                            "snapshot combined a stale abandoned count with a released draining count"
                        );
                    }
                })
            };
            reader.join().unwrap();
            writer.join().unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rollback_releases_every_reservation_for_multiple_instances() {
        let (factories, shared, _classify_called) = probe_factories();
        let cfg = services_config(vec![
            instance("a", "probe", "value: 1\ndeps: [b, c]\nfail: true"),
            instance("b", "probe", "value: 2"),
            instance("c", "probe", "value: 3"),
        ]);
        let validated = ServiceRegistry::validate(&cfg, &factories).unwrap();
        let refs = closure(&validated, &["a"]);
        let registry = shared_registry(factories);
        let Err(err) = registry
            .prepare(validated, &refs, &BTreeSet::new(), &CancellationToken::new())
            .await
        else {
            panic!("the root must fail after creating b and c");
        };
        assert!(
            matches!(err, ServiceError::StartupFailed { .. }),
            "the root create failure propagates, got: {err:?}"
        );
        wait_until(
            || shared.stopped.lock().len() == 2,
            "both created instances to roll back",
        )
        .await;
        assert_eq!(
            *shared.stopped.lock(),
            vec![3, 2],
            "rollback runs in reverse creation order"
        );
        wait_until(
            || registry.overlap_counts("b") == (0, 0) && registry.overlap_counts("c") == (0, 0),
            "every rollback reservation to be released",
        )
        .await;
    }
}
