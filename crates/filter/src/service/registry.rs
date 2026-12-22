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
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use dashmap::DashMap;
use parking_lot::Mutex;
use praxis_core::config::{ServicePolicy, ServicesConfig};
use tokio::{runtime::Handle, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;
use tracing::trace;

use super::{
    cleanup::{CleanupAbortGuard, CleanupScope, ServiceCtx},
    factory::{
        ConfigChange, DependencyInstances, ErasedFactory, ErasedService, ErasedStopFn, NamespaceKey, ServiceError,
        ServiceFactoryRegistry, StartupMigration,
    },
    health::ServiceReason,
    registry_validate::{ValidatedEntry, ValidatedServices},
    runtime::ServiceRuntime,
    stop::{StopContext, StopError, StopOutcome},
};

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
/// Normal completion calls [`Self::finish`] so the counter drops; if the
/// retirement future is dropped or panics, `Drop` still releases the
/// reservation and records the abandonment, keeping the guards' view
/// fail-closed.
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

    /// Account a concluded retirement and release the reservation.
    pub(crate) fn finish(mut self) {
        self.completed = true;
    }

    /// Publish an abandoned instance, then release the reservation.
    #[expect(dead_code, reason = "S2-2 uses it for timed-out and cancelled retirements")]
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

/// One generation of service instances, committed or candidate.
pub struct ServiceGeneration {
    /// Monotonic generation id, starting at `0`.
    pub id: u64,
    /// The named instances in this generation (crate-internal: look up by
    /// name, never iterate).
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
}

// -----------------------------------------------------------------------------
// PreparedServiceGeneration
// -----------------------------------------------------------------------------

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
                // reservation or leave background tasks running.
                for (((instance, policy), draining), cleanup_guard) in instances
                    .into_iter()
                    .zip(policies)
                    .zip(guards)
                    .zip(cleanup_guards)
                    .rev()
                {
                    retire_instance(&instance, policy, Some(policy.stop_deadline), cleanup_guard).await;
                    draining.finish();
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
    /// Every registered service factory, keyed by its `type:` name.
    factories: ServiceFactoryRegistry,
    /// Per-service-name overlap bookkeeping.
    overlap: DashMap<String, Arc<OverlapTracker>>,
    /// Mutable control-plane state. Shared (`Arc`) so an uncommitted
    /// [`PreparedServiceGeneration`] can spawn its rollback onto the state's
    /// retire task sink when dropped outside a registry method.
    state: Arc<Mutex<RegistryState>>,
}

impl ServiceRegistry {
    /// A registry running instance and retire tasks on `runtime`.
    #[must_use]
    pub fn new(runtime: ServiceRuntime, factories: ServiceFactoryRegistry) -> Self {
        Self {
            runtime,
            factories,
            overlap: DashMap::new(),
            state: Arc::new(Mutex::new(RegistryState::default())),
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
            run_migration(self.runtime.handle(), name, entry.policy.startup_deadline, migration).await?;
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
    /// replaced (minimal form; S2-2 expands this into the full drain-gated
    /// retirement — waiting for outstanding leases, counting abandoned
    /// instances, and retiring de-referenced services).
    ///
    /// Disarms the drop rollback first, then swaps the committed generation
    /// under the state lock and stops each replaced instance on the retire
    /// task sink.
    pub fn commit_and_retire(&self, mut prepared: PreparedServiceGeneration) {
        prepared.committed = true;
        let retired = std::mem::take(&mut prepared.retired_on_commit);
        let old = self.swap_committed(Arc::clone(&prepared.candidate));
        for (name, instance) in retired {
            let policy = old
                .as_ref()
                .and_then(|generation| generation.entries.get(&name).map(|entry| entry.policy))
                .unwrap_or_default();
            self.spawn_retire(&name, instance, policy);
        }
    }

    /// Prepare one service: guards, classification against the committed
    /// generation, and (re)creation.
    async fn prepare_one(
        &self,
        ctx: &mut PrepareCtx<'_>,
        name: &str,
        entry: ValidatedEntry,
    ) -> Result<(), ServiceError> {
        let factory = self.factory_for(&entry)?;
        migration_guard(&ctx.provisioned, name, &entry, factory)?;
        let tracker = self.tracker_for(name);
        let (abandoned, draining) = tracker.snapshot();
        Self::abandoned_guard(name, entry.policy, abandoned)?;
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
            retained_guard(ctx.retained_closure, name)?;
        }
        Self::overlap_guard(name, entry.policy, usize::from(old.is_some()), draining)?;
        let policy = entry.policy;
        let instance = self.create_instance(name, entry, &ctx.candidate, ctx.cancel).await?;
        record_created(ctx, name, (instance, policy, tracker), old.as_ref());
        Ok(())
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
        outcome
    }

    /// Reject a service whose abandoned instances reached the configured cap.
    fn abandoned_guard(name: &str, policy: ServicePolicy, abandoned: usize) -> Result<(), ServiceError> {
        if abandoned >= policy.max_abandoned_instances {
            return Err(ServiceError::RestartRequired {
                reason: format!("service '{name}' is at max_abandoned_instances ({abandoned})"),
            });
        }
        Ok(())
    }

    /// Enforce the overlap bound before constructing a new instance of
    /// `name`, where `live` counts the instance still serving in the
    /// committed generation.
    fn overlap_guard(name: &str, policy: ServicePolicy, live: usize, draining: usize) -> Result<(), ServiceError> {
        if live == 1 && policy.max_overlapping_instances == 1 {
            return Err(ServiceError::RestartRequired {
                reason: format!("service '{name}' allows one instance; a live restart needs a process restart"),
            });
        }
        if live + draining >= policy.max_overlapping_instances {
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

    /// Spawn one instance's retirement onto the retire task sink, reserving
    /// the draining counter synchronously before spawning.
    fn spawn_retire(&self, name: &str, instance: Arc<ErasedService>, policy: ServicePolicy) {
        let tracker = self.tracker_for(name);
        tracker.draining_instances.fetch_add(1, Ordering::SeqCst);
        let draining = DrainingGuard::new(Arc::clone(&tracker));
        let cleanup_guard = CleanupAbortGuard::new(&instance.cleanup);
        instance.tracker.retire();
        let handle = self.runtime.handle().clone();
        self.state.lock().retire_tasks.spawn_on(
            async move {
                let _draining = draining;
                retire_instance(&instance, policy, None, cleanup_guard).await;
            },
            &handle,
        );
    }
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

/// Run an instance's type-erased stop hook, if one was registered.
async fn run_stop_hook(stop: Option<ErasedStopFn>, ctx: StopContext) -> Result<(), StopError> {
    match stop {
        Some(hook) => hook(ctx).await,
        None => Ok(()),
    }
}

/// Stop and clear one instance outside the serving generation: retire its
/// lease tracker, wait for outstanding leases to drain, run its stop hook
/// inside the policy's stop budget, then drop the live payload when the stop
/// hook concluded so upstream dependency leases release in order.
async fn retire_instance(
    instance: &Arc<ErasedService>,
    policy: ServicePolicy,
    drain_timeout: Option<Duration>,
    mut cleanup_guard: CleanupAbortGuard,
) {
    instance.tracker.retire();
    let drained = if let Some(limit) = drain_timeout {
        timeout(limit, instance.tracker.wait_drained()).await.is_ok()
    } else {
        instance.tracker.wait_drained().await;
        true
    };
    if !drained {
        drop(cleanup_guard);
        return;
    }
    let stop = instance.take_stop();
    let outer = CancellationToken::new();
    let outcome = instance
        .cleanup
        .shutdown_and_stop(move |ctx: StopContext| run_stop_hook(stop, ctx), policy, &outer, None)
        .await;
    cleanup_guard.disarm();
    trace!(?outcome, "service instance stopped outside the serving generation");
    if matches!(outcome, StopOutcome::Stopped | StopOutcome::Failed(_)) {
        instance.clear_payload();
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
    clippy::too_many_lines,
    reason = "tests use unwrap/expect/indexing/panic for brevity; `create` keeps the frozen RPITIT signature and tests exceed the function-size lint"
)]
mod tests {
    use std::{sync::atomic::AtomicBool, time::Instant};

    use praxis_core::config::{ServiceInstanceConfig, ServicePolicyOverrides};
    use serde::{Deserialize, Serialize};
    use tokio::time::sleep;

    use super::*;
    use crate::service::{RuntimeMode, Service, ServiceDeps, ServiceFactory};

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
}
