// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Cancellation and task-drain scope for one service instance.
//!
//! A `CleanupScope` (crate-private) owns the instance's [`CancellationToken`]
//! and [`TaskTracker`]. Background tasks spawned through the paired
//! [`ServiceCtx`] land in the tracker, so teardown
//! (`CleanupScope::shutdown_and_stop`) cancels them, drains them, and runs
//! the stop hook inside one `stop_deadline` budget shared across the whole
//! `cancel → drain → stop` sequence — there is no separate timeout per
//! phase, so a task or hook that ignores cancellation can never stretch
//! retirement past the budget.

use std::{sync::Arc, time::Instant};

use parking_lot::Mutex;
use praxis_core::config::ServicePolicy;
use tokio::{runtime::Handle, task::JoinHandle};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use super::{
    factory::{DependencyInstances, ServiceError},
    handle::ServiceHandle,
    stop::{StopContext, StopError, StopOutcome, add_clamped_duration, run_stop_with_deadline},
};

/// Cancellation and drain scope owned by one service instance.
///
/// The registry spawns the instance's background tasks through the paired
/// [`ServiceCtx`] so they land in the scope's [`TaskTracker`]; at retirement
/// [`Self::shutdown_and_stop`] tears the whole scope down inside a single
/// stop budget. Cheap to clone: the token and tracker are shared.
#[derive(Clone)]
pub(crate) struct CleanupScope {
    /// Cancels every task spawned into the scope.
    cancel: CancellationToken,
    /// Tracks spawned tasks so teardown can drain them.
    tracker: TaskTracker,
    /// Serializes task admission with `cancel` so post-cancellation spawns
    /// cannot enter the tracker after `close()` + `wait()`.
    admission: Arc<Mutex<bool>>,
    /// Abort handles for spawned tasks, so teardown can kill tasks that
    /// outlive the drain deadline instead of leaking them.
    aborts: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl CleanupScope {
    /// A fresh scope with an uncancelled token and an empty tracker.
    pub(crate) fn new() -> Self {
        Self {
            cancel: CancellationToken::new(),
            tracker: TaskTracker::new(),
            admission: Arc::new(Mutex::new(true)),
            aborts: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Cancel the scope's tasks and close its tracker to new spawns.
    ///
    /// Idempotent: this is the first half of teardown, run by
    /// [`Self::shutdown_and_stop`] before the drain.
    pub(crate) fn cancel(&self) {
        let mut open = self.admission.lock();
        *open = false;
        self.cancel.cancel();
        self.tracker.close();
        drop(open);
    }

    /// Abort every task that outlived the drain deadline (crate-internal).
    ///
    /// [`TaskTracker`] deliberately does not abort on drop, so teardown must
    /// do it explicitly; otherwise a task holding a cloned [`ServiceCtx`]
    /// keeps the tracker alive and runs forever.
    pub(crate) fn abort_tasks(&self) {
        for abort in self.aborts.lock().drain(..) {
            abort.abort();
        }
    }

    /// Cancel the scope's tasks, drain them, and run the stop hook.
    ///
    /// The whole teardown runs inside one `stop_deadline` window starting
    /// now, clamped to `outer_ceiling` when the process itself is shutting
    /// down: tasks that ignore cancellation are aborted at the deadline as
    /// [`StopOutcome::TimedOut`] with no progress, and the hook — built by
    /// `stop` from the [`StopContext`] carrying whatever budget remains —
    /// runs under that same shared budget, with at most one progress
    /// extension.
    pub(crate) async fn shutdown_and_stop<S, F>(
        &self,
        stop: S,
        policy: ServicePolicy,
        outer_cancel: &CancellationToken,
        outer_ceiling: Option<Instant>,
    ) -> StopOutcome
    where
        S: FnOnce(StopContext) -> F + Send,
        F: Future<Output = Result<(), StopError>> + Send,
    {
        let mut cleanup_guard = CleanupAbortGuard::new(self);
        let mut deadline = add_clamped_duration(Instant::now(), policy.stop_deadline);
        if let Some(ceiling) = outer_ceiling {
            deadline = deadline.min(ceiling);
        }
        self.cancel();
        tokio::select! {
            biased;
            () = outer_cancel.cancelled() => return StopOutcome::Cancelled,
            drained = tokio::time::timeout_at(deadline.into(), self.tracker.wait()) => {
                if drained.is_err() {
                    return StopOutcome::TimedOut { progressed: false };
                }
            }
        }
        let ctx = StopContext::new(deadline, policy, outer_ceiling, outer_cancel.clone());
        let stop_fut = stop(ctx.clone());
        let outcome = run_stop_with_deadline(stop_fut, ctx).await;
        cleanup_guard.disarm();
        outcome
    }
}

/// Cancels and aborts a [`CleanupScope`]'s background tasks if a retirement
/// is dropped before its stop sequence (crate-internal).
///
/// Armed before any wait — dependent completion, lease drain, or the stop
/// hook — so an abort at any point still cancels the instance's tasks. It
/// never runs `on_stop`, so an active lease still protects the payload.
pub(crate) struct CleanupAbortGuard {
    /// Scope cancelled and aborted on drop.
    cleanup: CleanupScope,
    /// Whether the guard should still cancel on drop.
    armed: bool,
}

impl CleanupAbortGuard {
    /// Arm a guard for `cleanup`.
    pub(crate) fn new(cleanup: &CleanupScope) -> Self {
        Self {
            cleanup: cleanup.clone(),
            armed: true,
        }
    }

    /// Disarm after the normal stop sequence took ownership of cleanup.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}
impl Drop for CleanupAbortGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cleanup.cancel();
            self.cleanup.abort_tasks();
        }
    }
}

/// The context a service factory receives while its service is created.
///
/// Spawns the service's background tasks into the owning instance's cleanup
/// scope, observes the instance's cancellation, and resolves the declared
/// service dependencies through [`Self::service`]. Cheap to clone; cloned
/// only during service `create` and background task spawning, never on the
/// request hot path.
#[derive(Clone)]
pub struct ServiceCtx {
    /// The instance's cancellation and drain scope.
    cleanup: CleanupScope,
    /// Runtime every spawned task is scheduled onto.
    runtime: Handle,
    /// Activated dependencies this `create` call may resolve;
    /// `None` until the registry attaches them.
    dependencies: Option<Arc<DependencyInstances>>,
}

impl ServiceCtx {
    /// Build the context for one service instance.
    ///
    /// `cleanup` is the scope the registry later tears down via
    /// [`CleanupScope::shutdown_and_stop`]. The registry attaches the
    /// instance's declared dependencies via [`Self::with_dependencies`]
    /// right before `create`.
    pub(crate) fn new(runtime: Handle, cleanup: CleanupScope) -> Self {
        Self {
            cleanup,
            runtime,
            dependencies: None,
        }
    }

    /// Attach the activated dependencies for one instance's `create` call
    /// (crate-internal).
    ///
    /// The registry passes exactly the instances this factory declared in
    /// `validate_config`, already activated in leaf-first order.
    pub(crate) fn with_dependencies(self, dependencies: DependencyInstances) -> Self {
        Self {
            dependencies: Some(Arc::new(dependencies)),
            ..self
        }
    }

    /// The instance's cleanup scope, for the registry's teardown path.
    pub(crate) fn cleanup(&self) -> &CleanupScope {
        &self.cleanup
    }

    /// Resolve a declared service dependency to its activated handle.
    ///
    /// The handle is capability-isolated and keeps the dependency leased
    /// until it drops; teardown of the dependency waits for that.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::UndeclaredDependency`] when no dependency
    /// table is attached or `name` is not among the declared dependencies
    /// the registry provided, [`ServiceError::TypeMismatch`] when `B` is
    /// not the dependency's payload type, and [`ServiceError::Cancelled`]
    /// when the dependency has been retired and drained.
    pub fn service<B: Send + Sync + 'static>(&self, name: &str) -> Result<ServiceHandle<B>, ServiceError> {
        let instance = self
            .dependencies
            .as_deref()
            .and_then(|instances| instances.get(name))
            .ok_or_else(|| ServiceError::UndeclaredDependency { name: name.to_owned() })?;
        instance.handle::<B>(name)
    }

    /// Spawn a background task belonging to this service instance.
    ///
    /// The task is tracked by the instance's cleanup scope and scheduled
    /// onto the service runtime, so teardown drains it inside the stop
    /// budget. Tasks that observe [`Self::cancelled`] exit promptly at
    /// retirement.
    pub fn spawn<F>(&self, f: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let open = self.cleanup.admission.lock();
        if !*open {
            drop(open);
            let handle = self.runtime.spawn(std::future::pending::<F::Output>());
            handle.abort();
            return handle;
        }
        let handle = self.cleanup.tracker.spawn_on(f, &self.runtime);
        let mut aborts = self.cleanup.aborts.lock();
        aborts.retain(|abort| !abort.is_finished());
        aborts.push(handle.abort_handle());
        drop(aborts);
        drop(open);
        handle
    }

    /// Whether the instance's scope has been cancelled for teardown.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cleanup.cancel.is_cancelled()
    }

    /// Resolve when the instance's scope is cancelled for teardown.
    pub async fn cancelled(&self) {
        self.cleanup.cancel.cancelled().await;
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use std::{
        collections::BTreeMap,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };

    use praxis_core::config::ServicePolicy;
    use tokio::runtime::Handle;
    use tokio_util::sync::CancellationToken;

    use super::{CleanupScope, ServiceCtx};
    use crate::service::{
        Service, ServiceError, ServiceHealth,
        stop::{StopContext, StopError, StopOutcome},
    };

    /// Policy with millisecond-scale budgets so deadline tests run fast.
    fn budget_policy(stop_deadline_ms: u64, grace_ms: u64) -> ServicePolicy {
        ServicePolicy {
            stop_deadline: Duration::from_millis(stop_deadline_ms),
            stop_progress_grace: Duration::from_millis(grace_ms),
            ..ServicePolicy::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_ctx_spawn_cancels_and_drains_before_stop_runs() {
        let ctx = ServiceCtx::new(Handle::current(), CleanupScope::new());
        assert!(!ctx.is_cancelled(), "a fresh scope is not cancelled");
        let drained = Arc::new(AtomicBool::new(false));
        let task_seen = Arc::clone(&drained);
        let task_ctx = ctx.clone();
        let _task = ctx.spawn(async move {
            task_ctx.cancelled().await;
            task_seen.store(true, Ordering::SeqCst);
        });
        let hook_seen = Arc::clone(&drained);
        let outcome = ctx
            .cleanup()
            .shutdown_and_stop(
                move |_hook: StopContext| async move {
                    assert!(
                        hook_seen.load(Ordering::SeqCst),
                        "the spawned task must drain before the stop hook runs"
                    );
                    Ok::<(), StopError>(())
                },
                budget_policy(2_000, 1_000),
                &CancellationToken::new(),
                None,
            )
            .await;
        assert_eq!(outcome, StopOutcome::Stopped, "a stop after a clean drain completes");
        assert!(ctx.is_cancelled(), "teardown cancels the scope's token");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawned_task_ignoring_cancellation_times_out_in_drain() {
        let ctx = ServiceCtx::new(Handle::current(), CleanupScope::new());
        // Ignores cancellation: still parked when the drain deadline hits.
        let _hang = ctx.spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let started = Instant::now();
        let outcome = ctx
            .cleanup()
            .shutdown_and_stop(
                |_hook: StopContext| async { Ok::<(), StopError>(()) },
                budget_policy(150, 100),
                &CancellationToken::new(),
                None,
            )
            .await;
        assert_eq!(
            outcome,
            StopOutcome::TimedOut { progressed: false },
            "a task that ignores cancellation abandons the stop at the drain deadline"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "the drain waits until the 150ms deadline"
        );
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the drain must stop at the deadline, not wait for the hanging task"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawned_task_ignoring_cancellation_is_aborted_at_the_drain_deadline() {
        let ctx = ServiceCtx::new(Handle::current(), CleanupScope::new());
        let task = ctx.spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let outcome = ctx
            .cleanup()
            .shutdown_and_stop(
                |_hook: StopContext| async { Ok::<(), StopError>(()) },
                budget_policy(50, 50),
                &CancellationToken::new(),
                None,
            )
            .await;
        assert_eq!(
            outcome,
            StopOutcome::TimedOut { progressed: false },
            "the drain still reports the timeout"
        );
        let err = task.await.unwrap_err();
        assert!(
            err.is_cancelled(),
            "the uncooperative task is aborted at the deadline, not leaked: {err}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outer_cancellation_aborts_tracked_tasks_without_waiting_for_the_drain() {
        let ctx = ServiceCtx::new(Handle::current(), CleanupScope::new());
        let task = ctx.spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let outer = CancellationToken::new();
        outer.cancel();
        let outcome = ctx
            .cleanup()
            .shutdown_and_stop(
                |_hook: StopContext| async { Ok::<(), StopError>(()) },
                budget_policy(5_000, 100),
                &outer,
                None,
            )
            .await;
        assert_eq!(
            outcome,
            StopOutcome::Cancelled,
            "outer cancellation short-circuits the drain"
        );
        let err = task.await.unwrap_err();
        assert!(
            err.is_cancelled(),
            "the uncooperative task is aborted on outer cancellation, not leaked: {err}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_and_stop_hands_context_to_hook_and_shares_one_budget() {
        let ctx = ServiceCtx::new(Handle::current(), CleanupScope::new());
        let task_ctx = ctx.clone();
        // Exits ~150ms after cancellation, so the drain eats part of the budget.
        let _drain = ctx.spawn(async move {
            task_ctx.cancelled().await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        });
        let hook = |hook: StopContext| async move {
            let before = hook.remaining();
            assert!(
                before <= Duration::from_millis(450),
                "the hook's budget is what remains after the drain, not a fresh stop_deadline"
            );
            hook.progress("draining batches");
            assert!(
                hook.remaining() > before,
                "progress within the grace window extends the shared budget"
            );
            Ok::<(), StopError>(())
        };
        let outer = CancellationToken::new();
        let outcome = ctx
            .cleanup()
            .shutdown_and_stop(hook, budget_policy(500, 400), &outer, None)
            .await;
        assert_eq!(
            outcome,
            StopOutcome::Stopped,
            "the hook completes inside the shared budget"
        );
    }

    #[tokio::test]
    async fn post_cancellation_spawn_is_rejected_before_running() {
        let ctx = ServiceCtx::new(Handle::current(), CleanupScope::new());
        ctx.cleanup().cancel();
        let ran = Arc::new(AtomicBool::new(false));
        let ran_clone = Arc::clone(&ran);
        let post_handle = ctx.spawn(async move {
            ran_clone.store(true, Ordering::SeqCst);
        });
        assert!(
            post_handle.await.unwrap_err().is_cancelled(),
            "post-cancellation spawn must be rejected before running"
        );
        assert!(
            !ran.load(Ordering::SeqCst),
            "post-cancellation task body must never execute"
        );
    }

    /// Payload for the dependency-resolution tests.
    struct UpstreamPool {
        /// Capacity read through the resolved handle.
        capacity: u32,
    }

    /// Payload used to trigger a type mismatch.
    struct WrongPayload;

    /// Build a context resolving one activated `UpstreamPool` dependency.
    fn upstream_ctx() -> ServiceCtx {
        let upstream = Service::new(Arc::new(UpstreamPool { capacity: 7 })).with_state_health(|_| ServiceHealth::Ready);
        let instances = BTreeMap::from([("pg".to_owned(), Arc::new(upstream.erase("pool", CleanupScope::new())))]);
        ServiceCtx::new(Handle::current(), CleanupScope::new()).with_dependencies(instances)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_ctx_resolves_declared_dependencies_to_typed_handles() {
        let ctx = upstream_ctx();
        let handle = ctx.service::<UpstreamPool>("pg").unwrap();
        assert_eq!(handle.capacity, 7, "Deref reaches the resolved payload");
        assert_eq!(
            handle.health(),
            ServiceHealth::Ready,
            "health flows through the minted handle"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn service_ctx_rejects_undeclared_mistyped_and_tableless_lookups() {
        let ctx = upstream_ctx();
        let Err(err) = ctx.service::<UpstreamPool>("undeclared") else {
            panic!("a name never declared in validate_config must be rejected");
        };
        assert!(
            matches!(err, ServiceError::UndeclaredDependency { .. }),
            "a name never declared in validate_config is rejected, got: {err:?}"
        );
        let Err(err) = ctx.service::<WrongPayload>("pg") else {
            panic!("resolving with the wrong payload type must be rejected");
        };
        assert!(
            matches!(err, ServiceError::TypeMismatch { .. }),
            "resolving with the wrong payload type is rejected, got: {err:?}"
        );

        let bare = ServiceCtx::new(Handle::current(), CleanupScope::new());
        let Err(err) = bare.service::<UpstreamPool>("pg") else {
            panic!("a context without a dependency table must reject every lookup");
        };
        assert!(
            matches!(err, ServiceError::UndeclaredDependency { .. }),
            "a context without a dependency table rejects every lookup, got: {err:?}"
        );
    }
}
