// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Progress-aware stop execution for service retirement.
//!
//! A stop hook receives a [`StopContext`] bounded by the instance's
//! `stop_deadline` budget. The hook reports forward progress with
//! [`StopContext::progress`]; a report landing within `stop_progress_grace`
//! of the deadline extends the deadline at most once by up to `stop_deadline`,
//! clamped to the process shutdown ceiling, so a hook reporting progress
//! every millisecond cannot stall retirement forever. The stop runner
//! (`run_stop_with_deadline`, crate-private) drives a hook to a
//! [`StopOutcome`], dropping it in place when its budget runs out.
//!
//! [`StopError`] carries only a fixed [`ServiceReason`]: never a `String` or
//! a boxed driver error, so a failure containing a password or DSN cannot
//! leak into stop metrics or logs.

use std::{
    borrow::Cow,
    sync::Arc,
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use praxis_core::config::ServicePolicy;
use tokio_util::sync::CancellationToken;
use tracing::trace;

use super::health::ServiceReason;

/// Context handed to a service's stop hook while it runs at retirement.
///
/// Cloned cheaply into the hook so it can report progress, watch the
/// remaining budget, and observe process-level cancellation.
#[derive(Clone)]
pub struct StopContext {
    /// Stop clock shared between this context and its clones.
    clock: Arc<Mutex<StopClock>>,
    /// Process-level cancellation outranking the stop budget.
    cancel: CancellationToken,
}

/// Mutable stop-clock state shared between [`StopContext`] clones.
struct StopClock {
    /// Current hard deadline for the stop.
    deadline: Instant,
    /// Amount a single progress extension may add to the deadline.
    stop_deadline: Duration,
    /// A progress report within this window of the deadline extends it.
    stop_progress_grace: Duration,
    /// Process shutdown ceiling the deadline never crosses.
    outer_ceiling: Option<Instant>,
    /// Whether the one deadline extension has been spent.
    extended: bool,
    /// Whether any progress report has landed.
    progressed: bool,
}

/// Add `delta` to `base`, clamping to a 100-year horizon on overflow so an
/// extreme `Duration::from_secs(u64::MAX)` policy never panics.
pub(super) fn add_clamped_duration(base: Instant, delta: Duration) -> Instant {
    const MAX_HORIZON: Duration = Duration::from_secs(86_400 * 365 * 100);
    base.checked_add(delta)
        .or_else(|| base.checked_add(MAX_HORIZON))
        .unwrap_or(base)
}

impl StopContext {
    /// Build the context for one stop run.
    ///
    /// `deadline` is the stop budget's hard end — already reduced by any
    /// task drain that consumed part of it — `policy` supplies the extension
    /// amounts, `outer_ceiling` clamps extensions when the process itself is
    /// shutting down, and `cancel` is the process-level shutdown signal.
    pub(crate) fn new(
        deadline: Instant,
        policy: ServicePolicy,
        outer_ceiling: Option<Instant>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            clock: Arc::new(Mutex::new(StopClock {
                deadline,
                stop_deadline: policy.stop_deadline,
                stop_progress_grace: policy.stop_progress_grace,
                outer_ceiling,
                extended: false,
                progressed: false,
            })),
            cancel,
        }
    }

    /// Report that the stop hook is still making progress.
    ///
    /// A report landing within `stop_progress_grace` of the current deadline
    /// extends the deadline at most once by up to `stop_deadline`, clamped
    /// to the outer shutdown ceiling; later reports never extend again.
    pub fn progress(&self, step: impl Into<Cow<'static, str>>) {
        let step = step.into();
        let extended = self.extend_deadline_once();
        trace!(step = %step, extended, "stop progress reported");
    }

    /// Time left before the stop deadline.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.deadline().saturating_duration_since(Instant::now())
    }

    /// Whether process-level shutdown has cancelled this stop.
    #[must_use]
    pub fn cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Record the progress flag and, if within the grace window, spend the
    /// one deadline extension.
    fn extend_deadline_once(&self) -> bool {
        let mut clock = self.clock.lock();
        let Some(remaining) = clock.deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        clock.progressed = true;
        let within_grace = remaining <= clock.stop_progress_grace;
        if clock.extended || !within_grace {
            return false;
        }
        clock.extended = true;
        let mut extended = add_clamped_duration(clock.deadline, clock.stop_deadline);
        if let Some(ceiling) = clock.outer_ceiling {
            extended = extended.min(ceiling);
        }
        if extended > clock.deadline {
            clock.deadline = extended;
        }
        true
    }

    /// The current hard deadline, as tracked by the stop clock.
    fn deadline(&self) -> Instant {
        self.clock.lock().deadline
    }

    /// Whether any progress report has landed.
    fn progressed(&self) -> bool {
        self.clock.lock().progressed
    }
}

/// Why a service stop hook failed.
///
/// Carries only a fixed [`ServiceReason`]: never a `String` or boxed error,
/// so a driver failure containing a password or DSN cannot leak into stop
/// metrics or logs at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopError {
    /// Open, secret-free reason for the failure.
    reason: ServiceReason,
}

impl StopError {
    /// A stop failure with the given reason.
    #[must_use]
    pub fn new(reason: ServiceReason) -> Self {
        Self { reason }
    }

    /// The open, secret-free reason the stop hook failed.
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "`&self` accessor matches the frozen cross-task contract"
    )]
    #[must_use]
    pub fn reason(&self) -> ServiceReason {
        self.reason
    }
}

/// How a service stop concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StopOutcome {
    /// The stop hook completed within its budget.
    Stopped,
    /// The stop hook failed with this secret-free reason.
    Failed(ServiceReason),
    /// The stop budget ran out; callers count `progressed: false` instances
    /// towards `max_abandoned_instances`.
    TimedOut {
        /// Whether the hook ever reported progress before the deadline.
        progressed: bool,
    },
    /// Process-level shutdown cancelled the stop before it concluded.
    Cancelled,
}

/// Drive a service stop hook to a conclusion under its progress-aware
/// deadline.
///
/// Races the hook against the [`StopContext`] deadline — which a progress
/// report may extend at most once — and against process cancellation. A
/// hook still pending at the deadline is dropped in place and reported as
/// [`StopOutcome::TimedOut`].
pub(crate) async fn run_stop_with_deadline<F>(stop: F, ctx: StopContext) -> StopOutcome
where
    F: Future<Output = Result<(), StopError>> + Send,
{
    let mut stop = std::pin::pin!(stop);
    loop {
        let parked = tokio::time::sleep_until(ctx.deadline().into());
        tokio::pin!(parked);
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => return StopOutcome::Cancelled,
            result = &mut stop => {
                return match result {
                    Ok(()) => StopOutcome::Stopped,
                    Err(error) => StopOutcome::Failed(error.reason()),
                };
            }
            () = &mut parked => {
                if ctx.deadline() <= Instant::now() {
                    return StopOutcome::TimedOut { progressed: ctx.progressed() };
                }
                // The deadline moved on (progress extension): race again.
            }
        }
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
    use std::time::{Duration, Instant};

    use praxis_core::config::ServicePolicy;
    use tokio_util::sync::CancellationToken;

    use super::{StopContext, StopError, StopOutcome, run_stop_with_deadline};
    use crate::service::health::ServiceReason;

    /// Policy with millisecond-scale budgets so deadline tests run fast.
    fn fast_policy(stop_deadline_ms: u64, grace_ms: u64) -> ServicePolicy {
        ServicePolicy {
            stop_deadline: Duration::from_millis(stop_deadline_ms),
            stop_progress_grace: Duration::from_millis(grace_ms),
            ..ServicePolicy::default()
        }
    }

    /// Drive a hook that reports progress, stalls, and never finishes;
    /// returns the outcome plus how long the stop ran.
    async fn stalled_hook(policy: ServicePolicy, outer_ceiling: Option<Instant>) -> (StopOutcome, Duration) {
        let ctx = StopContext::new(
            Instant::now() + policy.stop_deadline,
            policy,
            outer_ceiling,
            CancellationToken::new(),
        );
        let hook = ctx.clone();
        let started = Instant::now();
        let stop = async move {
            // Within the grace window of the first deadline: extends once.
            tokio::time::sleep(Duration::from_millis(160)).await;
            hook.progress("draining batch 1");
            // Within the grace window of the extended deadline: no second
            // extension is available.
            tokio::time::sleep(Duration::from_millis(140)).await;
            hook.progress("draining batch 2");
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok::<(), StopError>(())
        };
        (run_stop_with_deadline(stop, ctx).await, started.elapsed())
    }

    /// Drive a hook that reports progress, sleeps past the original
    /// deadline, and finishes; returns the outcome.
    async fn hook_finishing_after_extension(policy: ServicePolicy) -> StopOutcome {
        let ctx = StopContext::new(
            Instant::now() + policy.stop_deadline,
            policy,
            None,
            CancellationToken::new(),
        );
        let hook = ctx.clone();
        let stop = async move {
            // Within the grace window of the first deadline: extends once.
            tokio::time::sleep(Duration::from_millis(160)).await;
            hook.progress("draining batch 1");
            assert!(
                hook.remaining() > Duration::from_millis(100),
                "the progress report must have extended the deadline"
            );
            // Past the original 200ms deadline: only reachable with the
            // extension.
            tokio::time::sleep(Duration::from_millis(120)).await;
            Ok::<(), StopError>(())
        };
        run_stop_with_deadline(stop, ctx).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_context_progress_within_grace_extends_deadline_once() {
        let policy = fast_policy(200, 150);
        assert_eq!(
            hook_finishing_after_extension(policy).await,
            StopOutcome::Stopped,
            "the extended deadline lets the hook finish past the original one"
        );

        let (outcome, elapsed) = stalled_hook(policy, None).await;
        assert_eq!(
            outcome,
            StopOutcome::TimedOut { progressed: true },
            "a stall after the one extension times out with progress reported"
        );
        assert!(
            elapsed >= Duration::from_millis(380),
            "the extension was granted: the original deadline was 200ms"
        );
        assert!(
            elapsed < Duration::from_millis(550),
            "no second extension: a progress loop cannot extend the stop forever"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_context_extension_clamps_to_outer_shutdown_ceiling() {
        let policy = fast_policy(300, 150);
        let ceiling = Instant::now() + Duration::from_millis(350);
        let (outcome, elapsed) = stalled_hook(policy, Some(ceiling)).await;
        assert_eq!(
            outcome,
            StopOutcome::TimedOut { progressed: true },
            "a stop clamped by the process ceiling still times out"
        );
        assert!(
            elapsed >= Duration::from_millis(330),
            "it runs until the outer ceiling, not the original deadline"
        );
        assert!(
            elapsed < Duration::from_millis(480),
            "it never reaches the unclamped extended deadline of 600ms"
        );
    }

    #[tokio::test]
    async fn stop_error_maps_to_failed_outcome_with_fixed_reason() {
        let policy = fast_policy(200, 150);
        let ctx = StopContext::new(
            Instant::now() + policy.stop_deadline,
            policy,
            None,
            CancellationToken::new(),
        );
        let stop = async { Err::<(), StopError>(StopError::new(ServiceReason::BackendUnreachable)) };
        assert_eq!(
            run_stop_with_deadline(stop, ctx).await,
            StopOutcome::Failed(ServiceReason::BackendUnreachable),
            "a failing hook maps to the Failed outcome carrying its fixed reason"
        );
        assert_eq!(
            StopError::new(ServiceReason::BackendUnreachable).reason(),
            ServiceReason::BackendUnreachable,
            "StopError exposes only its secret-free reason"
        );
    }

    #[tokio::test]
    async fn progress_after_deadline_is_rejected_and_extreme_duration_clamps() {
        let now = Instant::now();
        assert!(
            super::add_clamped_duration(now, Duration::from_secs(u64::MAX)) >= now,
            "extreme stop_deadline clamps without panicking"
        );
        let expired_ctx = StopContext::new(now, fast_policy(10, 5), None, CancellationToken::new());
        tokio::time::sleep(Duration::from_millis(5)).await;
        expired_ctx.progress("late report after deadline");
        assert!(
            !expired_ctx.progressed(),
            "progress reported after the deadline has passed must not count as timely progress"
        );
        assert_eq!(
            expired_ctx.deadline(),
            now,
            "progress reported after the deadline has passed must not extend it"
        );
    }
}
