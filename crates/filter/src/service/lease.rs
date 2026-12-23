// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Lease tracking for service instance retirement.
//!
//! Every activated service instance owns exactly one `LeaseTracker`: a
//! single [`tokio::sync::watch`] cell holding the lease state. Handles hold
//! `ServiceLease` RAII guards; retirement waits for `retired && count == 0`,
//! which `watch` evaluates level-triggered, so a retirement racing the final
//! lease drop can never lose a wakeup.

use tokio::sync::watch;

/// The single source of truth for lease bookkeeping.
///
/// Lives in one `watch` cell; every mutation goes through
/// [`watch::Sender::send_if_modified`], so waiters always observe a
/// consistent `(count, retired)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LeaseState {
    /// Number of live leases, including clones.
    pub(crate) count: usize,
    /// Whether the owning instance has been retired.
    pub(crate) retired: bool,
}

/// Counts live leases for one service instance and publishes its drain state.
///
/// Backed by one [`tokio::sync::watch`] channel: there is no separate counter
/// or notification flag, so there is no second piece of state for a wakeup
/// race to desynchronize.
pub(crate) struct LeaseTracker {
    /// Sender into the shared lease-state cell.
    tx: watch::Sender<LeaseState>,
}

impl Clone for LeaseTracker {
    fn clone(&self) -> Self {
        Self { tx: self.tx.clone() }
    }
}

impl LeaseTracker {
    /// Create a tracker together with the instance lease of a fresh service.
    ///
    /// The `watch` cell is seeded with `count: 0, retired: false` and the
    /// instance lease immediately takes it to `count: 1`. This is the one
    /// acquisition that cannot fail: the tracker is brand new, so the
    /// retirement guard cannot apply.
    pub(crate) fn new() -> (Self, ServiceLease) {
        let (tx, _rx) = watch::channel(LeaseState {
            count: 0,
            retired: false,
        });
        acquire(&tx);
        let lease = ServiceLease { tx: tx.clone() };
        (Self { tx }, lease)
    }

    /// Try to acquire an additional lease.
    ///
    /// Returns `None` permanently once the instance has been retired and every
    /// lease has dropped: a `0 → 1` resurrection is impossible. While leases
    /// are still alive (`count >= 1`), acquisition stays open, mirroring
    /// [`ServiceLease::clone`].
    pub(crate) fn try_acquire(&self) -> Option<ServiceLease> {
        let mut acquired = false;
        self.tx.send_if_modified(|state| {
            if state.retired && state.count == 0 {
                // Retired and fully drained: this instance never comes back.
                return false;
            }
            state.count = state.count.saturating_add(1);
            acquired = true;
            true
        });
        acquired.then(|| ServiceLease { tx: self.tx.clone() })
    }

    /// Retire the instance.
    ///
    /// Idempotent. Once retired, the tracker drains as soon as the live lease
    /// count reaches zero, and stays permanently un-acquirable afterwards.
    pub(crate) fn retire(&self) {
        self.tx.send_if_modified(|state| {
            state.retired = true;
            true
        });
    }

    /// Wait until the instance is retired and every lease has dropped.
    ///
    /// Level-triggered: the wait inspects the current lease state on first
    /// poll and after every change notification, so a `retire()` racing the
    /// final [`ServiceLease`] drop can never lose a wakeup.
    pub(crate) async fn wait_drained(&self) {
        let mut rx = self.tx.subscribe();
        // The channel cannot close while the tracker — which owns a sender —
        // is borrowed here, so the error arm is unreachable in practice.
        if rx.wait_for(|state| state.retired && state.count == 0).await.is_err() {
            // Nothing further can ever be leased once the tracker itself is
            // gone: treat a closed channel as final.
        }
    }
}

/// Increment the live-lease count and notify drain waiters.
///
/// Used only where acquisition cannot fail: [`LeaseTracker::new`] (a fresh
/// tracker is never retired) and [`ServiceLease::clone`] (the guard being
/// cloned proves `count >= 1`).
fn acquire(tx: &watch::Sender<LeaseState>) {
    tx.send_if_modified(|state| {
        state.count = state.count.saturating_add(1);
        true
    });
}

/// RAII guard keeping a service instance leased.
///
/// Every service handle holds one (privately). Cloning is always allowed
/// while at least one lease is alive, even after retirement; dropping the
/// last lease lets a retired instance drain.
pub struct ServiceLease {
    /// Sender into the tracker's shared lease-state cell.
    tx: watch::Sender<LeaseState>,
}

impl Clone for ServiceLease {
    fn clone(&self) -> Self {
        // No retirement guard here: `self` existing proves `count >= 1`, so
        // this is a `1 → 2`-style increment, never a resurrection.
        acquire(&self.tx);
        Self { tx: self.tx.clone() }
    }
}

impl Drop for ServiceLease {
    fn drop(&mut self) {
        self.tx.send_if_modified(|state| {
            state.count = state.count.saturating_sub(1);
            true
        });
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
    use std::time::Duration;

    use super::LeaseTracker;

    #[tokio::test]
    async fn lease_tracker_prevents_resurrection_after_retired_and_zero_count() {
        let (tracker, lease) = LeaseTracker::new();
        tracker.retire();

        // While leases are alive, clones and fresh acquisitions stay open
        // (1 -> 2 and beyond), even though the instance is retired.
        let cloned = lease.clone();
        let extra = tracker
            .try_acquire()
            .expect("acquisition stays open while leases are alive");

        let pending = tokio::time::timeout(Duration::from_millis(50), tracker.wait_drained()).await;
        assert!(
            pending.is_err(),
            "wait_drained stays pending while cloned leases are alive"
        );

        drop(cloned);
        drop(extra);
        drop(lease);

        tokio::time::timeout(Duration::from_secs(5), tracker.wait_drained())
            .await
            .expect("retire plus the final lease drop must wake wait_drained");

        assert!(
            tracker.try_acquire().is_none(),
            "a retired, drained tracker can never be re-acquired: no 0 -> 1 resurrection"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_retire_and_drop_never_loses_wakeup() {
        const ITERATIONS: u32 = 500;
        for iteration in 0..ITERATIONS {
            let (tracker, lease) = LeaseTracker::new();
            let cloned = lease.clone();
            let retiree = tracker.clone();
            let mut joins = Vec::new();
            joins.push(tokio::spawn(async move {
                drop(lease);
            }));
            joins.push(tokio::spawn(async move {
                drop(cloned);
            }));
            joins.push(tokio::spawn(async move {
                retiree.retire();
                // Let the droppers interleave before and after retirement.
                tokio::task::yield_now().await;
            }));
            let drained = tokio::time::timeout(Duration::from_secs(5), tracker.wait_drained()).await;
            assert!(
                drained.is_ok(),
                "iteration {iteration}: wait_drained must not lose the retirement wakeup"
            );
            for join in joins {
                join.await.expect("race tasks must not panic");
            }
        }
    }
}
