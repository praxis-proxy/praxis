// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Process-scoped lifecycle state shared by runtimes and protocol adapters.

use std::sync::Arc;

use tokio::sync::watch;

use super::service::{RuntimeServicesGate, RuntimeServicesStatus};

/// The externally visible phase of a Praxis server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecyclePhase {
    /// Configuration and listener startup are still in progress.
    Initializing,
    /// The network backend reached its serving phase.
    Serving,
    /// Shutdown has begun; no later transition may resume serving.
    Draining,
    /// Shutdown has completed.
    Stopped,
}

/// Why a lifecycle transition could not be applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    /// A serving transition was attempted after shutdown began.
    ShutdownStarted,
}

impl std::fmt::Display for LifecycleError {
    /// Write the error's operator-facing description.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ShutdownStarted => f.write_str("server shutdown has already started"),
        }
    }
}

impl std::error::Error for LifecycleError {}

/// Cloneable handle for the one server lifecycle state machine.
///
/// The watch channel is both the source of truth and the notification
/// mechanism, so readers and shutdown listeners cannot observe contradictory
/// copies of the phase.
#[derive(Clone, Debug)]
pub struct LifecycleHandle {
    /// One shared state across listeners and pipeline generations.
    state: Arc<LifecycleState>,
}

/// Signals owned by one server, independent of any metrics recorder.
#[derive(Debug)]
struct LifecycleState {
    /// HTTP requests, H2 drivers and contributed services hold receivers.
    #[cfg(feature = "pingora")]
    drain: watch::Sender<bool>,
    /// TCP forwarding stops at the drain deadline, before disconnect cleanup.
    #[cfg(feature = "pingora")]
    tcp: watch::Sender<bool>,
    /// Current phase for readiness probes and shutdown subscribers.
    phase: watch::Sender<LifecyclePhase>,
    /// Readiness of required embedding services.
    runtime_services: RuntimeServicesGate,
}

impl Default for LifecycleHandle {
    /// Build a handle in the initializing phase, like [`LifecycleHandle::new`].
    fn default() -> Self {
        Self::new()
    }
}

impl LifecycleHandle {
    /// Create a lifecycle handle in the initializing phase.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(LifecycleState {
                #[cfg(feature = "pingora")]
                drain: watch::Sender::new(false),
                #[cfg(feature = "pingora")]
                tcp: watch::Sender::new(false),
                phase: watch::Sender::new(LifecyclePhase::Initializing),
                runtime_services: RuntimeServicesGate::default(),
            }),
        }
    }

    /// Begin an irreversible drain and report whether this call won the race.
    pub fn begin_drain(&self) -> bool {
        self.transition(|phase| match phase {
            LifecyclePhase::Initializing | LifecyclePhase::Serving => Some(LifecyclePhase::Draining),
            LifecyclePhase::Draining | LifecyclePhase::Stopped => None,
        })
    }

    /// Let Pingora wait for the last tracked operation before stopping runtimes.
    #[cfg(feature = "pingora")]
    pub(super) fn drain_signal(&self) -> &watch::Sender<bool> {
        &self.state.drain
    }

    /// Revoke readiness and request shutdown when a required listener cannot start.
    #[cfg(all(feature = "udp-proxy", any(feature = "pingora", feature = "hyper")))]
    pub fn listener_startup_failed(&self, name: Arc<str>) {
        if self.begin_drain() {
            self.state.runtime_services.listener_failed(name);
        }
    }

    /// Publish serving after all required startup work has succeeded.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::ShutdownStarted`] once shutdown has begun.
    pub fn mark_serving(&self) -> Result<(), LifecycleError> {
        let changed = self.transition(|phase| match phase {
            LifecyclePhase::Initializing | LifecyclePhase::Serving => Some(LifecyclePhase::Serving),
            LifecyclePhase::Draining | LifecyclePhase::Stopped => None,
        });
        if changed || self.phase() == LifecyclePhase::Serving {
            Ok(())
        } else {
            Err(LifecycleError::ShutdownStarted)
        }
    }

    /// Mark shutdown complete.
    pub fn mark_stopped(&self) {
        _ = self.transition(|_phase| Some(LifecyclePhase::Stopped));
    }

    /// Return the current lifecycle phase.
    #[must_use]
    pub fn phase(&self) -> LifecyclePhase {
        *self.state.phase.borrow()
    }

    /// Shared gate for backend listener supervision.
    #[cfg(any(feature = "pingora", feature = "hyper"))]
    pub(super) fn runtime_services_gate(&self) -> &RuntimeServicesGate {
        &self.state.runtime_services
    }

    /// Current readiness of contributed services, including required listener startup failures.
    #[must_use]
    pub fn runtime_services_status(&self) -> RuntimeServicesStatus {
        self.state.runtime_services.status()
    }

    /// Subscribe to future lifecycle transitions.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<LifecyclePhase> {
        self.state.phase.subscribe()
    }

    /// Stop TCP forwarding and wait for the last disconnect hook.
    #[cfg(feature = "pingora")]
    pub(super) fn tcp_drain_signal(&self) -> &watch::Sender<bool> {
        &self.state.tcp
    }

    /// Hold this receiver through TCP forwarding, disconnect hooks and final accounting.
    /// A true value means the forwarding budget has expired.
    #[cfg(feature = "pingora")]
    #[must_use]
    pub fn track_tcp_session(&self) -> watch::Receiver<bool> {
        self.state.tcp.subscribe()
    }

    /// Keep a Pingora request, driver or service in the graceful drain.
    ///
    /// Hold the receiver until work finishes. When the drain expires the
    /// runtime may cancel the task before it observes the stop signal.
    ///
    /// ```
    /// use praxis_core::server::LifecycleHandle;
    ///
    /// let lifecycle = LifecycleHandle::new();
    /// let request = lifecycle.track_work();
    /// lifecycle.begin_drain();
    /// assert!(!*request.borrow());
    /// drop(request);
    /// ```
    #[cfg(feature = "pingora")]
    #[must_use]
    pub fn track_work(&self) -> watch::Receiver<bool> {
        self.state.drain.subscribe()
    }

    /// Apply one state transition through the watch channel's synchronized value.
    fn transition(&self, transition: impl FnOnce(LifecyclePhase) -> Option<LifecyclePhase>) -> bool {
        self.state.phase.send_if_modified(|phase| match transition(*phase) {
            Some(next) => {
                let changed = *phase != next;
                *phase = next;
                changed
            },
            None => false,
        })
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests use unwrap for brevity")]
mod tests {
    use super::*;

    #[test]
    /// A new handle starts initializing and can become serving.
    fn starts_initializing_and_can_become_serving() {
        let lifecycle = LifecycleHandle::new();

        assert_eq!(lifecycle.phase(), LifecyclePhase::Initializing);
        lifecycle.mark_serving().unwrap();
        assert_eq!(lifecycle.phase(), LifecyclePhase::Serving);
    }

    #[test]
    /// Drain is irreversible and repeated calls are no-ops.
    fn drain_is_irreversible_and_repeated_drain_is_a_noop() {
        let lifecycle = LifecycleHandle::new();

        assert!(lifecycle.begin_drain());
        assert!(!lifecycle.begin_drain());
        assert_eq!(lifecycle.phase(), LifecyclePhase::Draining);
        assert_eq!(lifecycle.mark_serving(), Err(LifecycleError::ShutdownStarted));
    }

    #[cfg(all(feature = "udp-proxy", any(feature = "pingora", feature = "hyper")))]
    #[test]
    fn listener_startup_failure_wins_over_late_readiness() {
        let lifecycle = LifecycleHandle::new();
        lifecycle.listener_startup_failed("dns".into());
        lifecycle.listener_startup_failed("telemetry".into());
        assert_eq!(lifecycle.mark_serving(), Err(LifecycleError::ShutdownStarted));
        assert_eq!(lifecycle.phase(), LifecyclePhase::Draining);
        assert_eq!(
            lifecycle.runtime_services_status(),
            RuntimeServicesStatus::StartupFailed("dns".into())
        );
    }

    #[cfg(all(feature = "udp-proxy", any(feature = "pingora", feature = "hyper")))]
    #[test]
    fn ordinary_shutdown_wins_over_late_listener_failure() {
        let lifecycle = LifecycleHandle::new();
        assert!(lifecycle.begin_drain());
        lifecycle.listener_startup_failed("dns".into());
        assert_eq!(lifecycle.runtime_services_status(), RuntimeServicesStatus::Ready);
    }

    #[test]
    /// A stopped handle ignores later transitions.
    fn stopped_wins_over_later_transitions() {
        let lifecycle = LifecycleHandle::new();

        lifecycle.mark_stopped();
        assert_eq!(lifecycle.phase(), LifecyclePhase::Stopped);
        assert!(!lifecycle.begin_drain());
        assert_eq!(lifecycle.mark_serving(), Err(LifecycleError::ShutdownStarted));
    }

    #[test]
    fn repeated_mark_serving_is_an_idempotent_noop() {
        let lifecycle = LifecycleHandle::new();
        let mut receiver = lifecycle.subscribe();

        lifecycle.mark_serving().unwrap();
        assert!(receiver.has_changed().is_ok_and(|changed| changed));
        receiver.borrow_and_update();

        lifecycle.mark_serving().unwrap();
        assert!(
            !receiver.has_changed().is_ok_and(|changed| changed),
            "a repeated mark_serving must not notify subscribers"
        );
        assert_eq!(lifecycle.phase(), LifecyclePhase::Serving);
    }

    #[test]
    fn clones_and_subscribers_observe_one_state() {
        let lifecycle = LifecycleHandle::new();
        let clone = lifecycle.clone();
        let mut receiver = clone.subscribe();

        lifecycle.mark_serving().unwrap();
        assert!(receiver.has_changed().is_ok_and(|changed| changed));
        assert_eq!(*receiver.borrow_and_update(), LifecyclePhase::Serving);
        assert_eq!(clone.phase(), LifecyclePhase::Serving);
    }
}
