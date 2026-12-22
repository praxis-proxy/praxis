// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Health types for registry-managed services.
//!
//! [`ServiceHealth`] is what a service currently is, [`HealthFreshness`] is
//! how trustworthy that answer is, and [`HealthSnapshot`] pairs them. A
//! service declares where its health comes from; `HealthModel` turns that
//! declaration into the probe closure a service handle samples on every
//! health read.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use serde::Serialize;

/// Open taxonomy of secret-free reasons a service is degraded or stopping.
///
/// The taxonomy is open (`#[non_exhaustive]`): new reasons may appear. Values
/// never carry detail that could leak a secret or a mispasted credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ServiceReason {
    /// The backing endpoint could not be reached.
    BackendUnreachable,
    /// The service rejected the credentials it was configured with.
    CredentialsRejected,
    /// The service is shutting down or restarting.
    ShuttingDown,
    /// Anything else, without detail.
    Other,
}

/// What a service currently is.
///
/// Closed domain partition: matching code must name both variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceHealth {
    /// The service accepts work.
    Ready,
    /// The service is up but refuses or degrades work for `reason`.
    Degraded(ServiceReason),
}

/// How fresh a [`ServiceHealth`] answer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthFreshness {
    /// In-process, state-driven health; `health_max_age` never expires it.
    StateDriven,
    /// Periodic heartbeat sample recorded at this instant.
    Observed(Instant),
    /// A heartbeat-backed service whose probe loop has not recorded an
    /// initial sample yet.
    NeverObserved,
}

/// A service's health together with how that answer was obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthSnapshot {
    /// The service's current health state.
    pub state: ServiceHealth,
    /// How the state was obtained.
    pub freshness: HealthFreshness,
}

impl HealthSnapshot {
    /// Whether the snapshot is older than `max_age` as of `now`.
    ///
    /// State-driven health never expires, a heartbeat sample expires once it
    /// is older than `max_age`, and a heartbeat service with no sample yet is
    /// always stale — fail closed.
    #[must_use]
    pub fn is_stale(&self, now: Instant, max_age: Duration) -> bool {
        match self.freshness {
            HealthFreshness::StateDriven => false,
            HealthFreshness::Observed(at) => now.saturating_duration_since(at) > max_age,
            HealthFreshness::NeverObserved => true,
        }
    }
}

/// State-driven probe: samples health from the service payload itself.
type StateProbe<T> = Arc<dyn Fn(&T) -> ServiceHealth + Send + Sync>;

/// Heartbeat probe: returns the last observed sample, or `None` before the
/// first sample lands.
type HeartbeatProbe<T> = Arc<dyn Fn(&T) -> Option<(ServiceHealth, Instant)> + Send + Sync>;

/// How a service samples its health: from its own state, or from an external
/// heartbeat loop.
pub(crate) enum HealthModel<T> {
    /// In-process state decides; the answer is fresh by construction.
    StateDriven(StateProbe<T>),
    /// An external heartbeat loop records samples; a missing sample fails
    /// closed.
    Heartbeat(HeartbeatProbe<T>),
}

impl<T> HealthModel<T>
where
    T: Send + Sync + 'static,
{
    /// The default model: state-driven health that reports
    /// [`ServiceHealth::Ready`].
    ///
    /// A service that declares no health source is healthy by construction;
    /// only a declared heartbeat can fail closed.
    pub(crate) fn ready() -> Self {
        Self::StateDriven(Arc::new(|_inner: &T| ServiceHealth::Ready))
    }

    /// Convert the model into the probe closure a service handle samples.
    pub(crate) fn into_probe(self, inner: Arc<T>) -> Arc<dyn Fn() -> HealthSnapshot + Send + Sync> {
        match self {
            Self::StateDriven(probe) => Arc::new(move || HealthSnapshot {
                state: probe(&inner),
                freshness: HealthFreshness::StateDriven,
            }),
            Self::Heartbeat(probe) => Arc::new(move || match probe(&inner) {
                Some((state, at)) => HealthSnapshot {
                    state,
                    freshness: HealthFreshness::Observed(at),
                },
                None => HealthSnapshot {
                    // Fail closed (SEC-CAPABILITY): a heartbeat service that
                    // has never recorded a sample is unreachable, not healthy.
                    state: ServiceHealth::Degraded(ServiceReason::BackendUnreachable),
                    freshness: HealthFreshness::NeverObserved,
                },
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{HealthFreshness, HealthSnapshot, ServiceHealth};

    #[test]
    fn heartbeat_health_observed_staleness_respects_max_age() {
        let max_age = Duration::from_secs(30);
        let observed_at = Instant::now();
        let snapshot = HealthSnapshot {
            state: ServiceHealth::Ready,
            freshness: HealthFreshness::Observed(observed_at),
        };
        assert!(
            !snapshot.is_stale(observed_at + max_age, max_age),
            "a sample exactly max_age old is not stale"
        );
        assert!(
            snapshot.is_stale(observed_at + max_age + Duration::from_nanos(1), max_age),
            "a sample one nanosecond past max_age is stale"
        );
    }
}
