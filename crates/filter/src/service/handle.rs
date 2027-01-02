// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Capability-isolated service handles.
//!
//! A [`Service`] is what a service factory builds; activating it yields a
//! [`ServiceHandle`] — the only way request-path code reaches the service
//! payload, through `Deref`, plus health readers. The handle exposes no stop
//! or lifecycle surface: retirement authority stays with the registry, which
//! holds the lease tracker and the stop hook registered via
//! [`Service::on_stop`]. A [`ServiceRef`] is the late-bound slot a filter
//! declares at build time; it resolves to the handle only once the registry
//! activates the service.
//!
//! The stop hook registered via [`Service::on_stop`] is driven by the service
//! registry's stop executor (see [`super::stop`]), which hands the hook a
//! [`StopContext`] bounded by the instance's stop budget.

use std::{
    any::{TypeId, type_name},
    collections::BTreeSet,
    ops::Deref,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::Instant,
};

use parking_lot::Mutex;

use super::{
    cleanup::CleanupScope,
    factory::{ErasedService, ErasedStopFn, HealthProbe, LivePayload},
    health::{HealthModel, HealthSnapshot, ServiceHealth},
    lease::{LeaseTracker, ServiceLease},
    stop::{StopContext, StopError},
};

/// A boxed, `Send` future, as produced by service stop hooks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Boxed stop hook registered via [`Service::on_stop`].
pub(crate) type StopCallback<T> =
    Box<dyn FnOnce(Arc<T>, StopContext) -> BoxFuture<'static, Result<(), StopError>> + Send + Sync>;

/// The named service has not been activated yet.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("service `{name}` has not been activated yet")]
pub struct ServiceNotActive {
    /// Name of the inactive service.
    pub name: Arc<str>,
}

/// A built service instance, awaiting activation by the registry.
///
/// Service factories construct it, the builder methods consume and return
/// `Self`, and activation splits it into the request-path [`ServiceHandle`]
/// plus the registry-side lease tracker and stop hook. Activation authority
/// stays with the registry: `Self::activate` is crate-private, so
/// request-path code never activates or retires services.
pub struct Service<T: Send + Sync + 'static> {
    /// The service payload.
    inner: Arc<T>,
    /// How health is sampled.
    health: HealthModel<T>,
    /// Stop hook registered via [`Self::on_stop`], if any.
    stop: Option<StopCallback<T>>,
}

impl<T: Send + Sync + 'static> Service<T> {
    /// Build a service around `inner`.
    ///
    /// Health defaults to state-driven [`ServiceHealth::Ready`]; declare a
    /// real probe with [`Self::with_state_health`] or
    /// [`Self::with_heartbeat_health`].
    #[must_use]
    pub fn new(inner: Arc<T>) -> Self {
        Self {
            inner,
            health: HealthModel::ready(),
            stop: None,
        }
    }

    /// Declare in-process, state-driven health.
    ///
    /// The probe runs on every health read; its answer is fresh by
    /// construction and never expires against `health_max_age`.
    #[must_use]
    pub fn with_state_health<F>(self, probe: F) -> Self
    where
        F: Fn(&T) -> ServiceHealth + Send + Sync + 'static,
    {
        let mut this = self;
        this.health = HealthModel::StateDriven(Arc::new(probe));
        this
    }

    /// Declare external, heartbeat-backed health.
    ///
    /// The probe returns the last observed sample with its instant, or `None`
    /// while no sample has landed yet — in which case health fails closed to
    /// `ServiceHealth::Degraded(ServiceReason::BackendUnreachable)` with
    /// `HealthFreshness::NeverObserved`, which is always stale.
    #[must_use]
    pub fn with_heartbeat_health<F>(self, probe: F) -> Self
    where
        F: Fn(&T) -> Option<(ServiceHealth, Instant)> + Send + Sync + 'static,
    {
        let mut this = self;
        this.health = HealthModel::Heartbeat(Arc::new(probe));
        this
    }

    /// Register the stop hook to run at retirement.
    ///
    /// The hook receives the payload and a [`StopContext`], and reports
    /// success or a secret-free [`StopError`] reason. The service registry's
    /// stop executor drives it at retirement, bounded by the instance's stop
    /// budget; until then it is carried through activation unchanged.
    #[must_use]
    pub fn on_stop<F>(self, stop: F) -> Self
    where
        F: FnOnce(Arc<T>, StopContext) -> BoxFuture<'static, Result<(), StopError>> + Send + Sync + 'static,
    {
        let mut this = self;
        this.stop = Some(Box::new(stop));
        this
    }

    /// Erase into the registry's type-erased instance form
    /// (crate-internal).
    ///
    /// Repackages the built service for the registry: the payload, its
    /// health probe, and the type-erased stop hook become the
    /// [`LivePayload`]; the lease tracker (initial instance lease dropped,
    /// so `wait_drained` only waits for minted handles) and the instance's
    /// cleanup scope move to the [`ErasedService`]. The registry owns stop
    /// execution and payload clearing at retirement.
    pub(crate) fn erase(self, factory_id: &'static str, cleanup: CleanupScope) -> ErasedService {
        let Self { inner, health, stop } = self;
        let probe = health.into_probe(Arc::clone(&inner));
        let stop = erase_stop(stop, Arc::clone(&inner));
        let (tracker, initial_lease) = LeaseTracker::new();
        drop(initial_lease);
        ErasedService {
            payload: Mutex::new(Some(LivePayload { inner, probe, stop })),
            cleanup,
            tracker,
            type_id: TypeId::of::<T>(),
            type_name: type_name::<T>(),
            factory_id,
            factory_config: None,
            dependencies: BTreeSet::new(),
        }
    }

    /// Activate: take the instance lease and split off the request-path
    /// handle.
    ///
    /// Returns the [`ServiceHandle`], the [`LeaseTracker`] the registry
    /// retires and drains, and the stop hook if one was registered.
    pub(crate) fn activate(self) -> (ServiceHandle<T>, LeaseTracker, Option<StopCallback<T>>) {
        let Self { inner, health, stop } = self;
        let (tracker, lease) = LeaseTracker::new();
        let probe = health.into_probe(Arc::clone(&inner));
        (
            ServiceHandle {
                inner,
                probe,
                _lease: lease,
            },
            tracker,
            stop,
        )
    }
}

/// Type-erase a stop hook: the payload moves into the closure so the
/// registry can run the hook without knowing `T`.
fn erase_stop<T: Send + Sync + 'static>(stop: Option<StopCallback<T>>, inner: Arc<T>) -> Option<ErasedStopFn> {
    stop.map(|hook| {
        let erased: ErasedStopFn = Box::new(move |ctx: StopContext| hook(inner, ctx));
        erased
    })
}

/// The request-path handle to an activated service.
///
/// Dereferences to the domain payload `T` and reads health; it exposes no stop
/// or lifecycle surface. Every clone keeps the instance leased: the registry
/// cannot retire the instance until the last handle (and every clone) drops.
pub struct ServiceHandle<T: Send + Sync + 'static> {
    /// The service payload.
    inner: Arc<T>,
    /// Health probe built from the declared health model.
    probe: Arc<dyn Fn() -> HealthSnapshot + Send + Sync>,
    /// Keeps the owning instance leased until every handle drops.
    _lease: ServiceLease,
}

// Manual rather than derived: deriving would impose `T: Clone`, but a handle
// clone is a cheap lease increment that must work for any `T`.
impl<T: Send + Sync + 'static> Clone for ServiceHandle<T> {
    #[expect(
        clippy::used_underscore_binding,
        reason = "the handle holds its lease but never reads it; the `_lease` field name is frozen contract"
    )]
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            probe: Arc::clone(&self.probe),
            _lease: self._lease.clone(),
        }
    }
}

impl<T: Send + Sync + 'static> Deref for ServiceHandle<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<T: Send + Sync + 'static> ServiceHandle<T> {
    /// Build a handle from erased parts (crate-internal).
    ///
    /// The dependency-resolution path: the payload `Arc<T>` and probe come
    /// from the dependency's [`ErasedService`], and `lease` is an
    /// additional lease acquired from its tracker.
    pub(crate) fn from_parts(inner: Arc<T>, probe: HealthProbe, lease: ServiceLease) -> Self {
        Self {
            inner,
            probe,
            _lease: lease,
        }
    }

    /// The service's current health and how fresh that answer is.
    #[must_use]
    pub fn snapshot(&self) -> HealthSnapshot {
        (self.probe)()
    }

    /// The service's current health.
    #[must_use]
    pub fn health(&self) -> ServiceHealth {
        self.snapshot().state
    }
}

/// A late-bound reference to a named service.
///
/// Declared at pipeline-build time; resolves to the activated
/// [`ServiceHandle`] once the registry activates the service. Until then —
/// and permanently after the instance is retired away — every accessor fails
/// with [`ServiceNotActive`].
pub struct ServiceRef<T: Send + Sync + 'static> {
    /// Name of the referenced service.
    name: Arc<str>,
    /// Activation slot; written exactly once by the registry.
    slot: Arc<OnceLock<ServiceHandle<T>>>,
}

// Manual rather than derived: deriving would impose `T: Clone`, but a
// reference clone just shares the activation slot.
impl<T: Send + Sync + 'static> Clone for ServiceRef<T> {
    fn clone(&self) -> Self {
        Self {
            name: Arc::clone(&self.name),
            slot: Arc::clone(&self.slot),
        }
    }
}

impl<T: Send + Sync + 'static> ServiceRef<T> {
    /// An unbound reference to the service called `name`.
    pub(crate) fn new(name: impl Into<Arc<str>>) -> Self {
        Self {
            name: name.into(),
            slot: Arc::new(OnceLock::new()),
        }
    }

    /// Name of the referenced service.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The activated handle, if the service is active.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceNotActive`] until the registry has activated the
    /// service.
    pub fn get(&self) -> Result<&ServiceHandle<T>, ServiceNotActive> {
        self.slot.get().ok_or_else(|| ServiceNotActive {
            name: Arc::clone(&self.name),
        })
    }

    /// The service's current health, if it is active.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceNotActive`] like [`Self::get`].
    pub fn health(&self) -> Result<ServiceHealth, ServiceNotActive> {
        Ok(self.get()?.health())
    }

    /// The service's current health snapshot, if it is active.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceNotActive`] like [`Self::get`].
    pub fn snapshot(&self) -> Result<HealthSnapshot, ServiceNotActive> {
        Ok(self.get()?.snapshot())
    }

    /// Bind the activated handle into the slot.
    ///
    /// # Errors
    ///
    /// Returns the handle unchanged if the slot was already bound: a service
    /// activates exactly once.
    pub(crate) fn bind(&self, handle: ServiceHandle<T>) -> Result<(), ServiceHandle<T>> {
        self.slot.set(handle)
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
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };

    use super::*;
    use crate::service::health::{HealthFreshness, ServiceReason};

    /// Minimal upstream-ish payload shared by the handle tests.
    struct Upstream {
        reachable: AtomicBool,
    }

    fn ready_upstream() -> Arc<Upstream> {
        Arc::new(Upstream {
            reachable: AtomicBool::new(true),
        })
    }

    #[test]
    fn state_driven_health_never_expires_on_idle() {
        let service = Service::new(ready_upstream()).with_state_health(|upstream| {
            if upstream.reachable.load(Ordering::Relaxed) {
                ServiceHealth::Ready
            } else {
                ServiceHealth::Degraded(ServiceReason::BackendUnreachable)
            }
        });
        let (handle, ..) = service.activate();
        let snapshot = handle.snapshot();
        assert_eq!(
            snapshot.state,
            ServiceHealth::Ready,
            "a state-driven probe reports the payload's state"
        );
        assert_eq!(
            snapshot.freshness,
            HealthFreshness::StateDriven,
            "state-driven health is fresh by construction"
        );
        assert!(
            !snapshot.is_stale(Instant::now() + Duration::from_secs(36000), Duration::from_secs(30)),
            "state-driven health never expires, even after hours of idleness"
        );
        assert_eq!(
            handle.health(),
            ServiceHealth::Ready,
            "health() delegates to snapshot().state"
        );
    }

    #[test]
    fn heartbeat_health_none_fails_closed_as_never_observed_and_degraded() {
        let never_sampled = Service::new(ready_upstream()).with_heartbeat_health(|_| None);
        let (handle, ..) = never_sampled.activate();
        let snapshot = handle.snapshot();
        assert_eq!(
            snapshot.state,
            ServiceHealth::Degraded(ServiceReason::BackendUnreachable),
            "a heartbeat service with no sample yet reports its backend as unreachable"
        );
        assert_eq!(
            snapshot.freshness,
            HealthFreshness::NeverObserved,
            "no heartbeat sample has been observed yet"
        );
        assert!(
            snapshot.is_stale(Instant::now(), Duration::from_secs(30)),
            "a never-observed heartbeat is stale regardless of max_age"
        );
        assert_eq!(
            handle.health(),
            ServiceHealth::Degraded(ServiceReason::BackendUnreachable),
            "health() fails closed when no heartbeat has landed"
        );
    }

    #[test]
    fn heartbeat_health_observed_sample_reports_state_and_instant() {
        let sampled =
            Service::new(ready_upstream()).with_heartbeat_health(|_| Some((ServiceHealth::Ready, Instant::now())));
        let (handle, ..) = sampled.activate();
        assert_eq!(
            handle.health(),
            ServiceHealth::Ready,
            "an observed heartbeat reports the sample state"
        );
        assert!(
            matches!(handle.snapshot().freshness, HealthFreshness::Observed(_)),
            "an observed heartbeat records the sample instant"
        );
    }

    /// Bind a freshly activated handle into `reference`, proving the second
    /// bind is rejected: the activation slot binds exactly once.
    fn bind_once(reference: &ServiceRef<Upstream>) {
        let (handle, ..) = Service::new(ready_upstream())
            .with_state_health(|_| ServiceHealth::Ready)
            .activate();
        assert!(reference.bind(handle).is_ok(), "binding the activated handle succeeds");
        let (other, ..) = Service::new(ready_upstream())
            .with_state_health(|_| ServiceHealth::Ready)
            .activate();
        assert!(reference.bind(other).is_err(), "the activation slot binds exactly once");
    }

    #[test]
    fn service_ref_before_activation_returns_not_active_and_binds_once() {
        let reference: ServiceRef<Upstream> = ServiceRef::new("upstream");
        assert_eq!(reference.name(), "upstream", "name() reports the referenced service");
        let Err(error) = reference.get() else {
            panic!("an unbound ServiceRef must not resolve")
        };
        assert_eq!(
            error,
            ServiceNotActive {
                name: Arc::from("upstream")
            },
            "get() reports which service is not active yet"
        );

        bind_once(&reference);
        let bound = reference.get().expect("a bound reference resolves");
        assert!(
            bound.reachable.load(Ordering::Relaxed),
            "Deref reaches the domain payload"
        );
        assert_eq!(
            reference.health(),
            Ok(ServiceHealth::Ready),
            "health() delegates through the bound handle"
        );
        assert_eq!(
            reference.snapshot().map(|snapshot| snapshot.freshness),
            Ok(HealthFreshness::StateDriven),
            "snapshot() delegates through the bound handle"
        );
    }

    #[test]
    fn on_stop_hook_is_carried_through_activation() {
        let service = Service::new(ready_upstream())
            .on_stop(|_payload, _ctx| Box::pin(async { Err(StopError::new(ServiceReason::CredentialsRejected)) }));
        let (_handle, _tracker, stop) = service.activate();
        assert!(stop.is_some(), "on_stop registers the hook that activation carries");
        assert_eq!(
            StopError::new(ServiceReason::CredentialsRejected).reason(),
            ServiceReason::CredentialsRejected,
            "StopError carries its secret-free reason"
        );
    }
}
