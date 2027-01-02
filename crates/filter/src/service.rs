// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Registry-managed service primitives.
//!
//! A [`Service`] is built by a service factory and activated by the service
//! registry into a [`ServiceHandle`], which is bound into every
//! [`ServiceRef`] that declared a dependency on the named service. Handles
//! are capability-isolated: they expose the domain payload and health readers
//! only, while the lease tracker keeps an instance from being retired until
//! the last handle drops.
//!
//! Instance lifecycle runs through the other pieces here: [`ServiceCtx`]
//! spawns an instance's background tasks into a cleanup scope that teardown
//! drains within one stop budget ([`stop`]), on the runtime the host or the
//! registry owns ([`runtime`]).

// The registry (`registry`, S2) and the pipeline binding (S3) are the
// production callers of this crate-private activation and lease seam. Seams
// those later tasks own — drain-gated retirement, `ServiceRef` binding —
// still have unit tests as their only non-test callers, so dead-code
// analysis would flag them in the non-test build; the expectation is
// confined to that build so test builds do not see an unfulfilled
// expectation.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "registry is the production caller from S1-4 on")
)]

pub mod cleanup;
pub mod factory;
pub mod handle;
pub mod health;
pub mod lease;
pub mod registry;
pub mod registry_validate;
pub(crate) mod retire;
pub mod runtime;
pub mod stop;
pub mod test_service;

pub use cleanup::ServiceCtx;
pub use factory::{
    ConfigChange, MAX_SERVICE_DEPTH, NamespaceKey, ServiceDeps, ServiceError, ServiceFactory, ServiceFactoryRegistry,
    StartupMigration,
};
pub use handle::{BoxFuture, Service, ServiceHandle, ServiceNotActive, ServiceRef};
pub use health::{HealthFreshness, HealthSnapshot, ServiceHealth, ServiceReason};
pub use lease::ServiceLease;
pub use registry::{
    PreparedServiceGeneration, RetiringServiceView, ServiceEntry, ServiceGeneration, ServiceOverlapView,
    ServiceRegistry, ServiceSnapshot, ServiceView,
};
pub use registry_validate::ValidatedServices;
pub use runtime::{RuntimeMode, ServiceRuntime};
pub use stop::{StopContext, StopError, StopOutcome};
pub use test_service::{
    TestEvent, TestHealthKind, TestService, TestServiceConfig, TestServiceControl, TestServiceFactory, TestStopKind,
};
