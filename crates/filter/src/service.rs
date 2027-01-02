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

// The service registry (S1-4/S2-1) is the production caller of this
// crate-private activation and lease seam. Until it lands, the unit tests are
// the only callers, so dead-code analysis would flag the seam in the non-test
// build; the expectation is confined to that build so test builds do not see
// an unfulfilled expectation.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "registry is the production caller from S1-4 on")
)]

pub mod handle;
pub mod health;
pub mod lease;

pub use handle::{BoxFuture, Service, ServiceHandle, ServiceNotActive, ServiceRef, StopContext, StopError};
pub use health::{HealthFreshness, HealthSnapshot, ServiceHealth, ServiceReason};
pub use lease::ServiceLease;
