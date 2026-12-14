// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! HTTP traffic management filters: routing, load balancing, timeout enforcement, redirects and static responses.

#[cfg(feature = "bandwidth")]
mod bandwidth_limit;
mod circuit_breaker;
mod endpoint_selector;
mod grpc_detection;
mod grpc_timeout;
mod head_classifier;
#[cfg(feature = "iterative-request-router")]
mod iterative_request_router;
mod load_balancer;
mod rate_limit;
mod redirect;
mod router;
mod static_response;
pub(crate) mod sticky_sessions;
mod timeout;
pub(crate) mod token_bucket;

#[cfg(feature = "bandwidth")]
pub use bandwidth_limit::{BandwidthLimitFilter, BandwidthMode};
pub use circuit_breaker::CircuitBreakerFilter;
pub use endpoint_selector::EndpointSelectorFilter;
pub use grpc_detection::GrpcDetectionFilter;
pub use grpc_timeout::GrpcTimeoutFilter;
pub use head_classifier::HeadClassifierFilter;
#[cfg(feature = "iterative-request-router")]
pub use iterative_request_router::IterativeRequestRouterFilter;
#[cfg(feature = "chain-binding")]
pub(crate) use load_balancer::{ClusterEntry, build_cluster_entry};
pub use load_balancer::{EndpointLease, EndpointReselector, LoadBalancerFilter};
pub use rate_limit::{RateLimitFilter, RateLimitMode, RateLimitScope};
pub use redirect::{RedirectFilter, RedirectStatus};
pub use router::RouterFilter;
pub use static_response::StaticResponseFilter;
pub use sticky_sessions::StickySessionsFilter;
pub use timeout::TimeoutFilter;

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Strip the port from a `Host` header value, handling bracketed IPv6.
///
/// ```ignore
/// assert_eq!(strip_port("example.com:8080"), "example.com");
/// assert_eq!(strip_port("[::1]:8080"), "[::1]");
/// assert_eq!(strip_port("example.com"), "example.com");
/// ```
pub(crate) fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        match host.find(']') {
            Some(i) => host.get(..=i).unwrap_or(host),
            None => host,
        }
    } else {
        host.split(':').next().unwrap_or(host)
    }
}
