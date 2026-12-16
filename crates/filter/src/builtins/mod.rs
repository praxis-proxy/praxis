// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Built-in filter implementations, organized by protocol and category.

pub mod http;
mod tcp;
#[cfg(feature = "udp-proxy")]
mod udp;
#[cfg(feature = "basic-auth-filter")]
pub use http::BasicAuthFilter;
#[cfg(feature = "cloud-events-filter")]
pub use http::CloudEventsFilter;
#[cfg(feature = "iterative-request-router")]
pub use http::IterativeRequestRouterFilter;
#[cfg(feature = "spiffe")]
pub use http::PeerIdentityTrustFilter;
pub use http::{
    AccessLogFilter, CircuitBreakerFilter, CompressionFilter, ContainsValue, CorsFilter, CredentialInjectionFilter,
    CsrfFilter, DisallowedOriginMode, EndpointLease, EndpointReselector, EndpointSelectorFilter,
    ForwardedHeadersFilter, GrpcDetectionFilter, GrpcStatusFilter, GrpcTimeoutFilter, GrpcWebFilter, GuardrailsAction,
    GuardrailsFilter, HeadClassifierFilter, HeaderFilter, IpAclFilter, JsonBodyFieldFilter, JsonBodyFilter,
    JsonBodyOps, JsonRpcFilter, LoadBalancerFilter, PathRewriteFilter, PiiKind, RateLimitFilter, RateLimitMode,
    RateLimitScope, RedirectFilter, RedirectStatus, RequestIdFilter, RouterFilter, RuleTargetKind, SessionStore,
    SessionStoreRegistry, StaticResponseFilter, StickySessionsFilter, TimeoutFilter, TraceContextFilter,
    UrlRewriteFilter, access_record_already_emitted, bodyless_response, emit_access_record, encode_trailer_frame,
    has_dot_dot_traversal, mark_access_record_emitted, normalize_rewritten_path, shutdown_access_log_sinks,
};
#[cfg(feature = "bandwidth")]
pub use http::{BandwidthLimitFilter, BandwidthMode};
#[cfg(feature = "policy-engine")]
pub use http::{
    PolicyFilter, PolicyPluginFactoryFn, PolicyResponseContext, PolicyResponseOutput, PolicySecretProviderFactoryFn,
    fips_crypto_blocker, register_policy_plugin_factory, register_secret_provider_factory,
};
pub use tcp::{SniRouterFilter, TcpAccessLogFilter, TcpLoadBalancerFilter};
#[cfg(feature = "udp-proxy")]
pub use udp::observability::udp_access_log::UdpAccessLogFilter;
#[cfg(feature = "udp-proxy")]
pub use udp::traffic_management::udp_load_balancer::UdpLoadBalancerFilter;
