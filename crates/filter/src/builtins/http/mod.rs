// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! HTTP protocol filters, organized by category.

pub(crate) mod compile_user_regex;
mod observability;
pub mod payload_processing;
mod security;
mod traffic_management;
mod transformation;
pub(crate) mod value_safety;

#[cfg(feature = "cloud-events-filter")]
pub use observability::CloudEventsFilter;
pub(crate) use observability::is_valid_inbound_id;
pub use observability::{
    AccessLogFilter, RequestIdFilter, TraceContextFilter, access_record_already_emitted, bodyless_response,
    emit_access_record, mark_access_record_emitted, shutdown_access_log_sinks,
};
pub use payload_processing::{
    CompressionFilter, GrpcWebFilter, JsonBodyFieldFilter, JsonBodyFilter, JsonBodyOps, JsonRpcFilter,
    encode_trailer_frame,
};
#[cfg(feature = "basic-auth-filter")]
pub use security::BasicAuthFilter;
#[cfg(feature = "spiffe")]
pub use security::PeerIdentityTrustFilter;
pub use security::{
    ContainsValue, CorsFilter, CredentialInjectionFilter, CsrfFilter, DisallowedOriginMode, ForwardedHeadersFilter,
    GuardrailsAction, GuardrailsFilter, IpAclFilter, PiiKind, RuleTargetKind,
};
#[cfg(feature = "policy-engine")]
pub use security::{
    PolicyFilter, PolicyPluginFactoryFn, PolicyResponseContext, PolicyResponseOutput, PolicySecretProviderFactoryFn,
    fips_crypto_blocker, register_policy_plugin_factory, register_secret_provider_factory,
};
#[cfg(feature = "iterative-request-router")]
pub use traffic_management::IterativeRequestRouterFilter;
#[cfg(feature = "bandwidth")]
pub use traffic_management::{BandwidthLimitFilter, BandwidthMode};
pub use traffic_management::{
    CircuitBreakerFilter, EndpointLease, EndpointReselector, EndpointSelectorFilter, GrpcDetectionFilter,
    GrpcTimeoutFilter, HeadClassifierFilter, LoadBalancerFilter, RateLimitFilter, RateLimitMode, RateLimitScope,
    RedirectFilter, RedirectStatus, RouterFilter, StaticResponseFilter, StickySessionsFilter, TimeoutFilter,
    sticky_sessions::{SessionStore, SessionStoreRegistry},
};
#[cfg(feature = "chain-binding")]
pub(crate) use traffic_management::{ClusterEntry, build_cluster_entry};
pub use transformation::{
    GrpcStatusFilter, HeaderFilter, PathRewriteFilter, UrlRewriteFilter, has_dot_dot_traversal,
    normalize_rewritten_path,
};
