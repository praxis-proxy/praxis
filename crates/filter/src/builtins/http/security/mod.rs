// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! HTTP security filters: CORS, CSRF, IP access control, credential injection,
//! forwarded-header injection, guardrails, mTLS ingress trust enforcement,
//! and the (feature-gated) `policy` filter.

#[cfg(feature = "basic-auth-filter")]
mod basic_auth;
mod cors;
mod credential_injection;
mod csrf;
mod forwarded_headers;
mod guardrails;
mod ip_acl;
pub(crate) mod origin_matcher;
pub(crate) mod origin_normalize;
#[cfg(feature = "spiffe")]
mod peer_identity_trust;
#[cfg(feature = "policy-engine")]
mod policy;

#[cfg(feature = "basic-auth-filter")]
pub use basic_auth::BasicAuthFilter;
pub use cors::{CorsFilter, DisallowedOriginMode};
pub use credential_injection::CredentialInjectionFilter;
pub use csrf::CsrfFilter;
pub use forwarded_headers::ForwardedHeadersFilter;
pub use guardrails::{ContainsValue, GuardrailsAction, GuardrailsFilter, PiiKind, RuleTargetKind};
pub use ip_acl::IpAclFilter;
#[cfg(feature = "spiffe")]
pub use peer_identity_trust::PeerIdentityTrustFilter;
#[cfg(feature = "policy-engine")]
pub use policy::{
    PolicyFilter, PolicyPluginFactoryFn, PolicyResponseContext, PolicyResponseOutput, PolicySecretProviderFactoryFn,
    fips_crypto_blocker, register_policy_plugin_factory, register_secret_provider_factory,
};
