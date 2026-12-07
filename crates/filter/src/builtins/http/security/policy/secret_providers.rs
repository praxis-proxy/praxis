// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Secret provider registration for policy engines.
//!
//! See [`PolicyFilter`] for provider kinds and containment rules.
//!
//! [`PolicyFilter`]: super::PolicyFilter

use std::sync::Arc;

use super::{
    host_secret_providers::{PolicySecretProviderFactoryFn, host_secret_provider_factories},
    transport::PolicyHttpTransport,
};
use crate::FilterError;

/// Build a registry of bundled and host secret provider factories.
///
/// Host factories replace bundled factories of the same kind. Vault
/// providers use `transport` for outbound calls.
///
/// # Errors
///
/// Returns [`FilterError`] when a host factory reports the wrong kind.
///
/// [`FilterError`]: FilterError
#[cfg_attr(
    not(any(feature = "policy-builtins", feature = "policy-secrets-vault")),
    expect(unused_variables, reason = "only the Vault backend uses the transport")
)]
pub(super) fn secret_provider_registry(
    transport: &Arc<PolicyHttpTransport>,
    host: &[(String, PolicySecretProviderFactoryFn)],
) -> Result<ppe::SecretProviderRegistry, FilterError> {
    let mut registry = ppe::SecretProviderRegistry::with_builtin_backends();
    #[cfg(any(feature = "policy-builtins", feature = "policy-secrets-vault"))]
    ppe::register_vault_secret_provider(&mut registry, Arc::<PolicyHttpTransport>::clone(transport));
    for factory in host_secret_provider_factories(host)? {
        tracing::debug!(target: "policy.filter", kind = %factory.kind(), "registering host secret provider factory");
        registry.register(factory);
    }
    Ok(registry)
}
