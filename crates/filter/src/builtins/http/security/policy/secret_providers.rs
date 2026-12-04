// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The secret provider kinds a policy's `secrets:` block can name.
//!
//! One filter can build two engines (the main one and the response-context
//! one for inference post hooks), and both must resolve the same kinds. Each
//! engine reads the declared secrets itself.

use std::sync::Arc;

use ppe::praxis_policy_core::secrets::backends::EnvSecretProviderFactory;

use super::{
    host_secret_providers::{PolicySecretProviderFactoryFn, host_secret_provider_factories},
    transport::PolicyHttpTransport,
};
use crate::FilterError;

/// The secret provider registry installed on every engine the filter builds.
///
/// Holds `env`, `vault` when Policy's Vault backend is compiled in, then every
/// host registration in `host`, so a host kind replaces a bundled one. `vault`
/// calls go through `transport`, the engine's own, so they follow the filter's
/// destination policy. PPE's `file` provider stays unregistered: it confirms
/// `base_dir` containment by resolving the path again after opening it, so a
/// writer inside `base_dir` who swaps a symlink between the two can have a
/// file outside it accepted. A `secrets:` block naming an unregistered kind
/// fails to load, naming the registered kinds.
///
/// # Errors
///
/// Returns [`FilterError`] when a host factory reports the wrong kind.
#[cfg_attr(
    not(any(feature = "policy-builtins", feature = "policy-secrets-vault")),
    expect(unused_variables, reason = "only the Vault backend uses the transport")
)]
pub(super) fn secret_provider_registry(
    transport: &Arc<PolicyHttpTransport>,
    host: &[(String, PolicySecretProviderFactoryFn)],
) -> Result<ppe::SecretProviderRegistry, FilterError> {
    let mut registry = ppe::SecretProviderRegistry::new();
    registry.register(Box::new(EnvSecretProviderFactory));
    #[cfg(any(feature = "policy-builtins", feature = "policy-secrets-vault"))]
    ppe::register_vault_secret_provider(&mut registry, Arc::<PolicyHttpTransport>::clone(transport));
    for factory in host_secret_provider_factories(host)? {
        tracing::debug!(target: "policy.filter", kind = %factory.kind(), "registering host secret provider factory");
        registry.register(factory);
    }
    Ok(registry)
}
