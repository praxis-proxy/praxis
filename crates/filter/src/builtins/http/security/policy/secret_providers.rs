// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The secret provider kinds a policy's `secrets:` block can name.
//!
//! One filter can build two engines (the main one and the response-context
//! one for inference post hooks), and both must resolve the same kinds. Each
//! engine reads the declared secrets itself.

use ppe::praxis_policy_core::secrets::backends::EnvSecretProviderFactory;

/// The secret provider registry installed on every engine the filter builds.
///
/// Holds `env`. PPE's `file` provider stays unregistered: it confirms
/// `base_dir` containment by resolving the path again after opening it, so a
/// writer inside `base_dir` who swaps a symlink between the two can have a
/// file outside it accepted. A `secrets:` block naming an unregistered kind
/// fails to load, naming the registered kinds.
pub(super) fn secret_provider_registry() -> ppe::SecretProviderRegistry {
    let mut registry = ppe::SecretProviderRegistry::new();
    registry.register(Box::new(EnvSecretProviderFactory));
    registry
}
