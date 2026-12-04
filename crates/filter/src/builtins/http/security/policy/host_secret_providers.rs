// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Secret provider factories the embedding host supplies, for `secrets:`
//! provider kinds the filter does not register itself.
//!
//! `PolicyFilter` builds its own [`ppe::PolicyEngine`], so a backend such as a
//! cloud secret manager has to be registered by the process embedding the
//! filter, before the server starts. The policy document then names that kind
//! under `secrets.providers` like any other.

use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock, RwLock},
};

use crate::FilterError;

/// Builds a fresh secret provider factory each time it is called.
///
/// A closure because the registry takes its factory by value, and one
/// registration has to serve every engine: each `PolicyFilter` builds one or
/// two, and every hot reload builds them again.
pub type PolicySecretProviderFactoryFn = Arc<dyn Fn() -> Box<dyn ppe::SecretProviderFactory> + Send + Sync>;

/// Host registrations, keyed by the provider kind they serve.
///
/// Read on every filter construction and never emptied, so a config reload
/// sees the same kinds as startup.
static HOST_FACTORIES: LazyLock<RwLock<BTreeMap<String, PolicySecretProviderFactoryFn>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Register a secret provider factory for a `secrets.providers` `kind:`.
///
/// Call before the server starts. Registrations apply after the filter's own
/// providers, so registering a bundled kind such as `env` replaces it, and
/// Policy logs an override warning each time a filter is built. Registering
/// the same `kind` twice keeps the later call. The factory must report `kind`
/// from [`ppe::SecretProviderFactory::kind`], or the filter fails to build.
///
/// The factory, the providers it builds, and anything they capture must not
/// block when dropped. Register at startup or between reloads, not while
/// filters are being built. While four initializations of one policy are
/// stuck, for example on a stalled mount, new attempts for that policy are
/// refused; they resume once those threads exit, or right away for changed
/// contents.
///
/// ```
/// use std::sync::Arc;
///
/// use ppe::praxis_policy_core::secrets::{
///     SecretError, SecretProvider, SecretProviderConfig, SecretProviderFactory,
/// };
///
/// /// Builds providers that read from a key management service.
/// struct AcmeKmsFactory;
///
/// impl SecretProviderFactory for AcmeKmsFactory {
///     fn kind(&self) -> &str {
///         "acme-kms"
///     }
///
///     fn build(
///         &self,
///         config: &SecretProviderConfig,
///     ) -> Result<Arc<dyn SecretProvider>, SecretError> {
///         // Build a client from `config` here.
///         # let _ = config;
///         # Err(SecretError::Backend { reason: "example only".to_owned() })
///     }
/// }
///
/// praxis_filter::register_secret_provider_factory(
///     "acme-kms",
///     Arc::new(|| Box::new(AcmeKmsFactory)),
/// );
/// ```
pub fn register_secret_provider_factory(kind: impl Into<String>, make: PolicySecretProviderFactoryFn) {
    super::replace_maker(&HOST_FACTORIES, kind.into(), make);
}

/// A copy of the host registrations, taken once per filter build.
///
/// The build checks FIPS against this copy and installs factories from it, so
/// a registration made mid-build reaches neither. Copying releases the lock
/// before any factory runs: a `make` that registers another kind takes the
/// write lock, which would deadlock under a live read guard.
pub(super) fn host_secret_provider_makers() -> Vec<(String, PolicySecretProviderFactoryFn)> {
    HOST_FACTORIES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .map(|(kind, make)| (kind.clone(), Arc::clone(make)))
        .collect()
}

/// A fresh factory for every snapshotted registration, in kind order.
///
/// # Errors
///
/// Returns [`FilterError`] when a factory reports a kind other than the one
/// it was registered under, which would otherwise leave the registered kind
/// unresolvable.
pub(super) fn host_secret_provider_factories(
    makers: &[(String, PolicySecretProviderFactoryFn)],
) -> Result<Vec<Box<dyn ppe::SecretProviderFactory>>, FilterError> {
    makers
        .iter()
        .map(|(kind, make)| checked_factory(kind, make()))
        .collect()
}

/// `factory`, if it reports the kind it was registered under.
fn checked_factory(
    kind: &str,
    factory: Box<dyn ppe::SecretProviderFactory>,
) -> Result<Box<dyn ppe::SecretProviderFactory>, FilterError> {
    if factory.kind() == kind {
        return Ok(factory);
    }
    Err(format!(
        "policy: the host secret provider factory registered as `{kind}` reports kind `{}`",
        factory.kind()
    )
    .into())
}

#[cfg(test)]
mod tests {
    use ppe::praxis_policy_core::secrets::backends::EnvSecretProviderFactory;

    use super::checked_factory;

    #[test]
    fn a_factory_reporting_its_registered_kind_is_accepted() {
        let factory =
            checked_factory("env", Box::new(EnvSecretProviderFactory)).map(|factory| factory.kind().to_owned());

        assert_eq!(
            factory.ok().as_deref(),
            Some("env"),
            "a factory under its own kind is kept"
        );
    }

    #[test]
    fn a_factory_reporting_another_kind_is_refused() {
        let message = checked_factory("cloud", Box::new(EnvSecretProviderFactory))
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();

        assert!(
            message.contains("`cloud`") && message.contains("`env`"),
            "the error names both kinds, got: {message}"
        );
    }
}
