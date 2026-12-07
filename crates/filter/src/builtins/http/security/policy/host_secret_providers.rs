// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Host secret provider registration for [`PolicyFilter`].
//!
//! Register provider kinds at startup or between reloads, then name them
//! under `secrets.providers` in the policy document.
//!
//! [`PolicyFilter`]: super::PolicyFilter

use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock, RwLock},
};

use crate::FilterError;

/// Builds a fresh secret provider factory each time it is called.
pub type PolicySecretProviderFactoryFn = Arc<dyn Fn() -> Box<dyn ppe::SecretProviderFactory> + Send + Sync>;

/// Host registrations, keyed by the provider kind they serve.
///
/// Registrations remain available across filter constructions and reloads.
static HOST_FACTORIES: LazyLock<RwLock<BTreeMap<String, PolicySecretProviderFactoryFn>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Register a secret provider factory for a `secrets.providers` `kind:`.
///
/// Registering a bundled kind such as `env` replaces it and logs an override
/// warning on each filter construction. Registering the same `kind` twice
/// keeps the later call. The factory must report `kind` from
/// [`SecretProviderFactory::kind`], or the filter fails to build.
///
/// The factory, the providers it builds, and anything they capture must not
/// block when dropped. Register at startup or between reloads, not while
/// filters are being built. See [`PolicyFilter`] for initialization limits.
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
///
/// [`PolicyFilter`]: super::PolicyFilter
/// [`SecretProviderFactory::kind`]: ppe::SecretProviderFactory::kind
pub fn register_secret_provider_factory(kind: impl Into<String>, make: PolicySecretProviderFactoryFn) {
    super::replace_maker(&HOST_FACTORIES, kind.into(), make);
}

/// Snapshot the host registrations for construction and FIPS validation.
pub(super) fn host_secret_provider_makers() -> Vec<(String, PolicySecretProviderFactoryFn)> {
    // Release the registry lock before running factories: a factory may
    // register another kind and would otherwise deadlock on the write lock.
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
///
/// [`FilterError`]: FilterError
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
