// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Plugin factories the embedding host supplies, for `kind:` values the engine
//! does not bundle.
//!
//! The engine's bundled extensions are compiled in and registered by
//! `ppe::install_builtins`. Anything else — an organisation's own PII detector,
//! an audit sink that writes to their SIEM, a validator for a house-specific
//! identifier — has to come from the process embedding the filter, because
//! `PolicyFilter` builds its own [`ppe::PolicyEngine`] and nothing else can reach it.
//!
//! A host registers before starting the server:
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use praxis_filter::register_policy_plugin_factory;
//!
//! register_policy_plugin_factory("validator/pii-scan", Arc::new(|| {
//!     Box::new(my_plugins::PiiScannerFactory)
//! }));
//! ```
//!
//! and then names that `kind:` in the policy document like any other plugin.
//! An unrecognised `kind:` fails the load, so a forgotten registration shows up
//! as a startup error naming the kind rather than as a plugin that silently
//! never runs.

use std::{
    collections::BTreeMap,
    sync::{Arc, LazyLock, RwLock},
};

/// Builds a fresh plugin factory each time it is called.
pub type PolicyPluginFactoryFn = Arc<dyn Fn() -> Box<dyn ppe::PluginFactory> + Send + Sync>;

/// Host registrations, keyed by the `kind:` they serve.
///
/// Registrations remain available across filter constructions and reloads.
static HOST_FACTORIES: LazyLock<RwLock<BTreeMap<String, PolicyPluginFactoryFn>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Register a plugin factory for a policy-document `kind:`.
///
/// Registering a bundled kind replaces its factory. Registering the same
/// `kind` twice keeps the later call. Each filter construction calls `make`
/// for a fresh factory.
///
/// The factory, the plugins it builds, and anything they capture must not
/// block when dropped. Register at startup or between reloads, not while
/// filters are being built. See [`PolicyFilter`] for initialization limits.
///
/// [`PolicyFilter`]: super::PolicyFilter
pub fn register_policy_plugin_factory(kind: impl Into<String>, make: PolicyPluginFactoryFn) {
    super::replace_maker(&HOST_FACTORIES, kind.into(), make);
}

/// Snapshot the host registrations for construction and FIPS validation.
pub(super) fn host_plugin_makers() -> Vec<(String, PolicyPluginFactoryFn)> {
    // Release the registry lock before running factories: a factory may
    // register another kind and would otherwise deadlock on the write lock.
    HOST_FACTORIES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .map(|(kind, make)| (kind.clone(), Arc::clone(make)))
        .collect()
}

/// A fresh factory for every snapshotted registration, as `(kind, factory)`.
pub(super) fn host_plugin_factories(
    makers: &[(String, PolicyPluginFactoryFn)],
) -> Vec<(String, Box<dyn ppe::PluginFactory>)> {
    makers.iter().map(|(kind, make)| (kind.clone(), make())).collect()
}
