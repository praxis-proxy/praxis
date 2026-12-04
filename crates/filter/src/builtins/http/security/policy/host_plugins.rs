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

/// Builds a fresh factory each time it is called.
///
/// A closure rather than a stored factory because
/// `PolicyEngine::register_factory` takes its factory by value, and one
/// registration has to serve more than one manager: `PolicyFilter::new` runs
/// once per filter instance and again on every hot reload.
pub type PolicyPluginFactoryFn = Arc<dyn Fn() -> Box<dyn ppe::PluginFactory> + Send + Sync>;

/// Host registrations, keyed by the `kind:` they serve.
///
/// Read on every filter construction and never emptied. Draining it would make
/// the first `PolicyFilter` work and every later one fail, which in practice
/// means a gateway that starts cleanly and then fails its first config reload
/// with "no factory registered" for a config that had just been working.
static HOST_FACTORIES: LazyLock<RwLock<BTreeMap<String, PolicyPluginFactoryFn>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));

/// Register a plugin factory for a policy-document `kind:`.
///
/// Call before the server starts. Registrations are applied *after* the engine's
/// bundled factories, so registering a `kind` the engine also provides replaces
/// it — that is the useful direction, letting a deployment swap a bundled
/// implementation for its own without forking. Registering the same `kind` twice
/// here keeps the later call.
///
/// The factory is built fresh for each `PolicyFilter`, so it need not be `Clone`
/// and may capture host state in the closure.
///
/// The factory, the plugins it builds, and anything they capture must not
/// block when dropped. Register at startup or between reloads, not while
/// filters are being built. While four initializations of one policy are
/// stuck, for example on a stalled mount, new attempts for that policy are
/// refused; they resume once those threads exit, or right away for changed
/// contents.
pub fn register_policy_plugin_factory(kind: impl Into<String>, make: PolicyPluginFactoryFn) {
    super::replace_maker(&HOST_FACTORIES, kind.into(), make);
}

/// A copy of the host registrations, taken once per filter build.
///
/// The build checks FIPS against this copy and installs factories from it, so
/// a registration made mid-build reaches neither. Copying releases the lock
/// before any factory runs: a `make` that registers another kind takes the
/// write lock, which would deadlock under a live read guard.
pub(super) fn host_plugin_makers() -> Vec<(String, PolicyPluginFactoryFn)> {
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
