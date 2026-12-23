// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The `DPoP` replay store the bundled JWT identity plugin records proofs in,
//! chosen by the filter's `dpop_replay_store` option.

use ppe::PolicyEngine;

use super::config::DpopReplayStore;
use crate::FilterError;

// -----------------------------------------------------------------------------
// DpopReplay
// -----------------------------------------------------------------------------

/// The replay store of one filter build. Without a shared guard, Policy's
/// default applies: one in-memory store per issuer, in this process.
#[derive(Clone, Debug, Default)]
pub(super) struct DpopReplay(Option<shared::Guard>);

impl DpopReplay {
    /// The store `store` selects; `valkey` connects through the
    /// `global.session_store` block of `document`, the policy YAML.
    pub(super) fn from_config(store: DpopReplayStore, document: &str) -> Result<Self, FilterError> {
        match store {
            DpopReplayStore::Memory => Ok(Self(None)),
            DpopReplayStore::Valkey => shared::guard(document).map(|guard| Self(Some(guard))),
        }
    }

    /// Register the bundled JWT factory on `mgr` with the shared guard. Call
    /// after the builtins, whose factory it replaces, and before host
    /// factories.
    pub(super) fn install(&self, mgr: &PolicyEngine) {
        if let Some(guard) = &self.0 {
            shared::register(mgr, guard);
        }
    }

    /// Refuse a shared guard when a host factory replaced the bundled JWT
    /// plugin, which would leave the option without effect.
    pub(super) fn require_builtin_jwt(&self, builtin_jwt: bool) -> Result<(), FilterError> {
        if self.0.is_some() && !builtin_jwt {
            return Err(
                "policy: dpop_replay_store: valkey applies to the bundled `identity/jwt` plugin, \
                 which a host registration replaces"
                    .into(),
            );
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Shared Guard
// -----------------------------------------------------------------------------

/// A Valkey replay guard, in builds with JWT and Valkey support.
#[cfg(all(
    any(
        feature = "policy-builtins",
        feature = "policy-jwt",
        feature = "policy-jwt-openssl-fips"
    ),
    any(feature = "policy-builtins", feature = "policy-valkey")
))]
mod shared {
    use std::sync::Arc;

    use ppe::PolicyEngine;

    use crate::FilterError;

    /// Valkey key prefix of replay entries, apart from session labels.
    const KEY_PREFIX: &str = "praxis:dpop-replay:v1";

    /// A guard every JWT resolver of one filter build shares.
    pub(super) type Guard = Arc<dyn ppe::ReplayGuard>;

    /// A Valkey guard on the `kind: valkey` `global.session_store` of
    /// `document`. The pool is lazy: nothing dials Valkey here.
    pub(super) fn guard(document: &str) -> Result<Guard, FilterError> {
        let value: serde_yaml::Value = serde_yaml::from_str(document)
            .map_err(|e| format!("policy: dpop_replay_store: valkey: cannot parse the policy document: {e}"))?;
        let block = value
            .get("global")
            .and_then(|global| global.get("session_store"))
            .filter(|block| block.get("kind").and_then(serde_yaml::Value::as_str) == Some(ppe::VALKEY_KIND))
            .ok_or("policy: dpop_replay_store: valkey needs a `global.session_store` with `kind: valkey`")?;
        let guard = ppe::ValkeyConfig::from_value(block)
            .and_then(|config| ppe::ValkeyReplayGuard::from_config(&config, KEY_PREFIX))
            .map_err(|e| format!("policy: dpop_replay_store: valkey: {e}"))?;
        Ok(Arc::new(guard))
    }

    /// Register the bundled JWT factory with `guard`, replacing the default.
    pub(super) fn register(mgr: &PolicyEngine, guard: &Guard) {
        let factory = ppe::JwtIdentityFactory::with_replay_guard(Arc::clone(guard));
        mgr.register_factory(ppe::JWT_KIND, Box::new(factory));
    }
}

/// No shared guard in builds without JWT or Valkey support.
#[cfg(not(all(
    any(
        feature = "policy-builtins",
        feature = "policy-jwt",
        feature = "policy-jwt-openssl-fips"
    ),
    any(feature = "policy-builtins", feature = "policy-valkey")
)))]
mod shared {
    use ppe::PolicyEngine;

    use crate::FilterError;

    /// No guard exists in this build.
    pub(super) type Guard = std::convert::Infallible;

    /// Refuse the Valkey store, which this build cannot provide.
    pub(super) fn guard(_document: &str) -> Result<Guard, FilterError> {
        Err(
            "policy: dpop_replay_store: valkey needs a build with the `policy-valkey` feature \
             and JWT support (`policy-jwt` or `policy-jwt-openssl-fips`)"
                .into(),
        )
    }

    /// Unreachable: no guard exists.
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "keeps the signature of the build with a guard"
    )]
    pub(super) fn register(_mgr: &PolicyEngine, guard: &Guard) {
        match *guard {}
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[cfg(all(
    any(
        feature = "policy-builtins",
        feature = "policy-jwt",
        feature = "policy-jwt-openssl-fips"
    ),
    any(feature = "policy-builtins", feature = "policy-valkey")
))]
#[expect(clippy::panic, reason = "tests")]
mod tests {
    use super::{DpopReplay, DpopReplayStore};

    /// A policy document whose session store is a local Valkey.
    const VALKEY_DOCUMENT: &str = "global:\n  session_store: { kind: valkey, endpoint: \"localhost:6379\" }\n";

    #[test]
    fn a_host_jwt_factory_is_refused_only_beside_a_shared_guard() {
        let shared = DpopReplay::from_config(DpopReplayStore::Valkey, VALKEY_DOCUMENT)
            .unwrap_or_else(|e| panic!("a local Valkey session store builds a guard: {e}"));
        let refused = shared
            .require_builtin_jwt(false)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(refused.contains("identity/jwt"), "names the replaced plugin: {refused}");
        assert!(
            shared.require_builtin_jwt(true).is_ok(),
            "the bundled factory takes the guard"
        );

        let default = DpopReplay::from_config(DpopReplayStore::Memory, VALKEY_DOCUMENT)
            .unwrap_or_else(|e| panic!("the default store needs nothing: {e}"));
        assert!(
            default.require_builtin_jwt(false).is_ok(),
            "a host factory keeps its own store"
        );
    }

    #[test]
    fn a_non_valkey_session_store_is_refused() {
        let error = DpopReplay::from_config(DpopReplayStore::Valkey, "global:\n  session_store: { kind: memory }\n")
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains("kind: valkey"), "names the store it needs: {error}");
    }
}
