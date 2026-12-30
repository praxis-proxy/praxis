// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The session stores that the request and response policy engines share.

use std::sync::Arc;

use ppe::{MemorySessionStore, MemorySessionStoreFactory, SessionStore};

// -----------------------------------------------------------------------------
// SessionStores
// -----------------------------------------------------------------------------

/// The in-process session stores of one filter build. Every engine that
/// installs them reads and writes the same labels, with or without a
/// `global.session_store` block.
pub(super) struct SessionStores {
    /// The store for a policy without a `global.session_store` block.
    default: Arc<dyn SessionStore>,

    /// Builds the store for `kind: memory`. Without a shared one, each engine
    /// keeps its own sessions.
    memory: Arc<MemorySessionStoreFactory>,
}

impl SessionStores {
    /// Create empty stores.
    pub(super) fn new() -> Self {
        Self {
            default: Arc::new(MemorySessionStore::new()),
            memory: Arc::default(),
        }
    }

    /// Set the default store and add the `memory` factory to `options`.
    pub(super) fn install(&self, options: &mut ppe::AplOptions) {
        options.session_store = Arc::clone(&self.default);
        options
            .session_store_factories
            .push(Arc::<MemorySessionStoreFactory>::clone(&self.memory));
    }
}
