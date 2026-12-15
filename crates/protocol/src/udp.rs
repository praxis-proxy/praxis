// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Supervised unicast UDP forwarding with one connected socket per return association.

#![cfg(test)]

mod association;
#[cfg(target_os = "linux")]
mod pktinfo;
mod socket;

// -----------------------------------------------------------------------------
// Listener Settings
// -----------------------------------------------------------------------------

/// Immutable settings shared by the listener and its workers.
struct Settings {
    /// Allow private and reserved destinations.
    private: bool,
    /// Apply the configured cluster endpoint address policy to the full DNS answer.
    restrict_endpoints: bool,
}
