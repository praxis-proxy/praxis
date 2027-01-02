// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Certificate minting for TLS interception in forward-proxy tunnels.
//!
//! For a CONNECT tunnel the operator chose to intercept, the proxy answers
//! the client's handshake with a leaf certificate for the CONNECT host,
//! signed by a CA the clients trust:
//!
//! - [`InterceptCa`] loads and checks the operator's CA.
//! - [`LeafMinter`] signs a leaf for a [`TunnelHost`].
//! - [`LeafCache`] keeps one leaf per host and signs on the blocking pool, once per host however many tunnels ask at
//!   the same moment.
//! - [`TunnelCertResolver`] serves the leaf only when the client's SNI names the CONNECT host, and [`HandshakeFailure`]
//!   says why a handshake failed.
//!
//! Signing goes through the `openssl` crate, so a FIPS build mints and signs
//! handshakes with the system's validated module.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod ca;
mod cache;
mod constraints;
mod error;
mod handshake;
mod host;
mod mint;

pub use ca::InterceptCa;
pub use cache::{LeafCache, MAX_PENDING_MINTS};
pub use error::InterceptError;
pub use handshake::{HandshakeFailure, TunnelCertResolver};
pub use host::TunnelHost;
pub use mint::{LeafMinter, MAX_LEAF_VALIDITY, MIN_LEAF_VALIDITY, MintedLeaf};

/// Seconds since the Unix epoch; a clock set before 1970 reads as 0.
fn unix_secs(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(i64::MAX))
}

/// The time `secs` seconds after the Unix epoch; a negative value reads as
/// the epoch.
fn from_unix_secs(secs: i64) -> SystemTime {
    let since = Duration::from_secs(u64::try_from(secs).unwrap_or(0));
    UNIX_EPOCH.checked_add(since).unwrap_or(UNIX_EPOCH)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_seconds_round_trip() {
        let time = from_unix_secs(1_800_000_000);
        assert_eq!(unix_secs(time), 1_800_000_000, "seconds must survive the round trip");
        assert_eq!(from_unix_secs(-5), UNIX_EPOCH, "negative seconds read as the epoch");
        assert_eq!(
            unix_secs(UNIX_EPOCH.checked_sub(Duration::from_secs(5)).unwrap_or(UNIX_EPOCH)),
            0,
            "a time before the epoch reads as 0"
        );
    }
}
