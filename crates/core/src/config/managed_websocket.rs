// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Listener time limits for locally managed WebSocket sessions.

use serde::{Deserialize, Serialize};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Default and maximum session lifetime in seconds.
const MAX_SESSION_TIMEOUT_SECS: u64 = 3600; // 1 hour

/// Default and maximum duration of one application operation in seconds.
const MAX_OPERATION_TIMEOUT_SECS: u64 = 300; // 5 minutes

// -----------------------------------------------------------------------------
// ManagedWebSocketLimits
// -----------------------------------------------------------------------------

/// Time limits for managed WebSocket applications on one listener.
///
/// ```
/// use praxis_core::config::ManagedWebSocketLimits;
///
/// let limits: ManagedWebSocketLimits =
///     serde_yaml::from_str("operation_timeout_secs: 15").unwrap();
/// assert_eq!(limits.operation_timeout_secs.get(), 15);
/// assert_eq!(limits.session_timeout_secs.get(), 3600);
/// ```
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManagedWebSocketLimits {
    /// Maximum duration of one application operation, including delivery to
    /// the client. Session expiry caps it. Defaults to 300 seconds.
    pub operation_timeout_secs: OperationTimeoutSecs,

    /// Maximum session lifetime, measured from admission. Defaults to 3600 seconds.
    pub session_timeout_secs: SessionTimeoutSecs,
}

// -----------------------------------------------------------------------------
// SessionTimeoutSecs
// -----------------------------------------------------------------------------

/// Constrained managed session lifetime in seconds (`1..=3600`).
///
/// ```
/// use praxis_core::config::SessionTimeoutSecs;
///
/// assert_eq!(SessionTimeoutSecs::try_from(60_u64).unwrap().get(), 60);
/// assert!(SessionTimeoutSecs::try_from(0_u64).is_err());
/// ```
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "u64")]
pub struct SessionTimeoutSecs(u64);

impl SessionTimeoutSecs {
    /// Return the underlying timeout in seconds.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl Default for SessionTimeoutSecs {
    fn default() -> Self {
        Self(MAX_SESSION_TIMEOUT_SECS)
    }
}

impl TryFrom<u64> for SessionTimeoutSecs {
    type Error = String;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        if (1..=MAX_SESSION_TIMEOUT_SECS).contains(&value) {
            Ok(Self(value))
        } else {
            Err(format!(
                "managed_websocket.session_timeout_secs must be in 1..={MAX_SESSION_TIMEOUT_SECS}, got {value}"
            ))
        }
    }
}

// -----------------------------------------------------------------------------
// OperationTimeoutSecs
// -----------------------------------------------------------------------------

/// Constrained managed operation duration in seconds (`1..=300`).
///
/// ```
/// use praxis_core::config::OperationTimeoutSecs;
///
/// assert_eq!(OperationTimeoutSecs::try_from(60_u64).unwrap().get(), 60);
/// assert!(OperationTimeoutSecs::try_from(301_u64).is_err());
/// ```
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "u64")]
pub struct OperationTimeoutSecs(u64);

impl OperationTimeoutSecs {
    /// Return the underlying timeout in seconds.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl Default for OperationTimeoutSecs {
    fn default() -> Self {
        Self(MAX_OPERATION_TIMEOUT_SECS)
    }
}

impl TryFrom<u64> for OperationTimeoutSecs {
    type Error = String;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        if (1..=MAX_OPERATION_TIMEOUT_SECS).contains(&value) {
            Ok(Self(value))
        } else {
            Err(format!(
                "managed_websocket.operation_timeout_secs must be in 1..={MAX_OPERATION_TIMEOUT_SECS}, got {value}"
            ))
        }
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests use unwrap for brevity")]
mod tests {
    use super::*;
    use crate::config::UpgradePolicy;

    #[test]
    fn omitted_limits_keep_the_defaults() {
        let policy: UpgradePolicy = serde_yaml::from_str("default: deny").unwrap();
        assert_eq!(policy.managed_websocket, ManagedWebSocketLimits::default());
        assert_eq!(policy.managed_websocket.session_timeout_secs.get(), 3600);
        assert_eq!(policy.managed_websocket.operation_timeout_secs.get(), 300);
    }

    #[test]
    fn limits_accept_their_bounds() {
        for (session, operation) in [(1, 1), (3600, 300)] {
            let yaml =
                format!("managed_websocket: {{session_timeout_secs: {session}, operation_timeout_secs: {operation}}}");
            let limits = serde_yaml::from_str::<UpgradePolicy>(&yaml).unwrap().managed_websocket;
            assert_eq!(limits.session_timeout_secs.get(), session);
            assert_eq!(limits.operation_timeout_secs.get(), operation);
        }
    }

    #[test]
    fn invalid_limits_are_rejected() {
        for (field, expected) in [
            ("session_timeout_secs: 0", "must be in 1..=3600, got 0"),
            ("session_timeout_secs: 3601", "must be in 1..=3600, got 3601"),
            ("operation_timeout_secs: 0", "must be in 1..=300, got 0"),
            ("operation_timeout_secs: 301", "must be in 1..=300, got 301"),
            ("idle_timeout_secs: 1", "unknown field"),
        ] {
            let error = serde_yaml::from_str::<UpgradePolicy>(&format!("managed_websocket: {{{field}}}")).unwrap_err();
            assert!(error.to_string().contains(expected), "{field}: {error}");
        }
    }
}
