// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Limits and routing behavior for datagram listeners.

use std::num::{NonZeroU64, NonZeroUsize};

use serde::{Deserialize, Serialize};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Largest payload of a non-jumbogram IPv6 UDP packet.
pub(super) const MAX_DATAGRAM_BYTES: usize = 65_527;

/// How often a UDP listener selects its upstream.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpRoutingMode {
    /// Keep a client flow on its first selected upstream until idle.
    #[default]
    PerSession,

    /// Select on every received datagram and retain independent reply sockets.
    PerPacket,
}

/// Experimental UDP options, applied per listener.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct UdpConfig {
    /// Milliseconds of inactivity before an association expires.
    pub idle_timeout_ms: NonZeroU64,

    /// Largest payload forwarded in either direction.
    pub max_datagram_bytes: NonZeroUsize,

    /// Maximum live downstream flows, including pending admissions.
    pub max_sessions: NonZeroUsize,

    /// Maximum upstream associations across flows.
    pub max_upstream_associations: NonZeroUsize,

    /// Choose when to select an upstream.
    pub routing_mode: UdpRoutingMode,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            idle_timeout_ms: NonZeroU64::new(60_000).unwrap_or(NonZeroU64::MIN),
            max_datagram_bytes: NonZeroUsize::new(MAX_DATAGRAM_BYTES).unwrap_or(NonZeroUsize::MIN),
            max_sessions: NonZeroUsize::new(1_024).unwrap_or(NonZeroUsize::MIN),
            max_upstream_associations: NonZeroUsize::new(1_024).unwrap_or(NonZeroUsize::MIN),
            routing_mode: UdpRoutingMode::PerSession,
        }
    }
}


// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn udp_options_round_trip_and_preserve_defaults() -> Result<(), serde_yaml::Error> {
        let defaults: super::UdpConfig = serde_yaml::from_str("{}")?;
        assert_eq!(defaults.routing_mode, super::UdpRoutingMode::PerSession);
        assert_eq!(defaults.idle_timeout_ms.get(), 60_000);
        assert_eq!(defaults.max_sessions.get(), 1_024);
        assert_eq!(defaults.max_upstream_associations.get(), 1_024);
        assert_eq!(defaults.max_datagram_bytes.get(), 65_527);

        let configured: super::UdpConfig = serde_yaml::from_str("routing_mode: per_packet\nmax_sessions: 5")?;
        assert_eq!(configured.routing_mode, super::UdpRoutingMode::PerPacket);
        assert_eq!(configured.max_sessions.get(), 5);
        assert_eq!(
            serde_yaml::from_str::<super::UdpConfig>(&serde_yaml::to_string(&configured)?)?,
            configured
        );
        Ok(())
    }

    #[test]
    #[cfg(not(feature = "udp-proxy"))]
    fn udp_config_is_rejected_without_the_feature() -> Result<(), &'static str> {
        for (setting, expected) in [
            ("protocol: udp", "unknown variant `udp`"),
            ("protocol: tcp\nudp: {}", "unknown field `udp`"),
        ] {
            let yaml = format!("name: test\naddress: '127.0.0.1:1053'\n{setting}");
            let Err(error) = serde_yaml::from_str::<crate::config::Listener>(&yaml) else {
                return Err("UDP settings parsed with the feature disabled");
            };
            assert!(error.to_string().contains(expected), "{error}");
        }
        Ok(())
    }
}
