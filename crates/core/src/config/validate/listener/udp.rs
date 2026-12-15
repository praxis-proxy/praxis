// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! UDP target, listener option and admission limits.

use std::net::SocketAddr;

use crate::{config::Listener, errors::ProxyError};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Largest configurable flow or association table for one listener.
const MAX_TABLE_ENTRIES: usize = 1_000_000;

// -----------------------------------------------------------------------------
// Listener
// -----------------------------------------------------------------------------

#[expect(
    clippy::multiple_inherent_impl,
    reason = "keep the UDP listener checks beside their limits and target validation"
)]
impl Listener {
    /// Check the settings that the datagram service captures at startup.
    ///
    /// # Errors
    ///
    /// Returns a configuration error if a target, bind address, option or resource limit is unsupported.
    pub fn validate_udp_options(&self) -> Result<(), ProxyError> {
        let error = |message: &str| ProxyError::Config(format!("UDP listener '{}': {message}", self.name));
        if self.upstream.is_some() == self.cluster.is_some() {
            return Err(error("configure exactly one of upstream or cluster"));
        }

        let bind = self
            .address
            .parse::<SocketAddr>()
            .map_err(|_error| error("invalid bind address"))?;
        if bind.ip().is_unspecified() {
            #[cfg(not(target_os = "linux"))]
            return Err(error("use a concrete UDP listener IP on this platform"));
        } else if !crate::config::udp::udp_unicast_ip(bind.ip()) {
            return Err(error("bind address must be unicast or wildcard"));
        }

        if let Some(raw) = &self.upstream {
            let target = raw
                .parse::<SocketAddr>()
                .map_err(|_error| error("upstream must be a numeric socket address"))?;
            if target.port() == 0 || !crate::config::udp::udp_unicast_ip(target.ip()) {
                return Err(error("upstream requires a unicast address and a nonzero port"));
            }
        }

        if let Some(field) = incompatible_field(self) {
            return Err(error(&format!("'{field}' has no UDP semantics")));
        }

        validate_limits(self.udp.unwrap_or_default()).map_err(error)
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Return the first option specific to another transport or service.
fn incompatible_field(listener: &Listener) -> Option<&'static str> {
    [
        ("tls", listener.tls.is_some()),
        ("forward_proxy", listener.forward_proxy.is_some()),
        ("upgrade_policy", listener.upgrade_policy.is_some()),
        ("http1_only", listener.http1_only),
        ("job_queue", listener.job_queue.is_some()),
        (
            "downstream_read_timeout_ms",
            listener.downstream_read_timeout_ms.is_some(),
        ),
        (
            "downstream_keepalive_timeout_ms",
            listener.downstream_keepalive_timeout_ms.is_some(),
        ),
        ("tcp_session_timeout_ms", listener.tcp_session_timeout_ms.is_some()),
        ("tcp_max_duration_secs", listener.tcp_max_duration_secs.is_some()),
        ("max_connections", listener.max_connections.is_some()),
    ]
    .into_iter()
    .find_map(|(name, configured)| configured.then_some(name))
}

/// Bound per-listener resource consumption before allocating runtime state.
fn validate_limits(options: crate::config::UdpConfig) -> Result<(), &'static str> {
    if options.max_datagram_bytes.get() > crate::config::udp::MAX_DATAGRAM_BYTES {
        return Err("max_datagram_bytes exceeds 65527");
    }

    if options.idle_timeout_ms.get() > super::super::cluster::MAX_TIMEOUT_MS {
        return Err("idle_timeout_ms exceeds one hour");
    }

    if options.max_sessions.get().max(options.max_upstream_associations.get()) > MAX_TABLE_ENTRIES {
        return Err("max_sessions and max_upstream_associations must be at most 1000000");
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::config::{Config, UdpRoutingMode};

    #[test]
    fn udp_listener_defaults_and_transport_namespaces() -> Result<(), Box<dyn std::error::Error>> {
        let config = Config::from_yaml(
            "listeners:
  - {name: dns, address: '127.0.0.1:1053', protocol: udp, upstream: '8.8.8.8:53'}
  - {name: transfer, address: '127.0.0.1:1053', protocol: tcp, upstream: '8.8.8.8:53'}",
        )?;

        let listener = config.listeners.first().ok_or("missing DNS listener")?;
        let opts = listener.udp.unwrap_or_default();
        assert_eq!(opts.routing_mode, UdpRoutingMode::PerSession);
        assert_eq!(opts.max_datagram_bytes.get(), 65_527);
        assert_eq!(opts.idle_timeout_ms.get(), 60_000);
        Ok(())
    }

    #[test]
    fn udp_settings_reject_incompatible_targets_and_unbounded_limits() -> Result<(), Box<dyn std::error::Error>> {
        for (extra, expected) in [
            ("tcp_session_timeout_ms: 100", "has no UDP semantics"),
            ("http1_only: true", "has no UDP semantics"),
            ("udp: {idle_timeout_ms: 0}", "nonzero"),
            ("udp: {max_sessions: 0}", "nonzero"),
            ("udp: {max_datagram_bytes: 65528}", "max_datagram_bytes exceeds"),
            ("udp: {max_upstream_associations: 1000001}", "at most 1000000"),
            ("udp: {idle_timeout_ms: 3600001}", "idle_timeout_ms exceeds"),
            ("udp: {routing_mode: invalid}", "unknown variant"),
            ("cluster: second", "exactly one"),
        ] {
            let yaml = format!(
                "listeners:
  - name: dns
    protocol: udp
    address: '127.0.0.1:1053'
    upstream: '8.8.8.8:53'
    {extra}"
            );
            let Err(crate::errors::ProxyError::Config(reason)) = Config::from_yaml(&yaml) else {
                return Err(format!("accepted UDP setting {extra}").into());
            };

            assert!(reason.contains(expected), "{extra}: {reason}");
        }
        Ok(())
    }
}
