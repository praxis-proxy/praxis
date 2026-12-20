// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Limits and routing behavior for datagram listeners.

use std::num::{NonZeroU64, NonZeroUsize};

use serde::{Deserialize, Serialize};

#[cfg(feature = "udp-proxy")]
pub(crate) use crate::connectivity::udp_unicast_ip;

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

#[cfg(feature = "udp-proxy")]
#[expect(
    clippy::multiple_inherent_impl,
    reason = "keep UDP cluster semantics beside the datagram configuration"
)]
impl super::Cluster {
    /// Validate the options consumed by a UDP cluster selector.
    ///
    /// # Errors
    ///
    /// Returns the reason a selection strategy or transport option is unsupported.
    pub fn validate_udp_options(&self) -> Result<(), &'static str> {
        use crate::config::{ConsistentHashOpts, LoadBalancerStrategy, ParameterisedStrategy, SimpleStrategy};

        if !matches!(
            &self.load_balancer_strategy,
            LoadBalancerStrategy::Simple(SimpleStrategy::RoundRobin)
                | LoadBalancerStrategy::Parameterised(ParameterisedStrategy::ConsistentHash(ConsistentHashOpts {
                    header: None
                }))
        ) {
            return Err("requires round_robin or consistent_hash with no HTTP header");
        }

        for endpoint in &self.endpoints {
            let address = endpoint.address();
            let (_, port) = address.rsplit_once(':').ok_or("endpoint requires a host and port")?;
            if port.parse::<std::num::NonZeroU16>().is_err()
                || udp_literal_ip(address).is_some_and(|ip| !udp_unicast_ip(ip))
            {
                return Err("endpoint requires a unicast address and a nonzero port");
            }
        }

        self.validate_udp_transport()
    }

    /// Enforce the separate data-plane and active-probe permissions on sensitive pool literals.
    fn validate_udp_endpoint_permissions(
        &self,
        options: &super::InsecureOptions,
    ) -> Result<(), crate::errors::ProxyError> {
        let required = if !options.allow_private_endpoints {
            "allow_private_endpoints"
        } else if self.health_check.is_some() && !options.allow_private_health_checks {
            "allow_private_health_checks"
        } else {
            return Ok(());
        };

        if let Some(address) = self.endpoints.iter().map(super::Endpoint::address).find(|address| {
            udp_literal_ip(address)
                .is_some_and(|ip| super::is_ssrf_sensitive(&crate::connectivity::classify_ip(&ip).normalized()))
        }) {
            return Err(crate::errors::ProxyError::Config(format!(
                "UDP cluster '{}': endpoint '{address}' requires insecure_options.{required}: true",
                self.name
            )));
        }

        Ok(())
    }

    /// Reject settings that apply only to stream or HTTP targets.
    fn validate_udp_transport(&self) -> Result<(), &'static str> {
        if self.tls.is_some()
            || self.http != super::ClusterHttpOptions::default()
            || self.max_connections.is_some()
            || self.idle_timeout_ms.is_some()
            || self.retry_policy.is_some()
            || !self.trusted_private_endpoints.is_empty()
            || self.connection_timeout_ms.is_some()
            || self.total_connection_timeout_ms.is_some()
            || self.read_timeout_ms.is_some()
            || self.write_timeout_ms.is_some()
        {
            return Err("transport, HTTP and retry options on this cluster do not apply to UDP");
        }
        if self.health_check.as_ref().is_some_and(|check| {
            check.passive_unhealthy_threshold.is_some() || check.passive_healthy_threshold.is_some()
        }) {
            return Err("passive HTTP status checks do not apply to UDP");
        }
        #[cfg(feature = "fallback-cluster")]
        if self.fallback_cluster.is_some() {
            return Err("fallback_cluster is unsupported for UDP");
        }
        #[cfg(feature = "slow-start")]
        if self.slow_start.is_some() {
            return Err("slow_start is unsupported for UDP");
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Check address permissions on declared pools used by UDP listeners before starting their probes.
#[cfg(feature = "udp-proxy")]
pub(super) fn validate_pool_permissions(config: &super::Config) -> Result<(), crate::errors::ProxyError> {
    let options = &config.insecure_options;
    if options.allow_private_endpoints && options.allow_private_health_checks {
        return Ok(());
    }

    let names: std::collections::HashSet<&str> = config
        .listeners
        .iter()
        .filter(|listener| listener.protocol.is_udp())
        .filter_map(|listener| listener.cluster.as_deref())
        .collect();

    config
        .clusters
        .iter()
        .filter(|pool| names.contains(pool.name.as_ref()))
        .try_for_each(|pool| pool.validate_udp_endpoint_permissions(options))
}

/// Parse numeric peers using the same host syntax as the resolver, preserving scoped IPv6 literals.
#[cfg(feature = "udp-proxy")]
fn udp_literal_ip(address: &str) -> Option<std::net::IpAddr> {
    address
        .parse::<std::net::SocketAddr>()
        .ok()
        .map(|peer| peer.ip())
        .or_else(|| crate::connectivity::peer::split_host_port(address)?.0.parse().ok())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(feature = "udp-proxy")]
    #[test]
    fn udp_nat64_pool_permissions_are_checked_before_startup() -> Result<(), Box<dyn std::error::Error>> {
        for (ip, endpoints, health, expected) in [
            ("64:ff9b::127.0.0.1", false, false, Some("allow_private_endpoints")),
            ("64:ff9b::169.254.169.254", false, true, Some("allow_private_endpoints")),
            ("64:ff9b::127.0.0.1", true, false, Some("allow_private_health_checks")),
            ("64:ff9b::127.0.0.1", true, true, None),
            ("64:ff9b::10.0.0.1", false, false, None),
            ("64:ff9b::8.8.8.8", false, false, None),
        ] {
            let config = format!(
                "listeners:
  - {{name: dns, address: '127.0.0.1:1053', protocol: udp, cluster: pool, filter_chains: [select]}}
clusters:
  - {{name: pool, endpoints: ['[{ip}]:53'], health_check: {{type: tcp}}}}
filter_chains:
  - {{name: select, filters: [{{filter: udp_load_balancer, clusters: [{{name: pool}}]}}]}}
insecure_options: {{allow_private_upstreams: true, allow_private_endpoints: {endpoints},
  allow_private_health_checks: {health}}}"
            );
            let result = crate::config::Config::from_yaml(&config);
            if let Some(setting) = expected {
                assert!(
                    result.err().is_some_and(|err| err.to_string().contains(setting)),
                    "{ip} requires {setting}"
                );
            } else {
                result?;
            }
        }

        Ok(())
    }

    #[cfg(feature = "udp-proxy")]
    #[test]
    fn udp_unicast_checks_the_address_reached_after_translation() -> Result<(), std::net::AddrParseError> {
        for (ip, unicast) in [
            ("64:ff9b::0.0.0.0", false),
            ("64:ff9b::224.0.0.1", false),
            ("64:ff9b::255.255.255.255", false),
            ("::ffff:224.0.0.1", false),
            ("ff02::1", false),
            ("64:ff9b::10.0.0.1", true),
            ("64:ff9b::8.8.8.8", true),
            ("2001:db8::1", true),
        ] {
            assert_eq!(super::udp_unicast_ip(ip.parse()?), unicast, "{ip}");
        }

        Ok(())
    }

    #[cfg(all(feature = "udp-proxy", feature = "fallback-cluster"))]
    #[test]
    fn udp_rejects_fallback_clusters() {
        let mut cluster = crate::config::Cluster::with_defaults("db", vec!["10.0.0.1:53".into()]);
        assert_eq!(cluster.validate_udp_options(), Ok(()));
        cluster.fallback_cluster = Some("backup".into());
        assert_eq!(
            cluster.validate_udp_options(),
            Err("fallback_cluster is unsupported for UDP")
        );
    }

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
