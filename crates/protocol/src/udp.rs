// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Supervised unicast UDP forwarding with one connected socket per return association.

#![cfg(test)]

use std::{sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use praxis_core::{config::UdpConfig, server::LifecycleHandle};
use praxis_filter::FilterPipeline;

mod association;
#[cfg(target_os = "linux")]
mod pktinfo;
mod relay;
mod socket;

// -----------------------------------------------------------------------------
// Listener Settings
// -----------------------------------------------------------------------------

/// Immutable settings shared by the listener and its workers.
struct Settings {
    /// Configured listener metric and event label.
    name: Arc<str>,
    /// Optional named upstream pool.
    cluster: Option<Arc<str>>,
    /// Maximum time for late replies after drain.
    drain: Duration,
    /// Numeric fixed target.
    fallback: Option<Arc<str>>,
    /// Process drain begins before delayed backend shutdown notifications.
    lifecycle: LifecycleHandle,
    /// Operator limits and selection mode.
    limits: UdpConfig,
    /// Server-scoped admission gate for new upstream associations.
    overload: Arc<praxis_core::overload::Signal>,
    /// Current selector generation.
    pipeline: Arc<ArcSwap<FilterPipeline>>,
    /// Allow private and reserved destinations.
    private: bool,
    /// Apply the configured cluster endpoint address policy to the full DNS answer.
    restrict_endpoints: bool,
    /// Successful packet and byte counters for each direction, registered on first use.
    traffic: std::sync::OnceLock<[(metrics::Counter, metrics::Counter); 2]>,
}

impl Settings {
    /// Obtain a counter using the process-wide listener label policy.
    fn counter(&self, name: &'static str, key: &'static str, value: &'static str) -> metrics::Counter {
        if crate::http::pingora::metrics::metric_labels().is_enabled(praxis_core::config::MetricLabel::Listener) {
            metrics::counter!(name, "listener" => Arc::clone(&self.name), key => value)
        } else {
            metrics::counter!(name, key => value)
        }
    }

    /// Count a locally discarded packet by bounded reason label.
    fn discard(&self, reason: &'static str) {
        self.counter("praxis_udp_dropped_datagrams_total", "reason", reason)
            .increment(1);
    }

    /// Reuse metric handles across all associations and packets on this listener.
    fn forwarded(&self, upstream: bool, size: u64) {
        let [up, down] = self.traffic.get_or_init(|| {
            ["upstream", "downstream"].map(|direction| {
                (
                    self.counter("praxis_udp_datagrams_total", "direction", direction),
                    self.counter("praxis_udp_bytes_total", "direction", direction),
                )
            })
        });

        let (packets, bytes) = if upstream { up } else { down };
        packets.increment(1);
        bytes.increment(size);
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Test utilities shared by the UDP listener and association suites.
#[cfg(test)]
mod test_utilities {
    use super::{Arc, ArcSwap, Duration, FilterPipeline, LifecycleHandle, Settings, UdpConfig};

    /// Construct local-only settings for isolated association and relay tests.
    pub(super) fn settings() -> std::io::Result<Settings> {
        let pipeline = FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())
            .map_err(std::io::Error::other)?;

        Ok(Settings {
            name: "test".into(),
            cluster: None,
            drain: Duration::ZERO,
            fallback: None,
            lifecycle: LifecycleHandle::new(),
            limits: UdpConfig::default(),
            overload: Arc::default(),
            pipeline: Arc::new(ArcSwap::from_pointee(pipeline)),
            private: true,
            restrict_endpoints: false,
            traffic: std::sync::OnceLock::new(),
        })
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests;
