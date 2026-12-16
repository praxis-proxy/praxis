// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Log final traffic totals for each UDP association.

use crate::{EmptyFilterConfig, FilterError, UdpCloseEvent, UdpFilter};

/// Emit a structured summary on association close, including idle expiry.
/// Each record contains the listener, cluster, client, destination, upstream,
/// duration, close reason, and forwarded datagrams and bytes in each direction.
///
/// # YAML configuration
///
/// ```yaml
/// filter: udp_access_log
/// ```
pub struct UdpAccessLogFilter;

impl UdpAccessLogFilter {
    /// Build an access logger.
    ///
    /// # Errors
    ///
    /// Rejects unknown configuration fields.
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn UdpFilter>, FilterError> {
        let _: EmptyFilterConfig = crate::parse_filter_config("udp_access_log", config)?;
        Ok(Box::new(Self))
    }
}

impl UdpFilter for UdpAccessLogFilter {
    fn name(&self) -> &'static str {
        "udp_access_log"
    }

    fn on_close(&self, event: &UdpCloseEvent<'_>) {
        tracing::info!(
            target: "praxis::udp_access_log",
            listener = event.listener, cluster = event.cluster,
            client = %event.remote, destination = %event.local, upstream = %event.upstream,
            duration_ms = event.duration.as_millis(), packets_up = event.packets_up,
            bytes_up = event.bytes_up, packets_down = event.packets_down, bytes_down = event.bytes_down,
            reason = event.reason, "UDP association closed"
        );
    }
}
