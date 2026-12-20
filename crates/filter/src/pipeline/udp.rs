// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! UDP pipeline hooks run at selection and on association closure.

use std::{net::SocketAddr, sync::Arc};

use praxis_core::config::UdpRoutingMode;

use super::FilterPipeline;
use crate::{AnyFilter, FilterError, UdpCloseEvent, UdpFilterContext};

#[expect(
    clippy::multiple_inherent_impl,
    reason = "pipeline concerns are split across modules"
)]
impl FilterPipeline {
    /// Notify this association's pipeline observers in reverse order.
    pub fn close_udp(&self, event: &UdpCloseEvent<'_>) {
        for entry in self.filters.iter().rev() {
            if let AnyFilter::Udp(filter) = &entry.filter {
                filter.on_close(event);
            }
        }
    }

    /// Run datagram selectors in pipeline order for a (client, listener destination) address pair.
    ///
    /// # Errors
    ///
    /// Returns an error when a filter rejects the datagram or no endpoint is available.
    pub fn select_udp(
        &self,
        (remote, local): (SocketAddr, SocketAddr),
        cluster: Option<&str>,
        mode: UdpRoutingMode,
        fallback: Option<Arc<str>>,
    ) -> Result<Arc<str>, FilterError> {
        let mut ctx = UdpFilterContext {
            remote,
            local,
            cluster,
            mode,
            upstream: fallback,
            health: self.health_registry(),
        };

        for entry in &self.filters {
            if let AnyFilter::Udp(filter) = &entry.filter {
                filter.on_select(&mut ctx)?;
            }
        }

        ctx.upstream
            .ok_or_else(|| "UDP filter pipeline selected no endpoint".into())
    }

    /// Check the resolved UDP selectors against this listener's target before accepting traffic.
    ///
    /// # Errors
    ///
    /// Rejects an unsupported cluster or the wrong number of selectors.
    pub fn validate_udp_target(&self, listener: &praxis_core::config::Listener) -> Result<(), praxis_core::ProxyError> {
        let mut selectors = 0_usize;
        for entry in &self.filters {
            if let AnyFilter::Udp(filter) = &entry.filter
                && filter.selects_cluster(listener.cluster.as_deref()).map_err(|error| {
                    praxis_core::ProxyError::Config(format!("UDP listener '{}': {error}", listener.name))
                })?
            {
                selectors = selectors.saturating_add(1);
            }
        }

        listener.validate_udp_selector_count(selectors)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests;
