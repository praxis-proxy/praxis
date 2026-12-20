// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Datagram filter selection and association lifecycle hooks.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use praxis_core::{config::UdpRoutingMode, health::HealthRegistry};

use crate::FilterError;

/// A datagram selection decision before the upstream socket is opened.
pub struct UdpFilterContext<'association> {
    /// Cluster configured on the listener.
    pub cluster: Option<&'association str>,

    /// Live endpoint health for the pipeline generation.
    pub health: Option<&'association HealthRegistry>,

    /// Listener destination of the downstream datagram.
    pub local: SocketAddr,

    /// Frequency at which the transport requests selection.
    pub mode: UdpRoutingMode,

    /// Source of the downstream datagram.
    pub remote: SocketAddr,

    /// Upstream address selected by the listener or preceding filter.
    pub upstream: Option<Arc<str>>,
}

/// Final traffic totals for one connected upstream socket.
pub struct UdpCloseEvent<'association> {
    /// Bytes forwarded to the client.
    pub bytes_down: u64,

    /// Bytes forwarded to the backend.
    pub bytes_up: u64,

    /// Configured cluster, if any.
    pub cluster: Option<&'association str>,

    /// Monotonic association lifetime.
    pub duration: Duration,

    /// Listener name.
    pub listener: &'association str,

    /// Listener destination.
    pub local: SocketAddr,

    /// Datagrams forwarded to the client.
    pub packets_down: u64,

    /// Datagrams forwarded to the backend.
    pub packets_up: u64,

    /// Transport reason for closing the association.
    pub reason: &'association str,

    /// Downstream client.
    pub remote: SocketAddr,

    /// Connected backend address.
    pub upstream: SocketAddr,
}

/// Synchronous selection and lifecycle hooks for raw UDP listeners.
pub trait UdpFilter: Send + Sync {
    /// Registry name.
    fn name(&self) -> &'static str;

    /// Observe closure using the pipeline that created this association.
    fn on_close(&self, _event: &UdpCloseEvent<'_>) {}

    /// Select an endpoint or reject this datagram.
    ///
    /// # Errors
    ///
    /// Returning a filter error discards the datagram.
    fn on_select(&self, _ctx: &mut UdpFilterContext<'_>) -> Result<(), FilterError> {
        Ok(())
    }

    /// Return true when this filter selects an endpoint for the listener's cluster.
    ///
    /// Observers and filters that refine a fixed target keep the default. A custom pool selector
    /// returns true for the clusters it handles. Registration checks this before binding.
    ///
    /// # Errors
    ///
    /// A selector rejects an unknown cluster or a fixed listener it cannot serve.
    fn selects_cluster(&self, _cluster: Option<&str>) -> Result<bool, FilterError> {
        Ok(false)
    }
}
