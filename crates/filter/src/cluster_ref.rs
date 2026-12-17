// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Bind-time handles to top-level clusters for chain-binding callouts.
//!
//! A chain-binding filter resolves a cluster name once, at construction,
//! through [`ChainBindingContext::cluster`], and stages the returned
//! [`ClusterRef`] on each callout with
//! [`StagedCluster`](crate::StagedCluster). Resolving at construction means a
//! misspelled or removed cluster fails config load (and hot reload) instead of
//! failing a request.
//!
//! Code outside a pipeline build, such as a background task that holds a
//! [`Cluster`], calls [`ClusterRef::resolve`]
//! directly.
//!
//! [`ChainBindingContext::cluster`]: crate::ChainBindingContext::cluster

use std::{net::SocketAddr, sync::Arc};

use praxis_core::{
    config::Cluster,
    connectivity::{Upstream, classify_ip},
    retry::AdmissionLease,
};

use crate::{
    FilterError, HttpFilterContext,
    builtins::http::{ClusterEntry, build_cluster_entry},
};

// -----------------------------------------------------------------------------
// ClusterRef
// -----------------------------------------------------------------------------

/// A resolved top-level cluster a callout can be staged at.
///
/// Holds the same resolved state a `load_balancer` filter keeps for a cluster:
/// endpoints and load-balancing strategy, TLS material, authority, base path,
/// connection options, and retry policy with its budget. Health is read at
/// request time from the pipeline's health registry, by cluster name.
///
/// Cloning is cheap and shares the state, so round-robin position, in-flight
/// counts, and the retry budget are shared by every holder. One pipeline build
/// hands out a single `ClusterRef` per cluster name.
#[derive(Clone)]
pub struct ClusterRef {
    /// Shared resolved state.
    inner: Arc<ClusterRefInner>,
}

/// Shared state behind a [`ClusterRef`].
struct ClusterRefInner {
    /// Interned cluster name, used as `ctx.cluster` and the health key.
    name: Arc<str>,

    /// The cluster's endpoint addresses, as configured, for pinned callouts.
    endpoints: Box<[Arc<str>]>,

    /// Resolved cluster state, built by the load balancer's own constructor.
    entry: ClusterEntry,

    /// Slow-start ramp for this cluster, when it configures one.
    #[cfg(feature = "slow-start")]
    ramp: Option<crate::load_balancing::slow_start::SlowStartBinding>,
}

impl ClusterRef {
    /// Resolve a cluster from a validated configuration for use outside a pipeline build.
    ///
    /// This method assumes configuration validation has already checked endpoint
    /// addresses and weights.
    ///
    /// A chain-binding factory should call [`ChainBindingContext::cluster`]
    /// instead: it checks the name against the top-level `clusters:` and hands
    /// out one shared handle per name for the whole pipeline build.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when an endpoint is a cloud metadata address or
    /// the cluster's TLS material or authority override cannot be prepared.
    ///
    /// [`ChainBindingContext::cluster`]: crate::ChainBindingContext::cluster
    pub fn resolve(cluster: &Cluster) -> Result<Self, FilterError> {
        for endpoint in &cluster.endpoints {
            let address = endpoint.address();
            if address
                .parse::<SocketAddr>()
                .is_ok_and(|socket| classify_ip(&socket.ip()).is_cloud_metadata())
            {
                return Err(format!(
                    "cluster '{}': endpoint '{address}' is a cloud metadata address",
                    cluster.name
                )
                .into());
            }
        }
        Ok(Self {
            inner: Arc::new(ClusterRefInner {
                name: Arc::clone(&cluster.name),
                endpoints: cluster
                    .endpoints
                    .iter()
                    .map(|endpoint| Arc::from(endpoint.address()))
                    .collect(),
                entry: build_cluster_entry(cluster)?,
                #[cfg(feature = "slow-start")]
                ramp: crate::load_balancing::slow_start::binding_for_cluster(cluster),
            }),
        })
    }

    /// The cluster's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// The exact fixed `http.authority` sent as the upstream `Host`, including
    /// any explicit port. Returns `None` when the authority is unset or
    /// derived from the selected endpoint.
    #[must_use]
    pub fn authority(&self) -> Option<&str> {
        self.entry().fixed_authority()
    }

    /// The normalized `http.base_path` prefix prepended to upstream requests.
    /// Returns `None` when the path is unset or `/`.
    #[must_use]
    pub fn base_path(&self) -> Option<&str> {
        self.entry().base_path()
    }

    /// Whether the cluster uses TLS for upstream connections.
    #[must_use]
    pub fn uses_tls(&self) -> bool {
        self.entry().uses_tls()
    }

    /// Whether both handles identify the same resolved cluster.
    pub(crate) fn same_cluster(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// The interned cluster name.
    pub(crate) fn name_arc(&self) -> &Arc<str> {
        &self.inner.name
    }

    /// The resolved cluster state.
    pub(crate) fn entry(&self) -> &ClusterEntry {
        &self.inner.entry
    }

    /// Claim one of the cluster's `max_connections` slots for a callout, as a
    /// `load_balancer` does for a request.
    ///
    /// One claim covers the whole callout, retries included; the slot goes
    /// back when the last lease holding it is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when the cluster is at its `max_connections`.
    pub(crate) fn admit(&self) -> Result<Arc<AdmissionLease>, FilterError> {
        let state = self.entry().retry_state();
        AdmissionLease::claim(state).ok_or_else(|| {
            tracing::debug!(
                cluster = %self.name(),
                max_connections = state.max_concurrent.unwrap_or_default(),
                "cluster at max_connections, shedding callout"
            );
            crate::metrics::record_cluster_overload_reject(metrics::SharedString::from(Arc::clone(self.name_arc())));
            format!("filtered_subrequest: cluster '{}' is at max_connections", self.name()).into()
        })
    }

    /// Select an endpoint for a callout admitted under `admission`, as a
    /// `load_balancer` would.
    ///
    /// Reads the cluster's health from `ctx.health_registry`, applies panic
    /// mode and slow start, and picks with the cluster's strategy, skipping
    /// `exclude`d addresses. The lease records the endpoint index. The
    /// returned lease releases the endpoint's in-flight count when dropped and
    /// keeps `admission` alive until then.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when the cluster has no endpoint to offer.
    pub(crate) fn select(
        &self,
        ctx: &HttpFilterContext<'_>,
        exclude: &[Arc<str>],
        admission: &Arc<AdmissionLease>,
    ) -> Result<(Upstream, ClusterLease), FilterError> {
        let entry = self.entry();
        let health = ctx.health_registry.and_then(|registry| registry.get(self.name()));
        let weights = self.slow_start_weights(health);
        let address = entry.pick(ctx, health, weights.as_ref(), exclude)?;
        Ok(self.lease(ctx, health, address, admission))
    }

    /// The configured endpoint address equal to `endpoint`.
    ///
    /// Checked before admission, so a stale pin fails as a caller error and
    /// never as a `max_connections` shed.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] when `endpoint` is not one of the cluster's
    /// endpoints, for example after a config reload removed it.
    pub(crate) fn endpoint(&self, endpoint: &str) -> Result<Arc<str>, FilterError> {
        self.inner
            .endpoints
            .iter()
            .find(|candidate| candidate.as_ref() == endpoint)
            .map(Arc::clone)
            .ok_or_else(|| -> FilterError {
                format!(
                    "filtered_subrequest: endpoint '{endpoint}' is not in cluster '{}'",
                    self.name()
                )
                .into()
            })
    }

    /// Select `address`, a configured endpoint from [`Self::endpoint`], for a
    /// callout admitted under `admission`, bypassing the cluster's strategy.
    ///
    /// The endpoint is used whatever its health: health decides where new
    /// state lands, not where existing state lives. Like a `load_balancer`
    /// pin from session affinity, the pick takes no strategy in-flight count,
    /// so load-tracking strategies do not see it. Admission still applies.
    pub(crate) fn select_endpoint(
        &self,
        ctx: &HttpFilterContext<'_>,
        address: Arc<str>,
        admission: &Arc<AdmissionLease>,
    ) -> (Upstream, ClusterLease) {
        let health = ctx.health_registry.and_then(|registry| registry.get(self.name()));
        let (upstream, mut lease) = self.lease(ctx, health, address, admission);
        lease.pinned = true;
        (upstream, lease)
    }

    /// Build the upstream for `address` and the lease that holds it, as a
    /// strategy pick; [`Self::select_endpoint`] marks its lease pinned.
    fn lease(
        &self,
        ctx: &HttpFilterContext<'_>,
        health: Option<&praxis_core::health::ClusterHealthState>,
        address: Arc<str>,
        admission: &Arc<AdmissionLease>,
    ) -> (Upstream, ClusterLease) {
        let index = health
            .and_then(|state| state.endpoint_index(&address))
            .unwrap_or(usize::MAX);
        let upstream = self.entry().build_upstream(Arc::clone(&address), ctx);
        let lease = ClusterLease {
            cluster: self.clone(),
            address,
            index,
            admission: Arc::clone(admission),
            pinned: false,
        };
        (upstream, lease)
    }

    /// Ramp snapshot for this pick, when the cluster configures slow start.
    fn slow_start_weights(
        &self,
        health: Option<&praxis_core::health::ClusterHealthState>,
    ) -> Option<crate::load_balancing::slow_start::EffectiveWeights> {
        #[cfg(feature = "slow-start")]
        {
            self.inner.ramp.as_ref().map(|ramp| ramp.snapshot(None, health))
        }
        #[cfg(not(feature = "slow-start"))]
        {
            let _ = (self, health);
            None
        }
    }

    /// Callouts currently holding one of this cluster's admission slots.
    #[cfg(test)]
    pub(crate) fn active_requests(&self) -> u64 {
        self.entry().retry_state().active_requests()
    }

    /// Attach this cluster's slow-start ramp to the pipeline's registry.
    ///
    /// Idempotent: opening an already-attached binding is a no-op.
    #[cfg(feature = "slow-start")]
    pub(crate) fn bind_slow_start(&self, registry: &Arc<crate::SlowStartRegistry>) {
        if let Some(ramp) = &self.inner.ramp {
            ramp.open(registry);
        }
    }

    /// Whether this cluster's slow-start ramp is attached to a registry.
    #[cfg(all(test, feature = "slow-start"))]
    pub(crate) fn ramp_attached(&self) -> bool {
        self.inner
            .ramp
            .as_ref()
            .is_some_and(crate::load_balancing::slow_start::SlowStartBinding::is_attached)
    }

    /// Whether two handles share the same resolved state.
    #[cfg(test)]
    pub(crate) fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl std::fmt::Debug for ClusterRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterRef").field("name", &self.inner.name).finish()
    }
}

// -----------------------------------------------------------------------------
// ClusterLease
// -----------------------------------------------------------------------------

/// An endpoint selected from a [`ClusterRef`] for one callout.
///
/// Dropping the lease releases the endpoint's in-flight count (for
/// load-tracking strategies) exactly once, whichever way the callout ends.
/// It shares the callout's admission slot, which goes back with the last
/// lease holding it.
pub(crate) struct ClusterLease {
    /// Cluster the endpoint belongs to.
    cluster: ClusterRef,

    /// Selected endpoint address.
    address: Arc<str>,

    /// Index in the health registry, or `usize::MAX` for an untracked address.
    pub(crate) index: usize,

    /// The callout's `max_connections` slot.
    admission: Arc<AdmissionLease>,

    /// Whether the caller pinned this endpoint. A pinned pick bypasses the
    /// strategy, so it has no in-flight count to release, and retries keep it.
    pinned: bool,
}

impl ClusterLease {
    /// The callout's admission slot, for selecting a retry endpoint under it.
    pub(crate) fn admission(&self) -> &Arc<AdmissionLease> {
        &self.admission
    }

    /// Whether the caller pinned this endpoint with
    /// [`StagedCluster::with_endpoint`](crate::StagedCluster::with_endpoint).
    pub(crate) const fn is_pinned(&self) -> bool {
        self.pinned
    }
}

impl Drop for ClusterLease {
    fn drop(&mut self) {
        if !self.pinned {
            self.cluster.entry().release(&self.address);
        }
    }
}

impl std::fmt::Debug for ClusterLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterLease")
            .field("cluster", &self.cluster.name())
            .field("address", &self.address)
            .finish()
    }
}
