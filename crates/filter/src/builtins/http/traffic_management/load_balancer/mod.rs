// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Load-balancer filter: select an upstream endpoint from the routed cluster.

mod authority;
mod entry;
mod reselector;
mod strategy;

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests;

use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use metrics::SharedString;
use praxis_core::{
    config::Cluster,
    health::{ClusterHealthState, HealthRegistry},
    retry::AdmissionLease,
};
use tracing::debug;

#[cfg(not(feature = "chain-binding"))]
use self::entry::{ClusterEntry, build_cluster_entry};
#[cfg(feature = "chain-binding")]
pub(crate) use self::entry::{ClusterEntry, build_cluster_entry};
pub use self::reselector::{EndpointLease, EndpointReselector};
#[cfg(feature = "upstream-binding")]
use crate::pipeline::catalog::{ClusterApplicationMetadata, ClusterMetadataDeclaration};
use crate::{
    FilterError, FilterMetadata,
    actions::FilterAction,
    extensions::{FALLBACK_FROM_KEY, FailoverOrigin},
    filter::{HttpFilter, HttpFilterContext},
};

// -----------------------------------------------------------------------------
// LoadBalancerFilter
// -----------------------------------------------------------------------------

/// Selects an upstream endpoint using the cluster's configured strategy.
///
/// Supported strategies:
/// - `round_robin` (default): cycles through endpoints in order, respecting weights via endpoint expansion.
/// - `least_connections`: picks the endpoint with the fewest active in-flight requests; decrements the counter on
///   `on_response`.
/// - `p2c`: samples two random endpoints and picks the less loaded one.
/// - `random`: picks a uniformly random endpoint, weighted by endpoint weight.
/// - `consistent_hash`: hashes a configurable request header (or the URI path when the header is absent) to pin
///   requests to a stable endpoint.
/// - `maglev`: hashes a configurable request header (or the URI path) through a Maglev lookup table for even
///   distribution and minimal disruption when endpoints change.
///
/// An inline cluster may set `fallback_cluster` to another cluster in this
/// filter's `clusters:` list. When every routed endpoint is unhealthy, the
/// request goes to the fallback (in panic mode if it is down too), and the
/// routed name is recorded as the `lb.fallback_from` filter metadata. Requires
/// the experimental `fallback-cluster` Cargo feature. Place any
/// `credential_injection` after this filter, so it picks the credential for
/// the effective cluster; validation rejects it ahead of a load balancer
/// that can fail over. See
/// `docs/operating/health-checking.md#health-based-failover`.
///
/// # YAML configuration
///
/// ```yaml
/// filter: load_balancer
/// # cluster_source: router      # the default; or bound_upstream (see below)
/// clusters:
///   - name: backend
///     endpoints: ["10.0.0.1:80"]
/// ```
///
/// # Example
///
/// ```
/// use praxis_filter::LoadBalancerFilter;
///
/// let yaml: serde_yaml::Value = serde_yaml::from_str(
///     r#"
/// clusters:
///   - name: backend
///     endpoints: ["10.0.0.1:80"]
/// "#,
/// )
/// .unwrap();
/// let filter = LoadBalancerFilter::from_config(&yaml).unwrap();
/// assert_eq!(filter.name(), "load_balancer");
/// ```
pub struct LoadBalancerFilter {
    /// Per-cluster resolved state (strategy, connection opts, TLS config).
    clusters: HashMap<Arc<str>, ClusterEntry>,

    /// Where the target cluster name comes from for each request.
    cluster_source: ClusterSource,

    /// Slow-start bindings held for the lifetime of this pipeline.
    ///
    /// Filled at construction and attached when the pipeline is installed.
    /// Selection reads the snapshot for the cluster it is picking. The
    /// bindings do not sit behind a mutex: attaching only fills locks inside
    /// each binding, so a cluster without `slow_start` does not queue behind
    /// one that is ramping.
    #[cfg(feature = "slow-start")]
    ramps: Vec<crate::load_balancing::slow_start::SlowStartBinding>,
}

/// Where a load balancer reads the target cluster name for a request.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClusterSource {
    /// Use the exchange-local cluster a preceding `router` selected into
    /// [`HttpFilterContext::cluster`]. The historical default.
    #[default]
    Router,

    /// Use the logical cluster frozen in the request's `BoundUpstream`,
    /// letting a direct branch or IRR step select an endpoint from the binding
    /// without a second router. The bound name must exist in this load
    /// balancer; a conflicting exchange-local cluster fails closed. Selection
    /// is skipped entirely when an upstream is already present.
    BoundUpstream,
}

/// Deserialization wrapper for the load balancer's YAML config.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadBalancerConfig {
    /// Cluster definitions.
    #[serde(default)]
    clusters: Vec<Cluster>,

    /// Where the target cluster name comes from. `router` (the default) uses
    /// the cluster a preceding `router` selected. `bound_upstream` (needs the
    /// `upstream-binding` build feature) uses the request's logical binding,
    /// which lets a direct dispatch branch or an `iterative_request_router`
    /// step pick an endpoint with no router of its own; the bound cluster must
    /// be one of the clusters declared here, which startup validation checks.
    /// When an upstream was already selected, the filter does nothing.
    #[serde(default)]
    cluster_source: ClusterSource,
}

impl LoadBalancerFilter {
    /// Create a load balancer from a list of cluster definitions.
    ///
    /// # Panics
    ///
    /// Panics when a cluster contains an invalid authority override, or
    /// an endpoint that `authority: { from: endpoint }` cannot turn into
    /// one. Use [`Self::try_new`] when cluster definitions are not already
    /// validated.
    #[expect(clippy::panic, reason = "preserves the infallible public constructor contract")]
    pub fn new(clusters: &[Cluster]) -> Self {
        match Self::try_new(clusters) {
            Ok(filter) => filter,
            Err(error) => panic!("invalid load balancer cluster configuration: {error}"),
        }
    }

    /// Try to create a load balancer from a list of cluster definitions.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any cluster's authority override is
    /// invalid, including an endpoint that `{ from: endpoint }` cannot
    /// turn into one.
    pub fn try_new(clusters: &[Cluster]) -> Result<Self, FilterError> {
        Self::try_new_with_source(clusters, ClusterSource::default())
    }

    /// Try to create a load balancer, choosing where the target cluster
    /// name is read from at request time.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if any cluster's authority override is
    /// invalid, including an endpoint that `{ from: endpoint }` cannot
    /// turn into one.
    fn try_new_with_source(clusters: &[Cluster], cluster_source: ClusterSource) -> Result<Self, FilterError> {
        let map = clusters
            .iter()
            .map(|c| Ok((Arc::clone(&c.name), build_cluster_entry(c)?)))
            .collect::<Result<_, FilterError>>()?;
        Ok(Self {
            clusters: map,
            cluster_source,
            #[cfg(feature = "slow-start")]
            ramps: slow_start_bindings(clusters),
        })
    }

    /// Create a load balancer from parsed YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the cluster config is invalid.
    ///
    /// [`FilterError`]: crate::FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg: LoadBalancerConfig = crate::parse_filter_config("load_balancer", config)?;
        if cfg.clusters.is_empty() {
            return Err("load_balancer: 'clusters' is empty; every request would fail with 502".into());
        }
        #[cfg(not(feature = "upstream-binding"))]
        if cfg.cluster_source == ClusterSource::BoundUpstream {
            return Err(
                "load_balancer: cluster_source 'bound_upstream' needs the upstream-binding build feature".into(),
            );
        }
        Ok(Box::new(Self::try_new_with_source(&cfg.clusters, cfg.cluster_source)?))
    }

    /// Resolve the target cluster for this request from the configured
    /// [`ClusterSource`], returning the interned cluster name and its
    /// resolved entry.
    ///
    /// For [`ClusterSource::BoundUpstream`] the logical binding also seeds
    /// [`HttpFilterContext::cluster`] so the retry, health, and
    /// `on_response` release paths key off the same cluster a preceding
    /// `router` would have set. A conflicting exchange-local cluster is
    /// rejected rather than silently applying its retry policy to the bound
    /// cluster. The frozen `BoundUpstream` is never mutated. When
    /// [`HttpFilterContext::upstream`] is already set, `on_request` skips this
    /// resolver and preserves all cluster state.
    fn resolve_cluster<'a>(
        &'a self,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<(&'a Arc<str>, &'a ClusterEntry), FilterError> {
        match self.cluster_source {
            ClusterSource::Router => self.resolve_from_router(ctx),
            ClusterSource::BoundUpstream => self.resolve_from_bound_upstream(ctx),
        }
    }

    /// Resolve the cluster a preceding `router` set in [`HttpFilterContext`].
    fn resolve_from_router<'a>(
        &'a self,
        ctx: &HttpFilterContext<'_>,
    ) -> Result<(&'a Arc<str>, &'a ClusterEntry), FilterError> {
        let Some(cluster) = ctx.cluster.as_ref() else {
            return Err(
                "load_balancer filter: no cluster set in context (is a router filter configured before this?)".into(),
            );
        };
        self.clusters
            .get_key_value(cluster.as_ref())
            .ok_or_else(|| -> FilterError {
                format!("load_balancer filter: unknown cluster '{}'", cluster.as_ref()).into()
            })
    }

    /// Resolve the frozen logical binding, seeding [`HttpFilterContext::cluster`]
    /// so retry, health, and `on_response` release paths key off it. A
    /// different existing cluster is an invalid mixed-selection state and
    /// fails closed. This method is not called when an upstream is already set.
    fn resolve_from_bound_upstream<'a>(
        &'a self,
        ctx: &mut HttpFilterContext<'_>,
    ) -> Result<(&'a Arc<str>, &'a ClusterEntry), FilterError> {
        let Some(bound) = ctx.bound_cluster() else {
            return Err(
                "load_balancer filter: cluster_source is bound_upstream but no upstream is bound \
                        (is a binding router configured before this?)"
                    .into(),
            );
        };
        let (key, entry) = self.clusters.get_key_value(bound).ok_or_else(|| -> FilterError {
            format!("load_balancer filter: bound cluster '{bound}' not declared in this load_balancer").into()
        })?;
        if let Some(selected) = ctx.cluster.as_deref()
            && selected != key.as_ref()
        {
            return Err(format!(
                "load_balancer filter: exchange cluster '{selected}' conflicts with bound cluster '{}'",
                key.as_ref(),
            )
            .into());
        }
        ctx.cluster = Some(Arc::clone(key));
        Ok((key, entry))
    }

    /// Serve a request whose upstream a preceding filter already chose.
    ///
    /// Selection is skipped — the preset address stands — but the request
    /// still goes to the routed cluster, so it is reached under that
    /// cluster's base path, carries its application metadata, and is
    /// admitted against its `max_connections` ceiling like any other
    /// request to it. When no routed cluster of this filter's answers for
    /// the request there is no ceiling to charge and no metadata to
    /// publish, and it passes through untouched. So does a request an earlier
    /// balancer failed over: that balancer applied the backup's settings, and
    /// this one may declare others under the same name.
    fn preset_upstream(&self, ctx: &mut HttpFilterContext<'_>) -> FilterAction {
        debug!("upstream already set, skipping LB selection");
        #[cfg(feature = "fallback-cluster")]
        if serves_failover(ctx) {
            return FilterAction::Continue;
        }
        let Some((cluster, entry)) = ctx
            .cluster
            .as_deref()
            .and_then(|name| self.clusters.get_key_value(name))
        else {
            return FilterAction::Continue;
        };
        if let Some(rejection) = admit_preset(cluster, entry, ctx) {
            return FilterAction::Reject(rejection);
        }
        // The preset address answers for the routed cluster, so it is
        // reached under that cluster's base path.
        if let Some(base_path) = entry.base_path.clone()
            && let Some(upstream) = ctx.upstream.as_mut()
        {
            upstream.base_path = Some(base_path);
        }
        // A preset upstream still serves the routed cluster, so
        // `selected_upstream` conditions must see its metadata.
        entry.publish_application(ctx);
        FilterAction::Continue
    }

    /// Look up health state for `cluster_name` from the context's
    /// [`HealthRegistry`].
    fn cluster_health<'a>(registry: Option<&'a HealthRegistry>, cluster_name: &str) -> Option<&'a ClusterHealthState> {
        registry.and_then(|r| r.get(cluster_name))
    }

    /// Ramp snapshot for `cluster`, when this filter is holding its binding.
    fn slow_start_weights(
        &self,
        cluster: &str,
        health: Option<&ClusterHealthState>,
    ) -> Option<crate::load_balancing::slow_start::EffectiveWeights> {
        #[cfg(feature = "slow-start")]
        {
            crate::load_balancing::slow_start::weights_for(&self.ramps, cluster, health)
        }
        #[cfg(not(feature = "slow-start"))]
        {
            let _ = (self, cluster, health);
            None
        }
    }

    /// Route to the `routed` cluster's `fallback_cluster` when every routed
    /// endpoint is unhealthy.
    ///
    /// On failover, points [`HttpFilterContext::cluster`] at the fallback,
    /// records the routed name as `lb.fallback_from`, drops any endpoint
    /// pinned against the routed cluster, and returns the fallback with the
    /// routed name; otherwise returns `routed` unchanged.
    fn resolve_failover<'a>(
        &'a self,
        routed: ResolvedCluster<'a>,
        ctx: &mut HttpFilterContext<'_>,
    ) -> (ResolvedCluster<'a>, Option<&'a Arc<str>>) {
        drop(ctx.filter_metadata.remove(FALLBACK_FROM_KEY));
        drop(ctx.extensions.remove::<FailoverOrigin>());
        let Some(resolved) = routed
            .1
            .fallback_cluster
            .as_deref()
            .and_then(|f| self.clusters.get_key_value(f))
        else {
            return (routed, None);
        };
        if !Self::cluster_health(ctx.health_registry, routed.0).is_some_and(|health| health.all_unhealthy()) {
            return (routed, None);
        }
        debug!(routed = %routed.0, effective = %resolved.0, "cluster unhealthy, routing to fallback");
        ctx.extensions.insert(FailoverOrigin {
            routed: Arc::clone(routed.0),
            fallback: Arc::clone(resolved.0),
            address: None,
        });
        if let Err(err) = ctx.filter_metadata.insert(FALLBACK_FROM_KEY, routed.0.as_ref()) {
            debug!(error = ?err, "load_balancer: lb.fallback_from not recorded");
        }
        ctx.cluster = Some(Arc::clone(resolved.0));
        ctx.pinned_endpoint_address = None;
        (resolved, Some(routed.0))
    }
}

/// The 503 a cluster at its `max_connections` ceiling answers with.
///
/// Mirrors the listener-level connection cap: `503` with `Retry-After: 1`,
/// so a client backs off the same way whichever ceiling shed it.
fn cluster_overloaded() -> crate::Rejection {
    crate::Rejection::status(503)
        .with_header("Retry-After", "1")
        .with_body("cluster at max_connections")
}

/// Count a preset upstream against its cluster's `max_connections`
/// ceiling, answering with the 503 to shed it with when the cluster is
/// full.
///
/// An admitted request is marked `lb.admitted` so the response phase hands
/// the slot back. It cannot ride the `lb.selected` marker: that one also
/// releases an endpoint counter, and a preset upstream never went through
/// `strategy.select`, so it holds no such counter to release.
///
/// A request already holding a lease, a sub-request, or a second load
/// balancer in the chain, keeps the one it has, since the ceiling counts
/// requests to the cluster rather than the filters that handled them.
fn admit_preset(cluster: &Arc<str>, entry: &ClusterEntry, ctx: &mut HttpFilterContext<'_>) -> Option<crate::Rejection> {
    if ctx.cluster_admission.is_some() {
        return None;
    }
    let Some(lease) = AdmissionLease::claim(&entry.retry_state) else {
        debug!(
            cluster = %cluster,
            max_connections = entry.retry_state.max_concurrent.unwrap_or_default(),
            "cluster at max_connections, shedding preset-upstream request"
        );
        crate::metrics::record_cluster_overload_reject(SharedString::from(Arc::clone(cluster)));
        return Some(cluster_overloaded());
    };
    ctx.cluster_admission = Some(lease);
    ctx.filter_metadata
        .insert("lb.admitted", "true")
        .unwrap_or_else(FilterMetadata::log_loss);
    None
}

/// Whether the request's upstream is the backup endpoint a load balancer
/// selected when it failed the request over.
#[cfg(feature = "fallback-cluster")]
fn serves_failover(ctx: &HttpFilterContext<'_>) -> bool {
    let chosen = ctx
        .extensions
        .get::<FailoverOrigin>()
        .and_then(|origin| origin.address.as_ref());
    chosen.is_some() && chosen == ctx.upstream.as_ref().map(|upstream| &upstream.address)
}

/// Bindings for clusters that configure a strategy which consumes the ramp.
#[cfg(feature = "slow-start")]
fn slow_start_bindings(clusters: &[Cluster]) -> Vec<crate::load_balancing::slow_start::SlowStartBinding> {
    clusters
        .iter()
        .filter_map(crate::load_balancing::slow_start::binding_for_cluster)
        .collect()
}

/// Send the request to `address`, an endpoint of `entry`'s cluster.
fn select_endpoint(entry: &ClusterEntry, address: Arc<str>, ctx: &mut HttpFilterContext<'_>) {
    let upstream = entry.build_upstream(address, ctx);
    if let Some(origin) = ctx.extensions.get_mut::<FailoverOrigin>() {
        origin.address = Some(Arc::clone(&upstream.address));
    }
    ctx.upstream = Some(upstream);
    entry.publish_application(ctx);
}

/// Whether an earlier filter queued a credential for a cluster other than
/// `fallback`, which the failover would send there.
#[cfg(feature = "fallback-cluster")]
fn foreign_credential_queued(ctx: &HttpFilterContext<'_>, fallback: &str) -> bool {
    ctx.extensions
        .get::<crate::extensions::QueuedCredentialClusters>()
        .is_some_and(|queued| queued.other_than(fallback).is_some())
}

/// The 503 a failover answers with when a credential was queued for a cluster
/// other than the fallback.
///
/// An earlier filter picked that credential before this filter switched to the
/// fallback, so sending it would hand another cluster's secret to the
/// fallback's upstream. Pipeline validation rejects that filter order; this is
/// the fail-closed backstop.
#[cfg(feature = "fallback-cluster")]
fn failover_credential_rejection(routed: &str, fallback: &str) -> crate::Rejection {
    tracing::warn!(
        routed = %routed,
        fallback = %fallback,
        "a credential is queued for another cluster; refusing to fail over with it"
    );
    crate::Rejection::status(503).with_body("cluster unavailable")
}

/// A resolved cluster: its interned name and load-balancer entry.
type ResolvedCluster<'a> = (&'a Arc<str>, &'a ClusterEntry);

#[async_trait]
#[expect(
    clippy::too_many_lines,
    reason = "on_request orchestrates sequential setup and the pinned-endpoint branch"
)]
impl HttpFilter for LoadBalancerFilter {
    fn name(&self) -> &'static str {
        "load_balancer"
    }

    fn may_end_request(&self) -> bool {
        false
    }

    fn selects_upstream_endpoint(&self) -> bool {
        true
    }

    #[cfg(feature = "slow-start")]
    fn bind_slow_start(&self, registry: &Arc<crate::SlowStartRegistry>) {
        for binding in &self.ramps {
            binding.open(registry);
        }
    }

    fn load_balancer_clusters(&self) -> Vec<String> {
        self.clusters.keys().map(ToString::to_string).collect()
    }

    fn fallback_clusters(&self) -> Vec<String> {
        self.clusters
            .values()
            .filter_map(|entry| entry.fallback_cluster.as_deref().map(str::to_owned))
            .collect()
    }

    fn failover_routes(&self) -> Vec<(String, String)> {
        self.clusters
            .iter()
            .filter_map(|(name, entry)| {
                entry
                    .fallback_cluster
                    .as_deref()
                    .map(|fallback| (name.to_string(), fallback.to_owned()))
            })
            .collect()
    }

    #[cfg(feature = "upstream-binding")]
    fn consumes_bound_upstream(&self) -> bool {
        self.cluster_source == ClusterSource::BoundUpstream
    }

    #[cfg(feature = "upstream-binding")]
    fn bound_upstream_clusters(&self) -> Vec<String> {
        if self.cluster_source == ClusterSource::BoundUpstream {
            self.clusters.keys().map(ToString::to_string).collect()
        } else {
            Vec::new()
        }
    }

    #[cfg(feature = "upstream-binding")]
    fn declared_cluster_metadata(&self) -> Vec<ClusterMetadataDeclaration> {
        let mut declarations: Vec<ClusterMetadataDeclaration> = self
            .clusters
            .iter()
            .map(|(name, entry)| ClusterMetadataDeclaration {
                name: Arc::clone(name),
                metadata: ClusterApplicationMetadata::new(
                    entry.application_protocol.clone(),
                    entry.application_provider.clone(),
                ),
            })
            .collect();
        declarations.sort_by(|left, right| left.name.cmp(&right.name));
        declarations
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if ctx.upstream.is_some() {
            return Ok(self.preset_upstream(ctx));
        }

        let routed = self.resolve_cluster(ctx)?;
        let ((cluster, entry), fallback_from) = self.resolve_failover(routed, ctx);
        #[cfg(feature = "fallback-cluster")]
        if let Some(from) = fallback_from
            && foreign_credential_queued(ctx, cluster)
        {
            return Ok(FilterAction::Reject(failover_credential_rejection(from, cluster)));
        }
        let cluster_name = cluster.as_ref();

        let health = Self::cluster_health(ctx.health_registry, cluster_name);

        // Session affinity: a preceding filter pinned an endpoint address.
        // Build a proper Upstream with the cluster's TLS and connection options.
        if let Some(pinned_addr) = ctx.pinned_endpoint_address.take() {
            // Health state is built from the cluster's configured endpoints,
            // so an unknown index means the pinned address left the cluster
            // (e.g. a config reload); fall through to normal selection rather
            // than routing to a removed endpoint. Recording the index also
            // lets passive health checks observe pinned traffic.
            let pinned_index = health.and_then(|h| h.endpoint_index(&pinned_addr));
            if health.is_none() || pinned_index.is_some() {
                debug!(cluster = %cluster_name, upstream = %pinned_addr, "using pinned endpoint from session affinity");
                ctx.selected_endpoint_index = pinned_index;
                // Known limitation: a pinned request is served directly without
                // a retry policy, retry budget, endpoint reselector, or
                // `max_connections` admission, so it is not retried or failed
                // over on a transient connect failure, its load is not tracked
                // by counter-based strategies (strategy.select is bypassed to
                // honor affinity), and it neither consumes nor is shed by the
                // cluster's concurrency ceiling. Health-check-detected outages
                // are handled upstream by the session-affinity filter, which
                // does not pin to a down endpoint.
                select_endpoint(entry, pinned_addr, ctx);
                return Ok(FilterAction::Continue);
            }
            debug!(
                cluster = %cluster_name,
                pinned = %pinned_addr,
                "pinned endpoint no longer in cluster; selecting a new endpoint"
            );
        }

        // Admission against the cluster's `max_connections` ceiling. Claimed
        // before selection so a shed request takes no strategy counter. The
        // lease owns the slot from here: every early return below drops it,
        // which hands the slot straight back.
        let Some(lease) = AdmissionLease::claim(&entry.retry_state) else {
            debug!(
                cluster = %cluster_name,
                max_connections = entry.retry_state.max_concurrent.unwrap_or_default(),
                "cluster at max_connections, shedding request"
            );
            crate::metrics::record_cluster_overload_reject(SharedString::from(Arc::clone(cluster)));
            return Ok(FilterAction::Reject(cluster_overloaded()));
        };

        let weights = self.slow_start_weights(cluster_name, health);
        let scaling = crate::load_balancing::slow_start::scaling_weights(weights.as_ref()).is_some();
        // On error the lease drops here and hands the slot back: a cluster
        // with no selectable endpoint must not spend its own ceiling on
        // requests it never sends, which would wedge it closed once
        // `max_connections` failures accumulated.
        let addr = entry.pick(ctx, health, weights.as_ref(), &[])?;
        debug!(cluster = %cluster_name, upstream = %addr, "upstream selected");

        if let Some(from) = fallback_from {
            crate::metrics::record_lb_fallback(
                SharedString::from(Arc::clone(from)),
                SharedString::from(Arc::clone(cluster)),
            );
        }

        ctx.selected_endpoint_index = health.and_then(|h| h.endpoint_index(&addr)).or(Some(usize::MAX));
        ctx.filter_metadata
            .insert("lb.selected", "true")
            .unwrap_or_else(FilterMetadata::log_loss);

        // Hand the lease to the request: from here the release paths, and the
        // lease's own drop, are what give the slot back.
        ctx.cluster_admission = Some(lease);

        let policy = match &ctx.route_retry_policy {
            Some(route_override) => entry.merged_retry_policy(route_override),
            None => Arc::clone(&entry.retry_policy),
        };
        ctx.retry_policy = Some(Arc::clone(&policy));

        let hash_key = entry.strategy.capture_hash_key(ctx);
        // The reselector is stateless config data: share one instance for
        // the dominant no-hash-key, cluster-default-policy case instead of
        // allocating a fresh one per request.
        ctx.endpoint_reselector = Some(
            if !scaling && hash_key.is_none() && Arc::ptr_eq(&policy, &entry.retry_policy) {
                Arc::clone(entry.default_reselector())
            } else {
                let reselector = entry.reselector_with_policy(hash_key, policy);
                Arc::new(match weights.filter(|_| scaling) {
                    Some(weights) => reselector.with_weights(weights),
                    None => reselector,
                })
            },
        );
        if let Some(reselector) = ctx.endpoint_reselector.clone() {
            ctx.endpoint_lease = Some(Arc::new(EndpointLease::new(reselector, Arc::clone(&addr))));
        }
        ctx.attempted_endpoints.push(Arc::clone(&addr));
        select_endpoint(entry, addr, ctx);

        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.finish_upstream_response();
        Ok(FilterAction::Continue)
    }
}
