// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Load-balancer filter: publish policy-eligible clusters or select an endpoint.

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
/// # YAML configuration
///
/// ```yaml
/// filter: load_balancer
/// # cluster_source: router      # the default; or policy_candidates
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

    /// Candidate clusters in declaration order for policy-driven filtering.
    ///
    /// Keeping this separate from `clusters` avoids making a `HashMap`'s
    /// randomized iteration order part of routing behaviour.
    #[cfg(feature = "candidate-constraints")]
    candidate_clusters: Vec<Arc<str>>,

    /// Host-owned ordering for the PPE `cost_tier` label.
    #[cfg(feature = "candidate-constraints")]
    cost_tier_ranks: HashMap<Arc<str>, u32>,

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

    /// Publish the declared logical clusters that remain eligible after PPE
    /// constrains them. A later AI routing filter chooses one of the published
    /// names; this source never selects a cluster or an endpoint.
    #[cfg(feature = "candidate-constraints")]
    PolicyCandidates,
}

/// Deserialization wrapper for the load balancer's YAML config.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadBalancerConfig {
    /// Cluster definitions.
    ///
    /// An entry that references a top-level cluster may omit its endpoints,
    /// but `policy_candidates` reads labels from this inline declaration.
    /// Repeat `http.labels` here when policy filtering needs them.
    #[serde(default)]
    clusters: Vec<Cluster>,

    /// Where the target cluster name comes from. `router` (the default) uses
    /// the cluster a preceding `router` selected. `bound_upstream` (needs the
    /// `upstream-binding` build feature) uses the request's logical binding.
    /// `policy_candidates` (needs `candidate-constraints`) applies the PPE
    /// constraint from a preceding policy filter to every declared cluster and
    /// publishes the eligible names for a later AI routing filter. It does not
    /// select a logical cluster or an endpoint.
    #[serde(default)]
    cluster_source: ClusterSource,

    /// Host-owned order for `cost_tier` labels, from cheapest to most
    /// expensive. PPE supplies tier ceilings but deliberately does not define
    /// their vocabulary or ordering.
    #[cfg(feature = "candidate-constraints")]
    #[serde(default)]
    cost_tier_order: Vec<String>,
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
        #[cfg(feature = "candidate-constraints")]
        return Self::try_new_with_source_and_cost_tiers(clusters, cluster_source, &[]);
        #[cfg(not(feature = "candidate-constraints"))]
        Self::try_new_without_cost_tiers(clusters, cluster_source)
    }

    /// Build the load balancer with a configured host cost-tier order.
    #[cfg(feature = "candidate-constraints")]
    fn try_new_with_source_and_cost_tiers(
        clusters: &[Cluster],
        cluster_source: ClusterSource,
        cost_tier_order: &[String],
    ) -> Result<Self, FilterError> {
        let map = clusters
            .iter()
            .map(|c| Ok((Arc::clone(&c.name), build_cluster_entry(c)?)))
            .collect::<Result<_, FilterError>>()?;
        Ok(Self {
            clusters: map,
            cluster_source,
            candidate_clusters: clusters.iter().map(|cluster| Arc::clone(&cluster.name)).collect(),
            cost_tier_ranks: build_cost_tier_ranks(cost_tier_order)?,
            #[cfg(feature = "slow-start")]
            ramps: slow_start_bindings(clusters),
        })
    }

    /// Build the load balancer in configurations without candidate filtering.
    #[cfg(not(feature = "candidate-constraints"))]
    fn try_new_without_cost_tiers(clusters: &[Cluster], cluster_source: ClusterSource) -> Result<Self, FilterError> {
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
        #[cfg(feature = "candidate-constraints")]
        if cfg.cluster_source != ClusterSource::PolicyCandidates && !cfg.cost_tier_order.is_empty() {
            return Err("load_balancer: cost_tier_order is only valid with cluster_source 'policy_candidates'".into());
        }
        #[cfg(feature = "candidate-constraints")]
        let filter = Self::try_new_with_source_and_cost_tiers(&cfg.clusters, cfg.cluster_source, &cfg.cost_tier_order)?;
        #[cfg(not(feature = "candidate-constraints"))]
        let filter = Self::try_new_with_source(&cfg.clusters, cfg.cluster_source)?;
        Ok(Box::new(filter))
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
            #[cfg(feature = "candidate-constraints")]
            ClusterSource::PolicyCandidates => {
                Err("load_balancer: policy_candidates publishes names and cannot select an endpoint".into())
            },
        }
    }

    /// Apply a PPE restriction to every logical candidate and publish the
    /// resulting names for a later AI routing filter.
    ///
    /// Returns `false` only for PPE's explicit fail-closed `on_empty: deny`.
    #[cfg(feature = "candidate-constraints")]
    fn publish_policy_candidates(&self, ctx: &mut HttpFilterContext<'_>) -> Result<bool, FilterError> {
        if let Some(cluster) = ctx.cluster.as_deref() {
            return Err(format!(
                "load_balancer: cluster_source 'policy_candidates' must run before a cluster is selected; found '{cluster}'"
            )
            .into());
        }

        let constraint = ctx.policy_candidate_constraint();
        let eligible = constraint.map_or_else(
            || self.candidate_clusters.clone(),
            |constraint| self.matching_policy_candidates(constraint),
        );

        let candidates = if eligible.is_empty() {
            match constraint.map(|constraint| constraint.on_empty) {
                Some(ppe::praxis_policy_core::extensions::OnEmpty::Deny) => return Ok(false),
                Some(ppe::praxis_policy_core::extensions::OnEmpty::Fallback) | None => self.candidate_clusters.clone(),
            }
        } else {
            eligible
        };

        ctx.publish_policy_eligible_clusters(candidates);
        Ok(true)
    }

    /// Return the configured logical clusters that PPE accepts for this
    /// request's typed restriction.
    #[cfg(feature = "candidate-constraints")]
    fn matching_policy_candidates(
        &self,
        constraint: &ppe::praxis_policy_core::extensions::CandidateConstraintExtension,
    ) -> Vec<Arc<str>> {
        self.candidate_clusters
            .iter()
            .filter(|name| {
                self.clusters.get(name.as_ref()).is_some_and(|entry| {
                    constraint.accepts(&entry.labels, |tier| self.cost_tier_ranks.get(tier).copied())
                })
            })
            .cloned()
            .collect()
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
    /// publish, and it passes through untouched.
    fn preset_upstream(&self, ctx: &mut HttpFilterContext<'_>) -> FilterAction {
        debug!("upstream already set, skipping LB selection");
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

/// Bindings for clusters that configure a strategy which consumes the ramp.
#[cfg(feature = "slow-start")]
fn slow_start_bindings(clusters: &[Cluster]) -> Vec<crate::load_balancing::slow_start::SlowStartBinding> {
    clusters
        .iter()
        .filter_map(crate::load_balancing::slow_start::binding_for_cluster)
        .collect()
}

/// Turn the operator's cheapest-to-most-expensive cost-tier list into PPE's
/// rank callback representation.
#[cfg(feature = "candidate-constraints")]
fn build_cost_tier_ranks(cost_tier_order: &[String]) -> Result<HashMap<Arc<str>, u32>, FilterError> {
    let mut ranks = HashMap::with_capacity(cost_tier_order.len());
    for (index, tier) in cost_tier_order.iter().enumerate() {
        if tier.is_empty() {
            return Err("load_balancer: cost_tier_order entries must not be empty".into());
        }
        let rank = u32::try_from(index)
            .map_err(|_error| -> FilterError { "load_balancer: cost_tier_order has too many entries".into() })?;
        if ranks.insert(Arc::from(tier.as_str()), rank).is_some() {
            return Err(format!("load_balancer: cost_tier_order repeats tier '{tier}'").into());
        }
    }
    Ok(ranks)
}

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
        #[cfg(feature = "candidate-constraints")]
        {
            self.cluster_source == ClusterSource::PolicyCandidates
        }
        #[cfg(not(feature = "candidate-constraints"))]
        {
            false
        }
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

    #[cfg(feature = "candidate-constraints")]
    fn publishes_policy_candidates(&self) -> bool {
        self.cluster_source == ClusterSource::PolicyCandidates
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
        #[cfg(feature = "candidate-constraints")]
        if self.cluster_source == ClusterSource::PolicyCandidates {
            if ctx.upstream.is_some() {
                return Err(
                    "load_balancer: cluster_source 'policy_candidates' must run before upstream selection".into(),
                );
            }
            if !self.publish_policy_candidates(ctx)? {
                return Ok(FilterAction::Reject(crate::actions::Rejection::status(403)));
            }
            return Ok(FilterAction::Continue);
        }

        if ctx.upstream.is_some() {
            return Ok(self.preset_upstream(ctx));
        }

        let (cluster, entry) = self.resolve_cluster(ctx)?;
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
                ctx.upstream = Some(entry.build_upstream(pinned_addr, ctx));
                entry.publish_application(ctx);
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
        ctx.upstream = Some(entry.build_upstream(addr, ctx));
        entry.publish_application(ctx);

        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.finish_upstream_response();
        Ok(FilterAction::Continue)
    }
}
