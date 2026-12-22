// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! TCP load-balancer filter: select an upstream endpoint from a cluster.

use std::{borrow::Cow, collections::HashMap, sync::Arc};

use async_trait::async_trait;
use metrics::SharedString;
use praxis_core::{
    config::Cluster,
    health::{ClusterHealthState, HealthRegistry},
};
use tracing::{debug, warn};

use crate::{
    FilterError,
    actions::FilterAction,
    load_balancing::{
        endpoint::build_weighted_endpoints,
        strategy::{Strategy, build_strategy},
    },
    tcp_filter::{TcpFilter, TcpFilterContext, TcpLbSelection},
};

// -----------------------------------------------------------------------------
// TcpLoadBalancerConfig
// -----------------------------------------------------------------------------

/// Deserialization wrapper for the TCP load balancer's YAML config.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TcpLoadBalancerConfig {
    /// Cluster definitions.
    #[serde(default)]
    clusters: Vec<Cluster>,
}

// -----------------------------------------------------------------------------
// TcpLoadBalancerFilter
// -----------------------------------------------------------------------------

/// Selects an upstream TCP endpoint using the cluster's configured strategy.
///
/// Reads `ctx.cluster` to find the target cluster, selects an endpoint via
/// the configured strategy, and writes the result to `ctx.upstream_addr`.
/// On disconnect, releases the least-connections counter if applicable.
///
/// If all endpoints are unhealthy, the filter enters panic mode and
/// routes to all endpoints.
///
/// An inline cluster may set `fallback_cluster` to another cluster in this
/// filter's `clusters:` list. When every routed endpoint is unhealthy, the
/// connection goes to the fallback (in panic mode if it is down too).
/// Requires the experimental `fallback-cluster` Cargo feature. See
/// `docs/operating/health-checking.md#health-based-failover`.
///
/// **Note:** `retry_policy` is an HTTP-only feature and is ignored for TCP
/// listeners. The field appears in the cluster schema because the same
/// `Cluster` type is shared across protocols.
///
/// # YAML configuration
///
/// ```yaml
/// filter: tcp_load_balancer
/// clusters:
///   - name: db_pool
///     endpoints: ["10.0.0.1:5432", "10.0.0.2:5432"]
/// ```
///
/// # Example
///
/// ```ignore
/// use praxis_filter::TcpLoadBalancerFilter;
///
/// let yaml: serde_yaml::Value = serde_yaml::from_str(
///     r#"
/// clusters:
///   - name: db_pool
///     endpoints: ["10.0.0.1:5432"]
/// "#,
/// )
/// .unwrap();
/// let filter = TcpLoadBalancerFilter::from_config(&yaml).unwrap();
/// assert_eq!(filter.name(), "tcp_load_balancer");
/// ```
pub struct TcpLoadBalancerFilter {
    /// Per-cluster resolved strategy.
    clusters: HashMap<Arc<str>, Arc<Strategy>>,

    /// Slow-start bindings held for the lifetime of this pipeline.
    ///
    /// Attaching fills locks inside each binding, so the list itself is shared
    /// without a mutex.
    #[cfg(feature = "slow-start")]
    ramps: Vec<crate::load_balancing::slow_start::SlowStartBinding>,

    /// Per-cluster `fallback_cluster` target.
    fallbacks: HashMap<Arc<str>, Arc<str>>,
}

/// Per-cluster `fallback_cluster` targets, keyed by cluster name.
///
/// Empty without the `fallback-cluster` feature, where the field does not exist.
#[cfg(not(feature = "fallback-cluster"))]
fn fallback_targets(_clusters: &[Cluster]) -> HashMap<Arc<str>, Arc<str>> {
    HashMap::new()
}

/// Per-cluster `fallback_cluster` targets, keyed by cluster name.
#[cfg(feature = "fallback-cluster")]
fn fallback_targets(clusters: &[Cluster]) -> HashMap<Arc<str>, Arc<str>> {
    clusters
        .iter()
        .filter_map(|c| {
            c.fallback_cluster
                .clone()
                .map(|fallback| (Arc::clone(&c.name), fallback))
        })
        .collect()
}

impl TcpLoadBalancerFilter {
    /// Create a TCP load balancer from a list of cluster definitions.
    pub fn new(clusters: &[Cluster]) -> Self {
        let map = clusters
            .iter()
            .map(|c| {
                let endpoints = build_weighted_endpoints(c);
                let total_weight: u32 = endpoints.iter().map(|ep| ep.weight).sum();
                debug!(
                    cluster = %c.name,
                    endpoints = endpoints.len(),
                    total_weight,
                    "TCP cluster registered"
                );
                let strategy = Arc::new(build_strategy(&c.load_balancer_strategy, endpoints));
                (Arc::clone(&c.name), strategy)
            })
            .collect();
        Self {
            clusters: map,
            #[cfg(feature = "slow-start")]
            ramps: slow_start_bindings(clusters),
            fallbacks: fallback_targets(clusters),
        }
    }

    /// Create a TCP load balancer from parsed YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the cluster config is invalid.
    ///
    /// [`FilterError`]: crate::FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn TcpFilter>, FilterError> {
        let cfg: TcpLoadBalancerConfig = crate::factory::parse_filter_config("tcp_load_balancer", config)?;
        if cfg.clusters.is_empty() {
            return Err("tcp_load_balancer: 'clusters' is empty; every connection would fail".into());
        }
        // The TCP dial path does not apply it, so reject rather than ignore it.
        if let Some(cluster) = cfg.clusters.iter().find(|c| !c.trusted_private_endpoints.is_empty()) {
            return Err(format!(
                "tcp_load_balancer: cluster '{}' sets trusted_private_endpoints, which applies to HTTP upstreams only",
                cluster.name
            )
            .into());
        }
        // Admission is enforced by the HTTP load balancer, which sheds with a
        // 503 a TCP connection has no way to carry.
        if let Some(cluster) = cfg.clusters.iter().find(|c| c.max_connections.is_some()) {
            return Err(format!(
                "tcp_load_balancer: cluster '{}' sets max_connections, which applies to HTTP upstreams only; \
                 use the listener's max_connections for TCP",
                cluster.name
            )
            .into());
        }
        Ok(Box::new(Self::new(&cfg.clusters)))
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

    /// Configured selection, unless the ramp is scaling this request's snapshot.
    fn select_address(
        strategy: &Strategy,
        client_ip: &str,
        health: Option<&ClusterHealthState>,
        weights: Option<&crate::load_balancing::slow_start::EffectiveWeights>,
    ) -> Option<Arc<str>> {
        if crate::load_balancing::slow_start::scaling_weights(weights).is_some() {
            strategy.select_weighted(Some(client_ip), health, &[], weights)
        } else {
            strategy.select(Some(client_ip), health, &[])
        }
    }

    /// Select and retain the exact strategy claim in the connection context.
    fn select_upstream(
        &self,
        ctx: &mut TcpFilterContext<'_>,
        cluster: Arc<str>,
        strategy: Arc<Strategy>,
    ) -> Result<(), FilterError> {
        let cluster_name = cluster.as_ref();
        let health = Self::cluster_health(ctx.health_registry, cluster_name);
        if let Some(state) = health
            && state.endpoints().iter().all(|endpoint| !endpoint.is_healthy())
        {
            warn!(cluster = %cluster_name, "all endpoints unhealthy, routing to all (panic mode)");
            crate::metrics::record_lb_panic_mode(SharedString::from(Arc::clone(&cluster)));
        }
        let client_ip = ctx.remote_addr.rsplit_once(':').map_or(ctx.remote_addr, |(ip, _)| ip);
        let weights = self.slow_start_weights(cluster_name, health);
        let addr =
            Self::select_address(&strategy, client_ip, health, weights.as_ref()).ok_or_else(|| -> FilterError {
                format!("tcp_load_balancer: cluster '{cluster_name}' has no available endpoints").into()
            })?;
        debug!(cluster = %cluster_name, upstream = %addr, "TCP upstream selected");
        ctx.upstream_addr = Some(Cow::Owned(addr.to_string()));
        ctx.lb_selection = Some(TcpLbSelection::new(cluster, strategy, addr));
        Ok(())
    }

    /// Point `ctx.cluster` at the routed cluster's `fallback_cluster` when
    /// every routed endpoint is unhealthy, recording and returning the routed
    /// name.
    /// Never chains: an earlier failover keeps its source cluster.
    fn resolve_failover(&self, ctx: &mut TcpFilterContext<'_>) -> Option<Arc<str>> {
        if ctx.fallback_from.is_some() {
            return None;
        }
        let routed = ctx.cluster.as_ref()?;
        let fallback = self.fallbacks.get(routed)?;
        if !Self::cluster_health(ctx.health_registry, routed).is_some_and(|health| health.all_unhealthy()) {
            return None;
        }
        debug!(routed = %routed, effective = %fallback, "cluster unhealthy, routing to fallback");
        let routed = ctx.cluster.replace(Arc::clone(fallback));
        ctx.fallback_from.clone_from(&routed);
        routed
    }
}

/// Bindings for clusters that configure a strategy which consumes the ramp.
#[cfg(feature = "slow-start")]
fn slow_start_bindings(clusters: &[Cluster]) -> Vec<crate::load_balancing::slow_start::SlowStartBinding> {
    clusters
        .iter()
        .filter_map(crate::load_balancing::slow_start::binding_for_cluster)
        .collect()
}

#[async_trait]
impl TcpFilter for TcpLoadBalancerFilter {
    fn name(&self) -> &'static str {
        "tcp_load_balancer"
    }

    #[cfg(feature = "slow-start")]
    fn bind_slow_start(&self, registry: &Arc<crate::SlowStartRegistry>) {
        for binding in &self.ramps {
            binding.open(registry);
        }
    }

    async fn on_connect(&self, ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let fallback_from = self.resolve_failover(ctx);
        let cluster = ctx.cluster.clone().ok_or_else(|| -> FilterError {
            "tcp_load_balancer: no cluster set in context (is a cluster configured on the listener?)".into()
        })?;
        let cluster_name = cluster.as_ref();
        // A prior balancer already failed over. Its backup's endpoints were
        // checked against health, so keep its choice even when this balancer
        // declares other endpoints under the same name.
        if ctx
            .fallback_from
            .as_ref()
            .is_some_and(|from| self.clusters.contains_key(from) || self.clusters.contains_key(cluster_name))
            && ctx
                .lb_selection
                .as_ref()
                .is_some_and(|slot| slot.matches(cluster_name, ctx.upstream_addr.as_deref()))
        {
            return Ok(FilterAction::Continue);
        }
        let strategy =
            self.clusters.get(cluster_name).cloned().ok_or_else(|| -> FilterError {
                format!("tcp_load_balancer: unknown cluster '{cluster_name}'").into()
            })?;
        self.select_upstream(ctx, cluster, strategy)?;
        if let (Some(from), Some(to)) = (fallback_from, ctx.cluster.clone()) {
            crate::metrics::record_lb_fallback(from.into(), to.into());
        }
        Ok(FilterAction::Continue)
    }

    async fn on_disconnect(&self, ctx: &mut TcpFilterContext<'_>) -> Result<(), FilterError> {
        if ctx
            .lb_selection
            .as_ref()
            .is_some_and(|selection| selection.belongs_to(&self.clusters))
        {
            drop(ctx.lb_selection.take());
        }

        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    unused_must_use,
    reason = "tests"
)]
mod tests {
    use std::time::Instant;

    use praxis_core::{
        config::{ConsistentHashOpts, Endpoint, LoadBalancerStrategy, ParameterisedStrategy, SimpleStrategy},
        health::{ClusterHealthEntry, EndpointHealth},
    };

    use super::*;

    #[tokio::test]
    async fn round_robin_distributes_across_endpoints() {
        let lb = TcpLoadBalancerFilter::new(&[test_cluster("db", &["10.0.0.1:5432", "10.0.0.2:5432"])]);
        let mut addrs = Vec::new();
        for _ in 0..4 {
            let mut ctx = make_ctx("db");
            lb.on_connect(&mut ctx).await.unwrap();
            addrs.push(ctx.upstream_addr.unwrap().into_owned());
        }
        assert_eq!(&addrs[0], "10.0.0.1:5432", "first should be endpoint 1");
        assert_eq!(&addrs[1], "10.0.0.2:5432", "second should be endpoint 2");
        assert_eq!(&addrs[2], "10.0.0.1:5432", "third should wrap to endpoint 1");
        assert_eq!(&addrs[3], "10.0.0.2:5432", "fourth should be endpoint 2");
    }

    #[tokio::test]
    async fn least_connections_picks_least_loaded() {
        let cluster = cluster_with_strategy(
            "db",
            &["10.0.0.1:5432", "10.0.0.2:5432"],
            LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        );
        let lb = TcpLoadBalancerFilter::new(&[cluster]);

        let mut ctx1 = make_ctx("db");
        lb.on_connect(&mut ctx1).await.unwrap();
        let first = ctx1.upstream_addr.as_deref().unwrap().to_owned();

        let mut ctx2 = make_ctx("db");
        lb.on_connect(&mut ctx2).await.unwrap();
        let second = ctx2.upstream_addr.as_deref().unwrap().to_owned();
        assert_ne!(first, second, "should select different endpoint for second connection");

        lb.on_disconnect(&mut ctx1).await.unwrap();

        let mut ctx3 = make_ctx("db");
        lb.on_connect(&mut ctx3).await.unwrap();
        assert_eq!(
            ctx3.upstream_addr.as_deref().unwrap(),
            &first,
            "released endpoint should be selected again"
        );
    }

    #[tokio::test]
    async fn selection_releases_only_issuing_strategy_after_skipped_filter() {
        let cluster = cluster_with_strategy(
            "db",
            &["10.0.0.1:5432"],
            LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        );
        let first = TcpLoadBalancerFilter::new(std::slice::from_ref(&cluster));
        let skipped_later = TcpLoadBalancerFilter::new(&[cluster]);
        let mut selected = make_ctx("db");
        first.on_connect(&mut selected).await.unwrap();
        let address = selected.upstream_addr.as_deref().unwrap().to_owned();
        skipped_later.on_disconnect(&mut selected).await.unwrap();
        assert_eq!(
            least_load(&first, &address),
            1,
            "later unexecuted LB cannot release first LB's slot"
        );
        selected.cluster = Some(Arc::from("changed"));
        first.on_disconnect(&mut selected).await.unwrap();
        assert_eq!(
            least_load(&first, &address),
            0,
            "issuing strategy releases despite cluster mutation"
        );
    }

    #[tokio::test]
    async fn replacing_a_selection_releases_the_previous_strategy_claim() {
        let cluster = cluster_with_strategy(
            "db",
            &["10.0.0.1:5432"],
            LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        );
        let first = TcpLoadBalancerFilter::new(std::slice::from_ref(&cluster));
        let second = TcpLoadBalancerFilter::new(&[cluster]);
        let mut ctx = make_ctx("db");
        first.on_connect(&mut ctx).await.unwrap();
        assert_eq!(least_load(&first, "10.0.0.1:5432"), 1);
        second.on_connect(&mut ctx).await.unwrap();
        assert_eq!(
            least_load(&first, "10.0.0.1:5432"),
            0,
            "replacing the context claim releases the first strategy"
        );
        assert_eq!(least_load(&second, "10.0.0.1:5432"), 1);
        ctx.cluster = Some(Arc::from("other"));
        ctx.upstream_addr = Some(Cow::Borrowed("unrelated:1234"));
        first.on_disconnect(&mut ctx).await.unwrap();
        assert_eq!(least_load(&second, "10.0.0.1:5432"), 1);
        second.on_disconnect(&mut ctx).await.unwrap();
        assert_eq!(least_load(&second, "10.0.0.1:5432"), 0);
        drop(ctx);
        assert_eq!(least_load(&second, "10.0.0.1:5432"), 0, "drop cannot double-release");
    }

    #[tokio::test]
    async fn static_upstream_without_selection_does_not_release_another_slot() {
        let cluster = cluster_with_strategy(
            "db",
            &["10.0.0.1:5432"],
            LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        );
        let lb = TcpLoadBalancerFilter::new(&[cluster]);
        let mut selected = make_ctx("db");
        lb.on_connect(&mut selected).await.unwrap();
        let address = selected.upstream_addr.as_deref().unwrap().to_owned();
        let mut static_only = make_ctx("db");
        static_only.upstream_addr = Some(Cow::Owned(address.clone()));
        lb.on_disconnect(&mut static_only).await.unwrap();
        assert_eq!(least_load(&lb, &address), 1, "static upstream does not own an LB slot");
        lb.on_disconnect(&mut selected).await.unwrap();
        assert_eq!(
            least_load(&lb, &address),
            0,
            "selected connection releases its own slot"
        );
    }

    #[tokio::test]
    async fn cancelled_connect_drops_exact_selection_claim() {
        let cluster = cluster_with_strategy(
            "db",
            &["10.0.0.1:5432"],
            LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        );
        let lb = TcpLoadBalancerFilter::new(&[cluster]);
        let mut ctx = make_ctx("db");
        let cancelled = tokio::time::timeout(std::time::Duration::from_millis(20), async {
            lb.on_connect(&mut ctx).await.unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        assert!(cancelled.is_err(), "connect future must be cancelled");
        assert_eq!(least_load(&lb, "10.0.0.1:5432"), 1, "caller still owns selected slot");
        drop(ctx);
        assert_eq!(least_load(&lb, "10.0.0.1:5432"), 0, "context drop releases exact claim");
    }

    #[tokio::test]
    async fn consistent_hash_stable_for_same_client() {
        let cluster = cluster_with_strategy(
            "cache",
            &["10.0.0.1:6379", "10.0.0.2:6379", "10.0.0.3:6379"],
            LoadBalancerStrategy::Parameterised(ParameterisedStrategy::ConsistentHash(ConsistentHashOpts {
                header: None,
            })),
        );
        let lb = TcpLoadBalancerFilter::new(&[cluster]);

        let mut first_addr = String::new();
        for i in 0..10 {
            let mut ctx = make_ctx("cache");
            lb.on_connect(&mut ctx).await.unwrap();
            let addr = ctx.upstream_addr.unwrap().into_owned();
            if i == 0 {
                first_addr = addr.clone();
            }
            assert_eq!(
                addr, first_addr,
                "same client IP should always route to same endpoint (call {i})"
            );
        }
    }

    #[tokio::test]
    async fn health_aware_skips_unhealthy() {
        let cluster = test_cluster("db", &["10.0.0.1:5432", "10.0.0.2:5432", "10.0.0.3:5432"]);
        let lb = TcpLoadBalancerFilter::new(&[cluster]);

        let state: ClusterHealthState = Arc::new(ClusterHealthEntry::new(
            vec![EndpointHealth::new(), EndpointHealth::new(), EndpointHealth::new()],
            vec![
                Arc::from("10.0.0.1:5432"),
                Arc::from("10.0.0.2:5432"),
                Arc::from("10.0.0.3:5432"),
            ],
            None,
            None,
        ));
        state.endpoints()[0].mark_unhealthy();

        let registry: HealthRegistry = Arc::new([(Arc::from("db"), state)].into_iter().collect());

        let mut ctx = make_ctx_with_health("db", &registry);
        lb.on_connect(&mut ctx).await.unwrap();
        assert_ne!(
            ctx.upstream_addr.as_deref().unwrap(),
            "10.0.0.1:5432",
            "unhealthy endpoint should be skipped"
        );
    }

    #[tokio::test]
    async fn failover_keeps_open_connections_on_the_backup_after_recovery() {
        let mut lb = TcpLoadBalancerFilter::new(&[
            test_cluster("db", &["10.0.0.1:5432"]),
            test_cluster("spare", &["10.0.0.2:5432"]),
        ]);
        // Exercise the runtime table independently of the optional YAML key.
        drop(lb.fallbacks.insert(Arc::from("db"), Arc::from("spare")));
        let state = Arc::new(ClusterHealthEntry::new(
            vec![EndpointHealth::new()],
            vec![Arc::from("10.0.0.1:5432")],
            None,
            None,
        ));
        let registry: HealthRegistry = Arc::new(HashMap::from([(Arc::from("db"), Arc::clone(&state))]));
        state.endpoints()[0].mark_unhealthy();
        let mut existing = make_ctx_with_health("db", &registry);
        lb.on_connect(&mut existing).await.unwrap();
        assert_eq!(existing.upstream_addr.as_deref(), Some("10.0.0.2:5432"));

        let second = TcpLoadBalancerFilter::new(&[test_cluster("db", &["10.0.0.1:5432"])]);
        second.on_connect(&mut existing).await.unwrap();
        second.on_disconnect(&mut existing).await.unwrap();
        assert!(existing.lb_selection.is_some());
        assert_eq!(existing.upstream_addr.as_deref(), Some("10.0.0.2:5432"));

        state.endpoints()[0].mark_healthy();
        let mut fresh = make_ctx_with_health("db", &registry);
        lb.on_connect(&mut fresh).await.unwrap();
        assert_eq!(fresh.upstream_addr.as_deref(), Some("10.0.0.1:5432"));
        assert!(fresh.fallback_from.is_none());
        assert_eq!(existing.fallback_from.as_deref(), Some("db"));
        assert_eq!(existing.cluster.as_deref(), Some("spare"));
        lb.on_disconnect(&mut existing).await.unwrap();
        assert!(existing.lb_selection.is_none());
        assert!(fresh.lb_selection.is_some());
    }

    #[tokio::test]
    async fn panic_mode_still_routes_when_all_unhealthy() {
        crate::test_utils::install_metrics_recorder();

        let cluster = test_cluster("db", &["10.0.0.1:5432", "10.0.0.2:5432"]);
        let lb = TcpLoadBalancerFilter::new(&[cluster]);

        let state: ClusterHealthState = Arc::new(ClusterHealthEntry::new(
            vec![EndpointHealth::new(), EndpointHealth::new()],
            vec![Arc::from("10.0.0.1:5432"), Arc::from("10.0.0.2:5432")],
            None,
            None,
        ));
        state.endpoints()[0].mark_unhealthy();
        state.endpoints()[1].mark_unhealthy();

        let registry: HealthRegistry = Arc::new([(Arc::from("db"), state)].into_iter().collect());
        let mut ctx = make_ctx_with_health("db", &registry);
        lb.on_connect(&mut ctx).await.unwrap();
        assert!(
            ctx.upstream_addr.is_some(),
            "panic mode should still select an endpoint when all are unhealthy"
        );

        let rendered = crate::test_utils::render_metrics();
        assert!(
            rendered.contains("praxis_lb_panic_mode_total{cluster=\"db\"}"),
            "TCP panic-mode path must increment praxis_lb_panic_mode_total:\n{rendered}"
        );
    }

    #[tokio::test]
    async fn weighted_endpoints_proportional() {
        let cluster = Cluster::with_defaults(
            "weighted",
            vec![
                Endpoint::Simple("10.0.0.1:80".into()),
                Endpoint::Weighted {
                    address: "10.0.0.2:80".into(),
                    weight: 3,
                    metadata: HashMap::default(),
                    zone: None,
                    priority: 0,
                },
            ],
        );
        let lb = TcpLoadBalancerFilter::new(&[cluster]);

        let mut counts = HashMap::new();
        for _ in 0..4 {
            let mut ctx = make_ctx("weighted");
            lb.on_connect(&mut ctx).await.unwrap();
            *counts.entry(ctx.upstream_addr.unwrap().into_owned()).or_insert(0_u32) += 1;
        }
        assert_eq!(
            *counts.get("10.0.0.1:80").unwrap_or(&0),
            1,
            "weight-1 endpoint should be selected once per cycle"
        );
        assert_eq!(
            *counts.get("10.0.0.2:80").unwrap_or(&0),
            3,
            "weight-3 endpoint should be selected three times per cycle"
        );
    }

    #[tokio::test]
    async fn consistent_hash_stable_across_ephemeral_ports() {
        let cluster = cluster_with_strategy(
            "cache",
            &["10.0.0.1:6379", "10.0.0.2:6379", "10.0.0.3:6379"],
            LoadBalancerStrategy::Parameterised(ParameterisedStrategy::ConsistentHash(ConsistentHashOpts {
                header: None,
            })),
        );
        let lb = TcpLoadBalancerFilter::new(&[cluster]);

        let mut first_addr = String::new();
        let ports = [54321, 54322, 60000, 12345, 9999];
        for (i, port) in ports.iter().enumerate() {
            let mut ctx = TcpFilterContext {
                remote_addr: &format!("192.168.1.10:{port}"),
                local_addr: "0.0.0.0:6379",
                sni: None,
                upstream_addr: None,
                lb_selection: None,
                cluster: Some(Arc::from("cache")),
                fallback_from: None,
                health_registry: None,
                kv_stores: None,
                connect_time: Instant::now(),
                bytes_in: 0,
                bytes_out: 0,
            };
            lb.on_connect(&mut ctx).await.unwrap();
            let addr = ctx.upstream_addr.unwrap().into_owned();
            if i == 0 {
                first_addr = addr.clone();
            }
            assert_eq!(
                addr, first_addr,
                "same client IP with port {port} should route to same endpoint"
            );
        }
    }

    #[tokio::test]
    async fn errors_when_no_cluster_set() {
        let lb = TcpLoadBalancerFilter::new(&[test_cluster("db", &["10.0.0.1:5432"])]);
        let mut ctx = TcpFilterContext {
            remote_addr: "127.0.0.1:12345",
            local_addr: "0.0.0.0:5432",
            sni: None,
            upstream_addr: None,
            lb_selection: None,
            cluster: None,
            fallback_from: None,
            health_registry: None,
            kv_stores: None,
            connect_time: Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
        };
        let err = lb.on_connect(&mut ctx).await.unwrap_err();
        assert!(
            err.to_string().contains("no cluster set"),
            "error should mention no cluster set: {err}"
        );
    }

    #[tokio::test]
    async fn errors_for_unknown_cluster() {
        let lb = TcpLoadBalancerFilter::new(&[test_cluster("db", &["10.0.0.1:5432"])]);
        let mut ctx = make_ctx("nonexistent");
        let err = lb.on_connect(&mut ctx).await.unwrap_err();
        assert!(
            err.to_string().contains("unknown cluster"),
            "error should mention unknown cluster: {err}"
        );
    }

    #[test]
    fn from_config_parses_yaml() {
        let yaml = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
clusters:
  - name: "db_pool"
    endpoints: ["10.0.0.1:5432"]
"#,
        )
        .unwrap();
        let filter = TcpLoadBalancerFilter::from_config(&yaml).unwrap();
        assert_eq!(filter.name(), "tcp_load_balancer", "filter name should match");
    }

    #[test]
    fn from_config_rejects_trusted_private_endpoints() {
        let yaml = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
clusters:
  - name: "db_pool"
    endpoints: ["db.ns.svc:5432"]
    trusted_private_endpoints: ["db.ns.svc"]
"#,
        )
        .unwrap();
        let Err(err) = TcpLoadBalancerFilter::from_config(&yaml) else {
            panic!("a TCP cluster must not accept trusted_private_endpoints");
        };
        assert!(
            err.to_string().contains("HTTP upstreams only"),
            "error should say the field is HTTP-only: {err}"
        );
    }

    #[test]
    fn from_config_rejects_cluster_max_connections() {
        let yaml = serde_yaml::from_str::<serde_yaml::Value>(
            r#"
clusters:
  - name: "db_pool"
    endpoints: ["10.0.0.1:5432"]
    max_connections: 10
"#,
        )
        .unwrap();
        let Err(err) = TcpLoadBalancerFilter::from_config(&yaml) else {
            panic!("a TCP cluster must not silently ignore max_connections");
        };
        assert!(
            err.to_string().contains("HTTP upstreams only"),
            "error should say the field is HTTP-only: {err}"
        );
        assert!(
            err.to_string().contains("listener's max_connections"),
            "error should point at the listener cap as the TCP alternative: {err}"
        );
    }

    #[test]
    fn from_config_empty_clusters_rejected() {
        let yaml = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
        let Err(err) = TcpLoadBalancerFilter::from_config(&yaml) else {
            panic!("empty clusters must be rejected");
        };
        assert!(
            err.to_string().contains("empty"),
            "an empty cluster table can serve nothing and must be rejected, got: {err}"
        );
    }

    #[tokio::test]
    async fn disconnect_without_cluster_is_noop() {
        let lb = TcpLoadBalancerFilter::new(&[test_cluster("db", &["10.0.0.1:5432"])]);
        let mut ctx = TcpFilterContext {
            remote_addr: "127.0.0.1:12345",
            local_addr: "0.0.0.0:5432",
            sni: None,
            upstream_addr: Some(Cow::Borrowed("10.0.0.1:5432")),
            lb_selection: None,
            cluster: None,
            fallback_from: None,
            health_registry: None,
            kv_stores: None,
            connect_time: Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
        };
        lb.on_disconnect(&mut ctx).await.unwrap();
    }

    #[tokio::test]
    async fn on_connect_errors_when_cluster_has_no_endpoints() {
        let lb = TcpLoadBalancerFilter::new(&[test_cluster("empty", &[])]);
        let mut ctx = make_ctx("empty");
        let err = lb.on_connect(&mut ctx).await.unwrap_err();
        assert!(
            err.to_string().contains("no available endpoints"),
            "error should mention no available endpoints: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Build a [`Cluster`] with default strategy for testing.
    fn test_cluster(name: &str, endpoints: &[&str]) -> Cluster {
        Cluster::with_defaults(name, endpoints.iter().map(|s| (*s).into()).collect())
    }

    /// Build a [`Cluster`] with a specific load balancer strategy.
    fn cluster_with_strategy(name: &str, endpoints: &[&str], strategy: LoadBalancerStrategy) -> Cluster {
        Cluster {
            load_balancer_strategy: strategy,
            ..Cluster::with_defaults(name, endpoints.iter().map(|s| (*s).into()).collect())
        }
    }

    /// Build a [`TcpFilterContext`] with a cluster set.
    fn make_ctx(cluster: &str) -> TcpFilterContext<'static> {
        TcpFilterContext {
            remote_addr: "192.168.1.10:54321",
            local_addr: "0.0.0.0:5432",
            sni: None,
            upstream_addr: None,
            lb_selection: None,
            cluster: Some(Arc::from(cluster)),
            fallback_from: None,
            health_registry: None,
            kv_stores: None,
            connect_time: Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
        }
    }

    /// Build a [`TcpFilterContext`] with a cluster and health registry.
    fn make_ctx_with_health<'a>(cluster: &str, registry: &'a HealthRegistry) -> TcpFilterContext<'a> {
        TcpFilterContext {
            remote_addr: "192.168.1.10:54321",
            local_addr: "0.0.0.0:5432",
            sni: None,
            upstream_addr: None,
            lb_selection: None,
            cluster: Some(Arc::from(cluster)),
            fallback_from: None,
            health_registry: Some(registry),
            kv_stores: None,
            connect_time: Instant::now(),
            bytes_in: 0,
            bytes_out: 0,
        }
    }

    /// Read the least-connections count for an exact endpoint in tests.
    fn least_load(filter: &TcpLoadBalancerFilter, address: &str) -> usize {
        let strategy = filter.clusters.get("db").expect("db strategy");
        let Strategy::LeastConnections(strategy) = strategy.as_ref() else {
            panic!("test requires least-connections strategy");
        };
        strategy.load_for(address)
    }

    #[cfg(feature = "fallback-cluster")]
    mod failover_tests {
        use super::*;
        use crate::test_utils::{cluster_with_fallback, metric_value, multi_health_registry};

        /// In-flight count the least-connections strategy tracks for
        /// `endpoint` in `cluster`, or `None` for another strategy.
        fn least_connections_load(lb: &TcpLoadBalancerFilter, cluster: &str, endpoint: &str) -> Option<usize> {
            match lb.clusters.get(cluster)?.as_ref() {
                Strategy::LeastConnections(lc) => Some(lc.load_for(endpoint)),
                _ => None,
            }
        }

        #[tokio::test]
        async fn all_unhealthy_primary_fails_over_to_healthy_fallback() {
            let lb = TcpLoadBalancerFilter::new(&[
                cluster_with_fallback("primary", &["10.0.0.1:5432"], "backup"),
                test_cluster("backup", &["10.0.0.2:5432"]),
            ]);
            let registry = multi_health_registry(&[
                ("primary", &["10.0.0.1:5432"], &[0]),
                ("backup", &["10.0.0.2:5432"], &[]),
            ]);
            let mut ctx = make_ctx_with_health("primary", &registry);

            lb.on_connect(&mut ctx).await.unwrap();

            assert_eq!(
                ctx.cluster.as_deref(),
                Some("backup"),
                "ctx.cluster should become the effective (fallback) cluster"
            );
            assert_eq!(ctx.fallback_from.as_deref(), Some("primary"));
            assert_eq!(ctx.upstream_addr.as_deref(), Some("10.0.0.2:5432"));
        }

        #[tokio::test]
        async fn healthy_primary_stays_routed() {
            let lb = TcpLoadBalancerFilter::new(&[
                cluster_with_fallback("primary", &["10.0.0.1:5432"], "backup"),
                test_cluster("backup", &["10.0.0.2:5432"]),
            ]);
            let registry = multi_health_registry(&[("primary", &["10.0.0.1:5432"], &[])]);
            let mut ctx = make_ctx_with_health("primary", &registry);

            lb.on_connect(&mut ctx).await.unwrap();

            assert_eq!(ctx.cluster.as_deref(), Some("primary"));
            assert_eq!(ctx.fallback_from, None);
            assert_eq!(ctx.upstream_addr.as_deref(), Some("10.0.0.1:5432"));
        }

        #[tokio::test]
        async fn all_down_fallback_serves_in_panic_mode() {
            crate::test_utils::install_metrics_recorder();

            let lb = TcpLoadBalancerFilter::new(&[
                cluster_with_fallback("tcp_a", &["10.0.1.1:5432"], "tcp_b"),
                test_cluster("tcp_b", &["10.0.1.2:5432"]),
            ]);
            let registry =
                multi_health_registry(&[("tcp_a", &["10.0.1.1:5432"], &[0]), ("tcp_b", &["10.0.1.2:5432"], &[0])]);
            let mut ctx = make_ctx_with_health("tcp_a", &registry);

            lb.on_connect(&mut ctx).await.unwrap();

            assert_eq!(
                ctx.cluster.as_deref(),
                Some("tcp_b"),
                "panic mode selects from the fallback cluster"
            );
            assert!(ctx.upstream_addr.is_some());
            assert_eq!(
                metric_value(r#"praxis_lb_fallback_total{cluster="tcp_a",fallback="tcp_b"}"#).as_deref(),
                Some("1"),
                "the failover is counted once"
            );
            assert_eq!(
                metric_value(r#"praxis_lb_panic_mode_total{cluster="tcp_b"}"#).as_deref(),
                Some("1"),
                "panic-mode attribution should name the effective cluster"
            );
            assert_eq!(
                metric_value(r#"praxis_lb_panic_mode_total{cluster="tcp_a"}"#),
                None,
                "the routed cluster is not attributed with panic mode"
            );
        }

        /// Points the connection at another cluster or address, as
        /// `sni_router` or a custom filter can.
        struct MoveConnection(serde_yaml::Value);

        #[async_trait::async_trait]
        impl TcpFilter for MoveConnection {
            fn name(&self) -> &'static str {
                "move_connection"
            }

            async fn on_connect(&self, ctx: &mut TcpFilterContext<'_>) -> Result<FilterAction, FilterError> {
                if let Some(cluster) = self.0.get("cluster").and_then(|value| value.as_str()) {
                    ctx.cluster = Some(Arc::from(cluster));
                }
                if let Some(address) = self.0.get("address").and_then(|value| value.as_str()) {
                    ctx.upstream_addr = Some(Cow::Owned(address.to_owned()));
                }
                Ok(FilterAction::Continue)
            }
        }

        /// Fail over from `primary`, apply `moves`, then pass a second
        /// balancer that declares `backup` with another endpoint.
        async fn connect_with_move(moves: &str) -> (FilterAction, Option<String>, Option<String>) {
            let mut factories = crate::FilterRegistry::with_builtins();
            factories
                .register(
                    "move_connection",
                    crate::FilterFactory::Tcp(Arc::new(|config| Ok(Box::new(MoveConnection(config.clone()))))),
                )
                .unwrap();
            let mut entries: Vec<praxis_core::config::FilterEntry> = serde_yaml::from_str(&format!(
                r#"
- filter: tcp_load_balancer
  clusters:
    - {{ name: primary, endpoints: ["10.0.0.1:5432"], fallback_cluster: backup }}
    - {{ name: backup, endpoints: ["10.0.0.2:5432"] }}
- {{ filter: move_connection, {moves} }}
- filter: tcp_load_balancer
  clusters:
    - {{ name: backup, endpoints: ["10.9.9.9:5432"] }}
"#
            ))
            .unwrap();
            let pipeline = crate::FilterPipeline::build(&mut entries, &factories).unwrap();
            let registry = multi_health_registry(&[
                ("primary", &["10.0.0.1:5432"], &[0]),
                ("backup", &["10.0.0.2:5432"], &[]),
            ]);
            let mut ctx = make_ctx_with_health("primary", &registry);
            let action = pipeline.execute_tcp_connect(&mut ctx).await.unwrap();
            let cluster = ctx.cluster.as_deref().map(str::to_owned);
            (action, cluster, ctx.upstream_addr.map(Cow::into_owned))
        }

        #[tokio::test]
        async fn no_filter_can_move_a_failed_over_connection() {
            for (moves, served) in [
                ("cluster: primary", true),
                ("cluster: backup", true),
                ("cluster: other", false),
                ("address: '10.9.9.9:5432'", false),
            ] {
                let (action, cluster, upstream) = connect_with_move(moves).await;
                if served {
                    assert!(matches!(action, FilterAction::Continue), "{moves}: {action:?}");
                    assert_eq!(cluster.as_deref(), Some("backup"), "{moves}");
                    assert_eq!(
                        upstream.as_deref(),
                        Some("10.0.0.2:5432"),
                        "{moves}: the health-checked backup"
                    );
                } else {
                    assert!(
                        matches!(&action, FilterAction::Reject(rejection) if rejection.status == 503),
                        "{moves}: {action:?}"
                    );
                }
            }
        }

        #[tokio::test]
        async fn a_later_balancer_keeps_the_backup_endpoint() {
            let first = TcpLoadBalancerFilter::new(&[
                cluster_with_fallback("primary", &["10.0.0.1:5432"], "backup"),
                test_cluster("backup", &["10.0.0.2:5432"]),
            ]);
            let same_name = test_cluster("backup", &["10.9.9.9:5432"]);
            for clusters in [
                vec![test_cluster("primary", &["10.0.0.1:5432"]), same_name.clone()],
                vec![same_name],
            ] {
                let later = TcpLoadBalancerFilter::new(&clusters);
                let registry = multi_health_registry(&[
                    ("primary", &["10.0.0.1:5432"], &[0]),
                    ("backup", &["10.0.0.2:5432"], &[]),
                ]);
                let mut ctx = make_ctx_with_health("primary", &registry);
                first.on_connect(&mut ctx).await.unwrap();
                later.on_connect(&mut ctx).await.unwrap();
                assert_eq!(
                    ctx.upstream_addr.as_deref(),
                    Some("10.0.0.2:5432"),
                    "the connection stays on the health-checked backup"
                );
            }
        }

        #[tokio::test]
        async fn completed_failover_is_not_chained() {
            let lb = TcpLoadBalancerFilter::new(&[
                cluster_with_fallback("primary", &["10.0.0.1:5432"], "backup"),
                cluster_with_fallback("backup", &["10.0.0.2:5432"], "tertiary"),
                test_cluster("tertiary", &["10.0.0.3:5432"]),
            ]);
            let registry = multi_health_registry(&[
                ("primary", &["10.0.0.1:5432"], &[0]),
                ("backup", &["10.0.0.2:5432"], &[0]),
                ("tertiary", &["10.0.0.3:5432"], &[]),
            ]);
            let mut ctx = make_ctx_with_health("backup", &registry);
            ctx.fallback_from = Some(Arc::from("primary"));

            lb.on_connect(&mut ctx).await.unwrap();

            assert_eq!(ctx.cluster.as_deref(), Some("backup"));
            assert_eq!(ctx.fallback_from.as_deref(), Some("primary"), "source cluster is kept");
            assert_eq!(
                ctx.upstream_addr.as_deref(),
                Some("10.0.0.2:5432"),
                "panic mode on backup"
            );
        }

        #[tokio::test]
        async fn no_fallback_cluster_configured_behaves_like_before() {
            let lb = TcpLoadBalancerFilter::new(&[test_cluster("solo_tcp", &["10.0.2.1:5432"])]);
            let registry = multi_health_registry(&[("solo_tcp", &["10.0.2.1:5432"], &[0])]);
            let mut ctx = make_ctx_with_health("solo_tcp", &registry);

            lb.on_connect(&mut ctx).await.unwrap();

            assert_eq!(ctx.cluster.as_deref(), Some("solo_tcp"));
        }

        #[tokio::test]
        async fn disconnect_releases_the_endpoint_on_the_fallback_cluster() {
            let lb = TcpLoadBalancerFilter::new(&[
                cluster_with_fallback("primary", &["10.0.0.1:5432"], "backup"),
                cluster_with_strategy(
                    "backup",
                    &["10.0.0.2:5432"],
                    LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
                ),
            ]);
            let registry = multi_health_registry(&[("primary", &["10.0.0.1:5432"], &[0])]);
            let mut ctx = make_ctx_with_health("primary", &registry);

            lb.on_connect(&mut ctx).await.unwrap();
            assert_eq!(
                least_connections_load(&lb, "backup", "10.0.0.2:5432"),
                Some(1),
                "the fallback endpoint is counted in flight"
            );

            lb.on_disconnect(&mut ctx).await.unwrap();
            assert_eq!(
                least_connections_load(&lb, "backup", "10.0.0.2:5432"),
                Some(0),
                "on_disconnect releases the endpoint on the fallback cluster"
            );
        }
    }
}
