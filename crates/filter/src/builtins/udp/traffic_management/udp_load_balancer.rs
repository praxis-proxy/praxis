// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Select an eligible backend using the listener's named cluster.

use std::{collections::HashMap, sync::Arc};

use praxis_core::config::Cluster as ResolvedCluster;

use crate::{
    FilterError, UdpFilter, UdpFilterContext,
    load_balancing::{
        endpoint::build_weighted_endpoints,
        strategy::{Strategy, build_strategy},
    },
};

/// Select a weighted endpoint using round robin or consistent hashing of the
/// canonical client IP. When every endpoint is unhealthy, all are eligible.
/// The listener's `udp.routing_mode` determines when selection runs.
///
/// # YAML configuration
///
/// ```yaml
/// filter: udp_load_balancer
/// clusters: [{name: resolvers}]
/// ```
pub struct UdpLoadBalancerFilter {
    /// Independent strategy state per cluster and pipeline generation.
    clusters: HashMap<Arc<str>, Strategy>,
}

impl UdpLoadBalancerFilter {
    /// Build a selector from resolved cluster definitions.
    ///
    /// # Errors
    ///
    /// Rejects empty clusters, duplicate names and unsupported selection strategies.
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn UdpFilter>, FilterError> {
        let cfg: UdpLoadBalancerConfig = crate::parse_filter_config("udp_load_balancer", config)?;

        if cfg.clusters.is_empty() {
            return Err("udp_load_balancer requires at least one cluster".into());
        }

        ResolvedCluster::validate_count(cfg.clusters.len())?;
        let mut clusters = HashMap::new();
        for cluster in &cfg.clusters {
            cluster
                .validate_udp_options()
                .map_err(|reason| format!("udp_load_balancer: cluster '{}': {reason}", cluster.name))?;

            cluster.validate_load_balancer_inputs()?;
            let endpoints = build_weighted_endpoints(cluster);
            let strategy = build_strategy(&cluster.load_balancer_strategy, endpoints);
            if clusters.insert(Arc::clone(&cluster.name), strategy).is_some() {
                return Err(format!("udp_load_balancer: duplicate cluster '{}'", cluster.name).into());
            }
        }

        Ok(Box::new(Self { clusters }))
    }

    /// Look up the strategy shared by startup validation and per-datagram selection.
    fn strategy(&self, cluster: Option<&str>) -> Result<(&str, &Strategy), FilterError> {
        let name = cluster.ok_or("udp_load_balancer requires a listener cluster")?;
        self.clusters
            .get_key_value(name)
            .map(|(name, strategy)| (name.as_ref(), strategy))
            .ok_or_else(|| format!("unknown UDP cluster '{name}'").into())
    }
}

impl UdpFilter for UdpLoadBalancerFilter {
    fn name(&self) -> &'static str {
        "udp_load_balancer"
    }

    fn on_select(&self, ctx: &mut UdpFilterContext<'_>) -> Result<(), FilterError> {
        let (cluster, strategy) = self.strategy(ctx.cluster)?;
        let health = ctx.health.and_then(|registry| registry.get(cluster));
        let key = matches!(strategy, Strategy::ConsistentHash(_)).then(|| ctx.remote.ip().to_canonical().to_string());
        let endpoint = strategy
            .select(key.as_deref(), health, &[])
            .ok_or("UDP cluster has no eligible endpoints")?;

        ctx.upstream = Some(endpoint);
        Ok(())
    }

    fn selects_cluster(&self, cluster: Option<&str>) -> Result<bool, FilterError> {
        self.strategy(cluster).map(|_| true)
    }
}

/// Resolved clusters for this selector.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct UdpLoadBalancerConfig {
    /// Top-level cluster references, each written as `{name: resolvers}`. Define endpoints, strategy and health probes
    /// on the named top-level cluster.
    clusters: Vec<ResolvedCluster>,
}
