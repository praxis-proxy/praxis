// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! UDP pipeline selection and lifecycle tests.

use std::sync::atomic::{AtomicU64, Ordering};

use praxis_core::{
    config::{FilterEntry, ProtocolKind},
    health::{ClusterHealthEntry, EndpointHealth, HealthRegistry},
};

use super::*;
use crate::FilterRegistry;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn udp_factory_applies_unicast_policy_to_bracketed_ipv4() -> Result<(), FilterError> {
    let config =
        |endpoint: &str| serde_yaml::from_str(&format!("clusters: [{{name: pool, endpoints: ['{endpoint}']}}]"));
    for endpoint in [
        "[224.0.0.1]:53",
        "[255.255.255.255]:53",
        "[0.0.0.0]:53",
        "[ff02::1%1]:53",
    ] {
        let Err(error) = crate::builtins::UdpLoadBalancerFilter::from_config(&config(endpoint)?) else {
            return Err(format!("non-unicast endpoint {endpoint} passed the UDP factory").into());
        };
        assert!(error.to_string().contains("unicast"), "{endpoint}: {error}");
    }

    for endpoint in ["[8.8.8.8]:53", "[fe80::1%1]:53"] {
        drop(crate::builtins::UdpLoadBalancerFilter::from_config(&config(endpoint)?)?);
    }

    Ok(())
}

#[test]
fn udp_factory_bounds_cluster_count_before_constructing_pools() -> Result<(), FilterError> {
    let mut config: serde_yaml::Value = serde_yaml::from_str("clusters: []")?;
    let pool = serde_yaml::from_str("{name: pool, endpoints: ['8.8.8.8:53']}")?;
    let clusters = config
        .get_mut("clusters")
        .and_then(serde_yaml::Value::as_sequence_mut)
        .ok_or("missing pools")?;
    clusters.resize(10_001, pool);

    let Err(error) = crate::builtins::UdpLoadBalancerFilter::from_config(&config) else {
        return Err("accepted an oversized pool list".into());
    };
    assert!(error.to_string().contains("too many clusters"), "{error}");
    Ok(())
}

#[test]
fn udp_factory_rejects_a_consistent_hash_ring_over_the_cluster_limit() -> Result<(), FilterError> {
    use std::fmt::Write as _;

    let mut yaml =
        "clusters:\n  - name: pool\n    load_balancer_strategy: {consistent_hash: {}}\n    endpoints:\n".to_owned();
    for port in 1..=1_049 {
        writeln!(yaml, "      - {{address: '127.0.0.1:{port}', weight: 1000}}")?;
    }
    let config = serde_yaml::from_str(&yaml)?;

    let Err(error) = crate::builtins::UdpLoadBalancerFilter::from_config(&config) else {
        return Err("accepted a consistent hash ring above the cluster limit".into());
    };

    assert!(error.to_string().contains("consistent_hash ring would have"), "{error}");
    Ok(())
}

#[test]
fn udp_factory_validates_resolved_endpoints_before_building_a_strategy() -> Result<(), FilterError> {
    for (endpoints, expected) in [
        ("[]", "has no endpoints"),
        ("['127.0.0.1:53', '127.0.0.1:53']", "listed more than once"),
        ("[{address: '127.0.0.1:53', weight: 0}]", "has weight 0"),
        ("[{address: '127.0.0.1:53', weight: 1001}]", "max 1000"),
    ] {
        let yaml = format!(
            "clusters:
  - name: pool
    endpoints: {endpoints}
    load_balancer_strategy: {{consistent_hash: {{}}}}"
        );
        let config = serde_yaml::from_str(&yaml)?;
        let Err(error) = crate::builtins::UdpLoadBalancerFilter::from_config(&config) else {
            return Err(format!("invalid resolved endpoints were accepted: {endpoints}").into());
        };

        assert!(error.to_string().contains(expected), "{endpoints}: {error}");
    }
    Ok(())
}

#[test]
fn udp_health_is_live_and_all_unhealthy_falls_back() -> Result<(), FilterError> {
    let first = EndpointHealth::new();
    first.mark_unhealthy();
    let state = Arc::new(ClusterHealthEntry::new(
        vec![first, EndpointHealth::new()],
        vec![Arc::from("127.0.0.1:53"), Arc::from("127.0.0.2:53")],
        None,
        None,
    ));
    let health: HealthRegistry = Arc::new([(Arc::from("pool"), Arc::clone(&state))].into_iter().collect());
    for strategy in ["round_robin", "{consistent_hash: {}}"] {
        let mut pipeline = pool(strategy)?;
        pipeline.set_health_registry(Arc::clone(&health));
        let second = state.endpoints().last().ok_or("empty fixture")?;
        second.mark_healthy();
        for _ in 0..4 {
            assert_eq!(select(&pipeline, "10.0.0.1:555")?.as_ref(), "127.0.0.2:53");
        }
        second.mark_unhealthy();
        let fallback = select(&pipeline, "10.0.0.1:555")?;
        assert!(matches!(fallback.as_ref(), "127.0.0.1:53" | "127.0.0.2:53"));
    }
    Ok(())
}

#[test]
fn udp_round_robin_and_mapped_source_affinity() -> Result<(), FilterError> {
    let round_robin = pool("round_robin")?;
    assert_ne!(
        select(&round_robin, "10.0.0.1:111")?,
        select(&round_robin, "10.0.0.1:111")?
    );
    let hash = pool("{consistent_hash: {}}")?;
    for last in 1..16 {
        assert_eq!(
            select(&hash, &format!("10.0.0.{last}:111"))?,
            select(&hash, &format!("[::ffff:10.0.0.{last}]:222"))?
        );
    }
    Ok(())
}

#[test]
fn udp_protocol_compatibility_and_invalid_strategies() -> Result<(), FilterError> {
    let pipeline = pool("round_robin")?;
    assert!(pipeline.filters_unsupported_by(ProtocolKind::Udp).is_empty());
    for protocol in [ProtocolKind::Tcp, ProtocolKind::Http] {
        assert_eq!(
            pipeline.filters_unsupported_by(protocol),
            ["udp_load_balancer", "udp_access_log"]
        );
    }
    let incompatible = build("- filter: request_id\n- filter: tcp_access_log")?;
    assert_eq!(
        incompatible.filters_unsupported_by(ProtocolKind::Udp),
        ["request_id", "tcp_access_log"]
    );
    for strategy in ["least_connections", "{consistent_hash: {header: Host}}"] {
        let Err(error) = pool(strategy) else {
            return Err(format!("accepted unsupported UDP strategy {strategy}").into());
        };

        assert!(
            error.to_string().contains("requires round_robin"),
            "{strategy}: {error}"
        );
    }

    let Err(error) = build("- filter: udp_access_log\n  failure_mode: open") else {
        return Err("accepted failure_mode on a UDP access logger".into());
    };

    assert!(error.to_string().contains("failure_mode"), "{error}");
    Ok(())
}

#[test]
fn udp_custom_selector_can_advertise_and_serve_a_pool() -> Result<(), FilterError> {
    let mut registry = FilterRegistry::with_builtins();
    registry.register(
        "custom",
        crate::FilterFactory::Udp(Arc::new(|_| Ok(Box::new(CustomSelector)))),
    )?;
    let mut entries: Vec<FilterEntry> = serde_yaml::from_str("- filter: custom")?;
    let pipeline = FilterPipeline::build(&mut entries, &registry)?;
    let mut listener = praxis_core::config::Listener::new("dns", "127.0.0.1:53");
    listener.protocol = ProtocolKind::Udp;
    listener.cluster = Some("pool".to_owned());
    pipeline.validate_udp_target(&listener)?;
    let sockets = ("127.0.0.1:1543".parse()?, "127.0.0.1:53".parse()?);
    let selected = pipeline.select_udp(sockets, Some("pool"), UdpRoutingMode::PerSession, None)?;
    assert_eq!(selected.as_ref(), "8.8.8.8:53");
    Ok(())
}

#[test]
fn udp_static_target_and_close_hooks_use_the_creating_pipeline() -> Result<(), FilterError> {
    let packets = Arc::new(AtomicU64::new(0));
    let original = observer_pipeline(Arc::clone(&packets))?;
    let next = build("- filter: udp_access_log")?;
    let remote = "127.0.0.1:10000".parse()?;
    let local = "127.0.0.1:5353".parse()?;
    let endpoint = original.select_udp(
        (remote, local),
        None,
        UdpRoutingMode::PerSession,
        Some("127.0.0.2:53".into()),
    )?;
    let event = UdpCloseEvent {
        listener: "dns",
        cluster: None,
        remote,
        local,
        upstream: endpoint.parse()?,
        duration: std::time::Duration::from_secs(1),
        packets_up: 3,
        packets_down: 0,
        bytes_up: 0,
        bytes_down: 0,
        reason: "idle",
    };
    next.close_udp(&event);
    assert_eq!(packets.load(Ordering::Relaxed), 0);
    original.close_udp(&event);
    assert_eq!(packets.load(Ordering::Relaxed), 3);
    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Store the final upstream packet count in this generation's observer.
struct Observer(Arc<AtomicU64>);

impl crate::UdpFilter for Observer {
    fn name(&self) -> &'static str {
        "observer"
    }

    fn on_close(&self, event: &UdpCloseEvent<'_>) {
        self.0.fetch_add(event.packets_up, Ordering::Relaxed);
    }
}

/// An embedded selector with its own cluster registry.
struct CustomSelector;

impl crate::UdpFilter for CustomSelector {
    fn name(&self) -> &'static str {
        "custom"
    }

    fn on_select(&self, ctx: &mut UdpFilterContext<'_>) -> Result<(), FilterError> {
        ctx.upstream = Some(Arc::from("8.8.8.8:53"));
        Ok(())
    }

    fn selects_cluster(&self, cluster: Option<&str>) -> Result<bool, FilterError> {
        Ok(cluster == Some("pool"))
    }
}

/// Build the same registry and pipeline used for a serving listener.
fn build(yaml: &str) -> Result<FilterPipeline, FilterError> {
    let mut entries: Vec<FilterEntry> = serde_yaml::from_str(yaml)?;
    FilterPipeline::build(
        &mut entries,
        &FilterRegistry::with_builtins().for_protocol(ProtocolKind::Udp),
    )
}

/// Build one generation with an observer that records forwarded packets.
fn observer_pipeline(counter: Arc<AtomicU64>) -> Result<FilterPipeline, FilterError> {
    let mut registry = FilterRegistry::with_builtins();
    registry.register(
        "observer",
        crate::FilterFactory::Udp(Arc::new(move |_| Ok(Box::new(Observer(Arc::clone(&counter)))))),
    )?;
    let mut entries: Vec<FilterEntry> = serde_yaml::from_str("- filter: observer")?;
    FilterPipeline::build(&mut entries, &registry)
}

/// Resolve the named pool with the chosen strategy.
fn pool(strategy: &str) -> Result<FilterPipeline, FilterError> {
    build(&format!(
        "- filter: udp_load_balancer
  clusters:
    - name: pool
      endpoints: ['127.0.0.1:53', '127.0.0.2:53']
      load_balancer_strategy: {strategy}
- filter: udp_access_log"
    ))
}

/// Select as one packet from this client.
fn select(pipeline: &FilterPipeline, client: &str) -> Result<Arc<str>, FilterError> {
    pipeline.select_udp(
        (client.parse()?, "127.0.0.1:5353".parse()?),
        Some("pool"),
        UdpRoutingMode::PerPacket,
        None,
    )
}
