// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! UDP pipeline selection and lifecycle tests.

use std::sync::atomic::{AtomicU64, Ordering};

use praxis_core::config::{FilterEntry, ProtocolKind};

use super::*;
use crate::FilterRegistry;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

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
