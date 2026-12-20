// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Required listener failure inside the serving runtime.

use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::{
    fs::OpenOptions,
    os::{fd::OwnedFd, unix::fs::OpenOptionsExt as _},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use praxis_core::{backend::Runtime, config::Config, server::ServerRuntime as _};
#[cfg(target_os = "linux")]
use praxis_core::{config::DEFAULT_CONFIG, server::LifecyclePhase};

use super::Udp;
#[cfg(target_os = "linux")]
use super::{Service, Settings, test_utilities};
use crate::{ListenerPipelines, Protocol as _};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn udp_registration_validates_programmatic_limits_targets_and_filters() -> Result<(), praxis_filter::FilterError> {
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let address = occupied.local_addr()?;
    let yaml = format!("listeners: [{{name: dns, address: '{address}', protocol: udp, upstream: '8.8.8.8:53'}}]");
    let mut config: Config = serde_yaml::from_str(&yaml)?;
    let mut runtime = Runtime::from_config(&config);

    let pipelines = listener_pipelines("- filter: request_id")?;

    for (options, both_targets, expected) in [
        ("{max_datagram_bytes: 65528}", false, "max_datagram_bytes exceeds"),
        ("{}", true, "exactly one of upstream or cluster"),
        ("{}", false, "unsupported filters: request_id"),
    ] {
        let listener = config.listeners.first_mut().ok_or("missing DNS listener")?;
        listener.udp = Some(serde_yaml::from_str(options)?);
        listener.cluster = both_targets.then(|| "pool".to_owned());

        let error = Box::new(Udp)
            .register(&mut runtime, &config, &pipelines)
            .err()
            .ok_or("registered an invalid UDP listener")?;

        assert!(error.to_string().contains(expected), "{error}");
    }

    Ok(())
}

#[test]
fn udp_registration_rejects_unusable_selector_combinations_before_bind() -> Result<(), praxis_filter::FilterError> {
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let address = occupied.local_addr()?;
    let yaml = format!("listeners: [{{name: dns, address: '{address}', protocol: udp}}]");
    let mut config: Config = serde_yaml::from_str(&yaml)?;
    let mut runtime = Runtime::from_config(&config);
    let selector = "- {filter: udp_load_balancer, clusters: [{name: pool, endpoints: ['8.8.8.8:53']}] }";
    let duplicate = format!("{selector}\n{selector}");

    for (cluster, filters, expected) in [
        (Some("pool"), "[]", "requires one udp_load_balancer"),
        (
            Some("pool"),
            "- {filter: udp_access_log}",
            "requires one udp_load_balancer",
        ),
        (None, selector, "requires a listener cluster"),
        (Some("other"), selector, "unknown UDP cluster 'other'"),
        (Some("pool"), duplicate.as_str(), "requires one udp_load_balancer"),
    ] {
        let listener = config.listeners.first_mut().ok_or("missing DNS listener")?;
        listener.cluster = cluster.map(str::to_owned);
        listener.upstream = cluster.is_none().then(|| "8.8.8.8:53".to_owned());
        let pipelines = listener_pipelines(filters)?;
        let error = Box::new(Udp)
            .register(&mut runtime, &config, &pipelines)
            .err()
            .ok_or("accepted unusable UDP pipeline")?;
        assert!(error.to_string().contains(expected), "{error}");
    }

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn udp_activation_failure_stops_the_runtime() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::from_yaml(DEFAULT_CONFIG)?;
    config.shutdown_timeout_secs = 1;
    config.shutdown_drain_delay_secs = 0;

    let mut runtime = Runtime::from_config(&config);
    let lifecycle = runtime.lifecycle();

    register_unpollable_listener(&mut runtime)?;

    let timed_out = Arc::new(AtomicBool::new(false));
    let fallback = Arc::clone(&timed_out);

    runtime.run_with_shutdown(Box::pin(async move {
        tokio::time::sleep(Duration::from_secs(10)).await;
        fallback.store(true, Ordering::Release);
    }));

    assert!(!timed_out.load(Ordering::Acquire), "runtime required an external stop");
    assert_eq!(lifecycle.phase(), LifecyclePhase::Stopped);
    assert_eq!(
        lifecycle.runtime_services_status(),
        praxis_core::server::RuntimeServicesStatus::StartupFailed("test".into())
    );

    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Resolve the supplied filter entries for the programmatic DNS listener.
fn listener_pipelines(filters: &str) -> Result<ListenerPipelines, praxis_filter::FilterError> {
    let mut entries: Vec<praxis_core::config::FilterEntry> = serde_yaml::from_str(filters)?;
    let pipeline = praxis_filter::FilterPipeline::build(&mut entries, &praxis_filter::FilterRegistry::with_builtins())?;
    Ok(ListenerPipelines::new([("dns".to_owned(), Arc::new(pipeline))].into()))
}

/// A nonblocking device that epoll rejects models an activation failure after registration.
#[cfg(target_os = "linux")]
fn register_unpollable_listener(runtime: &mut Runtime) -> std::io::Result<()> {
    let descriptor = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open("/dev/null")?;
    Service {
        settings: Arc::new(Settings {
            lifecycle: runtime.lifecycle(),
            ..test_utilities::settings()?
        }),
        socket: Some(OwnedFd::from(descriptor).into()),
    }
    .register(runtime);

    Ok(())
}
