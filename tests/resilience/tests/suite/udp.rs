// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Resource bounds and reload across live UDP associations in a real server process.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use praxis_test_utils::{
    PraxisProcess, free_port, http_get,
    udp::{Backend, listener_addr, receive, socket, wait_ready},
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn udp_idle_one_way_flow_releases_capacity_and_logs_once() -> Result<(), Box<dyn std::error::Error>> {
    let addr = listener_addr()?;
    let backend = Backend::bind("127.0.0.1:0")?;
    let limits = ", max_sessions: 1, max_upstream_associations: 1, idle_timeout_ms: 750";
    let admin = format!("127.0.0.1:{}", free_port());
    let yaml = format!(
        "{}\nadmin: {{metrics_address: '{admin}'}}",
        config(addr, &backend, "per_session", limits, None)?
    );
    let process = PraxisProcess::spawn_with_env(&yaml, &admin, &[("RUST_LOG", "info"), ("PRAXIS_LOG_FORMAT", "text")]);
    let active = socket("127.0.0.1:0")?;
    let other = socket("127.0.0.1:0")?;
    active.send_to(b"payload-secret", addr)?;

    assert_eq!(
        backend.next_packet()?.0,
        b"payload-secret",
        "initial flow must be admitted"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    other.send_to(b"over capacity", addr)?;
    active.send_to(b"again", addr)?;

    assert_eq!(
        backend.next_packet()?.0,
        b"again",
        "an admitted flow must continue at capacity"
    );

    let active_peer = active.local_addr()?.to_string();

    loop {
        let logs = process.logs();
        let events: Vec<_> = logs
            .lines()
            .filter(|line| line.contains(&active_peer) && line.contains("UDP association closed"))
            .collect();
        if let Some(line) = events.first() {
            assert_eq!(events.len(), 1, "{logs}");
            for field in ["packets_up=2", "bytes_up=19", "packets_down=0", "bytes_down=0", "idle"] {
                assert!(line.contains(field), "{line}");
            }
            assert!(
                !logs.contains("payload-secret"),
                "access log must exclude payload bytes"
            );
            break;
        }
        assert!(Instant::now() < deadline, "no close event: {logs}");
        std::thread::sleep(Duration::from_millis(30));
    }

    let metrics = wait_metrics(&admin, |snapshot| {
        ["praxis_udp_active_sessions", "praxis_udp_active_associations"]
            .iter()
            .all(|gauge| {
                snapshot
                    .lines()
                    .any(|line| line.starts_with(gauge) && line.ends_with(" 0"))
            })
    });
    assert!(
        metrics
            .lines()
            .any(|line| line.starts_with("praxis_udp_dropped_datagrams_total{")
                && line.contains("session_limit")
                && !line.ends_with(" 0")),
        "{metrics}"
    );

    for sample in metrics.lines().filter(|line| line.starts_with("praxis_udp_")) {
        assert!(
            !sample.contains(&active_peer) && !sample.contains("client="),
            "{sample}"
        );
    }
    other.send_to(b"reclaimed", addr)?;

    assert_eq!(
        backend.next_packet()?.0,
        b"reclaimed",
        "expired session must free its slot"
    );

    Ok(())
}

#[test]
fn udp_generations_preserve_associations_and_reject_restart_only_changes() -> Result<(), Box<dyn std::error::Error>> {
    for mode in ["per_session", "per_packet"] {
        let addr = listener_addr()?;
        let old = Backend::bind("127.0.0.1:0")?;
        let new = Backend::bind("127.0.0.1:0")?;
        let web = addr.to_string();
        let process = PraxisProcess::spawn_with_env(
            &config(addr, &old, mode, "", Some("old"))?,
            &web,
            &[("RUST_LOG", "info")],
        );

        let client = socket("127.0.0.1:0")?;
        client.send_to(b"before", addr)?;
        let (_, peer) = old.next_packet()?;

        process.write_config(&config(addr, &new, mode, "", Some("new"))?);
        wait_reload_log(&process, "config reload complete");

        let probe = socket("127.0.0.1:0")?;
        probe.send_to(b"probe", addr)?;

        assert_eq!(new.next_packet()?.0, b"probe", "new flows must use the new pool");
        assert_eq!(
            http_get(&web, "/", None),
            (200, "new".to_owned()),
            "HTTP must publish the same reload generation"
        );
        old.socket.send_to(b"delayed", peer)?;

        assert_eq!(
            receive(&client)?,
            (b"delayed".to_vec(), addr),
            "pre-reload association must still accept delayed replies"
        );
        client.send_to(b"after", addr)?;
        let selected = if mode == "per_session" { &old } else { &new };
        let (after, observed_peer) = selected.next_packet()?;

        assert_eq!(after, b"after", "forwarding should continue across reload");
        if mode == "per_session" {
            assert_eq!(observed_peer, peer, "per-session flow must retain its upstream socket");
        }

        process.write_config(&config(addr, &old, mode, ", max_sessions: 7", Some("rejected"))?);
        wait_reload_log(&process, "config reload rejected");

        assert_eq!(
            http_get(&web, "/", None),
            (200, "new".to_owned()),
            "a rejected UDP change must preserve the HTTP generation"
        );

        let fresh = socket("127.0.0.1:0")?;
        fresh.send_to(b"still new", addr)?;

        assert_eq!(
            new.next_packet()?.0,
            b"still new",
            "a rejected reload must preserve the last valid UDP pool"
        );
    }

    Ok(())
}

#[test]
fn udp_shutdown_releases_listener_during_traffic() -> Result<(), Box<dyn std::error::Error>> {
    let addr = listener_addr()?;
    let backend = Backend::bind("127.0.0.1:0")?;

    let mut process = PraxisProcess::spawn_udp(&config(addr, &backend, "per_session", "", None)?, addr)?;

    let client = socket("127.0.0.1:0")?;
    client.send_to(b"initial", addr)?;

    assert_eq!(
        backend.next_packet()?.0,
        b"initial",
        "traffic must reach the backend before shutdown"
    );

    process.signal("TERM");

    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        client.send_to(b"traffic", addr)?;
        if let Some(status) = process.wait_for_exit(Duration::from_millis(20)) {
            assert!(status.success(), "shutdown failed: {}", process.logs());
            break;
        }
        assert!(Instant::now() < deadline, "shutdown timed out: {}", process.logs());
    }
    std::net::UdpSocket::bind(addr)?;

    Ok(())
}

#[test]
fn udp_metrics_without_listener_labels_aggregate_two_relays() -> Result<(), Box<dyn std::error::Error>> {
    let first = listener_addr()?;
    let second = listener_addr()?;
    let backend = Backend::bind("127.0.0.1:0")?;
    let upstream = backend.socket.local_addr()?;
    let admin = format!("127.0.0.1:{}", free_port());
    let yaml = format!(
        "runtime: {{threads: 2}}
metrics: {{labels: {{listener: false}}}}
admin: {{metrics_address: '{admin}'}}
insecure_options: {{allow_private_upstreams: true}}
listeners:
  - {{name: first, address: '{first}', protocol: udp, upstream: '{upstream}', udp: {{max_datagram_bytes: 32}}}}
  - {{name: second, address: '{second}', protocol: udp, upstream: '{upstream}', udp: {{max_datagram_bytes: 32}}}}
"
    );
    let _process = PraxisProcess::spawn(&yaml, &admin);

    wait_ready(first)?;
    wait_ready(second)?;

    let client = socket("127.0.0.1:0")?;
    client.send_to(&[0; 33], first)?;

    let metrics = wait_metrics(&admin, |scrape| {
        scrape.lines().any(|line| {
            line.starts_with("praxis_udp_dropped_datagrams_total{")
                && line.contains("oversize_upstream")
                && line.ends_with(" 1")
        })
    });

    for gauge in ["praxis_udp_active_sessions", "praxis_udp_active_associations"] {
        let expected = format!("{gauge} 2");
        assert!(
            metrics.lines().any(|line| line == expected),
            "both listeners must contribute to {gauge}: {metrics}"
        );
    }

    for metric in ["praxis_udp_datagrams_total", "praxis_udp_bytes_total"] {
        for direction in ["upstream", "downstream"] {
            assert!(
                metrics
                    .lines()
                    .any(|line| line.starts_with(metric) && line.contains(direction) && !line.ends_with(" 0")),
                "missing {metric} for {direction}: {metrics}"
            );
        }
    }

    for line in metrics.lines().filter(|line| line.starts_with("praxis_udp_")) {
        assert!(!line.contains("listener="), "disabled listener label leaked: {line}");
    }

    Ok(())
}

#[test]
fn udp_per_packet_http_only_reload_reuses_sole_association() -> Result<(), Box<dyn std::error::Error>> {
    let addr = listener_addr()?;
    let backend = Backend::bind("127.0.0.1:0")?;
    let limits = ", max_upstream_associations: 1";
    let web = addr.to_string();

    let process = PraxisProcess::spawn_with_env(
        &config(addr, &backend, "per_packet", limits, Some("old"))?,
        &web,
        &[("RUST_LOG", "info")],
    );

    let client = socket("127.0.0.1:0")?;
    client.send_to(b"before", addr)?;
    let (before, peer) = backend.next_packet()?;

    assert_eq!(before, b"before", "the client must occupy the sole association");
    process.write_config(&config(addr, &backend, "per_packet", limits, Some("new"))?);
    wait_reload_log(&process, "config reload complete");

    assert_eq!(
        http_get(&web, "/", None),
        (200, "new".to_owned()),
        "HTTP must serve the new generation"
    );
    client.send_to(b"after", addr)?;
    let (after, same_peer) = backend.next_packet()?;

    assert_eq!(after, b"after", "reload must preserve packet forwarding at capacity");
    assert_eq!(
        peer, same_peer,
        "an HTTP-only reload must reuse the connected UDP socket"
    );

    backend.socket.send_to(b"reply", same_peer)?;

    assert_eq!(
        receive(&client)?,
        (b"reply".to_vec(), addr),
        "reused association must retain the client return path"
    );

    Ok(())
}

#[test]
fn udp_empty_relay_exits_cleanly_with_positive_drain_delay() -> Result<(), Box<dyn std::error::Error>> {
    let addr = listener_addr()?;
    let backend = Backend::bind("127.0.0.1:0")?;
    let admin = format!("127.0.0.1:{}", free_port());
    let yaml = config(addr, &backend, "per_session", ", idle_timeout_ms: 100", None)?
        .replace("shutdown_drain_delay_secs: 0", "shutdown_drain_delay_secs: 1");
    let mut process = PraxisProcess::spawn(&format!("{yaml}\nadmin: {{metrics_address: '{admin}'}}"), &admin);
    wait_ready(addr)?;
    wait_metrics(&admin, |scrape| {
        scrape
            .lines()
            .any(|line| line.starts_with("praxis_udp_active_associations") && line.ends_with(" 0"))
    });

    process.signal("TERM");
    let (exit, killed) = process.wait_or_kill(Duration::from_secs(10));
    assert!(
        !killed && exit.success(),
        "idle relay shutdown failed ({exit}): {}",
        process.logs()
    );

    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A one-member pool makes an endpoint change observable independently of rotation.
fn config(
    addr: SocketAddr,
    backend: &Backend,
    mode: &str,
    limits: &str,
    http_marker: Option<&str>,
) -> std::io::Result<String> {
    let web = http_marker.map_or_else(String::new, |_| {
        format!("  - {{name: web, address: '{addr}', filter_chains: [status]}}\n")
    });
    let status = http_marker.map_or_else(String::new, |marker| {
        format!("  - name: status\n    filters: [{{filter: static_response, status: 200, body: '{marker}'}}]\n")
    });
    let target = backend.socket.local_addr()?;
    Ok(format!(
        "runtime: {{threads: 2}}
listeners:
  - name: relay
    protocol: udp
    address: '{addr}'
    cluster: collectors
    udp: {{routing_mode: {mode}{limits}}}
    filter_chains: [udp_chain]
{web}clusters:
  - name: collectors
    endpoints: ['{target}']
filter_chains:
{status}  - name: udp_chain
    filters:
      - filter: udp_load_balancer
        clusters: [{{name: collectors}}]
      - filter: udp_access_log
insecure_options: {{allow_private_upstreams: true, allow_private_endpoints: true}}
shutdown_timeout_secs: 2
shutdown_drain_delay_secs: 0
"
    ))
}

/// A successful reload is logged after all listener pipelines have been swapped.
fn wait_reload_log(process: &PraxisProcess, message: &str) {
    let deadline = Instant::now() + Duration::from_secs(12);

    loop {
        let logs = process.logs();
        if logs.contains(message) {
            return;
        }
        assert!(Instant::now() < deadline, "missing {message}: {logs}");
        std::thread::sleep(Duration::from_millis(40));
    }
}

/// Scrape until the relay has published the observed transition.
fn wait_metrics<F: Fn(&str) -> bool>(admin: &str, ready: F) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);

    loop {
        let (status, metrics) = http_get(admin, "/metrics", None);
        if status == 200 && ready(&metrics) {
            return metrics;
        }
        assert!(
            Instant::now() < deadline,
            "metrics did not converge: {status}\n{metrics}"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}
