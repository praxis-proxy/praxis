// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! UDP address families, local destination identity and bidirectional payload limits.

use std::{net::SocketAddr, time::Duration};

use praxis_core::config::Config;
use praxis_test_utils::{
    ProxyGuard, free_port_v6, ipv6_available,
    proxy::try_start_full_proxy,
    udp::{Backend, listener_addr, receive, socket, wait_ready},
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn udp_oversize_is_discarded_whole_in_both_directions() -> Result<(), Box<dyn std::error::Error>> {
    let addr = listener_addr()?;
    let backend = Backend::bind("127.0.0.1:0")?;
    let _proxy = start(addr, &backend, 32)?;
    wait_ready(addr)?;

    let client = socket("127.0.0.1:0")?;
    client.send_to(&[1; 33], addr)?;
    client.send_to(&[2; 32], addr)?;
    let (received, peer) = backend.next_packet()?;

    assert_eq!(
        received, [2; 32],
        "over-limit request must be discarded without forwarding a prefix"
    );

    backend.socket.send_to(&[3; 33], peer)?;

    backend.socket.send_to(&[4; 32], peer)?;

    assert_eq!(
        receive(&client)?,
        (vec![4; 32], addr),
        "over-limit reply must be discarded without forwarding a prefix"
    );

    let unrelated = socket("127.0.0.1:0")?;
    unrelated.send_to(b"unrelated", peer)?;
    client.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut data = [0; 64];

    let result = client.recv_from(&mut data);
    assert!(
        matches!(
            result,
            Err(error) if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
        ),
        "a different upstream port must not deliver a reply"
    );

    backend.socket.send_to(b"second reply", peer)?;

    assert_eq!(
        receive(&client)?,
        (b"second reply".to_vec(), addr),
        "the selected upstream can send another reply"
    );

    Ok(())
}

#[test]
fn udp_ipv6_concrete_listener_preserves_return_address() -> Result<(), Box<dyn std::error::Error>> {
    if !ipv6_available() {
        return Ok(());
    }
    let addr = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], free_port_v6()));
    let backend = Backend::bind("[::1]:0")?;
    let _proxy = start(addr, &backend, 8192)?;
    wait_ready(addr)?;

    let client = socket("[::1]:0")?;
    client.send_to(&[7; 8192], addr)?;
    let (data, peer) = backend.next_packet()?;

    assert_eq!(data, [7; 8192], "IPv6 request payload changed");
    assert!(peer.is_ipv6(), "backend should see an IPv6 source");
    backend.socket.send_to(&data, peer)?;

    assert_eq!(
        receive(&client)?,
        (data, addr),
        "IPv6 reply must come from the contacted listener"
    );

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn udp_wildcard_replies_from_each_contacted_address() -> Result<(), Box<dyn std::error::Error>> {
    let port = listener_addr()?.port();
    let backend = Backend::bind("127.0.0.1:0")?;
    let _proxy = start(SocketAddr::from(([0, 0, 0, 0], port)), &backend, 32)?;

    let client = socket("127.0.0.1:0")?;
    let mut peers = Vec::new();

    for host in [1, 2] {
        let addr = SocketAddr::from(([127, 0, 0, host], port));
        wait_ready(addr)?;
        client.send_to(&[host], addr)?;
        let (data, peer) = backend.next_packet()?;

        assert_eq!(data, [host], "wildcard listener must forward both destinations");
        peers.push((addr, peer, host));
    }
    let [first, second] = peers.as_slice() else {
        return Err("expected both wildcard destinations".into());
    };

    assert_ne!(
        first.1, second.1,
        "one client contacting two destinations needs separate associations"
    );

    for (addr, peer, host) in peers.into_iter().rev() {
        backend.socket.send_to(&[host], peer)?;

        assert_eq!(
            receive(&client)?,
            (vec![host], addr),
            "reply must come from the requested destination IP"
        );
    }

    Ok(())
}

#[test]
fn udp_later_bind_failure_releases_earlier_listener() -> Result<(), Box<dyn std::error::Error>> {
    let first = listener_addr()?;
    let occupied = socket("127.0.0.1:0")?;
    let busy = occupied.local_addr()?;
    let config = Config::from_yaml(&format!(
        "listeners:
  - {{name: first, protocol: udp, address: '{first}', upstream: '127.0.0.1:9'}}
  - {{name: busy, protocol: udp, address: '{busy}', upstream: '127.0.0.1:9'}}
insecure_options: {{allow_private_upstreams: true}}"
    ))?;

    let result = try_start_full_proxy(&config);
    assert!(
        matches!(result, Err(praxis_core::ProxyError::Config(message)) if message.contains(&busy.to_string())),
        "registration must diagnose the occupied UDP listener at {busy}"
    );

    std::net::UdpSocket::bind(first)?;

    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Bind a fixed upstream relay with the given maximum datagram size.
fn start(bind: SocketAddr, backend: &Backend, limit: u16) -> Result<ProxyGuard, Box<dyn std::error::Error>> {
    let target = backend.socket.local_addr()?;
    let config = Config::from_yaml(&format!(
        "listeners: [{{name: relay, protocol: udp, address: '{bind}', upstream: '{target}', \
         udp: {{max_datagram_bytes: {limit}}}}}]\n\
         insecure_options: {{allow_private_upstreams: true}}"
    ))?;

    Ok(try_start_full_proxy(&config)?)
}
