// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Fixed-upstream UDP example and shared relay setup.

use std::{collections::HashMap, net::SocketAddr};

use praxis_core::config::Config;
use praxis_test_utils::{
    ProxyGuard, example_config_path, patch_yaml,
    proxy::try_start_full_proxy,
    udp::{Backend, listener_addr, receive, socket, wait_ready},
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn udp_proxy_preserves_source_and_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let backend = Backend::bind("127.0.0.1:0")?;
    let (_proxy, addr) = start("protocols/udp-proxy.yaml", &[&backend])?;

    let client = socket("127.0.0.1:0")?;
    let mut upstream = None;

    for payload in [vec![], vec![0x00, 0xFF, 0x01], vec![0xAA; 8192]] {
        client.send_to(&payload, addr)?;
        let (data, peer) = backend.next_packet()?;

        assert_eq!(data, payload, "opaque request bytes must survive forwarding");
        assert_eq!(peer.ip(), addr.ip(), "backend should see a loopback source");
        assert_ne!(peer, client.local_addr()?, "backend must see the proxy socket");
        assert_eq!(
            *upstream.get_or_insert(peer),
            peer,
            "repeated packets must reuse the upstream port"
        );

        backend.socket.send_to(&data, peer)?;

        assert_eq!(
            receive(&client)?,
            (payload, addr),
            "reply must preserve payload and listener source"
        );
    }

    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Load the named UDP example and bind it to the supplied test endpoints.
pub(super) fn start(name: &str, backends: &[&Backend]) -> Result<(ProxyGuard, SocketAddr), Box<dyn std::error::Error>> {
    let addr = listener_addr()?;
    let mut ports = HashMap::from([("127.0.0.1:1053", addr.port())]);

    for (old, backend) in ["127.0.0.1:11053", "127.0.0.1:12053"].into_iter().zip(backends) {
        ports.insert(old, backend.socket.local_addr()?.port());
    }
    let yaml = std::fs::read_to_string(example_config_path(name))?;
    let config = Config::from_yaml(&patch_yaml(&yaml, addr.port(), &ports))?;
    let proxy = try_start_full_proxy(&config)?;
    wait_ready(addr)?;

    Ok((proxy, addr))
}
