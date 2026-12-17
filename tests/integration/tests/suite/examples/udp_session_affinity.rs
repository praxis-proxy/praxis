// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Affinity selection and isolation of clients sharing an IP address.

use std::time::{Duration, Instant};

use praxis_test_utils::udp::{Backend, receive, socket};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn udp_session_affinity_isolates_two_client_ports() -> Result<(), Box<dyn std::error::Error>> {
    let backends = [Backend::bind("127.0.0.1:0")?, Backend::bind("127.0.0.1:0")?];
    let [first_backend, second_backend] = &backends;
    let (_proxy, addr) =
        super::udp_proxy::start("protocols/udp-session-affinity.yaml", &[first_backend, second_backend])?;
    let first = socket("127.0.0.1:0")?;
    let second = socket("127.0.0.1:0")?;
    first.send_to(b"same id", addr)?;
    let (one, data, peer1) = selected(&backends)?;
    second.send_to(&data, addr)?;
    let (two, other, peer2) = selected(&backends)?;

    assert_eq!(one, two, "source ports must not change IP affinity");
    assert_eq!(data, other, "both backends should see the original transaction");
    assert_ne!(peer1, peer2, "clients need distinct return sockets");
    backends
        .get(two)
        .ok_or("missing second client backend")?
        .socket
        .send_to(b"second", peer2)?;
    backends
        .get(one)
        .ok_or("missing first client backend")?
        .socket
        .send_to(b"first", peer1)?;

    assert_eq!(
        receive(&first)?,
        (b"first".to_vec(), addr),
        "first reply reached the wrong client"
    );

    assert_eq!(
        receive(&second)?,
        (b"second".to_vec(), addr),
        "second reply reached the wrong client"
    );

    Ok(())
}


#[cfg(target_os = "linux")]
#[test]
fn udp_session_affinity_distributes_distinct_ips() -> Result<(), Box<dyn std::error::Error>> {
    let backends = [Backend::bind("127.0.0.1:0")?, Backend::bind("127.0.0.1:0")?];
    let [first_backend, second_backend] = &backends;
    let (_proxy, addr) =
        super::udp_proxy::start("protocols/udp-session-affinity.yaml", &[first_backend, second_backend])?;
    let mut seen = [false; 2];

    for host in 1..=254 {
        let client = socket(&format!("127.0.0.{host}:0"))?;
        client.send_to(b"lookup", addr)?;
        *seen.get_mut(selected(&backends)?.0).ok_or("missing affinity backend")? = true;
        if seen == [true; 2] {
            return Ok(());
        }
    }
    Err("consistent hash selected only one endpoint".into())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Identify the chosen endpoint without assuming which way a given address hashes.
fn selected(backends: &[Backend]) -> std::io::Result<(usize, Vec<u8>, std::net::SocketAddr)> {
    let deadline = Instant::now() + Duration::from_secs(3);

    loop {
        for (index, backend) in backends.iter().enumerate() {
            if let Ok(packet) = backend.packets.try_recv() {
                let (data, peer) = packet?;
                return Ok((index, data, peer));
            }
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "neither backend received the packet",
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
