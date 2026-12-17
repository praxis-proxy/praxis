// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Exercise one-way telemetry and independently delayed replies.

use praxis_test_utils::udp::{Backend, receive, socket};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn udp_per_packet_collectors_receive_and_can_reply_later() -> Result<(), Box<dyn std::error::Error>> {
    let backends = [Backend::bind("127.0.0.1:0")?, Backend::bind("127.0.0.1:0")?];
    let [first_backend, second_backend] = &backends;
    let (_proxy, addr) = super::udp_proxy::start("protocols/udp-per-packet.yaml", &[first_backend, second_backend])?;

    let client = socket("127.0.0.1:0")?;

    for sequence in 0..6 {
        client.send_to(&[sequence], addr)?;
    }

    let mut recorded = Vec::new();

    for backend in &backends {
        let mut source = None;

        for _ in 0..3 {
            let (packet, peer) = backend.next_packet()?;

            assert_eq!(
                *source.get_or_insert(peer),
                peer,
                "successive packets to one collector should reuse its association"
            );
            recorded.push((packet, peer, backend));
        }
    }
    recorded.sort_by(|(first, ..), (second, ..)| first.cmp(second));

    for (sequence, (packet, peer, backend)) in (0_u8..6).zip(recorded).rev() {
        assert_eq!(packet, [sequence], "collector dropped or duplicated a sequence number");
        backend.socket.send_to(&packet, peer)?;

        assert_eq!(
            receive(&client)?,
            (packet, addr),
            "reverse-order replies must reach the sending socket"
        );
    }

    Ok(())
}

#[test]
fn udp_per_packet_replies_isolate_two_clients_across_two_backends() -> Result<(), Box<dyn std::error::Error>> {
    let backends = [Backend::bind("127.0.0.1:0")?, Backend::bind("127.0.0.1:0")?];
    let [first_backend, second_backend] = &backends;
    let (_proxy, addr) = super::udp_proxy::start("protocols/udp-per-packet.yaml", &[first_backend, second_backend])?;

    let clients = [socket("127.0.0.1:0")?, socket("127.0.0.1:0")?];
    let mut replies = Vec::new();

    for (index, client) in clients.iter().enumerate() {
        for _ in &backends {
            client.send_to(b"same transaction", addr)?;
        }

        for (endpoint, backend) in backends.iter().enumerate() {
            let (payload, peer) = backend.next_packet()?;

            assert_eq!(
                payload, b"same transaction",
                "the collector should see the original transaction bytes"
            );
            replies.push((index, endpoint, peer));
        }
    }

    for (index, endpoint, peer) in replies.into_iter().rev() {
        let reply = [u8::try_from(index)?, u8::try_from(endpoint)?];
        backends
            .get(endpoint)
            .ok_or("missing collector")?
            .socket
            .send_to(&reply, peer)?;

        assert_eq!(
            receive(clients.get(index).ok_or("missing client")?)?,
            (reply.to_vec(), addr),
            "collector reply returned to the wrong client"
        );
    }

    Ok(())
}
