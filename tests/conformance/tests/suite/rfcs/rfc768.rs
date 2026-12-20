// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! [RFC 768] User Datagram Protocol conformance tests.
//!
//! [RFC 768]: https://datatracker.ietf.org/doc/html/rfc768

use praxis_core::config::Config;
use praxis_test_utils::{
    proxy::try_start_full_proxy,
    udp::{Backend, listener_addr, receive, socket, wait_ready},
};

// -----------------------------------------------------------------------------
// RFC 768 - Fields and User Interface
// -----------------------------------------------------------------------------

/// [RFC 768, Fields and User Interface] defines a minimum length of eight
/// octets and delivers each datagram as a separate message.
///
/// [RFC 768, Fields and User Interface]: https://datatracker.ietf.org/doc/html/rfc768#page-2
#[test]
fn udp_empty_and_adjacent_messages_keep_their_boundaries() -> Result<(), Box<dyn std::error::Error>> {
    let addr = listener_addr()?;
    let backend = Backend::bind("127.0.0.1:0")?;
    let target = backend.socket.local_addr()?;
    let config = Config::from_yaml(&format!(
        "listeners: [{{name: relay, protocol: udp, address: '{addr}', upstream: '{target}'}}]\n\
         insecure_options: {{allow_private_upstreams: true}}"
    ))?;
    let _proxy = try_start_full_proxy(&config)?;
    wait_ready(addr)?;

    let client = socket("127.0.0.1:0")?;
    let payloads: [&[u8]; 4] = [b"", b"one", b"two\x00", b""];

    for data in payloads {
        client.send_to(data, addr)?;
    }

    for data in payloads {
        let (packet, peer) = backend.next_packet()?;

        assert_eq!(packet, data, "UDP must preserve each downstream datagram boundary");
        backend.socket.send_to(&packet, peer)?;
    }

    for data in payloads {
        assert_eq!(
            receive(&client)?,
            (data.to_vec(), addr),
            "UDP must preserve each return datagram boundary"
        );
    }

    Ok(())
}
