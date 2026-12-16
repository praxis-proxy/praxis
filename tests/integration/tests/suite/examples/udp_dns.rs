// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A DNS client retries a truncated UDP response over TCP.

use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    time::Duration,
};

use praxis_test_utils::udp::{Backend, receive, socket};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// A standard recursive IN A query for example.org, transaction ID 0x1234.
const QUERY: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn udp_dns_truncation_triggers_same_port_tcp_retry() -> Result<(), Box<dyn std::error::Error>> {
    let (backend, tcp) = loop {
        let backend = Backend::bind("127.0.0.1:0")?;
        match TcpListener::bind(backend.socket.local_addr()?) {
            Ok(tcp) => break (backend, tcp),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {},
            Err(error) => return Err(error.into()),
        }
    };
    let (_proxy, addr) = super::udp_proxy::start("protocols/udp-dns.yaml", &[&backend])?;

    let clients = [socket("127.0.0.1:0")?, socket("127.0.0.1:0")?];
    let mut replies = Vec::new();

    for (index, client) in clients.iter().enumerate() {
        client.send_to(QUERY, addr)?;
        let (mut query, source) = backend.next_packet()?;

        assert_eq!(query, QUERY, "UDP changed the DNS query");
        *query.get_mut(2).ok_or("missing DNS QR/TC/RD flags")? = 0x83;
        *query.get_mut(3).ok_or("missing DNS RA flag")? = if index == 0 { 0x80 } else { 0 };
        replies.push((query, source));
    }
    let [first, second] = replies.as_slice() else {
        return Err("expected both DNS replies".into());
    };

    assert_ne!(first.1, second.1, "overlapping DNS requests need separate return paths");

    for ((response, source), client) in replies.into_iter().zip(clients).rev() {
        backend.socket.send_to(&response, source)?;

        assert_eq!(
            receive(&client)?,
            (response, addr),
            "the truncated response must reach its originating client"
        );
    }

    let mut retry = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    retry.set_read_timeout(Some(Duration::from_secs(3)))?;
    retry.write_all(&u16::try_from(QUERY.len())?.to_be_bytes())?;
    retry.write_all(QUERY)?;
    tcp.set_nonblocking(true)?;

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut stream = loop {
        match praxis_test_utils::accept_blocking(&tcp) {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(std::time::Instant::now() < deadline, "TCP query never reached backend");
                std::thread::sleep(Duration::from_millis(10));
            },
            Err(error) => return Err(error.into()),
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut frame = vec![0; QUERY.len() + 2];
    stream.read_exact(&mut frame)?;

    assert_eq!(
        usize::from(u16::from_be_bytes(
            frame.first_chunk().copied().ok_or("missing DNS frame length")?
        )),
        QUERY.len(),
        "DNS over TCP uses a two-byte message length"
    );

    assert_eq!(
        frame.get(2..).ok_or("missing TCP query")?,
        QUERY,
        "the retry must carry the original query"
    );
    *frame.get_mut(4).ok_or("missing DNS QR/RD flags")? = 0x81;
    *frame.get_mut(9).ok_or("missing DNS answer count")? = 1;
    frame.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01");
    let length = u16::try_from(frame.len() - 2)?.to_be_bytes();
    *frame.first_chunk_mut().ok_or("missing DNS response length")? = length;
    stream.write_all(&frame)?;
    let mut answer = vec![0; frame.len()];
    retry.read_exact(&mut answer)?;

    assert_eq!(answer, frame, "the full TCP answer must reach the client");

    Ok(())
}
