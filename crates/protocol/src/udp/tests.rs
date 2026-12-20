// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Wire tests against the runtime's datagram receive owner.

use std::{io, net::SocketAddr, num::NonZeroUsize, sync::Arc, time::Duration};

use praxis_core::config::UdpConfig;
use tokio::{net::UdpSocket, sync::watch, task::JoinHandle, time::timeout};

use super::{Settings, relay, socket, test_utilities};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Bound the wait on a missing or misrouted UDP message.
const WAIT: Duration = Duration::from_secs(2);

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_ipv4_size_failure_preserves_mixed_family_association() -> io::Result<()> {
    if !socket::tests::ipv6_loopback_available()? {
        return Ok(());
    }

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);

    for (client_bind, upstream_bind) in [("[::1]:0", "127.0.0.1:0"), ("127.0.0.1:0", "[::1]:0")] {
        check_mixed_family_size(client_bind, upstream_bind).await?;
    }

    let rendered = metrics.render();

    for reason in ["oversize_upstream", "oversize_downstream"] {
        assert!(
            rendered
                .lines()
                .any(|line| line.starts_with("praxis_udp_dropped_datagrams_total{")
                    && line.contains(reason)
                    && line.ends_with(" 1")),
            "{rendered}"
        );
    }

    Ok(())
}

#[tokio::test]
async fn udp_connected_return_path_isolates_clients() -> io::Result<()> {
    let backend = UdpSocket::bind("127.0.0.1:0").await?;
    let (local, stop, worker) = start("127.0.0.1:0", backend.local_addr()?, UdpConfig::default())?;
    let first = UdpSocket::bind("127.0.0.1:0").await?;
    let second = UdpSocket::bind("127.0.0.1:0").await?;

    first.send_to(&[], local).await?;
    let (empty, first_peer) = receive(&backend).await?;

    assert!(empty.is_empty());

    second.send_to(b"second", local).await?;
    let (other, second_peer) = receive(&backend).await?;

    assert_ne!(first_peer, second_peer);
    assert_eq!(other, b"second");

    backend.send_to(b"reply", second_peer).await?;
    backend.send_to(&[], first_peer).await?;

    assert_eq!(receive(&second).await?, (b"reply".to_vec(), local));
    assert_eq!(receive(&first).await?, (vec![], local));

    stop.send_replace(true);

    timeout(WAIT, worker).await??;

    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_wildcard_replies_from_original_destination() -> io::Result<()> {
    let backend = UdpSocket::bind("127.0.0.1:0").await?;
    let (local, stop, worker) = start("0.0.0.0:0", backend.local_addr()?, UdpConfig::default())?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let mut peers = Vec::new();

    for ip in [[127, 0, 0, 1], [127, 0, 0, 2]] {
        let destination = SocketAddr::from((ip, local.port()));

        client.send_to(&ip, destination).await?;
        let (payload, peer) = receive(&backend).await?;

        assert_eq!(payload, ip);

        peers.push(peer);

        backend.send_to(&payload, peer).await?;

        assert_eq!(receive(&client).await?, (payload, destination));
    }

    assert_eq!(peers.len(), 2);
    assert_ne!(peers.first(), peers.last());

    stop.send_replace(true);

    timeout(WAIT, worker).await??;

    Ok(())
}

#[tokio::test]
async fn udp_discards_over_limit_in_both_directions() -> io::Result<()> {
    let backend = UdpSocket::bind("127.0.0.1:0").await?;
    let limits = UdpConfig {
        max_datagram_bytes: NonZeroUsize::MIN,
        ..UdpConfig::default()
    };
    let (local, stop, worker) = start("127.0.0.1:0", backend.local_addr()?, limits)?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;

    client.send_to(b"xx", local).await?;
    client.send_to(b"a", local).await?;
    let (payload, peer) = receive(&backend).await?;

    assert_eq!(payload, b"a");

    backend.send_to(b"xx", peer).await?;
    backend.send_to(b"b", peer).await?;

    assert_eq!(receive(&client).await?, (b"b".to_vec(), local));

    stop.send_replace(true);

    timeout(WAIT, worker).await??;

    Ok(())
}

#[tokio::test]
async fn udp_idle_expiry_reclaims_both_slots() -> io::Result<()> {
    let backend = UdpSocket::bind("127.0.0.1:0").await?;
    let limits = UdpConfig {
        max_sessions: NonZeroUsize::MIN,
        max_upstream_associations: NonZeroUsize::MIN,
        ..UdpConfig::default()
    };
    let (local, stop, worker) = start("127.0.0.1:0", backend.local_addr()?, limits)?;
    let first = UdpSocket::bind("127.0.0.1:0").await?;
    let second = UdpSocket::bind("127.0.0.1:0").await?;

    first.send_to(b"first", local).await?;
    let (_, pinned) = receive(&backend).await?;

    second.send_to(b"blocked", local).await?;
    first.send_to(b"retained", local).await?;

    assert_eq!(receive(&backend).await?, (b"retained".to_vec(), pinned));

    tokio::time::pause();

    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::time::resume();

    second.send_to(b"new", local).await?;

    assert_eq!(receive(&backend).await?.0, b"new");

    stop.send_replace(true);

    timeout(WAIT, worker).await??;

    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_ipv6_wildcard_preserves_destination() -> io::Result<()> {
    if !socket::tests::ipv6_loopback_available()? {
        return Ok(());
    }

    let backend = UdpSocket::bind("[::1]:0").await?;
    let (local, stop, worker) = start("[::]:0", backend.local_addr()?, UdpConfig::default())?;
    let client = UdpSocket::bind("[::1]:0").await?;
    let dest = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), local.port());

    client.send_to(b"query", dest).await?;
    let (_, peer) = receive(&backend).await?;

    backend.send_to(b"answer", peer).await?;

    assert_eq!(receive(&client).await?, (b"answer".to_vec(), dest));

    stop.send_replace(true);

    timeout(WAIT, worker).await??;

    Ok(())
}

#[tokio::test]
async fn udp_draining_idle_listener_waits_for_backend_stop() -> io::Result<()> {
    let backend = UdpSocket::bind("127.0.0.1:0").await?;
    let mut settings = test_utilities::settings()?;
    settings.drain = WAIT;
    settings.fallback = Some(backend.local_addr()?.to_string().into());
    let lifecycle = settings.lifecycle.clone();
    let (local, stop, mut service) = start_with("127.0.0.1:0", settings)?;

    lifecycle.begin_drain();

    let client = UdpSocket::bind("127.0.0.1:0").await?;

    client.send_to(b"new flow", local).await?;
    let mut packet = [0; 8];

    tokio::select! {
        _ = &mut service => return Err(io::Error::other("required UDP service exited before backend shutdown")),
        _ = backend.recv_from(&mut packet) => return Err(io::Error::other("admitted UDP flow during drain")),
        () = tokio::time::sleep(Duration::from_millis(25)) => {}
    }

    stop.send_replace(true);

    timeout(WAIT, service).await??;

    Ok(())
}

#[tokio::test]
async fn udp_backend_stop_joins_workers_before_grace_expires() -> io::Result<()> {
    let backend = UdpSocket::bind("127.0.0.1:0").await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let mut settings = test_utilities::settings()?;
    settings.drain = Duration::from_secs(30);
    settings.fallback = Some(backend.local_addr()?.to_string().into());
    let lifecycle = settings.lifecycle.clone();
    let (local, stop, service) = start_with("127.0.0.1:0", settings)?;

    client.send_to(b"request", local).await?;
    let (_, peer) = receive(&backend).await?;

    lifecycle.begin_drain();

    tokio::task::yield_now().await;

    backend.send_to(b"late", peer).await?;

    assert_eq!(receive(&client).await?, (b"late".to_vec(), local));

    stop.send_replace(true);

    timeout(WAIT, service).await??;

    let _released = UdpSocket::bind(peer).await?;

    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Send an oversized message toward IPv4 between two valid messages on the same flow.
#[cfg(target_os = "linux")]
async fn check_mixed_family_size(client_bind: &str, upstream_bind: &str) -> io::Result<()> {
    let backend = UdpSocket::bind(upstream_bind).await?;
    let client = UdpSocket::bind(client_bind).await?;
    let (local, stop, worker) = start(client_bind, backend.local_addr()?, UdpConfig::default())?;

    client.send_to(b"first", local).await?;
    let (first, peer) = receive(&backend).await?;

    assert_eq!(first, b"first");

    let oversized = vec![42; 65_508];

    if local.is_ipv6() {
        client.send_to(&oversized, local).await?;
    } else {
        backend.send_to(&oversized, peer).await?;
    }

    client.send_to(b"next", local).await?;

    assert_eq!(receive(&backend).await?, (b"next".to_vec(), peer));

    backend.send_to(b"late", peer).await?;

    assert_eq!(receive(&client).await?, (b"late".to_vec(), local));

    stop.send_replace(true);

    timeout(WAIT, worker).await??;

    Ok(())
}

/// Receive a datagram and fail promptly if the socket never receives it.
async fn receive(socket: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
    let mut buf = [0; 128];
    let (len, peer) = timeout(WAIT, socket.recv_from(&mut buf)).await??;

    Ok((buf.get(..len).ok_or(io::ErrorKind::InvalidData)?.to_vec(), peer))
}

/// Start the same forwarding loop used by both serving backends.
fn start(
    bind: &str,
    target: SocketAddr,
    limits: UdpConfig,
) -> io::Result<(SocketAddr, watch::Sender<bool>, JoinHandle<()>)> {
    let mut settings = test_utilities::settings()?;
    settings.limits = limits;
    settings.fallback = Some(target.to_string().into());
    start_with(bind, settings)
}

/// Launch a listener with explicit lifecycle state for shutdown tests.
fn start_with(bind: &str, settings: Settings) -> io::Result<(SocketAddr, watch::Sender<bool>, JoinHandle<()>)> {
    let socket = UdpSocket::from_std(socket::bind(bind)?)?;
    let local = socket.local_addr()?;
    let (stop, shutdown) = watch::channel(false);
    let task = tokio::spawn(relay::run(socket, Arc::new(settings), shutdown));

    Ok((local, stop, task))
}
