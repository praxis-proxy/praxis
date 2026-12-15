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

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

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
