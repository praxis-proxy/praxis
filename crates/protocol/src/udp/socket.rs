// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Listener datagram I/O retaining the destination for the return path.

use std::{io, net::SocketAddr, sync::Arc};

use tokio::net::UdpSocket;

// -----------------------------------------------------------------------------
// Datagram I/O
// -----------------------------------------------------------------------------

/// Both endpoints of one downstream exchange, including the receiving interface.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Flow {
    /// Kernel interface index used for source selection on a wildcard socket.
    pub interface: u32,
    /// Address contacted on this listener.
    pub local: SocketAddr,
    /// Downstream sender and return destination.
    pub remote: SocketAddr,
}

/// Configure packet information before publishing a bound listener.
pub(super) fn bind(address: &str) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(address)?;
    socket.set_nonblocking(true)?;
    let local = socket.local_addr()?;

    #[cfg(target_os = "linux")]
    if super::pktinfo::required(local) {
        super::pktinfo::enable(&socket)?;
    }

    #[cfg(not(target_os = "linux"))]
    if local.ip().is_unspecified() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use a concrete UDP listener IP on this platform",
        ));
    }

    Ok(socket)
}

/// Receive one whole message or a length exceeding the operator's limit.
pub(super) async fn receive(
    socket: &mut Arc<UdpSocket>,
    local: SocketAddr,
    buffer: &mut [u8],
) -> io::Result<(usize, Flow)> {
    #[cfg(target_os = "linux")]
    if super::pktinfo::required(local) {
        return socket
            .async_io(tokio::io::Interest::READABLE, || {
                super::pktinfo::receive(socket, local, buffer)
            })
            .await;
    }

    let (size, remote) = datagram_socket::DatagramSocketRecvExt::recv_from(socket, buffer).await?;

    Ok((
        size,
        Flow {
            interface: 0,
            local,
            remote,
        },
    ))
}

/// Return a reply from the original destination address without queueing on congestion.
pub(super) fn reply(socket: &UdpSocket, flow: Flow, bytes: &[u8]) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    if flow.interface != 0 {
        return super::pktinfo::reply(socket, flow, bytes);
    }

    socket.try_send_to(bytes, flow.remote)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
pub(super) mod tests {
    //! Socket tests and test utilities for UDP relay suites.

    use std::{
        io,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use tokio::{net::UdpSocket, time::timeout};

    use super::{bind, receive, reply};

    // -----------------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------------

    /// Bound a missing reply rather than hanging the test.
    const WAIT: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn concrete_udp_tracks_both_address_families() -> io::Result<()> {
        exchange(bind("127.0.0.1:0")?, Ipv4Addr::LOCALHOST.into(), "127.0.0.1:0").await?;

        if ipv6_loopback_available()? {
            exchange(bind("[::1]:0")?, Ipv6Addr::LOCALHOST.into(), "[::1]:0").await?;
        }

        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_pktinfo_selects_original_address_including_dual_stack() -> io::Result<()> {
        let alias = Ipv4Addr::new(127, 0, 0, 2).into();
        exchange(bind("0.0.0.0:0")?, alias, "127.0.0.1:0").await?;

        if ipv6_loopback_available()? {
            exchange(bind("[::]:0")?, Ipv6Addr::LOCALHOST.into(), "[::1]:0").await?;
            let wildcard = bind("[::]:0")?;

            if !nix::sys::socket::getsockopt(&wildcard, nix::sys::socket::sockopt::Ipv6V6Only)? {
                exchange(wildcard, alias, "127.0.0.1:0").await?;
            }
        }

        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_concrete_broadcast_is_discarded() -> io::Result<()> {
        let broadcast = Ipv4Addr::new(127, 255, 255, 255);
        let client = UdpSocket::bind("127.0.0.1:0").await?;

        match client.connect((broadcast, 9)).await {
            Ok(()) => {
                tracing::debug!("loopback prefix does not classify 127.255.255.255 as broadcast");
                return Ok(());
            },
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {},
            Err(err) => return Err(err),
        }

        client.set_broadcast(true)?;

        assert_discarded_broadcast("127.255.255.255:0", broadcast, &client).await?;

        if ipv6_loopback_available()? {
            let wildcard = std::net::UdpSocket::bind("[::]:0")?;

            if !nix::sys::socket::getsockopt(&wildcard, nix::sys::socket::sockopt::Ipv6V6Only)? {
                assert_discarded_broadcast("[::ffff:127.255.255.255]:0", broadcast, &client).await?;
            }
        }

        Ok(())
    }

    #[tokio::test]
    async fn cancelling_receive_leaves_socket_usable() -> io::Result<()> {
        let mut listener = Arc::new(UdpSocket::from_std(bind("127.0.0.1:0")?)?);
        let local = listener.local_addr()?;
        let mut buffer = [0; 1];

        if timeout(Duration::from_millis(10), receive(&mut listener, local, &mut buffer))
            .await
            .is_ok()
        {
            return Err(io::Error::other("UDP receive completed without a packet"));
        }

        let client = UdpSocket::bind("127.0.0.1:0").await?;

        client.send_to(&[], local).await?;
        let (size, flow) = timeout(WAIT, receive(&mut listener, local, &mut buffer)).await??;

        assert_eq!(size, 0);
        assert_eq!(flow.remote, client.local_addr()?);

        Ok(())
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// The IPv4 sender can target native IPv4 and mapped IPv4 listeners.
    #[cfg(target_os = "linux")]
    async fn assert_discarded_broadcast(binding: &str, broadcast: Ipv4Addr, client: &UdpSocket) -> io::Result<()> {
        let mut listener = Arc::new(UdpSocket::from_std(bind(binding)?)?);
        let local = listener.local_addr()?;

        client.send_to(b"broadcast", (broadcast, local.port())).await?;
        let result = timeout(WAIT, receive(&mut listener, local, &mut [0; 32])).await?;

        assert_eq!(result.err().map(|err| err.kind()), Some(io::ErrorKind::InvalidData));

        Ok(())
    }

    /// Exercise the independently compiled socket module without starting the relay.
    async fn exchange(bound: std::net::UdpSocket, destination: IpAddr, client_bind: &str) -> io::Result<()> {
        let mut listener = Arc::new(UdpSocket::from_std(bound)?);
        let local = listener.local_addr()?;
        let destination = SocketAddr::new(destination, local.port());
        let client = UdpSocket::bind(client_bind).await?;
        let peer = client.local_addr()?;

        client.send_to(b"query", destination).await?;
        let mut buffer = [0; 32];
        let (size, flow) = timeout(WAIT, receive(&mut listener, local, &mut buffer)).await??;

        assert_eq!(buffer.get(..size), Some(b"query".as_slice()));
        assert_eq!(flow.local.ip().to_canonical(), destination.ip());
        assert_eq!(flow.remote.ip().to_canonical(), peer.ip());
        assert_eq!(flow.remote.port(), peer.port());

        listener.writable().await?;

        assert_eq!(reply(&listener, flow, b"answer")?, 6);

        let (reply_size, source) = timeout(WAIT, client.recv_from(&mut buffer)).await??;

        assert_eq!(source, destination);
        assert_eq!(buffer.get(..reply_size), Some(b"answer".as_slice()));

        Ok(())
    }

    /// Check IPv6 loopback availability without suppressing unrelated socket errors.
    pub(in crate::udp) fn ipv6_loopback_available() -> io::Result<bool> {
        match std::net::UdpSocket::bind("[::1]:0") {
            Ok(_) => Ok(true),
            Err(err) if matches!(err.kind(), io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported) => Ok(false),
            #[cfg(target_os = "linux")]
            Err(err) if err.raw_os_error() == Some(nix::libc::EAFNOSUPPORT) => Ok(false),
            Err(err) => Err(err),
        }
    }
}
