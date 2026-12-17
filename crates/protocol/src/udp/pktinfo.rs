// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Safe Linux packet information for source selection and broadcast rejection.

use std::{
    io::{self, IoSlice, IoSliceMut},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    os::fd::AsRawFd as _,
};

use nix::{
    libc,
    sys::socket::{self, ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, sockopt},
};
use tokio::net::UdpSocket;

use super::socket::Flow;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Control space required for both IP address families on a dual-stack socket.
const ANCILLARY_BYTES: usize = socket::cmsg_space::<libc::in_pktinfo>() + socket::cmsg_space::<libc::in6_pktinfo>();

// -----------------------------------------------------------------------------
// Packet Information
// -----------------------------------------------------------------------------

/// Request the destination address and interface for every incoming datagram.
pub(super) fn enable(socket: &std::net::UdpSocket) -> io::Result<()> {
    socket::setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;

    if socket.local_addr()?.is_ipv6() {
        socket::setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
    }

    Ok(())
}

/// Receive payload and ancillary metadata with one syscall.
pub(super) fn receive(socket: &UdpSocket, bound: SocketAddr, buffer: &mut [u8]) -> io::Result<(usize, Flow)> {
    let mut ancillary = Ancillary([0; ANCILLARY_BYTES]);
    let mut payload = [IoSliceMut::new(buffer)];
    let message = socket::recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut payload,
        Some(&mut ancillary.0),
        MsgFlags::MSG_DONTWAIT,
    )?;

    if message.cmsgs()?.any(|control| is_broadcast(&control)) {
        return Err(io::ErrorKind::InvalidData.into());
    }

    let remote = peer(message.address)?;
    let packet_destination = message
        .cmsgs()?
        .find_map(|metadata| destination(&metadata, bound.port()))
        .ok_or(io::ErrorKind::InvalidData)?;

    let (local, interface) = if bound.ip().is_unspecified() {
        packet_destination
    } else {
        (bound, 0)
    };
    let flow = Flow {
        interface,
        local,
        remote,
    };

    Ok((message.bytes, flow))
}

/// Supply the original destination IP on this outgoing packet.
pub(super) fn reply(socket: &UdpSocket, flow: Flow, bytes: &[u8]) -> io::Result<usize> {
    match flow.local {
        SocketAddr::V4(addr) => {
            let info = libc::in_pktinfo {
                ipi_addr: libc::in_addr { s_addr: 0 },
                ipi_ifindex: i32::try_from(flow.interface).map_err(|_overflow| io::ErrorKind::InvalidData)?,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from(*addr.ip()).to_be(),
                },
            };
            send(socket, flow.remote, bytes, ControlMessage::Ipv4PacketInfo(&info))
        },
        SocketAddr::V6(addr) => {
            let info = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: addr.ip().octets(),
                },
                ipi6_ifindex: flow.interface,
            };
            send(socket, flow.remote, bytes, ControlMessage::Ipv6PacketInfo(&info))
        },
    }
}

/// Wildcards need source selection. Linux also permits concrete IPv4 binds to directed broadcast addresses.
pub(super) fn required(local: SocketAddr) -> bool {
    local.ip().is_unspecified() || local.ip().to_canonical().is_ipv4()
}

// -----------------------------------------------------------------------------
// Ancillary Storage
// -----------------------------------------------------------------------------

/// Aligned storage for both IPv4 and IPv6 control messages on dual-stack Linux sockets.
#[repr(align(16))]
struct Ancillary([u8; ANCILLARY_BYTES]);

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Extract only destination metadata among the control messages the kernel supplied.
fn destination(control: &ControlMessageOwned, port: u16) -> Option<(SocketAddr, u32)> {
    if let ControlMessageOwned::Ipv4PacketInfo(info) = control {
        return Some((
            SocketAddr::from((Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)), port)),
            u32::try_from(info.ipi_ifindex).ok()?,
        ));
    }

    if let ControlMessageOwned::Ipv6PacketInfo(info) = control {
        let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
        let scope = if ip.is_unicast_link_local() {
            info.ipi6_ifindex
        } else {
            0
        };
        return Some((SocketAddrV6::new(ip, port, 0, scope).into(), info.ipi6_ifindex));
    }

    None
}

/// On broadcast packets the IP header destination differs from the local reply address.
fn is_broadcast(control: &ControlMessageOwned) -> bool {
    matches!(control, ControlMessageOwned::Ipv4PacketInfo(info) if info.ipi_spec_dst.s_addr != info.ipi_addr.s_addr)
}

/// Extract a socket peer reported by Linux for IPv4 or IPv6.
fn peer(address: Option<SockaddrStorage>) -> io::Result<SocketAddr> {
    address
        .and_then(|addr| {
            addr.as_sockaddr_in()
                .map(|inet| SocketAddr::from(*inet))
                .or_else(|| addr.as_sockaddr_in6().map(|inet| SocketAddr::from(*inet)))
        })
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Send one packet with source selection on the existing listener socket.
fn send(socket: &UdpSocket, peer: SocketAddr, bytes: &[u8], control: ControlMessage<'_>) -> io::Result<usize> {
    let remote = SockaddrStorage::from(peer);

    Ok(socket::sendmsg(
        socket.as_raw_fd(),
        &[IoSlice::new(bytes)],
        &[control],
        MsgFlags::MSG_DONTWAIT,
        Some(&remote),
    )?)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::{Ipv6Addr, SocketAddrV6},
    };

    use nix::{libc, sys::socket::ControlMessageOwned};

    use super::destination;

    #[test]
    fn udp_wildcard_destination_preserves_ipv6_link_local_scope() -> io::Result<()> {
        for (address, scope) in [("fe80::1234", 7), ("2001:db8::1", 0), ("::1", 0)] {
            let ip = address.parse::<Ipv6Addr>().map_err(io::Error::other)?;
            let info = ControlMessageOwned::Ipv6PacketInfo(libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr { s6_addr: ip.octets() },
                ipi6_ifindex: 7,
            });

            assert_eq!(
                destination(&info, 53),
                Some((SocketAddrV6::new(ip, 53, 0, scope).into(), 7))
            );
        }

        Ok(())
    }
}
