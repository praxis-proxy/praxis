// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Connected upstream association and its single reply reader.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use praxis_core::connectivity::{classify_ip, normalize_mapped_socket_addr, udp_unicast_ip};
use tokio::{net::UdpSocket, time::timeout};

use super::Settings;

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Cap lookup and setup together and retain the specific failure for queued datagrams.
async fn bounded_connect<Output, Setup>(idle: Duration, setup: Setup) -> Result<Output, &'static str>
where
    Setup: Future<Output = Result<Output, &'static str>>,
{
    timeout(idle.min(Duration::from_secs(5)), setup)
        .await
        .unwrap_or(Err("upstream_timeout"))
}

/// Validate the entire answer set, including answers that were not selected.
fn check_peers(addrs: &[SocketAddr], private: bool, restrict_endpoints: bool) -> Result<(), &'static str> {
    if addrs.iter().any(|addr| {
        let ip = classify_ip(&addr.ip()).normalized();
        addr.port() == 0
            || !udp_unicast_ip(ip)
            || (restrict_endpoints && praxis_core::config::is_ssrf_sensitive(&ip))
            || (!private && praxis_core::connectivity::is_private_upstream_ip(&ip))
    }) {
        return Err("upstream_policy");
    }

    if addrs.is_empty() {
        return Err("upstream_dns");
    }

    Ok(())
}

/// Restrict resolved destinations before connecting to the numeric peer.
async fn connect(target: &str, settings: &Settings) -> Result<(UdpSocket, SocketAddr), &'static str> {
    let addrs = praxis_core::connectivity::peer::resolve_addresses(target)
        .await
        .map_err(|_error| "upstream_dns")?;
    connect_resolved(&addrs, settings).await
}

/// Try eligible addresses in resolver order, stopping before the first payload is sent.
async fn connect_resolved(addrs: &[SocketAddr], settings: &Settings) -> Result<(UdpSocket, SocketAddr), &'static str> {
    check_peers(addrs, settings.private, settings.restrict_endpoints)?;

    for peer in addrs.iter().copied().map(normalize_mapped_socket_addr) {
        if let Ok(socket) = open_socket(peer).await {
            return Ok((socket, peer));
        }
    }

    Err("upstream_setup")
}

/// Open one return association with an ephemeral port in the peer's address family.
async fn open_socket(peer: SocketAddr) -> io::Result<UdpSocket> {
    let any = if peer.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let socket = UdpSocket::bind(SocketAddr::new(any, 0)).await?;
    socket.connect(peer).await?;
    socket.writable().await?;

    Ok(socket)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{io, net::SocketAddr, time::Duration};

    use tokio::net::UdpSocket;

    use super::{Settings, bounded_connect, check_peers, connect};

    #[tokio::test]
    async fn udp_mapped_peer_opens_an_ipv4_socket() -> io::Result<()> {
        let settings = Settings {
            private: true,
            restrict_endpoints: false,
        };
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let target = backend.local_addr()?;
        let mapped = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), target.port());
        let (socket, peer) = super::connect_resolved(&[mapped], &settings)
            .await
            .map_err(io::Error::other)?;

        assert_eq!(peer, target, "close events must identify the connected native peer");
        assert_eq!(socket.peer_addr()?, target, "mapped peers must use an IPv4 socket");

        Ok(())
    }

    #[test]
    fn udp_native_ipv6_peer_keeps_its_scope_and_flow_information() {
        let scoped = std::net::SocketAddrV6::new(std::net::Ipv6Addr::LOCALHOST, 53, 13, 7);
        let original = SocketAddr::V6(scoped);

        assert_eq!(super::normalize_mapped_socket_addr(original), original);
    }

    #[test]
    fn udp_nat64_answers_follow_both_permissions_and_unicast_policy() -> io::Result<()> {
        for (ip, private, restrict_endpoints, allowed) in [
            ("64:ff9b::127.0.0.1", true, true, false),
            ("64:ff9b::169.254.169.254", true, true, false),
            ("64:ff9b::0.0.0.1", true, true, false),
            ("64:ff9b::127.0.0.1", true, false, true),
            ("64:ff9b::127.0.0.1", false, false, false),
            ("64:ff9b::10.0.0.1", true, true, true),
            ("64:ff9b::10.0.0.1", false, true, false),
            ("64:ff9b::8.8.8.8", false, true, true),
            ("64:ff9b::0.0.0.0", true, false, false),
            ("64:ff9b::224.0.0.1", true, false, false),
            ("64:ff9b::255.255.255.255", true, false, false),
        ] {
            let peer = SocketAddr::new(ip.parse().map_err(io::Error::other)?, 53);
            let expected = if allowed { Ok(()) } else { Err("upstream_policy") };

            assert_eq!(check_peers(&[peer], private, restrict_endpoints), expected, "{ip}");
        }

        Ok(())
    }

    #[test]
    fn udp_validates_every_resolved_peer() -> io::Result<()> {
        let parse = |value: &str| value.parse::<SocketAddr>().map_err(io::Error::other);
        let public = parse("1.1.1.1:53")?;
        let mapped = parse("[::ffff:127.0.0.2]:53")?;
        let private = parse("10.0.0.3:53")?;
        let group = parse("224.0.0.5:53")?;
        let zero = parse("1.1.1.1:0")?;

        assert_eq!(check_peers(&[public, mapped], false, false), Err("upstream_policy"));
        assert_eq!(check_peers(&[public, mapped], true, true), Err("upstream_policy"));
        assert_eq!(check_peers(&[public, group], true, false), Err("upstream_policy"));
        assert_eq!(check_peers(&[public, zero], true, false), Err("upstream_policy"));
        assert_eq!(check_peers(&[], true, false), Err("upstream_dns"));
        check_peers(&[private], true, true).map_err(io::Error::other)?;

        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn udp_setup_preserves_failure_reasons() -> io::Result<()> {
        let settings = Settings {
            private: true,
            restrict_endpoints: false,
        };

        assert_eq!(connect("missing-port", &settings).await.err(), Some("upstream_dns"));
        assert_eq!(connect("127.0.0.1:0", &settings).await.err(), Some("upstream_policy"));

        let idle = Duration::from_secs(30);

        assert_eq!(
            bounded_connect::<(), _>(idle, std::future::pending()).await,
            Err("upstream_timeout")
        );
        assert_eq!(
            bounded_connect::<(), _>(idle, std::future::ready(Err("upstream_setup"))).await,
            Err("upstream_setup")
        );

        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_tries_next_validated_address_before_sending() -> io::Result<()> {
        let settings = Settings {
            private: true,
            restrict_endpoints: false,
        };
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let unusable = "[fe80::1%4294967295]:53"
            .parse::<SocketAddr>()
            .map_err(io::Error::other)?;

        assert_eq!(
            super::connect_resolved(&[unusable], &settings).await.err(),
            Some("upstream_setup")
        );

        let (_, peer) = super::connect_resolved(&[unusable, backend.local_addr()?], &settings)
            .await
            .map_err(io::Error::other)?;

        assert_eq!(peer, backend.local_addr()?);

        Ok(())
    }
}
