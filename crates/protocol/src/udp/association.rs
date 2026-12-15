// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Connected upstream association and its single reply reader.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use praxis_core::connectivity::{classify_ip, normalize_mapped_socket_addr, udp_unicast_ip};
use praxis_filter::{FilterPipeline, UdpCloseEvent};
use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, mpsc},
    time::{Instant, timeout},
};

use super::{
    Settings,
    socket::{self, Flow},
};

// -----------------------------------------------------------------------------
// Associations
// -----------------------------------------------------------------------------

/// A queued datagram owns its share of the listener's byte budget.
pub(super) struct Packet(pub Vec<u8>, pub OwnedSemaphorePermit);

/// State owned by a single connected socket worker.
pub(super) struct Worker {
    /// Pending process descriptor admission.
    pub admission: praxis_core::fd::Admission<'static>,
    /// Listener socket used for replies.
    pub downstream: Arc<UdpSocket>,
    /// Captured downstream route.
    pub flow: Flow,
    /// Process connection permit for this upstream socket.
    pub global: Option<OwnedSemaphorePermit>,
    /// The selecting generation receives the close event.
    pub pipeline: Arc<FilterPipeline>,
    /// Shared response scratch space, held only for nonblocking syscalls.
    pub scratch: Arc<Mutex<Vec<u8>>>,
    /// Stable settings.
    pub settings: Arc<Settings>,
}

impl Worker {
    /// Own the mailbox before spawning so cancellation before the first poll counts queued datagrams.
    pub(super) fn run(self, target: Arc<str>, queue: mpsc::Receiver<Packet>) -> impl Future<Output = ()> {
        let mut inbox = Inbox {
            first: None,
            queue,
            reason: "shutdown",
            settings: Arc::clone(&self.settings),
        };
        async move {
            inbox.first = inbox.queue.recv().await;

            if inbox.first.is_some() {
                let reason = self.forward(&target, &mut inbox).await;
                inbox.finish(reason).await;
            }
        }
    }

    /// Open the upstream socket only after the triggering datagram arrives and drive it to completion.
    async fn forward(mut self, target: &str, inbox: &mut Inbox) -> &'static str {
        let idle = Duration::from_millis(self.settings.limits.idle_timeout_ms.get());
        let (socket, peer) = match bounded_connect(idle, connect(target, &self.settings)).await {
            Ok(connected) => connected,
            Err(reason) => return reason,
        };

        self.admission.connected(true);
        let _global_permit = self.global.take();

        let mut summary = Summary {
            counts: [[0; 2]; 2],
            peer,
            reason: "shutdown",
            start: Instant::now(),
            worker: &self,
        };

        summary.run(&socket, inbox, idle).await;
        summary.reason
    }

    /// Read one datagram into shared scratch and immediately send or drop it.
    async fn forward_reply(&self, upstream: &UdpSocket) -> io::Result<Option<usize>> {
        // Cached readiness can complete immediately on each packet; give other workers their turn.
        tokio::task::coop::cooperative(upstream.readable()).await?;

        let mut bytes = self.scratch.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let size = match upstream.try_recv(&mut bytes) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            other => other?,
        };

        if size > self.settings.limits.max_datagram_bytes.get() {
            self.settings.discard("oversize_downstream");
            return Ok(None);
        }

        let packet = bytes.get(..size).ok_or(io::ErrorKind::InvalidData)?;
        let sent = socket::reply(&self.downstream, self.flow, packet);
        drop(bytes);

        if let Err(error) = &sent {
            self.settings.discard(if message_too_large(error) {
                "oversize_downstream"
            } else {
                "downstream_io"
            });
        }

        Ok(sent.ok())
    }
}

// -----------------------------------------------------------------------------
// Worker State
// -----------------------------------------------------------------------------

/// Count datagrams still awaiting a worker when setup fails or the worker is cancelled.
struct Inbox {
    /// First packet held while the upstream socket is being created.
    first: Option<Packet>,
    /// Bounded upstream queue.
    queue: mpsc::Receiver<Packet>,
    /// Why queued sends could not be processed.
    reason: &'static str,
    /// Listener drop counters.
    settings: Arc<Settings>,
}

impl Inbox {
    /// Close admission and count every remaining packet, including sends using previously reserved slots.
    async fn finish(mut self, reason: &'static str) {
        self.reason = reason;
        self.queue.close();

        while self.next().await.is_some() {
            self.settings.discard(reason);
        }
    }

    /// Send the triggering packet before receiving the rest of the mailbox.
    async fn next(&mut self) -> Option<Packet> {
        if let Some(first) = self.first.take() {
            return Some(first);
        }

        self.queue.recv().await
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        self.queue.close();

        if self.first.is_some() {
            self.settings.discard(self.reason);
        }

        while self.queue.try_recv().is_ok() {
            self.settings.discard(self.reason);
        }
    }
}

/// Lifetime counters and end reason for one established peer.
struct Summary<'worker> {
    /// Upstream and downstream packet and byte counts.
    counts: [[u64; 2]; 2],
    /// Connected return socket peer.
    peer: SocketAddr,
    /// Final close reason, including cancellation during shutdown.
    reason: &'static str,
    /// Time of socket creation.
    start: Instant,
    /// Worker whose socket is closing.
    worker: &'worker Worker,
}

impl Summary<'_> {
    /// Record successful traffic in this association and listener.
    fn progress(&mut self, upstream: bool, size: usize) {
        let [up, down] = &mut self.counts;
        let [packets, bytes] = if upstream { up } else { down };
        let size = u64::try_from(size).unwrap_or(u64::MAX);
        *packets = packets.saturating_add(1);
        *bytes = bytes.saturating_add(size);
        self.worker.settings.forwarded(upstream, size);
    }

    /// Refresh the idle deadline only when an entire packet was forwarded.
    async fn run(&mut self, socket: &UdpSocket, inbox: &mut Inbox, idle: Duration) {
        let mut activity = Instant::now();

        loop {
            let (upstream, result) = tokio::select! {
                () = tokio::time::sleep_until(activity + idle) => {
                    self.reason = "idle";
                    break;
                }
                packet = inbox.next() => {
                    let Some(Packet(bytes, _budget)) = packet else { break };
                    (true, self.send(socket, &bytes))
                }
                reply = self.worker.forward_reply(socket) => (false, reply),
            };

            match transfer_result(&self.worker.settings, upstream, result) {
                Ok(Some(sent)) => {
                    self.progress(upstream, sent);
                    activity = Instant::now();
                },
                Ok(None) => {},
                Err(reason) => {
                    self.reason = reason;
                    break;
                },
            }
        }
    }

    /// Drop a congested upstream send instead of replaying a queued datagram.
    fn send(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<Option<usize>> {
        match socket.try_send(bytes) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                self.worker.settings.discard("upstream_congestion");

                Ok(None)
            },
            result => result.map(Some),
        }
    }
}

impl Drop for Summary<'_> {
    fn drop(&mut self) {
        let [[packets_up, bytes_up], [packets_down, bytes_down]] = self.counts;
        self.worker.pipeline.close_udp(&UdpCloseEvent {
            bytes_down,
            bytes_up,
            cluster: self.worker.settings.cluster.as_deref(),
            duration: self.start.elapsed(),
            listener: &self.worker.settings.name,
            local: self.worker.flow.local,
            packets_down,
            packets_up,
            reason: self.reason,
            remote: self.worker.flow.remote,
            upstream: self.peer,
        });
    }
}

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

/// The kernel rejected one datagram for the outbound address family or path MTU.
fn message_too_large(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(nix::libc::EMSGSIZE)
    }
    #[cfg(not(unix))]
    {
        cfg!(windows) && error.raw_os_error() == Some(10_040) // WSAEMSGSIZE
    }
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

/// A failed send discarded a known datagram. A receive error can report an earlier asynchronous ICMP error.
fn transfer_result(
    settings: &Settings,
    sending: bool,
    result: io::Result<Option<usize>>,
) -> Result<Option<usize>, &'static str> {
    match result {
        Ok(sent) => Ok(sent),
        Err(error) if sending && message_too_large(&error) => {
            settings.discard("oversize_upstream");

            Ok(None)
        },
        Err(_) => {
            if sending {
                settings.discard("upstream_io");
            }

            Err("upstream_io")
        },
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::SocketAddr,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use tokio::{
        net::UdpSocket,
        sync::{Semaphore, mpsc},
        time::timeout,
    };

    use super::{Flow, Packet, Worker, bounded_connect, check_peers, connect};
    use crate::udp::test_utilities;

    #[tokio::test]
    async fn udp_mapped_peer_opens_an_ipv4_socket() -> io::Result<()> {
        let settings = test_utilities::settings()?;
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

    #[tokio::test]
    async fn udp_ready_reply_yields_when_its_worker_has_spent_its_budget() -> io::Result<()> {
        let downstream = UdpSocket::bind("127.0.0.1:0").await?;
        downstream.writable().await?;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let upstream = UdpSocket::bind("127.0.0.1:0").await?;
        let flow = Flow {
            interface: 0,
            local: downstream.local_addr()?,
            remote: peer.local_addr()?,
        };
        let worker = worker(flow, downstream, &Arc::new(Semaphore::new(1)))?;

        peer.send_to(b"r", upstream.local_addr()?).await?;
        upstream.readable().await?;

        let result = tokio::spawn(async move {
            while tokio::task::coop::has_budget_remaining() {
                tokio::task::consume_budget().await;
            }

            let mut reply = std::pin::pin!(worker.forward_reply(&upstream));
            assert!(
                futures::poll!(reply.as_mut()).is_pending(),
                "cached readiness must yield"
            );
            reply.await
        })
        .await??;

        assert_eq!(result, Some(1), "the pending reply must resume on the next poll");

        Ok(())
    }

    #[test]
    fn udp_socket_error_counts_only_a_discarded_send() -> io::Result<()> {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let settings = test_utilities::settings()?;

        let refused = || Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert_eq!(super::transfer_result(&settings, false, refused()), Err("upstream_io"));
        assert!(
            !metrics.render().contains("upstream_io"),
            "a receive error does not identify a discarded datagram"
        );

        assert_eq!(super::transfer_result(&settings, true, refused()), Err("upstream_io"));
        let rendered = metrics.render();
        assert!(
            rendered
                .lines()
                .any(|line| line.starts_with("praxis_udp_dropped_datagrams_total{")
                    && line.contains("upstream_io")
                    && line.ends_with(" 1")),
            "only the failed send discarded a datagram: {rendered}"
        );

        Ok(())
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
        let settings = test_utilities::settings()?;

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
        let settings = test_utilities::settings()?;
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

    #[tokio::test]
    async fn udp_association_expires_and_releases_return_socket() -> io::Result<()> {
        let downstream = UdpSocket::bind("127.0.0.1:0").await?;
        downstream.writable().await?;
        let client = UdpSocket::bind("127.0.0.1:0").await?;
        let backend = UdpSocket::bind("127.0.0.1:0").await?;
        let permits = Arc::new(Semaphore::new(1));
        let flow = Flow {
            interface: 0,
            local: downstream.local_addr()?,
            remote: client.local_addr()?,
        };
        let (sender, queue) = mpsc::channel(1);
        let budget = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .map_err(io::Error::other)?;
        sender.try_send(Packet(vec![42], budget)).map_err(io::Error::other)?;
        let task =
            tokio::spawn(worker(flow, downstream, &permits)?.run(backend.local_addr()?.to_string().into(), queue));

        let peer = timeout(Duration::from_secs(2), exchange(&backend, &client, flow.local)).await??;

        tokio::time::pause();

        tokio::time::advance(Duration::from_secs(61)).await;
        timeout(Duration::from_secs(2), task).await??;

        assert!(sender.is_closed());
        assert_eq!(permits.available_permits(), 1);

        let _released = UdpSocket::bind(peer).await?;

        Ok(())
    }

    #[tokio::test]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the reservation must span receiver closure to exercise a late send"
    )]
    async fn udp_first_packet_gets_specific_setup_drop_reason() -> io::Result<()> {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let downstream = UdpSocket::bind("127.0.0.1:0").await?;
        let flow = Flow {
            interface: 0,
            local: downstream.local_addr()?,
            remote: downstream.local_addr()?,
        };
        let permits = Arc::new(Semaphore::new(1));
        let (sender, queue) = mpsc::channel(2);
        let reserved = sender.try_reserve().map_err(io::Error::other)?;

        let task = tokio::spawn(worker(flow, downstream, &permits)?.run("127.0.0.1:0".into(), queue));
        tokio::task::yield_now().await;
        sender.try_send(queued_packet()?).map_err(io::Error::other)?;
        timeout(Duration::from_secs(2), sender.closed()).await?;
        reserved.send(queued_packet()?);
        timeout(Duration::from_secs(2), task).await??;

        assert_drop_count(&metrics.render(), "upstream_policy", 2);

        Ok(())
    }

    #[tokio::test]
    async fn udp_cancelled_before_first_poll_counts_queued_datagram() -> io::Result<()> {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let downstream = UdpSocket::bind("127.0.0.1:0").await?;
        let flow = Flow {
            interface: 0,
            local: downstream.local_addr()?,
            remote: downstream.local_addr()?,
        };
        let permits = Arc::new(Semaphore::new(1));
        let (sender, queue) = mpsc::channel(1);
        let work = worker(flow, downstream, &permits)?.run("127.0.0.1:0".into(), queue);
        sender.try_send(queued_packet()?).map_err(io::Error::other)?;

        drop(work);

        assert!(sender.is_closed());
        assert_eq!(permits.available_permits(), 1);
        assert_drop_count(&metrics.render(), "shutdown", 1);

        Ok(())
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Check listener-local drop accounting independently of metric label order.
    fn assert_drop_count(rendered: &str, reason: &str, count: usize) {
        let count = format!(" {count}");

        assert!(
            rendered
                .lines()
                .any(|line| line.starts_with("praxis_udp_dropped_datagrams_total{")
                    && line.contains(reason)
                    && line.ends_with(&count)),
            "{rendered}"
        );
    }

    /// Observe both directions through the worker's connected upstream peer.
    async fn exchange(backend: &UdpSocket, client: &UdpSocket, local: SocketAddr) -> io::Result<SocketAddr> {
        let mut buffer = [0; 16];
        let (size, peer) = backend.recv_from(&mut buffer).await?;

        assert_eq!(buffer.get(..size), Some([42].as_slice()));

        for reply in [b"".as_slice(), b"next".as_slice()] {
            backend.send_to(reply, peer).await?;
            let (length, address) = client.recv_from(&mut buffer).await?;

            assert_eq!(address, local);
            assert_eq!(buffer.get(..length), Some(reply));
        }

        Ok(peer)
    }

    /// Build one queued datagram with its listener byte permit.
    fn queued_packet() -> io::Result<Packet> {
        let budget = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .map_err(io::Error::other)?;

        Ok(Packet(vec![0], budget))
    }

    /// Build one worker without the listener dispatcher, retaining the caller's test permit.
    fn worker(flow: Flow, downstream: UdpSocket, permits: &Arc<Semaphore>) -> io::Result<Worker> {
        let settings = test_utilities::settings()?;

        Ok(Worker {
            admission: praxis_core::fd::try_admit().ok_or_else(|| io::Error::other("descriptor admission"))?,
            downstream: Arc::new(downstream),
            flow,
            global: Some(Arc::clone(permits).try_acquire_owned().map_err(io::Error::other)?),
            pipeline: settings.pipeline.load_full(),
            scratch: Arc::new(Mutex::new(vec![0; 32])),
            settings: Arc::new(settings),
        })
    }
}
