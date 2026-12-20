// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Loopback test utilities for UDP forwarding and readiness.

use std::{
    io::{self, ErrorKind},
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Space for every UDP payload accepted by an IPv4 or IPv6 socket.
const BUFFER_BYTES: usize = 65_535;

/// Interval between shutdown and readiness checks.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Readiness payload echoed by the fixture without entering its recording channel.
const READY: &[u8] = b"praxis-udp-fixture-ready";

/// Maximum wait for a test packet after the proxy is ready.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(3);

// -----------------------------------------------------------------------------
// Recording Backend
// -----------------------------------------------------------------------------

/// A bound recording backend. Tests choose when and how many replies it sends.
pub struct Backend {
    /// Received payloads and proxy source addresses, or a socket failure.
    pub packets: mpsc::Receiver<io::Result<(Vec<u8>, SocketAddr)>>,
    /// Socket used to send replies from the recorded endpoint.
    pub socket: UdpSocket,
    /// Shutdown signal for the receiving thread.
    stop: Arc<AtomicBool>,
    /// Joined when the fixture leaves scope.
    worker: Option<JoinHandle<()>>,
}

impl Backend {
    /// Start a backend on an ephemeral port of the requested interface.
    ///
    /// # Errors
    ///
    /// Returns socket setup and thread startup errors.
    pub fn bind(addr: &str) -> io::Result<Self> {
        let socket = socket(addr)?;
        socket.set_read_timeout(Some(POLL_INTERVAL))?;
        let reader = socket.try_clone()?;

        let (sender, packets) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let worker = std::thread::Builder::new().spawn(move || {
            if let Err(error) = record_packets(&reader, &sender, &stopping) {
                drop(sender.send(Err(error)));
            }
        })?;

        Ok(Self {
            packets,
            socket,
            stop,
            worker: Some(worker),
        })
    }

    /// Wait for the next forwarded datagram.
    ///
    /// # Errors
    ///
    /// Returns the backend's socket error or a receive deadline or disconnect error.
    pub fn next_packet(&self) -> io::Result<(Vec<u8>, SocketAddr)> {
        self.packets.recv_timeout(RECEIVE_TIMEOUT).map_err(io::Error::other)?
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take()
            && let Err(failure) = worker.join()
            && !std::thread::panicking()
        {
            std::panic::resume_unwind(failure);
        }
    }
}

// -----------------------------------------------------------------------------
// Loopback Sockets
// -----------------------------------------------------------------------------

/// Allocate an address for a test proxy, avoiding live TCP and UDP listeners.
///
/// # Errors
///
/// Returns UDP bind errors other than an occupied port.
///
/// # Panics
///
/// Panics if the shared TCP port allocator cannot allocate a port.
pub fn listener_addr() -> io::Result<SocketAddr> {
    loop {
        let addr = SocketAddr::from(([127, 0, 0, 1], crate::free_port()));
        match UdpSocket::bind(addr) {
            Ok(_) => return Ok(addr),
            Err(error) if error.kind() == ErrorKind::AddrInUse => {},
            Err(error) => return Err(error),
        }
    }
}

/// Receive one complete payload and its source address.
///
/// # Errors
///
/// Returns socket errors, including the configured receive timeout.
pub fn receive(socket: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
    let mut data = vec![0; BUFFER_BYTES];
    let (size, peer) = socket.recv_from(&mut data)?;
    data.truncate(size);

    Ok((data, peer))
}

/// Bind a socket with a bounded receive deadline.
///
/// # Errors
///
/// Returns bind and timeout configuration errors.
pub fn socket(address: &str) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address)?;
    socket.set_read_timeout(Some(RECEIVE_TIMEOUT))?;

    Ok(socket)
}

/// Wait until the proxy forwards a tagged request and its backend's reply.
///
/// # Errors
///
/// Returns socket setup, send and startup timeout errors.
pub fn wait_ready(addr: SocketAddr) -> io::Result<()> {
    wait_ready_checked(addr, || {})
}

/// Check the server thread before sending each UDP readiness probe.
pub(crate) fn wait_ready_checked(addr: SocketAddr, check: impl Fn()) -> io::Result<()> {
    let local = if addr.is_ipv4() { "127.0.0.1:0" } else { "[::1]:0" };
    let client = socket(local)?;
    client.set_read_timeout(Some(POLL_INTERVAL))?;

    let timeout = crate::net::wait::ready_timeout(crate::READY_TIMEOUT);
    let start = Instant::now();
    let mut response = [0; 64];
    loop {
        check();
        client.send_to(READY, addr)?;
        if client
            .recv_from(&mut response)
            .is_ok_and(|(size, peer)| peer == addr && response.get(..size) == Some(READY))
        {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                format!("no UDP round trip on {addr}"),
            ));
        }
    }
}

// -----------------------------------------------------------------------------
// Utility Functions
// -----------------------------------------------------------------------------

/// Echo readiness probes and record complete application packets until shutdown.
fn record_packets(
    reader: &UdpSocket,
    sender: &mpsc::Sender<io::Result<(Vec<u8>, SocketAddr)>>,
    stopping: &AtomicBool,
) -> io::Result<()> {
    let mut data = vec![0; BUFFER_BYTES];
    while !stopping.load(Ordering::Acquire) {
        match reader.recv_from(&mut data) {
            Ok((size, peer)) => {
                let packet = data
                    .get(..size)
                    .ok_or_else(|| io::Error::other("invalid UDP byte count"))?;
                if packet == READY {
                    reader.send_to(READY, peer)?;
                } else if sender.send(Ok((packet.to_vec(), peer))).is_err() {
                    break;
                }
            },
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {},
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_backend_records_empty_packets_and_answers_readiness() -> io::Result<()> {
        let backend = Backend::bind("127.0.0.1:0")?;
        let addr = backend.socket.local_addr()?;
        wait_ready(addr)?;

        let client = socket("127.0.0.1:0")?;
        client.send_to(&[], addr)?;

        assert_eq!(
            backend.next_packet()?,
            (Vec::new(), client.local_addr()?),
            "record only the client datagram"
        );
        Ok(())
    }
}
