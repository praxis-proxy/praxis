// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Port allocation utilities for integration tests.

use std::{
    collections::HashSet,
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{LazyLock, Mutex, PoisonError},
};

// -----------------------------------------------------------------------------
// Statics
// -----------------------------------------------------------------------------

/// Process-wide set of allocated ports.
static ALLOCATED_PORTS: LazyLock<Mutex<HashSet<u16>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

// -----------------------------------------------------------------------------
// Port Allocation
// -----------------------------------------------------------------------------

/// Bind to an OS-assigned port that is not already in the
/// process-wide allocation set, then register it.
///
/// # Panics
///
/// Panics if a unique port cannot be bound after 256 attempts.
pub fn bind_unique_port() -> (TcpListener, u16) {
    for _ in 0..256 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        if ALLOCATED_PORTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(port)
        {
            return (listener, port);
        }
    }
    panic!("failed to bind a unique port after 256 attempts");
}

/// Like [`bind_unique_port`] but on `ip`, for a backend that must answer on
/// a specific local address.
///
/// # Panics
///
/// Panics if a unique port cannot be bound after 256 attempts.
pub fn bind_unique_port_on(ip: std::net::IpAddr) -> (TcpListener, u16) {
    for _ in 0..256 {
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        if ALLOCATED_PORTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(port)
        {
            return (listener, port);
        }
    }
    panic!("failed to bind a unique port on {ip} after 256 attempts");
}

/// A held port that keeps its [`TcpListener`] open until dropped or released.
///
/// Call [`release`] to drop the listener and obtain the
/// port number just before starting the server under test.
///
/// [`release`]: PortGuard::release
pub struct PortGuard {
    /// The allocated port number.
    port: u16,

    /// Held listener that prevents port reuse until dropped.
    _listener: TcpListener,
}

impl PortGuard {
    /// The allocated port number.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Consume the guard, releasing the held listener so the
    /// port can be rebound by the server under test.
    pub fn release(self) -> u16 {
        self.port
    }
}

impl std::fmt::Display for PortGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.port)
    }
}

/// Allocate a free port using OS-assigned binding.
pub fn free_port() -> u16 {
    let (_listener, port) = bind_unique_port();
    port
}

/// Like [`free_port`] but returns a [`PortGuard`].
pub fn free_port_guard() -> PortGuard {
    let (listener, port) = bind_unique_port();
    PortGuard {
        port,
        _listener: listener,
    }
}

// -----------------------------------------------------------------------------
// IPv6
// -----------------------------------------------------------------------------

/// Attempt to bind to `[::1]:0`. Returns `true` if IPv6
/// loopback is available in this environment.
pub fn ipv6_available() -> bool {
    TcpListener::bind("[::1]:0").is_ok()
}

/// Allocate a free port on the IPv6 loopback interface.
///
/// # Panics
///
/// Panics if binding to `[::1]:0` fails (caller must check
/// [`ipv6_available`] first).
pub fn free_port_v6() -> u16 {
    for _ in 0..256 {
        let port = TcpListener::bind("[::1]:0").unwrap().local_addr().unwrap().port();
        if ALLOCATED_PORTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(port)
        {
            return port;
        }
    }
    panic!("failed to bind a unique IPv6 port after 256 attempts");
}

/// A loopback address that refuses every connection for as long as the
/// returned socket lives.
///
/// The address is the local end of an established loopback connection: the
/// port stays reserved, so no other test can start listening on it, and a
/// connect to it is refused on Linux and macOS alike. A port that is bound
/// but not listening does not do: Linux refuses a connect to it, but macOS
/// lets the connect hang until it times out.
///
/// The socket binds its port before connecting. Linux lets a later connect
/// reuse a port that a connect chose for itself as its own source port, so a
/// connect to this address could pick it and connect to itself instead of
/// being refused. It never reuses an explicitly bound port that way.
///
/// # Panics
///
/// Panics if the loopback connection cannot be made.
#[expect(clippy::unwrap_used, reason = "test utility panics on failure")]
pub fn refusing_addr() -> (TcpStream, SocketAddr) {
    use socket2::{Domain, Protocol, Socket, Type};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    socket.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
    socket.connect(&listener.local_addr().unwrap().into()).unwrap();
    let socket = TcpStream::from(socket);
    drop(listener.accept().unwrap());
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

// -----------------------------------------------------------------------------
// Accepting
// -----------------------------------------------------------------------------

/// Accept one connection on `listener` and return it in blocking mode.
///
/// A backend that polls a nonblocking listener (so it can notice a stop
/// flag) and then reads or writes the accepted socket with timeouts needs
/// this. On macOS and the BSDs an accepted socket inherits `O_NONBLOCK` from
/// its listener, where Linux's does not, so without it every read or write
/// that cannot finish at once fails with `WouldBlock` (os error 35) on macOS
/// only. A `WouldBlock` from the accept itself is returned as is, for the
/// caller's polling loop.
///
/// # Errors
///
/// Returns the accept error, or the error clearing nonblocking mode.
pub fn accept_blocking(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    let (stream, peer) = listener.accept()?;
    stream.set_nonblocking(false)?;
    Ok((stream, peer))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn accepted_sockets_block_whatever_the_listener_mode() {
        let (listener, port) = bind_unique_port();
        listener.set_nonblocking(true).unwrap();
        let _client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (stream, _peer) = loop {
            match accept_blocking(&listener) {
                Ok(accepted) => break accepted,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                Err(error) => panic!("accept: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_millis(50)))
            .unwrap();

        let started = std::time::Instant::now();
        let error = io::Read::read(&mut &stream, &mut [0_u8; 1]).unwrap_err();
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(40),
            "a blocking read waits for its timeout instead of failing at once: {error}"
        );
    }

    #[test]
    fn a_refusing_address_refuses_promptly() {
        let (_reserved, addr) = refusing_addr();
        let started = std::time::Instant::now();
        let error = TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3)).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused, "{error}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "the refusal must be immediate"
        );
    }

    #[test]
    fn bind_unique_port_returns_distinct_ports() {
        let (listener_a, port_a) = bind_unique_port();
        let (listener_b, port_b) = bind_unique_port();

        assert_ne!(port_a, 0, "first port should be non-zero");
        assert_ne!(port_b, 0, "second port should be non-zero");
        assert_ne!(port_a, port_b, "two calls should return distinct ports");

        assert_ne!(
            listener_a.local_addr().unwrap().port(),
            0,
            "first listener should be bound to a valid port"
        );
        assert_ne!(
            listener_b.local_addr().unwrap().port(),
            0,
            "second listener should be bound to a valid port"
        );
    }
}
