// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Bound the real Pingora process's graceful shutdown, without a metrics recorder.

use std::{
    io::{self, BufReader, Read as _, Write as _},
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};

use praxis_test_utils::{
    PraxisProcess, accept_blocking, bind_unique_port, free_port, read_h1_response, read_http_request,
    simple_proxy_yaml, start_tcp_echo_backend,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Local socket deadline, independent of the proxy's drain window.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time for an idle proxy to exit, below the previous five-second sleep.
const IDLE_EXIT: Duration = Duration::from_secs(4);

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
#[cfg_attr(coverage, ignore = "the instrumented child process can deadlock at exit")]
fn idle_keepalive_waits_only_for_the_readiness_handoff() -> io::Result<()> {
    let (mut proxy, mut client, mut upstream) = in_flight_request(30, 1)?;
    finish_request(&mut upstream, &mut client)?;

    client.set_nonblocking(true)?;
    assert!(
        matches!(client.peek(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "an idle HTTP/1 keep-alive connection must still be open before SIGTERM"
    );

    let start = Instant::now();
    proxy.signal("TERM");
    assert_clean_exit(&mut proxy, IDLE_EXIT);
    assert!(
        start.elapsed() >= Duration::from_secs(1),
        "even an idle server must honor the readiness delay"
    );
    Ok(())
}

#[test]
#[cfg_attr(coverage, ignore = "the instrumented child process can deadlock at exit")]
fn request_can_finish_more_than_five_seconds_after_sigterm() -> io::Result<()> {
    let (mut proxy, mut client, mut upstream) = in_flight_request(20, 0)?;

    proxy.signal("TERM");
    assert!(
        proxy.wait_for_exit(Duration::from_secs(6)).is_none(),
        "the server cut off the request at the old five-second cap"
    );

    finish_request(&mut upstream, &mut client)?;
    assert_clean_exit(&mut proxy, IDLE_EXIT);
    Ok(())
}

#[test]
#[cfg_attr(coverage, ignore = "the instrumented child process can deadlock at exit")]
fn stalled_request_uses_one_full_drain_window_after_handoff() -> io::Result<()> {
    let (mut proxy, _client, _upstream) = in_flight_request(3, 3)?;

    let start = Instant::now();
    proxy.signal("TERM");
    assert_clean_exit(&mut proxy, Duration::from_secs(8));
    assert!(
        start.elapsed() >= Duration::from_secs(6),
        "the three-second readiness handoff must leave three seconds for the request"
    );
    Ok(())
}

#[test]
#[cfg_attr(coverage, ignore = "the instrumented child process can deadlock at exit")]
fn sigint_skips_the_handoff_and_request_drain() -> io::Result<()> {
    let (mut proxy, _client, _upstream) = in_flight_request(20, 10)?;

    proxy.signal("INT");
    assert_clean_exit(&mut proxy, IDLE_EXIT);
    Ok(())
}

#[test]
#[cfg_attr(coverage, ignore = "the instrumented child process can deadlock at exit")]
fn tcp_session_keeps_forwarding_until_it_closes() -> io::Result<()> {
    let upstream = start_tcp_echo_backend();
    let addr = format!("127.0.0.1:{}", free_port());
    let yaml = format!(
        "runtime: {{threads: 2}}
insecure_options: {{allow_private_upstreams: true}}
listeners:
  - name: stream
    address: '{addr}'
    protocol: tcp
    upstream: '127.0.0.1:{upstream}'
"
    );
    let mut proxy = PraxisProcess::spawn(&yaml, &addr);
    let mut client = connect(&addr)?;
    assert_echo(&mut client, b"before")?;

    proxy.signal("TERM");
    assert!(
        proxy.wait_for_exit(Duration::from_secs(1)).is_none(),
        "the open TCP session must hold the drain"
    );
    assert_echo(&mut client, b"after")?;
    drop(client);
    assert_clean_exit(&mut proxy, IDLE_EXIT);
    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Connect to a local listener with bounded reads and writes.
fn connect(addr: &str) -> io::Result<TcpStream> {
    let address = addr
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let client = TcpStream::connect_timeout(&address, IO_TIMEOUT)?;
    client.set_read_timeout(Some(IO_TIMEOUT))?;
    client.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(client)
}

/// Hold the response until the test releases it, after confirming the request reached the backend.
fn in_flight_request(timeout: u64, delay: u64) -> io::Result<(PraxisProcess, TcpStream, TcpStream)> {
    let (listener, backend) = bind_unique_port();
    listener.set_nonblocking(true)?;
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let yaml = format!(
        "{}\nruntime: {{threads: 2}}\nshutdown_timeout_secs: {timeout}\nshutdown_drain_delay_secs: {delay}\n",
        simple_proxy_yaml(port, backend)
    );
    let proxy = PraxisProcess::spawn(&yaml, &addr);
    let mut client = connect(&addr)?;
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")?;

    let started = Instant::now();
    let mut upstream = loop {
        match accept_blocking(&listener) {
            Ok((stream, _peer)) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && started.elapsed() < IO_TIMEOUT => {
                thread::sleep(Duration::from_millis(10));
            },
            Err(error) => return Err(error),
        }
    };
    upstream.set_read_timeout(Some(IO_TIMEOUT))?;
    upstream.set_write_timeout(Some(IO_TIMEOUT))?;
    read_http_request(&mut upstream);
    Ok((proxy, client, upstream))
}

/// Verify the full downstream reply while leaving the HTTP/1.1 connection open.
fn finish_request(upstream: &mut TcpStream, client: &mut TcpStream) -> io::Result<()> {
    upstream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")?;
    let mut body = Vec::new();
    let response = read_h1_response(&mut BufReader::new(client), false, 4, |chunk| body.write_all(chunk));
    assert_eq!(response.status, Some(200), "missing response headers");
    assert_eq!(response.abort, None, "response aborted during shutdown");
    assert_eq!(body, b"done", "the full response must reach the client");
    Ok(())
}

/// Confirm that the same TCP connection still forwards both ways.
fn assert_echo(client: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    let mut reply = vec![0; message.len()];
    client.write_all(message)?;
    client.read_exact(&mut reply)?;
    assert_eq!(reply, message, "TCP reply must survive the drain");
    Ok(())
}

/// Reap the process even if it missed the deadline.
fn assert_clean_exit(proxy: &mut PraxisProcess, limit: Duration) {
    let (status, killed) = proxy.wait_or_kill(limit);
    assert!(
        !killed && status.success(),
        "expected clean exit within {limit:?}, got {status}"
    );
}
