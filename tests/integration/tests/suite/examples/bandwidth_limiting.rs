// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional test for the bandwidth-limiting example.
//!
//! The example paces HTTP bodies per source address and TCP payloads per
//! connection. Both listeners run from the example file.

use std::{
    collections::HashMap,
    io::{Read as _, Write as _},
    net::{Shutdown, TcpStream},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use praxis_test_utils::{
    bind_unique_port, free_port, http_get, start_backend_with_shutdown, start_full_proxy, wait_for_tcp,
};

/// Example burst plus half a second at 1_000_000 bytes per second.
const PACED_BYTES: usize = 65_536 + 500_000;

/// Lower bound for the half-second pace, with room for scheduling noise.
const MIN_PACE: Duration = Duration::from_millis(400);

#[test]
fn bandwidth_limiting_example_paces_http_and_tcp() {
    let body = "x".repeat(PACED_BYTES);
    let http_backend = start_backend_with_shutdown(&body);
    let (tcp_backend, origin) = tcp_origin();
    let http_port = free_port();
    let tcp_port = free_port();
    let config = super::load_example_config(
        "traffic-management/bandwidth-limiting.yaml",
        http_port,
        HashMap::from([
            ("127.0.0.1:8082", tcp_port),
            ("127.0.0.1:3000", http_backend.port()),
            ("127.0.0.1:3001", tcp_backend),
        ]),
    );

    let _proxy = start_full_proxy(&config);
    wait_for_tcp(&format!("127.0.0.1:{http_port}"));
    wait_for_tcp(&format!("127.0.0.1:{tcp_port}"));

    let started = Instant::now();
    let (status, response) = http_get(&format!("127.0.0.1:{http_port}"), "/", None);
    let http_elapsed = started.elapsed();
    assert_eq!(status, 200, "paced HTTP download should succeed");
    assert_eq!(response.len(), PACED_BYTES, "the full HTTP body should arrive");
    assert!(
        http_elapsed >= MIN_PACE,
        "HTTP per_ip download of {PACED_BYTES} bytes at 1000000 bytes/sec with a 65536 byte burst \
         should take about half a second, elapsed {http_elapsed:?}"
    );

    let (upload_start, download_end) = exchange(tcp_port);
    let (upload_end, download_start) = origin.join().expect("TCP origin thread");
    let upload = upload_end.duration_since(upload_start);
    let download = download_end.duration_since(download_start);
    assert!(upload >= MIN_PACE, "TCP upload must be paced: {upload:?}");
    assert!(download >= MIN_PACE, "TCP download must be paced: {download:?}");
}

/// Receive the full upload before starting an independent download.
fn tcp_origin() -> (u16, JoinHandle<(Instant, Instant)>) {
    let (listener, port) = bind_unique_port();
    let thread = std::thread::spawn(move || {
        let mut upload = vec![0; PACED_BYTES];
        loop {
            let (mut stream, _) = listener.accept().expect("accept TCP client");
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
            if stream.read(&mut upload[..1]).unwrap() == 0 {
                continue; // TCP readiness probe.
            }
            stream.read_exact(&mut upload[1..]).unwrap();
            let upload_end = Instant::now();
            assert!(
                upload.iter().all(|byte| *byte == 7),
                "the origin receives the upload payload"
            );
            let download = vec![9; PACED_BYTES];
            let download_start = Instant::now();
            stream.write_all(&download).unwrap();
            return (upload_end, download_start);
        }
    });
    (port, thread)
}

/// Send the upload, then receive the origin's independent payload.
fn exchange(port: u16) -> (Instant, Instant) {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("TCP connect");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut payload = vec![7; PACED_BYTES];
    let upload_start = Instant::now();
    stream.write_all(&payload).expect("TCP upload");
    stream.shutdown(Shutdown::Write).expect("shutdown write");
    stream.read_exact(&mut payload).expect("TCP download");
    let download_end = Instant::now();
    assert!(
        payload.iter().all(|byte| *byte == 9),
        "the client receives the download payload"
    );
    (upload_start, download_end)
}
