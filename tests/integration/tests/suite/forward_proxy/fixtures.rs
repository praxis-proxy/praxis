// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! HTTP/1 and access-log helpers shared by the forward-proxy test binaries.

use std::{
    io::Write as _,
    net::TcpStream,
    path::Path,
    time::{Duration, Instant},
};

use praxis_test_utils::RequestLog;

/// Poll the access log until it holds `count` records.
pub(super) fn wait_for_records(log: &Path, count: usize) -> Vec<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let records = read_records(log).unwrap_or_default();
        if records.len() >= count || Instant::now() > deadline {
            return records;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// The access records written so far, `None` before the file exists.
pub(super) fn read_records(log: &Path) -> Option<Vec<serde_json::Value>> {
    let text = std::fs::read_to_string(log).ok()?;
    Some(
        text.lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect(),
    )
}

/// Read only the CONNECT head so no tunnel bytes are consumed.
pub(super) fn send_connect_head(proxy: &str, target: &str) -> (TcpStream, praxis_test_utils::H1Response) {
    let mut stream = TcpStream::connect(proxy).expect("connect to proxy");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(stream, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
    let mut reader = std::io::BufReader::with_capacity(1, &mut stream);
    let head = praxis_test_utils::read_h1_response(&mut reader, true, 0, |_| Ok(()));
    assert!(head.abort.is_none(), "incomplete CONNECT response head");
    (stream, head)
}

/// A complete `200 OK` from a recording backend.
pub(super) fn ok_response() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
}

/// The complete requests a recording backend has received so far.
pub(super) fn recorded(log: &RequestLog) -> Vec<praxis_test_utils::RecordedRequest> {
    log.lock().unwrap().clone()
}
