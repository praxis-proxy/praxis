// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Partial uploads prove pre-read participation before the client sends EOF.

use std::{
    io::{BufRead as _, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    sync::{Arc, mpsc},
    time::Duration,
};

use super::{
    BodyAccess, BodyMode, BufReader, Bytes, Config, FilterAction, FilterError, FilterFactory, FilterRegistry,
    HttpFilter, HttpFilterContext, parse_status, start_proxy_with_registry,
};

/// Complete-body rewrite limited to the inspection endpoint.
struct ScopedUppercase;

#[async_trait::async_trait]
impl HttpFilter for ScopedUppercase {
    fn name(&self) -> &'static str {
        "scoped_uppercase"
    }

    async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(128) }
    }

    fn request_body_applies(&self, request: &praxis_filter::Request) -> bool {
        request.method == http::Method::POST && request.uri.path() == "/inspect"
    }

    fn needs_request_context(&self) -> bool {
        true
    }

    async fn on_request_body(
        &self,
        _: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }
        if let Some(bytes) = body {
            assert_eq!(
                bytes.len(),
                6,
                "matching requests must expose the aggregate before routing"
            );
            *bytes = Bytes::from(bytes.to_ascii_uppercase());
        }
        Ok(FilterAction::Continue)
    }
}

#[test]
fn request_body_participation_forwards_nonmatching_prefix_before_eof()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    split_upload("/upload", b"abcdef", true)
}

#[test]
fn request_body_participation_buffers_matching_request_before_routing()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    split_upload("/inspect", b"ABCDEF", false)
}

/// Hold the upload tail until upstream receipt proves streaming or buffering.
fn split_upload(path: &str, expected: &[u8], bypass: bool) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let proxy_port = praxis_test_utils::free_port();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let backend = listener.local_addr()?;
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let (mut socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(&mut socket);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            if line == "\r\n" {
                break;
            }
        }
        let mut prefix = [0; 3];
        reader.read_exact(&mut prefix)?;
        tx.send(prefix).map_err(std::io::Error::other)?;
        let mut tail = [0; 3];
        reader.read_exact(&mut tail)?;
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")?;
        Ok([prefix, tail].concat())
    });
    let config = Config::from_yaml(&format!(
        r#"
listeners:
  - name: test
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [incoming]
filter_chains:
  - name: incoming
    filters:
      - filter: scoped_uppercase
      - filter: router
        routes:
          - path_prefix: "{path}"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["{backend}"]
insecure_options:
  allow_private_endpoints: true
"#
    ))?;
    let mut registry = FilterRegistry::with_builtins();
    registry.register(
        "scoped_uppercase",
        FilterFactory::Http(Arc::new(|_| Ok(Box::new(ScopedUppercase)))),
    )?;
    let proxy = start_proxy_with_registry(&config, &registry);
    let mut client = TcpStream::connect(proxy.addr())?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        client,
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabc"
    )?;
    if bypass {
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5))?,
            *b"abc",
            "upstream must receive the prefix before the tail exists"
        );
    } else {
        assert!(
            matches!(
                rx.recv_timeout(Duration::from_millis(150)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "matching requests must not reach upstream before the tail is sent"
        );
    }
    client.write_all(b"def")?;
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    assert_eq!(parse_status(&response), 200, "{response}");
    assert_eq!(
        worker.join().map_err(|_panic| "backend worker panicked")??,
        expected,
        "upstream must receive the expected complete body"
    );
    Ok(())
}
