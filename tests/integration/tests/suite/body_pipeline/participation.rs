// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Partial uploads prove pre-read participation before the client sends EOF.

use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    sync::{Arc, mpsc},
    time::Duration,
};

use super::{
    BodyAccess, BodyMode, Bytes, Config, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter,
    HttpFilterContext, parse_status, start_proxy_with_registry,
};

/// Complete-body rewrite limited to the inspection endpoint.
struct ScopedUppercase {
    selected: bool,
}

#[async_trait::async_trait]
impl HttpFilter for ScopedUppercase {
    fn name(&self) -> &'static str {
        "scoped_uppercase"
    }

    async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn request_body_access(&self) -> BodyAccess {
        if self.selected {
            BodyAccess::None
        } else {
            BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Required)
        }
    }

    fn selected_upstream_request_body_access(&self) -> BodyAccess {
        if self.selected {
            BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Required)
        } else {
            BodyAccess::None
        }
    }

    async fn on_selected_upstream_request_body(
        &self,
        _: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<praxis_filter::SelectedUpstreamBodyOutcome, FilterError> {
        if let Some(bytes) = body {
            *bytes = Bytes::from(bytes.to_ascii_uppercase());
        }
        Ok(praxis_filter::SelectedUpstreamBodyOutcome::Continue)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(128) }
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
    split_upload("/upload", b"abcdef", b"abcdef", true, false)
}

#[test]
fn request_body_participation_buffers_matching_request_before_routing()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    split_upload("/inspect", b"abcdef", b"ABCDEF", false, false)
}

/// Hold the upload tail until upstream receipt proves streaming or buffering.
fn split_upload(
    path: &str,
    input: &[u8],
    expected: &[u8],
    bypass: bool,
    selected: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let proxy_port = praxis_test_utils::free_port();
    let spec = praxis_test_utils::PayloadSpec::padded(u64::try_from(input.len())?, expected, b"", b' ')
        .ok_or("invalid payload")?;
    let backend = praxis_test_utils::start_counting_backend(spec, "upload", 1024);
    let endpoint = format!("127.0.0.1:{}", backend.port);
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
        conditions:
          - when:
              methods: [POST]
              path: /inspect
      - filter: router
        routes:
          - path_prefix: "{path}"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["{endpoint}"]
insecure_options:
  allow_private_endpoints: true
"#
    ))?;
    let mut registry = FilterRegistry::with_builtins();
    registry.register(
        "scoped_uppercase",
        FilterFactory::Http(Arc::new(move |_| Ok(Box::new(ScopedUppercase { selected })))),
    )?;
    let proxy = start_proxy_with_registry(&config, &registry);
    let mut client = TcpStream::connect(proxy.addr())?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        client,
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        input.len()
    )?;
    client.write_all(input.get(..3).ok_or("missing prefix")?)?;
    if bypass {
        backend.first_byte.recv_timeout(Duration::from_secs(5))?;
    } else {
        assert!(
            matches!(
                backend.first_byte.recv_timeout(Duration::from_millis(150)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "matching requests must not reach upstream before the tail is sent"
        );
    }
    client.write_all(input.get(3..).ok_or("missing tail")?)?;
    let mut response = String::new();
    client.read_to_string(&mut response)?;
    assert_eq!(parse_status(&response), 200, "{response}");
    let receipt = backend.receipt.recv_timeout(Duration::from_secs(5))?;
    assert_eq!(
        receipt.bytes,
        u64::try_from(input.len())?,
        "upstream must receive the complete body"
    );
    assert_eq!(
        receipt.verified_bytes,
        u64::try_from(expected.len())?,
        "upstream must receive the expected bytes"
    );
    assert_eq!(receipt.abort, None, "request framing must complete");
    backend.join();
    Ok(())
}


#[test]
fn request_body_participation_selected_writer_does_not_buffer_or_reject_other_paths()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    split_upload("/upload", &[b'a'; 129], &[b'a'; 129], true, true)
}

#[test]
fn request_body_participation_selected_writer_still_buffers_matching_request()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    split_upload("/inspect", b"abcdef", b"ABCDEF", false, true)
}
