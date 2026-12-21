// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Client-visible outcomes when a bounded `StreamBuffer` response filter
//! rejects at end of stream.
//!
//! A bounded buffered translation can reject the whole response once the
//! final body chunk has been inspected, but the proxy has usually already
//! committed the upstream status line downstream — a split-delivery upstream
//! (headers flushed, pause, then the body) leaves the client with a truncated
//! `200` instead of the rejection. The downstream response header is held
//! until the buffered body is safe to commit, so a late rejection still
//! replaces the status, headers, and body.

use std::sync::Arc;
#[cfg(not(feature = "hyper"))]
use std::{
    io::{Read as _, Write as _},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use praxis_core::config::Config;
use praxis_filter::{BodyAccess, BodyMode, FilterAction, FilterError, HttpFilter, HttpFilterContext, Rejection};
use praxis_test_utils::{
    Backend, custom_filter_yaml, free_port, http_send, parse_body, parse_status, start_full_proxy_with_registry,
    wait_for_tcp,
};

/// Response-side `StreamBuffer` probe that either rejects at end of stream
/// with a fixed envelope or releases the rewritten body.
struct ResponseBodyProbe {
    /// Reject at end of stream instead of releasing.
    reject: bool,
    /// Body delivered at end of stream (rejection body or rewritten success).
    body: Bytes,
}

#[async_trait]
impl HttpFilter for ResponseBodyProbe {
    fn name(&self) -> &'static str {
        "response_body_probe"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional)
    }

    fn response_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer {
            max_bytes: Some(65_536),
        }
    }

    async fn on_response(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    async fn on_response_body(
        &self,
        _ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }
        if self.reject {
            return Ok(FilterAction::Reject(
                Rejection::status(599)
                    .with_header("content-type", "text/plain")
                    .with_body(self.body.clone()),
            ));
        }
        *body = Some(self.body.clone());
        Ok(FilterAction::Release)
    }
}

fn probe_registry(reject: bool, body: &str) -> praxis_filter::FilterRegistry {
    let body = Bytes::copy_from_slice(body.as_bytes());
    let mut registry = praxis_filter::FilterRegistry::with_builtins();
    registry
        .register(
            "response_body_probe",
            praxis_filter::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(ResponseBodyProbe {
                    reject,
                    body: body.clone(),
                }))
            })),
        )
        .unwrap();
    registry
}

fn probe_config(backend_port: u16) -> Config {
    Config::from_yaml(&custom_filter_yaml(free_port(), backend_port, "response_body_probe")).unwrap()
}

/// Response-side `StreamBuffer` probe that releases exactly what it buffered.
///
/// Unlike [`ResponseBodyProbe`], it never replaces the body, so bytes that
/// leak in from a failed upstream attempt reach the client verbatim.
#[cfg(not(feature = "hyper"))]
struct PassthroughReleaseProbe;

#[cfg(not(feature = "hyper"))]
#[async_trait]
impl HttpFilter for PassthroughReleaseProbe {
    fn name(&self) -> &'static str {
        "passthrough_release_probe"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional)
    }

    fn response_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer {
            max_bytes: Some(65_536),
        }
    }

    async fn on_response(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    async fn on_response_body(
        &self,
        _ctx: &mut HttpFilterContext<'_>,
        _body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if end_of_stream {
            return Ok(FilterAction::Release);
        }
        Ok(FilterAction::Continue)
    }
}

#[cfg(not(feature = "hyper"))]
fn passthrough_registry() -> praxis_filter::FilterRegistry {
    let mut registry = praxis_filter::FilterRegistry::with_builtins();
    registry
        .register(
            "passthrough_release_probe",
            praxis_filter::FilterFactory::Http(Arc::new(|_| Ok(Box::new(PassthroughReleaseProbe)))),
        )
        .unwrap();
    registry
}

/// Probe config with a cluster that retries connection resets.
#[cfg(not(feature = "hyper"))]
fn retry_probe_config(proxy_port: u16, backend_port: u16) -> Config {
    Config::from_yaml(&format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: passthrough_release_probe
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: "backend"
      - filter: load_balancer
        clusters:
          - name: "backend"
            endpoints:
              - "127.0.0.1:{backend_port}"
            retry_policy:
              max_retries: 3
              retriable_conditions: [reset]
              backoff:
                base_interval_ms: 1
                max_interval_ms: 5
insecure_options:
  allow_private_endpoints: true
"#
    ))
    .unwrap()
}

/// First connection: a chunked 200 head plus one partial chunk, then a TCP
/// reset. Every later connection serves a complete chunked body.
#[cfg(not(feature = "hyper"))]
fn partial_then_reset_backend() -> (u16, std::thread::JoinHandle<()>) {
    let (listener, port) = praxis_test_utils::bind_unique_port();
    let handle = std::thread::spawn(move || {
        let mut connection = 0_u32;
        while let Ok((mut stream, _)) = listener.accept() {
            connection += 1;
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("backend timeout");
            let mut request = [0_u8; 4096];
            let size = stream.read(&mut request).expect("read proxy request");
            if connection == 1 && request[..size].starts_with(b"GET /echo ") {
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nparti\r\n",
                    )
                    .expect("write partial response");
                // Let the proxy read the partial chunk before the reset lands.
                std::thread::sleep(Duration::from_millis(100));
                reset_connection(stream);
                continue;
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\nclean-retry-body\r\n0\r\n\r\n")
                .expect("write complete response");
            return;
        }
    });
    (port, handle)
}

/// Close `stream` with a TCP RST instead of a FIN, by setting
/// `SO_LINGER` to zero before dropping it.
#[cfg(not(feature = "hyper"))]
fn reset_connection(stream: std::net::TcpStream) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .expect("tokio runtime for the resetting backend");
    let _entered = runtime.enter();
    stream.set_nonblocking(true).expect("non-blocking backend socket");
    let stream = tokio::net::TcpStream::from_std(stream).expect("register backend socket");
    stream.set_zero_linger().expect("set SO_LINGER to zero");
    drop(stream);
}

#[cfg(not(feature = "hyper"))]
#[test]
fn stream_buffer_retry_does_not_prepend_the_failed_attempt_partial_body() {
    // The held response header keeps the failed attempt replaceable, so the
    // proxy retries after the upstream resets mid-body. The retry must start
    // from a clean buffer: the client receives exactly the retried attempt's
    // body, not the failed attempt's partial bytes in front of it.
    let (backend_port, backend_thread) = partial_then_reset_backend();
    let proxy_port = free_port();
    let config = retry_probe_config(proxy_port, backend_port);
    let registry = passthrough_registry();
    let proxy = start_full_proxy_with_registry(&config, &registry);
    wait_for_tcp(proxy.addr());

    let raw = http_send(proxy.addr(), REQUEST);
    assert_eq!(parse_status(&raw), 200, "body: {}", parse_body(&raw));
    assert_eq!(
        parse_body(&raw),
        "clean-retry-body",
        "the retried body must not carry the failed attempt's partial bytes: {raw:?}"
    );

    backend_thread.join().expect("backend should exit");
    drop(proxy);
}

/// The request the probe exchanges translate.
const REQUEST: &str = "GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

// Only the Pingora backend holds the downstream response header; Hyper
// commits the upstream status line when its headers flush, so the
// rejection-replacement cases run on Pingora alone. The success path below
// stays in both suites.
#[cfg(not(feature = "hyper"))]
#[test]
fn stream_buffer_reject_at_eos_replaces_split_delivery_headers() {
    // The upstream flushes its 200 chunked header, pauses, and only then
    // sends the body: the header is committed before the filter sees end of
    // stream. The held header keeps the exchange replaceable, so the client
    // must receive the rejection envelope, not a truncated 200.
    let backend = Backend::chunked(vec!["chunk-one".to_owned()])
        .chunk_delay(Duration::from_millis(300))
        .start_with_shutdown();
    let config = probe_config(backend.port());
    let registry = probe_registry(true, "late-rejection");
    let proxy = start_full_proxy_with_registry(&config, &registry);
    wait_for_tcp(proxy.addr());

    let raw = http_send(proxy.addr(), REQUEST);
    assert_eq!(parse_status(&raw), 599, "body: {}", parse_body(&raw));
    assert_eq!(parse_body(&raw), "late-rejection");
}

#[cfg(not(feature = "hyper"))]
#[test]
fn stream_buffer_reject_at_eos_replaces_whole_delivery() {
    // Headers and body arrive together: the whole task batch fails before
    // anything is written, and the rejection envelope is delivered.
    let backend = Backend::chunked(vec!["chunk-one".to_owned()]).start_with_shutdown();
    let config = probe_config(backend.port());
    let registry = probe_registry(true, "late-rejection");
    let proxy = start_full_proxy_with_registry(&config, &registry);
    wait_for_tcp(proxy.addr());

    let raw = http_send(proxy.addr(), REQUEST);
    assert_eq!(parse_status(&raw), 599, "body: {}", parse_body(&raw));
    assert_eq!(parse_body(&raw), "late-rejection");
}

#[test]
fn stream_buffer_release_at_eos_still_delivers_the_rewritten_body() {
    // The held header must not delay or corrupt the success path: a released
    // body flushes the header and the client sees the rewritten 200 body.
    let backend = Backend::fixed("original-body").start_with_shutdown();
    let config = probe_config(backend.port());
    let registry = probe_registry(false, "replaced-body");
    let proxy = start_full_proxy_with_registry(&config, &registry);
    wait_for_tcp(proxy.addr());

    let raw = http_send(proxy.addr(), REQUEST);
    assert_eq!(parse_status(&raw), 200, "body: {}", parse_body(&raw));
    assert_eq!(parse_body(&raw), "replaced-body");
}
