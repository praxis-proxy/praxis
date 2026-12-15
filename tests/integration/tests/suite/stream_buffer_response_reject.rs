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

use std::{sync::Arc, time::Duration};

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

/// The request the probe exchanges translate.
const REQUEST: &str = "GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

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
