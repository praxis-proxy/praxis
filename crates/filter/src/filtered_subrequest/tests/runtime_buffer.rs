// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Header-selected buffering over a streaming transport.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::oneshot,
};

use super::{callout_registry, drain, dual_limit_executor, routed_chain_yaml};
use crate::{BodyAccess, BodyMode, BodyRequirement, FilterAction, FilterError, HttpFilter, HttpFilterContext};

const REPLACEMENT: &[u8] = b"replacement";

struct Rewrite {
    whole: Arc<AtomicUsize>,
    release: bool,
}

#[async_trait::async_trait]
impl HttpFilter for Rewrite {
    fn name(&self) -> &'static str {
        "test_runtime_buffer"
    }

    async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(BodyRequirement::Optional)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if ctx.response_header.as_deref().is_some_and(|r| r.status == 404) {
            ctx.set_response_body_mode(BodyMode::StreamBuffer { max_bytes: Some(5) });
        }
        Ok(FilterAction::Continue)
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if matches!(ctx.response_body_mode, BodyMode::StreamBuffer { .. }) {
            if self.release && !end_of_stream {
                return Ok(FilterAction::Release);
            }
            if end_of_stream && body.is_some() {
                assert_eq!(body.as_deref(), Some(b"1234".as_slice()));
                assert_eq!(ctx.response_body_bytes, 4);
                self.whole.fetch_add(1, Ordering::SeqCst);
                *body = Some(Bytes::from_static(REPLACEMENT));
            }
        }
        Ok(FilterAction::Continue)
    }
}

/// Keep EOF under test control independently of the first data chunk.
async fn upstream(first: &'static [u8]) -> (SocketAddr, oneshot::Sender<&'static [u8]>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (release, wait) = oneshot::channel::<&[u8]>();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _read = socket.read(&mut [0_u8; 8192]).await.unwrap();
        socket
            .write_all(b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        socket.write_all(first).await.unwrap();
        if let Ok(last) = wait.await {
            let _result = socket.write_all(last).await;
        }
    });
    (addr, release)
}

async fn open(
    addr: SocketAddr,
    release: bool,
    buffered_limit: usize,
    stream_limit: usize,
) -> (Box<dyn crate::StreamingResponseBody>, Arc<AtomicUsize>) {
    let mut registry = callout_registry();
    let whole = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&whole);
    registry
        .register(
            "test_runtime_buffer",
            crate::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(Rewrite {
                    whole: Arc::clone(&observed),
                    release,
                }))
            })),
        )
        .unwrap();
    let mut entries =
        serde_yaml::from_str::<Vec<crate::FilterEntry>>(&routed_chain_yaml(addr, "- filter: test_runtime_buffer\n"))
            .unwrap();
    let pipeline = Arc::new(crate::FilterPipeline::build(&mut entries, &registry).unwrap());
    let request = crate::SubRequest {
        method: http::Method::GET,
        uri: http::Uri::from_static("/"),
        headers: http::HeaderMap::new(),
        body: Bytes::new(),
    };
    let executor = dual_limit_executor(buffered_limit, stream_limit);
    let response = Box::pin(executor.run(
        &pipeline,
        &request,
        crate::RequestExtensions::default(),
        Instant::now() + Duration::from_secs(5),
    ))
    .await
    .unwrap();
    let crate::CalloutResponse::Streaming { response, body } = response else {
        panic!("expected streaming transport")
    };
    assert_eq!(response.status, 404);
    (body, whole)
}

#[tokio::test]
async fn complete_entity_replaces_original_only_at_eof() {
    let (addr, release) = upstream(b"2\r\n12\r\n").await;
    let (mut body, whole) = open(addr, false, 32, 32).await;
    let mut pending = Box::pin(body.next_chunk());
    tokio::time::timeout(Duration::from_millis(25), &mut pending)
        .await
        .expect_err("no bytes until the complete entity arrives");
    release.send(b"2\r\n34\r\n0\r\n\r\n").unwrap();
    assert_eq!(pending.await.unwrap().as_deref(), Some(REPLACEMENT));
    assert!(body.next_chunk().await.unwrap().is_none());
    assert_eq!(whole.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn explicit_release_delivers_the_prefix_before_eof() {
    let (addr, release) = upstream(b"2\r\n12\r\n").await;
    let (mut body, whole) = open(addr, true, 2, 32).await;
    assert_eq!(body.next_chunk().await.unwrap().as_deref(), Some(b"12".as_slice()));
    release.send(b"2\r\n34\r\n0\r\n\r\n").unwrap();
    assert_eq!(drain(&mut body).await.unwrap(), b"34");
    assert_eq!(whole.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn raw_and_transformed_limits_apply_before_the_first_output() {
    for (first, last, buffered_limit, streaming_limit, expected_limit, completions) in [
        (b"6\r\n123456\r\n".as_slice(), b"0\r\n\r\n".as_slice(), 32, 32, 5, 0),
        (b"2\r\n12\r\n", b"2\r\n34\r\n0\r\n\r\n", 3, 32, 3, 0),
        (b"2\r\n12\r\n", b"2\r\n34\r\n0\r\n\r\n", 32, 10, 10, 1),
    ] {
        let (addr, release) = upstream(first).await;
        let (mut body, whole) = open(addr, false, buffered_limit, streaming_limit).await;
        release.send(last).unwrap();
        let error = body.next_chunk().await.unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<crate::filtered_subrequest::CalloutResponseTooLarge>()
                .unwrap()
                .limit,
            expected_limit
        );
        assert!(body.next_chunk().await.unwrap().is_none());
        assert_eq!(whole.load(Ordering::SeqCst), completions);
    }
}

#[tokio::test]
async fn truncated_entity_never_reaches_the_whole_body_hook() {
    let (addr, release) = upstream(b"2\r\n12\r\n").await;
    let (mut body, whole) = open(addr, false, 32, 32).await;
    drop(release);
    body.next_chunk()
        .await
        .expect_err("an incomplete entity fails the stream");
    assert_eq!(whole.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn deadline_discards_partial_input() {
    let (addr, _withheld) = upstream(b"2\r\n12\r\n").await;
    let (mut body, whole) = open(addr, false, 32, 32).await;
    let err = body.next_chunk().await.unwrap_err();
    assert_eq!(
        err.downcast_ref::<crate::StreamTerminationCause>(),
        Some(&crate::StreamTerminationCause::DeadlineExceeded)
    );
    assert_eq!(whole.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cancel_discards_partial_input() {
    let (addr, _withheld) = upstream(b"2\r\n12\r\n").await;
    let (mut body, whole) = open(addr, false, 32, 32).await;
    tokio::time::timeout(Duration::from_millis(25), body.next_chunk())
        .await
        .expect_err("the partial entity is still buffered");
    body.cancel().await;
    assert!(body.next_chunk().await.unwrap().is_none());
    assert_eq!(whole.load(Ordering::SeqCst), 0);
}
