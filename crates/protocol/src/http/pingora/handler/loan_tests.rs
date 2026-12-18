// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Filter hooks return every lent request field, on return, on
//! unwind, and on cancellation.
//!
//! An unwinding hook leaves its call the way a cancelled `.await` does:
//! without running the code after the call. These tests drive the real
//! boundaries and check the request context afterwards.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::{panic::AssertUnwindSafe, sync::Arc};

use bytes::Bytes;
use futures::FutureExt as _;
use http::{HeaderName, HeaderValue};
use praxis_filter::{
    BodyAccess, FilterAction, FilterEntry, FilterError, FilterFactory, FilterPipeline, FilterRegistry, FilterResultSet,
    HttpFilter, HttpFilterContext, Request, Response, TrustedHeaderMutation,
};

use super::{
    super::context::PingoraRequestCtx, request_filter::terminal_responses::run_parent_terminal_body_filters,
    response_body_filter::run_response_body, response_trailer_filter::filter_trailers,
};

#[tokio::test]
async fn pending_upload_returns_lent_state_and_counts_the_chunk_once() {
    let pipeline = probe_pipeline(AtEndOfStream::Pend);
    let mut ctx = Box::pin(lent_ctx(&pipeline)).await;
    let mut body = Some(Bytes::from_static(b"upload"));
    {
        let mut call = std::pin::pin!(super::request_body_filter::run_request_body(
            &pipeline, &mut body, true, &mut ctx
        ));
        assert!(futures::poll!(call.as_mut()).is_pending());
    }
    assert_restored(&ctx, 0);
    assert_eq!(ctx.request_body_bytes, 6);
    drop(ctx);
}

#[tokio::test]
async fn pending_response_head_returns_lent_state() {
    let pipeline = probe_pipeline(AtEndOfStream::Pend);
    let mut ctx = Box::pin(lent_ctx(&pipeline)).await;
    let mut head = ok_response();
    {
        let mut call = std::pin::pin!(super::response_filter::run_response_filters(
            &pipeline, &mut ctx, &mut head
        ));
        assert!(futures::poll!(call.as_mut()).is_pending());
    }
    assert_restored(&ctx, 0);
    drop(ctx);
}

#[tokio::test]
async fn response_body_returns_lent_state_on_return_and_unwind() {
    let pipeline = unwinding_pipeline();
    let mut ctx = Box::pin(lent_ctx(&pipeline)).await;

    run_response_body(&pipeline, &mut Some(Bytes::from_static(b"abc")), false, &mut ctx)
        .await
        .unwrap();
    assert_restored(&ctx, 3);

    let unwound = AssertUnwindSafe(run_response_body(
        &pipeline,
        &mut Some(Bytes::from_static(b"de")),
        true,
        &mut ctx,
    ))
    .catch_unwind()
    .await;
    assert!(unwound.is_err(), "the end-of-stream hook unwinds");
    assert_restored(&ctx, 5);
    drop(ctx);
}

#[tokio::test]
async fn response_body_returns_lent_state_when_cancelled() {
    let pipeline = probe_pipeline(AtEndOfStream::Pend);
    let mut ctx = Box::pin(lent_ctx(&pipeline)).await;
    let mut body = Some(Bytes::from_static(b"de"));

    {
        let mut call = std::pin::pin!(run_response_body(&pipeline, &mut body, true, &mut ctx));
        assert!(
            futures::poll!(call.as_mut()).is_pending(),
            "the end-of-stream hook awaits"
        );
    }

    assert_restored(&ctx, 2);
    drop(ctx);
}

#[tokio::test]
async fn terminal_body_returns_lent_state_on_return_and_unwind() {
    let pipeline = unwinding_pipeline();
    let mut ctx = Box::pin(lent_ctx(&pipeline)).await;
    let resp = ok_response();

    run_parent_terminal_body_filters(&pipeline, &mut ctx, &resp, &mut Some(Bytes::from_static(b"abc")), false)
        .await
        .unwrap();
    assert_restored(&ctx, 3);

    let unwound = AssertUnwindSafe(run_parent_terminal_body_filters(
        &pipeline,
        &mut ctx,
        &resp,
        &mut Some(Bytes::from_static(b"de")),
        true,
    ))
    .catch_unwind()
    .await;
    assert!(unwound.is_err(), "the end-of-stream hook unwinds");
    assert_restored(&ctx, 5);
    drop(ctx);
}

#[tokio::test]
async fn trailers_keep_what_the_final_body_hook_wrote() {
    let pipeline = probe_pipeline(AtEndOfStream::Return);
    let mut ctx = Box::pin(lent_ctx(&pipeline)).await;

    filter_trailers(&pipeline, &mut http::HeaderMap::new(), &mut ctx)
        .await
        .unwrap();

    assert_restored(&ctx, 0);
    drop(ctx);
}

#[tokio::test]
async fn trailers_unmark_pending_when_the_final_body_hook_unwinds() {
    let pipeline = unwinding_pipeline();
    let mut ctx = Box::pin(lent_ctx(&pipeline)).await;

    let unwound = AssertUnwindSafe(filter_trailers(&pipeline, &mut http::HeaderMap::new(), &mut ctx))
        .catch_unwind()
        .await;

    assert!(unwound.is_err(), "the synthetic end-of-stream hook unwinds");
    assert!(
        ctx.extensions.get::<praxis_filter::ResponseTrailersPending>().is_none(),
        "the trailers-pending marker does not outlive the final body call"
    );
    assert_restored(&ctx, 0);
    drop(ctx);
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Router and load balancer (for a real endpoint lease), then a body hook
/// that records its own state and unwinds at end of stream.
pub(super) fn unwinding_pipeline() -> FilterPipeline {
    probe_pipeline(AtEndOfStream::Unwind)
}

/// Router and load balancer, then a body hook that records its own state
/// and then does `at_end_of_stream` on the final call.
fn probe_pipeline(at_end_of_stream: AtEndOfStream) -> FilterPipeline {
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "unwind_probe",
            FilterFactory::Http(Arc::new(move |_| Ok(Box::new(EndOfStreamProbe { at_end_of_stream })))),
        )
        .unwrap();
    let mut entries: Vec<FilterEntry> = serde_yaml::from_str(
        r#"
- filter: router
  routes: [{path_prefix: "/", cluster: backend}]
- filter: load_balancer
  clusters: [{name: backend, endpoints: ["127.0.0.1:9"]}]
- filter: unwind_probe
"#,
    )
    .unwrap();
    FilterPipeline::build(&mut entries, &registry).unwrap()
}

/// A request context after the request phase, holding every field a
/// response-body filter context takes.
pub(super) async fn lent_ctx(pipeline: &FilterPipeline) -> PingoraRequestCtx {
    let mut ctx = PingoraRequestCtx {
        request_snapshot: Some(Request {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: http::HeaderMap::new(),
        }),
        response_header_snapshot: Some(ok_response()),
        ..PingoraRequestCtx::default()
    };
    {
        let mut loan = ctx.lend_filter_context(pipeline, None).unwrap();
        let action = pipeline.execute_http_request(&mut loan.context).await.unwrap();
        assert!(matches!(action, FilterAction::Continue), "the request phase continues");
    }
    assert!(ctx.endpoint_lease.is_some(), "the load balancer reserves an endpoint");
    ctx.extensions.insert(7_u32);
    ctx.filter_metadata.insert("kept", "yes").unwrap();
    ctx.filter_state.insert(usize::MAX, Box::new(11_i32));
    ctx.pre_read_mutations.push(TrustedHeaderMutation::Set(
        HeaderName::from_static("x-kept"),
        HeaderValue::from_static("1"),
    ));
    ctx.rewritten_path = Some("/kept".to_owned());
    ctx.structured_metadata.insert("kept".to_owned(), serde_json::json!(1));
    ctx
}

/// Every field lent for the body hooks is back on `ctx`.
pub(super) fn assert_restored(ctx: &PingoraRequestCtx, response_body_bytes: u64) {
    assert_eq!(ctx.cluster.as_deref(), Some("backend"), "cluster");
    assert!(ctx.upstream.is_some(), "upstream");
    assert!(ctx.endpoint_lease.is_some(), "endpoint_lease");
    assert_eq!(ctx.attempted_endpoints.len(), 1, "attempted_endpoints");
    assert_eq!(ctx.extensions.get::<u32>(), Some(&7), "extensions");
    assert_eq!(ctx.filter_metadata.get("kept"), Some("yes"), "filter_metadata");
    assert!(ctx.filter_state.contains_key(&usize::MAX), "filter_state");
    assert_eq!(ctx.pre_read_mutations.len(), 1, "pre_read_mutations");
    assert_eq!(ctx.rewritten_path.as_deref(), Some("/kept"), "rewritten_path");
    assert!(ctx.structured_metadata.contains_key("kept"), "structured_metadata");
    assert!(ctx.structured_metadata.contains_key("hook"), "hook structured_metadata");
    assert!(ctx.filter_results.contains_key("unwind_probe"), "filter_results");
    assert_eq!(
        ctx.cached_executed_filter_indices,
        [true, true, true],
        "executed indices"
    );
    assert_eq!(ctx.cached_body_done_indices.len(), 3, "body_done indices");
    assert_eq!(ctx.response_body_bytes, response_body_bytes, "response_body_bytes");
}

/// The response head the body hooks run against.
fn ok_response() -> Response {
    Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    }
}

/// What the probe's end-of-stream call does after recording its state.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AtEndOfStream {
    /// Return `Continue`.
    Return,
    /// Unwind.
    Unwind,
    /// Await forever, so only cancellation ends the call.
    Pend,
}

/// Response-body filter that records state, then acts per [`AtEndOfStream`].
struct EndOfStreamProbe {
    /// What the end-of-stream call does.
    at_end_of_stream: AtEndOfStream,
}

#[async_trait::async_trait]
impl HttpFilter for EndOfStreamProbe {
    fn name(&self) -> &'static str {
        "unwind_probe"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        self.on_response_body(ctx, &mut None, true).await
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional)
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        self.on_response_body(ctx, body, end_of_stream).await
    }

    fn response_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional)
    }

    async fn on_response_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        _body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        ctx.structured_metadata
            .insert("hook".to_owned(), serde_json::json!(true));
        ctx.filter_results.insert("unwind_probe", FilterResultSet::new());
        let unwind = end_of_stream && self.at_end_of_stream == AtEndOfStream::Unwind;
        assert!(!unwind, "body hook unwinds at end of stream");
        if end_of_stream && self.at_end_of_stream == AtEndOfStream::Pend {
            std::future::pending::<()>().await;
        }
        Ok(FilterAction::Continue)
    }
}
