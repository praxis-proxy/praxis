// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Response body filter execution.
//!
//! Backs Pingora's `response_body_filter` hook. Runs the pipeline's
//! response-body filters on each chunk, buffering or streaming per the
//! pipeline's [`BodyMode`].
//!
//! [`BodyMode`]: praxis_filter::BodyMode

use bytes::Bytes;
#[cfg(feature = "pingora")]
use pingora_proxy::Session;
use praxis_filter::{BodyMode, FilterAction, FilterPipeline, cancel_download_pace};
use tracing::{debug, error};

#[cfg(feature = "pingora")]
use super::request_filter::{record_downstream_close, run_response_until_downstream_closes};
use super::{
    super::context::PingoraRequestCtx,
    body_util::{
        accumulate_stream_buffer, check_body_size_limit, exceeds_body_ceiling, release_stream_buffer,
        suppress_stream_buffer_chunk,
    },
};

// -----------------------------------------------------------------------------
// Response Body Filters
// -----------------------------------------------------------------------------

/// Run body filters on a response body chunk.
///
/// A downstream that closes while a hook is pending cancels the hooks, and
/// the close is returned as a downstream error.
#[cfg(feature = "pingora")]
pub(super) async fn execute(
    session: &mut Session,
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<()> {
    let filtered = if ctx.connection_upgraded || !pipeline.body_capabilities().needs_response_body {
        run_response_body(pipeline, body, end_of_stream, ctx).await
    } else {
        let hooks = Box::pin(run_response_body(pipeline, body, end_of_stream, ctx));
        match run_response_until_downstream_closes(session, hooks).await {
            Ok(filtered) => filtered,
            Err(closed) => {
                record_downstream_close(ctx, &closed);
                return Err(closed);
            },
        }
    };
    filtered.map_err(|reason| pingora_core::Error::explain(pingora_core::ErrorType::InternalError, reason))
}

/// Run the end-of-stream body filters for a response whose upstream head
/// ended the stream.
///
/// Pingora delivers no body task after such a head, but filters get one
/// `end_of_stream` call for every response that can carry a body, as on the
/// hyper backend. The head reaches the client with the stream already ended,
/// so bytes a filter returns here cannot be sent and are dropped.
#[cfg(feature = "pingora")]
pub(super) async fn end_at_head(
    session: &mut Session,
    pipeline: &FilterPipeline,
    status: http::StatusCode,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<()> {
    let bodyless = ctx
        .request_snapshot
        .as_ref()
        .is_some_and(|request| praxis_filter::bodyless_response(status, &request.method));
    if bodyless {
        return Ok(());
    }
    let mut body = None;
    execute(session, pipeline, &mut body, true, ctx).await?;
    cancel_download_pace(&mut ctx.extensions);
    if let Some(dropped) = body.filter(|bytes| !bytes.is_empty()) {
        tracing::warn!(
            bytes = dropped.len(),
            "dropping response body bytes produced after the upstream ended the response at its head"
        );
    }
    Ok(())
}

/// Run body filters on a response body chunk; the backend-neutral core of
/// `execute`.
///
/// Download grants reserved here stay uncommitted. The protocol commits
/// them after Pingora sends the bytes, and refunds them when the write fails.
///
/// # Errors
///
/// Returns why the response must be aborted: a body over its limit, a
/// filter rejection or failure, or a missing request snapshot.
#[expect(clippy::too_many_lines, reason = "body filter dispatch")]
pub(in crate::http) async fn run_response_body(
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> Result<(), String> {
    if ctx.connection_upgraded {
        return Ok(());
    }

    let caps = pipeline.body_capabilities();

    if !caps.needs_response_body {
        mark_delivered_at_eos(ctx, end_of_stream);
        return Ok(());
    }

    let is_stream_buffer = matches!(ctx.response_body_mode, BodyMode::StreamBuffer { .. });

    // The global body_limits ceiling applies in every mode but SizeLimit,
    // which carries its own cap. StreamBuffer's buffering cap applies only
    // while accumulating; after Release, Stream still obeys this ceiling.
    // The projection does not mutate the counter; the filter pipeline below
    // is the accumulator. `None` is only reachable with allow_unbounded_body.
    if !matches!(ctx.response_body_mode, BodyMode::SizeLimit { .. })
        && exceeds_body_ceiling(pipeline.response_body_ceiling(), ctx.response_body_bytes, body.as_ref())
    {
        return Err("response body exceeds global body limit".to_owned());
    }

    match ctx.response_body_mode {
        BodyMode::SizeLimit { max_bytes } => {
            if check_body_size_limit(body.as_ref(), &mut ctx.response_body_bytes, max_bytes) {
                return Err("response body exceeds maximum size".to_owned());
            }
            mark_delivered_at_eos(ctx, end_of_stream);
            return Ok(());
        },

        BodyMode::StreamBuffer { max_bytes } if !ctx.response_body_released => {
            if accumulate_stream_buffer(body, &mut ctx.response_body_buffer, end_of_stream, max_bytes) {
                return Err("response body exceeds stream_buffer size limit".to_owned());
            }
            if end_of_stream {
                // The mid-stream chunks were already counted incrementally,
                // and `body` now holds the frozen full buffer the pipeline
                // will count again below. Reset so the final total is the
                // buffer size, not double it.
                ctx.response_body_bytes = 0;
            }
        },

        BodyMode::Stream | BodyMode::StreamBuffer { .. } => {},
        _ => tracing::error!("unhandled BodyMode variant in response body filter"),
    }

    let result = {
        let mut loan = ctx
            .lend_response_body_context(pipeline)
            .ok_or_else(|| "request snapshot not set when response body hooks are active".to_owned())?;
        let response_header = loan.response_header;
        pipeline
            .execute_http_response_body_with_response_header(&mut loan.context, body, end_of_stream, response_header)
            .await
    };

    match result {
        Ok(
            FilterAction::Continue
            | FilterAction::BodyDone
            | FilterAction::TerminalResponse(_)
            | FilterAction::StreamingTerminalResponse(_),
        ) => {
            suppress_stream_buffer_chunk(body, is_stream_buffer, ctx.response_body_released, end_of_stream);
            mark_delivered_at_eos(ctx, end_of_stream);
            Ok(())
        },
        Ok(FilterAction::Release) => {
            release_stream_buffer(
                body,
                &mut ctx.response_body_mode,
                &mut ctx.response_body_released,
                &mut ctx.response_body_buffer,
                end_of_stream,
            );
            mark_delivered_at_eos(ctx, end_of_stream);
            Ok(())
        },
        Ok(FilterAction::Reject(rejection)) => {
            cancel_download_pace(&mut ctx.extensions);
            if let Some(reason) = praxis_filter::connection_close_reason(&ctx.extensions) {
                tracing::warn!(%reason, "closing connection");
                return Err(reason.to_owned());
            }
            debug!(
                status = rejection.status,
                "response body filter rejected response; aborting connection"
            );
            // Carry the rejection across the error boundary so it delivers
            // its own status, headers, and body instead of degrading to a
            // generic internal error. When the response was buffered
            // (StreamBuffer), the held downstream header keeps the exchange
            // replaceable; for an already-committed streaming response the
            // boundary still aborts the connection as before.
            let status = rejection.status;
            ctx.pending_rejection = Some(rejection);
            Err(format!("response body filter rejected response with status {status}"))
        },
        Err(e) => {
            cancel_download_pace(&mut ctx.extensions);
            error!(error = %e, "filter pipeline error during response body");
            Err(format!("response body filter error: {e}"))
        },
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Record that the response was delivered to completion.
///
/// Called only on success exits: setting the flag before the size checks
/// and filter runs in the same invocation would mark responses aborted at
/// end-of-stream as delivered, suppressing the fallback access record.
fn mark_delivered_at_eos(ctx: &mut PingoraRequestCtx, end_of_stream: bool) {
    if end_of_stream {
        ctx.response_delivery_complete = true;
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[cfg(feature = "pingora")]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::significant_drop_tightening,
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests {
    use std::sync::Arc;

    use praxis_filter::{
        BodyAccess, FilterEntry, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext, Request,
    };

    use super::*;

    #[tokio::test]
    async fn body_untouched_when_no_capabilities() {
        let pipeline = make_pipeline();
        let mut body = Some(Bytes::from_static(b"response data"));
        let mut ctx = make_ctx();

        run_response_body(&pipeline, &mut body, false, &mut ctx).await.unwrap();

        assert_eq!(
            body,
            Some(Bytes::from_static(b"response data")),
            "body should be unchanged without capabilities"
        );
    }

    #[tokio::test]
    async fn empty_body_none_passes_through() {
        let pipeline = make_pipeline();
        let mut body: Option<Bytes> = None;
        let mut ctx = make_ctx();

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;
        assert!(result.is_ok(), "execute should succeed with None body");
        assert!(body.is_none(), "body should remain None");
    }

    #[tokio::test]
    async fn empty_body_at_end_of_stream() {
        let pipeline = make_pipeline();
        let mut body: Option<Bytes> = None;
        let mut ctx = make_ctx();

        let result = run_response_body(&pipeline, &mut body, true, &mut ctx).await;
        assert!(result.is_ok(), "execute should succeed at end of stream");
        assert!(body.is_none(), "body should remain None at end of stream");
    }

    #[tokio::test]
    async fn connection_upgraded_returns_early() {
        let pipeline = make_pipeline();
        let mut body = Some(Bytes::from_static(b"should be ignored"));
        let mut ctx = make_ctx();
        ctx.connection_upgraded = true;

        run_response_body(&pipeline, &mut body, false, &mut ctx).await.unwrap();
        assert_eq!(
            body,
            Some(Bytes::from_static(b"should be ignored")),
            "body should be untouched when connection upgraded"
        );
    }

    #[tokio::test]
    async fn delivery_complete_marked_at_eos() {
        let pipeline = make_pipeline();
        let mut body: Option<Bytes> = None;
        let mut ctx = make_ctx();
        assert!(!ctx.response_delivery_complete, "should start as false");

        run_response_body(&pipeline, &mut body, true, &mut ctx).await.unwrap();

        assert!(ctx.response_delivery_complete, "should mark complete at end of stream");
    }

    #[tokio::test]
    async fn delivery_complete_not_marked_mid_stream() {
        let pipeline = make_pipeline();
        let mut body = Some(Bytes::from_static(b"chunk"));
        let mut ctx = make_ctx();

        run_response_body(&pipeline, &mut body, false, &mut ctx).await.unwrap();

        assert!(!ctx.response_delivery_complete, "should not mark complete mid-stream");
    }

    #[tokio::test]
    async fn size_limit_mode_returns_early_when_no_capabilities() {
        let pipeline = make_pipeline();
        let mut body = Some(Bytes::from_static(b"data"));
        let mut ctx = make_ctx();
        ctx.response_body_mode = BodyMode::SizeLimit { max_bytes: 1024 };

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;

        assert!(result.is_ok(), "should succeed without body capabilities");
        assert_eq!(body, Some(Bytes::from_static(b"data")), "body should be unchanged");
    }

    #[tokio::test]
    async fn size_limit_mode_tracks_bytes() {
        let mut pipeline = make_pipeline();
        pipeline.apply_body_limits(None, Some(1024), false).unwrap();
        let mut body = Some(Bytes::from_static(b"test"));
        let mut ctx = make_ctx();
        ctx.response_body_mode = BodyMode::SizeLimit { max_bytes: 1024 };
        ctx.response_body_bytes = 0;

        run_response_body(&pipeline, &mut body, false, &mut ctx).await.unwrap();

        assert_eq!(ctx.response_body_bytes, 4, "should track 4 bytes");
    }

    #[tokio::test]
    async fn size_limit_mode_exceeds_limit() {
        let mut pipeline = make_pipeline();
        pipeline.apply_body_limits(None, Some(5), false).unwrap();
        let mut body = Some(Bytes::from_static(b"too much data"));
        let mut ctx = make_ctx();
        ctx.response_body_mode = BodyMode::SizeLimit { max_bytes: 5 };
        ctx.response_body_bytes = 0;

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;

        assert!(result.is_err(), "should fail when exceeding size limit");
        let err = result.unwrap_err();
        assert!(err.contains("exceeds maximum size"), "error should mention size limit");
    }
    #[tokio::test]
    async fn size_limit_mode_cumulative_exceeds() {
        let mut pipeline = make_pipeline();
        pipeline.apply_body_limits(None, Some(10), false).unwrap();
        let mut body = Some(Bytes::from_static(b"more"));
        let mut ctx = make_ctx();
        ctx.response_body_mode = BodyMode::SizeLimit { max_bytes: 10 };
        ctx.response_body_bytes = 8;

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;

        assert!(result.is_err(), "should fail when cumulative size exceeds limit");
    }

    #[tokio::test]
    async fn stream_mode_with_none_body() {
        let pipeline = make_pipeline();
        let mut body: Option<Bytes> = None;
        let mut ctx = make_ctx();
        ctx.response_body_mode = BodyMode::Stream;

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;

        assert!(result.is_ok(), "should succeed with None body in Stream mode");
    }

    #[tokio::test]
    async fn stream_buffer_mode_accumulates_chunks() {
        let pipeline = make_pipeline();
        let mut body = Some(Bytes::from_static(b"chunk1"));
        let mut ctx = make_ctx();
        ctx.response_body_mode = BodyMode::StreamBuffer { max_bytes: Some(1024) };
        ctx.response_body_released = false;

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;

        assert!(result.is_ok(), "should succeed accumulating chunk");
    }

    #[tokio::test]
    async fn stream_buffer_mode_exceeds_limit() {
        let pipeline = release_pipeline(1024, true).unwrap();
        let mut body = Some(Bytes::from_static(b"way too much data"));
        let mut ctx = make_ctx();
        ctx.response_body_mode = BodyMode::StreamBuffer { max_bytes: Some(5) };
        ctx.response_body_released = false;
        ctx.response_body_buffer = None;

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;

        assert!(result.is_err(), "should fail when stream buffer exceeds limit");
        let err = result.unwrap_err();
        assert!(
            err.contains("stream_buffer size limit"),
            "error should mention stream_buffer limit"
        );
    }

    #[tokio::test]
    async fn stream_buffer_mode_at_eos_counts_the_aggregate_once() {
        let pipeline = release_pipeline(1024, true).unwrap();
        let mut ctx = release_ctx(BodyMode::StreamBuffer { max_bytes: Some(2) });
        let mut first = Some(Bytes::from_static(b"a"));
        run_response_body(&pipeline, &mut first, false, &mut ctx).await.unwrap();
        assert!(first.is_none(), "the first byte stays buffered");
        assert_eq!(ctx.response_body_bytes, 1, "count the input incrementally");

        let mut last = Some(Bytes::from_static(b"b"));
        run_response_body(&pipeline, &mut last, true, &mut ctx).await.unwrap();
        assert_eq!(last, Some(Bytes::from_static(b"ab")), "emit the exact aggregate");
        assert_eq!(ctx.response_body_bytes, 2, "do not recount the buffered prefix");
        assert!(ctx.response_delivery_complete, "successful EOS completes delivery");
    }

    #[tokio::test]
    async fn stream_buffer_mode_after_release() {
        let pipeline = make_pipeline();
        let mut body = Some(Bytes::from_static(b"data"));
        let mut ctx = make_ctx();
        ctx.response_body_mode = BodyMode::StreamBuffer { max_bytes: Some(1024) };
        ctx.response_body_released = true;

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;

        assert!(result.is_ok(), "should succeed after release");
    }

    #[tokio::test]
    async fn unhandled_body_mode_logs_error() {
        let pipeline = make_pipeline();
        let mut body = Some(Bytes::from_static(b"data"));
        let mut ctx = make_ctx();

        let result = run_response_body(&pipeline, &mut body, false, &mut ctx).await;

        assert!(result.is_ok(), "should not fail on unhandled mode (logs only)");
    }

    #[tokio::test]
    async fn marks_delivered_only_at_eos() {
        let pipeline = make_pipeline();
        let mut ctx = make_ctx();

        let mut body1 = Some(Bytes::from_static(b"chunk1"));
        run_response_body(&pipeline, &mut body1, false, &mut ctx).await.unwrap();
        assert!(!ctx.response_delivery_complete, "not complete mid-stream");

        let mut body2 = Some(Bytes::from_static(b"chunk2"));
        run_response_body(&pipeline, &mut body2, false, &mut ctx).await.unwrap();
        assert!(!ctx.response_delivery_complete, "still not complete");

        let mut body3: Option<Bytes> = None;
        run_response_body(&pipeline, &mut body3, true, &mut ctx).await.unwrap();
        assert!(ctx.response_delivery_complete, "complete at EOS");
    }

    #[tokio::test]
    async fn release_exposes_stream_on_nonempty_final_chunk() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = release_pipeline(6, false)?;
        let mut ctx = release_ctx(BodyMode::StreamBuffer { max_bytes: Some(2) });
        let mut prefix = Some(Bytes::from_static(b"ab"));
        run_response_body(&pipeline, &mut prefix, false, &mut ctx).await?;
        assert_eq!(prefix, Some(Bytes::from_static(b"ab")), "release flushes the prefix");
        assert_observed_mode(&ctx, "buffered");

        let mut tail = Some(Bytes::from_static(b"cdef"));
        run_response_body(&pipeline, &mut tail, true, &mut ctx).await?;
        assert_observed_mode(&ctx, "stream");
        assert_eq!(
            tail,
            Some(Bytes::from_static(b"cdef")),
            "repeated Release preserves the tail"
        );
        assert_eq!(ctx.response_body_bytes, 6, "each byte is counted once");
        assert!(ctx.response_body_buffer.is_none(), "released buffering never restarts");
        Ok(())
    }

    #[tokio::test]
    async fn release_empty_body_switches_to_stream() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = release_pipeline(6, false)?;
        for end_of_stream in [false, true] {
            for mut body in [None, Some(Bytes::new())] {
                let mut ctx = release_ctx(BodyMode::StreamBuffer { max_bytes: Some(2) });
                run_response_body(&pipeline, &mut body, end_of_stream, &mut ctx).await?;
                assert_observed_mode(&ctx, "buffered");
                assert!(
                    body.as_ref().is_none_or(Bytes::is_empty),
                    "empty release emits no bytes"
                );
                assert_eq!(ctx.response_body_mode, BodyMode::Stream, "empty Release ends buffering");
                assert!(ctx.response_body_released, "empty Release records the transition");
                assert!(ctx.response_body_buffer.is_none(), "empty Release retains no buffer");
                assert_eq!(ctx.response_body_bytes, 0, "empty Release counts no bytes");
                assert_eq!(
                    ctx.response_delivery_complete, end_of_stream,
                    "only EOS completes delivery"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejection_at_eos_carries_its_envelope_across_the_boundary()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut registry = FilterRegistry::with_builtins();
        registry.register(
            "reject_probe",
            FilterFactory::Http(Arc::new(|_| {
                Ok(Box::new(RejectProbe {
                    status: 599,
                    body: Bytes::from_static(b"late-rejection"),
                }))
            })),
        )?;
        let mut entries: Vec<FilterEntry> = serde_yaml::from_str("- filter: reject_probe")?;
        let mut pipeline = FilterPipeline::build(&mut entries, &registry)?;
        pipeline.apply_body_limits(None, Some(64), false)?;
        let mut ctx = release_ctx(BodyMode::StreamBuffer { max_bytes: Some(64) });

        let mut body = Some(Bytes::from_static(b"body"));
        // `execute` takes the downstream session (main #1819); a duplex
        // session the test keeps open lets the rejection hook finish
        // normally instead of racing a downstream close.
        let (mut client, server) = tokio::io::duplex(1024);
        {
            use tokio::io::AsyncWriteExt as _;
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
        }
        let mut session = Session::new_h1(Box::new(server));
        session.read_request().await.unwrap();
        let result = execute(&mut session, &pipeline, &mut body, true, &mut ctx).await;

        assert!(
            matches!(&result, Err(error) if error.to_string().contains("status 599")),
            "the rejection must still surface as a body-filter error: {result:?}"
        );
        let rejection = ctx
            .pending_rejection
            .as_ref()
            .expect("the rejection must cross the error boundary");
        assert_eq!(rejection.status, 599);
        assert_eq!(rejection.body.as_deref(), Some(&b"late-rejection"[..]));
        assert!(!ctx.response_delivery_complete, "rejected EOS is not delivered");
        Ok(())
    }

    /// Rejects the response body at end of stream with a fixed envelope.
    struct RejectProbe {
        status: u16,
        body: Bytes,
    }

    #[async_trait::async_trait]
    impl HttpFilter for RejectProbe {
        fn name(&self) -> &'static str {
            "reject_probe"
        }

        async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn response_body_access(&self) -> BodyAccess {
            BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional)
        }

        fn response_body_mode(&self) -> BodyMode {
            BodyMode::StreamBuffer { max_bytes: Some(64) }
        }

        async fn on_response_body(
            &self,
            _: &mut HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<FilterAction, FilterError> {
            if !end_of_stream {
                return Ok(FilterAction::Continue);
            }
            Ok(FilterAction::Reject(
                praxis_filter::Rejection::status(self.status).with_body(self.body.clone()),
            ))
        }
    }

    #[tokio::test]
    async fn released_response_still_enforces_global_ceiling() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = release_pipeline(5, false)?;
        let mut ctx = release_ctx(BodyMode::StreamBuffer { max_bytes: Some(2) });
        let mut prefix = Some(Bytes::from_static(b"ab"));
        run_response_body(&pipeline, &mut prefix, false, &mut ctx).await?;
        let mut tail = Some(Bytes::from_static(b"cdef"));

        let result = run_response_body(&pipeline, &mut tail, true, &mut ctx).await;
        assert!(
            matches!(&result, Err(error) if error.contains("global body limit")),
            "a streamed tail cannot bypass the global ceiling"
        );
        assert_eq!(ctx.response_body_bytes, 2, "rejected bytes are not counted");
        assert!(!ctx.response_delivery_complete, "rejected EOS is not delivered");
        Ok(())
    }

    #[tokio::test]
    async fn release_at_eos_preserves_frozen_aggregate() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = release_pipeline(6, true)?;
        let mut ctx = release_ctx(BodyMode::StreamBuffer { max_bytes: Some(2) });
        let mut prefix = Some(Bytes::from_static(b"a"));
        run_response_body(&pipeline, &mut prefix, false, &mut ctx).await?;
        assert!(prefix.is_none(), "buffered prefix is withheld before Release");
        let mut body = Some(Bytes::from_static(b"b"));
        run_response_body(&pipeline, &mut body, true, &mut ctx).await?;
        assert_eq!(body, Some(Bytes::from_static(b"ab")), "EOS aggregate is preserved");
        assert_eq!(ctx.response_body_mode, BodyMode::Stream, "EOS Release ends buffering");
        assert_eq!(ctx.response_body_bytes, 2, "EOS counts the aggregate once");
        assert_eq!(
            pipeline.body_capabilities().response_body_mode,
            BodyMode::StreamBuffer { max_bytes: Some(2) },
            "declared capabilities remain unchanged"
        );
        Ok(())
    }

    #[tokio::test]
    async fn release_leaves_original_stream_unchanged() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = release_pipeline(6, false)?;
        let mut ctx = release_ctx(BodyMode::Stream);
        for (chunk, end_of_stream) in [(b"ab".as_slice(), false), (b"cdef".as_slice(), true)] {
            let mut body = Some(Bytes::copy_from_slice(chunk));
            run_response_body(&pipeline, &mut body, end_of_stream, &mut ctx).await?;
            assert_eq!(body.as_deref(), Some(chunk), "Release leaves streamed bytes untouched");
            assert_observed_mode(&ctx, "stream");
        }
        assert_eq!(ctx.response_body_bytes, 6, "every streamed byte is counted once");
        assert!(!ctx.response_body_released, "original Stream never releases a buffer");
        Ok(())
    }

    #[tokio::test]
    async fn streaming_response_writer_cannot_shrink_away_input_limit()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for grow in [false, true] {
            let mut registry = FilterRegistry::with_builtins();
            registry.register(
                "rewrite_probe",
                FilterFactory::Http(Arc::new(move |_| Ok(Box::new(RewriteProbe { grow })))),
            )?;
            let mut entries: Vec<FilterEntry> = serde_yaml::from_str("- filter: rewrite_probe")?;
            let mut pipeline = FilterPipeline::build(&mut entries, &registry)?;
            pipeline.apply_body_limits(None, Some(4), false)?;
            let mut ctx = release_ctx(BodyMode::Stream);
            let mut produced = Vec::new();
            for chunk in [b"ab".as_slice(), b"cd".as_slice()] {
                let mut body = Some(Bytes::copy_from_slice(chunk));
                run_response_body(&pipeline, &mut body, false, &mut ctx).await?;
                if let Some(body) = body {
                    produced.extend_from_slice(&body);
                }
            }
            assert_eq!(ctx.response_body_bytes, 4, "count input before mutation");
            assert_eq!(produced, if grow { b"WXYZWXYZ".to_vec() } else { Vec::new() });
            let mut crossing = Some(Bytes::from_static(b"e"));
            run_response_body(&pipeline, &mut crossing, true, &mut ctx)
                .await
                .expect_err("the whole crossing response chunk must be rejected");
            assert!(!ctx.response_delivery_complete);
        }
        Ok(())
    }

    #[tokio::test]
    async fn generated_response_release_matches_input_and_buffer_limits()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = release_pipeline(5, false)?;
        for size in 0..=6 {
            for width in [1, 2, 3] {
                for final_chunk_is_eos in [false, true] {
                    let input: Vec<_> = (0..size).map(|index| b'a' + u8::try_from(index).unwrap()).collect();
                    let mut ctx = release_ctx(BodyMode::StreamBuffer { max_bytes: Some(2) });
                    let mut forwarded = Vec::new();
                    let mut accepted = 0;
                    let mut rejected = false;
                    let parts: Vec<_> = input.chunks(width).collect();
                    for (index, chunk) in parts.iter().enumerate() {
                        let eos = final_chunk_is_eos && index + 1 == parts.len();
                        let mut body = Some(Bytes::copy_from_slice(chunk));
                        let result = run_response_body(&pipeline, &mut body, eos, &mut ctx).await;
                        let should_reject = (index == 0 && chunk.len() > 2) || accepted + chunk.len() > 5;
                        assert_eq!(
                            result.is_err(),
                            should_reject,
                            "size={size}, width={width}, index={index}"
                        );
                        if should_reject {
                            rejected = true;
                            break;
                        }
                        accepted += chunk.len();
                        if let Some(body) = body {
                            forwarded.extend_from_slice(&body);
                        }
                    }
                    if rejected {
                        assert_eq!(forwarded, input[..accepted]);
                        assert!(!ctx.response_delivery_complete);
                    } else {
                        if !final_chunk_is_eos || size == 0 {
                            let mut eos = None;
                            run_response_body(&pipeline, &mut eos, true, &mut ctx).await?;
                            if let Some(body) = eos {
                                forwarded.extend_from_slice(&body);
                            }
                        }
                        assert_eq!(forwarded, input);
                        assert_eq!(ctx.response_body_bytes, u64::try_from(size)?);
                        assert!(ctx.response_delivery_complete);
                    }
                }
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Build an empty filter pipeline for tests.
    fn make_pipeline() -> FilterPipeline {
        let registry = FilterRegistry::with_builtins();
        FilterPipeline::build(&mut [], &registry).unwrap()
    }

    /// Create a default request context for tests.
    fn make_ctx() -> PingoraRequestCtx {
        PingoraRequestCtx::default()
    }

    /// Build a body-capable pipeline with a release probe and a global ceiling.
    fn release_pipeline(
        ceiling: usize,
        release_at_eos: bool,
    ) -> Result<FilterPipeline, Box<dyn std::error::Error + Send + Sync>> {
        let mut registry = FilterRegistry::with_builtins();
        registry.register(
            "release_probe",
            FilterFactory::Http(Arc::new(move |_| Ok(Box::new(ReleaseProbe { release_at_eos })))),
        )?;
        let mut entries: Vec<FilterEntry> = serde_yaml::from_str("- filter: release_probe")?;
        let mut pipeline = FilterPipeline::build(&mut entries, &registry)?;
        pipeline.apply_body_limits(None, Some(ceiling), false)?;
        Ok(pipeline)
    }

    /// Create a body context with the required request snapshot.
    fn release_ctx(mode: BodyMode) -> PingoraRequestCtx {
        let mut ctx = make_ctx();
        ctx.response_body_mode = mode;
        ctx.request_snapshot = Some(Request {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: http::HeaderMap::new(),
        });
        ctx
    }

    /// Check the mode recorded by the body hook itself.
    fn assert_observed_mode(ctx: &PingoraRequestCtx, expected: &str) {
        assert_eq!(
            ctx.filter_metadata.get("release.mode"),
            Some(expected),
            "the body hook sees the actual delivery mode"
        );
    }

    /// Records the response delivery mode and releases every body invocation.
    struct ReleaseProbe {
        /// Whether to hold the buffer until its EOS aggregate is delivered.
        release_at_eos: bool,
    }

    /// Expands or removes each response chunk after the input counter runs.
    struct RewriteProbe {
        grow: bool,
    }

    #[async_trait::async_trait]
    impl HttpFilter for RewriteProbe {
        fn name(&self) -> &'static str {
            "rewrite_probe"
        }

        async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn response_body_access(&self) -> BodyAccess {
            BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            _: &mut HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
            _: bool,
        ) -> Result<FilterAction, FilterError> {
            if body.is_some() {
                *body = self.grow.then(|| Bytes::from_static(b"WXYZ"));
            }
            Ok(FilterAction::Continue)
        }
    }

    #[async_trait::async_trait]
    impl HttpFilter for ReleaseProbe {
        fn name(&self) -> &'static str {
            "release_probe"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn response_body_access(&self) -> BodyAccess {
            BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional)
        }

        fn response_body_mode(&self) -> BodyMode {
            BodyMode::StreamBuffer { max_bytes: Some(2) }
        }

        async fn on_response_body(
            &self,
            ctx: &mut HttpFilterContext<'_>,
            _body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<FilterAction, FilterError> {
            let mode = if ctx.response_body_mode == BodyMode::Stream {
                "stream"
            } else {
                "buffered"
            };
            ctx.filter_metadata.insert("release.mode", mode)?;
            Ok(if self.release_at_eos && !end_of_stream {
                FilterAction::Continue
            } else {
                FilterAction::Release
            })
        }
    }
}
