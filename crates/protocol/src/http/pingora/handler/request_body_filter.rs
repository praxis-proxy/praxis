// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request body filter: buffers or streams body chunks through the
//! pipeline, enforcing size limits.
//!
//! Implements Pingora's `request_body_filter` hook. Chunks are
//! accumulated or streamed based on the pipeline's [`BodyMode`];
//! the configured buffering cap (64 MiB by default) is enforced
//! regardless of per-filter declarations. Rejections from body
//! filters are converted to downstream error responses.
//!
//! [`BodyMode`]: praxis_filter::BodyMode

use std::collections::VecDeque;

use bytes::Bytes;
use praxis_filter::{BodyMode, FilterAction, FilterPipeline, Rejection, cancel_bandwidth};
use tracing::error;

use super::{
    super::context::PingoraRequestCtx,
    body_util::{
        BodyFilterOutput, accumulate_stream_buffer, check_body_size_limit, exceeds_body_ceiling, release_stream_buffer,
        suppress_stream_buffer_chunk,
    },
};
use crate::http::body_limit::{BodyLimitPhase, body_limit_rejection};

// -----------------------------------------------------------------------------
// RequestBodyHalt
// -----------------------------------------------------------------------------

/// Why the request body phase stopped a request.
pub(in crate::http) struct RequestBodyHalt {
    /// What stopped the request, for the error the backend raises.
    pub(in crate::http) reason: String,

    /// The response the client gets; `None` when none is sent.
    pub(in crate::http) rejection: Option<Rejection>,

    /// The HTTP status the halt carries; `None` for an internal error.
    pub(in crate::http) status: Option<u16>,
}

impl RequestBodyHalt {
    /// An internal failure answered with `rejection`, if any.
    fn internal<R: Into<String>>(reason: R, rejection: Option<Rejection>) -> Self {
        Self {
            reason: reason.into(),
            rejection,
            status: None,
        }
    }

    /// A refusal answered with `rejection`, carrying its status.
    fn refused<R: Into<String>>(reason: R, rejection: Rejection) -> Self {
        Self {
            reason: reason.into(),
            status: Some(rejection.status),
            rejection: Some(rejection),
        }
    }
}

// -----------------------------------------------------------------------------
// Request Body Filters
// -----------------------------------------------------------------------------

/// Forward the next pre-read request-body chunk, preferring the adapted
/// selected-upstream body (#1139) when adaptation ran.
///
/// Returns `true` when a pre-read/adapted drain is active and `*body` was set
/// (the caller must return immediately); `false` when no pre-read drain applies
/// and normal body-mode processing should proceed.
///
/// Once adaptation ran (`retained_adapted_request_body` is `Some`, a marker that
/// persists for the whole request), the adapted representation is drained
/// exclusively. After it is exhausted this forwards nothing and NEVER falls back
/// to the canonical `pre_read_body` — falling back would corrupt framing and
/// violate the #1138 iteration-isolation invariant.
fn drain_pre_read_body(ctx: &mut PingoraRequestCtx, body: &mut Option<Bytes>) -> bool {
    if ctx.retained_adapted_request_body.is_some() {
        *body = ctx.adapted_request_body.as_mut().and_then(VecDeque::pop_front);
        if ctx.adapted_request_body.as_ref().is_none_or(VecDeque::is_empty) {
            ctx.adapted_request_body = None;
        }
        return true;
    }
    if let Some(chunks) = &mut ctx.pre_read_body {
        *body = chunks.pop_front();
        if chunks.is_empty() {
            ctx.pre_read_body = None;
        }
        return true;
    }
    false
}

/// Run body filters and defer rejection delivery until the upstream is released.
#[cfg(feature = "pingora")]
pub(super) async fn execute(
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> pingora_core::Result<()> {
    let Err(halt) = run_request_body(pipeline, body, end_of_stream, ctx).await else {
        // Pingora treats None as upstream EOF, even before downstream EOS.
        // An empty chunk instead keeps a withheld buffered upload open.
        if !end_of_stream && body.is_none() {
            *body = Some(Bytes::new());
        }
        return Ok(());
    };
    ctx.request_body_buffer = None;
    ctx.pending_rejection = halt.rejection;
    let etype = halt.status.map_or(
        pingora_core::ErrorType::InternalError,
        pingora_core::ErrorType::HTTPStatus,
    );
    // Pingora's H2 body loop propagates downstream errors; other sources
    // are treated as upstream write failures and swallowed.
    Err(pingora_core::Error::explain(etype, halt.reason).into_down())
}

/// Run body filters on a request body chunk, enforcing size limits; the
/// backend-neutral core of `execute`.
///
/// A positive upload wait is recorded as a deadline and left uncommitted.
/// The caller races that deadline with the upstream response and the read
/// timeout, and commits only when the reserved bytes are released.
///
/// # Errors
///
/// Returns [`RequestBodyHalt`] when the body is over a limit, a filter
/// rejects or fails, or no request snapshot exists; the backend sends its
/// rejection, if any, and fails the request.
#[expect(clippy::too_many_lines, reason = "body filter dispatch")]
pub(in crate::http) async fn run_request_body(
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> Result<(), RequestBodyHalt> {
    let replay_prefix = std::mem::take(&mut ctx.request_replay_prefix_pending);
    if ctx.connection_upgraded {
        return Ok(());
    }

    if drain_pre_read_body(ctx, body) {
        tracing::trace!("forwarding pre-read (or adapted selected-upstream) body chunks");
        return Ok(());
    }

    let caps = pipeline.body_capabilities();

    if !caps.needs_request_body {
        return Ok(());
    }

    let is_stream_buffer = matches!(ctx.request_body_mode, BodyMode::StreamBuffer { .. });
    let prior_bytes = if replay_prefix {
        replay_prefix_baseline(ctx, body.as_ref())
    } else {
        ctx.request_body_bytes
    };
    let attempted = prior_bytes.saturating_add(
        body.as_ref()
            .map_or(0, |chunk| u64::try_from(chunk.len()).unwrap_or(u64::MAX)),
    );

    // The global body_limits ceiling applies in every mode but SizeLimit,
    // which carries its own cap. StreamBuffer's buffering cap applies only
    // while accumulating; after Release, Stream still obeys this ceiling.
    // The projection does not mutate the counter; the filter pipeline below
    // is the accumulator. `None` is only reachable with allow_unbounded_body.
    if let Some(limit) = pipeline.request_body_ceiling()
        && !matches!(ctx.request_body_mode, BodyMode::SizeLimit { .. })
        && exceeds_body_ceiling(Some(limit), prior_bytes, body.as_ref())
    {
        ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
        ctx.request_body_bytes = attempted;
        return Err(RequestBodyHalt::refused(
            "request body exceeds global body limit",
            body_limit_rejection(limit, attempted, BodyLimitPhase::Global, &ctx.extensions),
        ));
    }

    let mut pipeline_count = prior_bytes;
    match ctx.request_body_mode {
        BodyMode::SizeLimit { max_bytes } => {
            let mut total = prior_bytes;
            let exceeded = check_body_size_limit(body.as_ref(), &mut total, max_bytes);
            ctx.request_body_bytes = total;
            if exceeded {
                ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
                return Err(RequestBodyHalt::refused(
                    "request body exceeds maximum size",
                    body_limit_rejection(
                        max_bytes,
                        ctx.request_body_bytes,
                        BodyLimitPhase::SizeLimit,
                        &ctx.extensions,
                    ),
                ));
            }
            return Ok(());
        },

        BodyMode::StreamBuffer { max_bytes } if !ctx.request_body_released => {
            if accumulate_stream_buffer(body, &mut ctx.request_body_buffer, end_of_stream, max_bytes) {
                ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
                ctx.request_body_bytes = attempted;
                return Err(RequestBodyHalt::refused(
                    "request body exceeds stream_buffer size limit",
                    body_limit_rejection(
                        max_bytes.unwrap_or(praxis_core::config::DEFAULT_MAX_BUFFER_BYTES),
                        attempted,
                        BodyLimitPhase::StreamBuffer,
                        &ctx.extensions,
                    ),
                ));
            }
            if end_of_stream {
                // Mid-stream chunks were counted incrementally; `body` now
                // holds the frozen full buffer the pipeline counts again.
                // Reset so the final total is the buffer size, not double it.
                pipeline_count = 0;
            }
        },

        BodyMode::Stream | BodyMode::StreamBuffer { .. } => {},
        _ => tracing::error!("unhandled BodyMode variant in request body filter"),
    }

    let (result, request_body_bytes, rewritten_path, output) = {
        let mut fctx = ctx.filter_context_for(pipeline, None).ok_or_else(|| {
            RequestBodyHalt::internal("request snapshot not set when request body hooks are active", None)
        })?;
        fctx.request_body_bytes = pipeline_count;
        let r = pipeline.execute_http_request_body(&mut fctx, body, end_of_stream).await;
        (
            r,
            fctx.request_body_bytes,
            fctx.rewritten_path.take(),
            BodyFilterOutput::take_from(&mut fctx),
        )
    };
    ctx.request_body_bytes = request_body_bytes;
    // Restore the rewritten path that filter_context! took from ctx (the
    // pre-read path restores it too). Request-body filters never set it, so this
    // round-trips the value unchanged, letting a later retry re-apply the
    // rewrite instead of forwarding the original path.
    ctx.rewritten_path = rewritten_path;
    output.write_back(ctx);

    match result {
        Ok(
            FilterAction::Continue
            | FilterAction::BodyDone
            | FilterAction::TerminalResponse(_)
            | FilterAction::StreamingTerminalResponse(_),
        ) => {
            suppress_stream_buffer_chunk(body, is_stream_buffer, ctx.request_body_released, end_of_stream);
            Ok(())
        },
        Ok(FilterAction::Release) => {
            release_stream_buffer(
                body,
                &mut ctx.request_body_mode,
                &mut ctx.request_body_released,
                &mut ctx.request_body_buffer,
                end_of_stream,
            );
            Ok(())
        },
        Ok(FilterAction::Reject(rejection)) => {
            cancel_bandwidth(&mut ctx.extensions);
            ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
            Err(RequestBodyHalt::refused(
                "request body rejected by filter pipeline",
                rejection,
            ))
        },
        Err(e) => {
            cancel_bandwidth(&mut ctx.extensions);
            error!(error = %e, "filter pipeline error during request body");
            ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_INTERNAL);
            Err(RequestBodyHalt::internal(
                format!("request body filter error: {e}"),
                Some(Rejection::status(500)),
            ))
        },
    }
}

/// Credit the previously counted part of a replayed original-body prefix.
///
/// The ordinary counter below then adds the whole prefix, counting bytes that
/// were read before a cancelled hook committed its counter while avoiding a
/// second charge for bytes already recorded. New tail chunks get no credit.
fn replay_prefix_baseline(ctx: &mut PingoraRequestCtx, body: Option<&Bytes>) -> u64 {
    let Some(body) = body else {
        return ctx.request_body_bytes;
    };
    let length = u64::try_from(body.len()).unwrap_or(u64::MAX);
    if matches!(ctx.request_body_mode, BodyMode::StreamBuffer { .. }) && !ctx.request_body_released {
        // Pingora replays the complete retained prefix, so rebuild the
        // framework buffer instead of appending it to its earlier contents.
        ctx.request_body_buffer = None;
    }
    ctx.request_body_bytes.saturating_sub(length)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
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
    use std::collections::VecDeque;

    use bytes::Bytes;

    use super::{drain_pre_read_body, run_request_body};
    use crate::http::pingora::context::PingoraRequestCtx;

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn withheld_request_chunks_do_not_signal_upstream_eof() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        let mut pipeline =
            praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())?;
        pipeline.apply_body_limits(Some(10), None, false)?;
        let mut ctx = make_ctx();
        ctx.request_snapshot = Some(praxis_filter::Request {
            method: http::Method::POST,
            uri: http::Uri::from_static("/"),
            headers: http::HeaderMap::new(),
        });
        ctx.request_body_mode = praxis_filter::BodyMode::StreamBuffer { max_bytes: Some(10) };
        let mut body = Some(Bytes::from_static(b"hello"));
        super::execute(&pipeline, &mut body, false, &mut ctx).await?;
        assert_eq!(body, Some(Bytes::new()), "None would terminate the upstream body");
        let mut end = None;
        super::execute(&pipeline, &mut end, true, &mut ctx).await?;
        assert_eq!(
            end.as_deref(),
            Some(b"hello".as_slice()),
            "EOS releases the complete body"
        );
        let mut empty_end = None;
        let mut empty_ctx = make_ctx();
        empty_ctx.request_snapshot = ctx.request_snapshot.clone();
        super::execute(&pipeline, &mut empty_end, true, &mut empty_ctx).await?;
        assert_eq!(empty_end, None, "a real empty EOS keeps its end marker");
        Ok(())
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn streaming_rejection_is_deferred_until_the_error_boundary()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut pipeline =
            praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())?;
        pipeline.apply_body_limits(Some(10), None, false)?;
        let mut ctx = make_ctx();
        ctx.request_body_mode = praxis_filter::BodyMode::SizeLimit { max_bytes: 10 };
        let mut body = Some(Bytes::from_static(b"hello world"));

        let error = super::execute(&pipeline, &mut body, false, &mut ctx)
            .await
            .err()
            .ok_or("overflow must cross the error boundary")?;

        assert_eq!(error.etype(), &pingora_core::ErrorType::HTTPStatus(413));
        assert_eq!(
            error.esource(),
            &pingora_core::ErrorSource::Downstream,
            "the local halt must escape Pingora's H2 request-body loop"
        );
        assert_eq!(
            ctx.pending_rejection.as_ref().map(|rejection| rejection.status),
            Some(413),
            "the final error handler must receive the rejection"
        );
        Ok(())
    }

    #[tokio::test]
    async fn runtime_body_limit_paths_return_the_shared_rejection()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use praxis_filter::{BodyMode, FilterPipeline, FilterRegistry};

        for (mode, ceiling) in [
            (BodyMode::Stream, 10),
            (BodyMode::SizeLimit { max_bytes: 10 }, 20),
            (BodyMode::StreamBuffer { max_bytes: Some(10) }, 20),
        ] {
            let mut pipeline = FilterPipeline::build(&mut [], &FilterRegistry::with_builtins())?;
            pipeline.apply_body_limits(Some(ceiling), None, false)?;
            let mut ctx = make_ctx();
            ctx.request_body_mode = mode;
            let mut body = Some(Bytes::from_static(b"hello world"));

            let halt = run_request_body(&pipeline, &mut body, false, &mut ctx)
                .await
                .err()
                .ok_or("the overflowing chunk must be rejected")?;
            let rejection = halt.rejection.ok_or("the halt must include a response")?;

            assert_eq!(rejection.status, 413);
            let body = rejection
                .body
                .as_deref()
                .ok_or("the halt must include a response body")?;
            let json: serde_json::Value = serde_json::from_slice(body)
                .ok()
                .ok_or("the halt body must be the RFC 9457 problem document")?;
            assert_eq!(json.get("status").and_then(serde_json::Value::as_u64), Some(413));
            assert_eq!(
                json.get("detail").and_then(serde_json::Value::as_str),
                Some("Request body too large")
            );
            assert_eq!(ctx.request_body_bytes, 11);
        }
        Ok(())
    }

    #[tokio::test]
    async fn replay_prefix_is_credited_once_and_new_tail_still_hits_limit() {
        use praxis_filter::{BodyMode, FilterPipeline, FilterRegistry};

        for mode in [
            BodyMode::SizeLimit { max_bytes: 10 },
            BodyMode::Stream,
            BodyMode::StreamBuffer { max_bytes: Some(10) },
        ] {
            let mut pipeline = FilterPipeline::build(&mut [], &FilterRegistry::with_builtins()).unwrap();
            pipeline.apply_body_limits(Some(10), None, false).unwrap();
            let mut ctx = make_ctx();
            ctx.request_body_mode = mode;
            ctx.request_snapshot = Some(praxis_filter::Request {
                method: http::Method::POST,
                uri: "/".parse().unwrap(),
                headers: http::HeaderMap::new(),
            });
            let mut initial = Some(Bytes::from_static(b"abcdef"));
            assert!(run_request_body(&pipeline, &mut initial, false, &mut ctx).await.is_ok());
            assert_eq!(ctx.request_body_bytes, 6);
            for _ in 0..2 {
                ctx.request_replay_prefix_pending = true;
                let mut prefix = Some(Bytes::from_static(b"abcdef"));
                assert!(run_request_body(&pipeline, &mut prefix, false, &mut ctx).await.is_ok());
                assert_eq!(
                    ctx.request_body_bytes, 6,
                    "replay must not increase the original count: {mode:?}"
                );
                assert!(!ctx.request_replay_prefix_pending);
            }
            ctx.request_replay_prefix_pending = true;
            let mut longer_prefix = Some(Bytes::from_static(b"abcdefgh"));
            assert!(
                run_request_body(&pipeline, &mut longer_prefix, false, &mut ctx)
                    .await
                    .is_ok()
            );
            assert_eq!(
                ctx.request_body_bytes, 8,
                "previously uncommitted prefix bytes still count"
            );
            if matches!(mode, BodyMode::StreamBuffer { .. }) {
                assert_eq!(
                    ctx.request_body_buffer.as_ref().unwrap().total_bytes(),
                    8,
                    "replay replaces the accumulated prefix"
                );
            }
            let mut tail = Some(Bytes::from_static(b"ij"));
            assert!(run_request_body(&pipeline, &mut tail, false, &mut ctx).await.is_ok());
            assert_eq!(ctx.request_body_bytes, 10, "new tail reaches the exact cap");
            let mut overflow = Some(Bytes::from_static(b"k"));
            let halt = run_request_body(&pipeline, &mut overflow, false, &mut ctx)
                .await
                .err()
                .unwrap();
            assert_eq!(halt.rejection.unwrap().status, 413, "new tail over the cap is rejected");
            assert_eq!(ctx.request_body_bytes, 11);
        }
    }

    #[tokio::test]
    async fn authoritative_drain_consumes_replay_credit_without_changing_input_count() {
        let pipeline =
            praxis_filter::FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins()).unwrap();
        for adapted in [false, true] {
            let mut ctx = make_ctx();
            ctx.request_body_bytes = 9;
            ctx.request_replay_prefix_pending = true;
            if adapted {
                ctx.retained_adapted_request_body = Some(VecDeque::from([Bytes::from_static(b"new")]));
                ctx.adapted_request_body = ctx.retained_adapted_request_body.clone();
            } else {
                ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"new")]));
            }
            let mut original = Some(Bytes::from_static(b"original"));
            assert!(run_request_body(&pipeline, &mut original, true, &mut ctx).await.is_ok());
            assert_eq!(original.as_deref(), Some(b"new".as_slice()));
            assert_eq!(
                ctx.request_body_bytes, 9,
                "authoritative drain preserves original-input accounting"
            );
            assert!(
                !ctx.request_replay_prefix_pending,
                "the credit cannot leak to a later callback"
            );
        }
    }

    #[tokio::test]
    async fn generated_streamed_input_partitions_obey_exact_limit() {
        use praxis_filter::{BodyMode, FilterPipeline, FilterRegistry};

        for limit in [0, 1, 2, 5] {
            let mut pipeline = FilterPipeline::build(&mut [], &FilterRegistry::with_builtins()).unwrap();
            pipeline.apply_body_limits(Some(limit), None, false).unwrap();
            for size in 0..=6 {
                for width in [1, 2, 3] {
                    for final_chunk_is_eos in [false, true] {
                        let bytes: Vec<_> = (0..size).map(|index| b'a' + u8::try_from(index).unwrap()).collect();
                        let parts: Vec<_> = bytes.chunks(width).collect();
                        let mut ctx = make_ctx();
                        ctx.request_body_mode = BodyMode::SizeLimit { max_bytes: limit };
                        let mut accepted = 0;
                        let mut forwarded = Vec::new();
                        let mut rejected = false;
                        let mut empty = Some(Bytes::new());
                        assert!(run_request_body(&pipeline, &mut empty, false, &mut ctx).await.is_ok());
                        for (index, chunk) in parts.iter().enumerate() {
                            let mut body = Some(Bytes::copy_from_slice(chunk));
                            let result = run_request_body(
                                &pipeline,
                                &mut body,
                                final_chunk_is_eos && index + 1 == parts.len(),
                                &mut ctx,
                            )
                            .await;
                            let crossing = accepted + chunk.len() > limit;
                            assert_eq!(result.is_err(), crossing, "limit={limit}, size={size}, width={width}");
                            if crossing {
                                assert_eq!(result.err().unwrap().status, Some(413));
                                rejected = true;
                                break;
                            }
                            accepted += chunk.len();
                            forwarded.extend_from_slice(body.as_deref().unwrap_or_default());
                        }
                        if !rejected && (!final_chunk_is_eos || size == 0) {
                            let mut eos = None;
                            assert!(run_request_body(&pipeline, &mut eos, true, &mut ctx).await.is_ok());
                            assert!(eos.is_none());
                        }
                        assert_eq!(forwarded, bytes[..accepted]);
                        assert_eq!(rejected, size > limit);
                        if !rejected {
                            assert_eq!(ctx.request_body_bytes, u64::try_from(size).unwrap());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn pre_read_body_drains_chunks_in_order() {
        let mut ctx = make_ctx();
        ctx.pre_read_body = Some(VecDeque::from([
            Bytes::from_static(b"first"),
            Bytes::from_static(b"second"),
            Bytes::from_static(b"third"),
        ]));

        let chunks = ctx.pre_read_body.as_mut().unwrap();
        assert_eq!(
            chunks.pop_front().unwrap(),
            Bytes::from_static(b"first"),
            "first chunk should drain first"
        );
        assert_eq!(
            chunks.pop_front().unwrap(),
            Bytes::from_static(b"second"),
            "second chunk should drain second"
        );
        assert_eq!(
            chunks.pop_front().unwrap(),
            Bytes::from_static(b"third"),
            "third chunk should drain third"
        );
        assert!(chunks.is_empty(), "deque should be empty after draining all chunks");
    }

    #[test]
    fn pre_read_body_empty_deque_yields_none() {
        let mut ctx = make_ctx();
        ctx.pre_read_body = Some(VecDeque::new());

        let chunks = ctx.pre_read_body.as_ref().unwrap();
        assert!(chunks.is_empty(), "empty deque should report is_empty");
    }

    #[test]
    fn pre_read_body_cleared_after_last_pop() {
        let mut ctx = make_ctx();
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"only")]));

        let chunks = ctx.pre_read_body.as_mut().unwrap();
        let popped = chunks.pop_front();
        assert_eq!(
            popped.unwrap(),
            Bytes::from_static(b"only"),
            "single chunk should drain"
        );
        assert!(chunks.is_empty(), "deque should be empty after last pop");

        if chunks.is_empty() {
            ctx.pre_read_body = None;
        }
        assert!(
            ctx.pre_read_body.is_none(),
            "pre_read_body should be None after draining all chunks"
        );
    }

    #[test]
    fn drain_prefers_adapted_body_when_adaptation_ran() {
        let mut ctx = make_ctx();
        // Canonical pre-read is present but must be ignored once adaptation ran.
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"canonical")]));
        ctx.adapted_request_body = Some(VecDeque::from([Bytes::from_static(b"ADAPTED")]));
        ctx.retained_adapted_request_body = Some(VecDeque::from([Bytes::from_static(b"ADAPTED")]));

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body), "drain is active");
        assert_eq!(body, Some(Bytes::from_static(b"ADAPTED")), "adapted body forwarded");

        // Exhausted: forwards nothing, never falls back to the canonical body.
        let mut next = None;
        assert!(
            drain_pre_read_body(&mut ctx, &mut next),
            "drain stays active after exhaustion"
        );
        assert_eq!(next, None, "no fallback to canonical bytes once adapted is drained");
        assert!(
            ctx.pre_read_body.is_some(),
            "canonical pre-read body is left intact but bypassed"
        );
    }

    #[test]
    fn drain_uses_canonical_body_when_no_adaptation() {
        let mut ctx = make_ctx();
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"canonical")]));

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body), "drain is active");
        assert_eq!(body, Some(Bytes::from_static(b"canonical")), "canonical body forwarded");
        assert!(ctx.pre_read_body.is_none(), "canonical body cleared after draining");
    }

    #[test]
    fn drain_inactive_when_no_pre_read() {
        let mut ctx = make_ctx();
        let mut body = Some(Bytes::from_static(b"streamed"));
        assert!(!drain_pre_read_body(&mut ctx, &mut body), "no drain, normal processing");
        assert_eq!(body, Some(Bytes::from_static(b"streamed")), "body untouched");
    }

    #[test]
    fn drain_empty_adapted_body_forwards_nothing() {
        let mut ctx = make_ctx();
        ctx.adapted_request_body = Some(VecDeque::new());
        ctx.retained_adapted_request_body = Some(VecDeque::new());

        let mut body = Some(Bytes::from_static(b"stale"));
        assert!(
            drain_pre_read_body(&mut ctx, &mut body),
            "drain is active for empty adapted body"
        );
        assert_eq!(body, None, "empty adapted body forwards nothing (Content-Length: 0)");
    }

    #[test]
    fn drain_clears_adapted_body_after_exhaustion() {
        let mut ctx = make_ctx();
        ctx.adapted_request_body = Some(VecDeque::from([Bytes::from_static(b"chunk1")]));
        ctx.retained_adapted_request_body = Some(VecDeque::from([Bytes::from_static(b"chunk1")]));

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body), "first drain active");
        assert_eq!(body, Some(Bytes::from_static(b"chunk1")));

        // After draining all chunks, adapted_request_body should be set to None
        let mut body2 = None;
        assert!(
            drain_pre_read_body(&mut ctx, &mut body2),
            "drain remains active with empty adapted body"
        );
        assert_eq!(body2, None, "no more chunks");
        assert!(
            ctx.adapted_request_body.is_none(),
            "adapted body cleared after exhaustion"
        );
    }

    #[test]
    fn drain_with_multiple_adapted_chunks() {
        let mut ctx = make_ctx();
        ctx.adapted_request_body = Some(VecDeque::from([
            Bytes::from_static(b"adapted1"),
            Bytes::from_static(b"adapted2"),
            Bytes::from_static(b"adapted3"),
        ]));
        ctx.retained_adapted_request_body = Some(VecDeque::new());

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::from_static(b"adapted1")));

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::from_static(b"adapted2")));

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::from_static(b"adapted3")));

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, None, "exhausted");
    }

    #[test]
    fn drain_adapted_body_none_but_marker_present() {
        let mut ctx = make_ctx();
        // Marker is present but adapted_request_body is None (already drained)
        ctx.adapted_request_body = None;
        ctx.retained_adapted_request_body = Some(VecDeque::new());

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body), "drain active due to marker");
        assert_eq!(body, None, "no body when adapted is None");
    }

    #[test]
    fn drain_pre_read_multiple_chunks() {
        let mut ctx = make_ctx();
        ctx.pre_read_body = Some(VecDeque::from([
            Bytes::from_static(b"chunk1"),
            Bytes::from_static(b"chunk2"),
        ]));

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::from_static(b"chunk1")));
        assert!(ctx.pre_read_body.is_some(), "still has chunks");

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::from_static(b"chunk2")));
        assert!(ctx.pre_read_body.is_none(), "cleared after last chunk");
    }

    #[test]
    fn drain_pre_read_body_none_returns_false() {
        let mut ctx = make_ctx();
        let mut body = Some(Bytes::from_static(b"regular"));

        assert!(
            !drain_pre_read_body(&mut ctx, &mut body),
            "no drain when pre_read_body is None"
        );
        assert_eq!(body, Some(Bytes::from_static(b"regular")), "body unchanged");
    }

    #[test]
    fn drain_adapted_empty_deque_clears_immediately() {
        let mut ctx = make_ctx();
        ctx.adapted_request_body = Some(VecDeque::new());
        ctx.retained_adapted_request_body = Some(VecDeque::new());

        let mut body = Some(Bytes::from_static(b"ignored"));
        assert!(drain_pre_read_body(&mut ctx, &mut body), "drain active");
        assert_eq!(body, None, "empty deque yields None");
        assert!(ctx.adapted_request_body.is_none(), "empty deque cleared immediately");
    }

    #[test]
    fn drain_pre_read_single_empty_chunk() {
        let mut ctx = make_ctx();
        ctx.pre_read_body = Some(VecDeque::from([Bytes::new()]));

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::new()), "empty chunk forwarded");
        assert!(ctx.pre_read_body.is_none(), "cleared after draining");
    }

    #[test]
    fn drain_adapted_marker_prevents_canonical_fallback() {
        let mut ctx = make_ctx();
        // Canonical body present, adapted exhausted, but marker present
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"canonical")]));
        ctx.adapted_request_body = Some(VecDeque::new());
        ctx.retained_adapted_request_body = Some(VecDeque::new());

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, None, "no fallback to canonical");
        assert!(ctx.pre_read_body.is_some(), "canonical body untouched");
    }

    #[test]
    fn drain_body_mutation_only_when_active() {
        let mut ctx = make_ctx();
        let original_body = Bytes::from_static(b"original");
        let mut body = Some(original_body.clone());

        // No drain active
        assert!(!drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(original_body), "body unchanged when inactive");
    }

    #[test]
    fn drain_adapted_body_is_none_or_empty_check() {
        let mut ctx = make_ctx();
        ctx.adapted_request_body = Some(VecDeque::from([Bytes::from_static(b"last")]));
        ctx.retained_adapted_request_body = Some(VecDeque::new());

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::from_static(b"last")));

        // Now adapted_request_body is Some(empty VecDeque), should be cleared
        let mut body2 = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body2));
        assert_eq!(body2, None);
        assert!(
            ctx.adapted_request_body.is_none(),
            "empty VecDeque cleared via is_none_or(is_empty)"
        );
    }

    #[test]
    fn drain_priority_adapted_over_canonical() {
        let mut ctx = make_ctx();
        // Both present, adapted should win
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"canonical")]));
        ctx.adapted_request_body = Some(VecDeque::from([Bytes::from_static(b"adapted")]));
        ctx.retained_adapted_request_body = Some(VecDeque::new());

        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::from_static(b"adapted")), "adapted has priority");
        assert!(
            ctx.pre_read_body.is_some(),
            "canonical not touched when adapted present"
        );
    }

    #[test]
    fn drain_state_transitions() {
        let mut ctx = make_ctx();

        // State 1: No drain
        let mut body = None;
        assert!(!drain_pre_read_body(&mut ctx, &mut body));

        // State 2: Add pre_read_body, drain becomes active
        ctx.pre_read_body = Some(VecDeque::from([Bytes::from_static(b"chunk")]));
        let mut body = None;
        assert!(drain_pre_read_body(&mut ctx, &mut body));
        assert_eq!(body, Some(Bytes::from_static(b"chunk")));

        // State 3: Drained, becomes inactive
        let mut body = None;
        assert!(!drain_pre_read_body(&mut ctx, &mut body));
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Create a default request context for body filter tests.
    fn make_ctx() -> PingoraRequestCtx {
        PingoraRequestCtx::default()
    }
}
