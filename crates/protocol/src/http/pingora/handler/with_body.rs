// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Pingora HTTP handler with body filter hooks enabled.
//!
//! [`PingoraHttpHandler`] is the full-featured `ProxyHttp` implementation
//! used when the pipeline's [`BodyCapabilities`] declare request or
//! response body access. It delegates each Pingora lifecycle hook to
//! the corresponding submodule and enables Pingora's compression
//! module when a compression filter is configured.
//!
//! [`BodyCapabilities`]: praxis_filter::body::BodyCapabilities

use std::{sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use pingora_core::{
    Result,
    modules::http::{HttpModules, compression::ResponseCompressionBuilder},
    upstreams::peer::HttpPeer,
};
use pingora_proxy::{FailToProxy, ProxyHttp, Session};
use praxis_core::{retry::reused_only_replay_safe, server::LifecycleHandle};
use praxis_filter::{BodyMode, CompressionConfig, FilterPipeline};
use tokio::sync::Semaphore;
use tracing::{Instrument as _, debug};

#[cfg(feature = "bandwidth")]
use super::bandwidth;
#[cfg(feature = "forward-proxy")]
use super::connect;
use super::{
    compression::{adjust_compression, configure_compression},
    connected_to_upstream, fail_to_proxy,
    health_util::{ended_by_client, record_passive_health},
    hop_by_hop::{self, RemoveHeader as _},
    logging_util::{emit_completion_observers, logging_cleanup},
    metrics_util::emit_request_metrics,
    request_body_filter, request_filter, response_body_filter, response_filter, response_trailer_filter,
    response_trailers,
    retry::is_dial_failure,
    retry_util::{self, fall_back_to_next_address, handle_connect_failure, limit_attempts, release_retry_state},
    span_util::record_response_span_attributes,
    upstream_peer, upstream_request, via,
};
use crate::http::pingora::{context::PingoraRequestCtx, metrics};

// -----------------------------------------------------------------------------
// PingoraHttpHandler
// -----------------------------------------------------------------------------

/// Pingora HTTP handler that overrides body filter hooks.
///
/// Used when the pipeline contains filters that declare
/// body access via [`BodyAccess`].
///
/// The pipeline is held behind [`ArcSwap`] so it can be
/// atomically replaced by hot config reload without
/// disrupting in-flight requests.
///
/// ```ignore
/// // Requires a `FilterPipeline` and Pingora server runtime.
/// use std::sync::Arc;
///
/// use arc_swap::ArcSwap;
/// use praxis_protocol::http::pingora::handler::PingoraHttpHandler;
///
/// let handler = PingoraHttpHandler::new(
///     Arc::new(ArcSwap::from_pointee(pipeline)),
///     None,
///     None,
///     None,
///     ::metrics::SharedString::const_str("http"),
/// );
/// ```
///
/// [`BodyAccess`]: praxis_filter::BodyAccess
/// [`ArcSwap`]: arc_swap::ArcSwap
pub struct PingoraHttpHandler {
    /// Server-scoped overload controller.
    pub(super) overload: Arc<praxis_core::overload::Signal>,
    /// Compression configuration snapshot for module registration.
    ///
    /// Used only by [`init_downstream_modules`] to register the
    /// compression module at startup. Per-request compression
    /// levels are read from the live pipeline via [`ArcSwap`]
    /// so that hot-reload updates take effect immediately.
    ///
    /// Module registration itself is one-shot in Pingora;
    /// adding compression to a listener that had none at
    /// startup requires a restart.
    ///
    /// [`init_downstream_modules`]: Self::init_downstream_modules
    /// [`ArcSwap`]: arc_swap::ArcSwap
    compression: Option<CompressionConfig>,

    /// Per-listener connection semaphore for max connections.
    connection_semaphore: Option<Arc<Semaphore>>,

    /// Per-listener idle keep-alive timeout for HTTP/1.x clients, in
    /// seconds.
    downstream_keepalive_timeout_secs: Option<u64>,

    /// Per-listener downstream read timeout.
    downstream_read_timeout: Option<Duration>,

    /// Listener name for connection metrics.
    listener_name: ::metrics::SharedString,

    /// Forward-proxy (CONNECT) runtime, when the listener enables it.
    #[cfg(feature = "forward-proxy")]
    forward_proxy: Option<connect::ForwardProxyRuntime>,

    /// Swappable filter pipeline.
    pipeline: Arc<ArcSwap<FilterPipeline>>,

    /// Shared lifecycle state used for downstream drain headers.
    lifecycle: LifecycleHandle,
}

impl PingoraHttpHandler {
    /// Create a handler with body filter support.
    #[expect(
        clippy::too_many_arguments,
        reason = "the handler carries every listener-scoped limit plus the shared lifecycle"
    )]
    pub(super) fn new(
        pipeline: Arc<ArcSwap<FilterPipeline>>,
        downstream_read_timeout: Option<Duration>,
        downstream_keepalive_timeout_secs: Option<u64>,
        connection_semaphore: Option<Arc<Semaphore>>,
        listener_name: ::metrics::SharedString,
        #[cfg(feature = "forward-proxy")] forward_proxy: Option<connect::ForwardProxyRuntime>,
        lifecycle: LifecycleHandle,
    ) -> Self {
        let compression = pipeline.load().compression_config().cloned();
        Self {
            overload: Arc::default(),
            compression,
            connection_semaphore,
            downstream_keepalive_timeout_secs,
            downstream_read_timeout,
            listener_name,
            #[cfg(feature = "forward-proxy")]
            forward_proxy,
            pipeline,
            lifecycle,
        }
    }
}

/// Mark HTTP/1 responses so clients reconnect after readiness-first drain.
pub(in crate::http) fn add_drain_connection_close(
    session: &mut Session,
    response: &mut pingora_http::ResponseHeader,
    ctx: &PingoraRequestCtx,
    lifecycle: &LifecycleHandle,
) -> Result<()> {
    let is_http1 = matches!(
        ctx.client_http_version,
        Some(http::Version::HTTP_10 | http::Version::HTTP_11)
    );
    if lifecycle.phase() == praxis_core::server::LifecyclePhase::Draining
        && is_http1
        && !ctx.connection_upgraded
        && !response.status.is_informational()
    {
        session.set_keepalive(None);
        response.remove_header("Connection");
        response.insert_header("Connection", "close")?;
    }
    Ok(())
}

/// Resolve retry safety for a stale (`ReusedOnly`) upstream connection.
///
/// Applies [`reused_only_replay_safe`] to the live session's replay-buffer
/// state and stamps the decision onto the error.
fn resolve_reused_only_retry(
    session: &Session,
    client_reused: bool,
    mut e: Box<pingora_core::Error>,
) -> Box<pingora_core::Error> {
    let replay_safe = reused_only_replay_safe(client_reused, session.as_ref().retry_buffer_truncated());
    if !replay_safe {
        debug!(
            client_reused,
            "clearing reused-connection retry: fresh connection or truncated replay buffer"
        );
    }
    e.set_retry(replay_safe);
    e
}

/// Remember a streamed writer whose output is not retained for replay.
fn record_streaming_writer(pipeline: &FilterPipeline, body: Option<&Bytes>, end: bool, ctx: &mut PingoraRequestCtx) {
    if !ctx.streaming_request_writer_ran
        && ctx.pre_read_body.is_none()
        && ctx.retained_pre_read_body.is_none()
        && ctx.retained_adapted_request_body.is_none()
        && !matches!(ctx.request_body_mode, BodyMode::SizeLimit { .. })
        && (body.is_some() || end)
        && pipeline.has_eligible_request_body_writer(&ctx.cached_executed_filter_indices, &ctx.cached_body_done_indices)
    {
        ctx.streaming_request_writer_ran = true;
    }
}

#[async_trait]
impl ProxyHttp for PingoraHttpHandler {
    type CTX = PingoraRequestCtx;

    fn on_connection_reuse(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
        previous: Box<dyn std::any::Any + Send + Sync>,
    ) {
        if let Ok(parsed) = previous.downcast::<crate::overload::HeaderParsed>() {
            parsed.0.notify_one();
        }
    }

    fn new_ctx(&self) -> Self::CTX {
        PingoraRequestCtx {
            listener_name: self.listener_name.clone(),
            overload: Some(Arc::clone(&self.overload)),
            ..PingoraRequestCtx::default()
        }
    }

    /// Registers Pingora's compression module when compression is
    /// configured; otherwise skips registration.
    fn init_downstream_modules(&self, modules: &mut HttpModules) {
        if let Some(cfg) = &self.compression {
            debug!(level = cfg.default_level, "registering compression module");
            // The shared level can exceed gzip's maximum. Keep every algorithm
            // disabled until early_request_filter applies safe per-request levels.
            modules.add_module(ResponseCompressionBuilder::enable(0));
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "admission guards and compression setup precede all request module hooks"
    )]
    async fn early_request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        ctx.lifecycle = Some(self.lifecycle.clone());
        // Defensively clear upstream-contact state at the first per-request hook.
        // The current Pingora fork builds a fresh context per request
        // (persist_connection_context is off), so nothing leaks across keep-alive
        // requests today; this is belt-and-suspenders that keeps the invariant
        // true before every rejection path (the 503s below and the early exits in
        // request_filter) should context reuse ever be enabled.
        #[cfg(feature = "test-support")]
        if let Some(signal) = &ctx.overload {
            ctx.extensions.insert(Arc::clone(signal));
        }
        ctx.upstream_for_retry = None;
        ctx.upstream_contacted = false;
        // Record the client's HTTP version before the admission checks below
        // can reject, so their 503s can run the drain Connection: close marker.
        // request_filter assigns the same value later from the same source.
        ctx.client_http_version = Some(session.req_header().version);

        if self.overload.is_saturated() {
            metrics::record_overload_reject("pressure");
            return reject_503(session, "1", "sustained resource pressure", ctx, &self.lifecycle).await;
        }
        if praxis_core::memory::is_exceeded() {
            metrics::record_overload_reject(metrics::OVERLOAD_REASON_MEMORY);
            return reject_503(session, "5", "memory pressure exceeded", ctx, &self.lifecycle).await;
        }

        let Some(fd_admission) = praxis_core::fd::try_admit() else {
            metrics::record_overload_reject(metrics::OVERLOAD_REASON_FILE_DESCRIPTORS);
            return reject_503(
                session,
                "1",
                "file descriptor limit nearly exhausted",
                ctx,
                &self.lifecycle,
            )
            .await;
        };
        ctx.fd_admission = Some(fd_admission);

        let (exceeded, permit) = crate::connections::try_acquire_global();
        ctx._global_connection_permit = permit;
        if exceeded {
            metrics::record_overload_reject(metrics::OVERLOAD_REASON_GLOBAL_CONNECTIONS);
            return reject_503(session, "1", "global max connections exceeded", ctx, &self.lifecycle).await;
        }

        if let Some(sem) = &self.connection_semaphore {
            if let Ok(permit) = Arc::clone(sem).try_acquire_owned() {
                ctx._connection_permit = Some(permit);
            } else {
                metrics::record_overload_reject(metrics::OVERLOAD_REASON_LISTENER_CONNECTIONS);
                return reject_503(session, "1", "max connections exceeded", ctx, &self.lifecycle).await;
            }
        }

        ctx._active_request = Some(metrics::ActiveRequestGuard::acquire(self.listener_name.clone()));

        if !session.is_http2() && self.downstream_read_timeout.is_none() {
            session.set_read_timeout(Some(Duration::from_secs(60)));
        }
        if let Some(timeout) = self.downstream_read_timeout {
            debug!(
                timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                "applying downstream read timeout"
            );
            session.set_read_timeout(Some(timeout));
        }

        // Bound a keep-alive the client and protocol already allow, never turn one
        // on: an HTTP/1.0 client without `Connection: keep-alive` must still be closed.
        if session.get_keepalive().is_some() {
            if !session.is_http2() && self.overload.should_disable_keepalive() {
                // Under pressure, close the connection after the response so
                // descriptors are freed sooner. Only affects HTTP/1; HTTP/2
                // multiplexes over a single connection.
                session.set_keepalive(None);
            } else if let Some(secs) = self.downstream_keepalive_timeout_secs {
                session.set_keepalive(Some(
                    self.overload.scale_timeout(Duration::from_secs(secs)).as_secs().max(1),
                ));
            }
        }

        // Pingora parses Accept-Encoding after this hook, before request_filter.
        // Configure here so explicit levels work even with a zero shared level,
        // and synthetic responses cannot bypass algorithm limits or disablement.
        let pipeline = ctx.pin_pipeline(&self.pipeline);
        configure_compression(&mut session.downstream_modules_ctx, pipeline.compression_config());
        Ok(())
    }

    #[cfg_attr(
        feature = "forward-proxy",
        expect(
            clippy::large_stack_frames,
            reason = "session and pinned pipeline state across the pipeline await"
        )
    )]
    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        ctx.lifecycle = Some(self.lifecycle.clone());
        request_filter::pipeline::remember_downstream_connection(session, ctx);
        let pipeline = ctx.pin_pipeline(&self.pipeline);
        // An absolute-form request reaches the filters with the canonical
        // `Host` its target names (RFC 9112 Section 3.2.2).
        #[cfg(feature = "forward-proxy")]
        if let Some(forward_proxy) = &self.forward_proxy {
            if session.req_header().method == http::Method::CONNECT {
                return connect::handle(forward_proxy, &pipeline, session, ctx).await;
            }
            connect::set_forward_host(session)?;
        }
        if Box::pin(request_filter::execute(&pipeline, session, ctx)).await? {
            return Ok(true);
        }
        // Forward-proxy egress for absolute-form plain requests; every other
        // shape continues through the reverse-proxy path. The destination
        // rules decide before any upstream is contacted, a hedged one
        // included.
        #[cfg(feature = "forward-proxy")]
        if let Some(forward_proxy) = &self.forward_proxy
            && connect::forward_egress(forward_proxy, session, ctx).await?
        {
            return Ok(true);
        }
        #[cfg(feature = "hedged-requests")]
        if Box::pin(request_filter::dispatch_hedged(&pipeline, session, ctx)).await? {
            return Ok(true);
        }
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        let deadline = retry_util::grpc_deadline(ctx);
        if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err(expired_upload(ctx));
        }
        // Pure no-op fast path (mirroring execute's own early returns,
        // which emit nothing): skip the pipeline Arc clone, span clone,
        // and future instrumentation per chunk when no body filter can
        // run — the default configuration for proxied bodies.
        if ctx.connection_upgraded {
            ctx.request_replay_prefix_pending = false;
            return Ok(());
        }
        if ctx.pre_read_body.is_none()
            && let Some(pinned) = &ctx.pinned_pipeline
            && !pinned.body_capabilities().needs_request_body
        {
            ctx.request_replay_prefix_pending = false;
            return Ok(());
        }
        let pipeline = ctx.pipeline(&self.pipeline);
        record_streaming_writer(&pipeline, body.as_ref(), end_of_stream, ctx);
        let span = ctx.request_span.clone();
        let hooks = request_body_filter::execute(&pipeline, body, end_of_stream, ctx).instrument(span);
        let result = retry_util::within_grpc_deadline(deadline, std::pin::pin!(hooks)).await;
        result.ok_or_else(|| expired_upload(ctx))?
    }

    async fn upstream_response_trailer_filter(
        &self,
        session: &mut Session,
        upstream_trailers: &mut http::HeaderMap,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        let span = ctx.request_span.clone();
        let entered = span.enter();
        hop_by_hop::strip_reserved_internal_header_map(upstream_trailers);
        response_trailers::capture(upstream_trailers, ctx);
        drop(entered);
        // Only this hook propagates errors. The downstream trailer hook merely logs them.
        if let Some(deadline) = retry_util::grpc_deadline(ctx) {
            let work = self.response_trailer_filter(session, upstream_trailers, ctx);
            let Some(result) = retry_util::within_grpc_deadline(Some(deadline), work).await else {
                praxis_filter::cancel_download_pace(&mut ctx.extensions);
                return Err(upstream_peer::local_expiry(ctx));
            };
            ctx.extensions.insert(PreparedTrailerBody(result?));
        }
        Ok(())
    }

    async fn response_trailer_filter(
        &self,
        session: &mut Session,
        upstream_trailers: &mut http::HeaderMap,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Bytes>>
    where
        Self::CTX: Send + Sync,
    {
        if let Some(prepared) = ctx.extensions.remove::<PreparedTrailerBody>() {
            return deliver_prepared_trailers(session, upstream_trailers, ctx, prepared).await;
        }
        let pipeline = ctx.pipeline(&self.pipeline);
        let span = ctx.request_span.clone();
        async {
            let hooks = run_trailer_hooks(&pipeline, upstream_trailers, ctx);
            let produced = match request_filter::run_response_until_downstream_closes(session, hooks).await {
                Ok(Ok(produced)) => produced,
                Err(closed) => {
                    // Pingora logs an error from this hook and forwards the
                    // trailers anyway, so end the response here instead.
                    request_filter::record_downstream_close(ctx, &closed);
                    session.as_downstream_mut().shutdown().await;
                    return Ok(None);
                },
                Ok(Err(error)) => {
                    debug!(%error, "synthetic response EOF failed; aborting downstream");
                    abort_trailer_delivery(session, ctx).await;
                    return Ok(None);
                },
            };
            hop_by_hop::strip_reserved_internal_header_map(upstream_trailers);
            let delivery = complete_trailer_task(session, upstream_trailers, ctx, produced).await;
            if delivery.is_err() {
                abort_trailer_delivery(session, ctx).await;
            }
            delivery
        }
        .instrument(span)
        .await
    }

    async fn response_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>>
    where
        Self::CTX: Send + Sync,
    {
        let deadline = retry_util::grpc_deadline(ctx);
        if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err(upstream_peer::local_expiry(ctx));
        }
        // Same silent fast path as the request side, keeping execute's
        // delivery-complete bookkeeping.
        if ctx.connection_upgraded {
            return Ok(None);
        }
        if let Some(pinned) = &ctx.pinned_pipeline
            && !pinned.body_capabilities().needs_response_body
        {
            bound_downstream_write(session, ctx, deadline)?;
            if end_of_stream {
                ctx.response_delivery_complete = true;
            }
            return Ok(None);
        }
        let span = ctx.request_span.clone();
        let pipeline = ctx.pipeline(&self.pipeline);
        // Boxed so the fast path above, taken per chunk, keeps a small future.
        let hooks = Box::pin(filter_response_body(session, &pipeline, body, end_of_stream, ctx).instrument(span));
        let result = retry_util::within_grpc_deadline(deadline, hooks).await;
        let delay = result.ok_or_else(|| upstream_peer::local_expiry(ctx))??;
        bound_downstream_write(session, ctx, deadline)?;
        Ok(delay)
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        e: Box<pingora_core::Error>,
    ) -> Box<pingora_core::Error> {
        let span = ctx.request_span.clone();
        let _entered = span.enter();
        // A failed fresh dial has already spent this retry.
        ctx.pending_backoff = None;
        connected_to_upstream::record_attempt_failure(e.as_ref(), ctx);
        // A truncated replay buffer means a retry would resend a partial
        // request body — refuse rather than corrupt the request upstream.
        if session.as_mut().retry_buffer_truncated() {
            let mut e = e;
            e.set_retry(false);
            return e;
        }
        // A refused address is not the endpoint's verdict when its name has
        // other addresses: dial the next one before the retry policy decides.
        let tcp_connected = ctx
            .tcp_connect_probe
            .as_ref()
            .is_some_and(super::retry::TcpConnectProbe::connected);
        if is_dial_failure(&e, tcp_connected) && fall_back_to_next_address(ctx) {
            let mut e = e;
            e.set_retry(true);
            return e;
        }
        handle_connect_failure(ctx, e)
    }

    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        e: Box<pingora_core::Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<pingora_core::Error> {
        connected_to_upstream::record_attempt_failure(e.as_ref(), ctx);
        if retry_is_final(session, &e, ctx) {
            let mut e = e;
            e.set_retry(false);
            return e;
        }
        // A truncated replay buffer means a retry would resend a partial
        // request body — silent request corruption.
        let truncated = session.as_mut().retry_buffer_truncated();
        // Preserve an explicit retry decision from the response-status path
        // (already validated by the policy engine) — but still refuse it if the
        // replay buffer was truncated. should_retry's body-size guard makes
        // this unreachable while retry_body_limit_bytes stays capped at
        // Pingora's replay-buffer size, but that invariant lives in config
        // validation, not here; guarding locally keeps the two other retry
        // paths' replay-safety property from resting on an external cap.
        if matches!(e.retry, pingora_core::RetryType::Decided(true)) {
            if truncated {
                let mut e = e;
                e.set_retry(false);
                return e;
            }
            return limit_attempts(ctx, e);
        }
        // Stale-connection (ReusedOnly) errors skip the retry budget but still
        // require replay safety; see resolve_reused_only_retry.
        // See docs/architecture/http-correctness.md.
        if matches!(e.retry, pingora_core::RetryType::ReusedOnly) {
            return limit_attempts(ctx, resolve_reused_only_retry(session, client_reused, e));
        }
        let e = e.more_context(format!("Peer: {peer}"));
        if truncated {
            let mut e = e;
            e.set_retry(false);
            return e;
        }
        // Mid-proxy errors (reset, refused stream, etc.) go through the same
        // policy engine as connect failures — Pingora's decide_reuse must not
        // bypass idempotency / budget / max_retries guards.
        handle_connect_failure(ctx, e)
    }

    async fn fail_to_proxy(&self, session: &mut Session, e: &pingora_core::Error, ctx: &mut Self::CTX) -> FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        record_downstream_expiry(ctx, e).await;
        let span = ctx.request_span.clone();
        fail_to_proxy::execute(session, e, ctx).instrument(span).await
    }

    fn suppress_error_log(&self, session: &Session, ctx: &Self::CTX, error: &pingora_core::Error) -> bool {
        ctx.rejection_cleanup_pending
            && fail_to_proxy::expected_filter_rejection(error, ctx)
            && session.response_written().is_some_and(fail_to_proxy::is_final_response)
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut pingora_http::RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        let span = ctx.request_span.clone();
        let _entered = span.enter();
        retry_util::check_deadline(ctx, upstream_peer::local_expiry)?;
        // BodyDone applies to one attempt; retries replay downstream bytes.
        let pipeline = ctx.pipeline(&self.pipeline);
        pipeline.clear_request_body_done(&mut ctx.cached_body_done_indices);

        // Praxis enables buffering before its pre-read; Pingora enables it
        // before the streaming body reader. A non-empty, untruncated reader
        // therefore supplies exactly one prefix callback on this attempt.
        ctx.request_replay_prefix_pending =
            session.downstream_session.body_bytes_read() > 0 && !session.downstream_session.retry_buffer_truncated();

        let is_upgrade = session.is_upgrade_req();
        upstream_request::strip_hop_by_hop(upstream_request, is_upgrade);
        upstream_request::restore_te_trailers(upstream_request, &session.req_header().headers);
        upstream_request.strip_reserved_internal();
        upstream_request::apply_authority_override(upstream_request, ctx)?;
        upstream_request::apply_rewritten_path(upstream_request, ctx)?;
        upstream_request::apply_base_path(upstream_request, ctx)?;
        upstream_request::apply_mutated_content_length(upstream_request, ctx);
        // Runs once per attempt: on a retry, re-seed the retained mutated body
        // so the replayed bytes match the re-stamped Content-Length above (a
        // no-op on the first attempt and when no body writer ran).
        upstream_request::reseed_retry_body(ctx);
        upstream_request::apply_grpc_deadline_header(upstream_request, ctx);
        let client_ver = ctx.client_http_version.unwrap_or(http::Version::HTTP_11);
        via::append_request_via(upstream_request, client_ver);
        #[cfg(feature = "otel")]
        inject_upstream_trace_context(upstream_request, &ctx.upstream_client_span)?;
        if let Some(upstream) = ctx.upstream_for_retry.as_ref() {
            ctx.extensions
                .insert(praxis_filter::UpstreamForwardedEndpoint(Arc::clone(&upstream.address)));
        }
        upstream_request::validate_admitted_upgrade(upstream_request, ctx)?;
        Ok(())
    }

    async fn adjust_upstream_modules(
        &self,
        _session: &mut Session,
        upstream_response: &pingora_http::ResponseHeader,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // Pingora reports the end of stream only here; `response_filter` gets
        // the head alone.
        ctx.upstream_head_ended_stream = end_of_stream && !upstream_response.status.is_informational();
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut pingora_http::ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // Taken before a status retry can return, so it never reaches the next attempt.
        let ended_at_head = std::mem::take(&mut ctx.upstream_head_ended_stream);
        close_keepalive_under_overload(session, ctx.overload.as_deref());
        let pipeline = ctx.pipeline(&self.pipeline);
        let span = ctx.request_span.clone();
        let client_span = ctx.upstream_client_span.clone();
        let exchange_span = ctx.upstream_exchange_span.clone();
        let upstream_ver = upstream_response.version;
        let deadline = retry_util::grpc_deadline(ctx);
        let head = async {
            let result = response_filter::execute(&pipeline, upstream_response, ctx).await;
            close_keepalive_under_overload(session, ctx.overload.as_deref());
            result?;
            add_drain_connection_close(session, upstream_response, ctx, &self.lifecycle)?;
            // RFC 9110 §7.6.3: the response Via received-protocol is the leg this
            // proxy received the response on — the upstream connection — not the
            // downstream client's version, captured before filters can rebuild
            // the header.
            via::append_response_via(upstream_response, upstream_ver);
            adjust_compression(session, upstream_response, pipeline.compression_config());
            #[cfg(feature = "bandwidth")]
            if !ended_at_head {
                bandwidth::prepare_response_head(session, upstream_response, ctx);
            }
            if ctx.connection_upgraded {
                super::logging_util::log_accepted_upgrade(&pipeline, ctx);
            }
            if ended_at_head {
                response_body_filter::end_at_head(session, &pipeline, upstream_response.status, ctx).await?;
            }
            Ok(())
        };
        let work = head.instrument(exchange_span).instrument(client_span).instrument(span);
        let result = retry_util::within_grpc_deadline(deadline, std::pin::pin!(work)).await;
        result.ok_or_else(|| upstream_peer::local_expiry(ctx))?
    }

    async fn upstream_peer(&self, _session: &mut Session, ctx: &mut Self::CTX) -> Result<Box<HttpPeer>> {
        let span = ctx.request_span.clone();
        let peer = upstream_peer::execute(ctx).instrument(span).await?;
        connected_to_upstream::open_attempt(&peer, ctx);
        Ok(peer)
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        digest: Option<&pingora_core::protocols::Digest>,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        // A pooled session is still refundable until upstream_request_filter.
        if !reused {
            ctx.pending_backoff = None;
        }
        if let Some(fd_admission) = ctx.fd_admission.as_mut() {
            fd_admission.connected(!reused);
        }
        let span = ctx.request_span.clone();
        let _entered = span.enter();
        let cluster = ctx.metrics_cluster_shared.clone().unwrap_or_else(metrics::cluster_none);
        if !reused && let Some(start) = ctx.upstream_connect_start.take() {
            metrics::record_upstream_connect_duration(cluster.clone(), start.elapsed().as_secs_f64());
        }
        if ctx.retries > 0 {
            metrics::record_upstream_retry(cluster, metrics::RETRY_RESULT_SUCCESS);
        }
        connected_to_upstream::record_connected(reused, digest, ctx);
        Ok(())
    }

    async fn logging(&self, session: &mut Session, e: Option<&pingora_core::Error>, ctx: &mut Self::CTX) {
        record_response_span_attributes(session, ctx);
        // Drop the exchange span before the request span so child
        // ends before parent in tracing output.
        let _exchange_span = std::mem::replace(&mut ctx.upstream_exchange_span, tracing::Span::none());
        _exchange_span.in_scope(|| {});
        drop(_exchange_span);
        let _client_span = std::mem::replace(&mut ctx.upstream_client_span, tracing::Span::none());
        _client_span.in_scope(|| {});
        drop(_client_span);
        let span = std::mem::replace(&mut ctx.request_span, tracing::Span::none());
        let written_status = session.response_written().map_or(0, |resp| resp.status.as_u16());
        async {
            let pipeline = ctx.pipeline(&self.pipeline);
            emit_request_metrics(session, ctx);
            record_passive_health(&pipeline, e, ctx);
            release_retry_state(ctx);
            ctx.ended_by_client = ended_by_client(e, ctx.upstream_response_status);
            logging_cleanup(&pipeline, ctx).await;
            // The paced writer settles its own grants. Anything still here never reached it.
            praxis_filter::cancel_bandwidth(&mut ctx.extensions);
            emit_completion_observers(&pipeline, written_status, ctx);
        }
        .instrument(span)
        .await;
        // Pingora has released the upstream; record completion before lingering.
        if std::mem::take(&mut ctx.rejection_cleanup_pending) {
            crate::http::pingora::rejection_cleanup::finish_rejection(session).await;
        }
    }
}

/// Close HTTP/1 keep-alive when pressure rose after request admission.
pub(super) fn close_keepalive_under_overload(session: &mut Session, signal: Option<&praxis_core::overload::Signal>) {
    if !session.is_http2() && signal.is_some_and(praxis_core::overload::Signal::should_disable_keepalive) {
        session.set_keepalive(None);
    }
}

/// Run the response-body hooks and the body prefixes for one chunk.
async fn filter_response_body(
    session: &mut Session,
    pipeline: &FilterPipeline,
    body: &mut Option<Bytes>,
    end_of_stream: bool,
    ctx: &mut PingoraRequestCtx,
) -> Result<Option<Duration>> {
    #[cfg(feature = "bandwidth")]
    super::body_prefix::restore_compression(session, &mut ctx.extensions);
    response_body_filter::execute(session, pipeline, body, end_of_stream, ctx).await?;
    #[cfg(feature = "bandwidth")]
    super::body_prefix::write_response_prefixes(session, ctx, body, end_of_stream).await?;
    Ok(None)
}

/// Use a body rejection because Pingora's HTTP/2 upload loop can swallow upstream write errors.
fn expired_upload(ctx: &mut PingoraRequestCtx) -> Box<pingora_core::Error> {
    ctx.pending_rejection = Some(fail_to_proxy::deadline_rejection());
    upstream_peer::local_expiry(ctx).into_down()
}

/// Whether a mid-proxy error must not be retried, whatever the policy says.
///
/// Local rejections remain final even before `fail_to_proxy` writes them.
/// A committed final response also cannot be replaced; informational
/// responses do not commit it and must not block an upstream retry. Even
/// `ReusedOnly` errors bypassing the policy engine must not replay an
/// oversized original or final body. An empty retained adaptation can be
/// just a phase marker when its output exceeded the buffer cap. Invalid
/// upgrades also remain final because Pingora may already have switched
/// the downstream to opaque tunnel mode after a 101. A downstream that left
/// is not a reason to ask the upstream again.
fn retry_is_final(session: &Session, error: &pingora_core::Error, ctx: &PingoraRequestCtx) -> bool {
    matches!(error.esource(), pingora_core::ErrorSource::Downstream)
        || ctx.local_deadline_expired
        || ctx.upgrade_failure.is_some()
        || ctx.pending_rejection.is_some()
        || super::retry::streaming_writer_cannot_replay(ctx)
        || super::retry::replay_body_size(ctx) > praxis_core::config::MAX_RETRY_BODY_LIMIT_BYTES
        || session.response_written().is_some_and(fail_to_proxy::is_final_response)
}

/// The downstream callback consumes this result once, even for unchanged trailers.
struct PreparedTrailerBody(Option<Bytes>);

/// Run the trailer filters, or only the synthetic end of stream when no
/// filter reads trailers.
async fn run_trailer_hooks(
    pipeline: &FilterPipeline,
    trailers: &mut http::HeaderMap,
    ctx: &mut PingoraRequestCtx,
) -> std::result::Result<response_trailer_filter::TrailerOutcome, String> {
    if pipeline.needs_response_trailers() {
        Box::pin(response_trailer_filter::execute(pipeline, trailers, ctx)).await
    } else {
        Box::pin(response_trailer_filter::dispatch_synthetic_eof(pipeline, ctx))
            .await
            .map(response_trailer_filter::TrailerOutcome::Forward)
    }
}

/// Inject the active exported HTTP client span into the finalized request.
#[cfg(feature = "otel")]
fn inject_upstream_trace_context(
    upstream_request: &mut pingora_http::RequestHeader,
    client_span: &tracing::Span,
) -> Result<()> {
    use tracing_opentelemetry::OpenTelemetrySpanExt as _;

    // This is the last request-header mutation hook. Replace conflicting
    // client/filter values with the client span exported for this attempt.
    let span_context = client_span.context();
    let mut propagated = http::HeaderMap::new();
    if praxis_core::trace_context::inject_context(&mut propagated, &span_context) {
        let _remove_traceparent = upstream_request.remove_header("traceparent");
        let _remove_tracestate = upstream_request.remove_header("tracestate");
        if let Some(value) = propagated.get("traceparent") {
            upstream_request.insert_header("traceparent", value.clone())?;
        }
        if let Some(value) = propagated.get("tracestate") {
            upstream_request.insert_header("tracestate", value.clone())?;
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Complete the one task Pingora allows this callback to return.
async fn complete_trailer_task(
    session: &mut Session,
    trailers: &http::HeaderMap,
    ctx: &mut PingoraRequestCtx,
    outcome: response_trailer_filter::TrailerOutcome,
) -> Result<Option<Bytes>> {
    #[cfg(feature = "bandwidth")]
    if praxis_filter::limits_download(&ctx.extensions) && bandwidth::ensure_final_head(session, ctx).await? {
        super::body_prefix::restore_compression(session, &mut ctx.extensions);
        let (payload, end_with_body) = match outcome {
            response_trailer_filter::TrailerOutcome::Forward(body) => (body, false),
            response_trailer_filter::TrailerOutcome::Convert(body) => (Some(body), true),
        };
        super::body_prefix::finish_before_trailers(session, &mut ctx.extensions, payload).await?;
        return Ok(end_with_body.then(Bytes::new));
    }
    Ok(match outcome {
        response_trailer_filter::TrailerOutcome::Forward(Some(bytes)) if !bytes.is_empty() && !trailers.is_empty() => {
            debug!("synthetic EOF bytes and trailers require separate Pingora tasks; aborting downstream");
            abort_trailer_delivery(session, ctx).await;
            None
        },
        response_trailer_filter::TrailerOutcome::Forward(Some(bytes)) if bytes.is_empty() => None,
        response_trailer_filter::TrailerOutcome::Forward(bytes) => bytes,
        response_trailer_filter::TrailerOutcome::Convert(bytes) => Some(bytes),
    })
}

/// Pingora ignores errors from the downstream trailer hook, so reset an expired stream before returning.
async fn deliver_prepared_trailers(
    session: &mut Session,
    upstream_trailers: &mut http::HeaderMap,
    ctx: &mut PingoraRequestCtx,
    prepared: PreparedTrailerBody,
) -> Result<Option<Bytes>> {
    let deadline = retry_util::grpc_deadline(ctx);
    if let Err(error) = bound_downstream_write(session, ctx, deadline) {
        upstream_trailers.clear();
        session.as_downstream_mut().shutdown().await;
        return Err(error);
    }
    Ok(prepared.0)
}

/// Cap the H2 write that Pingora performs after the response hook returns.
fn bound_downstream_write(
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    deadline: Option<std::time::Instant>,
) -> Result<()> {
    if let Some(end) = deadline
        && let pingora_core::protocols::http::ServerSession::H2(downstream) = session.as_downstream_mut()
    {
        let remaining = end.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            ctx.response_delivery_complete = false;
            return Err(upstream_peer::local_expiry(ctx));
        }
        let timeout = downstream_write_timeout(ctx, downstream.get_write_timeout(), remaining);
        downstream.set_write_timeout(Some(timeout));
    }
    Ok(())
}

/// Only the deadline-owned H2 timer can turn a client write failure into local expiry.
struct DeadlineCappedWrite;

/// Save which timer won when the body hook updates the downstream write limit.
fn downstream_write_timeout(ctx: &mut PingoraRequestCtx, current: Option<Duration>, remaining: Duration) -> Duration {
    if let Some(shorter) = current.filter(|timeout| *timeout < remaining) {
        ctx.extensions.remove::<DeadlineCappedWrite>();
        return shorter;
    }
    ctx.extensions.insert(DeadlineCappedWrite);
    remaining
}

/// Account for a stalled H2 write before downstream error handling and passive health.
async fn record_downstream_expiry(ctx: &mut PingoraRequestCtx, error: &pingora_core::Error) {
    if matches!(error.esource(), pingora_core::ErrorSource::Downstream)
        && matches!(error.etype(), pingora_core::ErrorType::WriteTimedout)
        && ctx.extensions.get::<DeadlineCappedWrite>().is_some()
        && let Some(end) = retry_util::grpc_deadline(ctx)
        && end.saturating_duration_since(std::time::Instant::now()) <= Duration::from_millis(1)
    {
        // Pingora truncates to milliseconds. Wait for the exact deadline before reporting expiry.
        tokio::time::sleep_until(end.into()).await;
        ctx.record_local_expiry();
    }
}

/// Mark trailer delivery incomplete and terminate the downstream message.
async fn abort_trailer_delivery(session: &mut Session, ctx: &mut PingoraRequestCtx) {
    praxis_filter::cancel_download_pace(&mut ctx.extensions);
    ctx.response_delivery_complete = false;
    ctx.stamp_error_type(metrics::ERROR_TYPE_INTERNAL);
    session.as_downstream_mut().shutdown().await;
}

/// Write a 503 response with `Retry-After` and return the corresponding error.
///
/// An overload rejection runs the drain `Connection: close` marker too, so a
/// HTTP/1 client refused while draining is still told to move off the
/// replica; the marker is a no-op outside a drain.
async fn reject_503(
    session: &mut Session,
    retry_after: &'static str,
    reason: &'static str,
    ctx: &PingoraRequestCtx,
    lifecycle: &LifecycleHandle,
) -> Result<()> {
    tracing::warn!(reason, "rejecting request");
    let mut header = pingora_http::ResponseHeader::build(503, None)?;
    header.append_header("Retry-After", retry_after)?;
    add_drain_connection_close(session, &mut header, ctx, lifecycle)?;
    session.write_response_header(Box::new(header), true).await?;
    Err(pingora_core::Error::explain(
        pingora_core::ErrorType::HTTPStatus(503),
        reason,
    ))
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "test setup")]
#[allow(
    clippy::unwrap_used,
    clippy::field_reassign_with_default,
    clippy::too_many_lines,
    reason = "tests"
)]
mod replay_tests {
    use std::collections::VecDeque;

    use praxis_filter::{
        BodyAccess, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext,
    };

    use super::*;

    /// Main-path writer used to exercise replay safety decisions.
    struct Writer;

    #[async_trait]
    impl HttpFilter for Writer {
        fn name(&self) -> &'static str {
            "replay_test_writer"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> std::result::Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        fn request_body_access(&self) -> BodyAccess {
            BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional)
        }
    }

    /// Build the minimal main-path writer pipeline.
    fn writer_pipeline() -> FilterPipeline {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "replay_test_writer",
                FilterFactory::Http(Arc::new(|_| Ok(Box::new(Writer)))),
            )
            .unwrap();
        let mut entries: Vec<praxis_filter::FilterEntry> =
            serde_yaml::from_str("- filter: replay_test_writer\n").unwrap();
        FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    #[test]
    fn records_only_eligible_streamed_writer_callbacks_without_retained_output() {
        let pipeline = writer_pipeline();
        let body = Some(Bytes::from_static(b"body"));
        let mut ctx = PingoraRequestCtx::default();
        ctx.cached_executed_filter_indices = vec![false];
        record_streaming_writer(&pipeline, body.as_ref(), false, &mut ctx);
        assert!(!ctx.streaming_request_writer_ran, "a skipped writer cannot run");

        ctx.cached_executed_filter_indices = vec![true];
        record_streaming_writer(&pipeline, None, false, &mut ctx);
        assert!(!ctx.streaming_request_writer_ran, "no body callback ran");

        ctx.pre_read_body = Some(VecDeque::new());
        record_streaming_writer(&pipeline, body.as_ref(), false, &mut ctx);
        assert!(!ctx.streaming_request_writer_ran, "pre-read output is authoritative");
        ctx.pre_read_body = None;
        ctx.retained_pre_read_body = Some(VecDeque::new());
        record_streaming_writer(&pipeline, body.as_ref(), false, &mut ctx);
        assert!(!ctx.streaming_request_writer_ran, "the canonical body is retained");
        ctx.retained_pre_read_body = None;
        ctx.retained_adapted_request_body = Some(VecDeque::new());
        record_streaming_writer(&pipeline, body.as_ref(), false, &mut ctx);
        assert!(!ctx.streaming_request_writer_ran, "the adapted body is retained");
        ctx.retained_adapted_request_body = None;
        ctx.request_body_mode = BodyMode::SizeLimit { max_bytes: 100 };
        record_streaming_writer(&pipeline, body.as_ref(), false, &mut ctx);
        assert!(!ctx.streaming_request_writer_ran, "size-limit mode has no writer hook");
        ctx.request_body_mode = BodyMode::Stream;
        record_streaming_writer(&pipeline, body.as_ref(), false, &mut ctx);
        assert!(ctx.streaming_request_writer_ran);
        drop(ctx);
    }

    #[tokio::test]
    async fn only_a_deadline_capped_downstream_write_timeout_is_local() {
        use pingora_core::{Error, ErrorType};

        let remaining = Duration::from_secs(1);
        for configured in [None, Some(Duration::from_millis(10))] {
            let mut ctx = PingoraRequestCtx::default();
            ctx.upstream_response_status = Some(200);
            ctx.response_delivery_complete = true;
            let timeout = downstream_write_timeout(&mut ctx, configured, remaining);
            assert_eq!(timeout, configured.unwrap_or(remaining));
            ctx.extensions.insert(praxis_core::grpc::GrpcDeadline::new(
                std::time::Instant::now(),
                false,
                true,
            ));
            record_downstream_expiry(&mut ctx, &Error::new_up(ErrorType::WriteTimedout)).await;
            record_downstream_expiry(&mut ctx, &Error::new_down(ErrorType::ReadTimedout)).await;
            assert!(!ctx.local_deadline_expired);
            record_downstream_expiry(&mut ctx, &Error::new_down(ErrorType::WriteTimedout)).await;
            assert_eq!(ctx.local_deadline_expired, configured.is_none());
            assert_eq!(ctx.response_delivery_complete, configured.is_some());
            drop(ctx);
        }
    }

    #[tokio::test]
    async fn expired_rpc_stops_upload_and_download_even_without_body_hooks() {
        let registry = FilterRegistry::with_builtins();
        let pipeline = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
        let handler = PingoraHttpHandler::new(
            Arc::new(ArcSwap::from(Arc::clone(&pipeline))),
            None,
            None,
            None,
            "test".into(),
            #[cfg(feature = "forward-proxy")]
            None,
            LifecycleHandle::new(),
        );
        let (_client, stream) = tokio::io::duplex(1024);
        let mut session = Session::new_h1(Box::new(stream));
        let mut ctx = PingoraRequestCtx::default();
        ctx.pinned_pipeline = Some(pipeline);
        let mut body = Some(Bytes::from_static(b"frame"));
        handler
            .request_body_filter(&mut session, &mut body, false, &mut ctx)
            .await
            .unwrap();
        ctx.extensions.insert(praxis_core::grpc::GrpcDeadline::new(
            std::time::Instant::now(),
            false,
            false,
        ));
        let upload = handler
            .request_body_filter(&mut session, &mut body, false, &mut ctx)
            .await
            .unwrap_err();
        let download = handler
            .response_body_filter(&mut session, &mut body, true, &mut ctx)
            .await
            .unwrap_err();
        assert!(!ctx.response_delivery_complete);
        assert!(ctx.local_deadline_expired);
        assert!(retry_is_final(&session, &upload, &ctx));
        assert!(ctx.pending_rejection.is_some());
        drop(ctx);
        for error in [upload, download] {
            assert_eq!(error.etype(), &pingora_core::ErrorType::ConnectTimedout);
        }
    }

    #[tokio::test]
    async fn streamed_writer_blocks_explicit_and_reused_connection_retries() {
        let handler = PingoraHttpHandler::new(
            Arc::new(ArcSwap::from_pointee(writer_pipeline())),
            None,
            None,
            None,
            "test".into(),
            #[cfg(feature = "forward-proxy")]
            None,
            LifecycleHandle::new(),
        );
        let (_client, stream) = tokio::io::duplex(1024);
        let mut session = Session::new_h1(Box::new(stream));
        let peer = HttpPeer::new("127.0.0.1:80", false, String::new());
        let mut ctx = PingoraRequestCtx::default();
        ctx.streaming_request_writer_ran = true;
        ctx.request_is_idempotent = true;
        for retry in [
            pingora_core::RetryType::Decided(true),
            pingora_core::RetryType::ReusedOnly,
        ] {
            let mut error = pingora_core::Error::new(pingora_core::ErrorType::HTTPStatus(503));
            error.retry = retry;
            let error = handler.error_while_proxy(&peer, &mut session, error, &mut ctx, true);
            assert!(!error.retry(), "a streamed writer makes the replay unsafe");
            assert_eq!(ctx.retries, 0);
        }
        drop(ctx);
    }

    #[tokio::test]
    async fn retained_body_size_guards_explicit_and_reused_connection_retries() {
        let handler = PingoraHttpHandler::new(
            Arc::new(ArcSwap::from_pointee(writer_pipeline())),
            None,
            None,
            None,
            "test".into(),
            #[cfg(feature = "forward-proxy")]
            None,
            LifecycleHandle::new(),
        );
        let (_client, stream) = tokio::io::duplex(1024);
        let mut session = Session::new_h1(Box::new(stream));
        let peer = HttpPeer::new("127.0.0.1:80", false, String::new());
        let cap = praxis_core::config::MAX_RETRY_BODY_LIMIT_BYTES;
        let cap_usize = usize::try_from(cap).unwrap();
        for (description, original, canonical, adapted, safe) in [
            ("untouched", 0, None, None, true),
            ("oversized original", cap + 1, None, None, false),
            ("oversized canonical", 1, Some(cap_usize + 1), None, false),
            ("oversized adapted marker", 1, None, Some(cap_usize + 1), false),
            ("shrunk oversized original", cap + 1, None, Some(1), false),
            ("exact retained output", 1, None, Some(cap_usize), true),
            ("empty authoritative output", cap, None, Some(0), true),
            ("small final adaptation", 1, Some(cap_usize + 1), Some(1), true),
        ] {
            let mut ctx = PingoraRequestCtx::default();
            ctx.request_is_idempotent = true;
            ctx.request_body_bytes = original;
            ctx.mutated_request_body_len = canonical;
            ctx.retained_pre_read_body = canonical.and_then(|len| (len <= cap_usize).then(|| retained(len)));
            ctx.adapted_request_body_len = adapted;
            ctx.retained_adapted_request_body = adapted.map(|len| {
                if len <= cap_usize {
                    retained(len)
                } else {
                    VecDeque::new()
                }
            });
            for retry in [
                pingora_core::RetryType::Decided(true),
                pingora_core::RetryType::ReusedOnly,
            ] {
                let mut error = pingora_core::Error::new(pingora_core::ErrorType::HTTPStatus(503));
                error.retry = retry;
                let error = handler.error_while_proxy(&peer, &mut session, error, &mut ctx, true);
                assert_eq!(error.retry(), safe, "{description}");
            }
            let mut fresh_error = pingora_core::Error::new(pingora_core::ErrorType::HTTPStatus(503));
            fresh_error.retry = pingora_core::RetryType::ReusedOnly;
            let fresh_error = handler.error_while_proxy(&peer, &mut session, fresh_error, &mut ctx, false);
            drop(ctx);
            assert!(
                !fresh_error.retry(),
                "a fresh connection is never reused-only: {description}"
            );
        }
    }

    #[tokio::test]
    async fn retry_prefix_indicator_matches_pingora_buffer_and_truncation() {
        use tokio::io::AsyncWriteExt as _;

        let cap = usize::try_from(praxis_core::config::MAX_RETRY_BODY_LIMIT_BYTES).unwrap();
        for size in [0, cap, cap + 1] {
            let (mut client, server) = tokio::io::duplex(131_072);
            client
                .write_all(format!("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {size}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            client.write_all(&vec![b'x'; size]).await.unwrap();
            let mut session = Session::new_h1(Box::new(server));
            assert!(session.read_request().await.unwrap());
            session.downstream_session.enable_retry_buffering();
            let mut actual = 0;
            while let Some(chunk) = session.read_request_body().await.unwrap() {
                actual += chunk.len();
            }
            assert_eq!(actual, size);
            let truncated = session.downstream_session.retry_buffer_truncated();
            let present = session.downstream_session.get_retry_buffer().is_some();
            let indicator = session.downstream_session.body_bytes_read() > 0 && !truncated;
            assert_eq!(present, size > 0 && size <= cap);
            assert_eq!(indicator, present, "size {size}");
            assert_eq!(truncated, size > cap);

            let error = pingora_core::Error::new(pingora_core::ErrorType::HTTPStatus(503));
            let error = resolve_reused_only_retry(&session, true, error);
            assert_eq!(error.retry(), !truncated, "size {size}");
        }
    }

    /// Match the retained representation produced by the body-store helpers.
    fn retained(len: usize) -> VecDeque<Bytes> {
        if len == 0 {
            VecDeque::new()
        } else {
            VecDeque::from([Bytes::from(vec![b'x'; len])])
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::allow_attributes,
    reason = "test module uses concise Pingora fixture unwraps"
)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test fixtures use valid static HTTP data"
)]
mod tests {
    use praxis_core::config::{RetriableCondition, RetryPolicy};
    use praxis_filter::FilterRegistry;

    use super::*;

    #[cfg(feature = "bandwidth")]
    async fn http1_session() -> (Session, tokio::io::DuplexStream) {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await.unwrap());
        (session, client)
    }

    #[cfg(feature = "bandwidth")]
    async fn finish_response(mut session: Session, mut client: tokio::io::DuplexStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt as _;

        session.write_response_body(None, true).await.unwrap();
        drop(session);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        wire
    }

    #[cfg(feature = "bandwidth")]
    fn buffered_download() -> (FilterPipeline, PingoraRequestCtx) {
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
            "- filter: bandwidth_limit\n  mode: per_ip\n  download_bytes_per_sec: 1\n  burst_bytes: 16",
        )
        .unwrap();
        let pipeline = FilterPipeline::build(&mut entries, &FilterRegistry::with_builtins()).unwrap();
        let ctx = PingoraRequestCtx {
            request_snapshot: Some(praxis_filter::Request {
                method: http::Method::GET,
                uri: http::Uri::from_static("/"),
                headers: http::HeaderMap::new(),
            }),
            client_addr: Some(std::net::Ipv4Addr::LOCALHOST.into()),
            cached_executed_filter_indices: vec![true],
            response_body_mode: BodyMode::StreamBuffer { max_bytes: Some(16) },
            ..PingoraRequestCtx::default()
        };
        (pipeline, ctx)
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn early_hints_then_saved_h2_head_deliver_the_full_http1_body() {
        let (mut session, client) = http1_session().await;
        let mut head = pingora_http::ResponseHeader::build(200, None).unwrap();
        head.set_version(http::Version::HTTP_2);
        head.insert_header("content-length", "2").unwrap();
        let mut ctx = PingoraRequestCtx::default();
        session
            .write_response_header(Box::new(pingora_http::ResponseHeader::build(103, None).unwrap()), false)
            .await
            .unwrap();
        ctx.extensions.insert(praxis_filter::DownloadLimited);
        bandwidth::prepare_response_head(&session, &mut head, &mut ctx);
        let mut body = Some(Bytes::from_static(b"ok"));
        super::super::body_prefix::write_response_prefixes(&mut session, &mut ctx, &mut body, true)
            .await
            .unwrap();
        drop(ctx);
        let wire = finish_response(session, client).await;
        assert!(wire.starts_with(b"HTTP/1.1 103"));
        assert!(wire.windows(b"HTTP/1.1 200".len()).any(|part| part == b"HTTP/1.1 200"));
        assert!(wire.ends_with(b"\r\n\r\n2\r\nok\r\n0\r\n\r\n"));
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn converted_trailers_write_the_paced_tail_without_compression() {
        let (pipeline, mut ctx) = buffered_download();
        let (mut session, client) = http1_session().await;
        let mut head = pingora_http::ResponseHeader::build(200, None).unwrap();
        let mut body = Some(Bytes::from_static(b"tail"));
        response_body_filter::execute(&mut session, &pipeline, &mut body, true, &mut ctx)
            .await
            .unwrap();
        bandwidth::prepare_response_head(&session, &mut head, &mut ctx);
        let outcome = response_trailer_filter::TrailerOutcome::Convert(Bytes::from_static(b"tailconverted"));
        let returned = complete_trailer_task(&mut session, &http::HeaderMap::new(), &mut ctx, outcome)
            .await
            .unwrap();
        assert_eq!(returned, Some(Bytes::new()));
        assert!(!praxis_filter::download_grants_pending(&ctx.extensions));
        let wire = finish_response(session, client).await;
        assert!(wire.starts_with(b"HTTP/1.1 200"));
        assert!(wire.ends_with(b"tailconverted\r\n0\r\n\r\n"));
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn trailer_head_failure_refunds_the_synthetic_eof_tail() {
        let (pipeline, mut ctx) = buffered_download();
        let mut buffer = praxis_filter::BodyBuffer::new(16);
        buffer.push(Bytes::from_static(b"tail")).unwrap();
        ctx.response_body_buffer = Some(buffer);
        let body = response_trailer_filter::dispatch_synthetic_eof(&pipeline, &mut ctx)
            .await
            .unwrap();
        assert_eq!(body.as_deref(), Some(b"tail".as_slice()));
        assert!(praxis_filter::download_grants_pending(&ctx.extensions));

        let (mut session, client) = http1_session().await;
        let mut head = pingora_http::ResponseHeader::build(200, None).unwrap();
        bandwidth::prepare_response_head(&session, &mut head, &mut ctx);
        drop(client);
        let outcome = response_trailer_filter::TrailerOutcome::Forward(body);
        complete_trailer_task(&mut session, &http::HeaderMap::new(), &mut ctx, outcome)
            .await
            .expect_err("the downstream cannot receive the queued head");
        assert!(!praxis_filter::download_grants_pending(&ctx.extensions));

        praxis_filter::reserve_generated_download(&mut ctx.extensions, 16);
        let mut next = praxis_filter::take_download_pace(&mut ctx.extensions).unwrap();
        let (bytes, _permit) = tokio::time::timeout(Duration::from_millis(100), next.acquire_prefix(16, None))
            .await
            .expect("the unwritten tail should leave the full burst available")
            .unwrap();
        assert_eq!(bytes, 16);
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn buffered_download_spends_the_full_burst_on_the_delivered_body() {
        let (pipeline, mut ctx) = buffered_download();
        let (mut session, client) = http1_session().await;
        let mut head = pingora_http::ResponseHeader::build(200, None).unwrap();
        head.insert_header("content-length", "16").unwrap();
        session.write_response_header(Box::new(head), false).await.unwrap();
        for (data, end) in [("abcdefghijkl", false), ("mnop", true)] {
            let mut body = Some(Bytes::from_static(data.as_bytes()));
            response_body_filter::execute(&mut session, &pipeline, &mut body, end, &mut ctx)
                .await
                .unwrap();
            assert_eq!(body.is_some(), end);
            super::super::body_prefix::write_response_prefixes(&mut session, &mut ctx, &mut body, end)
                .await
                .unwrap();
        }
        let wire = finish_response(session, client).await;
        assert!(wire.ends_with(b"\r\n\r\nabcdefghijklmnop"));
        praxis_filter::reserve_generated_download(&mut ctx.extensions, 1);
        let mut sibling = praxis_filter::take_download_pace(&mut ctx.extensions).unwrap();
        drop(ctx);
        tokio::time::timeout(Duration::from_millis(30), async {
            let _next_byte = sibling.acquire_prefix(1, None).await.unwrap();
        })
        .await
        .expect_err("all 16 bytes spent their allowance");
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise the complete Pingora response-retry lifecycle"
    )]
    async fn invalid_websocket_101_is_not_retried_under_status_5xx_policy() {
        let pipeline = FilterPipeline::build(&mut [], &FilterRegistry::with_builtins()).unwrap();
        let handler = PingoraHttpHandler::new(
            Arc::new(ArcSwap::from_pointee(pipeline)),
            None,
            None,
            None,
            ::metrics::SharedString::const_str("review"),
            #[cfg(feature = "forward-proxy")]
            None,
            LifecycleHandle::new(),
        );
        let request = b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let mut session = Session::new_h1(Box::new(std::io::Cursor::new(request.to_vec())));
        session.read_request().await.unwrap();
        let mut ctx = handler.new_ctx();
        assert!(!handler.request_filter(&mut session, &mut ctx).await.unwrap());
        ctx.retry_policy = Some(Arc::new(RetryPolicy {
            retriable_conditions: vec![RetriableCondition::Status5xx],
            ..RetryPolicy::legacy_default()
        }));

        let mut response = pingora_http::ResponseHeader::build(101, None).unwrap();
        response.insert_header("connection", "Upgrade").unwrap();
        response.insert_header("upgrade", "websocket").unwrap();
        response.insert_header("sec-websocket-accept", "invalid").unwrap();
        let error = handler
            .response_filter(&mut session, &mut response, &mut ctx)
            .await
            .unwrap_err();
        let peer = HttpPeer::new("127.0.0.1:80", false, String::new());

        let error = handler.error_while_proxy(&peer, &mut session, error, &mut ctx, false);

        assert!(
            !error.retry(),
            "invalid WebSocket negotiation must not be retried as a 5xx"
        );
        assert_eq!(ctx.retries, 0, "invalid WebSocket negotiation must not consume a retry");
        drop(ctx);
    }
}
