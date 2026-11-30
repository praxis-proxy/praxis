// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Structured error responses for fatal proxy errors.

#[cfg(feature = "pingora")]
use bytes::Bytes;
use http::HeaderValue;
#[cfg(feature = "pingora")]
use pingora_core::ErrorType;
#[cfg(feature = "pingora")]
use pingora_proxy::{FailToProxy, Session};
use praxis_filter::{ErrorResponseContext, ErrorResponseFormatterHandle, FormattedErrorResponse, Rejection};
#[cfg(feature = "pingora")]
use tracing::{debug, error, warn};

use crate::http::pingora::context::PingoraRequestCtx;

// -----------------------------------------------------------------------------
// Data Types
// -----------------------------------------------------------------------------

/// Classified proxy error with HTTP status and machine-readable fields.
pub(in crate::http) struct ProxyError {
    /// Machine-readable error code (e.g. `upstream_connect_refused`).
    pub(in crate::http) code: &'static str,
    /// Human-readable error message.
    pub(in crate::http) message: &'static str,
    /// HTTP status code (e.g. 502, 504).
    pub(in crate::http) status: u16,
}

/// The local policy error for an upstream response that exceeds its limit.
pub(in crate::http) fn response_size_limit_error() -> ProxyError {
    ProxyError {
        code: "response_body_too_large",
        message: "Upstream response body exceeds the configured size limit",
        status: 502,
    }
}

// -----------------------------------------------------------------------------
// Public Entry Point
// -----------------------------------------------------------------------------

/// Handle a fatal proxy error by writing a structured error response
/// to the downstream client.
///
/// External filters can store an [`ErrorResponseFormatterHandle`] in
/// the request extensions to control the downstream envelope. Requests
/// without a custom formatter use RFC 9457 Problem Details.
///
/// Guards against double-writes (filter rejections that already sent a
/// response), dead downstream connections, and HEAD requests (body
/// suppressed). Writable downstream failures (e.g. client body read
/// timeout) receive a structured 400 response.
#[cfg(feature = "pingora")]
#[expect(
    clippy::large_stack_frames,
    clippy::too_many_lines,
    reason = "linear error classification inlines each response-writing branch and adds structured error fields"
)]
pub(super) async fn execute(
    session: &mut Session,
    e: &pingora_core::Error,
    ctx: &mut PingoraRequestCtx,
) -> FailToProxy {
    let etype = e.etype().clone();
    let pending_rejection = ctx.pending_rejection.take();
    if !matches!(etype, ErrorType::HTTPStatus(_)) {
        ctx.stamp_error_type(crate::http::pingora::metrics::error_type_for(&etype, e.esource()));
    } else if pending_rejection.is_some() {
        ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
    }
    if let Some(rejection) = pending_rejection {
        return handle_pending_rejection(session, rejection, ctx).await;
    }
    let formatter = ctx.extensions.get::<ErrorResponseFormatterHandle>().cloned();
    let grpc = ctx.extensions.get::<praxis_filter::GrpcErrorMapping>().cloned();

    if ctx.response_size_limit_exceeded {
        if final_response_written(session) {
            return done(502);
        }
        ctx.rejection_cleanup_pending = true;
        return write_error_response(
            session,
            response_size_limit_error(),
            formatter.as_ref(),
            grpc.as_ref(),
            ctx,
        )
        .await;
    }

    if let ErrorType::HTTPStatus(code) = etype {
        return handle_http_status(session, code, formatter.as_ref(), grpc.as_ref(), ctx).await;
    }

    let source = e.esource();
    if matches!(source, pingora_core::ErrorSource::Downstream) {
        return handle_downstream(session, &etype, formatter.as_ref(), grpc.as_ref(), ctx).await;
    }

    // An upstream timeout on a call whose gRPC deadline has passed is that
    // deadline firing, not a generic 504: the client asked for the call to
    // be abandoned, and it expects DEADLINE_EXCEEDED rather than a
    // transport error.
    if !final_response_written(session)
        && let Some(rejection) = deadline_timeout_rejection(&etype, ctx).await
    {
        warn!("upstream attempt cancelled by the gRPC deadline");
        crate::http::pingora::grpc_trailers::send_grpc_rejection(session, &rejection, ctx).await;
        return done(200);
    }

    let err = classify_error(&etype, source);

    let upstream_address = ctx
        .upstream_for_retry
        .as_ref()
        .map_or("unknown", |u| u.address.as_ref());
    error!(
        error_code = err.code,
        error_message = err.message,
        status = err.status,
        upstream_address,
        "upstream error"
    );

    if final_response_written(session) {
        debug!(
            status = err.status,
            err.code, "response already written, skipping proxy error body"
        );
        return done(err.status);
    }

    write_error_response(session, err, formatter.as_ref(), grpc.as_ref(), ctx).await
}

// -----------------------------------------------------------------------------
// Error Handlers
// -----------------------------------------------------------------------------

/// Classify a transport timeout that belongs to a gRPC deadline. Pingora's
/// bucketed timer truncates sub-millisecond time and can fire less than one
/// millisecond before the exact deadline. Wait only in that narrow window;
/// a genuinely early transport timeout keeps its ordinary 504 response.
#[cfg(feature = "pingora")]
async fn deadline_timeout_rejection(etype: &ErrorType, ctx: &PingoraRequestCtx) -> Option<Rejection> {
    if !matches!(
        *etype,
        ErrorType::ReadTimedout | ErrorType::WriteTimedout | ErrorType::ConnectTimedout
    ) {
        return None;
    }
    let deadline = ctx.extensions.get::<praxis_core::grpc::GrpcDeadline>()?;
    let Some(remaining) = deadline.remaining() else {
        return Some(deadline_rejection());
    };
    if !should_wait_for_deadline_timeout(etype, ctx, remaining) {
        return None;
    }
    tokio::time::sleep_until(deadline.deadline().into()).await;
    Some(deadline_rejection())
}

/// Whether this phase's own timer can explain the early deadline timeout.
#[cfg(feature = "pingora")]
fn should_wait_for_deadline_timeout(
    etype: &ErrorType,
    ctx: &PingoraRequestCtx,
    remaining: std::time::Duration,
) -> bool {
    if remaining > std::time::Duration::from_millis(1) {
        return false;
    }
    let Some(budget) = ctx.extensions.get::<super::upstream_peer::GrpcDeadlineAttemptBudget>() else {
        return false;
    };
    let Some(upstream) = ctx.upstream_for_retry.as_ref() else {
        return false;
    };
    let opts = &upstream.connection;
    let cap = Some(budget.0);
    match etype {
        ErrorType::ReadTimedout => opts.read_timeout == cap,
        ErrorType::WriteTimedout => opts.write_timeout == cap,
        ErrorType::ConnectTimedout => opts.connection_timeout == cap && opts.total_connection_timeout == cap,
        _ => false,
    }
}

/// The gRPC `DEADLINE_EXCEEDED` response for a request whose gRPC deadline
/// has passed; `None` when it has none or it has not passed. The caller
/// decides that the failure was a timeout.
#[cfg(feature = "hyper")]
pub(in crate::http) fn deadline_exceeded_rejection(ctx: &PingoraRequestCtx) -> Option<Rejection> {
    let deadline = ctx.extensions.get::<praxis_core::grpc::GrpcDeadline>()?;
    if !deadline.is_expired() {
        return None;
    }
    Some(deadline_rejection())
}

/// Construct the response after the exact deadline has passed.
fn deadline_rejection() -> Rejection {
    Rejection::status(200)
        .with_header("content-type", "application/grpc")
        // An HTTP/1.1 client would otherwise read this body-less 200
        // until an EOF that keepalive never delivers.
        .with_header("content-length", "0")
        .with_header(
            "grpc-status",
            praxis_core::grpc::GrpcStatusCode::DeadlineExceeded.as_u32().to_string(),
        )
        .with_header("grpc-message", "deadline exceeded")
        .preserving_keepalive()
}

/// Structured response for explicit HTTP status errors.
///
/// Filter rejections typically write their own response before raising
/// `HTTPStatus`; the double-write guard returns immediately in that case.
#[cfg(feature = "pingora")]
async fn handle_http_status(
    session: &mut Session,
    code: u16,
    formatter: Option<&ErrorResponseFormatterHandle>,
    grpc: Option<&praxis_filter::GrpcErrorMapping>,
    ctx: &mut PingoraRequestCtx,
) -> FailToProxy {
    if final_response_written(session) {
        return done(code);
    }
    let err = ProxyError {
        code: "proxy_status_error",
        message: status_title(code),
        status: code,
    };
    write_error_response(session, err, formatter, grpc, ctx).await
}

/// Deliver a rejection raised during body processing with its full
/// configured headers and body.
///
/// Crossing the error boundary releases the upstream session before response
/// delivery. Lingering downstream cleanup runs after completion logging.
#[cfg(feature = "pingora")]
async fn handle_pending_rejection(
    session: &mut Session,
    rejection: Rejection,
    ctx: &mut PingoraRequestCtx,
) -> FailToProxy {
    let code = rejection.status;
    if final_response_written(session) {
        return done(code);
    }
    crate::http::pingora::convert::send_rejection_for(session, rejection, ctx).await;
    done(code)
}

/// Whether a client-error halt represents an expected filter rejection.
#[cfg(feature = "pingora")]
pub(super) fn expected_filter_rejection(error: &pingora_core::Error, ctx: &PingoraRequestCtx) -> bool {
    matches!(error.etype(), ErrorType::HTTPStatus(400..=499))
        && ctx.error_type == Some(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT)
}

/// Whether the expected local response-size failure was written as a final response.
#[cfg(feature = "pingora")]
pub(super) fn should_suppress_response_size_error(
    session: &Session,
    error: &pingora_core::Error,
    ctx: &PingoraRequestCtx,
) -> bool {
    ctx.response_size_limit_exceeded
        && matches!(error.etype(), ErrorType::HTTPStatus(502))
        && final_response_written(session)
}

/// The text to carry as `grpc-message` for a rejection.
#[cfg(feature = "hyper")]
pub(in crate::http) fn rejection_message(rejection: &Rejection) -> &str {
    rejection
        .body
        .as_deref()
        .and_then(|body| str::from_utf8(body).ok())
        .filter(|text| !text.is_empty())
        .unwrap_or("proxy error")
}

/// Handle a downstream-origin error.
///
/// Dead connections (write failure, read failure, closed) are silently
/// abandoned. Writable failures (e.g. body read timeout) receive a
/// structured 400 response, matching Pingora's default status choice.
#[cfg(feature = "pingora")]
async fn handle_downstream(
    session: &mut Session,
    etype: &ErrorType,
    formatter: Option<&ErrorResponseFormatterHandle>,
    grpc: Option<&praxis_filter::GrpcErrorMapping>,
    ctx: &mut PingoraRequestCtx,
) -> FailToProxy {
    if is_connection_dead(etype) {
        debug!("downstream connection dead, skipping error response");
        return done(0);
    }
    if final_response_written(session) {
        return done(400);
    }
    let err = ProxyError {
        code: "downstream_request_error",
        message: "Request error",
        status: 400,
    };
    write_error_response(session, err, formatter, grpc, ctx).await
}

/// Whether the downstream connection is too broken to write a response.
#[cfg(feature = "pingora")]
fn is_connection_dead(etype: &ErrorType) -> bool {
    matches!(
        etype,
        ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed
    )
}

// -----------------------------------------------------------------------------
// Response Writing
// -----------------------------------------------------------------------------

/// Build and write the error response to the downstream session.
#[cfg(feature = "pingora")]
async fn write_error_response(
    session: &mut Session,
    err: ProxyError,
    formatter: Option<&ErrorResponseFormatterHandle>,
    grpc: Option<&praxis_filter::GrpcErrorMapping>,
    ctx: &mut PingoraRequestCtx,
) -> FailToProxy {
    // A local error replaces any upstream completion captured from the head.
    ctx.grpc_completion = None;
    if let Some(grpc) = grpc {
        crate::http::pingora::grpc_trailers::send_trailers_only(session, grpc, err.status, err.message, ctx).await;
        return done(err.status);
    }

    let FormattedErrorResponse { body, content_type } = format_error_response(&err, formatter);

    let Some(header) = build_header(err.status, body.len(), content_type) else {
        return done(err.status);
    };

    let is_head = session.req_header().method == http::Method::HEAD;
    send_error_response(session, header, body, is_head).await;
    done(err.status)
}

/// Format an error with an installed formatter or the default RFC 9457 envelope.
pub(in crate::http) fn format_error_response(
    err: &ProxyError,
    formatter: Option<&ErrorResponseFormatterHandle>,
) -> FormattedErrorResponse {
    if let Some(formatter) = formatter {
        let context = ErrorResponseContext::new(err.code, err.message, err.status);
        return formatter.format(&context);
    }

    FormattedErrorResponse::new(
        format!(
            r#"{{"type":"about:blank","title":"{}","status":{},"detail":"{}"}}"#,
            status_title(err.status),
            err.status,
            err.message,
        ),
        HeaderValue::from_static("application/problem+json"),
    )
}

/// Canonical HTTP reason phrase for RFC 9457 `about:blank` titles.
pub(in crate::http) fn status_title(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Proxy Error")
}

/// Write the error response directly to the downstream session.
///
/// The raw downstream writer intentionally bypasses response modules. Synthetic
/// proxy errors must not be transformed by filters such as compression after
/// their content length and provider envelope have been finalized.
#[cfg(feature = "pingora")]
async fn send_error_response(session: &mut Session, header: pingora_http::ResponseHeader, body: Bytes, is_head: bool) {
    let response_body = if is_head { Bytes::new() } else { body };
    if let Err(e) = session
        .as_downstream_mut()
        .write_error_response(header, response_body)
        .await
    {
        debug!(error = %e, "failed to write error response");
    }
}

/// Build a response header with content-type and content-length.
#[cfg(feature = "pingora")]
fn build_header(status: u16, content_length: usize, content_type: HeaderValue) -> Option<pingora_http::ResponseHeader> {
    let mut header = match pingora_http::ResponseHeader::build(status, Some(3)) {
        Ok(h) => h,
        Err(err) => {
            error!(status, error = %err, "failed to build error response header");
            return None;
        },
    };

    // Synthetic error bodies bypass Pingora's response modules. Ask downstream
    // intermediaries to preserve the finalized representation as well.
    if header.insert_header("content-type", content_type).is_err()
        || header
            .insert_header("content-length", content_length.to_string())
            .is_err()
        || header.insert_header("cache-control", "no-transform").is_err()
    {
        error!("failed to set error response headers");
        return None;
    }

    Some(header)
}

// -----------------------------------------------------------------------------
// State Utilities
// -----------------------------------------------------------------------------

/// Whether a final downstream response has already been written.
#[cfg(feature = "pingora")]
fn final_response_written(session: &Session) -> bool {
    session.response_written().is_some_and(is_final_response)
}

/// Whether a response header blocks a later final error response.
#[cfg(feature = "pingora")]
pub(super) fn is_final_response(header: &pingora_http::ResponseHeader) -> bool {
    !header.status.is_informational() || header.status == http::StatusCode::SWITCHING_PROTOCOLS
}

/// Construct a `FailToProxy` result.
#[cfg(feature = "pingora")]
const fn done(error_code: u16) -> FailToProxy {
    FailToProxy {
        error_code,
        can_reuse_downstream: false,
    }
}

/// Map a Pingora error type and source to a classified proxy error.
#[cfg(feature = "pingora")]
fn classify_error(etype: &ErrorType, source: &pingora_core::ErrorSource) -> ProxyError {
    let (status, code, message) = classify_error_tuple(etype, source);
    ProxyError { code, message, status }
}

/// Error classification lookup table.
#[cfg(feature = "pingora")]
fn classify_error_tuple(etype: &ErrorType, source: &pingora_core::ErrorSource) -> (u16, &'static str, &'static str) {
    use pingora_core::ErrorSource::{Internal, Unset, Upstream};
    match (etype, source) {
        (ErrorType::ConnectRefused, _) => (502, "upstream_connect_refused", "Upstream connection refused"),
        (ErrorType::ConnectTimedout, _) => (504, "upstream_connect_timeout", "Upstream connection timed out"),
        (ErrorType::ConnectNoRoute, _) => (502, "upstream_connect_no_route", "No route to upstream"),
        (ErrorType::ConnectError, _) => (502, "upstream_connect_error", "Upstream connection error"),
        (ErrorType::TLSHandshakeFailure, _) => (502, "upstream_tls_failure", "Upstream TLS handshake failed"),
        (ErrorType::TLSHandshakeTimedout, _) => (504, "upstream_tls_timeout", "Upstream TLS handshake timed out"),
        (ErrorType::InvalidCert, _) => (502, "upstream_invalid_cert", "Upstream certificate invalid"),
        (ErrorType::ReadTimedout, Upstream) => (504, "upstream_read_timeout", "Upstream read timed out"),
        (ErrorType::WriteTimedout, Upstream) => (504, "upstream_write_timeout", "Upstream write timed out"),
        (ErrorType::ReadError, Upstream) => (502, "upstream_read_error", "Upstream read error"),
        (ErrorType::WriteError, Upstream) => (502, "upstream_write_error", "Upstream write error"),
        (ErrorType::ConnectionClosed, Upstream) => (502, "upstream_connection_closed", "Upstream connection closed"),
        (ErrorType::H2Error | ErrorType::InvalidH2, Upstream) => (502, "upstream_h2_error", "Upstream HTTP/2 error"),
        (_, Internal | Unset) => (500, "internal_proxy_error", "Internal proxy error"),
        _ => (502, "upstream_error", "Upstream error"),
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[cfg(feature = "pingora")]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    /// Make an attempt whose phase limits all have `phase_timeout`.
    fn deadline_context(budget: std::time::Duration, phase_timeout: std::time::Duration) -> PingoraRequestCtx {
        let mut ctx = PingoraRequestCtx::default();
        ctx.extensions.insert(praxis_core::grpc::GrpcDeadline::new(
            std::time::Instant::now() + budget,
            false,
            true,
        ));
        ctx.extensions
            .insert(super::super::upstream_peer::GrpcDeadlineAttemptBudget(budget));
        let mut upstream = praxis_core::connectivity::Upstream {
            address: std::sync::Arc::from("127.0.0.1:8080"),
            authority: None,
            base_path: None,
            tls: None,
            connection: std::sync::Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        };
        let opts = std::sync::Arc::make_mut(&mut upstream.connection);
        opts.connection_timeout = Some(phase_timeout);
        opts.total_connection_timeout = Some(phase_timeout);
        opts.read_timeout = Some(phase_timeout);
        opts.write_timeout = Some(phase_timeout);
        ctx.upstream_for_retry = Some(upstream);
        ctx
    }

    #[tokio::test]
    async fn deadline_capped_read_timeout_waits_for_the_exact_deadline() {
        let budget = std::time::Duration::from_micros(800);
        let ctx = deadline_context(budget, budget);
        let deadline = ctx
            .extensions
            .get::<praxis_core::grpc::GrpcDeadline>()
            .unwrap()
            .deadline();

        let rejection = deadline_timeout_rejection(&ErrorType::ReadTimedout, &ctx)
            .await
            .unwrap();
        drop(ctx);

        assert!(
            std::time::Instant::now() >= deadline,
            "a deadline response cannot be early"
        );
        assert_eq!(rejection.status, 200);
        assert!(
            rejection
                .headers
                .iter()
                .any(|(name, value)| name == "grpc-status" && value == "4"),
            "the rejection must report DEADLINE_EXCEEDED"
        );
    }

    #[tokio::test]
    async fn earlier_configured_timeout_keeps_its_transport_error() {
        let ctx = deadline_context(std::time::Duration::from_secs(1), std::time::Duration::from_millis(10));
        for kind in [
            ErrorType::ConnectTimedout,
            ErrorType::ReadTimedout,
            ErrorType::WriteTimedout,
        ] {
            assert!(deadline_timeout_rejection(&kind, &ctx).await.is_none());
        }
    }

    #[tokio::test]
    async fn early_timeout_does_not_wait_for_a_distant_grpc_deadline() {
        let budget = std::time::Duration::from_secs(1);
        let ctx = deadline_context(budget, budget);

        assert!(
            deadline_timeout_rejection(&ErrorType::ReadTimedout, &ctx)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn expired_deadline_wins_even_when_another_limit_was_shorter() {
        let mut ctx = deadline_context(std::time::Duration::from_secs(1), std::time::Duration::from_millis(10));
        ctx.extensions.insert(praxis_core::grpc::GrpcDeadline::new(
            std::time::Instant::now() - std::time::Duration::from_millis(1),
            false,
            true,
        ));
        let rejection = deadline_timeout_rejection(&ErrorType::ReadTimedout, &ctx).await;
        drop(ctx);
        assert_eq!(
            rejection.map(|reply| reply.status),
            Some(200),
            "an elapsed gRPC deadline should still be reported"
        );
    }

    #[test]
    fn early_wait_requires_the_deadline_to_cap_that_phase_within_one_millisecond() {
        let budget = std::time::Duration::from_secs(1);
        let mut ctx = deadline_context(budget, budget);
        let near = std::time::Duration::from_micros(800);
        assert!(should_wait_for_deadline_timeout(&ErrorType::ReadTimedout, &ctx, near));
        assert!(should_wait_for_deadline_timeout(&ErrorType::WriteTimedout, &ctx, near));
        assert!(should_wait_for_deadline_timeout(
            &ErrorType::ConnectTimedout,
            &ctx,
            near
        ));
        assert!(!should_wait_for_deadline_timeout(
            &ErrorType::ReadTimedout,
            &ctx,
            std::time::Duration::from_micros(1_001)
        ));

        let upstream = ctx.upstream_for_retry.as_mut().unwrap();
        let opts = std::sync::Arc::make_mut(&mut upstream.connection);
        opts.read_timeout = Some(std::time::Duration::from_millis(10));
        opts.connection_timeout = Some(std::time::Duration::from_millis(10));
        assert!(!should_wait_for_deadline_timeout(&ErrorType::ReadTimedout, &ctx, near));
        assert!(!should_wait_for_deadline_timeout(
            &ErrorType::ConnectTimedout,
            &ctx,
            near
        ));
        assert!(should_wait_for_deadline_timeout(&ErrorType::WriteTimedout, &ctx, near));
        drop(ctx);
    }

    #[test]
    fn only_expected_client_rejections_suppress_the_native_error_log() {
        for (etype, expected) in [
            (ErrorType::HTTPStatus(400), true),
            (ErrorType::HTTPStatus(413), true),
            (ErrorType::HTTPStatus(429), true),
            (ErrorType::HTTPStatus(500), false),
            (ErrorType::InternalError, false),
            (ErrorType::WriteError, false),
        ] {
            let error = pingora_core::Error::new(etype);
            let mut ctx = PingoraRequestCtx::default();
            assert!(
                !expected_filter_rejection(&error, &ctx),
                "an unclassified error must remain visible"
            );
            ctx.stamp_error_type(crate::http::pingora::metrics::ERROR_TYPE_FILTER_REJECT);
            assert_eq!(
                expected_filter_rejection(&error, &ctx),
                expected,
                "only classified client-error rejections are expected"
            );
            drop(ctx);
        }
    }

    /// Build a live Pingora H1 session with one parsed request.
    async fn session_with_request() -> (Session, tokio::io::DuplexStream) {
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await.unwrap());
        (session, client)
    }

    #[tokio::test]
    async fn response_size_error_log_suppression_requires_a_written_expected_error() {
        let (mut session, _client) = session_with_request().await;
        let ctx = PingoraRequestCtx {
            response_size_limit_exceeded: true,
            ..PingoraRequestCtx::default()
        };
        let error = pingora_core::Error::explain(
            ErrorType::HTTPStatus(502),
            "upstream response body exceeds the configured size limit",
        );
        assert!(
            !should_suppress_response_size_error(&session, &error, &ctx),
            "a failed or pending response write must stay visible"
        );

        let header = pingora_http::ResponseHeader::build(502, None).unwrap();
        session
            .as_downstream_mut()
            .write_error_response(header, Bytes::new())
            .await
            .unwrap();
        let unexpected = pingora_core::Error::new(ErrorType::WriteError);
        assert!(
            !should_suppress_response_size_error(&session, &unexpected, &ctx),
            "an unexpected write error must stay visible"
        );
        assert!(
            should_suppress_response_size_error(&session, &error, &ctx),
            "only the expected error after a final response is written is suppressed"
        );
        drop(ctx);
    }

    #[tokio::test]
    async fn plain_error_response_replaces_a_captured_upstream_grpc_completion() {
        let (mut session, _client) = session_with_request().await;
        let mut ctx = PingoraRequestCtx::default();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("7"));
        ctx.grpc_completion = praxis_core::grpc::GrpcCompletion::from_headers(&trailers);
        let err = ProxyError {
            code: "proxy_status_error",
            message: "Bad Gateway",
            status: 502,
        };

        let _result = write_error_response(&mut session, err, None, None, &mut ctx).await;

        assert!(
            ctx.grpc_completion.is_none(),
            "a plain local 502 must not report the upstream gRPC outcome"
        );
        drop(ctx);
    }

    #[tokio::test]
    async fn response_size_error_does_not_overwrite_an_existing_final_response() {
        let (mut session, mut client) = session_with_request().await;
        let mut ctx = PingoraRequestCtx {
            response_size_limit_exceeded: true,
            ..PingoraRequestCtx::default()
        };
        let error = pingora_core::Error::explain(
            ErrorType::HTTPStatus(502),
            "upstream response body exceeds the configured size limit",
        );
        let header = pingora_http::ResponseHeader::build(502, None).unwrap();
        session
            .as_downstream_mut()
            .write_error_response(header, Bytes::new())
            .await
            .unwrap();

        let result = execute(&mut session, &error, &mut ctx).await;
        assert_eq!(result.error_code, 502);

        drop(ctx);
        drop(session);
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        let response_count = wire
            .windows(b"HTTP/1.1 502".len())
            .filter(|window| *window == b"HTTP/1.1 502")
            .count();
        assert_eq!(response_count, 1, "a final response must never be written twice");
    }

    #[test]
    fn problem_details_body_has_rfc9457_fields() {
        let err = ProxyError {
            code: "upstream_connect_refused",
            message: "Upstream connection refused",
            status: 502,
        };
        let response = format_error_response(&err, None);
        let body = String::from_utf8(response.body.to_vec()).unwrap();
        assert_eq!(
            response.content_type,
            HeaderValue::from_static("application/problem+json")
        );
        assert!(body.contains(r#""type":"about:blank""#), "body: {body}");
        assert!(body.contains(r#""title":"Bad Gateway""#), "body: {body}");
        assert!(body.contains(r#""status":502"#), "body: {body}");
        assert!(
            body.contains(r#""detail":"Upstream connection refused""#),
            "body: {body}"
        );
    }

    #[test]
    fn custom_formatter_receives_classified_error() {
        let err = ProxyError {
            code: "upstream_connect_refused",
            message: "Upstream connection refused",
            status: 502,
        };
        let formatter = ErrorResponseFormatterHandle::new(TestFormatter);

        let response = format_error_response(&err, Some(&formatter));

        assert_eq!(
            response.body,
            Bytes::from_static(br#"{"code":"upstream_connect_refused","status":502}"#)
        );
        assert_eq!(
            response.content_type,
            HeaderValue::from_static("application/vnd.praxis.test+json")
        );
    }

    #[test]
    fn response_size_error_has_a_stable_502_formatter_cause() {
        let err = response_size_limit_error();
        let formatter = ErrorResponseFormatterHandle::new(TestFormatter);

        assert_eq!(err.code, "response_body_too_large");
        assert_eq!(err.status, 502);
        assert_eq!(
            format_error_response(&err, Some(&formatter)).body,
            Bytes::from_static(br#"{"code":"response_body_too_large","status":502}"#)
        );
    }

    #[test]
    fn status_title_uses_canonical_reason_phrase() {
        assert_eq!(status_title(400), "Bad Request");
        assert_eq!(status_title(401), "Unauthorized");
        assert_eq!(status_title(403), "Forbidden");
        assert_eq!(status_title(413), "Payload Too Large");
        assert_eq!(status_title(429), "Too Many Requests");
        assert_eq!(status_title(500), "Internal Server Error");
        assert_eq!(status_title(502), "Bad Gateway");
        assert_eq!(status_title(503), "Service Unavailable");
        assert_eq!(status_title(504), "Gateway Timeout");
    }

    #[test]
    fn status_title_falls_back_for_nonstandard_codes() {
        assert_eq!(status_title(599), "Proxy Error");
    }

    #[test]
    fn informational_100_allows_later_final_error() {
        let header = pingora_http::ResponseHeader::build(100, None).unwrap();

        assert!(
            !is_final_response(&header),
            "100 Continue should not block a later final error response"
        );
    }

    #[test]
    fn switching_protocols_counts_as_final_response() {
        let header = pingora_http::ResponseHeader::build(101, None).unwrap();

        assert!(
            is_final_response(&header),
            "101 Switching Protocols should block later error responses"
        );
    }

    #[test]
    fn non_informational_counts_as_final_response() {
        let header = pingora_http::ResponseHeader::build(200, None).unwrap();

        assert!(
            is_final_response(&header),
            "200 response should block later error responses"
        );
    }

    #[test]
    fn connect_refused_maps_to_502() {
        check(
            &ErrorType::ConnectRefused,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_connect_refused",
        );
    }

    #[test]
    fn connect_timeout_maps_to_504() {
        check(
            &ErrorType::ConnectTimedout,
            &pingora_core::ErrorSource::Upstream,
            504,
            "upstream_connect_timeout",
        );
    }

    #[test]
    fn read_timeout_upstream_maps_to_504() {
        check(
            &ErrorType::ReadTimedout,
            &pingora_core::ErrorSource::Upstream,
            504,
            "upstream_read_timeout",
        );
    }

    #[test]
    fn write_timeout_upstream_maps_to_504() {
        check(
            &ErrorType::WriteTimedout,
            &pingora_core::ErrorSource::Upstream,
            504,
            "upstream_write_timeout",
        );
    }

    #[test]
    fn read_error_upstream_maps_to_502() {
        check(
            &ErrorType::ReadError,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_read_error",
        );
    }

    #[test]
    fn write_error_upstream_maps_to_502() {
        check(
            &ErrorType::WriteError,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_write_error",
        );
    }

    #[test]
    fn connection_closed_upstream_maps_to_502() {
        check(
            &ErrorType::ConnectionClosed,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_connection_closed",
        );
    }

    #[test]
    fn tls_failure_maps_to_502() {
        check(
            &ErrorType::TLSHandshakeFailure,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_tls_failure",
        );
    }

    #[test]
    fn tls_timeout_maps_to_504() {
        check(
            &ErrorType::TLSHandshakeTimedout,
            &pingora_core::ErrorSource::Upstream,
            504,
            "upstream_tls_timeout",
        );
    }

    #[test]
    fn invalid_cert_maps_to_502() {
        check(
            &ErrorType::InvalidCert,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_invalid_cert",
        );
    }

    #[test]
    fn h2_error_upstream_maps_to_502() {
        check(
            &ErrorType::H2Error,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_h2_error",
        );
    }

    #[test]
    fn connect_no_route_maps_to_502() {
        check(
            &ErrorType::ConnectNoRoute,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_connect_no_route",
        );
    }

    #[test]
    fn connect_error_maps_to_502() {
        check(
            &ErrorType::ConnectError,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_connect_error",
        );
    }

    #[test]
    fn internal_error_maps_to_500() {
        check(
            &ErrorType::InternalError,
            &pingora_core::ErrorSource::Internal,
            500,
            "internal_proxy_error",
        );
    }

    #[test]
    fn unset_source_maps_to_500() {
        check(
            &ErrorType::InternalError,
            &pingora_core::ErrorSource::Unset,
            500,
            "internal_proxy_error",
        );
    }

    #[test]
    fn unknown_upstream_error_maps_to_502() {
        check(
            &ErrorType::UnknownError,
            &pingora_core::ErrorSource::Upstream,
            502,
            "upstream_error",
        );
    }

    #[test]
    fn read_error_with_non_upstream_source_falls_through() {
        check(
            &ErrorType::ReadError,
            &pingora_core::ErrorSource::Internal,
            500,
            "internal_proxy_error",
        );
    }

    #[test]
    fn write_error_is_dead() {
        assert!(is_connection_dead(&ErrorType::WriteError));
    }

    #[test]
    fn read_error_is_dead() {
        assert!(is_connection_dead(&ErrorType::ReadError));
    }

    #[test]
    fn connection_closed_is_dead() {
        assert!(is_connection_dead(&ErrorType::ConnectionClosed));
    }

    #[test]
    fn read_timeout_is_not_dead() {
        assert!(!is_connection_dead(&ErrorType::ReadTimedout));
    }

    #[test]
    fn connect_refused_is_not_dead() {
        assert!(!is_connection_dead(&ErrorType::ConnectRefused));
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    struct TestFormatter;

    impl praxis_filter::ErrorResponseFormatter for TestFormatter {
        fn format(&self, context: &ErrorResponseContext<'_>) -> FormattedErrorResponse {
            FormattedErrorResponse::new(
                format!(r#"{{"code":"{}","status":{}}}"#, context.code, context.status),
                HeaderValue::from_static("application/vnd.praxis.test+json"),
            )
        }
    }

    fn check(etype: &ErrorType, source: &pingora_core::ErrorSource, expected_status: u16, expected_code: &str) {
        let err = classify_error(etype, source);
        assert_eq!(
            err.status, expected_status,
            "{etype:?}/{source:?} should map to status {expected_status}"
        );
        assert_eq!(
            err.code, expected_code,
            "{etype:?}/{source:?} should map to code {expected_code}"
        );
    }
}
