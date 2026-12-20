// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The upstream response head through the response phase, and its commit.
//!
//! What the Pingora handler's `response_filter` does: refuse a `101` (this
//! backend does not tunnel upgrades), strip hop-by-hop and reserved headers,
//! record the upstream status, capture a Trailers-Only gRPC status, retry on
//! a retriable status before anything reaches the client, then run the
//! response pipeline and add `Via`. Nothing is written to the client before
//! this phase is done.

use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode, Version};
use praxis_core::{
    egress::{Session as _, hyper::HyperSession},
    server::LifecyclePhase,
};
use praxis_filter::{FilterAction, FilterError, Rejection};
use tracing::{Instrument as _, error, warn};

use super::{
    body::{ProxyBody, Relay},
    failure::Failure,
    listener::ListenerShared,
    reply,
    service::{Flight, ResponseAbort},
    stream::{Ended, Relaying, Start, final_frames},
    upload::Upload,
    upstream::{Outcome, after_failure, record_attempt_failure, release},
};
use crate::http::pingora::{
    context::{PingoraRequestCtx, UpgradeFailure},
    handler::{
        health_util::ErrorOrigin,
        hop_by_hop::{RESPONSE_HOP_BY_HOP, strip_hop_by_hop_header_map, strip_reserved_internal_header_map},
        response_body_filter::run_response_body,
        response_filter::{restore_http11_framing, run_response_filters, successful_connect_tunnel},
        response_trailers,
        retry_util::response_status_retry,
        via::append_map_via,
    },
    metrics,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// How long the commit waits for the first body chunk to arrive behind
/// the head: long enough for bytes that came with it, short enough not to
/// hold back a stream's head.
const FIRST_CHUNK_GRACE: Duration = Duration::from_millis(10); // 10 ms

// -----------------------------------------------------------------------------
// Answer
// -----------------------------------------------------------------------------

/// An upstream response head that passed the response phase.
pub(super) struct Answer {
    /// Whether the final response carries no body (`HEAD`, `204`, `304`).
    bodyless: bool,

    /// Bound on each read of the upstream body.
    read_timeout: Option<Duration>,

    /// The filtered head the client gets.
    response: praxis_filter::Response,

    /// The exchange the body comes from.
    session: HyperSession,

    /// What was read of the body before the commit.
    start: Start,
}

// -----------------------------------------------------------------------------
// Response Head
// -----------------------------------------------------------------------------

/// Take the final response head through the response phase.
pub(super) async fn head(
    listener: &ListenerShared,
    flight: &mut Flight,
    session: HyperSession,
    upload: &Upload,
    read_timeout: Option<Duration>,
) -> Outcome {
    let mut head = match copy_head(&session, read_timeout) {
        Ok(head) => head,
        Err(failure) => {
            release(&listener.connector, session, false);
            return after_failure(flight, upload, failure);
        },
    };
    if head.response.status == StatusCode::SWITCHING_PROTOCOLS {
        error!("upstream switched protocols; the hyper backend does not tunnel upgrades");
        release(&listener.connector, session, false);
        let failure = Failure::status(502, "unsolicited 101 response from upstream");
        return after_failure(flight, upload, failure);
    }
    strip_hop_by_hop_header_map(&mut head.response.headers, RESPONSE_HOP_BY_HOP);
    strip_reserved_internal_header_map(&mut head.response.headers);
    head.source_bodyless = record_upstream_head(&mut flight.ctx, &head.response);
    if response_status_retry(&mut flight.ctx, head.response.status.as_u16()) {
        release(&listener.connector, session, false);
        return status_retry(flight, upload, head.response.status);
    }

    flight.ctx.response_phase_done = true;
    let ran = Box::pin(run_filters(flight, &mut head.response)).await;
    match settle(listener, flight, session, head, ran) {
        Outcome::Answered(answer) if !answer.bodyless => Box::pin(read_first(listener, flight, *answer)).await,
        other
        @ (Outcome::Answered(_) | Outcome::Close | Outcome::Failed(_) | Outcome::Reply(_) | Outcome::Retry(_)) => other,
    }
}

/// Read and filter the first body chunk if it is already on its way, so a
/// body filter that fails on it is still answered with an error response,
/// as Pingora answers when the head and the bytes behind it are written
/// together. A body that is slower than [`FIRST_CHUNK_GRACE`] is relayed
/// after the head instead. Any bandwidth wait for this chunk is left
/// pending: the relay sleeps after the response head is available.
async fn read_first(listener: &ListenerShared, flight: &mut Flight, mut answer: Answer) -> Outcome {
    let read = read_chunk(&mut answer.session, answer.read_timeout);
    let Ok(first) = tokio::time::timeout(FIRST_CHUNK_GRACE, read).await else {
        return Outcome::Answered(Box::new(answer));
    };
    let chunk = match first {
        Ok(Some(chunk)) => chunk,
        Ok(None) => return Box::pin(finish_empty(listener, flight, answer)).await,
        Err(failure) => {
            // The response phase already ran, so this is not retried.
            release(&listener.connector, answer.session, false);
            record_attempt_failure(&failure, &mut flight.ctx);
            return Outcome::Failed(failure);
        },
    };
    let ends = answer.session.response_done();
    let mut body = Some(chunk);
    if let Err(reason) = run_response_body(&flight.pipeline, &mut body, ends, &mut flight.ctx).await {
        release(&listener.connector, answer.session, false);
        return first_body_filter_failure(flight, reason);
    }
    answer.start = Start::Chunk { body, ends };
    Outcome::Answered(Box::new(answer))
}

/// Run the trailer and end-of-stream filters of a body that ended before
/// any chunk, before the head commits: a head that declares an empty body
/// ends the client's body, which hyper then drops, so a race against the
/// client leaving after the commit could not tell the two apart.
async fn finish_empty(listener: &ListenerShared, flight: &mut Flight, mut answer: Answer) -> Outcome {
    match Box::pin(final_frames(flight, &mut answer.session)).await {
        Ok(frames) => {
            answer.start = Start::Ended(frames);
            Outcome::Answered(Box::new(answer))
        },
        Err(reason) => {
            release(&listener.connector, answer.session, false);
            first_body_filter_failure(flight, reason)
        },
    }
}

/// Honor a filter's close decision before any downstream response was committed.
fn first_body_filter_failure(flight: &Flight, reason: String) -> Outcome {
    if reply::drops_connection(&flight.ctx) {
        return Outcome::Close;
    }
    error!(
        reason = reason.as_str(),
        "response body filter failed before the response was committed"
    );
    Outcome::Failed(Failure::internal(reason))
}

/// The upstream's head on its way to the client.
struct Head {
    /// Whether the final response carries no body.
    bodyless: bool,

    /// Bound on each read of the upstream body.
    read_timeout: Option<Duration>,

    /// The head, as the filters leave it.
    response: praxis_filter::Response,

    /// Whether the upstream supplied no body, before response filters ran.
    source_bodyless: bool,

    /// The HTTP version the upstream answered with.
    version: Version,
}

/// Copy the session's head out, as the egress contract asks, before the
/// session moves on to the body.
fn copy_head(session: &HyperSession, read_timeout: Option<Duration>) -> Result<Head, Failure> {
    let head = session.response_head().map_err(|err| Failure::exchange(&err))?;
    let status = StatusCode::from_u16(head.status).map_err(|err| Failure::internal(err.to_string()))?;
    Ok(Head {
        bodyless: false,
        read_timeout,
        response: praxis_filter::Response {
            headers: head.headers.clone(),
            status,
        },
        source_bodyless: false,
        version: head.version,
    })
}

/// Record the upstream's status for passive health and the client span,
/// and capture a Trailers-Only gRPC status; returns whether the response
/// carries no body.
fn record_upstream_head(ctx: &mut PingoraRequestCtx, response: &praxis_filter::Response) -> bool {
    let status = response.status.as_u16();
    ctx.connection_upgraded = false;
    ctx.upstream_response_status = Some(status);
    praxis_core::subrequest::record_http_client_status(&ctx.upstream_client_span, status);
    response_trailers::capture(&response.headers, ctx);
    is_bodyless(ctx, response.status)
}

/// Retry after a retriable status, unless the replay copy is truncated:
/// then the status is answered as a proxy error, as on Pingora.
fn status_retry(flight: &mut Flight, upload: &Upload, status: StatusCode) -> Outcome {
    let failure = Failure::status(status.as_u16(), "retriable upstream status");
    record_attempt_failure(&failure, &mut flight.ctx);
    if upload.is_truncated() {
        Outcome::Failed(failure)
    } else {
        Outcome::Retry(failure)
    }
}

/// Run the response pipeline inside the request, client and exchange spans.
async fn run_filters(
    flight: &mut Flight,
    response: &mut praxis_filter::Response,
) -> Option<Result<FilterAction, FilterError>> {
    let span = flight.ctx.request_span.clone();
    let client = flight.ctx.upstream_client_span.clone();
    let exchange = flight.ctx.upstream_exchange_span.clone();
    let ran = run_response_filters(&flight.pipeline, &mut flight.ctx, response)
        .instrument(exchange)
        .instrument(client)
        .instrument(span)
        .await?;
    Some(ran.0)
}

/// Turn a response-phase rejection into a local reply or a connection close.
fn rejected_response(flight: &mut Flight, refusal: Rejection) -> Outcome {
    flight.ctx.stamp_error_type(metrics::ERROR_TYPE_FILTER_REJECT);
    flight.error = Some(ErrorOrigin::Other);
    if reply::drops_connection(&flight.ctx) {
        return Outcome::Close;
    }
    warn!(status = refusal.status, "filter rejected response");
    Outcome::Reply(reply::pending_rejection(refusal, &flight.ctx, flight.version))
}

/// Ask a draining data plane to close its non-HTTP/2 client connection.
fn close_connection_on_drain(flight: &Flight, response: &mut praxis_filter::Response) {
    if matches!(flight.lifecycle.phase(), LifecyclePhase::Draining)
        && flight.version != Version::HTTP_2
        && !successful_connect_tunnel(
            &flight
                .ctx
                .request_snapshot
                .as_ref()
                .map_or(http::Method::GET, |request| request.method.clone()),
            response.status,
        )
    {
        response
            .headers
            .insert(http::header::CONNECTION, http::HeaderValue::from_static("close"));
    }
}

/// Act on the response pipeline's result.
fn settle(
    listener: &ListenerShared,
    flight: &mut Flight,
    session: HyperSession,
    mut head: Head,
    ran: Option<Result<FilterAction, FilterError>>,
) -> Outcome {
    let Some(result) = ran else {
        release(&listener.connector, session, false);
        return Outcome::Failed(Failure::internal("request snapshot not set during response phase"));
    };
    strip_inherited_bodyless_length(&flight.ctx, &session, &mut head);
    reframe(flight, &mut head, &result);
    close_connection_on_drain(flight, &mut head.response);
    match result {
        Ok(
            FilterAction::Continue
            | FilterAction::Release
            | FilterAction::BodyDone
            | FilterAction::TerminalResponse(_)
            | FilterAction::StreamingTerminalResponse(_),
        ) => finish_response(listener, flight, session, head),
        Ok(FilterAction::Reject(refusal)) => {
            release(&listener.connector, session, false);
            rejected_response(flight, refusal)
        },
        Err(err) => {
            error!(error = %err, "filter pipeline error during response");
            release(&listener.connector, session, false);
            Outcome::Failed(Failure::internal(format!("response filter error: {err}")))
        },
    }
}

/// Deliver the filtered head only if it remains a supported HTTP response.
fn finish_response(listener: &ListenerShared, flight: &mut Flight, session: HyperSession, head: Head) -> Outcome {
    if head.response.status != StatusCode::SWITCHING_PROTOCOLS {
        return Outcome::Answered(Box::new(answer(flight, session, head)));
    }
    error!("response filter attempted an unsupported protocol upgrade");
    flight.ctx.upgrade_failure = Some(UpgradeFailure::Local);
    flight.ctx.stamp_error_type("upgrade_synthesized_101");
    release(&listener.connector, session, false);
    let failure = Failure::status(502, "response filter synthesized unsupported 101");
    Outcome::Failed(failure)
}

/// Restore HTTP/1.1 framing a filter's rewrite removed, re-strip reserved
/// headers a filter may have added, and keep the head for body conditions.
fn reframe(flight: &mut Flight, head: &mut Head, result: &Result<FilterAction, FilterError>) {
    let proceeds = matches!(
        result,
        Ok(FilterAction::Continue | FilterAction::Release | FilterAction::BodyDone)
    );
    let continues = matches!(
        result,
        Ok(FilterAction::Continue
            | FilterAction::Release
            | FilterAction::BodyDone
            | FilterAction::TerminalResponse(_)
            | FilterAction::StreamingTerminalResponse(_))
    );
    if continues {
        head.bodyless = is_bodyless(&flight.ctx, head.response.status);
    }
    if proceeds {
        restore_framing(&flight.ctx, head);
    }
    if !flight.pipeline.is_empty() {
        strip_reserved_internal_header_map(&mut head.response.headers);
    }
    if flight.pipeline.body_capabilities().any_response_body_condition && continues {
        flight.ctx.response_header_snapshot = Some(praxis_filter::Response {
            headers: head.response.headers.clone(),
            status: head.response.status,
        });
    }
}

/// A bodyless upstream's unchanged length describes a representation, not
/// the empty source or bytes synthesized by EOF filters. When the response
/// becomes bodyful, drop that metadata; preserve a new length set by filters.
fn strip_inherited_bodyless_length(ctx: &PingoraRequestCtx, session: &HyperSession, head: &mut Head) {
    if !head.source_bodyless || is_bodyless(ctx, head.response.status) {
        return;
    }
    let unchanged = session.response_head().is_ok_and(|upstream| {
        upstream.headers.get_all(http::header::CONTENT_LENGTH).iter().eq(head
            .response
            .headers
            .get_all(http::header::CONTENT_LENGTH)
            .iter())
    });
    if unchanged {
        let _removed = head.response.headers.remove(http::header::CONTENT_LENGTH);
    }
}

/// Mark a body whose framing a filter removed as chunked for an HTTP/1.1
/// client, unless the response carries no body or opens a tunnel.
fn restore_framing(ctx: &PingoraRequestCtx, head: &mut Head) {
    let status = head.response.status;
    let tunnel = ctx
        .request_snapshot
        .as_ref()
        .is_some_and(|request| successful_connect_tunnel(&request.method, status));
    let no_body = head.bodyless || is_bodyless(ctx, status) || tunnel;
    restore_http11_framing(&mut head.response, ctx.client_http_version, no_body);
}

/// The answer for a head the response phase let through: a bodyless one
/// is delivered with its head, and `Via` names the upstream leg.
fn answer(flight: &mut Flight, session: HyperSession, mut head: Head) -> Answer {
    if head.bodyless {
        flight.ctx.response_delivery_complete = true;
    }
    // RFC 9110 Section 7.6.3: the response Via records the protocol this
    // proxy received the response over, the upstream leg.
    append_map_via(&mut head.response.headers, head.version);
    Answer {
        bodyless: head.bodyless,
        read_timeout: head.read_timeout,
        response: head.response,
        session,
        start: Start::Fresh,
    }
}

// -----------------------------------------------------------------------------
// Commit
// -----------------------------------------------------------------------------

/// Hand the response to the client: a bodyless one completes here, any
/// other is relayed by its own task, which completes the request when the
/// body ends.
///
/// # Errors
///
/// Returns [`ResponseAbort`] when a held response must be closed silently.
pub(super) async fn commit(
    listener: &ListenerShared,
    mut flight: Flight,
    upload: Upload,
    answer: Answer,
) -> Result<Response<ProxyBody>, ResponseAbort> {
    if answer.bodyless {
        let response = commit_bodyless(listener, &mut flight, &upload, answer);
        flight.complete().await;
        return Ok(response);
    }

    let (relay, body) = Relay::new();
    let mut relaying = Relaying {
        connector: listener.connector.clone(),
        flight,
        read_timeout: answer.read_timeout,
        relay,
        session: answer.session,
        start: answer.start,
        upload,
    };
    if relaying.holding()
        && let Err(ended) = Box::pin(relaying.hold()).await
    {
        return Box::pin(failed_hold(relaying, ended)).await;
    }
    Ok(spawn_relay(relaying, answer.response, body))
}

/// A bodyless response commits immediately without starting a relay.
fn commit_bodyless(
    listener: &ListenerShared,
    flight: &mut Flight,
    upload: &Upload,
    mut answer: Answer,
) -> Response<ProxyBody> {
    close_connection_on_drain(flight, &mut answer.response);
    flight.written_status = answer.response.status.as_u16();
    let keepalive = answer.session.response_done() && upload.is_settled();
    release(&listener.connector, answer.session, keepalive);
    let body = bodyless_body(&mut answer.response, flight.version, flight.is_head());
    client_response(answer.response.status, answer.response.headers, body)
}

/// Discard the uncommitted body and reuse the pre-commit error path.
/// The response phase ran already, so there is no retry.
async fn failed_hold(relaying: Relaying, ended: Ended) -> Result<Response<ProxyBody>, ResponseAbort> {
    let Relaying {
        connector,
        mut flight,
        session,
        ..
    } = relaying;
    release(&connector, session, false);
    flight.ctx.response_body_buffer = None;
    praxis_filter::cancel_bandwidth(&mut flight.ctx.extensions);
    let outcome = match ended {
        Ended::Filter(reason) => first_body_filter_failure(&flight, reason),
        Ended::Upstream(failure) | Ended::Downstream(failure) => {
            record_attempt_failure(&failure, &mut flight.ctx);
            Outcome::Failed(failure)
        },
        Ended::ClientGone | Ended::Finished => Outcome::Close,
    };
    if let Outcome::Failed(failure) = outcome {
        return super::upstream::fail(flight, &failure).await;
    }
    flight.complete().await;
    Err(ResponseAbort)
}

/// Start the task relaying the body, inside the request span.
fn spawn_relay(mut relaying: Relaying, mut response: praxis_filter::Response, body: ProxyBody) -> Response<ProxyBody> {
    // A drain can begin while the first chunk or the held body is read.
    close_connection_on_drain(&relaying.flight, &mut response);
    relaying.flight.written_status = response.status.as_u16();
    let span = relaying.flight.ctx.request_span.clone();
    drop(tokio::spawn(relaying.run().instrument(span)));
    client_response(response.status, response.headers, body)
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Preserve valid representation length on HTTP/1 304s without sending a body.
fn bodyless_body(response: &mut praxis_filter::Response, version: Version, is_head: bool) -> ProxyBody {
    if response.status != StatusCode::NOT_MODIFIED || is_head || !matches!(version, Version::HTTP_10 | Version::HTTP_11)
    {
        return ProxyBody::empty();
    }
    if single_valid_length(&response.headers) {
        return ProxyBody::metadata_only();
    }
    // Hyper's upstream decoder does not validate lengths on a bodyless 304.
    // Do not let malformed or duplicate values reach its downstream encoder.
    let _removed = response.headers.remove(http::header::CONTENT_LENGTH);
    ProxyBody::empty()
}

/// Accept only one decimal length representable by Hyper's HTTP/1 encoder.
fn single_valid_length(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(http::header::CONTENT_LENGTH).iter();
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none()
        && value.to_str().ok().is_some_and(|value| {
            !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) && value.parse::<u64>().is_ok()
        })
}

/// The hyper response for a status, headers and body.
fn client_response(status: StatusCode, headers: HeaderMap, body: ProxyBody) -> Response<ProxyBody> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

/// Whether a response with `status` to this request carries no body.
fn is_bodyless(ctx: &PingoraRequestCtx, status: StatusCode) -> bool {
    ctx.request_snapshot
        .as_ref()
        .is_some_and(|request| praxis_filter::bodyless_response(status, &request.method))
}

/// Read the next upstream body chunk within `read_timeout`.
async fn read_chunk(session: &mut HyperSession, read_timeout: Option<Duration>) -> Result<Option<Bytes>, Failure> {
    let read = session.read_response_body();
    let result = match read_timeout {
        Some(limit) => tokio::time::timeout(limit, read)
            .await
            .map_err(|_elapsed| Failure::read_timeout(limit))?,
        None => read.await,
    };
    result.map_err(|err| Failure::exchange(&err))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default,
    clippy::significant_drop_tightening,
    reason = "tests"
)]
mod tests {
    use std::{
        convert::Infallible,
        sync::{Arc, Mutex},
    };

    use http::{HeaderValue, Method};
    use http_body_util::BodyExt as _;
    use hyper::{body::Body as _, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use praxis_core::{
        config::{HttpStatusCode, RetriableCondition, RetryPolicy, UpstreamHttpVersion},
        egress::{Connector as _, PeerSpec, RequestHead, Session as _, hyper::HyperConnector},
    };
    use praxis_filter::{
        BodyAccess, BodyMode, BodyRequirement, FilterEntry, FilterFactory, FilterPipeline, FilterRegistry, HttpFilter,
        HttpFilterContext,
    };
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
    };

    use super::*;
    use crate::http::hyper::{
        downstream::DownstreamBody,
        failure::FailureKind,
        test_utils::{
            BodyHook, Client, Script, Upstream, answered, client_request, conditional_pipeline, empty_pipeline,
            listener_shared, scripted_pipeline, session_to, streaming_upload, truncated_upload,
        },
    };

    #[test]
    fn heads_without_a_body_are_told_apart() {
        for (method, status, bodyless) in [
            (Method::HEAD, StatusCode::OK, true),
            (Method::GET, StatusCode::NO_CONTENT, true),
            (Method::GET, StatusCode::NOT_MODIFIED, true),
            (Method::GET, StatusCode::CONTINUE, true),
            (Method::GET, StatusCode::OK, false),
            (Method::CONNECT, StatusCode::OK, false),
        ] {
            let ctx = ctx_for(method.clone());

            assert_eq!(
                is_bodyless(&ctx, status),
                bodyless,
                "{method} answered with {status}: bodyless is {bodyless}"
            );
        }
    }

    #[test]
    fn nothing_is_bodyless_without_the_request() {
        assert!(
            !is_bodyless(&PingoraRequestCtx::default(), StatusCode::NO_CONTENT),
            "with no request recorded nothing is assumed about the body"
        );
    }

    #[test]
    fn http11_client_gets_chunked_framing_when_none_is_left() {
        let mut head = unframed_head(StatusCode::OK);

        restore_framing(&http11_ctx(Method::GET), &mut head);

        assert_eq!(
            head.response.headers.get(http::header::TRANSFER_ENCODING).unwrap(),
            "chunked",
            "an HTTP/1.1 body of unknown length is chunked"
        );
    }

    #[test]
    fn declared_length_is_kept_as_the_framing() {
        let mut head = unframed_head(StatusCode::OK);
        head.response
            .headers
            .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("2"));

        restore_framing(&http11_ctx(Method::GET), &mut head);

        assert_eq!(
            head.response.headers.get(http::header::CONTENT_LENGTH).unwrap(),
            "2",
            "the length stays"
        );
        assert!(
            head.response.headers.get(http::header::TRANSFER_ENCODING).is_none(),
            "a body with a length is not chunked"
        );
    }

    #[test]
    fn http10_client_gets_no_chunked_framing() {
        let mut ctx = http11_ctx(Method::GET);
        ctx.client_http_version = Some(Version::HTTP_10);
        let mut head = unframed_head(StatusCode::OK);

        restore_framing(&ctx, &mut head);

        assert!(
            head.response.headers.get(http::header::TRANSFER_ENCODING).is_none(),
            "an HTTP/1.0 client reads the body to the connection's close"
        );
    }

    #[test]
    fn bodyless_response_gets_no_chunked_framing() {
        let mut upstream_bodyless = unframed_head(StatusCode::OK);
        upstream_bodyless.bodyless = true;
        for (ctx, mut head, why) in [
            (http11_ctx(Method::HEAD), unframed_head(StatusCode::OK), "a HEAD"),
            (http11_ctx(Method::GET), unframed_head(StatusCode::NO_CONTENT), "a 204"),
            (
                http11_ctx(Method::GET),
                upstream_bodyless,
                "a head the upstream sent without a body",
            ),
        ] {
            restore_framing(&ctx, &mut head);

            assert!(
                head.response.headers.get(http::header::TRANSFER_ENCODING).is_none(),
                "{why} has no body to frame"
            );
        }
    }

    #[test]
    fn connect_tunnel_gets_no_chunked_framing() {
        let mut head = unframed_head(StatusCode::OK);

        restore_framing(&http11_ctx(Method::CONNECT), &mut head);

        assert!(
            head.response.headers.get(http::header::TRANSFER_ENCODING).is_none(),
            "a successful CONNECT opens a tunnel, not a body"
        );
    }

    #[test]
    fn rejected_head_is_not_reframed() {
        let mut flight = Flight::for_tests(empty_pipeline());
        *flight.ctx = http11_ctx(Method::GET);
        let mut head = unframed_head(StatusCode::OK);

        reframe(
            &mut flight,
            &mut head,
            &Ok(FilterAction::Reject(Rejection::status(403))),
        );

        assert!(
            head.response.headers.get(http::header::TRANSFER_ENCODING).is_none(),
            "a head that is not delivered gets no framing"
        );
    }

    #[test]
    fn reserved_headers_a_filter_added_are_stripped_again() {
        let mut flight = Flight::for_tests(scripted_pipeline(Script::default()));
        *flight.ctx = http11_ctx(Method::GET);
        let mut head = unframed_head(StatusCode::OK);
        head.response
            .headers
            .insert("x-praxis-route", HeaderValue::from_static("internal"));

        reframe(&mut flight, &mut head, &Ok(FilterAction::Continue));

        assert!(
            head.response.headers.get("x-praxis-route").is_none(),
            "an internal header never reaches the client"
        );
    }

    #[test]
    fn delivered_head_is_kept_for_response_body_conditions() {
        let mut flight = Flight::for_tests(conditional_pipeline(passing_body(), 200));
        *flight.ctx = http11_ctx(Method::GET);
        let mut head = unframed_head(StatusCode::OK);
        head.response.headers.insert("x-kept", HeaderValue::from_static("yes"));

        reframe(&mut flight, &mut head, &Ok(FilterAction::Continue));

        assert!(
            flight
                .ctx
                .response_header_snapshot
                .as_ref()
                .is_some_and(|snapshot| snapshot.headers.get("x-kept").is_some()),
            "a body filter with response conditions sees the head the client gets"
        );
    }

    #[test]
    fn rejected_head_is_not_kept_for_response_body_conditions() {
        let mut flight = Flight::for_tests(conditional_pipeline(passing_body(), 200));
        *flight.ctx = http11_ctx(Method::GET);
        let mut head = unframed_head(StatusCode::OK);

        reframe(
            &mut flight,
            &mut head,
            &Ok(FilterAction::Reject(Rejection::status(403))),
        );

        assert!(
            flight.ctx.response_header_snapshot.is_none(),
            "no body follows a rejected head, so nothing is kept for it"
        );
    }

    #[test]
    fn head_is_not_kept_without_response_body_conditions() {
        let mut flight = Flight::for_tests(scripted_pipeline(passing_body()));
        *flight.ctx = http11_ctx(Method::GET);
        let mut head = unframed_head(StatusCode::OK);

        reframe(&mut flight, &mut head, &Ok(FilterAction::Continue));

        assert!(
            flight.ctx.response_header_snapshot.is_none(),
            "the copy is only made when a body condition needs it"
        );
    }

    #[tokio::test]
    async fn copy_head_copies_the_status_headers_and_version() {
        let (_upstream, _connector, session) =
            answered(b"HTTP/1.1 201 Created\r\nx-made: yes\r\ncontent-length: 0\r\n\r\n").await;

        let head = copy_head(&session, Some(Duration::from_secs(1))).unwrap();

        assert_eq!(head.response.status, StatusCode::CREATED, "the status is copied");
        assert_eq!(
            head.response.headers.get("x-made").unwrap(),
            "yes",
            "the headers are copied"
        );
        assert_eq!(head.version, Version::HTTP_11, "the upstream's version is kept");
        assert_eq!(
            head.read_timeout,
            Some(Duration::from_secs(1)),
            "the read timeout travels with the head"
        );
    }

    #[test]
    fn recording_the_head_notes_the_status_and_a_trailers_only_grpc_status() {
        let mut ctx = ctx_for(Method::POST);
        ctx.connection_upgraded = true;
        let mut response = praxis_filter::Response {
            headers: HeaderMap::new(),
            status: StatusCode::OK,
        };
        response.headers.insert("grpc-status", HeaderValue::from_static("5"));

        let bodyless = record_upstream_head(&mut ctx, &response);

        assert!(!bodyless, "a 200 to a POST has a body");
        assert_eq!(ctx.upstream_response_status, Some(200), "the status is recorded");
        assert!(!ctx.connection_upgraded, "this backend never upgrades");
        assert!(ctx.grpc_completion.is_some(), "a gRPC status in the head is captured");
    }

    #[tokio::test]
    async fn response_head_passes_with_hop_by_hop_headers_stripped() {
        let mut flight = get_flight(empty_pipeline());

        let (outcome, _client) = head_outcome(
            &mut flight,
            b"HTTP/1.1 200 OK\r\nconnection: x-up\r\nx-up: 1\r\nx-kept: yes\r\ncontent-length: 0\r\n\r\n",
        )
        .await;

        let answer = answer_of(outcome).expect("a plain 200 is answered");
        assert!(
            answer.response.headers.get("x-up").is_none(),
            "a hop-by-hop header is stripped"
        );
        assert_eq!(
            answer.response.headers.get("x-kept").unwrap(),
            "yes",
            "an end-to-end header is kept"
        );
        assert_eq!(
            answer.response.headers.get(http::header::VIA).unwrap(),
            "1.1 praxis",
            "Via names the upstream leg"
        );
        assert_eq!(flight.ctx.upstream_response_status, Some(200), "the status is recorded");
        assert!(flight.ctx.response_phase_done, "the response phase ran");
    }

    #[tokio::test]
    async fn switching_protocols_is_refused_as_a_bad_gateway() {
        let mut flight = get_flight(empty_pipeline());

        let (outcome, _client) = head_outcome(
            &mut flight,
            b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n",
        )
        .await;

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::Status(502)),
            "an upgrade this backend cannot tunnel is a 502"
        );
    }

    #[tokio::test]
    async fn retriable_status_under_a_policy_is_retried() {
        let mut flight = get_flight(empty_pipeline());
        flight.ctx.retry_policy = Some(retrying_503());

        let (outcome, _client) = head_outcome(
            &mut flight,
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n",
        )
        .await;

        assert!(
            matches!(&outcome, Outcome::Retry(failure) if failure.kind == FailureKind::Status(503)),
            "a status the policy retries is retried before anything reaches the client"
        );
        assert_eq!(flight.ctx.retries, 1, "the retry is counted");
    }

    #[tokio::test]
    async fn status_without_a_policy_to_retry_it_is_answered() {
        let mut flight = get_flight(empty_pipeline());

        let (outcome, _client) = head_outcome(
            &mut flight,
            b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n",
        )
        .await;

        assert!(
            matches!(&outcome, Outcome::Answered(answer) if answer.response.status == StatusCode::SERVICE_UNAVAILABLE),
            "the default policy retries no status, so the upstream's 503 is answered"
        );
    }

    #[tokio::test]
    async fn retriable_status_with_a_truncated_body_is_a_proxy_error() {
        let mut flight = get_flight(empty_pipeline());
        flight.ctx.retry_policy = Some(retrying_503());
        let (upload, _client) = truncated_upload(&mut flight).await;
        let (_upstream, _connector, session) =
            answered(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n").await;

        let outcome = head(&listener_shared(), &mut flight, session, &upload, None).await;

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::Status(503)),
            "a body that cannot be replayed turns the retry into the proxy's error"
        );
    }

    #[tokio::test]
    async fn response_filter_rejection_is_answered_locally() {
        let mut flight = get_flight(scripted_pipeline(Script {
            response: Some(Arc::new(|| Ok(FilterAction::Reject(Rejection::status(403))))),
            ..Script::default()
        }));

        let (outcome, _client) = head_outcome(&mut flight, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;

        assert!(
            matches!(&outcome, Outcome::Reply(reply) if reply.status == StatusCode::FORBIDDEN),
            "the filter's rejection replaces the upstream's answer"
        );
        assert_eq!(
            flight.ctx.error_type,
            Some(metrics::ERROR_TYPE_FILTER_REJECT),
            "it is counted as a filter rejection"
        );
        assert_eq!(flight.error, Some(ErrorOrigin::Other), "the proxy ended the request");
    }

    #[tokio::test]
    async fn response_filter_error_is_an_internal_failure() {
        let mut flight = get_flight(scripted_pipeline(Script {
            response: Some(Arc::new(|| Err("response filter broke".into()))),
            ..Script::default()
        }));

        let (outcome, _client) = head_outcome(&mut flight, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::Internal),
            "a failing response filter is the proxy's fault"
        );
    }

    #[tokio::test]
    async fn bodyless_answer_is_delivered_with_its_head() {
        let mut flight = get_flight(empty_pipeline());

        let (outcome, _client) = head_outcome(&mut flight, b"HTTP/1.1 204 No Content\r\n\r\n").await;

        assert!(
            matches!(&outcome, Outcome::Answered(answer) if answer.bodyless && matches!(answer.start, Start::Fresh)),
            "a 204 is answered without reading a body"
        );
        assert!(
            flight.ctx.response_delivery_complete,
            "the delivery is complete with the head"
        );
    }

    #[tokio::test]
    async fn body_that_arrived_with_the_head_is_read_before_the_commit() {
        let mut flight = get_flight(empty_pipeline());

        let (outcome, _client) = head_outcome(&mut flight, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;

        let answer = answer_of(outcome).expect("a plain 200 is answered");
        assert!(
            matches!(&answer.start, Start::Chunk { body: Some(chunk), ends: true } if chunk == "ok"),
            "the whole body was read and filtered ahead of the commit: {:?}",
            answer.start
        );
    }

    #[tokio::test]
    async fn body_filter_failing_on_the_first_chunk_is_still_an_error_response() {
        let mut flight = get_flight(scripted_pipeline(Script {
            response_body: Some((
                BodyMode::Stream,
                Arc::new(|_body, _end| Err("body filter broke".into())),
            )),
            ..Script::default()
        }));

        let (outcome, _client) = head_outcome(&mut flight, b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::Internal),
            "nothing was committed, so the failure can still be answered"
        );
    }

    #[tokio::test]
    async fn failure_reading_the_first_chunk_is_not_retried() {
        let mut flight = get_flight(empty_pipeline());
        flight.ctx.retry_policy = Some(Arc::new(RetryPolicy {
            retriable_conditions: vec![RetriableCondition::Reset],
            ..RetryPolicy::legacy_default()
        }));
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let upstream = Upstream::answering_then_closing(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n").await;
        let (_connector, mut session) = session_to(&upstream, Method::GET).await;
        session.finish_request().await.unwrap();
        session.read_response_head().await.unwrap();

        let outcome = head(&listener_shared(), &mut flight, session, &upload, None).await;

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::ConnectionClosed),
            "once the response phase ran, a failed body read is answered, never retried"
        );
    }

    #[tokio::test]
    async fn committed_body_is_relayed_to_the_client() {
        let mut flight = get_flight(empty_pipeline());
        let listener = listener_shared();
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let (_upstream, _connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello").await;
        let answer =
            answer_of(head(&listener, &mut flight, session, &upload, None).await).expect("a plain 200 is answered");

        let response = Box::pin(commit(&listener, flight, upload, *answer)).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK, "the upstream's status is committed");
        let body = tokio::time::timeout(Duration::from_secs(5), response.into_body().collect())
            .await
            .expect("the relay finishes")
            .unwrap()
            .to_bytes();
        assert_eq!(body, "hello", "the body reaches the client");
    }

    #[tokio::test]
    async fn concurrent_overflows_account_only_for_retained_prefixes_until_discard() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _local = ::metrics::set_default_local_recorder(&recorder);
        let retained = || {
            handle
                .render()
                .lines()
                .find_map(|line| line.strip_prefix("praxis_body_buffer_bytes "))
                .expect("the retained payload gauge")
                .parse::<u64>()
                .unwrap()
        };

        let (first, second) = tokio::join!(Box::pin(overfull_hold()), Box::pin(overfull_hold()));

        assert_eq!(retained(), 4, "two full buffers, neither crossing chunk");
        let held = [(first, 2), (second, 0)];
        for ((relaying, _body, ended), remaining) in held {
            assert!(matches!(ended, Ended::Filter(_)));
            let response = Box::pin(failed_hold(relaying, ended)).await.unwrap();
            assert!(response.status().is_server_error());
            assert_eq!(retained(), remaining, "a discarded prefix releases its bytes");
        }
    }

    #[tokio::test]
    async fn stalled_buffer_returns_a_complete_gateway_timeout_before_commit() {
        let mode = BodyMode::StreamBuffer { max_bytes: Some(16) };
        let mut flight = get_flight(scripted_pipeline(Script {
            response_body: Some((mode, Arc::new(|_, _| Ok(FilterAction::Continue)))),
            ..Script::default()
        }));
        flight.ctx.response_body_mode = mode;
        let listener = listener_shared();
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let (_upstream, _connector, session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7\r\npartial\r\n").await;
        let outcome = head(
            &listener,
            &mut flight,
            session,
            &upload,
            Some(Duration::from_millis(100)),
        )
        .await;
        let answer = answer_of(outcome).expect("the head passed the response phase");

        let response = tokio::time::timeout(Duration::from_secs(3), commit(&listener, flight, upload, *answer))
            .await
            .expect("the hold respects the upstream read deadline")
            .unwrap();

        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(!body.is_empty());
        assert!(!body.windows(7).any(|part| part == b"partial"));
    }

    #[tokio::test]
    async fn drain_after_the_head_still_closes_the_committed_connection() {
        let mut flight = get_flight(empty_pipeline());
        flight.lifecycle.mark_serving().unwrap();
        let listener = listener_shared();
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let (_upstream, _connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello").await;
        let answer =
            answer_of(head(&listener, &mut flight, session, &upload, None).await).expect("a plain 200 is answered");

        assert!(
            flight.lifecycle.begin_drain(),
            "the drain starts after the head settled"
        );
        let response = Box::pin(commit(&listener, flight, upload, *answer)).await.unwrap();

        assert_eq!(
            response
                .headers()
                .get(http::header::CONNECTION)
                .map(|value| value.to_str().unwrap()),
            Some("close"),
            "the commit must recheck the lifecycle"
        );
    }

    #[tokio::test]
    async fn committed_bodyless_answer_has_no_body() {
        let mut flight = get_flight(empty_pipeline());
        let listener = listener_shared();
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let (_upstream, _connector, session) = answered(b"HTTP/1.1 304 Not Modified\r\netag: \"v1\"\r\n\r\n").await;
        let answer = answer_of(head(&listener, &mut flight, session, &upload, None).await).expect("a 304 is answered");

        let response = Box::pin(commit(&listener, flight, upload, *answer)).await.unwrap();

        assert_eq!(response.status(), StatusCode::NOT_MODIFIED, "the status is committed");
        assert_eq!(response.headers().get("etag").unwrap(), "\"v1\"", "with its headers");
        assert!(response.body().is_end_stream(), "and no body");
    }

    #[tokio::test]
    async fn response_status_rewrites_use_final_body_semantics() {
        for (original, rewritten, reply) in [
            (
                StatusCode::OK,
                StatusCode::NO_CONTENT,
                b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n".as_slice(),
            ),
            (
                StatusCode::OK,
                StatusCode::NO_CONTENT,
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".as_slice(),
            ),
            (
                StatusCode::OK,
                StatusCode::NOT_MODIFIED,
                b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n".as_slice(),
            ),
            (
                StatusCode::OK,
                StatusCode::NOT_MODIFIED,
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".as_slice(),
            ),
        ] {
            assert_bodyless_rewrite_case(original, rewritten, reply).await;
        }

        assert_bodyful_rewrite_with_eof().await;
        assert_head_rewrite_bodyless().await;
    }

    /// Build and commit a rewritten bodyless response with the upstream body still owned.
    async fn bodyless_rewrite_response(
        original: StatusCode,
        rewritten: StatusCode,
        reply: &'static [u8],
    ) -> (
        Response<ProxyBody>,
        Arc<Mutex<Vec<bool>>>,
        HyperConnector,
        Upstream,
        Client,
    ) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let pipeline = rewrite_pipeline(rewritten, None, Arc::clone(&calls));
        let mut flight = get_flight(pipeline);
        let (request, client) = client_request(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n").await;
        let upload = Upload::new(DownstreamBody::new(request.into_body(), None), &flight.ctx);
        assert!(
            upload.is_settled(),
            "a bodyless GET must not prevent safe upstream reuse"
        );
        let (upstream, connector, session) = answered(reply).await;
        let mut listener = listener_shared();
        listener.connector = connector.clone();
        let answer = answer_of(head(&listener, &mut flight, session, &upload, None).await)
            .expect("rewritten head must be accepted");
        assert!(answer.bodyless, "{original} to {rewritten} must be bodyless");
        assert!(
            flight.ctx.response_delivery_complete,
            "final bodyless status completes delivery"
        );
        let response = Box::pin(commit(&listener, flight, upload, *answer)).await.unwrap();
        (response, calls, connector, upstream, client)
    }

    /// Check HTTP/1 framing, hook suppression and upstream pool safety for one rewrite.
    async fn assert_bodyless_rewrite_case(original: StatusCode, rewritten: StatusCode, reply: &'static [u8]) {
        let (response, calls, connector, upstream, _client) =
            bodyless_rewrite_response(original, rewritten, reply).await;
        let raw = dispatch_http11(response).await;
        assert!(
            raw.starts_with(format!("HTTP/1.1 {rewritten}").as_bytes()),
            "final status must reach HTTP/1"
        );
        assert!(!raw.ends_with(b"ok"), "HTTP/1 must not carry the original body");
        assert!(
            calls.lock().unwrap().is_empty(),
            "suppressed body must not run body hooks"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        let next = connector
            .connect(&upstream.peer(), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(!next.reused(), "an unread HTTP/1 upstream body must not be pooled");
    }

    /// A rewritten 204 must permit EOF body generation and actual HTTP/1 framing.
    async fn assert_bodyful_rewrite_with_eof() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let pipeline = rewrite_pipeline(StatusCode::OK, Some(Bytes::from_static(b"tail")), Arc::clone(&calls));
        let mut flight = get_flight(pipeline);
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let (_upstream, connector, session) = answered(b"HTTP/1.1 204 No Content\r\n\r\n").await;
        let mut listener = listener_shared();
        listener.connector = connector;
        let answer = answer_of(head(&listener, &mut flight, session, &upload, None).await)
            .expect("rewritten 204 must be accepted");
        assert!(!answer.bodyless, "204 to 200 must enter the body phase");
        let response = Box::pin(commit(&listener, flight, upload, *answer)).await.unwrap();
        let raw = dispatch_http11(response).await;
        assert!(raw.starts_with(b"HTTP/1.1 200"), "rewritten status must reach HTTP/1");
        assert!(
            raw.ends_with(b"tail\r\n0\r\n\r\n"),
            "EOF hook bytes must be framed and delivered: {raw:?}"
        );
        assert_eq!(*calls.lock().unwrap(), [true], "EOF hook runs once");
    }

    /// HEAD stays bodyless even when the final status permits a body.
    async fn assert_head_rewrite_bodyless() {
        let mut flight = get_flight(rewrite_pipeline(StatusCode::OK, None, Arc::new(Mutex::new(Vec::new()))));
        flight.method = Method::HEAD;
        *flight.ctx = http11_ctx(Method::HEAD);
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let (_upstream, connector, session) = answered(b"HTTP/1.1 204 No Content\r\n\r\n").await;
        let mut listener = listener_shared();
        listener.connector = connector;
        let answer = answer_of(head(&listener, &mut flight, session, &upload, None).await)
            .expect("rewritten HEAD must be accepted");
        assert!(answer.bodyless, "HEAD remains bodyless after status rewrite");
    }

    #[tokio::test]
    async fn response_status_rewrite_drops_inherited_304_length() {
        for (eof, length) in [
            (None, None),
            (Some(Bytes::from_static(b"tail")), None),
            (Some(Bytes::from_static(b"tail")), Some(HeaderValue::from_static("4"))),
        ] {
            assert_changed_304_framing(eof, length).await;
        }

        assert_unchanged_304_metadata().await;
    }

    /// Commit a 304 rewritten to 200, retaining the filter's explicit framing choice.
    async fn changed_304_response(
        eof: Option<Bytes>,
        length: Option<HeaderValue>,
    ) -> (Response<ProxyBody>, Arc<Mutex<Vec<bool>>>, Upstream, Client) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let pipeline = rewrite_framing_pipeline(StatusCode::OK, eof, Arc::clone(&calls), length.clone());
        let mut flight = get_flight(pipeline);
        let (request, client) = client_request(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n").await;
        let upload = Upload::new(DownstreamBody::new(request.into_body(), None), &flight.ctx);
        let (upstream, connector, session) = answered(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n").await;
        let mut listener = listener_shared();
        listener.connector = connector;
        let answer = answer_of(head(&listener, &mut flight, session, &upload, None).await)
            .expect("a rewritten 304 must be accepted");
        assert!(!answer.bodyless, "the final 200 enters the body phase");
        let response = Box::pin(commit(&listener, flight, upload, *answer)).await.unwrap();
        assert_eq!(
            response.headers().get(http::header::CONTENT_LENGTH),
            length.as_ref(),
            "only a new filter-supplied length remains framing"
        );
        (response, calls, upstream, client)
    }

    /// Check wire bytes for each inherited-length and explicit-length permutation.
    async fn assert_changed_304_framing(eof: Option<Bytes>, length: Option<HeaderValue>) {
        let (response, calls, _upstream, _client) = changed_304_response(eof.clone(), length.clone()).await;
        let raw = dispatch_http11(response).await;
        assert!(raw.starts_with(b"HTTP/1.1 200"));
        let wire_body = http11_body(&raw);
        if length.is_some() {
            assert_eq!(wire_body, b"tail", "deliberately changed framing is honored");
        } else if eof.is_some() {
            assert_eq!(
                wire_body, b"4\r\ntail\r\n0\r\n\r\n",
                "EOF bytes use complete chunked framing"
            );
        } else {
            assert_eq!(wire_body, b"0\r\n\r\n", "an empty rewritten body ends cleanly");
        }
        assert_eq!(*calls.lock().unwrap(), [true], "the empty source runs EOF once");
    }

    /// An unchanged 304 retains representation length metadata and suppresses hooks.
    async fn assert_unchanged_304_metadata() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let pipeline = rewrite_pipeline(
            StatusCode::NOT_MODIFIED,
            Some(Bytes::from_static(b"tail")),
            Arc::clone(&calls),
        );
        let mut flight = get_flight(pipeline);
        let (request, _client) = client_request(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n").await;
        let upload = Upload::new(DownstreamBody::new(request.into_body(), None), &flight.ctx);
        let (_upstream, connector, session) =
            answered(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n").await;
        let mut listener = listener_shared();
        listener.connector = connector;
        let answer = answer_of(head(&listener, &mut flight, session, &upload, None).await).unwrap();
        let raw = dispatch_http11(Box::pin(commit(&listener, flight, upload, *answer)).await.unwrap()).await;
        assert!(raw.starts_with(b"HTTP/1.1 304"));
        assert!(String::from_utf8_lossy(&raw).contains("content-length: 10\r\n"));
        assert!(
            http11_body(&raw).is_empty(),
            "unchanged 304 keeps only representation metadata"
        );
        assert!(calls.lock().unwrap().is_empty(), "a final 304 suppresses body hooks");
    }

    #[tokio::test]
    async fn response_status_rewrite_keeps_http2_connection_usable() {
        let (peer, connector, server) = start_open_h2_stream_fixture(None).await;
        let session = opened_h2_session(&connector, &peer, Method::GET).await;
        let pipeline = rewrite_pipeline(StatusCode::NO_CONTENT, None, Arc::new(Mutex::new(Vec::new())));
        let mut flight = get_flight(pipeline);
        let (request, _client) = client_request(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n").await;
        let upload = Upload::new(DownstreamBody::new(request.into_body(), None), &flight.ctx);
        let mut listener = listener_shared();
        listener.connector = connector.clone();
        let answer = answer_of(head(&listener, &mut flight, session, &upload, None).await)
            .expect("HTTP/2 response rewrite must be accepted");
        let response = Box::pin(commit(&listener, flight, upload, *answer)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_reusable_h2_stream(&connector, &peer).await;
        server.abort();
    }

    #[tokio::test]
    async fn stalled_post_replaces_a_held_h2_prefix_with_a_client_error() {
        let prefix = Some(Bytes::from_static(b"partial"));
        let (peer, connector, server) = start_open_h2_stream_fixture(prefix.clone()).await;
        let session = opened_h2_session(&connector, &peer, Method::POST).await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&calls);
        let (mut flight, upload, _client) = stalled_post(Arc::new(move |body, end| {
            observed.lock().unwrap().push((body.clone(), end));
            Ok(FilterAction::Continue)
        }))
        .await;
        let mut listener = listener_shared();
        listener.connector = connector;
        let answer = answer_of(head(&listener, &mut flight, session, &upload, None).await).unwrap();

        let response = tokio::time::timeout(Duration::from_secs(3), commit(&listener, flight, upload, *answer))
            .await
            .expect("a stalled POST must end the hold without an upstream read timeout")
            .unwrap();
        server.abort();
        assert_eq!(*calls.lock().unwrap(), [(prefix, false)]);
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(!body.is_empty());
        assert!(!body.windows(7).any(|part| part == b"partial"));
    }

    /// A client sends only the first byte of a POST and keeps the socket open.
    async fn stalled_post(hook: BodyHook) -> (Flight, Upload, Client) {
        let mode = BodyMode::StreamBuffer { max_bytes: Some(16) };
        let mut flight = Flight::for_tests(scripted_pipeline(Script {
            response_body: Some((mode, hook)),
            ..Script::default()
        }));
        *flight.ctx = http11_ctx(Method::POST);
        flight.ctx.response_body_mode = mode;
        let (request, client) = client_request(b"POST / HTTP/1.1\r\nhost: a\r\ncontent-length: 2\r\n\r\nx").await;
        let body = DownstreamBody::new(request.into_body(), Some(Duration::from_millis(250)));
        let upload = Upload::new(body, &flight.ctx);
        (flight, upload, client)
    }

    /// Keep up to two HTTP/2 streams open after sending an optional response prefix.
    async fn start_open_h2_stream_fixture(
        prefix: Option<Bytes>,
    ) -> (PeerSpec, HyperConnector, tokio::task::JoinHandle<()>) {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = socket.accept().await.unwrap();
            let mut connection = h2::server::handshake(stream).await.unwrap();
            let mut pending = Vec::new();
            while let Some(Ok((request, mut respond))) = connection.accept().await {
                let response = Response::builder().status(200).body(()).unwrap();
                let mut body = respond.send_response(response, false).unwrap();
                if let Some(chunk) = prefix.clone() {
                    body.send_data(chunk, false).unwrap();
                }
                pending.push((request, body));
                assert!(
                    pending.len() <= 2,
                    "the fixture holds the two expected body streams open"
                );
            }
        });
        let mut peer = PeerSpec::new(address, false, "upstream.test");
        Arc::make_mut(&mut peer.connection).http_version = UpstreamHttpVersion::H2;
        let connector = HyperConnector::new(4);
        (peer, connector, server)
    }

    /// Open a first upstream stream whose response body has no end marker.
    async fn opened_h2_session(connector: &HyperConnector, peer: &PeerSpec, method: Method) -> HyperSession {
        let mut session = connector.connect(peer, Duration::from_secs(5)).await.unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(http::header::HOST, HeaderValue::from_static("upstream.test"));
        let finish = method == Method::GET;
        session
            .send_request_head(RequestHead {
                headers,
                method,
                target: "/".to_owned(),
            })
            .await
            .unwrap();
        if finish {
            session.finish_request().await.unwrap();
        }
        session.read_response_head().await.unwrap();
        session
    }

    /// A second stream succeeds on the same connection after the first is reset.
    async fn assert_reusable_h2_stream(connector: &HyperConnector, peer: &PeerSpec) {
        let mut next = connector.connect(peer, Duration::from_secs(5)).await.unwrap();
        assert!(
            next.reused(),
            "resetting one HTTP/2 stream must preserve the shared connection"
        );
        let mut headers = HeaderMap::new();
        headers.insert(http::header::HOST, HeaderValue::from_static("upstream.test"));
        next.send_request_head(RequestHead {
            headers,
            method: Method::GET,
            target: "/second".to_owned(),
        })
        .await
        .unwrap();
        next.finish_request().await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), next.read_response_head())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            next.response_head().unwrap().status,
            200,
            "another HTTP/2 stream must answer"
        );
    }

    #[tokio::test]
    async fn each_upstream_read_is_bounded() {
        let (_upstream, _connector, mut session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n").await;

        let first = read_chunk(&mut session, Some(Duration::from_millis(50))).await;
        let stalled = read_chunk(&mut session, Some(Duration::from_millis(50))).await;

        assert!(
            matches!(&first, Ok(Some(chunk)) if chunk == "hi"),
            "what arrived is read: {first:?}"
        );
        assert!(
            matches!(&stalled, Err(failure) if failure.kind == FailureKind::ReadTimeout),
            "a body that stops arriving trips the read timeout: {stalled:?}"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Run a bounded response up to its failing chunk while keeping the
    /// downstream body alive until the error path disposes of the prefix.
    async fn overfull_hold() -> (Relaying, ProxyBody, Ended) {
        let mode = BodyMode::StreamBuffer { max_bytes: Some(2) };
        let mut flight = get_flight(scripted_pipeline(Script {
            response_body: Some((mode, Arc::new(|_, _| Ok(FilterAction::Continue)))),
            ..Script::default()
        }));
        flight.ctx.response_body_mode = mode;
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let (_upstream, connector, session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n").await;
        let (relay, body) = Relay::new();
        let mut relaying = Relaying {
            connector,
            flight,
            read_timeout: Some(Duration::from_secs(3)),
            relay,
            session,
            start: Start::Fresh,
            upload,
        };
        let ended = Box::pin(relaying.hold()).await.unwrap_err();
        (relaying, body, ended)
    }

    /// The answer `outcome` carries, if it carries one.
    fn answer_of(outcome: Outcome) -> Option<Box<Answer>> {
        match outcome {
            Outcome::Answered(answer) => Some(answer),
            Outcome::Close | Outcome::Failed(_) | Outcome::Reply(_) | Outcome::Retry(_) => None,
        }
    }

    /// A context whose recorded request used `method`.
    fn ctx_for(method: Method) -> PingoraRequestCtx {
        let mut ctx = PingoraRequestCtx::default();
        ctx.request_snapshot = Some(praxis_filter::Request {
            method,
            uri: "/".parse().unwrap(),
            headers: HeaderMap::new(),
        });
        ctx
    }

    /// A `GET` running `pipeline` from an HTTP/1.1 client.
    fn get_flight(pipeline: FilterPipeline) -> Flight {
        let mut flight = Flight::for_tests(pipeline);
        *flight.ctx = http11_ctx(Method::GET);
        flight.ctx.request_is_idempotent = true;
        flight
    }

    /// Take the head an upstream answering `reply` sends a `GET` through the
    /// response phase, with the client side of the request's upload.
    async fn head_outcome(flight: &mut Flight, reply: &'static [u8]) -> (Outcome, Client) {
        let (upload, client) = streaming_upload(&flight.ctx).await;
        let (_upstream, _connector, session) = answered(reply).await;
        (head(&listener_shared(), flight, session, &upload, None).await, client)
    }

    /// [`ctx_for`] with an HTTP/1.1 client.
    fn http11_ctx(method: Method) -> PingoraRequestCtx {
        let mut ctx = ctx_for(method);
        ctx.client_http_version = Some(Version::HTTP_11);
        ctx
    }

    /// A script whose response body hook lets every chunk through.
    fn passing_body() -> Script {
        Script {
            response_body: Some((BodyMode::Stream, Arc::new(|_body, _end| Ok(FilterAction::Continue)))),
            ..Script::default()
        }
    }

    /// A policy that retries a `503` on idempotent requests.
    fn retrying_503() -> Arc<RetryPolicy> {
        Arc::new(RetryPolicy {
            retriable_status_codes: vec![HttpStatusCode::try_from(503).unwrap()],
            ..RetryPolicy::legacy_default()
        })
    }

    /// A head with `status` and no framing headers left.
    fn unframed_head(status: StatusCode) -> Head {
        Head {
            bodyless: false,
            read_timeout: None,
            response: praxis_filter::Response {
                headers: HeaderMap::new(),
                status,
            },
            source_bodyless: false,
            version: Version::HTTP_11,
        }
    }

    /// A response filter that rewrites status and optionally appends EOF bytes.
    struct RewriteStatus {
        /// Each body-hook EOS value observed.
        calls: Arc<Mutex<Vec<bool>>>,
        /// Bytes produced by its EOF hook.
        eof: Option<Bytes>,
        /// An explicit new body length supplied by the response filter.
        length: Option<HeaderValue>,
        /// Final response status.
        status: StatusCode,
    }

    #[async_trait::async_trait]
    impl HttpFilter for RewriteStatus {
        fn name(&self) -> &'static str {
            "rewrite_status_test"
        }

        async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }

        async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            if let Some(response) = ctx.response_header.as_deref_mut() {
                response.status = self.status;
                if let Some(length) = &self.length {
                    response.headers.insert(http::header::CONTENT_LENGTH, length.clone());
                }
            }
            Ok(FilterAction::Continue)
        }

        fn response_body_access(&self) -> BodyAccess {
            BodyAccess::ReadWrite(BodyRequirement::Optional)
        }

        async fn on_response_body(
            &self,
            _ctx: &mut HttpFilterContext<'_>,
            body: &mut Option<Bytes>,
            end_of_stream: bool,
        ) -> Result<FilterAction, FilterError> {
            self.calls.lock().unwrap().push(end_of_stream);
            if end_of_stream {
                *body = self.eof.clone();
            }
            Ok(FilterAction::Continue)
        }
    }

    /// Build a local status-rewriting filter without changing shared helpers.
    fn rewrite_pipeline(status: StatusCode, eof: Option<Bytes>, calls: Arc<Mutex<Vec<bool>>>) -> FilterPipeline {
        rewrite_framing_pipeline(status, eof, calls, None)
    }

    /// Build a status rewrite with optional explicit replacement body framing.
    fn rewrite_framing_pipeline(
        status: StatusCode,
        eof: Option<Bytes>,
        calls: Arc<Mutex<Vec<bool>>>,
        length: Option<HeaderValue>,
    ) -> FilterPipeline {
        let mut registry = FilterRegistry::with_builtins();
        registry
            .register(
                "rewrite_status_test",
                FilterFactory::Http(Arc::new(move |_config| {
                    Ok(Box::new(RewriteStatus {
                        calls: Arc::clone(&calls),
                        eof: eof.clone(),
                        length: length.clone(),
                        status,
                    }))
                })),
            )
            .unwrap();
        let mut entries: Vec<FilterEntry> = serde_yaml::from_str("- filter: rewrite_status_test").unwrap();
        FilterPipeline::build(&mut entries, &registry).unwrap()
    }

    /// Find the body after the complete HTTP/1 response head.
    fn http11_body(raw: &[u8]) -> &[u8] {
        let offset = raw.windows(4).position(|window| window == b"\r\n\r\n").unwrap();
        raw.get(offset.saturating_add(4)..).unwrap()
    }

    /// Serialize one proxy response through Hyper's actual HTTP/1 dispatcher.
    async fn dispatch_http11(response: Response<ProxyBody>) -> Vec<u8> {
        let (mut client, server) = tokio::io::duplex(16_384);
        let response = Arc::new(Mutex::new(Some(response)));
        let service = service_fn(move |_request| {
            let response = Arc::clone(&response);
            async move { Ok::<_, Infallible>(response.lock().unwrap().take().unwrap()) }
        });
        let serving = tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(server), service));
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut raw))
            .await
            .unwrap()
            .unwrap();
        serving.await.unwrap().unwrap();
        raw
    }
}
