// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Upstream attempts: choosing the peer, dialing it, the exchange, retries.
//!
//! Each attempt runs what the Pingora handler's `upstream_peer`,
//! `connected_to_upstream` and `upstream_request_filter` hooks do, and a
//! failed one goes through the same decisions as its `fail_to_connect` and
//! `error_while_proxy` hooks: the retry policy for connect and exchange
//! failures, and no retry once the replay copy of the body is truncated.

use std::{sync::Arc, time::Instant};

use http::{Response, Version};
use praxis_core::{
    connectivity::ConnectionOptions,
    egress::{
        Connector as _, EgressError, PeerSpec, Session as _,
        hyper::{HyperConnector, HyperSession},
    },
};
use tracing::{Instrument as _, debug};

use super::{
    body::ProxyBody,
    downstream::DownstreamBody,
    exchange::Timeouts,
    failure::{Failure, FailureKind, FailureSource},
    forward,
    listener::ListenerShared,
    reply::{self, LocalReply},
    response::{self, Answer},
    service::{Flight, ResponseAbort},
    upload::{Upload, UploadEnd},
};
use crate::http::pingora::{
    context::PingoraRequestCtx,
    handler::{
        connected_to_upstream::{close_attempt, open_attempt_at},
        health_util::ErrorOrigin,
        retry_util::{
            check_time_left, connect_failure_retry, grpc_deadline, race_deadline, request_deadline, wait_for_retry,
        },
        upstream_peer::prepare_attempt,
        upstream_request::reseed_retry_body,
    },
    metrics,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Most attempts one request makes, as Pingora's default `max_retries`
/// bounds its retry loop; the retry policy usually stops well before.
const MAX_ATTEMPTS: u32 = 16; // attempts

// -----------------------------------------------------------------------------
// Proxying
// -----------------------------------------------------------------------------

/// Forward the request upstream, retrying as the policy allows, and answer
/// the client with the upstream's response or the proxy's error.
///
/// # Errors
///
/// Returns [`ResponseAbort`] when the client failed and nothing is written.
pub(super) async fn proxy(
    listener: &ListenerShared,
    mut flight: Flight,
    body: DownstreamBody,
) -> Result<Response<ProxyBody>, ResponseAbort> {
    let mut upload = Upload::new(body, &flight.ctx);
    let mut attempts = 0_u32;
    loop {
        attempts = attempts.saturating_add(1);
        match Box::pin(attempt(listener, &mut flight, &mut upload)).await {
            Outcome::Answered(answer) => return Ok(Box::pin(response::commit(listener, flight, upload, *answer)).await),
            Outcome::Retry(_) if attempts < MAX_ATTEMPTS => {},
            Outcome::Retry(failure) | Outcome::Failed(failure) => return fail(flight, &failure).await,
            Outcome::Reply(reply) => return Ok(flight.reply(reply).await),
            Outcome::Close => {
                flight.complete().await;
                return Err(ResponseAbort);
            },
        }
    }
}

/// How one attempt ended.
pub(super) enum Outcome {
    /// The upstream's response head passed the response phase.
    Answered(Box<Answer>),

    /// The request failed; answer with the proxy error, if any.
    Failed(Failure),

    /// Answer locally (a body or response filter rejected the request).
    Reply(LocalReply),

    /// Drop the connection without writing a response.
    Close,

    /// Try again; the failure stands if no attempt is left.
    Retry(Failure),
}

/// Answer the client with the proxy error for `failure`, or abort when the
/// client is the one that failed.
async fn fail(mut flight: Flight, failure: &Failure) -> Result<Response<ProxyBody>, ResponseAbort> {
    if let Some(error_type) = failure.error_type() {
        flight.ctx.stamp_error_type(error_type);
    }
    flight.error = Some(failure.origin());
    if let Some(reply) = reply::failure(failure, &flight.ctx, flight.version) {
        return Ok(flight.reply(reply).await);
    }
    flight.complete().await;
    Err(ResponseAbort)
}

// -----------------------------------------------------------------------------
// Attempts
// -----------------------------------------------------------------------------

/// One attempt: choose and dial the peer, send the request, read the head.
async fn attempt(listener: &ListenerShared, flight: &mut Flight, upload: &mut Upload) -> Outcome {
    let peer = match Box::pin(select_peer(listener, flight)).await {
        Ok(peer) => peer,
        Err(failure) => return Outcome::Failed(failure),
    };
    let mut session = match Box::pin(connect(listener, flight, upload, &peer)).await {
        Ok(session) => session,
        Err(outcome) => return outcome,
    };
    // Reads are paced here from now on, so a read timeout is told apart
    // from every other exchange failure.
    session.clear_read_timeout();
    let timeouts = exchange_timeouts(&peer);
    let deadline = grpc_deadline(&flight.ctx);
    let result = Box::pin(exchange_by_deadline(flight, &mut session, upload, timeouts)).await;
    if let Some(failure) = expired_upload_timer(upload, deadline, timeouts.read, result.as_ref()) {
        release(&listener.connector, session, false);
        record_attempt_failure(&failure, &mut flight.ctx);
        return Outcome::Failed(failure);
    }
    let outcome = if matches!(result, Some(Ok(()))) {
        let head = response::head(listener, flight, session, upload, timeouts.read);
        race_deadline(deadline, Box::pin(head)).await
    } else {
        release(&listener.connector, session, false);
        result
            .and_then(Result::err)
            .map(|end| exchange_failed(flight, upload, end))
    };
    finish_exchange(flight, outcome, deadline)
}

/// Use the configured transport limits independently of the RPC deadline.
fn exchange_timeouts(peer: &PeerSpec) -> Timeouts {
    Timeouts {
        read: peer.connection.read_timeout,
        write: peer.connection.write_timeout,
    }
}

/// Keep a transport timeout that preceded the deadline even on a late poll.
fn finish_exchange(flight: &mut Flight, outcome: Option<Outcome>, deadline: Option<Instant>) -> Outcome {
    let earlier = |at: Instant| deadline.is_some_and(|end| at < end);
    let timed_out = matches!(&outcome, Some(Outcome::Failed(err)) if err.read_due.is_some_and(earlier));
    outcome
        .filter(|_| timed_out || deadline.is_none_or(|end| Instant::now() < end))
        .unwrap_or_else(|| Outcome::Failed(local_expiry(&mut flight.ctx)))
}

/// Recover the earliest transport timer if the RPC interrupted the answer grace.
fn expired_upload_timer(
    upload: &mut Upload,
    deadline: Option<Instant>,
    read_timeout: Option<std::time::Duration>,
    result: Option<&Result<(), UploadEnd>>,
) -> Option<Failure> {
    let end = deadline?;
    let write = upload.take_write_before(end);
    if Instant::now() < end || matches!(result, Some(Err(UploadEnd::Upstream(err))) if err.read_due.is_some()) {
        return None;
    }
    upload
        .stalled_read(read_timeout)
        .filter(|err| err.read_due.is_some_and(|due| due < end))
        .or(write)
}

/// Choose this attempt's upstream and resolve it into a peer to dial.
async fn select_peer(listener: &ListenerShared, flight: &mut Flight) -> Result<PeerSpec, Failure> {
    let span = flight.ctx.request_span.clone();
    let wait = wait_for_retry(&mut flight.ctx, local_expiry);
    wait.instrument(span.clone()).await?;
    let deadline = request_deadline(&flight.ctx);
    let target = span
        .in_scope(|| prepare_attempt(&mut flight.ctx))
        .map_err(Failure::internal)?;
    let resolved = race_deadline(
        deadline,
        Box::pin(PeerSpec::from_upstream(target.upstream, target.allow_private)),
    )
    .await
    .ok_or_else(|| local_expiry(&mut flight.ctx))?;
    check_time_left(&mut flight.ctx, local_expiry)?;
    let mut peer = resolved.map_err(|err| {
        flight.ctx.spend_pending_retry();
        Failure::peer(&err)
    })?;
    apply_overload_connection(&mut peer.connection, &listener.overload);
    peer.trust_anchors.clone_from(&listener.trust_anchors);
    open_attempt_at(&peer.address.ip().to_string(), peer.address.port(), &mut flight.ctx);
    Ok(peer)
}

/// Record the local timer firing separately from a transport timeout.
pub(super) fn local_expiry(ctx: &mut PingoraRequestCtx) -> Failure {
    ctx.record_local_expiry();
    Failure::new(FailureKind::ReadTimeout, "request deadline expired")
}

/// Only an earlier transport timer survives a late poll of connection setup.
fn setup_timely(result: &Result<HyperSession, EgressError>, end: Instant) -> bool {
    Instant::now() < end || matches!(result, Err(EgressError::SetupTimeout(at, _)) if *at < end)
}

/// A fresh dial spends the retry on first poll, even if setup later times out.
/// A pooled connection spends it only when the request is dispatched.
async fn acquire(
    connector: &HyperConnector,
    ctx: &mut PingoraRequestCtx,
    peer: &PeerSpec,
) -> Result<HyperSession, EgressError> {
    let reservation = ctx.pending_backoff.take();
    let failure = ctx.retry_failure_endpoint.take();
    let session = connector.connect(peer, peer.connection.connect_budget()).await?;
    if session.reused() {
        ctx.pending_backoff = reservation;
        ctx.retry_failure_endpoint = failure;
    }
    Ok(session)
}

/// Dial `peer` through the shared connector.
async fn connect(
    listener: &ListenerShared,
    flight: &mut Flight,
    upload: &Upload,
    peer: &PeerSpec,
) -> Result<HyperSession, Outcome> {
    let end = request_deadline(&flight.ctx);
    let dial = Box::pin(acquire(&listener.connector, &mut flight.ctx, peer));
    let result = race_deadline(end, dial).await;
    let Some(result) = result.filter(|result| end.is_none_or(|at| setup_timely(result, at))) else {
        return Err(Outcome::Failed(local_expiry(&mut flight.ctx)));
    };
    match result {
        Ok(mut session) => {
            if listener.overload.is_enabled() {
                session.set_idle_overload(Arc::clone(&listener.overload));
            }
            connected(&mut flight.ctx, &session);
            Ok(session)
        },
        Err(err) => {
            let failure = Failure::connect(&err);
            record_attempt_failure(&failure, &mut flight.ctx);
            // A truncated replay copy means a retry would resend part of the body.
            if upload.is_truncated() {
                return Err(Outcome::Failed(failure));
            }
            if connect_failure_retry(&mut flight.ctx, failure.retry_outcome()) {
                Err(Outcome::Retry(failure))
            } else {
                Err(Outcome::Failed(failure))
            }
        },
    }
}

/// Record a successful connect: descriptor accounting, connect duration on
/// a fresh connection, a retry that succeeded, and the attempt spans.
fn connected(ctx: &mut PingoraRequestCtx, session: &HyperSession) {
    let reused = session.reused();
    if let Some(fd_admission) = ctx.fd_admission.as_mut() {
        fd_admission.connected(!reused);
    }
    let cluster = ctx.metrics_cluster_shared.clone().unwrap_or_else(metrics::cluster_none);
    if !reused && let Some(start) = ctx.upstream_connect_start.take() {
        metrics::record_upstream_connect_duration(cluster.clone(), start.elapsed().as_secs_f64());
    }
    if ctx.retries > 0 {
        metrics::record_upstream_retry(cluster, metrics::RETRY_RESULT_SUCCESS);
    }
    if ctx.upstream_client_span.is_disabled() {
        return;
    }
    ctx.upstream_client_span.record("upstream.connection.reused", reused);
    ctx.upstream_exchange_span.record("upstream.connection.reused", reused);
    if let Some(version) = session.tls_protocol_version().and_then(|version| version.as_str()) {
        ctx.upstream_exchange_span.record("upstream.tls.version", version);
    }
}

/// A pooled connection stages the head before dispatch. Settle the reservation
/// even when expiry cancels the exchange between those two steps.
async fn exchange_by_deadline(
    flight: &mut Flight,
    session: &mut HyperSession,
    upload: &mut Upload,
    timeouts: Timeouts,
) -> Option<Result<(), UploadEnd>> {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dispatched = flight.ctx.pending_backoff.map(|_| {
        let sent = Arc::new(AtomicBool::new(false));
        session.track_request_dispatch(Arc::clone(&sent));
        sent
    });
    let deadline = grpc_deadline(&flight.ctx);
    let result = race_deadline(deadline, Box::pin(exchange(flight, session, upload, timeouts))).await;
    if let Some(sent) = dispatched {
        if sent.load(Ordering::Acquire) {
            flight.ctx.spend_pending_retry();
        } else {
            flight.ctx.refund_pending_retry();
        }
    }
    result
}

/// Hyper waits for readiness before staging the head. Recheck the budget
/// after that wait, while the request can still be refused without dispatch.
async fn stage_request_head(ctx: &mut PingoraRequestCtx, session: &mut HyperSession) -> Result<(), UploadEnd> {
    let h2 = session.negotiated_version() == Version::HTTP_2;
    check_time_left(ctx, local_expiry).map_err(UploadEnd::Upstream)?;
    let head = forward::request_head(ctx, h2).map_err(UploadEnd::Upstream)?;
    session.send_request_head(head).await.map_err(UploadEnd::upstream)?;
    #[cfg(test)]
    tests::expire_after_staging(ctx);
    check_time_left(ctx, local_expiry).map_err(UploadEnd::Upstream)
}

/// Send the request head and body, and read the final response head.
async fn exchange(
    flight: &mut Flight,
    session: &mut HyperSession,
    upload: &mut Upload,
    timeouts: Timeouts,
) -> Result<(), UploadEnd> {
    // A filter's body-done mark applies to one attempt; a retry runs the
    // body again.
    flight
        .pipeline
        .clear_request_body_done(&mut flight.ctx.cached_body_done_indices);
    reseed_retry_body(&mut flight.ctx);
    stage_request_head(&mut flight.ctx, session).await?;
    if let Some(upstream) = flight.ctx.upstream_for_retry.as_ref() {
        flight
            .ctx
            .extensions
            .insert(praxis_filter::UpstreamForwardedEndpoint(Arc::clone(&upstream.address)));
    }
    Box::pin(super::exchange::send_until_head(upload, flight, session, timeouts)).await?;
    #[cfg(test)]
    tests::expire_at_head(&mut flight.ctx);
    let status = session.response_head().map_err(UploadEnd::upstream)?.status;
    if status >= 200 && grpc_deadline(&flight.ctx).is_some_and(|end| Instant::now() < end) {
        flight.ctx.upstream_response_status = Some(status);
        flight.ctx.response_endpoint_index = flight.ctx.selected_endpoint_index;
        if (500..600).contains(&status) {
            response::retain_server_error(&mut flight.ctx, session, timeouts.read).map_err(UploadEnd::Upstream)?;
        }
    }
    Ok(())
}

/// Decide what follows an exchange that ended before a usable head.
fn exchange_failed(flight: &mut Flight, upload: &Upload, end: UploadEnd) -> Outcome {
    match end {
        UploadEnd::Client(failure) => Outcome::Failed(failure),
        UploadEnd::Upstream(failure) => after_failure(flight, upload, failure),
        UploadEnd::Halted(halt) => {
            debug!(status = ?halt.status, reason = %halt.reason, "request body phase stopped the request");
            flight.error = Some(ErrorOrigin::Other);
            match halt.rejection {
                Some(refusal) => {
                    if reply::drops_connection(&flight.ctx) {
                        Outcome::Close
                    } else {
                        Outcome::Reply(reply::rejection(refusal, &flight.ctx, flight.version))
                    }
                },
                None => Outcome::Failed(Failure::internal(halt.reason)),
            }
        },
    }
}

/// Apply the retry policy to an exchange failure, refusing a truncated
/// replay copy even when the policy would otherwise allow a retry.
pub(super) fn after_failure(flight: &mut Flight, upload: &Upload, failure: Failure) -> Outcome {
    record_attempt_failure(&failure, &mut flight.ctx);
    if upload.is_truncated() {
        return Outcome::Failed(failure);
    }
    if connect_failure_retry(&mut flight.ctx, failure.retry_outcome()) {
        Outcome::Retry(failure)
    } else {
        Outcome::Failed(failure)
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Give `session` back in the background: with `keepalive` the connection
/// may return to the pool, without it the connection is shut down. Nothing
/// the client sees waits for it.
pub(super) fn release(connector: &HyperConnector, session: HyperSession, keepalive: bool) {
    let connector = connector.clone();
    drop(tokio::spawn(async move { connector.release(session, keepalive).await }));
}

/// Record a failed attempt on its spans with a bounded error type, then
/// close them.
pub(super) fn record_attempt_failure(failure: &Failure, ctx: &mut PingoraRequestCtx) {
    if ctx.upstream_client_span.is_disabled() {
        return;
    }
    if failure.source() != FailureSource::Downstream {
        let error_type = failure.span_error_type();
        for span in [&ctx.upstream_exchange_span, &ctx.upstream_client_span] {
            span.record("otel.status_code", "ERROR");
            span.record("error.type", error_type.as_str());
        }
    }
    close_attempt(ctx);
}

/// Materialize Hyper's effective budget before scaling, including its default.
fn apply_overload_connection(options: &mut Arc<ConnectionOptions>, signal: &praxis_core::overload::Signal) {
    let idle_baseline = options.idle_timeout;
    if signal.is_enabled() {
        let budget = options.connect_budget();
        Arc::make_mut(options).total_connection_timeout = Some(budget);
    }
    crate::overload::scale_connection(options, signal);
    // Hyper starts idle retention when the last exchange ends, not at checkout.
    if signal.is_enabled() {
        Arc::make_mut(options).idle_timeout = idle_baseline;
    }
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

    use std::time::Duration;

    use http::StatusCode;
    use praxis_core::{
        config::{RetriableCondition, RetryPolicy},
        connectivity::Upstream as UpstreamTarget,
    };
    use praxis_filter::{FilterEntry, FilterPipeline, FilterRegistry, Rejection};
    use tokio::net::TcpListener;

    use super::*;
    use crate::http::{
        hyper::{
            listener::ConnectionFacts,
            request::{RequestPhase, run as run_request_phase},
            test_utils::{
                Client, Upstream, client_request, empty_pipeline, listener_shared, streaming_upload, truncated_upload,
            },
        },
        pingora::handler::request_body_filter::RequestBodyHalt,
    };

    #[test]
    fn overload_scales_the_effective_default_connect_budget() {
        let signal = praxis_core::overload::Signal::default();
        let mut options = Arc::new(ConnectionOptions::default());
        apply_overload_connection(&mut options, &signal);
        assert!(options.total_connection_timeout.is_none());
        for (pressure, millis) in [(0.0, 10_000), (0.5, 5500), (1.0, 1000)] {
            signal.update(praxis_core::overload::EngagedActions::default(), pressure);
            let mut options = Arc::new(ConnectionOptions::default());
            apply_overload_connection(&mut options, &signal);
            assert_eq!(options.connect_budget(), Duration::from_millis(millis));
            assert!(options.read_timeout.is_none());
            assert!(options.write_timeout.is_none());
        }
    }

    #[test]
    fn overload_preserves_explicit_connect_budget_precedence() {
        let signal = praxis_core::overload::Signal::default();
        signal.update(praxis_core::overload::EngagedActions::default(), 0.5);
        for (connect, total, millis) in [(30, None, 16_500), (1, Some(3), 1650)] {
            let mut options = Arc::new(ConnectionOptions {
                connection_timeout: Some(Duration::from_secs(connect)),
                total_connection_timeout: total.map(Duration::from_secs),
                ..Default::default()
            });
            apply_overload_connection(&mut options, &signal);
            assert_eq!(options.connect_budget(), Duration::from_millis(millis));
        }
    }

    #[tokio::test]
    async fn truncated_replay_copy_is_never_retried() {
        let mut flight = Flight::for_tests(empty_pipeline());
        let mut policy = retrying_resets();
        Arc::make_mut(&mut policy).allow_non_idempotent = Some(true);
        flight.ctx.retry_policy = Some(policy);
        let (upload, _client) = truncated_upload(&mut flight).await;

        let outcome = after_failure(&mut flight, &upload, closed());

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::ConnectionClosed),
            "a body that cannot be replayed is never sent twice"
        );
    }

    #[tokio::test]
    async fn opted_in_post_retries_consume_the_policy_limit() {
        let mut flight = Flight::for_tests(empty_pipeline());
        let mut policy = retrying_resets();
        Arc::make_mut(&mut policy).allow_non_idempotent = Some(true);
        Arc::make_mut(&mut policy).max_retries = Some(1);
        flight.ctx.retry_policy = Some(policy);
        let (upload, _client) = streaming_upload(&flight.ctx).await;

        let first = after_failure(&mut flight, &upload, closed());
        let exhausted = after_failure(&mut flight, &upload, closed());

        assert!(matches!(first, Outcome::Retry(_)), "an opted-in POST can retry");
        assert!(matches!(exhausted, Outcome::Failed(_)), "the retry limit is enforced");
        assert_eq!(flight.ctx.retries, 1, "every permitted retry is counted");
    }

    #[tokio::test]
    async fn closed_connection_follows_the_retry_policy() {
        let mut flight = Flight::for_tests(empty_pipeline());
        flight.ctx.request_is_idempotent = true;
        let (upload, _client) = streaming_upload(&flight.ctx).await;

        let outcome = after_failure(&mut flight, &upload, closed());

        assert!(
            matches!(outcome, Outcome::Failed(_)),
            "the default policy retries connect failures only, not a reset"
        );
    }

    #[tokio::test]
    async fn reset_is_retried_when_the_policy_says_so() {
        let mut flight = Flight::for_tests(empty_pipeline());
        flight.ctx.request_is_idempotent = true;
        flight.ctx.retry_policy = Some(retrying_resets());
        let (upload, _client) = streaming_upload(&flight.ctx).await;

        let outcome = after_failure(&mut flight, &upload, closed());

        assert!(matches!(outcome, Outcome::Retry(_)), "the policy retries a reset");
        assert_eq!(flight.ctx.retries, 1, "and counts the retry");
    }

    #[tokio::test]
    async fn non_idempotent_request_is_not_retried_without_opt_in() {
        let mut flight = Flight::for_tests(empty_pipeline());
        flight.ctx.retry_policy = Some(retrying_resets());
        let (upload, _client) = streaming_upload(&flight.ctx).await;

        let outcome = after_failure(&mut flight, &upload, closed());

        assert!(
            matches!(outcome, Outcome::Failed(_)),
            "a POST is not retried by a policy that did not opt in"
        );
    }

    #[tokio::test]
    async fn unparsable_answer_is_not_replayed() {
        let mut flight = Flight::for_tests(empty_pipeline());
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let invalid = Failure::new(FailureKind::InvalidResponse, "invalid HTTP status-code parsed");

        let outcome = after_failure(&mut flight, &upload, invalid);

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::InvalidResponse),
            "a live upstream answered, so replaying would repeat the request"
        );
    }

    #[tokio::test]
    async fn client_failure_during_the_exchange_is_not_retried() {
        let mut flight = Flight::for_tests(empty_pipeline());
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let failure = Failure::downstream(FailureKind::DownstreamClosed, "client hung up");

        let outcome = exchange_failed(&mut flight, &upload, UploadEnd::Client(failure));

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::DownstreamClosed),
            "a client that went away ends the request as is"
        );
    }

    #[tokio::test]
    async fn body_filter_rejection_is_answered_locally() {
        let mut flight = Flight::for_tests(empty_pipeline());
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let halt = RequestBodyHalt {
            reason: "too large".to_owned(),
            rejection: Some(Rejection::status(413)),
            status: Some(413),
        };

        let outcome = exchange_failed(&mut flight, &upload, UploadEnd::Halted(halt));

        assert!(
            matches!(&outcome, Outcome::Reply(reply) if reply.status == StatusCode::PAYLOAD_TOO_LARGE),
            "the body filter's rejection is the answer"
        );
        assert_eq!(flight.error, Some(ErrorOrigin::Other), "the proxy ended the request");
    }

    #[tokio::test]
    async fn body_halt_without_a_rejection_is_an_internal_failure() {
        let mut flight = Flight::for_tests(empty_pipeline());
        let (upload, _client) = streaming_upload(&flight.ctx).await;
        let halt = RequestBodyHalt {
            reason: "body filter broke".to_owned(),
            rejection: None,
            status: None,
        };

        let outcome = exchange_failed(&mut flight, &upload, UploadEnd::Halted(halt));

        assert!(
            matches!(&outcome, Outcome::Failed(failure) if failure.kind == FailureKind::Internal && failure.detail == "body filter broke"),
            "a halt with nothing to answer is the proxy's fault"
        );
    }

    #[tokio::test]
    async fn departed_client_gets_no_response() {
        let flight = Flight::for_tests(empty_pipeline());
        let failure = Failure::downstream(FailureKind::DownstreamClosed, "client hung up");

        let answered = fail(flight, &failure).await;

        assert!(answered.is_err(), "nothing is written to a client that is gone");
    }

    #[tokio::test]
    async fn upstream_failure_is_answered_with_its_proxy_error() {
        let flight = Flight::for_tests(empty_pipeline());

        let response = fail(flight, &closed()).await.unwrap();

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "a closed upstream is a 502");
        assert_eq!(
            response.headers().get(http::header::CONNECTION).unwrap(),
            "close",
            "an HTTP/1 client's connection closes after a proxy error"
        );
    }

    #[tokio::test]
    async fn refused_connection_is_retried_by_the_default_policy() {
        let mut flight = Flight::for_tests(empty_pipeline());
        flight.ctx.request_is_idempotent = true;
        let (upload, _client) = streaming_upload(&flight.ctx).await;

        let connected = connect(&listener_shared(), &mut flight, &upload, &refusing_peer().await).await;

        assert!(
            matches!(&connected, Err(Outcome::Retry(failure)) if failure.kind == FailureKind::ConnectRefused),
            "a refused connect is a connect failure the default policy retries"
        );
    }

    #[tokio::test]
    async fn refused_connection_with_a_truncated_body_is_not_retried() {
        let mut flight = Flight::for_tests(empty_pipeline());
        flight.ctx.request_is_idempotent = true;
        let (upload, _client) = truncated_upload(&mut flight).await;

        let connected = connect(&listener_shared(), &mut flight, &upload, &refusing_peer().await).await;

        assert!(
            matches!(&connected, Err(Outcome::Failed(failure)) if failure.kind == FailureKind::ConnectRefused),
            "a retry would resend part of the body, so the connect failure stands"
        );
    }

    /// Advance the request deadline to the moment the upstream head arrives.
    #[derive(Clone, Copy)]
    struct ExpireAtHead;

    /// Simulate a delayed wake without relying on the network or a short sleep.
    pub(super) fn expire_at_head(ctx: &mut PingoraRequestCtx) {
        if ctx.extensions.remove::<ExpireAtHead>().is_some() {
            let deadline = praxis_core::grpc::GrpcDeadline::new(Instant::now(), false, true);
            ctx.extensions.insert(deadline);
        }
    }

    /// Start a second attempt with a final status already recorded on the first endpoint.
    async fn retrying_a_failure(late: bool) -> (Flight, Upload, Client) {
        let breaker = "- filter: circuit_breaker\n  clusters:\n    - name: backend\n      consecutive_failures: 1\n      recovery_window_secs: 30\n";
        let (mut flight, upload, client) = routed_with_filters(breaker).await;
        flight.ctx.upstream_for_retry = flight.ctx.upstream.take();
        flight.ctx.upstream_contacted = true;
        flight.ctx.selected_endpoint_index = Some(1);
        flight.ctx.response_endpoint_index = Some(0);
        flight.ctx.upstream_response_status = Some(502);
        if late {
            flight.ctx.extensions.insert(ExpireAtHead);
        }
        let end = Instant::now().checked_add(Duration::from_secs(60)).unwrap();
        let deadline = praxis_core::grpc::GrpcDeadline::new(end, false, true);
        flight.ctx.extensions.insert(deadline);
        (flight, upload, client)
    }

    /// Run cleanup and make another request to the same cluster to check the actual breaker.
    async fn assert_breaker_after_expiry(flight: &mut Flight, open: bool) {
        let mut next = Box::new(PingoraRequestCtx::default());
        next.request_snapshot.clone_from(&flight.ctx.request_snapshot);
        flight
            .ctx
            .extensions
            .insert(praxis_core::grpc::GrpcDeadline::new(Instant::now(), false, true));
        let failure = local_expiry(&mut flight.ctx);
        flight.error = Some(failure.origin());
        flight.complete().await;
        let mut ctx = next.filter_context_for(&flight.pipeline, None).unwrap();
        let action = flight.pipeline.execute_http_request(&mut ctx).await.unwrap();
        if open {
            assert!(
                matches!(action, praxis_filter::FilterAction::Reject(rejection)
                if rejection.status == 503 && rejection.headers.iter().any(|(key, value)| key == "X-Circuit-State" && value == "open")),
                "the accepted 503 must open the circuit"
            );
        } else {
            assert!(matches!(action, praxis_filter::FilterAction::Continue));
        }
    }

    #[tokio::test]
    async fn ordinary_local_expiry_does_not_trip_the_breaker() {
        let (mut flight, _upload, _client) = retrying_a_failure(false).await;
        flight.ctx.upstream_response_status = None;
        flight.ctx.response_endpoint_index = None;
        assert_breaker_after_expiry(&mut flight, false).await;
    }

    #[tokio::test]
    async fn a_retried_status_does_not_trip_the_breaker_after_retry_expiry() {
        let (mut flight, mut upload, _client) = retrying_a_failure(false).await;
        let listener = listener_shared();
        let upstream = Upstream::answering(b"HTTP/1.1 503 Unavailable\r\ncontent-length: 0\r\n\r\n").await;
        let peer = upstream.peer();
        let mut session = listener.connector.connect(&peer, Duration::from_secs(5)).await.unwrap();
        flight.ctx.retry_policy = Some(Arc::new(RetryPolicy {
            retriable_status_codes: vec![503.try_into().unwrap()],
            ..RetryPolicy::legacy_default()
        }));
        let timeouts = Timeouts {
            read: None,
            write: None,
        };
        assert!(exchange(&mut flight, &mut session, &mut upload, timeouts).await.is_ok());
        let result = response::head(&listener, &mut flight, session, &upload, None).await;
        assert!(matches!(result, Outcome::Retry(_)));
        assert_breaker_after_expiry(&mut flight, false).await;
    }

    #[tokio::test]
    async fn skipped_server_error_obeys_breaker_conditions_on_the_sanitized_head() {
        for (condition, open) in [
            ("status: [502]", false),
            ("status: [503]", true),
            ("headers_present: [x-reason]", true),
            ("headers_present: [x-hop]", false),
        ] {
            let breaker = format!(
                "- filter: circuit_breaker\n  response_conditions:\n    - when:\n        {condition}\n  clusters:\n    - name: backend\n      consecutive_failures: 1\n      recovery_window_secs: 30\n"
            );
            let (mut flight, mut upload, _client) = routed_with_filters(&breaker).await;
            let listener = listener_shared();
            let upstream = Upstream::answering(
                b"HTTP/1.1 503 Unavailable\r\nConnection: x-hop\r\nx-hop: secret\r\nx-reason: busy\r\ncontent-length: 0\r\n\r\n",
            ).await;
            let peer = upstream.peer();
            let mut session = listener.connector.connect(&peer, Duration::from_secs(5)).await.unwrap();
            let end = Instant::now().checked_add(Duration::from_secs(60)).unwrap();
            flight
                .ctx
                .extensions
                .insert(praxis_core::grpc::GrpcDeadline::new(end, false, true));
            let timeouts = Timeouts {
                read: None,
                write: None,
            };
            assert!(exchange(&mut flight, &mut session, &mut upload, timeouts).await.is_ok());
            assert_breaker_after_expiry(&mut flight, open).await;
        }
    }

    #[tokio::test]
    async fn accepted_final_status_tracks_the_endpoint_before_the_response_gate() {
        let unavailable = b"HTTP/1.1 503 Unavailable\r\ncontent-length: 0\r\n\r\n".as_slice();
        let switching = b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n".as_slice();
        let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n".as_slice();
        for (wire, late, status) in [
            (ok, false, 200),
            (unavailable, false, 503),
            (unavailable, true, 502),
            (switching, false, 502),
        ] {
            let (mut flight, mut upload, _client) = retrying_a_failure(late).await;
            let listener = listener_shared();
            let upstream = Upstream::answering(wire).await;
            let peer = upstream.peer();
            let mut session = listener.connector.connect(&peer, Duration::from_secs(5)).await.unwrap();
            let timeouts = Timeouts {
                read: None,
                write: None,
            };
            assert!(exchange(&mut flight, &mut session, &mut upload, timeouts).await.is_ok());
            let head = response::head(&listener, &mut flight, session, &upload, None);
            assert!(race_deadline(Some(Instant::now()), Box::pin(head)).await.is_none());
            assert!(!flight.ctx.response_phase_done);
            assert!(flight.ctx.extensions.get::<ExpireAtHead>().is_none());
            assert_eq!(flight.ctx.upstream_response_status, Some(status));
            assert_eq!(flight.ctx.response_endpoint_index, Some(usize::from(status != 502)));
            assert_breaker_after_expiry(&mut flight, status == 503).await;
        }
    }

    #[tokio::test]
    async fn interrupted_answer_grace_keeps_the_earliest_stall_timer() {
        use super::super::test_utils::{queue_unread_body, session_to};

        let upstream = Upstream::stalled().await;
        let (_connector, mut session) = session_to(&upstream, http::Method::POST).await;
        let mut flight = Flight::for_tests(empty_pipeline());
        let (mut upload, _client) = streaming_upload(&flight.ctx).await;
        let write = Some(Duration::from_millis(5));
        assert!(upload.begin(&mut flight.ctx, false, write).is_ok());
        queue_unread_body(&mut upload, &mut flight).await;
        let result = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Err(end) = upload.flush(&mut session, Duration::from_millis(20)).await {
                    break end;
                }
            }
        })
        .await
        .unwrap();
        assert!(matches!(result, UploadEnd::Upstream(failure) if failure.kind == FailureKind::WriteTimeout));
        let end = Instant::now();
        let timer = expired_upload_timer(&mut upload, Some(end), Some(Duration::from_millis(1)), None).unwrap();
        assert_eq!(timer.kind, FailureKind::ReadTimeout);
        assert!(timer.read_due.is_some_and(|due| due < end));
    }

    #[tokio::test]
    async fn stalled_head_preserves_only_a_strictly_earlier_read_timeout() {
        use tokio::io::AsyncReadExt as _;

        for (read_ms, local) in [(50, false), (500, true)] {
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut flight, mut upload, _client) = routed_to_two_endpoints().await;
            let target = flight.ctx.upstream.as_mut().unwrap();
            target.address = Arc::from(backend.local_addr().unwrap().to_string());
            Arc::make_mut(&mut target.connection).read_timeout = Some(Duration::from_millis(read_ms));
            let listener = listener_shared();
            let end = Instant::now().checked_add(Duration::from_millis(200)).unwrap();
            flight
                .ctx
                .extensions
                .insert(praxis_core::grpc::GrpcDeadline::new(end, false, true));
            let mut work = Box::pin(attempt(&listener, &mut flight, &mut upload));
            let received = async {
                let (mut socket, _peer) = backend.accept().await.unwrap();
                socket.read_exact(&mut [0; 1]).await.unwrap();
                socket
            };
            let _socket = tokio::select! {
                socket = received => Some(socket),
                _result = &mut work => None,
            }
            .expect("the head read must still be pending");
            tokio::time::sleep(Duration::from_millis(225)).await;
            assert!(matches!(work.await, Outcome::Failed(failure) if failure.kind == FailureKind::ReadTimeout));
            assert_eq!(flight.ctx.local_deadline_expired, local);
            assert_eq!(flight.ctx.retries, 0);
        }
    }

    #[test]
    fn setup_timer_must_be_strictly_earlier() {
        let end = Instant::now();
        let error = EgressError::SetupTimeout(end, "TCP timeout".to_owned());
        assert!(!setup_timely(&Err(error), end));
        assert!(!setup_timely(
            &Err(EgressError::Connect("connection timeout".to_owned())),
            end
        ));
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "compare the same stalled handshake in both timer orders"
    )]
    async fn setup_timer_survives_a_late_poll_only_when_earlier() {
        use praxis_tls::{CachedClusterTls, ClusterTls};
        use tokio::io::AsyncReadExt as _;

        praxis_tls::provider::install();
        for (setup_ms, local) in [(100, false), (800, true)] {
            let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut peer = PeerSpec::new(backend.local_addr().unwrap(), true, "localhost");
            peer.tls_config = Some(
                CachedClusterTls::try_from_config(&ClusterTls {
                    verify: false,
                    ..ClusterTls::default()
                })
                .expect("prepare TLS without loading the system trust store during the timed handshake"),
            );
            Arc::make_mut(&mut peer.connection).total_connection_timeout = Some(Duration::from_millis(setup_ms));
            let listener = listener_shared();
            let (mut flight, upload, _client) = routed_to_two_endpoints().await;
            let end = Instant::now().checked_add(Duration::from_millis(300)).unwrap();
            flight
                .ctx
                .extensions
                .insert(praxis_core::grpc::GrpcDeadline::new(end, false, true));
            let mut work = Box::pin(connect(&listener, &mut flight, &upload, &peer));
            let hello = async {
                let (mut socket, _remote) = backend.accept().await.unwrap();
                socket.read_exact(&mut [0; 1]).await.unwrap();
                socket
            };
            let _socket = tokio::select! {
                socket = hello => Some(socket),
                _result = &mut work => None,
            }
            .expect("TLS handshake must be pending");
            tokio::time::sleep_until(end.into()).await;
            let failure = work
                .await
                .err()
                .and_then(|outcome| match outcome {
                    Outcome::Failed(failure) => Some(failure),
                    Outcome::Answered(_) | Outcome::Retry(_) | Outcome::Reply(_) | Outcome::Close => None,
                })
                .expect("setup timeout");

            assert_eq!(flight.ctx.local_deadline_expired, local);
            assert_eq!(
                failure.kind,
                if local {
                    FailureKind::ReadTimeout
                } else {
                    FailureKind::ConnectTimeout
                }
            );
            let response = fail(flight, &failure).await.unwrap();
            assert_eq!(response.headers().get("grpc-status").unwrap(), "4");
        }
    }

    #[tokio::test]
    async fn fresh_connection_takes_its_connect_timing() {
        let upstream = Upstream::stalled().await;
        let mut flight = Flight::for_tests(empty_pipeline());
        flight.ctx.upstream_connect_start = Some(Instant::now());
        let (upload, _client) = streaming_upload(&flight.ctx).await;

        flight.ctx.pending_backoff = Some(Duration::ZERO);
        let connected = connect(&listener_shared(), &mut flight, &upload, &upstream.peer()).await;

        assert_eq!(flight.ctx.pending_backoff, None, "the dial spent the retry");
        assert!(
            connected.is_ok_and(|session| !session.reused()),
            "the upstream is dialed on a new connection"
        );
        assert!(
            flight.ctx.upstream_connect_start.is_none(),
            "a fresh connection's setup time is taken for the connect metric"
        );
    }

    #[tokio::test]
    async fn expiry_after_resolution_refunds_an_undispatched_retry() {
        use crate::http::pingora::handler::retry_util::deadline_tests::retry_context;

        let (mut flight, upload, _client) = routed_to_two_endpoints().await;
        let listener = listener_shared();
        let (state, mut ctx) = retry_context(Duration::ZERO);
        assert!(state.try_admit_retry());
        assert!(state.try_admit_retry());
        ctx.upstream = flight.ctx.upstream.take();
        flight.ctx = ctx;

        let peer = select_peer(&listener, &mut flight).await.unwrap();
        assert_eq!(state.budget().available(), 0);
        flight
            .ctx
            .extensions
            .insert(praxis_core::grpc::GrpcDeadline::new(Instant::now(), false, true));
        let result = connect(&listener, &mut flight, &upload, &peer).await;
        assert!(matches!(result, Err(Outcome::Failed(failure)) if failure.kind == FailureKind::ReadTimeout));
        assert_eq!(state.budget().available(), 1);
    }

    /// Force expiry after Hyper has staged a request on a pooled connection.
    struct ExpireAfterStaging;

    /// Advance the marked request's deadline between readiness and dispatch.
    pub(super) fn expire_after_staging(ctx: &mut PingoraRequestCtx) {
        if ctx.extensions.remove::<ExpireAfterStaging>().is_some() {
            ctx.extensions
                .insert(praxis_core::grpc::GrpcDeadline::new(Instant::now(), false, true));
        }
    }

    #[tokio::test]
    async fn pool_checkout_spends_the_reservation_only_on_dispatch() {
        use crate::http::pingora::handler::retry_util::deadline_tests::retry_context;

        for expire in [true, false] {
            let (mut flight, mut upload, _client) = routed_to_two_endpoints().await;
            let (upstream, connector, mut session) =
                super::super::test_utils::answered(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
            assert!(session.read_response_body().await.unwrap().is_none());
            connector.release(session, true).await;
            let (state, mut ctx) = retry_context(Duration::ZERO);
            assert!(state.try_admit_retry());
            assert!(state.try_admit_retry());
            ctx.request_snapshot = flight.ctx.request_snapshot.take();
            flight.ctx = ctx;
            let mut pooled = acquire(&connector, &mut flight.ctx, &upstream.peer()).await.unwrap();
            assert!(pooled.reused());
            assert_eq!(flight.ctx.pending_backoff, Some(Duration::ZERO));
            if expire {
                flight.ctx.extensions.insert(ExpireAfterStaging);
            }
            let timeouts = Timeouts {
                read: Some(Duration::from_millis(20)),
                write: None,
            };
            let result = exchange_by_deadline(&mut flight, &mut pooled, &mut upload, timeouts).await;
            assert!(matches!(result, Some(Err(UploadEnd::Upstream(_)))));
            assert_eq!(flight.ctx.local_deadline_expired, expire);
            assert_eq!(flight.ctx.pending_backoff, None);
            assert_eq!(state.budget().available(), u64::from(expire));
        }
    }

    #[tokio::test]
    async fn selected_upstream_becomes_the_peer_to_dial() {
        let mut flight = Flight::for_tests(empty_pipeline());
        flight.ctx.upstream = Some(UpstreamTarget {
            address: Arc::from("127.0.0.1:9"),
            authority: None,
            base_path: None,
            connection: Arc::new(ConnectionOptions::default()),
            tls: None,
        });

        let peer = select_peer(&listener_shared(), &mut flight).await.unwrap();

        assert_eq!(
            peer.address,
            "127.0.0.1:9".parse().unwrap(),
            "the selected endpoint is dialed"
        );
        assert!(!peer.tls, "a cluster without TLS settings is dialed in the clear");
        assert!(
            flight.ctx.upstream_contacted,
            "the attempt counts as reaching the upstream"
        );
        assert!(
            flight.ctx.upstream_for_retry.is_some(),
            "the selection is kept for a retry"
        );
    }

    #[tokio::test]
    async fn retry_after_a_failed_connect_dials_another_endpoint() {
        let (mut flight, upload, _client) = routed_to_two_endpoints().await;
        let listener = listener_shared();

        let first = select_peer(&listener, &mut flight).await.unwrap();
        let failed = connect(&listener, &mut flight, &upload, &first).await;
        let second = select_peer(&listener, &mut flight).await.unwrap();

        assert!(
            matches!(failed, Err(Outcome::Retry(_))),
            "a refused endpoint is retried under the cluster's policy"
        );
        assert_ne!(
            first.address, second.address,
            "the retry goes to an endpoint the request has not tried"
        );
    }

    #[test]
    fn pending_dns_expires_before_checkout() -> std::io::Result<()> {
        use crate::http::pingora::handler::retry_util::deadline_tests::pending_dns;

        pending_dns("127.0.022:80", |ctx| async {
            let mut flight = Flight::for_tests(empty_pipeline());
            flight.ctx = ctx;
            let result = select_peer(&listener_shared(), &mut flight).await;
            assert!(matches!(result, Err(error) if error.kind == FailureKind::ReadTimeout));
            std::mem::take(&mut flight.ctx)
        })
    }

    #[test]
    fn late_resolution_error_refunds_the_retry() {
        use futures::FutureExt as _;

        crate::http::pingora::handler::retry_util::deadline_tests::failed_resolution(|late, ctx| {
            let mut flight = Flight::for_tests(empty_pipeline());
            flight.ctx = ctx;
            let result = select_peer(&listener_shared(), &mut flight).now_or_never().unwrap();
            let expected = if late {
                FailureKind::ReadTimeout
            } else {
                FailureKind::Internal
            };
            assert!(matches!(result, Err(error) if error.kind == expected));
            std::mem::take(&mut flight.ctx)
        });
    }

    #[tokio::test]
    async fn nothing_to_dial_is_an_internal_failure() {
        let mut flight = Flight::for_tests(empty_pipeline());

        let selected = select_peer(&listener_shared(), &mut flight).await;

        assert!(
            matches!(&selected, Err(failure) if failure.kind == FailureKind::Internal),
            "a request phase that selected no upstream is the proxy's fault"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// An incomplete response on an upstream connection.
    fn closed() -> Failure {
        Failure::new(
            FailureKind::ConnectionClosed,
            "connection closed before message completed",
        )
    }

    /// A bodiless `GET` through the request phase of a pipeline routing it
    /// to a cluster of two endpoints nothing listens on, whose policy retries
    /// connect failures on another endpoint; its upload, and the client side.
    async fn routed_to_two_endpoints() -> (Flight, Upload, Client) {
        routed_with_filters("").await
    }

    /// Run a real request through the selected response observers.
    async fn routed_with_filters(filters: &str) -> (Flight, Upload, Client) {
        let first_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = first_socket.local_addr().unwrap();
        let second = second_socket.local_addr().unwrap();
        let yaml = format!(
            "- filter: router\n  routes:\n    - path_prefix: \"/\"\n      cluster: backend\n{filters}- filter: load_balancer\n  clusters:\n    - name: backend\n      endpoints: [\"{first}\", \"{second}\"]\n      retry_policy:\n        max_retries: 2\n        retriable_conditions: [connect_failure]\n"
        );
        let mut entries: Vec<FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
        let mut flight =
            Flight::for_tests(FilterPipeline::build(&mut entries, &FilterRegistry::with_builtins()).unwrap());
        let (request, client) = client_request(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n").await;
        let (parts, incoming) = request.into_parts();
        let mut body = DownstreamBody::new(incoming, None);
        let facts = Arc::new(ConnectionFacts {
            local: None,
            peer: "127.0.0.1:40000".parse().unwrap(),
            tls: false,
            peer_identity: None,
        });

        let phase = run_request_phase(&mut flight, &facts, parts, &mut body).await;

        assert!(matches!(phase, RequestPhase::Proxy), "the request is routed upstream");
        let upload = Upload::new(body, &flight.ctx);
        drop((first_socket, second_socket));
        (flight, upload, client)
    }

    /// A peer at an address nothing listens on.
    async fn refusing_peer() -> PeerSpec {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        PeerSpec::plain(address)
    }

    /// A policy that retries resets on idempotent requests.
    fn retrying_resets() -> Arc<RetryPolicy> {
        Arc::new(RetryPolicy {
            retriable_conditions: vec![RetriableCondition::Reset],
            ..RetryPolicy::legacy_default()
        })
    }
}
