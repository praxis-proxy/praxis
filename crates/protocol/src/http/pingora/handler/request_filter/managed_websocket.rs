// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Dispatch authorized local upgrades to a filter application.

use std::{future::pending, time::Duration};

use pingora_proxy::Session;
use praxis_core::server::{LifecycleHandle, LifecyclePhase};
use praxis_filter::{
    FilterError, FilterPipeline, Rejection,
    managed_websocket::{
        ManagedWebSocketApplication, ManagedWebSocketContext, ManagedWebSocketDecision, ManagedWebSocketIo,
        ManagedWebSocketMessage, SessionClosed,
    },
};
use tokio::sync::{mpsc, oneshot};
use tungstenite::{Message, protocol::frame::coding::CloseCode};

use super::terminal_responses::prepare_terminal_response_until;
use crate::http::pingora::{
    context::PingoraRequestCtx,
    convert::send_rejection_for,
    handler::retry_util::release_retry_state,
    local_upgrade::PreparedLocalWebSocket,
    metrics,
    websocket_session::{ReadEvent, WebSocketSession},
};

/// Maximum interval without a complete inbound message or outbound work.
const IDLE_LIMIT: Duration = Duration::from_secs(60);
/// Maximum time allotted to an application write or session teardown.
const WRITE_LIMIT: Duration = Duration::from_secs(5);

/// The original offer and its exclusive pipeline owner, if configured.
pub(super) struct ManagedOffer {
    /// Preserve preparation errors for an unreserved offer until an application claims it.
    offer: pingora_core::Result<PreparedLocalWebSocket>,
    /// Top-level filter index pinned before the request pipeline runs.
    owner: Option<usize>,
}

/// Refuse malformed reserved requests before filters read or mutate the request.
pub(super) fn prepare(
    pipeline: &FilterPipeline,
    request: &praxis_filter::Request,
    session: &Session,
    admitted: bool,
) -> Result<Option<ManagedOffer>, Rejection> {
    let owner = (request.method == http::Method::GET)
        .then(|| pipeline.managed_websocket_owner(request.uri.path()))
        .flatten();
    if owner.is_some() && !has_routable_path(session.req_header()) {
        return Err(Rejection::status(400));
    }
    let offer = (admitted && (owner.is_some() || pipeline.managed_websocket_candidates(None).next().is_some()))
        .then(|| PreparedLocalWebSocket::prepare(session));
    if owner.is_some() {
        match offer.as_ref() {
            None => return Err(Rejection::status(400)),
            Some(Err(error)) => {
                let status = match error.etype() {
                    pingora_core::ErrorType::HTTPStatus(code) => *code,
                    pingora_core::ErrorType::InvalidHTTPHeader => 400,
                    _ => 500,
                };
                return Err(Rejection::status(status));
            },
            Some(Ok(_)) => {},
        }
    }
    Ok(offer.map(|offer| ManagedOffer { offer, owner }))
}

/// Pingora assigns a synthetic root URI to opaque targets. Only an origin or
/// absolute target has a path an application can reserve.
fn has_routable_path(request: &pingora_http::RequestHeader) -> bool {
    use pingora_http::authority::{RawTargetAuthority, raw_target_authority};
    let raw = request.raw_path();
    request.raw_path_is_utf8()
        && (raw.starts_with(b"/") || matches!(raw_target_authority(raw), RawTargetAuthority::Absolute { .. }))
}

/// Start the session deadline when a filter is offered the handshake.
fn offer_context(pipeline: &FilterPipeline, session: &Session, ctx: &PingoraRequestCtx) -> ManagedWebSocketContext {
    ManagedWebSocketContext::with_limits(
        session.req_header().uri.clone(),
        ctx.extensions.get().cloned(),
        pipeline.managed_websocket_limits(),
    )
}

/// Offer the handshake to claim-capable filters that ran in the request phase.
pub(super) async fn dispatch(
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    ManagedOffer { offer, owner }: ManagedOffer,
) -> pingora_core::Result<bool> {
    if ctx.rewritten_path.is_some() {
        return Box::pin(finish_unclaimed(session, ctx, owner)).await;
    }
    for (index, filter) in pipeline.managed_websocket_candidates(owner.as_ref()) {
        if ctx.cached_executed_filter_indices.get(index) != Some(&true) {
            continue;
        }
        let context = offer_context(pipeline, session, ctx);
        let expires = context.session_deadline();
        let decision = tokio::time::timeout_at(expires.into(), filter.on_managed_websocket(&context)).await;
        let Some(decision) = decision.ok().filter(|_| !has_expired(expires)) else {
            return Box::pin(reject(session, ctx, Rejection::status(503))).await;
        };
        match decision {
            ManagedWebSocketDecision::Pass => (),
            ManagedWebSocketDecision::Reject(rejection) => {
                return Box::pin(reject(session, ctx, rejection)).await;
            },
            ManagedWebSocketDecision::Claim(application) => {
                let claim = ClaimedApplication::new(pipeline, index, ctx, application, context);
                return Box::pin(run_claim(pipeline, session, ctx, offer?, claim)).await;
            },
        }
    }
    Box::pin(finish_unclaimed(session, ctx, owner)).await
}

/// Keep a reserved GET local when its owner cannot accept the upgrade.
async fn finish_unclaimed(
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    owner: Option<usize>,
) -> pingora_core::Result<bool> {
    if owner.is_some() {
        return reject(session, ctx, Rejection::status(403)).await;
    }
    Ok(false)
}

/// Return a pre-commit denial and count it as a filter rejection.
async fn reject(
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    rejection: Rejection,
) -> pingora_core::Result<bool> {
    ctx.stamp_error_type(metrics::ERROR_TYPE_FILTER_REJECT);
    send_rejection_for(session, rejection, ctx).await;
    Ok(true)
}

/// The application and the request context it was selected for.
struct ClaimedApplication {
    /// Application selected by the filter.
    application: Box<dyn ManagedWebSocketApplication>,
    /// Context delivered to the application after commitment.
    context: ManagedWebSocketContext,
    /// Notifies the application that the transport is closing.
    closing: tokio::sync::watch::Sender<()>,
}

impl ClaimedApplication {
    /// Attach capabilities owned by the application that accepted the handshake.
    fn new(
        pipeline: &FilterPipeline,
        index: usize,
        ctx: &PingoraRequestCtx,
        application: Box<dyn ManagedWebSocketApplication>,
        mut context: ManagedWebSocketContext,
    ) -> Self {
        #[cfg(not(feature = "chain-binding"))]
        let _ = (pipeline, index, ctx);
        #[cfg(feature = "chain-binding")]
        context.attach_outbound_http(praxis_filter::OutboundHttpClient::for_managed_websocket(
            pipeline,
            index,
            praxis_filter::SubrequestRuntime::new(
                ctx.client_addr,
                ctx.downstream_tls,
                ctx.peer_identity.clone(),
                ctx.request_start,
            )
            .with_socket_addresses(ctx.client_socket_addr, ctx.local_socket_addr),
            context.identity().cloned(),
        ));
        let (closing, closed) = tokio::sync::watch::channel(());
        context.attach_close_receiver(closed);
        Self {
            application,
            context,
            closing,
        }
    }
}

/// Run response policy and release upstream reservations before taking over.
async fn run_claim(
    pipeline: &FilterPipeline,
    session: &mut Session,
    ctx: &mut PingoraRequestCtx,
    offer: PreparedLocalWebSocket,
    claim: ClaimedApplication,
) -> pingora_core::Result<bool> {
    offer.validate(session)?;
    release_retry_state(ctx);
    let headers = offer.response_headers()?;
    let expires = claim.context.session_deadline();
    let response = match Box::pin(prepare_claim_response(pipeline, ctx, headers, expires)).await {
        Ok(response) => response,
        Err(rejection) => return Box::pin(reject(session, ctx, rejection)).await,
    };
    let transport = Box::pin(commit_before_expiry(offer, session, response, expires)).await?;
    if Box::pin(drive(
        WebSocketSession::new(transport),
        claim.application,
        claim.context,
        claim.closing,
        ctx.lifecycle.as_ref(),
    ))
    .await
    {
        ctx.stamp_error_type(metrics::ERROR_TYPE_INTERNAL);
    }
    Ok(true)
}

/// An interrupted upgrade must end the connection before the application starts.
async fn commit_before_expiry(
    offer: PreparedLocalWebSocket,
    session: &mut Session,
    response: praxis_filter::Response,
    expires: std::time::Instant,
) -> pingora_core::Result<crate::http::pingora::local_upgrade::LocalWebSocket<'_>> {
    let commit = Box::pin(offer.commit_filtered(session, response));
    // A partial 101 cannot be replaced. The downstream write error prevents
    // both a second response and the final flush on Pingora's success path.
    tokio::time::timeout_at(expires.into(), commit)
        .await
        .map_err(|elapsed| {
            pingora_core::Error::because(
                pingora_core::ErrorType::WriteError,
                "WebSocket upgrade expired",
                elapsed,
            )
            .into_down()
        })?
}

/// Run the bounded response hooks and reject a claim that cannot commit.
async fn prepare_claim_response(
    pipeline: &FilterPipeline,
    ctx: &mut PingoraRequestCtx,
    headers: http::HeaderMap,
    expires: std::time::Instant,
) -> Result<praxis_filter::Response, Rejection> {
    let mut response = Box::pin(prepare_terminal_response_until(
        pipeline,
        ctx,
        (101, headers),
        None,
        Some(expires.into()),
    ))
    .await?;
    if FilterPipeline::required_body_processing_for_response(&ctx.extensions, &response).is_some() {
        return Err(Rejection::status(403));
    }
    let stopping = ctx.lifecycle.as_ref().is_some_and(|handle| is_stopping(handle.phase()));
    if stopping || has_expired(expires) {
        return Err(Rejection::status(503));
    }
    crate::http::pingora::handler::hop_by_hop::strip_reserved_internal_header_map(&mut response.headers);
    Ok(response)
}

/// Check whether a session deadline has passed on the runtime's clock.
fn has_expired(deadline: std::time::Instant) -> bool {
    tokio::time::Instant::now().into_std() >= deadline
}

/// Check whether the runtime has started shutting down.
fn is_stopping(phase: LifecyclePhase) -> bool {
    matches!(phase, LifecyclePhase::Draining | LifecyclePhase::Stopped)
}

/// Wait for shutdown, including a transition that happened before subscription.
async fn shutdown(lifecycle: Option<&LifecycleHandle>) {
    if let Some(lifecycle) = lifecycle {
        let mut phase = lifecycle.subscribe();
        let _stopped = phase.wait_for(|phase| is_stopping(*phase)).await;
    } else {
        pending::<()>().await;
    }
}

/// Why the driver stopped relaying messages.
enum Ending {
    /// The application returned. Its future must not be polled again.
    Finished(CloseCode),
    /// The driver closes the session while the application is still running.
    Closing(CloseCode),
    /// The peer completed the closing handshake.
    PeerClosed,
}

/// Poll the socket independently of the application, with one buffered message per direction.
async fn drive(
    mut wire: WebSocketSession<'_>,
    application: Box<dyn ManagedWebSocketApplication>,
    context: ManagedWebSocketContext,
    closing: tokio::sync::watch::Sender<()>,
    lifecycle: Option<&LifecycleHandle>,
) -> bool {
    let (inbound, incoming) = mpsc::channel(1);
    let (outgoing, mut outbound) = mpsc::channel(1);
    let mut io = ApplicationIo { incoming, outgoing };
    let expires = context.session_deadline();
    let mut application = application.run(context, &mut io);
    let ending = tokio::select! {
        () = shutdown(lifecycle) => Ending::Closing(CloseCode::Away),
        () = tokio::time::sleep_until(expires.into()) => Ending::Closing(CloseCode::Away),
        result = &mut application => Ending::Finished(finished_code(&result, expires)),
        result = relay(&mut wire, &inbound, &mut outbound) => relay_ending(result, expires),
    };
    drop(closing);
    drop(inbound);
    drop(outbound);
    Box::pin(finish(&mut wire, ending, application)).await
}

/// Prefer expiry when a blocked relay operation and the session timer
/// become ready together. A peer that already closed still needs cleanup.
fn relay_ending(code: Option<CloseCode>, expires: std::time::Instant) -> Ending {
    match code {
        None => Ending::PeerClosed,
        Some(_) if has_expired(expires) => Ending::Closing(CloseCode::Away),
        Some(reason) => Ending::Closing(reason),
    }
}

/// Choose the close code for an application that returned on its own.
///
/// Session expiry caps operation deadlines, so an application can observe the
/// cutoff before the driver does, even when it handles the timeout successfully.
fn finished_code(result: &Result<(), FilterError>, expires: std::time::Instant) -> CloseCode {
    if has_expired(expires) {
        return CloseCode::Away;
    }
    match result {
        Ok(()) => CloseCode::Normal,
        Err(_) => CloseCode::Error,
    }
}

/// Tear the session down within a bounded interval. Returns whether it failed.
async fn finish(
    wire: &mut WebSocketSession<'_>,
    ending: Ending,
    application: impl Future<Output = Result<(), FilterError>>,
) -> bool {
    match ending {
        Ending::PeerClosed => finish_peer_close(wire.shutdown(), application).await,
        Ending::Closing(code) => {
            let cleaned_up = finish_server_close(close_wire(wire, code), application).await;
            code == CloseCode::Error || !cleaned_up
        },
        Ending::Finished(code) => {
            drop(application);
            let _close = tokio::time::timeout(WRITE_LIMIT, wire.close(code)).await;
            code == CloseCode::Error
        },
    }
}

/// Complete the closing handshake, then release the peer.
async fn close_wire(wire: &mut WebSocketSession<'_>, code: CloseCode) {
    let _close = wire.close(code).await;
    wire.shutdown().await;
}

/// Close the transport while the notified application cleans up, each within
/// the same interval. Returns whether the application finished in time.
///
/// Application errors are not failures here: cancelled work commonly returns one.
async fn finish_server_close(
    close: impl Future<Output = ()>,
    application: impl Future<Output = Result<(), FilterError>>,
) -> bool {
    let (_close, cleanup) = tokio::join!(
        tokio::time::timeout(WRITE_LIMIT, close),
        tokio::time::timeout(WRITE_LIMIT, application),
    );
    match cleanup {
        Ok(Ok(())) => true,
        Ok(Err(error)) => {
            tracing::debug!(%error, "managed WebSocket application ended with an error during teardown");
            true
        },
        Err(_elapsed) => {
            tracing::warn!("managed WebSocket application cleanup exceeded deadline");
            false
        },
    }
}

/// Shut down the transport before application cleanup, sharing one deadline.
async fn finish_peer_close(
    shutdown: impl Future<Output = ()>,
    application: impl Future<Output = Result<(), FilterError>>,
) -> bool {
    let teardown = async move {
        shutdown.await;
        application.await
    };
    match tokio::time::timeout(WRITE_LIMIT, teardown).await {
        Ok(Ok(())) => false,
        Ok(Err(error)) => !is_session_closed(error.as_ref()),
        Err(_elapsed) => {
            tracing::warn!("managed WebSocket peer-close teardown exceeded deadline");
            true
        },
    }
}

/// Move complete messages between the codec and the bounded application channels.
async fn relay(
    wire: &mut WebSocketSession<'_>,
    inbound: &mpsc::Sender<Message>,
    outbound: &mut mpsc::Receiver<WriteRequest>,
) -> Option<CloseCode> {
    loop {
        let Ok(event) = tokio::time::timeout(IDLE_LIMIT, wire.receive_or(outbound.recv())).await else {
            return Some(CloseCode::Away);
        };
        match event {
            Ok(ReadEvent::Outbound(Some(request))) => {
                if !write_message(wire, request).await {
                    return Some(CloseCode::Error);
                }
            },
            Ok(ReadEvent::Receive(Some(message))) => {
                if inbound.try_send(message).is_err() {
                    return Some(CloseCode::Policy);
                }
                tokio::task::yield_now().await;
            },
            Ok(ReadEvent::Receive(None)) => return None,
            Ok(ReadEvent::Outbound(None)) => return Some(CloseCode::Normal),
            Err(_) => return Some(CloseCode::Error),
        }
    }
}

/// Recognize closure even when the application wraps the send error.
fn is_session_closed(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error.is::<SessionClosed>() {
            return true;
        }
        let inner_io_error = error.downcast_ref::<std::io::Error>().and_then(std::io::Error::get_ref);
        let Some(source) = inner_io_error
            .map(|inner| {
                let source: &dyn std::error::Error = inner;
                source
            })
            .or_else(|| error.source())
        else {
            return false;
        };
        error = source;
    }
}

/// Application write and its completion receipt.
#[derive(Debug)]
struct WriteRequest {
    /// Complete message waiting for transport capacity.
    message: Message,
    /// Absolute operation cutoff, when the caller supplies one.
    deadline: Option<tokio::time::Instant>,
    /// Dropped by an application that cancels its send.
    receipt: oneshot::Sender<tungstenite::Result<()>>,
}

/// Return whether the relay may continue. The codec marks an interrupted
/// write terminal because the peer may already have received a partial frame.
async fn write_message(wire: &mut WebSocketSession<'_>, request: WriteRequest) -> bool {
    let WriteRequest {
        message,
        deadline,
        mut receipt,
    } = request;
    let now = tokio::time::Instant::now();
    let limit = now.checked_add(WRITE_LIMIT).unwrap_or(now);
    let expires = deadline.map_or(limit, |deadline| deadline.min(limit));
    let result = tokio::select! {
        biased;
        () = receipt.closed() => return !wire.is_terminal(),
        () = tokio::time::sleep_until(expires) => Err(tungstenite::Error::Io(std::io::ErrorKind::TimedOut.into())),
        result = wire.send(message), if now < expires => result,
    };
    let _sent = receipt.send(result);
    !wire.is_terminal()
}

/// Bounded application-side message I/O.
struct ApplicationIo {
    /// Complete messages received from the codec.
    incoming: mpsc::Receiver<Message>,
    /// Writes submitted to the codec.
    outgoing: mpsc::Sender<WriteRequest>,
}

#[async_trait::async_trait]
impl ManagedWebSocketIo for ApplicationIo {
    async fn receive(&mut self) -> Result<Option<ManagedWebSocketMessage>, FilterError> {
        // Dropping the relay closes the channel but leaves any queued message in it.
        let message = self.incoming.recv().await;
        if self.incoming.is_closed() {
            return Ok(None);
        }
        match message {
            Some(Message::Text(text)) => Ok(Some(ManagedWebSocketMessage::Text(text.as_str().to_owned()))),
            Some(Message::Binary(bytes)) => Ok(Some(ManagedWebSocketMessage::Binary(bytes))),
            None => Ok(None),
            Some(Message::Ping(_) | Message::Pong(_) | Message::Close(_) | Message::Frame(_)) => {
                Err("unexpected WebSocket control frame from the message codec".into())
            },
        }
    }

    async fn send(&mut self, message: ManagedWebSocketMessage) -> Result<(), FilterError> {
        self.enqueue(message, None).await
    }

    async fn send_until(
        &mut self,
        message: ManagedWebSocketMessage,
        deadline: std::time::Instant,
    ) -> Result<(), FilterError> {
        let expires = deadline.into();
        tokio::time::timeout_at(expires, self.enqueue(message, Some(expires))).await?
    }
}

impl ApplicationIo {
    /// Enqueue a frame with its operation deadline and await transport completion.
    async fn enqueue(
        &self,
        message: ManagedWebSocketMessage,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(), FilterError> {
        let message = match message {
            ManagedWebSocketMessage::Text(text) => Message::text(text),
            ManagedWebSocketMessage::Binary(bytes) => Message::Binary(bytes),
        };
        let (receipt, written) = oneshot::channel();
        self.outgoing
            .send(WriteRequest {
                message,
                deadline,
                receipt,
            })
            .await
            .map_err(|_closed| SessionClosed)?;
        Ok(written.await.map_err(|_closed| SessionClosed)??)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::http::pingora::local_upgrade::LocalWebSocket;

    #[test]
    fn reservations_require_an_actual_path() -> pingora_core::Result<()> {
        for (target, routable) in [
            ("/", true),
            ("http://example.test/echo?lane=1", true),
            ("opaque:without-authority", false),
            ("relative", false),
        ] {
            let request = pingora_http::RequestHeader::build("GET", target.as_bytes(), None)?;
            assert_eq!(has_routable_path(&request), routable, "{target}");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn peer_close_cleanup_timeout_reports_failure() {
        let started = tokio::time::Instant::now();
        assert!(finish_peer_close(tokio::time::sleep(Duration::from_secs(3)), pending()).await);
        assert_eq!(started.elapsed(), WRITE_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_peer_close_shutdown_drops_application_at_deadline() {
        let (sender, receiver) = oneshot::channel::<()>();
        let application = async move {
            assert!(sender.send(()).is_ok());
            Ok(())
        };
        let started = tokio::time::Instant::now();
        assert!(finish_peer_close(pending(), application).await);
        assert_eq!(started.elapsed(), WRITE_LIMIT);
        assert!(receiver.await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn session_expiry_closes_peer_and_awaits_cleanup() -> Result<(), FilterError> {
        let (done, completed) = oneshot::channel();
        let driven = drive_probe(Probe::Cleanup(Duration::from_secs(3), done), None).await?;
        completed.await?;
        assert!(!driven.failed);
        assert_eq!(driven.peer_closed.as_secs(), 10);
        assert_eq!(driven.finished.as_secs(), 13);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn silent_peer_shares_the_cleanup_budget_with_the_application() -> Result<(), FilterError> {
        let (done, completed) = oneshot::channel();
        let probe = Probe::Cleanup(Duration::from_secs(3), done);
        let started = tokio::time::Instant::now();
        let (result, cleanup) = tokio::join!(Box::pin(drive_probe_with_peer(probe, None, false)), async {
            completed.await.map(|()| started.elapsed())
        },);
        let driven = result?;
        assert!(!driven.failed);
        assert_eq!(driven.peer_closed.as_secs(), 10);
        assert_eq!(cleanup?.as_secs(), 13);
        assert!(driven.finished.as_secs() <= 15);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_closes_peer_and_awaits_cleanup() -> Result<(), FilterError> {
        let lifecycle = LifecycleHandle::new();
        let (done, completed) = oneshot::channel();
        let drain = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(lifecycle.begin_drain());
        };
        let probe = Probe::Cleanup(Duration::from_secs(3), done);
        let (driven, ()) = tokio::join!(Box::pin(drive_probe(probe, Some(&lifecycle))), drain);
        let driven = driven?;
        completed.await?;
        assert!(!driven.failed);
        assert_eq!(driven.peer_closed.as_secs(), 2);
        assert_eq!(driven.finished.as_secs(), 5);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_application_is_dropped_after_cleanup_interval() -> Result<(), FilterError> {
        let driven = drive_probe(Probe::Stuck, None).await?;
        assert!(driven.failed);
        assert_eq!(driven.peer_closed.as_secs(), 10);
        assert_eq!(driven.finished.as_secs(), 15);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn operation_deadline_at_session_expiry_is_not_a_failure() -> Result<(), FilterError> {
        let driven = drive_probe(Probe::DeadlineError, None).await?;
        assert!(!driven.failed);
        assert_eq!(driven.finished.as_secs(), 10);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn successful_return_at_expiry_still_sends_going_away() {
        let expires = tokio::time::Instant::now() + Duration::from_secs(1);
        assert_eq!(finished_code(&Ok(()), expires.into_std()), CloseCode::Normal);
        tokio::time::sleep_until(expires).await;
        assert_eq!(finished_code(&Ok(()), expires.into_std()), CloseCode::Away);
    }

    #[tokio::test]
    async fn teardown_hides_queued_messages() -> Result<(), FilterError> {
        let (inbound, incoming) = mpsc::channel(1);
        let (outgoing, _outbound) = mpsc::channel(1);
        let mut io = ApplicationIo { incoming, outgoing };
        inbound.send(Message::text("queued")).await?;
        drop(inbound);
        assert!(io.receive().await?.is_none());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn application_send_carries_its_cutoff_into_the_queue() -> Result<(), FilterError> {
        let (_inbound, incoming) = mpsc::channel(1);
        let (outgoing, mut outbound) = mpsc::channel(1);
        let mut io = ApplicationIo { incoming, outgoing };
        let expires = tokio::time::Instant::now() + Duration::from_secs(1);
        let message = ManagedWebSocketMessage::Text("queued".to_owned());
        assert!(io.send_until(message, expires.into_std()).await.is_err());
        let queued = outbound.try_recv()?;
        assert_eq!(queued.deadline, Some(expires));
        assert!(queued.receipt.is_closed());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn relay_failure_at_expiry_uses_the_session_close_reason() {
        let expires = tokio::time::Instant::now() + Duration::from_secs(1);
        let failure = || relay_ending(Some(CloseCode::Error), expires.into_std());
        assert!(matches!(failure(), Ending::Closing(CloseCode::Error)));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(failure(), Ending::Closing(CloseCode::Away)));
        assert!(matches!(relay_ending(None, expires.into_std()), Ending::PeerClosed));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_upgrade_write_stops_at_the_session_deadline() -> Result<(), FilterError> {
        let (mut client, server) = tokio::io::duplex(256);
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await?;
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await?);
        let offer = PreparedLocalWebSocket::prepare(&session)?;
        let mut headers = offer.response_headers()?;
        headers.insert("x-large", http::HeaderValue::from_bytes(&[b'x'; 1024])?);
        let response = praxis_filter::Response {
            status: http::StatusCode::SWITCHING_PROTOCOLS,
            headers,
        };
        let expires = tokio::time::Instant::now() + Duration::from_secs(1);
        let Err(error) = commit_before_expiry(offer, &mut session, response, expires.into_std()).await else {
            return Err("stalled upgrade completed".into());
        };
        assert_eq!(tokio::time::Instant::now(), expires);
        let mut ctx = PingoraRequestCtx::default();
        let failure = crate::http::pingora::handler::fail_to_proxy::execute(&mut session, &error, &mut ctx);
        let outcome = tokio::time::timeout(Duration::from_secs(1), Box::pin(failure)).await?;
        drop(ctx);
        assert!(!outcome.can_reuse_downstream);
        assert_eq!(outcome.error_code, 0, "do not send a second head");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn expired_writes_skip_queued_frames_and_end_partial_writes() -> Result<(), FilterError> {
        let (mut client, server) = tokio::io::duplex(2048);
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await?;
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await?);
        let mut wire = WebSocketSession::new(LocalWebSocket::commit(&mut session).await?);
        let started = tokio::time::Instant::now();
        let (receipt, written) = oneshot::channel();
        let expired = WriteRequest {
            message: Message::text("expired"),
            deadline: Some(started),
            receipt,
        };
        assert!(write_message(&mut wire, expired).await);
        assert!(written.await?.is_err());
        let (receipt, written) = oneshot::channel();
        let blocked = WriteRequest {
            message: Message::binary(vec![1; 8192]),
            deadline: Some(started + Duration::from_secs(1)),
            receipt,
        };
        assert!(!write_message(&mut wire, blocked).await);
        assert!(written.await?.is_err());
        assert_eq!(started.elapsed().as_secs(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn failed_wire_write_ends_relay_with_error() -> Result<(), FilterError> {
        let (mut client, server) = tokio::io::duplex(2048);
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await?;
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await?);
        let mut wire = WebSocketSession::new(LocalWebSocket::commit(&mut session).await?);
        drop(client);
        let (inbound, _incoming) = mpsc::channel(1);
        let (outgoing, mut outbound) = mpsc::channel(1);
        let (receipt, written) = oneshot::channel();
        outgoing
            .send(WriteRequest {
                message: Message::text("reply"),
                deadline: None,
                receipt,
            })
            .await?;
        assert_eq!(relay(&mut wire, &inbound, &mut outbound).await, Some(CloseCode::Error));
        assert!(written.await?.is_err());
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// How the probe application behaves around session teardown.
    enum Probe {
        /// Spend this long cleaning up after closure, then signal completion.
        Cleanup(Duration, oneshot::Sender<()>),
        /// Never return.
        Stuck,
        /// Fail when the operation deadline passes.
        DeadlineError,
    }

    #[async_trait::async_trait]
    impl ManagedWebSocketApplication for Probe {
        async fn run(
            self: Box<Self>,
            context: ManagedWebSocketContext,
            _: &mut dyn ManagedWebSocketIo,
        ) -> Result<(), FilterError> {
            match *self {
                Self::Cleanup(duration, done) => {
                    context.closed().await;
                    tokio::time::sleep(duration).await;
                    assert!(done.send(()).is_ok());
                    Ok(())
                },
                Self::Stuck => pending().await,
                Self::DeadlineError => {
                    tokio::time::sleep_until(context.operation_deadline().into()).await;
                    Err("operation deadline elapsed".into())
                },
            }
        }
    }

    /// Outcome of driving a probe through the closing handshake.
    struct Driven {
        /// Whether the driver reported a failure.
        failed: bool,
        /// Time from upgrade until the peer received the server's Close.
        peer_closed: Duration,
        /// Time from upgrade until the driver returned.
        finished: Duration,
    }

    /// Read the server's 1001 Close and optionally acknowledge it.
    async fn read_close(
        client: &mut tokio::io::DuplexStream,
        reply: bool,
    ) -> Result<tokio::time::Instant, FilterError> {
        let mut received = Vec::new();
        while !received.ends_with(b"\x88\x02\x03\xe9") {
            received.push(client.read_u8().await?);
        }
        let arrived = tokio::time::Instant::now();
        if reply {
            client.write_all(b"\x88\x80abcd").await?;
        }
        Ok(arrived)
    }

    /// Run a probe with a ten second session and a cooperative peer.
    async fn drive_probe(probe: Probe, lifecycle: Option<&LifecycleHandle>) -> Result<Driven, FilterError> {
        drive_probe_with_peer(probe, lifecycle, true).await
    }

    /// Keep the client alive until the driver returns even when it never replies.
    async fn drive_probe_with_peer(
        probe: Probe,
        lifecycle: Option<&LifecycleHandle>,
        reply: bool,
    ) -> Result<Driven, FilterError> {
        let (mut client, server) = tokio::io::duplex(2048);
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await?;
        let mut session = Session::new_h1(Box::new(server));
        assert!(session.read_request().await?);
        let wire = WebSocketSession::new(LocalWebSocket::commit(&mut session).await?);
        let limits = serde_yaml::from_str("session_timeout_secs: 10")?;
        let mut context = ManagedWebSocketContext::with_limits("/".parse()?, None, limits);
        let (closing, closed) = tokio::sync::watch::channel(());
        context.attach_close_receiver(closed);
        let started = tokio::time::Instant::now();
        let driver = async {
            let failed = Box::pin(drive(wire, Box::new(probe), context, closing, lifecycle)).await;
            (failed, started.elapsed())
        };
        let ((failed, finished), peer_closed) = tokio::join!(driver, read_close(&mut client, reply));
        Ok(Driven {
            failed,
            peer_closed: peer_closed?.duration_since(started),
            finished,
        })
    }
}
