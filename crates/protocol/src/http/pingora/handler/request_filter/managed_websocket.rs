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

use super::terminal_responses::prepare_terminal_response;
use crate::http::pingora::{
    context::PingoraRequestCtx,
    convert::send_rejection_for,
    handler::retry_util::release_retry_state,
    local_upgrade::PreparedLocalWebSocket,
    metrics,
    websocket_session::{ReadEvent, WebSocketSession},
};

/// Maximum lifetime of an experimental managed session.
const SESSION_LIMIT: Duration = Duration::from_secs(3600);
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
        let context = ManagedWebSocketContext::new(session.req_header().uri.clone(), ctx.extensions.get().cloned())
            .with_state(ctx.extensions.get().cloned());
        match filter.on_managed_websocket(&context).await {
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
    let mut response = match Box::pin(prepare_terminal_response(pipeline, ctx, 101, headers, None)).await {
        Ok(response) => response,
        Err(rejection) => return Box::pin(reject(session, ctx, rejection)).await,
    };
    if FilterPipeline::required_body_processing_for_response(&ctx.extensions, &response).is_some() {
        return Box::pin(reject(session, ctx, Rejection::status(403))).await;
    }
    if ctx.lifecycle.as_ref().is_some_and(|handle| is_stopping(handle.phase())) {
        return Box::pin(reject(session, ctx, Rejection::status(503))).await;
    }
    crate::http::pingora::handler::hop_by_hop::strip_reserved_internal_header_map(&mut response.headers);
    let transport = Box::pin(offer.commit_filtered(session, response)).await?;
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
    let mut application = application.run(context, &mut io);
    let result = tokio::select! {
        () = shutdown(lifecycle) => Some(CloseCode::Away),
        () = tokio::time::sleep(SESSION_LIMIT) => Some(CloseCode::Away),
        result = &mut application => {
            Some(if result.is_ok() { CloseCode::Normal } else { CloseCode::Error })
        },
        result = relay(&mut wire, &inbound, &mut outbound) => result,
    };
    drop(closing);
    drop(inbound);
    drop(outbound);
    let Some(result) = result else {
        return finish_peer_close(wire.shutdown(), application).await;
    };
    drop(application);
    let _close = tokio::time::timeout(WRITE_LIMIT, wire.close(result)).await;
    result == CloseCode::Error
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
            Ok(ReadEvent::Outbound(Some((message, receipt)))) => {
                let Ok(result) = tokio::time::timeout(WRITE_LIMIT, wire.send(message)).await else {
                    return Some(CloseCode::Error);
                };
                let _sent = receipt.send(result);
                if wire.is_terminal() {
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
type WriteRequest = (Message, oneshot::Sender<tungstenite::Result<()>>);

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
        match self.incoming.recv().await {
            Some(Message::Text(text)) => Ok(Some(ManagedWebSocketMessage::Text(text.as_str().to_owned()))),
            Some(Message::Binary(bytes)) => Ok(Some(ManagedWebSocketMessage::Binary(bytes))),
            None => Ok(None),
            Some(Message::Ping(_) | Message::Pong(_) | Message::Close(_) | Message::Frame(_)) => {
                Err("unexpected WebSocket control frame from the message codec".into())
            },
        }
    }

    async fn send(&mut self, message: ManagedWebSocketMessage) -> Result<(), FilterError> {
        let message = match message {
            ManagedWebSocketMessage::Text(text) => Message::text(text),
            ManagedWebSocketMessage::Binary(bytes) => Message::Binary(bytes),
        };
        let (receipt, written) = oneshot::channel();
        self.outgoing
            .send((message, receipt))
            .await
            .map_err(|_closed| SessionClosed)?;
        Ok(written.await.map_err(|_closed| SessionClosed)??)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt as _;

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
        outgoing.send((Message::text("reply"), receipt)).await?;
        assert_eq!(relay(&mut wire, &inbound, &mut outbound).await, Some(CloseCode::Error));
        assert!(written.await?.is_err());
        Ok(())
    }
}
