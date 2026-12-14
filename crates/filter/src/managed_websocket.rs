// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Filter-facing contracts for locally managed WebSocket sessions.

use async_trait::async_trait;
use bytes::Bytes;
use http::Uri;

use crate::{AuthenticatedIdentity, FilterError, Rejection};

/// Typed, credential-free session state published by the upgrade filter.
/// Only this explicit projection crosses the HTTP request boundary.
#[derive(Clone)]
pub struct ManagedWebSocketState(std::sync::Arc<dyn std::any::Any + Send + Sync>);
impl ManagedWebSocketState {
    /// Retain the verified session attributes, never the original credential.
    #[must_use]
    pub fn new<T: Send + Sync + 'static>(state: T) -> Self {
        Self(std::sync::Arc::new(state))
    }
}

/// Immutable request metadata projected by the downstream protocol before takeover.
pub struct ManagedWebSocketContext {
    /// Approved request target.
    target: Uri,
    /// Optional application projection for this handshake only.
    state: Option<ManagedWebSocketState>,
    /// Identity established by authentication filters, when present.
    identity: Option<AuthenticatedIdentity>,
    /// Outbound chain of the accepted claimant.
    #[cfg(feature = "chain-binding")]
    outbound_http: Option<crate::OutboundHttpClient>,
    /// Notification that the session is ending.
    closing: Option<tokio::sync::watch::Receiver<()>>,
}

impl ManagedWebSocketContext {
    /// Build the context from the approved target and authenticated identity.
    #[must_use]
    pub const fn new(target: Uri, identity: Option<AuthenticatedIdentity>) -> Self {
        Self {
            target,
            identity,
            state: None,
            #[cfg(feature = "chain-binding")]
            outbound_http: None,
            closing: None,
        }
    }

    /// Attach the close notification supplied by the session driver.
    #[doc(hidden)]
    pub fn attach_close_receiver(&mut self, closing: tokio::sync::watch::Receiver<()>) {
        self.closing = Some(closing);
    }

    /// Attach the winning claimant's outbound capability.
    #[doc(hidden)]
    #[cfg(feature = "chain-binding")]
    pub fn attach_outbound_http(&mut self, client: Option<crate::OutboundHttpClient>) {
        self.outbound_http = client;
    }

    /// Borrow the HTTP client for the claimant's configured outbound chain.
    #[must_use]
    #[cfg(feature = "chain-binding")]
    const fn outbound_http(&self) -> Option<&crate::OutboundHttpClient> {
        self.outbound_http.as_ref()
    }

    /// Dispatch an operation through the accepted claimant's outbound chain.
    ///
    /// The caller must race streaming body consumption and downstream delivery
    /// against the same deadline and [session closure](Self::closed).
    ///
    /// # Errors
    /// Returns an error when the chain is absent, the request exceeds
    /// its budget, the session closes, or dispatch fails.
    #[cfg(feature = "chain-binding")]
    pub async fn send_http(
        &self,
        request: &crate::SubRequest,
        max_request_bytes: usize,
        max_response_bytes: usize,
        deadline: std::time::Instant,
    ) -> Result<crate::OutboundHttpOutcome, FilterError> {
        if request.body.len() > max_request_bytes {
            return Err("managed WebSocket HTTP request exceeds its body limit".into());
        }
        tokio::select! {
            biased;
            () = self.closed() => Err(SessionClosed.into()),
            () = tokio::time::sleep_until(deadline.into()) => Err("managed WebSocket HTTP deadline elapsed".into()),
            result = async {
                let client = self.outbound_http().ok_or("managed WebSocket has no outbound HTTP chain")?;
                client.send(
                request,
                crate::RequestExtensions::default(),
                Some(crate::SubRequestResponseMode::Streaming),
                max_response_bytes,
                deadline,
                ).await
            } => result,
        }
    }

    /// Wait until the driver ends the session. Race this against the entire
    /// operation, including dispatch and streaming, so cancellation drops it.
    pub async fn closed(&self) {
        if let Some(closing) = &self.closing {
            let _closed = closing.clone().changed().await;
        } else {
            std::future::pending::<()>().await;
        }
    }

    /// Attach the application projection for this handshake.
    #[must_use]
    pub fn with_state(mut self, state: Option<ManagedWebSocketState>) -> Self {
        self.state = state;
        self
    }

    /// Retrieve the typed projection when it matches the application.
    #[must_use]
    pub fn state<T: 'static>(&self) -> Option<&T> {
        self.state.as_ref()?.0.downcast_ref()
    }

    /// Return the approved request target.
    #[must_use]
    pub const fn target(&self) -> &Uri {
        &self.target
    }

    /// Return the identity established for the request.
    #[must_use]
    pub const fn identity(&self) -> Option<&AuthenticatedIdentity> {
        self.identity.as_ref()
    }
}

/// An operation raced with orderly session teardown.
#[derive(Debug)]
pub struct SessionClosed;

impl std::fmt::Display for SessionClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebSocket session ended")
    }
}

impl std::error::Error for SessionClosed {}

/// Decision from a filter participating in managed WebSocket admission.
#[must_use]
pub enum ManagedWebSocketDecision {
    /// Leave the handshake unclaimed by this filter.
    Pass,
    /// Reject the handshake with an HTTP response before switching protocols.
    Reject(Rejection),
    /// Claim the connection with an application owned by this session.
    Claim(Box<dyn ManagedWebSocketApplication>),
}

/// A complete application message. Control frames belong to the protocol layer.
pub enum ManagedWebSocketMessage {
    /// A UTF-8 text message.
    Text(String),
    /// A binary message.
    Binary(Bytes),
}

/// Message I/O supplied by the protocol layer for the lifetime of a session.
#[async_trait]
pub trait ManagedWebSocketIo: Send {
    /// Receive a complete message or return `None` when the peer closes.
    ///
    /// # Errors
    /// Returns an error on protocol or transport failure.
    async fn receive(&mut self) -> Result<Option<ManagedWebSocketMessage>, FilterError>;

    /// Send a complete message, awaiting transport capacity.
    ///
    /// # Errors
    /// Returns an error if the message is rejected or cannot be sent.
    async fn send(&mut self, message: ManagedWebSocketMessage) -> Result<(), FilterError>;
}

/// An owned application selected during handshake admission.
#[async_trait]
pub trait ManagedWebSocketApplication: Send + 'static {
    /// Run after the protocol layer commits the upgrade.
    ///
    /// # Errors
    /// Returns an application failure, which ends the upgraded session.
    async fn run(
        self: Box<Self>,
        context: ManagedWebSocketContext,
        io: &mut dyn ManagedWebSocketIo,
    ) -> Result<(), FilterError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FilterAction, HttpFilter, HttpFilterContext};

    /// A regular HTTP filter with no managed WebSocket implementation.
    struct HttpOnly;

    #[async_trait]
    impl HttpFilter for HttpOnly {
        fn name(&self) -> &'static str {
            "http_only"
        }

        async fn on_request(&self, _: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            Ok(FilterAction::Continue)
        }
    }

    #[test]
    fn managed_websocket_state_is_typed_and_scoped_to_one_handshake() {
        let first = ManagedWebSocketContext::new(Uri::from_static("/"), None)
            .with_state(Some(ManagedWebSocketState::new(41_u64)));
        let second = ManagedWebSocketContext::new(Uri::from_static("/"), None);
        assert_eq!(first.state::<u64>(), Some(&41));
        assert_eq!(first.state::<String>(), None);
        assert_eq!(second.state::<u64>(), None);
        assert_eq!(first.with_state(None).state::<u64>(), None);
    }

    #[tokio::test]
    async fn existing_filters_do_not_claim_websockets() {
        let context = ManagedWebSocketContext::new(Uri::from_static("/v1/responses"), None);
        assert!(!HttpOnly.can_claim_managed_websocket());
        assert!(matches!(
            HttpOnly.on_managed_websocket(&context).await,
            ManagedWebSocketDecision::Pass
        ));
    }
    #[cfg(feature = "chain-binding")]
    #[tokio::test]
    async fn http_callout_rejects_before_dispatch() {
        use std::time::{Duration, Instant};
        let mut context = ManagedWebSocketContext::new(Uri::from_static("/"), None);
        let request = crate::SubRequest {
            method: http::Method::POST,
            uri: Uri::from_static("/"),
            headers: http::HeaderMap::new(),
            body: Bytes::from_static(b"body"),
        };
        let future = Instant::now() + Duration::from_secs(30);
        for (limit, deadline, expected) in [
            (3, future, "managed WebSocket HTTP request exceeds its body limit"),
            (4, future, "managed WebSocket has no outbound HTTP chain"),
            (
                4,
                Instant::now() - Duration::from_secs(1),
                "managed WebSocket HTTP deadline elapsed",
            ),
        ] {
            let Err(error) = context.send_http(&request, limit, 1024, deadline).await else {
                unreachable!("callout should have been rejected");
            };
            assert_eq!(error.to_string(), expected);
        }
        let (sender, receiver) = tokio::sync::watch::channel(());
        context.attach_close_receiver(receiver);
        drop(sender);
        let Err(error) = context.send_http(&request, 4, 1024, future).await else {
            unreachable!("closed session should reject the callout");
        };
        assert!(error.is::<SessionClosed>());
    }
}
