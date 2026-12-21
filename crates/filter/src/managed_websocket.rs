// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Filter-facing contracts for locally managed WebSocket sessions.

use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http::Uri;
use praxis_core::config::ManagedWebSocketLimits;

use crate::{AuthenticatedIdentity, FilterError, Rejection};

/// Immutable request metadata projected by the downstream protocol before takeover.
pub struct ManagedWebSocketContext {
    /// Approved request target.
    target: Uri,
    /// Identity established by authentication filters, when present.
    identity: Option<AuthenticatedIdentity>,
    /// Absolute session cutoff shared with the transport driver.
    session_deadline: Instant,
    /// Budget for each application operation.
    operation_timeout: Duration,
    /// Outbound chain of the accepted claimant.
    #[cfg(feature = "chain-binding")]
    outbound_http: Option<crate::OutboundHttpClient>,
    /// Notification that the session is ending.
    closing: Option<tokio::sync::watch::Receiver<()>>,
}

impl ManagedWebSocketContext {
    /// Build the context with the default session and operation limits.
    #[must_use]
    pub fn new(target: Uri, identity: Option<AuthenticatedIdentity>) -> Self {
        Self::with_limits(target, identity, ManagedWebSocketLimits::default())
    }

    /// Build the context and start the session lifetime set by the listener.
    #[must_use]
    pub fn with_limits(target: Uri, identity: Option<AuthenticatedIdentity>, limits: ManagedWebSocketLimits) -> Self {
        Self {
            target,
            identity,
            session_deadline: deadline_after(Duration::from_secs(limits.session_timeout_secs.get())),
            operation_timeout: Duration::from_secs(limits.operation_timeout_secs.get()),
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
    /// Pass the [operation deadline](Self::operation_deadline) taken when the
    /// operation started. A later `deadline` is capped by the listener's
    /// operation limit and session expiry. The caller must race streaming body
    /// consumption and downstream delivery against the same deadline and
    /// [session closure](Self::closed).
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
        deadline: Instant,
    ) -> Result<crate::OutboundHttpOutcome, FilterError> {
        let deadline = deadline.min(self.operation_deadline());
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

    /// Return the absolute time at which the driver ends the session.
    #[must_use]
    pub const fn session_deadline(&self) -> Instant {
        self.session_deadline
    }

    /// Start an operation budget and return its absolute deadline, capped by
    /// session expiry.
    ///
    /// Call this once per operation and use the result for dispatch,
    /// streaming, and delivery. Each call starts a new budget.
    #[must_use]
    pub fn operation_deadline(&self) -> Instant {
        deadline_after(self.operation_timeout).min(self.session_deadline)
    }

    /// Wait until the driver ends the session. Race this against the entire
    /// operation, including dispatch and streaming, so cancellation drops it.
    ///
    /// After this resolves, the application has a short, bounded interval to
    /// finish cleanup and return before the driver drops it.
    pub async fn closed(&self) {
        if let Some(closing) = &self.closing {
            let _closed = closing.clone().changed().await;
        } else {
            std::future::pending::<()>().await;
        }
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

/// Return the instant `timeout` from now on the runtime's clock.
fn deadline_after(timeout: Duration) -> Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(timeout).unwrap_or(now).into_std()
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

    /// Deliver a message within the same operation budget as the upstream work.
    /// The protocol relay drops expired queued messages and closes the transport
    /// if it cannot finish an in-progress frame by the deadline.
    ///
    /// # Errors
    /// Returns an error on timeout, rejection or transport failure.
    async fn send_until(&mut self, message: ManagedWebSocketMessage, deadline: Instant) -> Result<(), FilterError> {
        tokio::time::timeout_at(deadline.into(), self.send(message)).await?
    }
}

/// An owned application selected during handshake admission.
#[async_trait]
pub trait ManagedWebSocketApplication: Send + 'static {
    /// Run after the protocol layer commits the upgrade.
    ///
    /// When the session ends first, [`ManagedWebSocketContext::closed`]
    /// resolves and message I/O stops. Cancel outstanding work and return
    /// promptly: the driver drops the application when its cleanup interval
    /// elapses.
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

    #[tokio::test]
    async fn existing_filters_do_not_claim_websockets() {
        let context = ManagedWebSocketContext::new(Uri::from_static("/v1/responses"), None);
        assert!(!HttpOnly.can_claim_managed_websocket());
        assert!(matches!(
            HttpOnly.on_managed_websocket(&context).await,
            ManagedWebSocketDecision::Pass
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn session_expiry_caps_operation_deadlines() {
        let started = tokio::time::Instant::now().into_std();
        let context = ManagedWebSocketContext::with_limits(Uri::from_static("/"), None, limits(10, 4));
        assert_eq!(context.session_deadline() - started, Duration::from_secs(10));
        assert_eq!(context.operation_deadline() - started, Duration::from_secs(4));
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(context.operation_deadline() - started, Duration::from_secs(9));
        tokio::time::advance(Duration::from_secs(3)).await;
        assert_eq!(context.operation_deadline(), context.session_deadline());
    }

    #[cfg(feature = "chain-binding")]
    #[tokio::test(start_paused = true)]
    async fn http_callout_cannot_outlive_the_session() {
        let context = ManagedWebSocketContext::with_limits(Uri::from_static("/"), None, limits(1, 300));
        tokio::time::advance(Duration::from_secs(2)).await;
        let request = crate::SubRequest {
            method: http::Method::POST,
            uri: Uri::from_static("/"),
            headers: http::HeaderMap::new(),
            body: Bytes::new(),
        };
        let late = deadline_after(Duration::from_secs(30));
        let Err(error) = context.send_http(&request, 0, 1024, late).await else {
            unreachable!("expired session should reject the callout");
        };
        assert_eq!(error.to_string(), "managed WebSocket HTTP deadline elapsed");
    }

    #[cfg(feature = "chain-binding")]
    #[tokio::test]
    async fn http_callout_rejects_before_dispatch() {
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

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Limits with the given session and operation budgets in seconds.
    #[expect(clippy::unwrap_used, reason = "fixture limits must be valid")]
    fn limits(session: u64, operation: u64) -> ManagedWebSocketLimits {
        let yaml = format!("{{session_timeout_secs: {session}, operation_timeout_secs: {operation}}}");
        serde_yaml::from_str(&yaml).unwrap()
    }
}
