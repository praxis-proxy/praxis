// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Direct streaming bodies with exclusive leases on the existing HTTP/2 pool.

use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Request, Response};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tokio::time::Instant;

use super::{
    HyperConnector, Shared,
    body::RequestBody,
    connection::{Connection, Exchange, SetupTimeouts, dial_with_setup_mapping},
    describe,
    pool::PoolKey,
};
use crate::{
    config::UpstreamHttpVersion,
    egress::{EgressError, PeerSpec},
};

/// A duplex failure that retains a Hyper error for callers that classify it.
#[derive(Debug, thiserror::Error)]
#[error("{kind}")]
pub struct DuplexError {
    /// Praxis's transport classification for health reporting.
    kind: EgressError,
    /// Hyper can turn a local upload error into a non-user HTTP/2 reset.
    local_upload: bool,
    /// Hyper's error chain, retained for gRPC status classification.
    #[source]
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl DuplexError {
    /// Return the Praxis transport classification.
    pub fn kind(&self) -> &EgressError {
        &self.kind
    }

    /// Count transport failures, excluding local setup and application upload errors.
    pub fn is_peer_failure(&self) -> bool {
        !self.local_upload
            && matches!(
                self.kind,
                EgressError::Connect(_) | EgressError::Io(_) | EgressError::Aborted(_) | EgressError::Refused(_)
            )
    }

    /// Preserve the original error and whether the caller's body failed first.
    fn hyper(source: hyper::Error, upload_failed: bool) -> Self {
        Self {
            kind: EgressError::Io(describe(&source)),
            local_upload: upload_failed || source.is_user(),
            source: Some(Box::new(source)),
        }
    }
}

impl From<EgressError> for DuplexError {
    fn from(kind: EgressError) -> Self {
        Self {
            kind,
            local_upload: false,
            source: None,
        }
    }
}

/// Dispatch a single request with incremental upload and download.
pub(super) async fn send<B>(
    connector: &HyperConnector,
    peer: &PeerSpec,
    request: Request<B>,
    deadline: Instant,
) -> Result<Response<DuplexBody>, DuplexError>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let reusable = request.body().is_end_stream();
    validate(peer, request.method())?;
    let remaining = setup_remaining(deadline)?;
    let guard = tokio::time::timeout_at(deadline, acquire(connector, peer, remaining, reusable))
        .await
        .map_err(|_elapsed| EgressError::Connect("HTTP/2 connection setup timed out".into()))??;
    let failed = Arc::new(AtomicBool::new(false));
    let request = request.map(|body| tracked_upload(body, Arc::clone(&failed)));
    let mut guard = guard.for_dispatch(deadline)?;
    let connection = guard.connection.as_mut().ok_or(EgressError::Unavailable)?;
    let response = connection
        .send(request)
        .await
        .map_err(|error| DuplexError::hyper(error, failed.load(Ordering::Acquire)))?;
    Ok(response.map(|body| {
        let mut body = DuplexBody {
            body,
            guard: Some(guard),
        };
        body.finish_if_ended();
        body
    }))
}

/// Record application errors before Hyper can replace them with a reset.
fn tracked_upload<B>(body: B, failed: Arc<AtomicBool>) -> RequestBody
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let upload = body.map_err(move |error| {
        failed.store(true, Ordering::Release);
        error.into()
    });
    RequestBody::Streaming(upload.boxed_unsync())
}

/// Expiry before dispatch is local and must leave peer health unchanged.
fn setup_remaining(deadline: Instant) -> Result<Duration, DuplexError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(EgressError::InvalidRequest("duplex setup timed out before dispatch".into()).into());
    }
    Ok(remaining)
}

/// A response retaining exclusive ownership of its HTTP/2 connection.
pub struct DuplexBody {
    /// Frames including terminal gRPC trailers.
    body: Incoming,
    /// Cancellation closes this connection, never another RPC's connection.
    guard: Option<Lease>,
}

impl Body for DuplexBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.body).poll_frame(cx);
        if (matches!(result, Poll::Ready(None | Some(Err(_)))) || this.body.is_end_stream())
            && let Some(guard) = this.guard.take()
        {
            guard.finish(!matches!(result, Poll::Ready(Some(Err(_)))));
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl DuplexBody {
    /// Release an already-ended response before a caller can discard its body.
    fn finish_if_ended(&mut self) {
        if self.body.is_end_stream()
            && let Some(guard) = self.guard.take()
        {
            guard.finish(true);
        }
    }
}

/// One exclusively checked-out connection, reclaimed on every exit path.
struct Lease {
    /// Taken only when returning an unused or clean connection to the pool.
    connection: Option<Connection>,
    /// Tracks the connection's active exchange and idle timeout.
    exchange: Option<Exchange>,
    /// Separates duplex connections from multiplexed HTTP exchanges.
    key: PoolKey,
    /// Pool and TLS cache shared with this client's other calls.
    pool: Arc<Shared>,
    /// Reuse is safe only when the initial request headers carried `END_STREAM`.
    reusable: bool,
}

impl Lease {
    /// A ready connection can win the timeout on a late poll. Before send,
    /// even a streaming body has put no frames on this connection.
    fn for_dispatch(self, deadline: Instant) -> Result<Self, DuplexError> {
        if let Err(error) = setup_remaining(deadline) {
            self.recycle();
            return Err(error);
        }
        Ok(self)
    }

    /// After dispatch, only requests that ended in their initial headers can be reused.
    fn finish(self, clean: bool) {
        if clean && self.reusable {
            self.recycle();
        }
    }

    /// Drop the active exchange before handing the socket to another caller.
    fn recycle(mut self) {
        if let Some(connection) = self.connection.take() {
            self.exchange.take();
            self.pool.pool().put(self.key.clone(), connection);
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(connection) = &self.connection {
            connection.close();
        }
    }
}

/// Reserve a connection before waiting on HTTP/2 readiness, so cancellation closes it.
async fn acquire(
    connector: &HyperConnector,
    peer: &PeerSpec,
    timeout: Duration,
    reusable: bool,
) -> Result<Lease, DuplexError> {
    let pool = Arc::clone(connector.shared.as_ref().ok_or(EgressError::Unavailable)?);
    let key = PoolKey::exclusive(peer);
    let pooled = pool.pool().checkout_exclusive(&key, Instant::now());
    let connection = if let Some(connection) = pooled {
        connection
    } else {
        let timeouts = SetupTimeouts::new(&peer.connection, timeout);
        Box::pin(dial_with_setup_mapping(peer, &pool.tls, timeouts, local_setup_error)).await?
    };
    let exchange = connection.begin_exchange(peer.connection.idle_timeout);
    let mut lease = Lease {
        connection: Some(connection),
        exchange: Some(exchange),
        key,
        pool,
        reusable,
    };
    lease
        .connection
        .as_mut()
        .ok_or(EgressError::Unavailable)?
        .ready()
        .await
        .map_err(|error| DuplexError::hyper(error, false))?;
    Ok(lease)
}

/// Refuse unsupported policies before opening a socket.
fn validate(peer: &PeerSpec, method: &Method) -> Result<(), EgressError> {
    if *method == Method::CONNECT {
        return Err(EgressError::InvalidRequest("duplex does not support CONNECT".into()));
    }
    if peer.connection.http_version != UpstreamHttpVersion::H2
        || peer.connection.read_timeout.is_some()
        || peer.connection.write_timeout.is_some()
    {
        return Err(EgressError::InvalidRequest(
            "duplex requires http.version: h2 and no read/write timeout".into(),
        ));
    }
    if peer.tls {
        super::tls::server_name(peer).map_err(local_setup_error)?;
    }
    Ok(())
}

/// No socket was opened, so a local TLS error cannot reflect peer health.
fn local_setup_error(error: EgressError) -> EgressError {
    if let EgressError::Connect(message) = error {
        EgressError::InvalidRequest(message)
    } else {
        error
    }
}

#[cfg(test)]
mod tests;
