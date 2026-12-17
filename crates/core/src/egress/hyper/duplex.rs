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
use http::{Request, Response};
use http_body_util::BodyExt as _;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tokio::time::Instant;

use super::{
    HyperConnector, Shared,
    body::RequestBody,
    connection::{Connection, Exchange, SetupTimeouts, dial},
    describe,
    pool::PoolKey,
};
use crate::{
    config::UpstreamHttpVersion,
    egress::{EgressError, PeerSpec},
};

/// Dispatch a single request with incremental upload and download.
pub(super) async fn send<B>(
    connector: &HyperConnector,
    peer: &PeerSpec,
    request: Request<B>,
    timeout: Duration,
) -> Result<Response<DuplexBody>, EgressError>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    validate(peer)?;
    let mut guard = tokio::time::timeout(timeout, acquire(connector, peer, timeout))
        .await
        .map_err(|_elapsed| EgressError::Connect("HTTP/2 connection setup timed out".into()))??;
    let request = request.map(|body| {
        RequestBody::Streaming(
            Upload {
                body: Box::pin(body),
                complete: Arc::clone(&guard.uploaded),
                has_data: Arc::clone(&guard.has_data),
            }
            .boxed_unsync(),
        )
    });
    let connection = guard.connection.as_mut().ok_or(EgressError::Unavailable)?;
    let response = connection
        .send(request)
        .await
        .map_err(|error| EgressError::Io(describe(&error)))?;
    Ok(response.map(|body| {
        let mut body = DuplexBody {
            body,
            guard: Some(guard),
        };
        body.finish_if_ended();
        body
    }))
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
    /// Taken only when both bodies ended cleanly and the connection is pooled.
    connection: Option<Connection>,
    /// Tracks the connection's active exchange and idle timeout.
    exchange: Option<Exchange>,
    /// Separates duplex connections from multiplexed HTTP exchanges.
    key: PoolKey,
    /// Pool and TLS cache shared with this client's other calls.
    pool: Arc<Shared>,
    /// EOF observed by hyper's request-body consumer.
    uploaded: Arc<AtomicBool>,
    /// Any DATA frame makes transport-level write completion unobservable to hyper.
    has_data: Arc<AtomicBool>,
}

impl Lease {
    /// Reuse only an empty, completely finished exchange; close all DATA uploads.
    fn finish(mut self, clean: bool) {
        if clean
            && self.uploaded.load(Ordering::Acquire)
            && !self.has_data.load(Ordering::Acquire)
            && let Some(connection) = self.connection.take()
        {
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

/// Tracks source EOF separately from the lifetime of hyper's queued data.
struct Upload<B> {
    /// The caller's incremental message encoder.
    body: Pin<Box<B>>,
    /// Shared with the response's connection lease.
    complete: Arc<AtomicBool>,
    /// DATA may remain in h2's copied write buffer after its source is dropped.
    has_data: Arc<AtomicBool>,
}

impl<B> Body for Upload<B>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let result = this.body.as_mut().poll_frame(cx);
        if !matches!(result, Poll::Ready(Some(Err(_))))
            && (matches!(result, Poll::Ready(None)) || this.body.is_end_stream())
        {
            this.complete.store(true, Ordering::Release);
        }
        result.map(|next| {
            next.map(|item| {
                item.map(|frame| {
                    frame.map_data(|bytes| {
                        this.has_data.store(true, Ordering::Release);
                        bytes
                    })
                })
                .map_err(Into::into)
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        let ended = self.body.is_end_stream();
        if ended {
            self.complete.store(true, Ordering::Release);
        }
        ended
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Reserve a connection before waiting on HTTP/2 readiness, so cancellation closes it.
async fn acquire(connector: &HyperConnector, peer: &PeerSpec, timeout: Duration) -> Result<Lease, EgressError> {
    let pool = Arc::clone(connector.shared.as_ref().ok_or(EgressError::Unavailable)?);
    let key = PoolKey::exclusive(peer);
    let pooled = pool.pool().checkout_exclusive(&key, Instant::now());
    let connection = match pooled {
        Some(connection) => connection,
        None => Box::pin(dial(peer, &pool.tls, SetupTimeouts::new(&peer.connection, timeout))).await?,
    };
    let exchange = connection.begin_exchange(peer.connection.idle_timeout);
    let mut lease = Lease {
        connection: Some(connection),
        exchange: Some(exchange),
        key,
        pool,
        uploaded: Arc::new(AtomicBool::new(false)),
        has_data: Arc::new(AtomicBool::new(false)),
    };
    lease
        .connection
        .as_mut()
        .ok_or(EgressError::Unavailable)?
        .ready()
        .await
        .map_err(|error| EgressError::Io(describe(&error)))?;
    Ok(lease)
}

/// Refuse unsupported policies before opening a socket.
fn validate(peer: &PeerSpec) -> Result<(), EgressError> {
    if peer.connection.http_version != UpstreamHttpVersion::H2
        || peer.connection.read_timeout.is_some()
        || peer.connection.write_timeout.is_some()
    {
        return Err(EgressError::InvalidRequest(
            "duplex requires http.version: h2 and no read/write timeout".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
