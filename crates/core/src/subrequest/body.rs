// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Response body streaming and session disposal utilities.
//!
//! Handles streaming response bodies from sub-request exchanges with
//! per-chunk metrics and protocol-aware session cleanup. Whether an
//! abnormally ended session can give anything back to the pool (a
//! multiplexed stream can, a corrupted H1 connection cannot) is the
//! backend's call, made inside [`Connector::release`].
//!
//! [`Connector::release`]: crate::egress::Connector::release

use std::time::Duration;

use bytes::Bytes;
use metrics::{counter, histogram};
use tracing::{Instrument as _, debug, warn};

use super::{
    internals::{
        SUBREQUEST_POOL_RELEASE_TIMEOUTS_TOTAL, SUBREQUEST_STREAM_BYTES_TOTAL, SUBREQUEST_STREAM_DURATION_SECONDS,
        SUBREQUEST_STREAMS_TOTAL, SubRequestConnector, transport_error,
    },
    types::{SubRequestError, SubResponseBody},
};
use crate::egress::{Completion, Connector, Session as _};

// -----------------------------------------------------------------------------
// SubResponseBody
// -----------------------------------------------------------------------------

impl<C: Connector> SubResponseBody<C> {
    /// Create a body in the completed state (for header-time completion).
    pub(super) fn new_done() -> Self {
        Self {
            session: None,
            connector: None,
            permit: None,
            client_span: tracing::Span::none(),
            read_timeout: None,
            idle_timeout: Duration::from_secs(30),
            stream_deadline: None,
            max_total_bytes: None,
            received_bytes: 0,
            chunk_count: 0,
            stream_started_at: tokio::time::Instant::now(),
            done: true,
        }
    }

    /// Whether this body has completed (EOF, error, or cancel).
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Total bytes received so far.
    pub fn received_bytes(&self) -> usize {
        self.received_bytes
    }

    /// Number of chunks received so far.
    pub fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    /// Cap the next per-chunk read wait at `timeout`.
    ///
    /// Dispatch snapshots the peer `read_timeout` into this body. A
    /// response-body filter can recap leftover budget on `ctx.upstream`;
    /// the streaming executor then copies that cap here so the next
    /// [`next_chunk`](Self::next_chunk) uses remaining time instead of
    /// restarting the original per-read timer.
    pub fn cap_read_timeout(&mut self, timeout: Duration) {
        self.read_timeout = Some(self.read_timeout.map_or(timeout, |existing| existing.min(timeout)));
    }

    /// Tighten the absolute stream deadline.
    ///
    /// Response-body filters can publish a monotonic deadline through
    /// `HttpFilterContext::cap_stream_deadline`;
    /// the streaming executor copies it here so every later
    /// [`next_chunk`](Self::next_chunk) checks elapsed time before waiting,
    /// even when downstream backpressure delays the next upstream poll.
    pub fn cap_stream_deadline(&mut self, deadline: tokio::time::Instant) {
        self.stream_deadline = Some(match self.stream_deadline {
            Some(existing) => existing.min(deadline),
            None => deadline,
        });
    }

    /// The absolute stream deadline this body enforces, after every cap.
    #[must_use]
    pub const fn stream_deadline(&self) -> Option<tokio::time::Instant> {
        self.stream_deadline
    }

    /// Pull the next body chunk from the upstream.
    ///
    /// Returns:
    /// - `Ok(Some(chunk))` — a data chunk.
    /// - `Ok(None)` — clean EOF; the session has been released to the pool.
    ///
    /// # Errors
    ///
    /// - `Err(StreamIdleTimeout)` — upstream stalled for `idle_timeout`.
    /// - `Err(DeadlineExceeded)` — `max_stream_duration` expired.
    /// - `Err(ResponseTooLarge)` — cumulative bytes exceeded `max_total_bytes`.
    /// - `Err(Io)` — transport error or unclean EOF.
    ///
    /// # Panics
    ///
    /// Panics if the session is `None` when `done` is `false` (internal
    /// invariant violation).
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, SubRequestError> {
        let client_span = std::mem::replace(&mut self.client_span, tracing::Span::none());
        let result = self.next_chunk_inner().instrument(client_span.clone()).await;
        if result.is_err() {
            super::client::record_subrequest_client_error(&client_span, "subrequest_body");
        }
        if !self.done {
            self.client_span = client_span;
        }
        result
    }

    /// Read one body chunk while the sub-request client span is active.
    #[expect(clippy::too_many_lines, reason = "inline chunk read and deadline enforcement")]
    #[expect(
        clippy::expect_used,
        reason = "session is an invariant: None only when done=true; caller checked !done"
    )]
    async fn next_chunk_inner(&mut self) -> Result<Option<Bytes>, SubRequestError> {
        if self.done {
            return Ok(None);
        }

        // Check the stream deadline before reading; one clock reading
        // serves both the check and the remaining-budget computation.
        let mut deadline_remaining = None;
        if let Some(deadline) = self.stream_deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                self.shutdown_and_done("deadline_exceeded").await;
                return Err(SubRequestError::DeadlineExceeded);
            }
            deadline_remaining = Some(remaining);
        }

        let session = self.session.as_mut().expect("session must be present when not done");

        // Compute effective timeout: min(read_timeout, idle_timeout, remaining stream deadline).
        let mut effective_timeout = self.idle_timeout;
        if let Some(rt) = self.read_timeout {
            effective_timeout = effective_timeout.min(rt);
        }
        if let Some(remaining) = deadline_remaining {
            effective_timeout = effective_timeout.min(remaining);
        }

        // Read one chunk with timeout.
        let read_result = tokio::time::timeout(effective_timeout, session.read_response_body()).await;

        match read_result {
            Ok(Ok(Some(chunk))) => {
                self.received_bytes = self.received_bytes.saturating_add(chunk.len());
                self.chunk_count = self.chunk_count.saturating_add(1);

                // Check byte limit.
                if let Some(limit) = self.max_total_bytes
                    && self.received_bytes > limit
                {
                    self.shutdown_and_done("byte_limit").await;
                    return Err(SubRequestError::ResponseTooLarge {
                        actual: self.received_bytes,
                        limit,
                    });
                }

                // Check for immediate completion after this chunk.
                match self.session.as_mut().expect("session present").completion() {
                    Ok(Completion::Finished) => self.release_session().await,
                    Ok(Completion::Incomplete) => {},
                    Err(err) => {
                        self.shutdown_and_done("h2_error").await;
                        return Err(transport_error(err, None));
                    },
                }

                Ok(Some(chunk))
            },
            Ok(Ok(None)) => {
                // Drain terminal trailers before completion so HTTP/2 streams
                // that end with a trailer block finish cleanly. A public
                // streaming accessor for these trailers is deferred (#1740).
                // Pace the wait with the same budget as body chunks: after
                // `clear_read_timeout`, Pingora H2 has no transport timer.
                match tokio::time::timeout(effective_timeout, session.read_response_trailers()).await {
                    Ok(Ok(_)) => {},
                    Ok(Err(err)) => {
                        self.shutdown_and_done("io_error").await;
                        return Err(transport_error(err, None));
                    },
                    Err(_elapsed) => {
                        return self.timeout_after_wait().await;
                    },
                }
                match session.completion() {
                    Ok(Completion::Finished) => {
                        self.release_session().await;
                        Ok(None)
                    },
                    Ok(Completion::Incomplete) => {
                        self.shutdown_and_done("io_error").await;
                        Err(SubRequestError::Io("upstream closed without clean EOF".to_owned()))
                    },
                    Err(err) => {
                        self.shutdown_and_done("io_error").await;
                        Err(transport_error(err, None))
                    },
                }
            },
            Ok(Err(err)) => {
                self.shutdown_and_done("io_error").await;
                Err(transport_error(err, None))
            },
            Err(_elapsed) => self.timeout_after_wait().await,
        }
    }

    /// Classify a timed-out body or trailer wait into deadline / read / idle.
    async fn timeout_after_wait(&mut self) -> Result<Option<Bytes>, SubRequestError> {
        if let Some(deadline) = self.stream_deadline
            && tokio::time::Instant::now() >= deadline
        {
            self.shutdown_and_done("deadline_exceeded").await;
            return Err(SubRequestError::DeadlineExceeded);
        }
        if let Some(rt) = self.read_timeout
            && rt < self.idle_timeout
        {
            self.shutdown_and_done("read_timeout").await;
            return Err(SubRequestError::Io("upstream read timeout".to_owned()));
        }
        let idle_timeout = self.idle_timeout;
        self.shutdown_and_done("idle_timeout").await;
        Err(SubRequestError::StreamIdleTimeout { idle_timeout })
    }

    /// Shut down the session and mark the body as done.
    ///
    /// `done` is set before the first `.await`, so cancellation of
    /// the cleanup future leaves the body in a valid terminal state.
    /// Cancellation drops the owned session and admission permit.
    async fn shutdown_and_done(&mut self, termination: &'static str) {
        debug!(
            termination,
            duration_s = self.stream_started_at.elapsed().as_secs_f64(),
            bytes = self.received_bytes,
            chunks = self.chunk_count,
            "sub-request: stream terminated"
        );
        self.record_stream_metrics(termination);
        self.done = true;
        if let Some(session) = self.session.take() {
            let permit = self.permit.take();
            let connector = self.connector.take();
            let deadline = self.stream_deadline;
            let cleanup = async move {
                let _permit = permit;
                let _result = finish_within_deadline(deadline, dispose_abnormal(session, connector.as_ref())).await;
            };
            // The original termination remains authoritative if cleanup stalls.
            Box::pin(cleanup).await;
        }
        self.connector.take();
    }

    /// Release the session to the connection pool and mark done.
    ///
    /// `done` is set before the first `.await`, so cancellation of
    /// the release future leaves the body in a valid terminal state.
    /// Cancellation drops the owned session and admission permit.
    async fn release_session(&mut self) {
        self.done = true;
        let session = self.session.take();
        let connector = self.connector.take();
        let _permit = self.permit.take();
        let deadline = self.stream_deadline;
        let mut metrics = ReleaseMetrics {
            body: self,
            termination: "cancel",
        };
        let result = if let (Some(session), Some(connector)) = (session, connector) {
            let release = Box::pin(connector.inner.release(session, true));
            finish_within_deadline(deadline, release).await
        } else {
            Ok(())
        };
        if result.is_err() {
            counter!(SUBREQUEST_POOL_RELEASE_TIMEOUTS_TOTAL).increment(1);
        }
        metrics.termination = "eof";
        debug!(
            release_timed_out = result.is_err(),
            duration_s = metrics.body.stream_started_at.elapsed().as_secs_f64(),
            bytes = metrics.body.received_bytes,
            chunks = metrics.body.chunk_count,
            "sub-request: stream release finished"
        );
        drop(metrics);
    }

    /// Explicitly cancel the streaming response.
    ///
    /// Shuts down the upstream session and releases the admission
    /// permit. Consumes `self`. No-op if the body is already done
    /// (EOF, error, or prior cancel).
    pub async fn cancel(mut self) {
        if !self.done {
            self.shutdown_and_done("cancel").await;
        }
    }

    /// End the stream because the caller's deadline fired.
    ///
    /// Records the same termination and CLIENT span error as a read that
    /// reaches the stream deadline, unlike [`cancel`](Self::cancel). No-op
    /// if the body is already done.
    pub async fn expire(mut self) {
        if !self.done {
            super::client::record_subrequest_client_error(&self.client_span, "subrequest_body");
            self.shutdown_and_done("deadline_exceeded").await;
        }
    }

    /// Record stream termination metrics.
    fn record_stream_metrics(&self, termination: &'static str) {
        let elapsed = self.stream_started_at.elapsed().as_secs_f64();
        counter!(
            SUBREQUEST_STREAMS_TOTAL,
            "termination" => termination,
        )
        .increment(1);
        histogram!(SUBREQUEST_STREAM_DURATION_SECONDS).record(elapsed);
        counter!(SUBREQUEST_STREAM_BYTES_TOTAL).increment(u64::try_from(self.received_bytes).unwrap_or(u64::MAX));
    }
}

impl<C: Connector> Drop for SubResponseBody<C> {
    fn drop(&mut self) {
        if self.done || self.session.is_none() {
            return;
        }
        warn!(
            duration_s = self.stream_started_at.elapsed().as_secs_f64(),
            bytes = self.received_bytes,
            chunks = self.chunk_count,
            "sub-request: stream dropped without cancel"
        );
        self.record_stream_metrics("drop");
        let Some(session) = self.session.take() else {
            return;
        };
        let connector = self.connector.take();
        let permit = self.permit.take();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let deadline = self.stream_deadline;
            handle.spawn(async move {
                let cleanup = Box::pin(dispose_abnormal(session, connector.as_ref()));
                let _result = finish_within_deadline(deadline, cleanup).await;
                drop(permit);
            });
        }
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Record one terminal outcome even when a caller cancels during pool release.
struct ReleaseMetrics<'body, C: Connector> {
    /// Body with final byte and duration counters.
    body: &'body mut SubResponseBody<C>,
    /// Cancellation until the release future returns a terminal outcome.
    termination: &'static str,
}

impl<C: Connector> Drop for ReleaseMetrics<'_, C> {
    fn drop(&mut self) {
        self.body.record_stream_metrics(self.termination);
    }
}

/// Bound connector cleanup by the stream lifetime even after the last body read.
async fn finish_within_deadline(
    deadline: Option<tokio::time::Instant>,
    cleanup: impl Future<Output = ()>,
) -> Result<(), SubRequestError> {
    if let Some(deadline) = deadline {
        tokio::time::timeout_at(deadline, cleanup)
            .await
            .map_err(|_elapsed| SubRequestError::DeadlineExceeded)
    } else {
        cleanup.await;
        Ok(())
    }
}

/// Dispose of a session after abnormal termination (cancel, timeout,
/// error): hand it back to its connector without keepalive, so the backend
/// decides what survives, or shut it down outright when no connector is
/// left to take it.
async fn dispose_abnormal<C: Connector>(mut session: C::Session, connector: Option<&SubRequestConnector<C>>) {
    match connector {
        Some(connector) => connector.inner.release(session, false).await,
        None => session.shutdown().await,
    }
}
