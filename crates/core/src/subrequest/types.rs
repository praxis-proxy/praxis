// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Public request and response types for sub-request exchanges.
//!
//! Defines [`SubRequest`] and [`SubResponse`] for buffered exchanges,
//! [`StreamingSubResponse`] for streaming responses, and
//! [`SubRequestError`] for execution failures. Reserved headers
//! (`x-praxis-*`, `x-ext-protocol-*`, `x-ext-agent-*`) are
//! automatically stripped from outbound requests; use
//! [`FrameworkHeaders`] to inject metadata that survives sanitization.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::HeaderMap;
use thiserror::Error;
use tokio::sync::OwnedSemaphorePermit;

use super::internals::SubRequestConnector;
use crate::{backend, egress::Connector};

/// Per-exchange evidence that the transport dispatched the request.
///
/// Create a fresh witness for each attempt. Clones observe the same attempt,
/// including after its future is cancelled. A true value does not prove that
/// the backend processed the request; it preserves that possibility after a
/// response read fails. Validation, connection admission and failed dials leave
/// it false. Upload admission retains any head already dispatched.
///
/// It also keeps how an HTTP/2 exchange failed ([`ExchangeFailure`]), which
/// [`SubRequestError::Io`] does not carry: for a buffered exchange, through
/// the whole response; for a streaming one, up to its response head. Errors
/// from a streaming body after that are not recorded.
#[derive(Clone, Debug, Default)]
pub struct RequestProgress(Arc<Witness>);

/// The shared state behind a [`RequestProgress`].
#[derive(Debug, Default)]
struct Witness {
    /// 0 before dialing, 1 once dialing started.
    stage: AtomicU8,
    /// Shared with the backend that owns the request dispatch boundary.
    dispatched: Arc<AtomicBool>,
    /// 0 for none, then [`ExchangeFailure::Refused`] (1) or `Aborted` (2).
    failure: AtomicU8,
    /// Optional callout-wide counter incremented when dialing starts.
    dial_counter: Option<Arc<AtomicU32>>,
    /// When dialing started.
    dial_start: OnceLock<Instant>,
}

impl RequestProgress {
    /// Fresh progress that also increments `dial_counter` when dialing starts.
    ///
    /// Circuit and admission rejections leave the counter unchanged because
    /// dialing is marked only after those checks. Cancellation after dial start
    /// still preserves the increment.
    #[must_use]
    pub fn with_dial_counter(dial_counter: Arc<AtomicU32>) -> Self {
        Self(Arc::new(Witness {
            dial_counter: Some(dial_counter),
            ..Witness::default()
        }))
    }

    /// Whether this attempt reached the backend's request dispatch boundary.
    #[must_use]
    pub fn forwarded(&self) -> bool {
        self.0.dispatched.load(Ordering::Acquire)
    }

    /// Whether the transport began dialing after local admission.
    #[must_use]
    pub fn dial_started(&self) -> bool {
        self.0.stage.load(Ordering::Acquire) != 0
    }

    /// Time since the transport began dialing, zero when it has not.
    ///
    /// Waiting for local admission comes before the dial and is not included.
    #[must_use]
    pub fn since_dial_started(&self) -> Duration {
        self.0.dial_start.get().map_or(Duration::ZERO, Instant::elapsed)
    }

    /// How the exchange failed at the HTTP/2 layer, when it did.
    #[must_use]
    pub fn exchange_failure(&self) -> Option<ExchangeFailure> {
        match self.0.failure.load(Ordering::Acquire) {
            1 => Some(ExchangeFailure::Refused),
            2 => Some(ExchangeFailure::Aborted),
            _ => None,
        }
    }

    /// Record how the exchange failed at the HTTP/2 layer.
    pub fn record_exchange_failure(&self, failure: ExchangeFailure) {
        let code = match failure {
            ExchangeFailure::Refused => 1,
            ExchangeFailure::Aborted => 2,
        };
        self.0.failure.store(code, Ordering::Release);
    }

    /// Record the start of the connection attempt.
    pub(super) fn mark_dial_started(&self) {
        self.0.dial_start.get_or_init(Instant::now);
        if self.0.stage.swap(1, Ordering::AcqRel) == 0
            && let Some(counter) = &self.0.dial_counter
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Share the witness with the backend that owns the dispatch boundary.
    pub(super) fn dispatch_witness(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0.dispatched)
    }
}

/// How an HTTP/2 exchange failed, for deciding whether to replay it.
///
/// Reported as [`SubRequestError::Io`]; the class is kept on the attempt's
/// [`RequestProgress`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeFailure {
    /// The peer refused the stream (`REFUSED_STREAM`) without processing it.
    Refused,
    /// The peer may have acted on the request before the exchange failed.
    Aborted,
}

/// An outbound HTTP request for a sub-request exchange.
#[derive(Clone, Debug)]
pub struct SubRequest {
    /// HTTP method.
    pub method: http::Method,

    /// Request URI (path + query).
    pub uri: http::Uri,

    /// Request headers.
    ///
    /// Reserved headers (`x-praxis-*`, `x-ext-protocol-*`,
    /// `x-ext-agent-*`) are stripped by the executor before dispatch.
    /// Use [`FrameworkHeaders`] on
    /// [`super::SubRequestClient::execute`] to inject metadata that must
    /// survive sanitisation.
    pub headers: HeaderMap,

    /// Request body.
    pub body: Bytes,
}

/// The response from a sub-request exchange.
#[derive(Clone, Debug)]
pub struct SubResponse {
    /// HTTP status code.
    pub status: u16,

    /// Protocol version of the upstream response.
    pub version: http::Version,

    /// Response headers.
    pub headers: HeaderMap,

    /// Buffered response body.
    pub body: Bytes,

    /// Terminal trailers when the upstream sent a trailer block.
    ///
    /// `None` means the response ended without trailers, or the transport
    /// cannot surface them. `Some` is a received trailer block (possibly
    /// empty), boxed so the common no-trailer case stays pointer-sized.
    /// Never merged into [`Self::headers`]. Core does not interpret
    /// `grpc-status`; callers that need gRPC completion use
    /// [`crate::grpc::GrpcCompletion::from_headers`] on these trailers, and
    /// fall back to [`Self::headers`] for a Trailers-Only response.
    pub trailers: Option<Box<HeaderMap>>,
}

/// Reserved header for iterative-router loop prevention.
///
/// Uses the `x-praxis-*` reserved prefix so ingress rejects
/// client-spoofed values with 400. Injected by
/// [`FrameworkHeaders::set_depth`].
pub const DEPTH_HEADER: &str = "x-praxis-iterative-depth";

/// Framework metadata injected into sub-requests after sanitisation.
///
/// This typed struct replaces an open `HeaderMap` so that the executor
/// controls exactly which headers survive reserved-header stripping.
/// [`FrameworkHeaders::insert`] rejects transport-level and reserved
/// names; [`FrameworkHeaders::set_depth`] injects the trusted reserved
/// depth header.
#[derive(Clone, Debug, Default)]
pub struct FrameworkHeaders {
    /// Validated (name, value) pairs to inject.
    entries: Vec<(http::header::HeaderName, http::HeaderValue)>,
    /// Header names stripped from the outbound request after sanitisation.
    ///
    /// Applied before `entries` so a subsequent insert can replace an
    /// untrusted inbound value with a validated one.
    removals: Vec<http::header::HeaderName>,
}

impl FrameworkHeaders {
    /// Create an empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a header, returning `Err` if the name is transport-level
    /// or uses a reserved prefix (`x-praxis-*`, `x-ext-protocol-*`,
    /// `x-ext-agent-*`).
    ///
    /// # Errors
    ///
    /// Returns [`SubRequestError::InvalidRequest`] when the header
    /// name is forbidden.
    pub fn insert(&mut self, name: http::header::HeaderName, value: http::HeaderValue) -> Result<(), SubRequestError> {
        if super::internals::is_transport_header(&name) {
            return Err(SubRequestError::InvalidRequest(format!(
                "transport header `{name}` cannot be injected as framework metadata"
            )));
        }
        if crate::reserved_headers::is_reserved(name.as_str()) {
            return Err(SubRequestError::InvalidRequest(format!(
                "reserved header `{name}` cannot be injected as framework metadata"
            )));
        }
        self.entries.push((name, value));
        Ok(())
    }

    /// Set the iterative-router depth header.
    ///
    /// This is the only way to inject the reserved
    /// `x-praxis-iterative-depth` header. The value is
    /// formatted from `depth` and inserted unconditionally.
    pub fn set_depth(&mut self, depth: u8) {
        let value = http::HeaderValue::from(u16::from(depth));
        self.entries
            .push((http::header::HeaderName::from_static(DEPTH_HEADER), value));
    }

    /// Remove `name` from the outbound request after sanitisation.
    ///
    /// Removals are applied before inserts so a later [`Self::insert`] of the
    /// same name becomes the only outbound value.
    pub fn remove(&mut self, name: http::header::HeaderName) {
        self.removals.push(name);
    }

    /// Iterate over the validated entries.
    pub fn iter(&self) -> impl Iterator<Item = &(http::header::HeaderName, http::HeaderValue)> {
        self.entries.iter()
    }

    /// Iterate over header names scheduled for removal.
    pub fn removals(&self) -> impl Iterator<Item = &http::header::HeaderName> {
        self.removals.iter()
    }

    /// Whether no entries or removals have been added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.removals.is_empty()
    }
}

// -----------------------------------------------------------------------------
// SubRequestError
// -----------------------------------------------------------------------------

/// Errors from sub-request execution.
///
/// Typed so callers can map transport failures to appropriate HTTP
/// status codes without inspecting error strings.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SubRequestError {
    /// Failed to construct a valid request (bad headers, URI, etc.).
    #[error("sub-request construction error: {0}")]
    InvalidRequest(String),

    /// The concurrency admission semaphore timed out before a slot
    /// became available.
    #[error("sub-request admission timeout (all {max_connections} slots busy)")]
    AdmissionTimeout {
        /// Configured concurrency limit.
        max_connections: usize,
    },

    /// A connector that does not wait for admission found every slot busy.
    /// Nothing was sent.
    #[error("sub-request admission unavailable (all {max_connections} slots busy, not waiting)")]
    AdmissionUnavailable {
        /// Configured concurrency limit.
        max_connections: usize,
    },

    /// Failed to connect to the upstream.
    #[error("sub-request connect error: {0}")]
    Connect(String),

    /// Failed to write the request or read the response.
    #[error("sub-request I/O error: {0}")]
    Io(String),

    /// The overall deadline expired.
    #[error("sub-request deadline exceeded")]
    DeadlineExceeded,

    /// The upstream stopped sending data for longer than the idle timeout.
    #[error("sub-request stream idle timeout ({idle_timeout:?} with no data)")]
    StreamIdleTimeout {
        /// The configured idle timeout that was exceeded.
        idle_timeout: Duration,
    },

    /// The circuit breaker for the target peer is open.
    #[error("sub-request circuit open for peer {peer}")]
    CircuitOpen {
        /// Peer address whose circuit is open.
        peer: String,
    },

    /// Response body exceeded the size limit.
    #[error(
        "sub-request response body exceeded limit \
         ({actual} > {limit} bytes)"
    )]
    ResponseTooLarge {
        /// Actual bytes received before truncation.
        actual: usize,
        /// Configured limit.
        limit: usize,
    },
}

/// Failure while preparing or executing a bounded URL sub-request.
///
/// Values returned by [`super::SubRequestClient::execute_url`] do not display
/// the input URL or untrusted transport diagnostics. Address policy errors
/// retain their source for programmatic inspection without displaying it.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum UrlSubRequestError {
    /// URL parsing, resolution, or address validation failed.
    #[error(transparent)]
    Target(#[from] crate::connectivity::UrlTargetError),
    /// An exchange failed after target preparation.
    #[error(transparent)]
    Exchange(#[from] SubRequestError),
    /// The single operation deadline expired at any stage.
    #[error("URL sub-request deadline exceeded")]
    DeadlineExceeded,
}

// -----------------------------------------------------------------------------
// Streaming response types
// -----------------------------------------------------------------------------

/// Limits governing a streaming sub-request response body.
#[derive(Clone, Debug)]
pub struct StreamLimits {
    /// Maximum wait for the next upstream chunk. Applied per
    /// `next_chunk()` call. Required.
    pub idle_timeout: Duration,

    /// Optional absolute stream lifetime measured from header receipt.
    /// `None` means no duration limit.
    pub max_stream_duration: Option<Duration>,

    /// Optional cumulative byte limit across all chunks. The buffered
    /// `max_response_bytes` ceiling is not applied to streaming
    /// responses — only this explicit limit constrains the stream.
    /// `None` means no byte limit.
    pub max_total_bytes: Option<usize>,
}

/// A streaming sub-request response with headers and an opaque body handle.
///
/// The body handle owns the live transport session, admission permit,
/// and transport deadlines. It does not borrow `SubRequestClient`
/// or any other external state.
pub struct StreamingSubResponse<C: Connector = backend::Connector> {
    /// HTTP status code.
    pub status: u16,

    /// Response headers (sanitized).
    pub headers: HeaderMap,

    /// Opaque streaming body handle.
    pub body: SubResponseBody<C>,
}

/// Opaque handle to a streaming sub-request response body.
///
/// Pull-based: call [`next_chunk()`](Self::next_chunk) to receive
/// the next body chunk. Returns `Ok(None)` at clean EOF.
///
/// Owns the live transport session, admission permit, connector
/// (for session release), and all streaming deadlines.
pub struct SubResponseBody<C: Connector = backend::Connector> {
    /// HTTP client span kept active through streaming response completion.
    pub(super) client_span: tracing::Span,
    /// Live transport session.
    pub(super) session: Option<C::Session>,
    /// Connector for session release.
    pub(super) connector: Option<SubRequestConnector<C>>,
    /// Admission permit.
    pub(super) permit: Option<OwnedSemaphorePermit>,
    /// Operator-configured per-read timeout from the peer.
    pub(super) read_timeout: Option<Duration>,
    /// Per-chunk idle timeout.
    pub(super) idle_timeout: Duration,
    /// Optional absolute stream deadline.
    pub(super) stream_deadline: Option<tokio::time::Instant>,
    /// Optional cumulative byte limit.
    pub(super) max_total_bytes: Option<usize>,
    /// Total bytes received so far.
    pub(super) received_bytes: usize,
    /// Number of chunks received so far.
    pub(super) chunk_count: u64,
    /// When the stream started (for metrics).
    pub(super) stream_started_at: tokio::time::Instant,
    /// Whether the stream is done.
    pub(super) done: bool,
}
