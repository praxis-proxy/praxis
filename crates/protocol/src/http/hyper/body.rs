// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The downstream response body and the relay feeding it.
//!
//! A local response carries its whole body; a proxied one is fed through a
//! small bounded channel by the task relaying the upstream body, so a slow
//! client holds back the upstream reads. The relay must say where the body
//! ends: a relay dropped before that aborts the response (an HTTP/2 stream
//! reset, an HTTP/1 connection close) instead of passing a cut-off body
//! off as complete.

use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::HeaderMap;
use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::{mpsc, oneshot};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Frames buffered between the relay and the client; small, so a slow
/// client applies backpressure upstream.
const RELAY_CAPACITY: usize = 2; // frames

/// How often [`Relay::flushed`] checks whether the client's body took
/// everything sent.
const FLUSH_POLL_INTERVAL: Duration = Duration::from_millis(1); // 1 ms

/// Checks [`Relay::flushed`] makes before giving up waiting.
const FLUSH_POLLS: u32 = 50; // checks, about 50 ms

// -----------------------------------------------------------------------------
// ProxyBody
// -----------------------------------------------------------------------------

/// Success is true for EOF or trailers and false for the last declared HTTP/1 byte.
pub(super) type Ack = Result<bool, std::io::ErrorKind>;

/// The body hyper writes to the client.
#[derive(Debug)]
pub(super) struct ProxyBody {
    /// Where the body's frames come from.
    source: Source,
}

impl ProxyBody {
    /// Stop a relay at the absolute deadline and acknowledge terminal delivery.
    pub(super) fn track_delivery(&mut self, end: Instant, len: Option<usize>) -> Option<oneshot::Receiver<Ack>> {
        let Source::Relay { ack, .. } = &mut self.source else {
            return None;
        };
        let (sent, received) = oneshot::channel();
        *ack = Some((end, sent, len));
        Some(received)
    }

    /// No body.
    pub(super) fn empty() -> Self {
        Self {
            source: Source::Full(None),
        }
    }

    /// An empty HTTP/1 304 body whose representation length remains metadata.
    ///
    /// Hyper drops a 304's explicit Content-Length when the body already
    /// reports end-of-stream. A conservative hint makes it retain the field;
    /// polling still returns no frames, and Hyper writes no body for a 304.
    pub(super) fn metadata_only() -> Self {
        Self {
            source: Source::MetadataOnly { ended: false },
        }
    }

    /// A whole body written at once; an empty one is no body.
    pub(super) fn full(bytes: Bytes) -> Self {
        Self {
            source: Source::Full(Some(bytes).filter(|bytes| !bytes.is_empty())),
        }
    }
}

impl Body for ProxyBody {
    type Data = Bytes;
    type Error = BodyAborted;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyAborted>>> {
        let source = &mut self.get_mut().source;
        match source {
            Source::Full(bytes) => Poll::Ready(bytes.take().map(|bytes| Ok(Frame::data(bytes)))),
            Source::MetadataOnly { ended } => {
                *ended = true;
                Poll::Ready(None)
            },
            Source::Relay { ended, frames, ack } => {
                let frame = poll_relay(frames, ended, cx, ack.as_ref().map(|(end, ..)| *end));
                let terminal = *ended;
                if let Some((_, _, Some(left))) = ack.as_mut()
                    && let Poll::Ready(Some(Ok(data))) = &frame
                    && let Some(bytes) = data.data_ref()
                {
                    *left = left.saturating_sub(bytes.len());
                    *ended = *left == 0;
                }
                if matches!(frame, Poll::Ready(Some(Err(_)))) {
                    if !*ended && let Some((_, sent, _)) = ack.take() {
                        let _sent = sent.send(Err(std::io::ErrorKind::TimedOut));
                    }
                    *source = Source::Full(None);
                } else if *ended && let Some((_, sent, left)) = ack.take() {
                    let complete = left.unwrap_or_default() == 0;
                    let _sent = sent.send(complete.then_some(terminal).ok_or(std::io::ErrorKind::UnexpectedEof));
                }
                frame
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.source {
            Source::Full(bytes) => bytes.is_none(),
            Source::MetadataOnly { ended } | Source::Relay { ended, .. } => *ended,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.source {
            Source::Full(bytes) => SizeHint::with_exact(
                bytes
                    .as_ref()
                    .map_or(0, |bytes| u64::try_from(bytes.len()).unwrap_or(u64::MAX)),
            ),
            Source::MetadataOnly { ended: true } => SizeHint::with_exact(0),
            Source::MetadataOnly { ended: false } | Source::Relay { .. } => SizeHint::default(),
        }
    }
}

/// Where a [`ProxyBody`]'s frames come from.
#[derive(Debug)]
enum Source {
    /// A whole body, or none, written once.
    Full(Option<Bytes>),

    /// An empty body that does not declare EOS until it is polled.
    MetadataOnly {
        /// Whether the empty body has been polled.
        ended: bool,
    },

    /// Frames from a [`Relay`].
    Relay {
        /// Whether the relay marked the end of the body.
        ended: bool,

        /// Deadline, terminal acknowledgment and remaining HTTP/1 bytes.
        ack: Option<(Instant, oneshot::Sender<Ack>, Option<usize>)>,

        /// The frames the relay sends.
        frames: mpsc::Receiver<Piece>,
    },
}

/// One message from a [`Relay`] to its body.
#[derive(Debug)]
enum Piece {
    /// A data chunk.
    Data(Bytes),
    /// An admitted frame whose charge follows it into the transport.
    #[cfg(feature = "bandwidth")]
    Paced(Bytes, praxis_filter::PaceReservation),

    /// The end of the body.
    End,

    /// Trailers, which end the body.
    Trailers(HeaderMap),
}

// -----------------------------------------------------------------------------
// Relay
// -----------------------------------------------------------------------------

/// The sending half of a relayed body.
///
/// Every send waits for room, so a client that reads slowly slows down
/// whoever feeds the relay. Dropping it without [`end`] aborts the body.
///
/// [`end`]: Self::end
#[derive(Clone, Debug)]
pub(super) struct Relay {
    /// The channel to the body.
    frames: mpsc::Sender<Piece>,
}

impl Relay {
    /// A relay and the body it feeds.
    pub(super) fn new() -> (Self, ProxyBody) {
        let (sender, receiver) = mpsc::channel(RELAY_CAPACITY);
        let body = ProxyBody {
            source: Source::Relay {
                ended: false,
                ack: None,
                frames: receiver,
            },
        };
        (Self { frames: sender }, body)
    }

    /// Resolve once the client is gone and the body was dropped.
    pub(super) async fn closed(&self) {
        self.frames.closed().await;
    }

    /// Send one data chunk; an empty one is skipped.
    ///
    /// # Errors
    ///
    /// Returns [`ClientGone`] when the client no longer reads the body.
    pub(super) async fn data(&self, chunk: Bytes) -> Result<(), ClientGone> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.send(Piece::Data(chunk)).await
    }

    /// Transfer a prefix with its refundable allowance to the response body.
    #[cfg(feature = "bandwidth")]
    pub(super) async fn paced(&self, chunk: Bytes, permit: praxis_filter::PaceReservation) -> Result<(), ClientGone> {
        self.send(Piece::Paced(chunk, permit)).await
    }

    /// Mark the end of the body.
    ///
    /// # Errors
    ///
    /// Returns [`ClientGone`] when the client no longer reads the body.
    pub(super) async fn end(&self) -> Result<(), ClientGone> {
        self.send(Piece::End).await
    }

    /// Wait, briefly, until the body has taken every frame sent so far, and
    /// a moment more for hyper to write them, so an abort that follows does
    /// not discard bytes already handed over.
    pub(super) async fn flushed(&self) {
        for _poll in 0..FLUSH_POLLS {
            if self.frames.capacity() == self.frames.max_capacity() {
                break;
            }
            tokio::time::sleep(FLUSH_POLL_INTERVAL).await;
        }
        tokio::time::sleep(FLUSH_POLL_INTERVAL).await;
    }

    /// Send one piece, waiting for room.
    async fn send(&self, piece: Piece) -> Result<(), ClientGone> {
        self.frames.send(piece).await.map_err(|_closed| ClientGone)
    }

    /// Send trailers, which end the body.
    ///
    /// # Errors
    ///
    /// Returns [`ClientGone`] when the client no longer reads the body.
    pub(super) async fn trailers(&self, trailers: HeaderMap) -> Result<(), ClientGone> {
        self.send(Piece::Trailers(trailers)).await
    }
}

// -----------------------------------------------------------------------------
// Errors
// -----------------------------------------------------------------------------

/// The client stopped reading the response body.
#[derive(Clone, Copy, Debug)]
pub(super) struct ClientGone;

/// A relayed body ended before its relay marked the end.
#[derive(Clone, Copy, Debug)]
pub(super) struct BodyAborted;

impl fmt::Display for BodyAborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the response body was aborted before it ended")
    }
}

impl std::error::Error for BodyAborted {}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Poll a relay's channel for the next frame.
fn poll_relay(
    frames: &mut mpsc::Receiver<Piece>,
    ended: &mut bool,
    cx: &mut Context<'_>,
    deadline: Option<Instant>,
) -> Poll<Option<Result<Frame<Bytes>, BodyAborted>>> {
    if *ended {
        return Poll::Ready(None);
    }
    let piece = frames.poll_recv(cx);
    if deadline.is_some_and(|end| Instant::now() >= end) {
        return Poll::Ready(Some(Err(BodyAborted)));
    }
    Poll::Ready(match std::task::ready!(piece) {
        #[cfg(feature = "bandwidth")]
        Some(Piece::Paced(chunk, permit)) => {
            permit.commit_bytes(chunk.len());
            Some(Ok(Frame::data(chunk)))
        },
        Some(Piece::Data(chunk)) => Some(Ok(Frame::data(chunk))),
        Some(Piece::Trailers(trailers)) => {
            *ended = true;
            Some(Ok(Frame::trailers(trailers)))
        },
        Some(Piece::End) => {
            *ended = true;
            None
        },
        None => {
            *ended = true;
            Some(Err(BodyAborted))
        },
    })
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
    use http_body_util::BodyExt as _;

    use super::*;

    #[tokio::test]
    async fn full_body_yields_its_bytes_once() {
        let body = ProxyBody::full(Bytes::from_static(b"hello"));
        assert_eq!(body.size_hint().exact(), Some(5), "a whole body has an exact size");

        let collected = body.collect().await.unwrap().to_bytes();

        assert_eq!(collected, "hello", "the whole body comes through");
    }

    #[test]
    fn empty_body_ends_with_the_head() {
        assert!(
            ProxyBody::empty().is_end_stream(),
            "no body means the stream ends with the head"
        );
        assert!(
            ProxyBody::full(Bytes::new()).is_end_stream(),
            "an empty whole body is no body"
        );
    }

    #[tokio::test]
    async fn metadata_only_body_never_yields_a_frame() {
        let mut body = ProxyBody::metadata_only();
        assert!(!body.is_end_stream(), "EOS remains conservative before polling");
        assert_eq!(body.size_hint().lower(), 0, "the lower bound remains accurate");
        assert_eq!(body.size_hint().upper(), None, "the initial upper bound is unknown");
        assert!(
            body.frame().await.is_none(),
            "the first poll yields no data or trailers"
        );
        assert!(body.is_end_stream(), "the empty body ends when polled");
        assert_eq!(
            body.size_hint().exact(),
            Some(0),
            "the completed body has no bytes left"
        );
        assert!(body.frame().await.is_none(), "subsequent polls stay ended");
    }

    #[tokio::test]
    async fn relay_delivers_data_and_trailers() {
        let (relay, body) = Relay::new();
        let sender = tokio::spawn(async move {
            relay.data(Bytes::from_static(b"a")).await.unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            relay.trailers(trailers).await.unwrap();
        });

        let collected = body.collect().await.unwrap();
        sender.await.unwrap();

        assert_eq!(
            collected.trailers().and_then(|t| t.get("grpc-status")).unwrap(),
            "0",
            "trailers reach the body"
        );
        assert_eq!(collected.to_bytes(), "a", "data reaches the body");
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn dropping_the_body_refunds_only_unpolled_frames() {
        let pacer = praxis_filter::TcpBandwidthPacer::new(None, Some(1), 8);
        let (relay, mut body) = Relay::new();
        for bytes in [b"abcd", b"efgh"] {
            let (_, permit) = pacer.reserve_download(4).acquire_prefix(4, None).await.unwrap();
            relay.paced(Bytes::from_static(bytes), permit).await.unwrap();
        }
        let delivered = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(delivered.as_ref(), b"abcd");
        drop(body);
        assert!(pacer.reserve_download(4).delay().is_zero());
        assert!(pacer.reserve_download(5).delay() > Duration::ZERO);
    }

    #[tokio::test]
    async fn expired_relay_discards_queued_data_and_trailers() {
        for data in [true, false] {
            let (relay, mut body) = Relay::new();
            let received = body.track_delivery(Instant::now(), None).unwrap();
            if data {
                relay.data(Bytes::from_static(b"late")).await.unwrap();
            }
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            relay.trailers(trailers).await.unwrap();
            drop(relay);
            assert!(matches!(body.frame().await, Some(Err(BodyAborted))));
            assert!(body.is_end_stream());
            assert!(body.frame().await.is_none());
            assert!(matches!(received.await, Ok(Err(std::io::ErrorKind::TimedOut))));
        }
    }

    /// Waking a waiting producer pauses the reader inside the channel receive.
    #[cfg(feature = "bandwidth")]
    struct DelayedWake(Instant);

    #[cfg(feature = "bandwidth")]
    impl std::task::Wake for DelayedWake {
        #[expect(
            clippy::disallowed_methods,
            reason = "Wake must pause the receive synchronously inside poll_recv"
        )]
        fn wake(self: std::sync::Arc<Self>) {
            std::thread::sleep(self.0.saturating_duration_since(Instant::now()));
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn expiry_during_dequeue_refunds_the_frame_without_acknowledging_it() {
        let pacer = praxis_filter::TcpBandwidthPacer::new(None, Some(1), 8);
        let (relay, mut body) = Relay::new();
        let (_, permit) = pacer.reserve_download(8).acquire_prefix(8, None).await.unwrap();
        relay.paced(Bytes::from_static(b"abcdefgh"), permit).await.unwrap();
        relay.end().await.unwrap();
        let deadline = Instant::now().checked_add(Duration::from_millis(50)).unwrap();
        let received = body.track_delivery(deadline, Some(8)).unwrap();
        let waker = std::task::Waker::from(std::sync::Arc::new(DelayedWake(deadline)));
        let mut waiting = std::pin::pin!(relay.frames.reserve());
        assert!(waiting.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());

        assert!(matches!(body.frame().await, Some(Err(BodyAborted))));
        assert!(body.is_end_stream());
        assert!(matches!(received.await, Ok(Err(std::io::ErrorKind::TimedOut))));
        assert!(pacer.reserve_download(8).delay().is_zero());
    }

    #[tokio::test]
    async fn relay_acknowledges_only_the_terminal_frame() {
        let (relay, mut body) = Relay::new();
        let end = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
        let mut received = body.track_delivery(end, None).unwrap();
        relay.data(Bytes::from_static(b"ok")).await.unwrap();
        relay.trailers(HeaderMap::new()).await.unwrap();
        assert!(body.frame().await.unwrap().unwrap().is_data());
        assert!(matches!(received.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
        assert!(body.frame().await.unwrap().unwrap().is_trailers());
        assert!(received.try_recv().unwrap().unwrap());
        assert!(body.frame().await.is_none());
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn expired_relay_refunds_unpolled_frames() {
        let pacer = praxis_filter::TcpBandwidthPacer::new(None, Some(1), 8);
        let (relay, mut body) = Relay::new();
        let _received = body.track_delivery(Instant::now(), None).unwrap();
        let (_, permit) = pacer.reserve_download(8).acquire_prefix(8, None).await.unwrap();
        relay.paced(Bytes::from_static(b"abcdefgh"), permit).await.unwrap();
        assert!(matches!(body.frame().await, Some(Err(BodyAborted))));
        assert!(pacer.reserve_download(8).delay().is_zero());
    }

    #[tokio::test]
    async fn fixed_length_requires_every_byte_before_acknowledgment() {
        for disconnect in [true, false] {
            let (relay, mut body) = Relay::new();
            let end = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
            let mut received = body.track_delivery(end, Some(4)).unwrap();
            relay.data(Bytes::from_static(b"ok")).await.unwrap();
            assert!(body.frame().await.unwrap().unwrap().is_data());
            assert!(!body.is_end_stream());
            assert!(matches!(received.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
            if disconnect {
                drop(body);
                received.await.unwrap_err();
            } else {
                relay.data(Bytes::from_static(b"ok")).await.unwrap();
                assert!(body.frame().await.unwrap().unwrap().is_data());
                assert!(body.is_end_stream());
                assert!(!received.try_recv().unwrap().unwrap());
            }
        }
    }

    #[tokio::test]
    async fn premature_end_does_not_acknowledge_a_short_body() {
        let (relay, mut body) = Relay::new();
        let end = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
        let received = body.track_delivery(end, Some(1)).unwrap();
        relay.end().await.unwrap();
        assert!(body.frame().await.is_none());
        assert_eq!(received.await.unwrap(), Err(std::io::ErrorKind::UnexpectedEof));
    }

    #[tokio::test]
    async fn dropped_relay_does_not_acknowledge_delivery() {
        let (relay, mut body) = Relay::new();
        let end = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
        let received = body.track_delivery(end, None).unwrap();
        drop(relay);
        assert!(matches!(body.frame().await, Some(Err(BodyAborted))));
        received.await.unwrap_err();
    }

    #[tokio::test]
    async fn dropped_relay_aborts_the_body() {
        let (relay, body) = Relay::new();
        relay.data(Bytes::from_static(b"part")).await.unwrap();
        drop(relay);

        let result = body.collect().await;

        assert!(result.is_err(), "a relay dropped before its end must abort the body");
    }

    #[tokio::test]
    async fn ended_relay_completes_the_body() {
        let (relay, body) = Relay::new();
        let sender = tokio::spawn(async move {
            relay.data(Bytes::from_static(b"done")).await.unwrap();
            relay.end().await.unwrap();
        });

        let collected = body.collect().await.unwrap().to_bytes();
        sender.await.unwrap();

        assert_eq!(collected, "done", "an ended relay completes the body");
    }

    #[tokio::test]
    async fn relay_reports_a_departed_client() {
        let (relay, body) = Relay::new();
        drop(body);

        relay.closed().await;

        assert!(
            relay.data(Bytes::from_static(b"x")).await.is_err(),
            "sending to a dropped body fails"
        );
    }
}
