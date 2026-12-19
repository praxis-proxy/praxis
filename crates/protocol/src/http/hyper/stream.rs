// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The upstream response body, relayed to the client.
//!
//! A committed response's body is relayed by its own task: each upstream
//! chunk runs through the response body filters (what the Pingora
//! handler's `response_body_filter` does) and waits for room in the
//! client's body, so a slow client slows the upstream reads. Trailers go
//! through the trailer hooks, and the end of the body through the
//! end-of-stream body filters. The rest of a request body the client is
//! still sending is forwarded in between, for bidirectional streams. When
//! the body ends, fails, or the client goes away, the task releases the
//! upstream connection and completes the request.

use std::time::Duration;

use bytes::Bytes;
use futures::FutureExt as _;
use http::Version;
use praxis_core::egress::{
    Completion, Session as _,
    hyper::{HyperConnector, HyperSession},
};
use tokio::{sync::oneshot::Receiver, time::Instant};
use tracing::{debug, error};

use super::{
    body::{Ack, Relay},
    downstream::DownstreamFrame,
    failure::{Failure, FailureKind},
    service::Flight,
    upload::{Flush, Upload, UploadEnd},
    upstream::record_attempt_failure,
};
use crate::http::pingora::{
    handler::{
        bandwidth::{cancel_upload_hold, release_upload, upload_release_at},
        health_util::ErrorOrigin,
        hop_by_hop::strip_reserved_internal_header_map,
        response_body_filter::run_response_body,
        response_trailer_filter, response_trailers,
        retry_util::{grpc_deadline, race_deadline, within_grpc_deadline},
    },
    metrics,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// How long the relay offers a queued request body chunk to the upstream
/// before it goes back to the response.
const UPLOAD_SLICE: Duration = Duration::from_millis(1); // 1 ms

/// How long the relay waits before offering a stuck request body again when
/// nothing else happens.
const UPLOAD_RETRY: Duration = Duration::from_millis(10); // 10 ms

// -----------------------------------------------------------------------------
// Relaying
// -----------------------------------------------------------------------------

/// Everything the relay task owns.
pub(super) struct Relaying {
    /// Where the upstream connection goes back to.
    pub(super) connector: HyperConnector,

    /// The request's state, completed when the relay ends.
    pub(super) flight: Flight,

    /// Bound on each read of the upstream body.
    pub(super) read_timeout: Option<Duration>,

    /// The client's body.
    pub(super) relay: Relay,

    /// The exchange the body comes from.
    pub(super) session: HyperSession,

    /// What the response phase already read of the body.
    pub(super) start: Start,

    /// The rest of the request body, if the client is still sending it.
    pub(super) upload: Upload,
}

/// What the response phase read of the body before committing the head.
///
/// Pingora writes a response head together with the body bytes that came
/// with it, so a body filter that fails on them still turns into an error
/// response; reading the first chunk before the commit keeps that.
#[derive(Debug)]
pub(super) enum Start {
    /// The first chunk, already through the body filters; `ends` when it
    /// was the whole body and the end-of-stream filters ran on it.
    Chunk {
        /// The filtered chunk, if the filters left one.
        body: Option<Bytes>,

        /// Whether the chunk ended the body.
        ends: bool,
    },

    /// The body ended before any chunk; the trailer and end-of-stream
    /// filters already ran, before the head was committed, and these are
    /// the frames that finish the client's body.
    Ended(FinalFrames),

    /// Nothing read yet.
    Fresh,
}

impl Relaying {
    /// Filter one upstream chunk and hand it to the client.
    async fn deliver(&mut self, chunk: Bytes) -> Result<(), Ended> {
        let mut body = Some(chunk);
        self.filter(&mut body, false).await?;
        match body {
            Some(chunk) => self.write_during_upload(chunk).await,
            None => Ok(()),
        }
    }

    /// The upstream body ended: finish body and trailer filtering, then end
    /// the client's body with both output channels intact.
    async fn deliver_end(&mut self) -> Ended {
        let relay = self.relay.clone();
        let frames = Box::pin(final_frames(&mut self.flight, &mut self.session));
        match unless_gone(&relay, frames).await {
            Some(Ok(frames)) => self.send_final(frames).await,
            Some(Err(reason)) => Ended::Filter(reason),
            None => self.client_gone(),
        }
    }

    /// Write the final body bytes, then end the client's body with the
    /// trailers or their replacement.
    async fn send_final(&mut self, frames: FinalFrames) -> Ended {
        let FinalFrames {
            body,
            replacement,
            trailers,
        } = frames;
        if let Some(chunk) = body
            && let Err(ended) = Box::pin(self.write_during_upload(chunk)).await
        {
            return ended;
        }
        end_with(&self.relay, replacement, trailers).await
    }

    /// The upstream body ended with `last`: run the end-of-stream body
    /// filters over it and end the client's body.
    async fn deliver_last(&mut self, last: Bytes) -> Ended {
        let mut body = Some(last);
        if let Err(ended) = self.filter(&mut body, true).await {
            return ended;
        }
        if let Some(chunk) = body
            && let Err(ended) = Box::pin(self.write_during_upload(chunk)).await
        {
            return ended;
        }
        end_with(&self.relay, None, None).await
    }

    /// Run the response body filters on `body` unless the client leaves first.
    async fn filter(&mut self, body: &mut Option<Bytes>, end_of_stream: bool) -> Result<(), Ended> {
        let hooks = Box::pin(run_response_body(
            &self.flight.pipeline,
            body,
            end_of_stream,
            &mut self.flight.ctx,
        ));
        match unless_gone(&self.relay, hooks).await {
            Some(filtered) => filtered.map_err(Ended::Filter),
            None => Err(self.client_gone()),
        }
    }

    /// The client left while a response hook was pending: refund the hook's
    /// uncommitted download grant.
    fn client_gone(&mut self) -> Ended {
        praxis_filter::cancel_download_pace(&mut self.flight.ctx.extensions);
        Ended::ClientGone
    }

    /// Filter and queue one more frame of the client's body.
    async fn forward(&mut self, frame: Result<DownstreamFrame, Failure>) -> Option<Ended> {
        let h2 = self.session.negotiated_version() == Version::HTTP_2;
        let accepted = Box::pin(self.upload.accept(&mut self.flight, frame, h2)).await;
        match accepted {
            Err(UploadEnd::Client(failure)) if failure.kind == FailureKind::BadRequest => {
                return Some(Ended::Downstream(failure));
            },
            Err(end) => self.stop_upload(end),
            Ok(()) => {},
        }
        None
    }

    /// Wait for whatever happens next: the client leaving, an upstream
    /// chunk, the upload deadline, a client body frame when nothing is
    /// queued and no upload wait is outstanding, or the time to offer the
    /// queued body again.
    ///
    /// `due` is when the awaited upstream chunk is overdue. It is kept
    /// across upload progress and retries. Only an upstream body event
    /// starts a new read budget.
    async fn next_step(&mut self, due: &mut Option<Due>, upload_progress: bool) -> Step {
        if due.is_none() {
            *due = self.read_timeout.and_then(Due::within);
        }
        let read = due.filter(|timer| grpc_deadline(&self.flight.ctx).is_none_or(|end| timer.at.into_std() < end));
        let step = tokio::select! {
            biased;
            () = self.relay.closed() => Step::ClientGone,
            chunk = self.session.read_response_body() => Step::Upstream(chunk.map_err(|err| Failure::exchange(&err))),
            limit = overdue(read) => Step::Upstream(Err(Failure::read_timeout(limit, None))),
            upload = next_upload(&mut self.upload, upload_release_at(&self.flight.ctx.extensions), upload_progress) => Step::Upload(upload),
        };
        if matches!(step, Step::Upstream(_)) {
            *due = None;
        }
        step
    }

    /// Relay until the body ends, fails, or the client goes away.
    async fn pump(&mut self, due: &mut Option<Due>) -> Ended {
        if let Some(ended) = self.resume().await {
            return ended;
        }
        *due = self.read_timeout.and_then(Due::within);
        loop {
            let progressed = self.advance_upload().await;
            let step = Box::pin(self.next_step(due, progressed)).await;
            if let Some(ended) = Box::pin(self.take_step(step)).await {
                return ended;
            }
        }
    }

    /// Make one bounded attempt before polling both directions again.
    async fn advance_upload(&mut self) -> bool {
        self.release_elapsed_upload();
        self.may_push_upload() && self.push_upload().await
    }

    /// Keep one filtered response chunk in flight while the request can still advance.
    /// The write future retains its prefix across upload turns and backpressure.
    async fn write_during_upload(&mut self, chunk: Bytes) -> Result<(), Ended> {
        if chunk.is_empty() {
            return Ok(());
        }
        let relay = self.relay.clone();
        #[cfg(feature = "bandwidth")]
        let plan = praxis_filter::take_download_pace(&mut self.flight.ctx.extensions);
        let mut write = Box::pin(write_download(
            &relay,
            chunk,
            #[cfg(feature = "bandwidth")]
            plan,
        ));
        loop {
            let progress = self.advance_upload().await;
            let release_at = upload_release_at(&self.flight.ctx.extensions);
            let upload = tokio::select! {
                biased;
                result = &mut write => return result.map_err(|_gone| Ended::ClientGone),
                upload = next_upload(&mut self.upload, release_at, progress) => upload,
            };
            if let Some(ended) = self.take_upload_step(upload).await {
                return Err(ended);
            }
        }
    }

    /// Commit an upload wait whose deadline has already passed.
    fn release_elapsed_upload(&mut self) {
        let elapsed = upload_release_at(&self.flight.ctx.extensions).is_some_and(|at| at <= Instant::now());
        if elapsed {
            release_upload(&mut self.flight.ctx.extensions);
        }
    }

    /// Whether queued upload bytes are waiting on no deadline.
    fn may_push_upload(&self) -> bool {
        self.upload.has_outgoing() && upload_release_at(&self.flight.ctx.extensions).is_none()
    }

    /// Hand what is queued of the client's body to the upstream, for as long
    /// as it keeps taking it; the response is relayed in between.
    async fn push_upload(&mut self) -> bool {
        match self.upload.flush(&mut self.session, UPLOAD_SLICE).await {
            Ok(flush) => flush == Flush::Taken,
            Err(end) => {
                self.stop_upload(end);
                false
            },
        }
    }

    /// Hand on what the response phase already read and filtered; `Some`
    /// when that was the whole body.
    ///
    /// The bandwidth wait for that chunk runs here, after the response head
    /// has already been handed to the client.
    async fn resume(&mut self) -> Option<Ended> {
        match std::mem::replace(&mut self.start, Start::Fresh) {
            Start::Fresh => None,
            Start::Chunk { body, ends } => self.send_preread(body, ends).await,
            Start::Ended(frames) => Some(Box::pin(self.send_final(frames)).await),
        }
    }

    /// Write the pre-read chunk, and end the body when that chunk finished it.
    async fn send_preread(&mut self, body: Option<Bytes>, ends: bool) -> Option<Ended> {
        if let Some(chunk) = body
            && let Err(ended) = Box::pin(self.write_during_upload(chunk)).await
        {
            return Some(ended);
        }
        if ends {
            return Some(end_with(&self.relay, None, None).await);
        }
        None
    }

    /// Keep the deadline active until hyper takes the last frame.
    async fn transfer(&mut self, end: Option<std::time::Instant>, ack: Option<Receiver<Ack>>) -> Option<Ended> {
        let mut due = None;
        let ended = race_deadline(end, Box::pin(self.pump(&mut due))).await;
        let Some(end) = end else { return ended };
        let complete = matches!(ended, Some(Ended::Finished)) || self.flight.ctx.response_delivery_complete;
        let ack = match (&ended, ack) {
            (Some(Ended::Finished), Some(ack)) => tokio::time::timeout_at(end.into(), ack).await.ok()?.ok(),
            (None | Some(Ended::ClientGone), ack) => ack.and_then(|mut receiver| receiver.try_recv().ok()),
            _ => return ended,
        };
        let timely = std::time::Instant::now() < end;
        match ack {
            Some(Ok(terminal)) => (terminal || (ended.is_some() && (complete || timely))).then_some(Ended::Finished),
            Some(Err(std::io::ErrorKind::UnexpectedEof)) => Some(Ended::Short),
            Some(Err(_)) => due.filter(|timer| timer.at.into_std() < end).and_then(|timer| {
                match self.session.read_response_body().now_or_never() {
                    Some(Ok(_)) => None,
                    Some(Err(err)) => Some(Ended::Upstream(Failure::exchange(&err))),
                    None => Some(Ended::Upstream(Failure::read_timeout(
                        timer.limit,
                        Some(timer.at.into_std()),
                    ))),
                }
            }),
            None => (timely && ended.is_some()).then_some(Ended::ClientGone),
        }
    }

    /// Relay the body, then release the connection and complete.
    pub(super) async fn run(mut self, delivered: Option<Receiver<Ack>>) {
        let deadline = grpc_deadline(&self.flight.ctx);
        let ended = self.transfer(deadline, delivered).await.unwrap_or_else(|| {
            praxis_filter::cancel_download_pace(&mut self.flight.ctx.extensions);
            Ended::Upstream(super::upstream::local_expiry(&mut self.flight.ctx))
        });
        let Self {
            connector,
            mut flight,
            relay,
            mut session,
            upload,
            ..
        } = self;
        let keepalive = settle(&mut flight, &mut session, &ended) && upload.is_settled();
        if !matches!(ended, Ended::Finished | Ended::ClientGone) {
            let _flushed = within_grpc_deadline(deadline, relay.flushed()).await;
        }
        drop(relay);
        cancel_upload_hold(&mut flight.ctx.extensions);
        super::upstream::release(&connector, session, keepalive);
        flight.complete().await;
    }

    /// Give up forwarding the client's body; the response carries on.
    fn stop_upload(&mut self, end: UploadEnd) {
        let reason = match end {
            UploadEnd::Client(failure) | UploadEnd::Upstream(failure) => failure.detail,
            UploadEnd::Halted(halt) => halt.reason,
        };
        debug!(
            reason,
            "stopped forwarding the request body while relaying the response"
        );
        cancel_upload_hold(&mut self.flight.ctx.extensions);
        self.upload.abandon();
    }

    /// Act on one step; `Some` once the relay is over.
    async fn take_step(&mut self, step: Step) -> Option<Ended> {
        match step {
            Step::ClientGone => Some(Ended::ClientGone),
            Step::Upstream(Ok(Some(chunk))) if self.session.response_done() => {
                Some(Box::pin(self.deliver_last(chunk)).await)
            },
            Step::Upstream(Ok(Some(chunk))) => Box::pin(self.deliver(chunk)).await.err(),
            Step::Upstream(Ok(None)) => Some(Box::pin(self.deliver_end()).await),
            Step::Upstream(Err(failure)) => Some(Ended::Upstream(failure)),
            Step::Upload(step) => self.take_upload_step(step).await,
        }
    }

    /// Apply one upload event during either an upstream read or a downstream write.
    async fn take_upload_step(&mut self, step: UploadStep) -> Option<Ended> {
        match step {
            UploadStep::Retry => None,
            UploadStep::Release => {
                release_upload(&mut self.flight.ctx.extensions);
                None
            },
            UploadStep::Client(frame) => self.forward(frame).await,
        }
    }
}

/// Run the trailer filters and, unless they already did, the end-of-stream
/// body filters of a body that ended; the frames that finish the client's
/// body.
///
/// The shared trailer path dispatches synthetic EOF before trailer filters
/// (including gRPC-Web), retaining its output and marking the body
/// complete, so final bytes are neither discarded nor produced twice.
///
/// # Errors
///
/// Returns why a filter aborted the response.
pub(super) async fn final_frames(flight: &mut Flight, session: &mut HyperSession) -> Result<FinalFrames, String> {
    let mut frames = Box::pin(take_trailers(flight, session)).await?;
    if !flight.ctx.response_delivery_complete {
        Box::pin(run_response_body(
            &flight.pipeline,
            &mut frames.body,
            true,
            &mut flight.ctx,
        ))
        .await?;
    }
    Ok(frames)
}

/// Retain final body bytes alongside forwarded trailers, or replace the
/// trailers when a filter deliberately converts them into body bytes.
async fn take_trailers(flight: &mut Flight, session: &mut HyperSession) -> Result<FinalFrames, String> {
    let Some(mut trailers) = session.take_trailers() else {
        return Ok(FinalFrames::default());
    };
    strip_reserved_internal_header_map(&mut trailers);
    response_trailers::capture(&trailers, &mut flight.ctx);
    if !flight.pipeline.needs_response_trailers() {
        return Ok(FinalFrames {
            trailers: Some(trailers),
            ..FinalFrames::default()
        });
    }
    let (body, replacement) =
        response_trailer_filter::filter_trailers(&flight.pipeline, &mut trailers, &mut flight.ctx).await?;
    strip_reserved_internal_header_map(&mut trailers);
    Ok(FinalFrames {
        body,
        trailers: replacement.is_none().then_some(trailers),
        replacement,
    })
}

/// Outputs at EOF in delivery order: a paced body, then converted or forwarded trailers.
#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct FinalFrames {
    /// Bytes emitted by the final response-body callback.
    body: Option<Bytes>,
    /// Bytes emitted in place of trailers.
    replacement: Option<Bytes>,
    /// The trailer fields when no filter converted them.
    trailers: Option<http::HeaderMap>,
}

/// What one turn of the relay produced.
enum Step {
    /// The client stopped reading.
    ClientGone,
    /// The next upstream chunk, `None` at the end of the body.
    Upstream(Result<Option<Bytes>, Failure>),
    /// Work on the request body.
    Upload(UploadStep),
}

/// Events that can advance an upload while either side of the response waits.
enum UploadStep {
    /// Time to offer the queued request body to the upstream again.
    Retry,

    /// The upload deadline passed. Its grants may be committed.
    Release,

    /// A frame of the client's body.
    Client(Result<DownstreamFrame, Failure>),
}

/// How the relay ended.
enum Ended {
    /// The client stopped reading.
    ClientGone,

    /// The request body cannot be forwarded after the response started.
    Downstream(Failure),

    /// A response body filter aborted the response.
    Filter(String),

    /// The body ended and the client has all of it.
    Finished,

    /// The filtered body ended before its declared length.
    Short,

    /// Reading the upstream body failed.
    Upstream(Failure),
}

/// Wait for upload work without reading another response chunk.
async fn next_upload(upload: &mut Upload, release_at: Option<Instant>, progress: bool) -> UploadStep {
    let held = release_at.is_some_and(|at| at > Instant::now());
    let queued = upload.has_outgoing();
    tokio::select! {
        biased;
        () = sleep_until_release(release_at), if held => UploadStep::Release,
        frame = upload.next_live(), if upload.is_live() && !queued && !held => UploadStep::Client(frame),
        () = std::future::ready(()), if queued && !held && progress => UploadStep::Retry,
        () = tokio::time::sleep(UPLOAD_RETRY), if queued && !held && !progress => UploadStep::Retry,
        else => std::future::pending().await,
    }
}

/// Sleep until an upload deadline. Pending when `deadline` is absent.
async fn sleep_until_release(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// When the awaited upstream chunk is overdue.
#[derive(Clone, Copy)]
struct Due {
    /// The instant the read timeout runs out.
    at: Instant,

    /// The read timeout it runs out on.
    limit: Duration,
}

impl Due {
    /// `limit` from now, if the clock can hold it.
    fn within(limit: Duration) -> Option<Self> {
        Instant::now().checked_add(limit).map(|at| Self { at, limit })
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Release bounded response prefixes after the head, refunding cancelled output.
#[cfg_attr(
    not(feature = "bandwidth"),
    expect(
        clippy::needless_pass_by_ref_mut,
        reason = "only bandwidth-enabled writes consume mutable request grants"
    )
)]
pub(super) async fn write_paced(
    relay: &Relay,
    flight: &mut Flight,
    chunk: Bytes,
) -> Result<(), super::body::ClientGone> {
    if chunk.is_empty() {
        return Ok(());
    }
    #[cfg(not(feature = "bandwidth"))]
    let _ = flight;
    write_download(
        relay,
        chunk,
        #[cfg(feature = "bandwidth")]
        praxis_filter::take_download_pace(&mut flight.ctx.extensions),
    )
    .await
}

/// Write a nonempty chunk using the owned grant from its body filters.
async fn write_download(
    relay: &Relay,
    chunk: Bytes,
    #[cfg(feature = "bandwidth")] plan: Option<praxis_filter::PaceReservation>,
) -> Result<(), super::body::ClientGone> {
    #[cfg(feature = "bandwidth")]
    if let Some(mut plan) = plan {
        let mut chunk = chunk;
        while !chunk.is_empty() {
            let (bytes, permit) = tokio::select! {
                biased;
                () = relay.closed() => return Err(super::body::ClientGone),
                result = plan.acquire_prefix(chunk.len(), None) => result.map_err(|_error| super::body::ClientGone)?,
            };
            relay.paced(chunk.split_to(bytes), permit).await?;
        }
        return Ok(());
    }
    relay.data(chunk).await
}

/// Send the last bytes and trailers, ending the client's body.
///
/// `last` did not pass the bandwidth filter. The paced chunk is written
/// with [`write_paced`] before this runs.
async fn end_with(relay: &Relay, last: Option<Bytes>, trailers: Option<http::HeaderMap>) -> Ended {
    if let Some(chunk) = last
        && relay.data(chunk).await.is_err()
    {
        return Ended::ClientGone;
    }
    let sent = match trailers {
        Some(trailers) => relay.trailers(trailers).await,
        None => relay.end().await,
    };
    sent.map_or(Ended::ClientGone, |()| Ended::Finished)
}

/// Run a response hook unless the client leaves first; `None` when it left
/// and the hook was dropped.
pub(super) async fn unless_gone<T>(relay: &Relay, hook: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        result = hook => Some(result),
        () = relay.closed() => None,
    }
}

/// Resolves with the read timeout once `due` passes; never without one.
async fn overdue(due: Option<Due>) -> Duration {
    match due {
        Some(due) => {
            tokio::time::sleep_until(due.at).await;
            due.limit
        },
        None => std::future::pending().await,
    }
}

/// Account for how the relay ended; returns whether the upstream
/// connection may be pooled.
fn settle(flight: &mut Flight, session: &mut HyperSession, ended: &Ended) -> bool {
    match ended {
        Ended::Finished => matches!(session.completion(), Ok(Completion::Finished)),
        Ended::Short => {
            flight.ctx.response_delivery_complete = false;
            flight.ctx.stamp_error_type(metrics::ERROR_TYPE_INTERNAL);
            error!("filtered response ended before its declared length");
            false
        },
        Ended::ClientGone => {
            debug!("client went away before the response body ended");
            flight.ctx.stamp_error_type(metrics::ERROR_TYPE_DOWNSTREAM);
            flight.error = Some(ErrorOrigin::Downstream);
            false
        },
        Ended::Filter(reason) => {
            error!(reason = reason.as_str(), "response body filter aborted the response");
            flight.ctx.stamp_error_type(metrics::ERROR_TYPE_INTERNAL);
            flight.error = Some(ErrorOrigin::Other);
            false
        },
        Ended::Upstream(failure) | Ended::Downstream(failure) => {
            record_attempt_failure(failure, &mut flight.ctx);
            if let Some(error_type) = failure.error_type() {
                flight.ctx.stamp_error_type(error_type);
            }
            error!(error = %failure, "exchange failed while relaying the response body");
            flight.error = Some(failure.origin());
            false
        },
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
    clippy::significant_drop_tightening,
    reason = "tests"
)]
mod tests {
    use std::sync::{Arc, Mutex};

    use http::{HeaderMap, HeaderValue, Method};
    use http_body_util::BodyExt as _;
    use praxis_core::egress::Connector as _;
    use praxis_filter::{BodyMode, FilterAction, FilterPipeline};
    use tokio::{io::AsyncWriteExt as _, sync::oneshot};

    use super::*;
    use crate::http::hyper::{
        body::{BodyAborted, ProxyBody},
        downstream::DownstreamBody,
        test_utils::{
            Script, TrailerHook, Upstream, answered, client_request, empty_pipeline, queue_unread_body,
            scripted_pipeline, session_to, streaming_upload,
        },
    };

    #[tokio::test]
    async fn end_with_sends_the_last_chunk_and_ends_the_body() {
        let (relay, body) = Relay::new();
        let collecting = tokio::spawn(body.collect());

        let ended = end_with(&relay, Some(Bytes::from_static(b"tail")), None).await;

        assert!(matches!(ended, Ended::Finished), "the client has the whole body");
        let collected = collecting.await.unwrap().unwrap();
        assert!(collected.trailers().is_none(), "no trailers were sent");
        assert_eq!(collected.to_bytes(), "tail", "the last chunk is the body's end");
    }

    #[tokio::test]
    async fn end_with_trailers_ends_the_body_with_them() {
        let (relay, body) = Relay::new();
        let collecting = tokio::spawn(body.collect());
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));

        let ended = end_with(&relay, None, Some(trailers)).await;

        assert!(matches!(ended, Ended::Finished), "the client has the whole body");
        let collected = collecting.await.unwrap().unwrap();
        assert_eq!(
            collected
                .trailers()
                .and_then(|trailers| trailers.get("grpc-status"))
                .unwrap(),
            "0",
            "the trailers end the body"
        );
    }

    #[tokio::test]
    async fn end_with_a_departed_client_is_client_gone() {
        let (relay, body) = Relay::new();
        drop(body);

        let ended = end_with(&relay, Some(Bytes::from_static(b"tail")), None).await;

        assert!(matches!(ended, Ended::ClientGone), "nobody reads the end");
    }

    #[tokio::test]
    async fn clean_end_lets_the_connection_be_pooled() {
        let (_upstream, _connector, mut session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        let mut flight = Flight::for_tests(empty_pipeline());
        let read_all = session.read_response_body().await;

        let reusable = settle(&mut flight, &mut session, &Ended::Finished);

        assert!(matches!(read_all, Ok(Some(_))), "the body is read");
        assert!(reusable, "a body read to its end leaves the connection reusable");
        assert!(flight.error.is_none(), "nothing failed");
    }

    #[tokio::test]
    async fn end_before_the_upstream_finished_does_not_pool() {
        let (_upstream, _connector, mut session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n").await;
        let mut flight = Flight::for_tests(empty_pipeline());

        let reusable = settle(&mut flight, &mut session, &Ended::Finished);

        assert!(
            !reusable,
            "a connection whose response body did not end cannot take another request"
        );
    }

    #[tokio::test]
    async fn departed_client_is_recorded_as_the_downstream() {
        let (_upstream, _connector, mut session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        let mut flight = Flight::for_tests(empty_pipeline());

        let reusable = settle(&mut flight, &mut session, &Ended::ClientGone);

        assert!(!reusable, "an abandoned body leaves the connection unusable");
        assert_eq!(
            flight.error,
            Some(ErrorOrigin::Downstream),
            "the client ended the request"
        );
        assert_eq!(
            flight.ctx.error_type,
            Some(metrics::ERROR_TYPE_DOWNSTREAM),
            "it is counted as a downstream error"
        );
    }

    #[tokio::test]
    async fn failing_body_filter_is_recorded_as_internal() {
        let (_upstream, _connector, mut session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        let mut flight = Flight::for_tests(empty_pipeline());

        let reusable = settle(&mut flight, &mut session, &Ended::Filter("broke".to_owned()));

        assert!(!reusable, "an aborted body leaves the connection unusable");
        assert_eq!(flight.error, Some(ErrorOrigin::Other), "the proxy ended the request");
        assert_eq!(
            flight.ctx.error_type,
            Some(metrics::ERROR_TYPE_INTERNAL),
            "it is counted as an internal error"
        );
    }

    #[tokio::test]
    async fn upstream_failure_mid_body_is_counted_by_its_kind() {
        let (_upstream, _connector, mut session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        let mut flight = Flight::for_tests(empty_pipeline());
        let failure = Failure::read_timeout(Duration::from_millis(50), None);

        let reusable = settle(&mut flight, &mut session, &Ended::Upstream(failure));

        assert!(!reusable, "a failed body leaves the connection unusable");
        assert_eq!(flight.error, Some(ErrorOrigin::Other), "the upstream ended the request");
        assert_eq!(
            flight.ctx.error_type,
            Some(metrics::ERROR_TYPE_TIMEOUT),
            "a read timeout is counted as a timeout"
        );
    }

    #[tokio::test]
    async fn relay_delivers_the_body_and_pools_the_connection() {
        let (upstream, connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello").await;
        let (relaying, body) = relaying(connector.clone(), empty_pipeline(), session, Start::Fresh, true).await;

        let body = run_and_collect(relaying, body).await;

        assert_eq!(body.unwrap(), "hello", "the upstream body reaches the client");
        assert!(
            reused_after_release(&connector, &upstream).await,
            "the connection went back to the pool"
        );
    }

    #[tokio::test]
    async fn relay_resumes_after_the_chunk_read_before_the_commit() {
        let (_upstream, connector, mut session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n").await;
        let first = session.read_response_body().await.unwrap();
        let start = Start::Chunk {
            body: first,
            ends: false,
        };
        let (relaying, body) = relaying(connector, empty_pipeline(), session, start, true).await;

        let body = run_and_collect(relaying, body).await;

        assert_eq!(body.unwrap(), "hello", "the first chunk is followed by the rest");
    }

    #[tokio::test]
    async fn relay_of_a_body_read_whole_before_the_commit_just_ends() {
        let (_upstream, connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        let start = Start::Chunk {
            body: Some(Bytes::from_static(b"ok")),
            ends: true,
        };
        let (relaying, body) = relaying(connector, empty_pipeline(), session, start, true).await;

        let body = run_and_collect(relaying, body).await;

        assert_eq!(body.unwrap(), "ok", "the filtered whole body is delivered and ended");
    }

    #[tokio::test]
    async fn length_acknowledgment_preserves_a_failed_eof_filter() {
        let (_upstream, connector, session) = answered_with_trailers().await;
        let events = Arc::new(Mutex::new(Vec::new()));
        let pipeline = scripted_pipeline(failing_eof_script(false, &events));
        let (mut relay, _body) = relaying(connector, pipeline, session, Start::Fresh, true).await;
        let (ack, received) = oneshot::channel();
        ack.send(Ok(false)).unwrap();
        let end = std::time::Instant::now().checked_add(Duration::from_secs(5)).unwrap();
        let result = relay.transfer(Some(end), Some(received)).await;
        assert_eq!(events.lock().unwrap().as_slice(), ["eof"]);
        assert!(matches!(result, Some(Ended::Filter(_))));
    }

    #[tokio::test]
    async fn length_acknowledgment_preserves_rejected_request_trailers() {
        let mut fixture = progress_fixture().await;
        let (ack, received) = oneshot::channel();
        ack.send(Ok(false)).unwrap();
        fixture.writer.write_all(b"0\r\nx-client: value\r\n\r\n").await.unwrap();
        let end = std::time::Instant::now().checked_add(Duration::from_secs(2));
        let result = fixture.relaying.transfer(end, Some(received)).await;
        assert!(matches!(result, Some(Ended::Downstream(failure)) if failure.kind == FailureKind::BadRequest));
    }

    /// One more failure ejects this endpoint unless a successful transfer clears the streak.
    fn prior_failure() -> (FilterPipeline, Arc<praxis_core::health::ClusterHealthEntry>) {
        use praxis_core::health::{ClusterHealthEntry, EndpointHealth};

        let health = Arc::new(ClusterHealthEntry::new(
            vec![EndpointHealth::new()],
            vec![Arc::from("127.0.0.1:9")],
            Some(2),
            Some(1),
        ));
        assert!(health.observe_passive(0, true).is_none());
        let mut pipeline = empty_pipeline();
        let registry = std::collections::HashMap::from([(Arc::from("api"), Arc::clone(&health))]);
        pipeline.set_health_registry(Arc::new(registry));
        (pipeline, health)
    }

    /// Arm the RPC deadline for the accepted response under passive health observation.
    fn mark_accepted(relay: &mut Relaying, end: std::time::Instant) {
        relay.flight.ctx.cluster = Some(Arc::from("api"));
        relay.flight.ctx.selected_endpoint_index = Some(0);
        relay.flight.ctx.upstream_contacted = true;
        relay.flight.ctx.upstream_response_status = Some(200);
        let deadline = praxis_core::grpc::GrpcDeadline::new(end, false, true);
        relay.flight.ctx.extensions.insert(deadline);
    }

    #[tokio::test]
    async fn length_acknowledgment_with_an_unfinished_reader_drop_is_neutral_at_expiry() {
        use hyper::body::Body as _;

        for late in [false, true] {
            let (pipeline, health) = prior_failure();
            let wire = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n";
            let (_upstream, connector, mut session) = answered(wire).await;
            let body = session.read_response_body().await.unwrap();
            let start = Start::Chunk { body, ends: false };
            let (mut relay, mut body) = relaying(connector, pipeline, session, start, true).await;
            let budget = Duration::from_secs(if late { 2 } else { 60 });
            let end = std::time::Instant::now().checked_add(budget).unwrap();
            mark_accepted(&mut relay, end);
            let mut run = Box::pin(relay.run(body.track_delivery(end, Some(5))));
            let frame = tokio::select! {
                biased;
                () = &mut run => None,
                frame = body.frame() => frame,
            };
            let chunk = frame.expect("the first poll must offer the pre-read bytes").unwrap();
            assert_eq!(chunk.into_data().unwrap(), "hello");
            assert!(body.is_end_stream());
            drop(body);
            if late {
                tokio::time::sleep_until(end.into()).await;
            }
            run.await;
            assert!(health.endpoints().first().unwrap().is_healthy());
            assert_eq!(health.observe_passive(0, true).is_some(), late);
        }
    }

    #[tokio::test]
    async fn length_acknowledgment_needs_a_finished_pump_to_clear_prior_failures() {
        use hyper::body::Body as _;

        for finished in [false, true] {
            let wire = if finished {
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".as_slice()
            } else {
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n".as_slice()
            };
            let (pipeline, health) = prior_failure();
            let (_upstream, connector, mut session) = answered(wire).await;
            let data = session.read_response_body().await.unwrap().unwrap();
            let (mut relay, mut body) = relaying(connector, pipeline, session, Start::Fresh, true).await;
            let end = std::time::Instant::now().checked_add(Duration::from_secs(5)).unwrap();
            let ack = body.track_delivery(end, Some(5));
            relay.relay.data(data).await.unwrap();
            assert_eq!(body.frame().await.unwrap().unwrap().into_data().unwrap(), "hello");
            assert!(body.is_end_stream());
            let end = if finished { end } else { std::time::Instant::now() };
            mark_accepted(&mut relay, end);
            relay.run(ack).await;
            assert!(health.endpoints().first().unwrap().is_healthy());
            assert_eq!(
                health.observe_passive(0, true).is_none(),
                finished,
                "only a pump that finished before expiry clears the failure streak"
            );
        }
    }

    #[tokio::test]
    async fn premature_end_records_a_local_length_error_before_and_after_expiry() {
        for late in [false, true] {
            let wire = b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\n\r\nx";
            let (_upstream, connector, mut session) = answered(wire).await;
            assert_eq!(session.read_response_body().await.unwrap().unwrap(), "x");
            let start = Start::Ended(FinalFrames::default());
            let (mut relay, mut body) = relaying(connector, empty_pipeline(), session, start, true).await;
            let end = std::time::Instant::now().checked_add(Duration::from_secs(60)).unwrap();
            let ack = body.track_delivery(end, Some(1));
            let result = if late {
                relay.relay.trailers(HeaderMap::new()).await.unwrap();
                assert!(body.frame().await.unwrap().unwrap().is_trailers());
                relay.transfer(Some(std::time::Instant::now()), ack).await
            } else {
                let (result, frame) = tokio::join!(relay.transfer(Some(end), ack), body.frame());
                assert!(frame.is_none());
                result
            };
            let ended = result.expect("a short filtered response is not a local deadline");
            assert!(matches!(ended, Ended::Short));
            assert!(!settle(&mut relay.flight, &mut relay.session, &ended));
            assert!(relay.flight.error.is_none(), "the upstream sent every byte");
            assert_eq!(relay.flight.ctx.error_type, Some(metrics::ERROR_TYPE_INTERNAL));
            assert!(!relay.flight.ctx.local_deadline_expired);
            assert!(!relay.flight.ctx.response_delivery_complete);
        }
    }

    #[tokio::test]
    async fn timely_terminal_ack_survives_a_late_wakeup() {
        let (_upstream, connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        let (mut relay, _body) = relaying(connector, empty_pipeline(), session, Start::Fresh, true).await;
        let (ack, received) = oneshot::channel();
        ack.send(Ok(true)).unwrap();
        let end = std::time::Instant::now();
        assert!(
            matches!(relay.transfer(Some(end), Some(received)).await, Some(Ended::Finished)),
            "Hyper took the terminal frame before the delayed producer woke"
        );
    }

    #[tokio::test]
    async fn deadline_relay_waits_for_the_last_frame_before_finishing() {
        let (_upstream, connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        let start = Start::Ended(FinalFrames {
            trailers: Some(HeaderMap::new()),
            ..FinalFrames::default()
        });
        let (mut relaying, mut body) = relaying(connector, empty_pipeline(), session, start, true).await;
        let end = std::time::Instant::now().checked_add(Duration::from_secs(5)).unwrap();
        let delivered = body.track_delivery(end, None);
        let pump = relaying.transfer(Some(end), delivered);
        tokio::pin!(pump);
        let first = tokio::select! {
            biased;
            _ended = &mut pump => None,
            frame = body.frame() => frame,
        };
        assert!(first.unwrap().unwrap().is_trailers());
        assert!(matches!(pump.await, Some(Ended::Finished)));
    }

    #[tokio::test]
    async fn relay_of_a_body_that_ended_sends_its_final_frames_once() {
        let (_upstream, connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        let pipeline = scripted_pipeline(Script {
            response_body: Some((
                BodyMode::Stream,
                Arc::new(|body, end_of_stream| {
                    if end_of_stream {
                        *body = Some(Bytes::from_static(b"again"));
                    }
                    Ok(FilterAction::Continue)
                }),
            )),
            ..Script::default()
        });
        let frames = FinalFrames {
            body: Some(Bytes::from_static(b"eos")),
            ..FinalFrames::default()
        };
        let (relaying, body) = relaying(connector, pipeline, session, Start::Ended(frames), true).await;

        let body = run_and_collect(relaying, body).await;

        assert_eq!(
            body.unwrap(),
            "eos",
            "the frames computed before the commit are sent, and the end-of-stream filters do not run again"
        );
    }

    #[tokio::test]
    async fn relay_runs_every_chunk_through_the_body_filters() {
        let (_upstream, connector, session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n").await;
        let pipeline = scripted_pipeline(Script {
            response_body: Some((
                BodyMode::Stream,
                Arc::new(|body, _end| {
                    *body = body.take().map(|chunk| Bytes::from(chunk.to_ascii_uppercase()));
                    Ok(FilterAction::Continue)
                }),
            )),
            ..Script::default()
        });
        let (relaying, body) = relaying(connector, pipeline, session, Start::Fresh, true).await;

        let body = run_and_collect(relaying, body).await;

        assert_eq!(body.unwrap(), "ABCD", "the client gets what the filters left");
    }

    #[tokio::test]
    async fn stream_buffer_holds_the_body_until_its_end() {
        let (_upstream, connector, session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n").await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        let pipeline = scripted_pipeline(Script {
            response_body: Some((
                BodyMode::StreamBuffer { max_bytes: Some(1024) },
                Arc::new(move |body, end_of_stream| {
                    recorded.lock().unwrap().push((body.clone(), end_of_stream));
                    Ok(FilterAction::Continue)
                }),
            )),
            ..Script::default()
        });
        let (mut relaying, body) = relaying(connector, pipeline, session, Start::Fresh, true).await;
        relaying.flight.ctx.response_body_mode = relaying.flight.pipeline.body_capabilities().response_body_mode;

        let body = run_and_collect(relaying, body).await;

        assert_eq!(body.unwrap(), "abcd", "the whole body reaches the client");
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|(body, end)| *end && body.as_deref() == Some(b"abcd".as_slice())),
            "the filter inspects the whole body at its end: {seen:?}"
        );
    }

    #[tokio::test]
    async fn response_past_the_size_limit_aborts_mid_stream() {
        let (_upstream, connector, session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n").await;
        let mut pipeline = empty_pipeline();
        pipeline.apply_body_limits(None, Some(3), false).unwrap();
        let (mut relaying, body) = relaying(connector, pipeline, session, Start::Fresh, true).await;
        relaying.flight.ctx.response_body_mode = relaying.flight.pipeline.body_capabilities().response_body_mode;

        let body = run_and_collect(relaying, body).await;

        assert!(body.is_none(), "a body that outgrows the limit is aborted, not ended");
    }

    #[tokio::test]
    async fn upstream_trailers_end_the_client_body() {
        let (_upstream, connector, session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\ngrpc-status: 0\r\n\r\n")
                .await;
        let (relaying, body) = relaying(connector, empty_pipeline(), session, Start::Fresh, true).await;

        let relayed = tokio::spawn(relaying.run(None));
        let collected = tokio::time::timeout(Duration::from_secs(5), body.collect())
            .await
            .expect("the relay finishes")
            .unwrap();
        relayed.await.unwrap();

        assert_eq!(
            collected
                .trailers()
                .and_then(|trailers| trailers.get("grpc-status"))
                .unwrap(),
            "0",
            "the upstream's trailers reach the client"
        );
        assert_eq!(collected.to_bytes(), "ok", "after the body");
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the regression test asserts body, trailers, and callback ordering"
    )]
    async fn synthetic_eof_runs_before_response_trailers() {
        let (_upstream, connector, session) = answered_with_trailers().await;
        let events = Arc::new(Mutex::new(Vec::new()));
        let body_events = Arc::clone(&events);
        let trailer_events = Arc::clone(&events);
        let pipeline = scripted_pipeline(Script {
            response_body: Some((
                BodyMode::Stream,
                Arc::new(move |_body, end_of_stream| {
                    if end_of_stream {
                        body_events.lock().unwrap().push("eof");
                    }
                    Ok(FilterAction::Continue)
                }),
            )),
            response_trailers: Some(Arc::new(move |_trailers| {
                trailer_events.lock().unwrap().push("trailers");
                Ok(None)
            })),
            ..Script::default()
        });
        let (relaying, body) = relaying(connector, pipeline, session, Start::Fresh, true).await;

        let relayed = tokio::spawn(relaying.run(None));
        let collected = tokio::time::timeout(Duration::from_secs(5), body.collect())
            .await
            .expect("the relay finishes")
            .unwrap();
        relayed.await.unwrap();

        assert_eq!(
            collected
                .trailers()
                .and_then(|trailers| trailers.get("x-checksum"))
                .unwrap(),
            "9",
            "the trailer hook leaves upstream trailers intact"
        );
        assert_eq!(collected.to_bytes(), "ok", "the body remains unchanged");
        assert_eq!(
            *events.lock().unwrap(),
            ["eof", "trailers"],
            "response policy output is published before trailer callbacks"
        );
    }

    #[tokio::test]
    async fn response_trailer_error_preserves_client_trailers() {
        let (_upstream, connector, session) = answered_with_trailers().await;
        let pipeline = scripted_pipeline(Script {
            response_trailers: Some(Arc::new(|_trailers| Err("trailer filter failed".into()))),
            ..Script::default()
        });
        let (relaying, body) = relaying(connector, pipeline, session, Start::Fresh, true).await;

        let relayed = tokio::spawn(relaying.run(None));
        let collected = tokio::time::timeout(Duration::from_secs(5), body.collect())
            .await
            .expect("the relay finishes")
            .expect("a trailer filter error is soft");
        relayed.await.unwrap();

        assert_eq!(
            collected
                .trailers()
                .and_then(|trailers| trailers.get("x-checksum"))
                .unwrap(),
            "9",
            "the original trailers are forwarded after a trailer filter error"
        );
        assert_eq!(collected.to_bytes(), "ok", "the body remains available");
    }

    #[tokio::test]
    async fn synthetic_eof_outputs_preserve_both_channels_and_conversion_order() {
        for (mode, expected_body, expected_events) in [
            (EofTrailerMode::NoHook, "oktail", ["eof"].as_slice()),
            (EofTrailerMode::Forward, "oktail", ["eof", "trailers"].as_slice()),
            (
                EofTrailerMode::Convert,
                "oktailconverted",
                ["eof", "trailers"].as_slice(),
            ),
            (EofTrailerMode::Fail, "oktail", ["eof", "trailers"].as_slice()),
        ] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let collected = collect_trailer_response(eof_trailer_script(mode, &events))
                .await
                .expect("valid EOF output must complete even with a soft trailer error");
            assert_eof_outputs(mode, collected, expected_body);
            assert_eq!(
                events.lock().unwrap().as_slice(),
                expected_events,
                "{mode:?}: synthetic EOF runs exactly once before the trailer hook"
            );
        }
    }

    #[tokio::test]
    async fn synthetic_eof_error_aborts_client_stream() {
        for reject in [false, true] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let collected = collect_trailer_response(failing_eof_script(reject, &events)).await;
            assert!(
                collected.is_err(),
                "synthetic EOF errors and rejections abort the client stream"
            );
            assert_eq!(
                events.lock().unwrap().as_slice(),
                ["eof"],
                "failed EOF runs once and prevents the trailer hook"
            );
        }
    }

    #[tokio::test]
    async fn failing_body_filter_aborts_the_client_body() {
        let (_upstream, connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        let pipeline = scripted_pipeline(Script {
            response_body: Some((
                BodyMode::Stream,
                Arc::new(|_body, _end| Err("body filter broke".into())),
            )),
            ..Script::default()
        });
        let (relaying, body) = relaying(connector, pipeline, session, Start::Fresh, true).await;

        let body = run_and_collect(relaying, body).await;

        assert!(body.is_none(), "the client's body is aborted, not ended");
    }

    #[tokio::test]
    async fn upstream_cut_short_aborts_the_client_body() {
        let upstream = Upstream::answering_then_closing(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc").await;
        let (connector, mut session) = session_to(&upstream, Method::GET).await;
        session.finish_request().await.unwrap();
        session.read_response_head().await.unwrap();
        let (relaying, body) = relaying(connector, empty_pipeline(), session, Start::Fresh, true).await;

        let body = run_and_collect(relaying, body).await;

        assert!(
            body.is_none(),
            "a body the upstream cut short is not passed off as complete"
        );
    }

    #[tokio::test]
    async fn departed_client_stops_the_relay() {
        let (upstream, connector, session) =
            answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n").await;
        let (relaying, body) = relaying(connector.clone(), empty_pipeline(), session, Start::Fresh, true).await;
        drop(body);

        let finished = tokio::time::timeout(Duration::from_secs(5), Box::pin(relaying.run(None))).await;

        assert!(finished.is_ok(), "the relay ends once the client is gone");
        assert!(
            !reused_after_release(&connector, &upstream).await,
            "the abandoned connection is not pooled"
        );
    }

    #[tokio::test]
    async fn connection_is_not_pooled_while_the_request_body_is_unsent() {
        let (upstream, connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        let (relaying, body) = relaying(connector.clone(), empty_pipeline(), session, Start::Fresh, false).await;

        let body = run_and_collect(relaying, body).await;

        assert_eq!(body.unwrap(), "ok", "the response is relayed in full");
        assert!(
            !reused_after_release(&connector, &upstream).await,
            "a connection still owed part of the request body cannot serve another"
        );
    }

    #[tokio::test]
    async fn reader_expiry_preserves_an_earlier_upstream_timeout() {
        let mut fixture = progress_fixture().await;
        let end = std::time::Instant::now()
            .checked_add(Duration::from_millis(100))
            .unwrap();
        let relay = &mut fixture.relaying;
        relay
            .flight
            .ctx
            .extensions
            .insert(praxis_core::grpc::GrpcDeadline::new(end, false, true));
        relay.read_timeout = Some(Duration::from_millis(10));
        let ack = fixture.body.track_delivery(end, None);
        let mut work = Box::pin(relay.transfer(Some(end), ack));
        assert!(futures::poll!(&mut work).is_pending());
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(matches!(fixture.body.frame().await, Some(Err(BodyAborted))));
        assert!(matches!(work.await, Some(Ended::Upstream(failure)) if failure.kind == FailureKind::ReadTimeout));
    }

    #[tokio::test]
    async fn reader_expiry_preserves_health_when_the_upstream_was_ready() {
        let ended = reader_expiry_with_ready_read(false).await;
        assert!(ended.is_none(), "the available DATA prevents an upstream timeout");
    }

    #[tokio::test]
    async fn reader_expiry_preserves_a_ready_upstream_error() {
        let ended = reader_expiry_with_ready_read(true).await;
        assert!(matches!(ended, Some(Ended::Upstream(failure)) if !failure.is_timeout()));
    }

    /// Wake the upstream read before the deadline, then delay the relay until the reader expires.
    #[expect(
        clippy::too_many_lines,
        reason = "coordinate read readiness, deadline expiry and the delayed relay poll"
    )]
    async fn reader_expiry_with_ready_read(truncated: bool) -> Option<Ended> {
        let (sent, mut accepted) = tokio::sync::mpsc::channel(1);
        let upstream = Upstream::listen(move |mut stream| {
            let sent = sent.clone();
            async move {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n")
                    .await
                    .unwrap();
                sent.send(stream).await.unwrap();
            }
        })
        .await;
        let (connector, mut session) = session_to(&upstream, Method::GET).await;
        session.read_response_head().await.unwrap();
        let mut sender = accepted.recv().await.unwrap();
        let (mut relay, mut body) = relaying(connector, empty_pipeline(), session, Start::Fresh, true).await;
        let end = std::time::Instant::now()
            .checked_add(Duration::from_millis(400))
            .unwrap();
        relay
            .flight
            .ctx
            .extensions
            .insert(praxis_core::grpc::GrpcDeadline::new(end, false, true));
        relay.read_timeout = Some(Duration::from_millis(300));
        let ack = body.track_delivery(end, None);
        let mut work = Box::pin(relay.transfer(Some(end), ack));
        let wake = Arc::new(BodyWake(tokio::sync::Notify::new()));
        let waker = std::task::Waker::from(Arc::clone(&wake));
        assert!(
            work.as_mut()
                .poll(&mut std::task::Context::from_waker(&waker))
                .is_pending()
        );
        if truncated {
            sender.shutdown().await.unwrap();
        } else {
            sender.write_all(b"ready").await.unwrap();
        }
        tokio::time::timeout(Duration::from_millis(200), wake.0.notified())
            .await
            .expect("ready DATA or premature EOF wakes the read");
        tokio::time::sleep_until(end.into()).await;
        assert!(matches!(body.frame().await, Some(Err(BodyAborted))));
        let ended = work.await;
        assert!(body.frame().await.is_none());
        ended
    }

    /// Resume the test independently of the blocked relay.
    struct BodyWake(tokio::sync::Notify);

    impl std::task::Wake for BodyWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    #[tokio::test]
    async fn disconnected_reader_does_not_report_a_later_upstream_timeout() {
        let mut fixture = progress_fixture().await;
        let end = std::time::Instant::now()
            .checked_add(Duration::from_millis(100))
            .unwrap();
        let relay = &mut fixture.relaying;
        relay
            .flight
            .ctx
            .extensions
            .insert(praxis_core::grpc::GrpcDeadline::new(end, false, true));
        relay.read_timeout = Some(Duration::from_millis(50));
        let ack = fixture.body.track_delivery(end, None);
        let mut work = Box::pin(relay.transfer(Some(end), ack));
        assert!(futures::poll!(&mut work).is_pending());
        drop(fixture.body);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!matches!(work.await, Some(Ended::Upstream(_))));
    }

    #[tokio::test]
    async fn earlier_read_timeout_survives_a_late_poll() {
        for (read, upstream) in [(10, true), (150, false)] {
            let mut fixture = progress_fixture().await;
            let relay = &mut fixture.relaying;
            let end = std::time::Instant::now()
                .checked_add(Duration::from_millis(80))
                .unwrap();
            relay
                .flight
                .ctx
                .extensions
                .insert(praxis_core::grpc::GrpcDeadline::new(end, false, true));
            relay.read_timeout = Some(Duration::from_millis(read));
            let mut work = Box::pin(relay.transfer(Some(end), None));
            assert!(
                futures::poll!(&mut work).is_pending(),
                "the relay must be waiting before both timers elapse"
            );
            tokio::time::sleep(Duration::from_millis(170)).await;
            let result = work.await;
            assert_eq!(
                matches!(&result, Some(Ended::Upstream(failure)) if failure.kind == FailureKind::ReadTimeout),
                upstream
            );
            assert_eq!(result.is_none(), !upstream);
        }
    }

    #[tokio::test]
    async fn upstream_that_stalls_both_ways_trips_the_read_timeout() {
        let upstream = Upstream::answering_early(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n").await;
        let (connector, mut session) = session_to(&upstream, Method::POST).await;
        session
            .send_request_body(Bytes::from_static(b"ab"), false)
            .await
            .unwrap();
        session.read_response_head().await.unwrap();
        let (mut relaying, _body) = relaying(connector, empty_pipeline(), session, Start::Fresh, false).await;
        relaying.read_timeout = Some(Duration::from_millis(200));
        queue_unread_body(&mut relaying.upload, &mut relaying.flight).await;

        let ended = tokio::time::timeout(Duration::from_secs(3), relaying.pump(&mut None)).await;

        assert!(
            matches!(&ended, Ok(Ended::Upstream(failure)) if failure.kind == FailureKind::ReadTimeout),
            "an upstream that neither takes the request body nor sends the response trips the read timeout"
        );
    }

    #[tokio::test]
    async fn client_upload_progress_does_not_extend_upstream_body_timeout() {
        assert_stalled_upload_times_out().await;
        assert_timely_upstream_data_arrives().await;
    }

    /// The stalled upstream, upload writer and hook observations share one lifetime.
    struct ProgressFixture {
        /// Keep the upstream accept loop alive while the relay runs.
        _upstream: Upstream,
        /// The response-body relay under the read deadline.
        relaying: Relaying,
        /// The client side that trickles request-body frames.
        writer: tokio::io::DuplexStream,
        /// Number of request-body hook invocations.
        uploads: Arc<Mutex<usize>>,
        /// The downstream body whose receiver must stay alive.
        body: ProxyBody,
    }

    /// Observe each upload frame so the timeout assertion proves real progress.
    fn observing_uploads(uploads: &Arc<Mutex<usize>>) -> FilterPipeline {
        let observed = Arc::clone(uploads);
        scripted_pipeline(Script {
            request_body: Some((
                BodyMode::Stream,
                Arc::new(move |_body, _ends| {
                    *observed.lock().unwrap() += 1;
                    Ok(FilterAction::Continue)
                }),
            )),
            ..Script::default()
        })
    }

    /// Build a relay whose upstream sends a head but no response-body bytes.
    async fn progress_fixture() -> ProgressFixture {
        let upstream = Upstream::answering(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n").await;
        let (connector, mut session) = session_to(&upstream, Method::POST).await;
        session.read_response_head().await.unwrap();
        let uploads = Arc::new(Mutex::new(0_usize));
        let mut flight = Flight::for_tests(observing_uploads(&uploads));
        flight.ctx.request_snapshot = Some(praxis_filter::Request {
            method: Method::POST,
            uri: "/".parse().unwrap(),
            headers: HeaderMap::new(),
        });
        let (upload, mut client) = streaming_upload(&flight.ctx).await;
        let (relay, body) = Relay::new();
        let relaying = Relaying {
            connector,
            flight,
            read_timeout: Some(Duration::from_millis(250)),
            relay,
            session,
            start: Start::Fresh,
            upload,
        };
        ProgressFixture {
            _upstream: upstream,
            relaying,
            writer: client.stream.take().unwrap(),
            uploads,
            body,
        }
    }

    #[tokio::test]
    async fn queued_upload_retry_waits_only_after_a_blocked_write() {
        let mut fixture = progress_fixture().await;
        let relay = &mut fixture.relaying;
        let queued = relay
            .upload
            .accept(
                &mut relay.flight,
                Ok(DownstreamFrame::Data(Bytes::from_static(b"body"))),
                false,
            )
            .await;
        assert!(queued.is_ok(), "the upload must be queued");
        tokio::time::pause();
        let before = Instant::now();
        let mut due = None;
        assert!(matches!(
            relay.next_step(&mut due, true).await,
            Step::Upload(UploadStep::Retry)
        ));
        assert_eq!(before.elapsed(), Duration::ZERO);
        assert!(matches!(
            relay.next_step(&mut due, false).await,
            Step::Upload(UploadStep::Retry)
        ));
        assert!(before.elapsed() >= UPLOAD_RETRY);
    }

    /// Repeated upload progress must not renew a stalled response-read deadline.
    async fn assert_stalled_upload_times_out() {
        let ProgressFixture {
            _upstream,
            mut relaying,
            mut writer,
            uploads,
            body,
        } = progress_fixture().await;
        // Establish real sockets first, then run the deadline and recurring
        // client progress on virtual time. A reset on any upload event now
        // keeps the pump alive until the distinct two-second watchdog fails.
        tokio::time::pause();
        let started = Instant::now();
        let pumping = tokio::spawn(async move { relaying.pump(&mut None).await });
        let writing = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if writer.write_all(b"1\r\nx\r\n").await.is_err() {
                    break;
                }
            }
        });
        let outcome = tokio::time::timeout(Duration::from_secs(2), pumping).await;
        let elapsed = started.elapsed();
        writing.abort();
        tokio::time::resume();
        let ended = outcome
            .expect("ongoing upload must not renew the read deadline")
            .unwrap();
        assert_stalled_outcome(ended, elapsed, &uploads);
        drop(body);
    }

    /// Check both the timeout result and that several upload hooks ran first.
    fn assert_stalled_outcome(ended: Ended, elapsed: Duration, uploads: &Arc<Mutex<usize>>) {
        assert!(
            matches!(ended, Ended::Upstream(failure) if failure.kind == FailureKind::ReadTimeout),
            "upload progress must not renew the response read deadline"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "the deadline must remain near one interval"
        );
        assert!(
            *uploads.lock().unwrap() >= 3,
            "multiple upload frames must actually pass the request body hook"
        );
    }

    /// A timely upstream body remains deliverable under the same read budget.
    async fn assert_timely_upstream_data_arrives() {
        let (_upstream, connector, session) = answered(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
        let (mut relaying, body) = relaying(connector, empty_pipeline(), session, Start::Fresh, true).await;
        relaying.read_timeout = Some(Duration::from_millis(250));
        assert_eq!(
            run_and_collect(relaying, body).await.unwrap(),
            "ok",
            "timely upstream data must still arrive"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Trailer outcomes paired with an EOF body-producing filter.
    #[derive(Clone, Copy, Debug)]
    enum EofTrailerMode {
        /// No trailer hook: EOF must still precede forwarded trailers.
        NoHook,
        /// Leave upstream trailers intact.
        Forward,
        /// Deliberately replace trailers with a final body suffix.
        Convert,
        /// Mutate the trailer map, then fail open.
        Fail,
    }

    /// Compare both output channels, including the complete restored trailer map.
    fn assert_eof_outputs(mode: EofTrailerMode, collected: http_body_util::Collected<Bytes>, expected_body: &str) {
        let mut expected_trailers = HeaderMap::new();
        expected_trailers.insert("x-checksum", HeaderValue::from_static("9"));
        assert_eq!(
            collected.trailers(),
            (!matches!(mode, EofTrailerMode::Convert)).then_some(&expected_trailers),
            "{mode:?}: only deliberate conversion removes trailers; errors restore the entire original map"
        );
        assert_eq!(
            collected.to_bytes(),
            expected_body,
            "{mode:?}: preserve every byte in order"
        );
    }

    /// Produce a tail at EOF and record both callback order and invocation count.
    fn eof_trailer_script(mode: EofTrailerMode, events: &Arc<Mutex<Vec<&'static str>>>) -> Script {
        let body_events = Arc::clone(events);
        Script {
            response_body: Some((
                BodyMode::Stream,
                Arc::new(move |body, end_of_stream| {
                    if end_of_stream {
                        body_events.lock().unwrap().push("eof");
                        *body = Some(Bytes::from_static(b"tail"));
                    }
                    Ok(FilterAction::Continue)
                }),
            )),
            response_trailers: eof_trailer_hook(mode, events),
            ..Script::default()
        }
    }

    /// Exercise each representable shared outcome, including restoration after mutation.
    fn eof_trailer_hook(mode: EofTrailerMode, events: &Arc<Mutex<Vec<&'static str>>>) -> Option<TrailerHook> {
        if matches!(mode, EofTrailerMode::NoHook) {
            return None;
        }
        let events = Arc::clone(events);
        Some(Arc::new(move |trailers| {
            events.lock().unwrap().push("trailers");
            match mode {
                EofTrailerMode::NoHook | EofTrailerMode::Forward => Ok(None),
                EofTrailerMode::Convert => Ok(Some(Bytes::from_static(b"converted"))),
                EofTrailerMode::Fail => {
                    trailers.clear();
                    trailers.insert("x-partial", HeaderValue::from_static("leak"));
                    Err("trailer filter failed after mutation".into())
                },
            }
        }))
    }

    /// Observe EOF errors and rejection without allowing the trailer hook to run.
    fn failing_eof_script(reject: bool, events: &Arc<Mutex<Vec<&'static str>>>) -> Script {
        let body_events = Arc::clone(events);
        let trailer_events = Arc::clone(events);
        Script {
            response_body: Some((
                BodyMode::Stream,
                Arc::new(move |_body, end_of_stream| {
                    if end_of_stream {
                        body_events.lock().unwrap().push("eof");
                        return if reject {
                            Ok(FilterAction::Reject(praxis_filter::Rejection::status(451)))
                        } else {
                            Err("synthetic EOF failed".into())
                        };
                    }
                    Ok(FilterAction::Continue)
                }),
            )),
            response_trailers: Some(Arc::new(move |_trailers| {
                trailer_events.lock().unwrap().push("trailers");
                Ok(None)
            })),
            ..Script::default()
        }
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn upload_advances_while_the_preread_response_waits() {
        let mut fixture = progress_fixture().await;
        let relay = &mut fixture.relaying;
        let pipeline = crate::http::hyper::test_utils::build_scripted(
            Script::default(),
            "\n- filter: bandwidth_limit\n  mode: per_ip\n  download_bytes_per_sec: 1\n  burst_bytes: 0",
        );
        relay.flight.ctx.client_addr = Some(std::net::Ipv4Addr::LOCALHOST.into());
        relay.flight.ctx.cached_executed_filter_indices = vec![true; 2];
        let mut chunk = Some(Bytes::from_static(b"ok"));
        run_response_body(&pipeline, &mut chunk, false, &mut relay.flight.ctx)
            .await
            .unwrap();
        assert!(praxis_filter::download_grants_pending(&relay.flight.ctx.extensions));
        write_paced(&relay.relay, &mut relay.flight, Bytes::new())
            .await
            .unwrap();
        assert!(praxis_filter::download_grants_pending(&relay.flight.ctx.extensions));
        fixture.writer.write_all(b"1\r\nx\r\n").await.unwrap();
        tokio::time::timeout(Duration::from_millis(150), relay.send_preread(chunk, false))
            .await
            .map(|_| ())
            .expect_err("the response must still wait for bandwidth");
        assert_eq!(*fixture.uploads.lock().unwrap(), 1);
        assert!(
            !relay.upload.has_outgoing(),
            "the upload should already be handed upstream"
        );
    }

    #[cfg(feature = "bandwidth")]
    #[tokio::test]
    async fn trailers_release_buffered_body_through_download_admission() {
        let (_upstream, connector, session) = answered_with_trailers().await;
        let mode = BodyMode::StreamBuffer { max_bytes: Some(16) };
        let pipeline = crate::http::hyper::test_utils::build_scripted(
            Script {
                response_body: Some((mode, Arc::new(|_, _| Ok(FilterAction::Continue)))),
                response_trailers: Some(Arc::new(|_| Ok(None))),
                ..Script::default()
            },
            "\n- filter: bandwidth_limit\n  mode: per_ip\n  download_bytes_per_sec: 2\n  burst_bytes: 0",
        );
        let (mut relaying, body) = relaying(connector, pipeline, session, Start::Fresh, true).await;
        relaying.flight.ctx.client_addr = Some(std::net::Ipv4Addr::LOCALHOST.into());
        relaying.flight.ctx.response_body_mode = mode;
        relaying.flight.ctx.cached_executed_filter_indices = vec![true; 2];
        let driver = tokio::spawn(relaying.run(None));
        let mut collected = Box::pin(body.collect());
        tokio::time::timeout(Duration::from_millis(100), &mut collected)
            .await
            .expect_err("the buffered body must wait for allowance before trailers");
        let received = tokio::time::timeout(Duration::from_secs(4), collected)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            received.trailers().and_then(|map| map.get("x-checksum")),
            Some(&HeaderValue::from_static("9"))
        );
        assert_eq!(received.to_bytes(), Bytes::from_static(b"ok"));
        driver.await.unwrap();
    }

    /// Serve a chunked HTTP/1 body followed by a checksum trailer.
    async fn answered_with_trailers() -> (Upstream, HyperConnector, HyperSession) {
        answered(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nx-checksum: 9\r\n\r\n").await
    }

    /// Drive a real chunked upstream through the relay and retain body and trailer outcomes.
    async fn collect_trailer_response(script: Script) -> Result<http_body_util::Collected<Bytes>, BodyAborted> {
        let (_upstream, connector, session) = answered_with_trailers().await;
        let (relaying, body) = relaying(connector, scripted_pipeline(script), session, Start::Fresh, true).await;
        let relayed = tokio::spawn(relaying.run(None));
        let collected = tokio::time::timeout(Duration::from_secs(5), body.collect())
            .await
            .expect("the relay finishes");
        relayed.await.unwrap();
        collected
    }

    /// A relay of `session`'s body through `pipeline` from `start`, and the
    /// client's body it feeds; the request had no body when `settled`, else
    /// the client is still sending it.
    async fn relaying(
        connector: HyperConnector,
        pipeline: FilterPipeline,
        session: HyperSession,
        start: Start,
        settled: bool,
    ) -> (Relaying, ProxyBody) {
        let mut flight = Flight::for_tests(pipeline);
        flight.ctx.request_snapshot = Some(praxis_filter::Request {
            method: Method::GET,
            uri: "/".parse().unwrap(),
            headers: HeaderMap::new(),
        });
        let (upload, _client) = if settled {
            let (request, client) = client_request(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n").await;
            (
                Upload::new(DownstreamBody::new(request.into_body(), None), &flight.ctx),
                client,
            )
        } else {
            streaming_upload(&flight.ctx).await
        };
        let (relay, body) = Relay::new();
        let relaying = Relaying {
            connector,
            flight,
            read_timeout: Some(Duration::from_secs(5)),
            relay,
            session,
            start,
            upload,
        };
        (relaying, body)
    }

    /// Whether a connection to `upstream` comes from the pool once the last
    /// session's release had time to land.
    async fn reused_after_release(connector: &HyperConnector, upstream: &Upstream) -> bool {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let session = connector
            .connect(&upstream.peer(), Duration::from_secs(5))
            .await
            .unwrap();
        session.reused()
    }

    /// Run `relaying` while collecting `body`; the body, or `None` when it
    /// was aborted.
    async fn run_and_collect(relaying: Relaying, body: ProxyBody) -> Option<Bytes> {
        let relayed = tokio::spawn(relaying.run(None));
        let collected = tokio::time::timeout(Duration::from_secs(5), body.collect())
            .await
            .expect("the relay finishes");
        relayed.await.unwrap();
        collected.ok().map(http_body_util::Collected::to_bytes)
    }
}
