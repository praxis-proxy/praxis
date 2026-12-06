// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Praxis Contributors

//! Owned prefix admission at Hyper's bounded request-body writer.

use std::{collections::VecDeque, fmt, time::Duration};

use bytes::Bytes;
use praxis_core::egress::{EgressError, hyper::HyperSession};
use praxis_filter::{PaceReservation, RequestExtensions, take_upload_pace};
use tokio::time::Instant;

/// Filter-position charges associated with one emitted body frame (or one pre-read body).
struct FramePlan {
    /// Unwritten output represented by this charge.
    remaining: usize,
    /// No grant is needed for a frame that bypassed the limiter.
    charge: Option<PaceReservation>,
}

impl FramePlan {
    /// Unpaced neighbors need only their combined length to locate the next charged frame.
    fn enqueue(self, queue: &mut VecDeque<Self>) {
        if self.charge.is_none()
            && let Some(previous) = queue.back_mut()
            && previous.charge.is_none()
        {
            previous.remaining = previous.remaining.saturating_add(self.remaining);
        } else {
            queue.push_back(self);
        }
    }

    /// Start the same output on a new attempt without spending shared allowance yet.
    fn replay(&self) -> Self {
        Self {
            remaining: self.remaining,
            charge: self.charge.as_ref().map(PaceReservation::prepare_replay),
        }
    }
}

/// Prepared bytes and the refundable prefix currently being handed to the writer.
#[derive(Default)]
pub(super) struct UploadPace {
    /// Each queued frame retains the amount charged at the filter's position.
    frames: VecDeque<FramePlan>,
    /// Full original frames retained by the upload's retry buffer.
    replay: VecDeque<FramePlan>,
    /// Charges accumulated while a buffering filter suppresses output.
    pending: Option<PaceReservation>,
    /// A timed-out send slice retains this prefix instead of charging it again.
    prefix: Option<(usize, PaceReservation)>,
    /// Distinguishes rate admission from a stalled upstream writer.
    pub(super) waiting: bool,
    /// Preserve the upstream read bound across cancelled admission slices.
    waiting_since: Option<Instant>,
}

impl fmt::Debug for UploadPace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadPace")
            .field("frames", &self.frames.len())
            .finish_non_exhaustive()
    }
}

impl UploadPace {
    /// Capture fresh body-hook charges, including a zero-delay initial burst.
    pub(super) fn capture(&mut self, charge: Option<PaceReservation>, output: usize, retain: bool) {
        if let Some(charge) = charge {
            if let Some(pending) = &mut self.pending {
                pending.append(charge);
            } else {
                self.pending = Some(charge);
            }
        }
        if !retain {
            self.replay.clear();
        }
        if output > 0 {
            let frame = FramePlan {
                remaining: output,
                charge: self.pending.take(),
            };
            if retain {
                frame.replay().enqueue(&mut self.replay);
            }
            frame.enqueue(&mut self.frames);
        }
    }

    /// A pre-read body has one filter result. Streamed retries have one per emitted frame.
    pub(super) fn begin(&mut self, extensions: &mut RequestExtensions, replay_bytes: usize) {
        self.prefix = None;
        self.waiting = false;
        self.waiting_since = None;
        self.frames.clear();
        if let Some(prepared) = take_upload_pace(extensions) {
            self.replay.clear();
            if replay_bytes > 0 {
                let frame = FramePlan {
                    remaining: replay_bytes,
                    charge: Some(prepared),
                };
                frame.replay().enqueue(&mut self.replay);
                frame.enqueue(&mut self.frames);
            }
        } else {
            self.frames.extend(self.replay.iter().map(FramePlan::replay));
        }
    }

    /// Remove output only from the grant that belongs to the current frame.
    pub(super) fn advance(&mut self, bytes: usize) {
        if let Some(frame) = self.frames.front_mut() {
            frame.remaining = frame.remaining.saturating_sub(bytes);
            if frame.remaining == 0 {
                self.frames.pop_front();
            }
        }
    }

    /// Read-idle time still advances while the first prefix waits for capacity.
    pub(super) fn admission_age(&self) -> Duration {
        self.waiting_since.map_or(Duration::ZERO, |started| started.elapsed())
    }

    /// Whether this body is shaped, even when its initial burst has no wait.
    pub(super) fn enabled(&self) -> bool {
        self.frames.front().is_some_and(|frame| frame.charge.is_some())
    }

    /// Drop unsent ownership as soon as the request stops forwarding.
    pub(super) fn cancel(&mut self) {
        self.prefix = None;
        self.frames.clear();
        self.replay.clear();
        self.pending = None;
        self.waiting = false;
        self.waiting_since = None;
    }

    /// Keep one tentative prefix on the exchange across cancelled wait slices.
    async fn admit(&mut self, available: usize) -> Result<(), EgressError> {
        if self.prefix.is_none() {
            self.waiting = true;
            self.waiting_since.get_or_insert_with(Instant::now);
            let frame = self
                .frames
                .front_mut()
                .ok_or_else(|| EgressError::Io("missing upload frame".into()))?;
            let plan = frame
                .charge
                .as_mut()
                .ok_or_else(|| EgressError::Io("missing upload plan".into()))?;
            self.prefix = Some(
                plan.acquire_frame_prefix(available, frame.remaining, None)
                    .await
                    .map_err(|error| EgressError::Io(error.to_string()))?,
            );
        }
        Ok(())
    }

    /// Hand one bounded prefix to the cancellation-safe body channel.
    pub(super) async fn send(&mut self, session: &mut HyperSession, body: &Bytes) -> Result<usize, EgressError> {
        session.start_streaming_upload()?;
        self.admit(body.len()).await?;
        self.waiting = false;
        self.waiting_since = None;
        let bytes = self.prefix.as_ref().map_or(0, |(bytes, _permit)| *bytes);
        let chunk = body
            .get(..bytes)
            .ok_or_else(|| EgressError::Io("invalid upload prefix".into()))?;
        session
            .send_tracked_prefix(body.slice_ref(chunk), || {
                let prefix = self.prefix.take();
                move || {
                    if let Some((written, permit)) = prefix {
                        permit.commit_bytes(written);
                    }
                }
            })
            .await?;
        self.advance(bytes);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelling_after_one_replayed_frame_charges_only_its_original_input() -> Result<(), EgressError> {
        let budget = praxis_filter::TcpBandwidthPacer::new(Some(1), None, 1_000);
        let mut upload = UploadPace::default();
        // The first filter output shrank from 1,000 bytes to one. The second stayed at 1,000.
        for length in [1, 1_000] {
            upload.capture(Some(budget.reserve_upload(1_000).prepare_replay()), length, true);
        }
        upload.begin(&mut RequestExtensions::default(), 1_001);
        upload.admit(1).await?;
        let (sent, permit) = upload
            .prefix
            .take()
            .ok_or_else(|| EgressError::Io("missing first prefix".into()))?;
        assert_eq!(sent, 1);
        permit.commit_bytes(sent);
        upload.advance(sent);
        assert_eq!(
            upload
                .frames
                .front()
                .and_then(|frame| frame.charge.as_ref())
                .map(PaceReservation::remaining),
            Some(1_000)
        );
        upload.cancel();
        assert!(
            !budget.reserve_upload(1).delay().is_zero(),
            "the first replayed byte spent the full burst"
        );
        Ok(())
    }
}
