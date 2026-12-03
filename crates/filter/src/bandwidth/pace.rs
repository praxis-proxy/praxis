// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Praxis Contributors

//! Reservations handed from a filter to the protocol task that can wait.
//!
//! The filter crate does not sleep. HTTP upload grants are stored on the
//! request until the protocol waits and commits them. Download grants
//! become the delay the protocol sleeps before it writes the chunk, and
//! are committed only after that write succeeds. TCP grants are committed
//! only after the paced write succeeds.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use praxis_core::subrequest::SubRequestError;

use super::{
    schedule::{Admission, BandwidthGrant, CommittedCharge, Schedule},
    table::{Acquired, InFlightGuard},
};
#[cfg(test)]
use crate::Rejection;
use crate::RequestExtensions;

/// Identity of the downstream connection, shared by its requests and streams.
#[derive(Debug, Clone, Copy)]
pub struct DownstreamConnectionId(pub u64);

/// Upload grants waiting for the protocol to sleep and commit them.
#[derive(Default)]
struct UploadPace {
    /// Reservations for the current request chunk.
    grants: Vec<BandwidthGrant>,
}

/// Download grants waiting for Pingora's body-filter delay.
#[derive(Default)]
struct DownloadPace {
    /// Reservations for the current response chunk.
    grants: Vec<BandwidthGrant>,
}

/// Download schedules attached before a locally generated response.
#[derive(Default)]
struct GeneratedDownloadSchedules {
    /// One schedule for each attached bandwidth filter instance.
    schedules: Vec<Arc<Schedule>>,
}

/// Active generated-download state at entry to a nested body.
pub(crate) struct GeneratedDownloadScope {
    /// Parent schedules precede any schedules introduced by the nested chain.
    schedules: usize,
    /// Whether the parent already required an early response-head flush.
    limited: bool,
}

impl GeneratedDownloadScope {
    /// Checkpoint active schedules without changing their shared debt.
    pub(crate) fn capture(extensions: &RequestExtensions) -> Self {
        Self {
            schedules: extensions
                .get::<GeneratedDownloadSchedules>()
                .map_or(0, |plans| plans.schedules.len()),
            limited: limits_download(extensions),
        }
    }

    /// Remove only schedules and markers introduced by the nested chain.
    pub(crate) fn restore(self, extensions: &mut RequestExtensions) {
        if let Some(plans) = extensions.get_mut::<GeneratedDownloadSchedules>() {
            plans.schedules.truncate(self.schedules);
        }
        if !self.limited {
            extensions.remove::<DownloadLimited>();
        }
    }
}

/// Remember a download budget for responses that bypass body filters.
pub(crate) fn push_download_schedule(extensions: &mut RequestExtensions, schedule: Arc<Schedule>) {
    extensions
        .get_or_insert_with(GeneratedDownloadSchedules::default)
        .schedules
        .push(schedule);
}

/// Reserve a locally generated body unless body filters already reserved it.
pub fn reserve_generated_download(extensions: &mut RequestExtensions, bytes: u64) {
    if download_grants_pending(extensions) || bytes == 0 {
        return;
    }
    let grants: Vec<_> = extensions
        .get::<GeneratedDownloadSchedules>()
        .map_or_else(Vec::new, |attached| {
            attached
                .schedules
                .iter()
                .map(|schedule| schedule.prepare(bytes))
                .collect()
        });
    for grant in grants {
        push_download(extensions, grant);
    }
}

/// Prepare additional generated output even when a callback body already has a grant.
pub(crate) fn generated_download_plan(extensions: &RequestExtensions, bytes: u64) -> Option<PaceReservation> {
    let attached = extensions.get::<GeneratedDownloadSchedules>()?;
    let grants = attached
        .schedules
        .iter()
        .map(|schedule| schedule.prepare(bytes))
        .collect();
    Some(PaceReservation {
        settled: Vec::new(),
        grants,
        output_bytes: None,
    })
}

/// One paced direction inside a [`TcpBandwidthPacer`].
struct Leg {
    /// Upload schedule. `None` leaves that direction unlimited.
    upload: Option<Arc<Schedule>>,

    /// Download schedule. `None` leaves that direction unlimited.
    download: Option<Arc<Schedule>>,

    /// Holds the table slot until the connection ends.
    _guard: InFlightGuard,
}

/// Byte pacer for one TCP connection.
///
/// Several bandwidth filters on the same connection add one leg each.
/// A reservation waits for every leg.
pub struct TcpBandwidthPacer {
    /// Legs added during connect. Read by both copy directions.
    legs: Mutex<Vec<Leg>>,
}

/// Bytes reserved from every applicable leg.
///
/// Commit after the bytes are written. Dropping the reservation refunds
/// whatever was not committed.
#[must_use = "commit the reservation after a successful write, or drop it to refund"]
pub struct PaceReservation {
    /// Charges shared by the applicable filter instances.
    grants: Vec<BandwidthGrant>,
    /// Output length represented by an acquired prefix, for partial-write settlement.
    output_bytes: Option<u64>,
    /// Transformed input already committed while admitting this prefix.
    ///
    /// Dropping keeps these charges; only a [`HeldOutput`] revokes them.
    settled: Vec<CommittedCharge>,
}

/// Buffered output admitted with every charge still revocable.
///
/// Each prefix is committed so the next one sees refill, but nothing reaches
/// the client until the whole body is handed off. Call [`HeldOutput::keep`]
/// at hand-off; dropping it, including on error or cancellation, revokes the
/// charges and refunds the unadmitted rest.
#[derive(Default)]
#[must_use = "call keep() when the output is handed off, or drop it to refund"]
pub(crate) struct HeldOutput {
    /// Plan being admitted, retained so a cancelled admission is revoked too.
    admitting: Option<PaceReservation>,
    /// Committed prefixes, oldest first.
    charges: Vec<CommittedCharge>,
}

/// A cancelled admission restores its tentative charge to the caller's plan.
struct PendingPrefix<'admission> {
    /// Remaining unsent plan borrowed only by this admission future.
    parent: &'admission mut PaceReservation,
    /// Taken on success; otherwise refunded and restored by `Drop`.
    prefix: Option<PaceReservation>,
}

impl Drop for PendingPrefix<'_> {
    fn drop(&mut self) {
        if let Some(prefix) = self.prefix.take() {
            for grant in prefix.grants {
                append_charge(&mut self.parent.grants, grant);
            }
            self.parent.settled.extend(prefix.settled);
        }
    }
}

impl HeldOutput {
    /// Admit all of `plan` before `deadline`, keeping its charges revocable.
    ///
    /// # Errors
    /// Returns an error if the output cannot be admitted before `deadline`.
    pub(crate) async fn admit(&mut self, plan: PaceReservation, deadline: Instant) -> Result<(), crate::FilterError> {
        let Self { admitting, charges } = self;
        let plan = admitting.insert(plan);
        let admitted = async {
            while plan.remaining() != 0 {
                let available = usize::try_from(plan.remaining()).unwrap_or(usize::MAX);
                let (bytes, prefix) = plan.acquire_prefix(available, Some(deadline)).await?;
                prefix.settle_bytes(bytes, |charge| charges.push(charge));
            }
            Ok(())
        }
        .await;
        if let Some(plan) = admitting.take() {
            charges.extend(plan.settled);
        }
        admitted
    }

    /// The output was handed off; its charges are final.
    pub(crate) fn keep(mut self) {
        self.charges.clear();
        if let Some(plan) = self.admitting.as_mut() {
            plan.settled.clear();
        }
    }
}

impl Drop for HeldOutput {
    fn drop(&mut self) {
        let interrupted = self.admitting.take().map(|plan| plan.settled).unwrap_or_default();
        for charge in interrupted.into_iter().rev().chain(self.charges.drain(..).rev()) {
            charge.revoke();
        }
    }
}

impl TcpBandwidthPacer {
    /// Create a pacer with private schedules that are not shared.
    ///
    /// `None` leaves that direction unlimited. A zero rate is treated as
    /// unlimited. `burst_bytes == 0` paces from the first byte. The
    /// bandwidth filter does not use this constructor; it installs legs
    /// from its own table so connections can share a budget.
    #[must_use]
    pub fn new(upload_bytes_per_sec: Option<u64>, download_bytes_per_sec: Option<u64>, burst_bytes: u64) -> Self {
        let pacer = Self::empty();
        pacer.push(Acquired {
            upload: schedule_for(upload_bytes_per_sec, burst_bytes),
            download: schedule_for(download_bytes_per_sec, burst_bytes),
            guard: InFlightGuard::detached(),
        });
        pacer
    }

    /// Create a pacer with no legs.
    pub(crate) fn empty() -> Self {
        Self {
            legs: Mutex::new(Vec::new()),
        }
    }

    /// Add a table-backed leg. The guard keeps that slot ineligible for eviction.
    pub(crate) fn push(&self, acquired: Acquired) {
        self.lock().push(Leg {
            upload: acquired.upload,
            download: acquired.download,
            _guard: acquired.guard,
        });
    }

    /// Reserve `bytes` on every upload leg.
    pub fn reserve_upload(&self, bytes: u64) -> PaceReservation {
        self.reserve(bytes, true)
    }

    /// Reserve `bytes` on every upload leg as if the current time were `now` nanoseconds.
    #[cfg(test)]
    pub(crate) fn reserve_upload_at(&self, bytes: u64, now: i128) -> PaceReservation {
        let grants = self
            .schedules(true)
            .iter()
            .map(|schedule| schedule.reserve_at(bytes, now))
            .collect();
        PaceReservation {
            settled: Vec::new(),
            grants,
            output_bytes: None,
        }
    }

    /// Reserve `bytes` on every download leg.
    pub fn reserve_download(&self, bytes: u64) -> PaceReservation {
        self.reserve(bytes, false)
    }

    /// Reserve `bytes` on the selected direction of every leg.
    fn reserve(&self, bytes: u64, upload: bool) -> PaceReservation {
        let schedules = self.schedules(upload);
        let grants = schedules.iter().map(|schedule| schedule.prepare(bytes)).collect();
        PaceReservation {
            settled: Vec::new(),
            grants,
            output_bytes: None,
        }
    }

    /// Clone the schedules for `upload` or download without holding them across a wait.
    fn schedules(&self, upload: bool) -> Vec<Arc<Schedule>> {
        self.lock()
            .iter()
            .filter_map(|leg| direction_schedule(leg, upload))
            .collect()
    }

    /// Lock the leg list, recovering from a poisoned mutex.
    fn lock(&self) -> MutexGuard<'_, Vec<Leg>> {
        self.legs.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl std::fmt::Debug for PaceReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaceReservation")
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}

impl PaceReservation {
    /// A plan over `grants` with no output mapping, for focused tests.
    #[cfg(test)]
    fn planned(grants: Vec<BandwidthGrant>) -> Self {
        Self {
            grants,
            output_bytes: None,
            settled: Vec::new(),
        }
    }

    /// Longest remaining wait across independent budgets on this reservation.
    #[must_use]
    pub fn delay(&self) -> Duration {
        max_delay(&self.grants)
    }

    /// Largest remaining charge; prepared bytes have not spent shared capacity.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.grants.iter().map(|grant| grant.bytes).max().unwrap_or(0)
    }

    /// Accumulate prepared callback charges before their buffered output is released.
    pub fn append(&mut self, other: Self) {
        for grant in other.grants {
            append_charge(&mut self.grants, grant);
        }
    }

    /// Replay the original limiter-position charges without claiming allowance.
    pub fn prepare_replay(&self) -> Self {
        Self {
            settled: Vec::new(),
            grants: self
                .grants
                .iter()
                .map(|grant| grant.schedule.prepare(grant.bytes))
                .collect(),
            output_bytes: None,
        }
    }

    /// Prepare another body attempt against these same shared budgets.
    pub fn prepare_again(&self, bytes: u64) -> Self {
        Self {
            settled: Vec::new(),
            grants: self.grants.iter().map(|grant| grant.schedule.prepare(bytes)).collect(),
            output_bytes: None,
        }
    }

    /// Reserve and acquire one bounded output prefix without holding shared locks.
    ///
    /// When one transformed output byte represents more input than a burst can
    /// admit, processed input is charged in bounded portions before that byte
    /// is returned. Cancellation refunds only the unadmitted remainder.
    ///
    /// # Errors
    /// Returns an error if the prefix cannot be released before `deadline`.
    pub fn acquire_prefix(
        &mut self,
        available: usize,
        deadline: Option<Instant>,
    ) -> impl Future<Output = Result<(usize, Self), crate::FilterError>> {
        self.acquire_frame_prefix(available, available, deadline)
    }

    /// Acquire up to one frame from a plan spanning several output frames.
    ///
    /// # Errors
    /// Returns an error when the frame exceeds the remaining output, or admission times out.
    pub async fn acquire_frame_prefix(
        &mut self,
        frame: usize,
        remaining: usize,
        deadline: Option<Instant>,
    ) -> Result<(usize, Self), crate::FilterError> {
        if frame > remaining {
            return Err("bandwidth frame exceeds remaining output".into());
        }
        loop {
            let prefix = self.mapped_prefix(frame, remaining);
            let bytes = prefix.output_bytes.unwrap_or_default();
            let mut pending = PendingPrefix {
                parent: self,
                prefix: Some(prefix),
            };
            if let Some(prefix) = pending.prefix.as_mut() {
                prefix.drain_transformed_charge(deadline).await?;
                if !prefix.wait_ready(deadline).await? {
                    continue;
                }
            }
            let prefix = pending
                .prefix
                .take()
                .ok_or_else(|| -> crate::FilterError { "missing bandwidth prefix".into() })?;
            return Ok((usize::try_from(bytes).unwrap_or(usize::MAX), prefix));
        }
    }

    /// Map output to limiter-position charges without reserving an oversized debt.
    fn mapped_prefix(&mut self, frame: usize, available: usize) -> Self {
        let bytes = self
            .prefix_size(available)
            .min(u64::try_from(frame).unwrap_or(u64::MAX));
        let grants = self
            .grants
            .iter_mut()
            .filter(|grant| grant.bytes != 0)
            .map(|grant| grant.split_plan(mapped_charge(grant.bytes, bytes, available)))
            .collect();
        Self {
            grants,
            output_bytes: Some(bytes),
            settled: Vec::new(),
        }
    }

    /// Account for transformed input that cannot fit behind one output byte.
    ///
    /// These bytes already passed the limiter before the body shrank. Admit them
    /// in bounded portions; cancellation refunds the unadmitted remainder.
    async fn drain_transformed_charge(&mut self, deadline: Option<Instant>) -> Result<(), crate::FilterError> {
        while let Some(portion) = self.transformed_portion() {
            let mut pending = PendingPrefix {
                parent: self,
                prefix: Some(portion),
            };
            if let Some(portion) = pending.prefix.as_mut()
                && !portion.wait_ready(deadline).await?
            {
                continue;
            }
            if let Some(portion) = pending.prefix.take() {
                for grant in portion.grants {
                    pending.parent.settled.extend(grant.commit());
                }
            }
        }
        Ok(())
    }

    /// Take one bounded portion from each oversized leg so their waits overlap.
    fn transformed_portion(&mut self) -> Option<Self> {
        if self.output_bytes != Some(1) {
            return None;
        }
        let grants: Vec<_> = self
            .grants
            .iter_mut()
            .filter(|grant| grant.bytes > grant.max_prefix())
            .map(|grant| {
                let quantum = grant.max_prefix();
                grant.split_plan(grant.bytes.saturating_sub(quantum).min(quantum))
            })
            .collect();
        (!grants.is_empty()).then_some(Self {
            settled: Vec::new(),
            grants,
            output_bytes: None,
        })
    }

    /// Bound one write by the tightest configured progress quantum.
    fn prefix_size(&self, available: usize) -> u64 {
        let available = u64::try_from(available).unwrap_or(u64::MAX);
        let limit = self
            .grants
            .iter()
            .filter(|grant| grant.bytes != 0)
            .map(|grant| {
                u64::try_from(
                    u128::from(grant.quantum())
                        .saturating_mul(u128::from(available))
                        .saturating_div(u128::from(grant.bytes)),
                )
                .unwrap_or(u64::MAX)
                .max(1)
            })
            .min()
            .unwrap_or(available);
        available.min(limit)
    }

    /// Commit the portion accepted by a writer and refund the unsent tail.
    pub fn commit_bytes(self, bytes: usize) {
        self.settle_bytes(bytes, drop);
    }

    /// Commit the accepted portion, handing each committed charge to `charged`.
    fn settle_bytes(self, bytes: usize, mut charged: impl FnMut(CommittedCharge)) {
        let written = u64::try_from(bytes).unwrap_or(u64::MAX);
        let output = self.output_bytes.unwrap_or_else(|| self.remaining()).max(1);
        for grant in self.grants {
            let accepted = u128::from(grant.bytes)
                .saturating_mul(u128::from(written))
                .div_ceil(u128::from(output));
            if let Some(charge) = grant.commit_partial(u64::try_from(accepted).unwrap_or(u64::MAX)) {
                charged(charge);
            }
        }
        self.settled.into_iter().for_each(charged);
    }

    /// Acquire every leg, or request remapping if concurrent claims reduce capacity.
    async fn wait_ready(&mut self, deadline: Option<Instant>) -> Result<bool, crate::FilterError> {
        loop {
            let blocked = self.grants.iter_mut().find_map(|grant| match grant.try_acquire() {
                Admission::Ready => None,
                wait @ (Admission::At(..) | Admission::Busy(_) | Admission::Resize | Admission::Overflow) => Some(wait),
            });
            let Some(blocked) = blocked else {
                return Ok(true);
            };
            for grant in &mut self.grants {
                grant.unclaim();
            }
            if matches!(blocked, Admission::Resize) {
                return Ok(false);
            }
            wait_for_admission(blocked, deadline).await?;
        }
    }

    /// Mark every grant as sent.
    pub fn commit(self) {
        for grant in self.grants {
            grant.commit();
        }
    }
}

/// Map final output back to the bytes observed independently at each limiter.
fn mapped_charge(remaining: u64, prefix: u64, available: usize) -> u64 {
    if available == 0 {
        return 0;
    }
    u64::try_from(
        u128::from(remaining)
            .saturating_mul(u128::from(prefix))
            .div_ceil(u128::try_from(available).unwrap_or(u128::MAX)),
    )
    .unwrap_or(u64::MAX)
}

/// Store an upload grant on the request.
pub(crate) fn push_upload(extensions: &mut RequestExtensions, grant: BandwidthGrant) {
    append_charge(&mut extensions.get_or_insert_with(UploadPace::default).grants, grant);
}

/// Store a download grant on the request.
pub(crate) fn push_download(extensions: &mut RequestExtensions, grant: BandwidthGrant) {
    append_charge(&mut extensions.get_or_insert_with(DownloadPace::default).grants, grant);
}

/// Keep a single charge per schedule so a prefix cannot wait on its own claim.
fn append_charge(charges: &mut Vec<BandwidthGrant>, mut grant: BandwidthGrant) {
    for charge in charges.iter_mut() {
        match charge.merge(grant) {
            None => return,
            Some(unmerged) => grant = unmerged,
        }
    }
    charges.push(grant);
}

/// Wait for the current upload grants.
///
/// `Some` is returned even when the wait is zero so the caller can commit
/// the grants. `None` means there is nothing to pace.
#[must_use]
pub fn upload_pace_delay(extensions: &RequestExtensions) -> Option<Duration> {
    let pace = extensions.get::<UploadPace>()?;
    if pace.grants.is_empty() {
        return None;
    }
    Some(max_delay(&pace.grants))
}

/// Delay Pingora should sleep before writing the current response chunk.
///
/// A zero wait returns `None` because Pingora treats that as "write now".
/// The grants stay stored until [`commit_download_pace`].
#[must_use]
pub fn download_pace_delay(extensions: &RequestExtensions) -> Option<Duration> {
    let pace = extensions.get::<DownloadPace>()?;
    if pace.grants.is_empty() {
        return None;
    }
    let delay = max_delay(&pace.grants);
    if delay.is_zero() { None } else { Some(delay) }
}

/// Move upload grants into a reservation that refunds if its wait is cancelled.
pub fn take_upload(extensions: &mut RequestExtensions) -> Option<PaceReservation> {
    let pace = extensions.remove::<UploadPace>()?;
    (!pace.grants.is_empty()).then_some(PaceReservation {
        settled: Vec::new(),
        grants: pace.grants,
        output_bytes: None,
    })
}

/// Move download grants into a reservation that refunds if its wait is cancelled.
pub fn take_download(extensions: &mut RequestExtensions) -> Option<PaceReservation> {
    extensions.get_mut::<DownloadPace>().map(|pace| PaceReservation {
        settled: Vec::new(),
        grants: std::mem::take(&mut pace.grants),
        output_bytes: None,
    })
}

/// Commit upload grants after the protocol has waited.
pub fn commit_upload_pace(extensions: &mut RequestExtensions) {
    if let Some(pace) = extensions.get_mut::<UploadPace>() {
        commit_grants(std::mem::take(&mut pace.grants));
    }
}

/// Commit download grants after the previous chunk was written.
pub fn commit_download_pace(extensions: &mut RequestExtensions) {
    if let Some(pace) = extensions.get_mut::<DownloadPace>() {
        commit_grants(std::mem::take(&mut pace.grants));
    }
}

/// Marks a request that has a download byte rate.
///
/// The protocol uses this to flush the response head before any body wait.
/// The marker stays for the request, including when the burst covers a body
/// and the wait is zero.
#[derive(Debug, Clone, Copy)]
pub struct DownloadLimited;

/// Whether `extensions` carries a download byte rate.
#[must_use]
pub fn limits_download(extensions: &RequestExtensions) -> bool {
    extensions.get::<DownloadLimited>().is_some()
}

/// Whether a download grant is still waiting for its write.
#[must_use]
pub fn download_grants_pending(extensions: &RequestExtensions) -> bool {
    extensions
        .get::<DownloadPace>()
        .is_some_and(|pace| !pace.grants.is_empty())
}

/// Refund upload grants that will not be sent.
pub fn cancel_upload_pace(extensions: &mut RequestExtensions) {
    if let Some(pace) = extensions.remove::<UploadPace>() {
        refund_grants(pace.grants);
    }
}

/// Refund download grants that will not be sent.
pub fn cancel_download_pace(extensions: &mut RequestExtensions) {
    if let Some(pace) = extensions.remove::<DownloadPace>() {
        refund_grants(pace.grants);
    }
}

/// Refund every uncommitted upload and download grant.
pub fn cancel_bandwidth(extensions: &mut RequestExtensions) {
    cancel_upload_pace(extensions);
    cancel_download_pace(extensions);
}

/// Commit grants after a finished transfer, or settle a failed one.
///
/// `success` commits an upload that already passed its wait. A failure
/// refunds an upload whose wait did not finish. Download grants still
/// stored here were already written, so both outcomes keep them on the
/// schedule. A write that failed has to cancel its grant first, through
/// [`settle_download_write`]: once a later reservation is the tail,
/// dropping the failed grant cannot refund it.
pub fn settle_bandwidth(extensions: &mut RequestExtensions, success: bool) {
    commit_download_pace(extensions);
    if success {
        commit_upload_pace(extensions);
    } else {
        cancel_upload_pace(extensions);
    }
}

/// Keep a download grant after its chunk was written, or refund it when the write failed.
///
/// The protocol calls this when the write returns. Waiting until the
/// request ends is too late: a later reservation makes this grant no
/// longer the tail, and then cancelling it leaves the bytes charged.
pub fn settle_download_write(extensions: &mut RequestExtensions, wrote: bool) {
    if wrote {
        commit_download_pace(extensions);
    } else {
        cancel_download_pace(extensions);
    }
}

/// Reason for dropping the connection without writing `rejection`.
///
/// `None` means the rejection is a normal response. A response header
/// cannot request this close.
pub fn connection_close_reason(extensions: &RequestExtensions) -> Option<&'static str> {
    extensions.get::<ConnectionClose>().map(|reason| reason.0)
}

/// Close metadata is trusted request state, never a response header or public literal field.
struct ConnectionClose(&'static str);

/// Ask the protocol to close this connection without modifying `Rejection`.
pub(crate) fn request_connection_close(extensions: &mut RequestExtensions, reason: &'static str) {
    extensions.insert(ConnectionClose(reason));
}

/// One shared wait satisfies every independent schedule.
fn max_delay(grants: &[BandwidthGrant]) -> Duration {
    grants.iter().map(BandwidthGrant::delay).max().unwrap_or_default()
}

/// Wait for either an absolute release time or the active writer to settle.
///
/// Missing the step deadline is the sub-request's own deadline error, so
/// callers end the step through the same terminal path as a late upstream.
async fn wait_for_admission(wait: Admission, deadline: Option<Instant>) -> Result<(), crate::FilterError> {
    if deadline.is_some_and(|deadline| deadline <= Instant::now()) {
        return Err(Box::new(SubRequestError::DeadlineExceeded));
    }
    if matches!(wait, Admission::Overflow) {
        return Err("bandwidth release time exceeds the monotonic clock range".into());
    }
    let waiting = admission_changed(wait);
    if let Some(deadline) = deadline {
        tokio::time::timeout_at(deadline.into(), waiting)
            .await
            .map_err(|_elapsed| -> crate::FilterError { Box::new(SubRequestError::DeadlineExceeded) })?;
    } else {
        waiting.await;
    }
    Ok(())
}

/// Wake on the planned refill time or any settlement that can return allowance.
async fn admission_changed(wait: Admission) {
    match wait {
        Admission::At(release, mut changed) => {
            tokio::select! {
                () = tokio::time::sleep_until(release.into()) => {},
                _settled = changed.changed() => {},
            }
        },
        Admission::Busy(mut changed) => {
            let _settled = changed.changed().await;
        },
        Admission::Ready | Admission::Resize | Admission::Overflow => {},
    }
}

/// Commit each grant so its drop does not refund sent bytes.
fn commit_grants(grants: Vec<BandwidthGrant>) {
    for grant in grants {
        grant.commit();
    }
}

/// Refund every uncommitted grant. Drop order does not change the result.
fn refund_grants(grants: Vec<BandwidthGrant>) {
    for grant in grants {
        drop(grant);
    }
}

/// Build a schedule when the rate is present and positive.
fn schedule_for(rate: Option<u64>, burst_bytes: u64) -> Option<Arc<Schedule>> {
    rate.filter(|value| *value > 0)
        .map(|value| Schedule::new(value, burst_bytes))
}

/// Clone one leg's schedule for the selected direction.
fn direction_schedule(leg: &Leg, upload: bool) -> Option<Arc<Schedule>> {
    let schedule = if upload {
        leg.upload.as_ref()
    } else {
        leg.download.as_ref()
    };
    schedule.map(Arc::clone)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[test]
    fn taking_a_body_plan_leaves_no_empty_plan_for_the_retry() {
        let mut extensions = RequestExtensions::default();
        let schedule = Schedule::new(1, 10);
        push_upload(&mut extensions, schedule.prepare(5));
        assert_eq!(take_upload(&mut extensions).unwrap().remaining(), 5);
        assert!(take_upload(&mut extensions).is_none());
    }

    #[tokio::test]
    async fn replay_spreads_transformed_charges_across_frames() {
        let first = Schedule::new(1, 1000);
        let second = Schedule::new(1, 1000);
        let original = PaceReservation::planned(vec![first.prepare(100), second.prepare(20)]);
        let mut replay = original.prepare_replay();
        let (bytes, permit) = replay.acquire_frame_prefix(3, 10, None).await.unwrap();
        assert_eq!(bytes, 3);
        permit.commit_bytes(bytes);
        assert_eq!(replay.remaining(), 70);
        assert!(first.prepare(970).delay().is_zero());
        assert!(second.prepare(994).delay().is_zero());
        let (bytes, permit) = replay.acquire_frame_prefix(7, 7, None).await.unwrap();
        assert_eq!(bytes, 7);
        permit.commit_bytes(bytes);
        assert!(first.prepare(901).delay() > Duration::ZERO);
        assert!(second.prepare(981).delay() > Duration::ZERO);
    }

    #[tokio::test]
    async fn transformed_output_preserves_each_stacked_charge_and_partial_settlement() {
        for (output, written) in [(100, 100), (100, 50), (2000, 2000)] {
            let first = Schedule::new(1, 2000);
            let second = Schedule::new(1, 2000);
            let mut plan = PaceReservation::planned(vec![first.prepare(1000), second.prepare(100)]);
            let (bytes, permit) = plan.acquire_prefix(output, None).await.unwrap();
            assert_eq!(bytes, output);
            permit.commit_bytes(written);
            assert_eq!(plan.remaining(), 0, "all limiter-position bytes map onto final output");
            let expected_first = 1000_usize.saturating_mul(written).div_ceil(output);
            let expected_second = 100_usize.saturating_mul(written).div_ceil(output);
            assert!(first.prepare(u64::try_from(2001 - expected_first).unwrap()).delay() > Duration::ZERO);
            assert!(second.prepare(u64::try_from(2001 - expected_second).unwrap()).delay() > Duration::ZERO);
        }
    }

    #[tokio::test]
    async fn shrinking_to_one_byte_drains_charges_larger_than_the_burst() {
        let first = Schedule::new(1000, 100);
        let second = Schedule::new(1, 100);
        let stacked = Schedule::new(1000, 100);
        let mut plan = PaceReservation::planned(vec![first.prepare(1000), second.prepare(1), stacked.prepare(1000)]);
        let started = Instant::now();
        let (bytes, permit) = plan
            .acquire_prefix(1, Some(started + Duration::from_secs(2)))
            .await
            .unwrap();
        assert_eq!(bytes, 1);
        assert_eq!(plan.remaining(), 0);
        permit.commit_bytes(bytes);
        assert!(
            started.elapsed() >= Duration::from_millis(850),
            "all 1000 input bytes must be paced"
        );
        assert!(
            first.prepare(100).delay() >= Duration::from_millis(80),
            "the final portion remains charged"
        );
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "stacked budgets share each wait"
        );
        assert!(stacked.prepare(100).delay() >= Duration::from_millis(80));
        assert!(
            second.prepare(99).delay().is_zero(),
            "the other limiter charges only its own byte"
        );
    }

    #[tokio::test]
    async fn cancelling_a_claim_wakes_a_writer_waiting_for_refill() {
        let schedule = Schedule::new(1, 1000);
        let mut used = PaceReservation::planned(vec![schedule.prepare(999)]);
        let (_, permit) = used.acquire_prefix(999, None).await.unwrap();
        permit.commit_bytes(999);
        let mut pending = PaceReservation::planned(vec![schedule.prepare(1)]);
        let (_, held) = pending.acquire_prefix(1, None).await.unwrap();
        let mut sibling = PaceReservation::planned(vec![schedule.prepare(1)]);
        let release = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(held);
        };
        let admission = sibling.acquire_prefix(1, Some(Instant::now() + Duration::from_millis(100)));
        let ((), admitted) = tokio::join!(release, admission);
        let (bytes, permit) = admitted.expect("returned allowance must wake an obsolete refill timer");
        assert_eq!(bytes, 1);
        permit.commit_bytes(bytes);
        drop(used);
        drop(pending);
        drop(sibling);
        assert!(schedule.prepare(1).delay() > Duration::from_millis(800));
    }

    #[tokio::test]
    async fn resizing_a_prefix_uses_allowance_left_by_a_concurrent_writer() {
        let schedule = Schedule::new(1, 1000);
        let mut large = PaceReservation::planned(vec![schedule.prepare(1000)]);
        let mut selected = large.mapped_prefix(1000, 1000);
        let mut small = PaceReservation::planned(vec![schedule.prepare(1)]);
        let (_, held) = small.acquire_prefix(1, None).await.unwrap();
        assert!(
            !selected.wait_ready(None).await.unwrap(),
            "the raced prefix must be remapped"
        );
        large.append(selected);
        let (bytes, permit) = large
            .acquire_prefix(1000, Some(Instant::now() + Duration::from_millis(30)))
            .await
            .unwrap();
        assert_eq!(
            bytes, 999,
            "remaining allowance must progress without waiting for the held write"
        );
        permit.commit_bytes(0);
        held.commit_bytes(1);
        drop(large);
        drop(small);
        assert!(
            schedule.prepare(999).delay().is_zero(),
            "the cancelled tail is fully refunded"
        );
        assert!(schedule.prepare(1000).delay() > Duration::from_millis(900));
    }

    #[tokio::test]
    async fn intervening_writer_does_not_inherit_the_full_transformed_charge() {
        let schedule = Schedule::new(1000, 100);
        let mut plan = PaceReservation::planned(vec![schedule.prepare(1000)]);
        let mut mapped = plan.mapped_prefix(1, 1);
        let intervening = schedule.reserve(1);
        assert!(
            intervening.delay().is_zero(),
            "mapping must not reserve all 1000 input bytes"
        );
        let mut portion = mapped.transformed_portion().unwrap();
        assert_eq!(portion.remaining(), 100);
        portion
            .wait_ready(Some(Instant::now() + Duration::from_millis(100)))
            .await
            .expect("only the intervening byte may delay this bounded portion");
        portion.commit();
        assert_eq!(mapped.remaining(), 900);
        assert_eq!(plan.remaining(), 0);
        drop(intervening);
        drop(mapped);
        drop(plan);
        assert!(
            schedule.prepare(1000).delay() > Duration::from_millis(950),
            "the admitted portion stays charged"
        );
    }

    #[test]
    fn dropping_a_mapped_plan_does_not_leave_debt_behind_an_intervening_writer() {
        let schedule = Schedule::new(1, 100);
        let mut plan = PaceReservation::planned(vec![schedule.prepare(1000)]);
        let mapped = plan.mapped_prefix(1, 1);
        let intervening = schedule.reserve(1);
        drop(mapped);
        drop(plan);
        assert!(
            intervening.delay().is_zero(),
            "dropping an unadmitted map cannot leave ghost debt"
        );
        intervening.commit();
        assert!(schedule.prepare(99).delay().is_zero());
        assert!(
            schedule.prepare(100).delay() > Duration::ZERO,
            "only the other writer's accepted byte is charged"
        );
    }

    #[tokio::test]
    async fn cancelled_shrinking_output_keeps_only_admitted_input_charged() {
        let schedule = Schedule::new(1, 1);
        let mut plan = PaceReservation::planned(vec![schedule.prepare(3)]);
        let wait = tokio::time::timeout(Duration::from_millis(20), plan.acquire_prefix(1, None)).await;
        assert!(wait.is_err(), "the second input portion must wait for refill");
        assert_eq!(plan.remaining(), 2, "the unadmitted remainder stays refundable");
        drop(plan);
        let delay = schedule.prepare(1).delay();
        assert!(
            delay > Duration::from_millis(800),
            "the processed first input byte stays charged"
        );
        assert!(
            delay <= Duration::from_secs(1),
            "the two unadmitted input bytes were refunded"
        );
    }

    #[tokio::test]
    async fn zero_byte_prefix_releases_its_claim_on_commit_or_drop() {
        for commit in [false, true] {
            let schedule = Schedule::new(100, 100);
            let mut plan = PaceReservation::planned(vec![schedule.prepare(1)]);
            let (bytes, permit) = plan.acquire_prefix(0, None).await.unwrap();
            assert_eq!(bytes, 0);
            if commit {
                permit.commit();
            } else {
                drop(permit);
            }
            assert_eq!(plan.remaining(), 1, "zero-byte admission preserves the plan");
            let (bytes, permit) = plan
                .acquire_prefix(1, Some(Instant::now() + Duration::from_millis(100)))
                .await
                .expect("a settled zero-byte prefix must not lock later writers");
            assert_eq!(bytes, 1);
            permit.commit_bytes(bytes);
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one release trace checks first-byte latency and every intermediate interval"
    )]
    async fn oversized_output_releases_the_initial_prefix_then_refilled_prefixes() {
        let started = Instant::now();
        let schedule = Schedule::new(100, 10);
        let mut plan = PaceReservation::planned(vec![schedule.prepare(40)]);
        let (first, permit) = plan.acquire_prefix(40, None).await.unwrap();
        let first_at = started.elapsed();
        assert_eq!(first, 10, "initial burst must be released before the tail");
        assert!(
            first_at < Duration::from_millis(100),
            "initial allowance makes immediate progress"
        );
        let mut releases = vec![(first_at, 0_usize)];
        let mut released = first;
        permit.commit_bytes(first);
        while plan.remaining() != 0 {
            let (bytes, permit) = plan
                .acquire_prefix(usize::try_from(plan.remaining()).unwrap(), None)
                .await
                .unwrap();
            let at = started.elapsed();
            assert!(bytes <= 10, "each prefix stays within the burst ceiling");
            let total = released.saturating_add(bytes);
            for (prior, before) in &releases {
                let refill = at
                    .saturating_sub(*prior)
                    .as_nanos()
                    .saturating_mul(100)
                    .saturating_div(1_000_000_000);
                assert!(
                    u128::try_from(total.saturating_sub(*before)).unwrap() <= 10_u128.saturating_add(refill),
                    "released bytes must fit every observed time interval"
                );
            }
            releases.push((at, released));
            released = total;
            permit.commit_bytes(bytes);
        }
        assert_eq!(released, 40);
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "the tail consumes refilled allowance"
        );
    }

    #[tokio::test]
    async fn no_burst_prefixes_progress_and_cancelled_waits_restore_the_plan() {
        let schedule = Schedule::new(100, 0);
        let mut plan = PaceReservation::planned(vec![schedule.prepare(100)]);
        let pending = tokio::time::timeout(Duration::from_millis(1), plan.acquire_prefix(100, None)).await;
        pending.expect_err("admission must still be waiting when the timeout cancels it");
        assert_eq!(
            plan.remaining(),
            100,
            "cancelling admission must not lose uncharged bytes"
        );
        let (bytes, permit) = plan.acquire_prefix(100, None).await.unwrap();
        assert_eq!(bytes, 1, "no-burst mode uses a nonempty bounded progress quantum");
        permit.commit_bytes(bytes);
    }

    #[tokio::test]
    async fn partial_write_preserves_sent_bytes_and_refunds_the_unsent_tail() {
        let schedule = Schedule::new(1, 1000);
        let mut plan = PaceReservation::planned(vec![schedule.prepare(1000)]);
        let (bytes, permit) = plan.acquire_prefix(1000, None).await.unwrap();
        assert_eq!(bytes, 1000);
        permit.commit_bytes(3);
        let next = schedule.prepare(998);
        assert!(
            next.delay() > Duration::from_millis(900),
            "three accepted bytes stay charged"
        );
        assert!(
            next.delay() <= Duration::from_millis(1100),
            "the other 997 bytes were refunded"
        );
    }

    /// A waiting sibling reuses only the unwritten tail after a transport reset.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "follows two writers through admission, reset, refund and reuse"
    )]
    async fn partial_reset_wakes_a_sibling_and_preserves_the_shared_burst() {
        use tokio::io::AsyncWriteExt as _;

        let pacer = TcpBandwidthPacer::new(Some(1), None, 16_384);
        let mut first = pacer.reserve_upload(16_384);
        let (bytes, permit) = first.acquire_prefix(16_384, None).await.unwrap();
        assert_eq!(bytes, 16_384);
        let mut second = pacer.reserve_upload(12_288);
        let (sent, accepted) = {
            let pending = second.acquire_prefix(12_288, None);
            tokio::pin!(pending);
            tokio::select! {
                biased;
                _result = &mut pending => panic!("the unsettled write holds the burst"),
                () = tokio::task::yield_now() => {},
            }
            let (mut writer, peer) = tokio::io::duplex(4_096);
            let accepted = writer.write(&vec![b'x'; bytes]).await.unwrap();
            assert_eq!(accepted, 4_096);
            drop(peer);
            let error = writer.write(b"remaining").await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
            permit.commit_bytes(accepted);
            let (sent, reclaimed) = tokio::time::timeout(Duration::from_secs(1), &mut pending)
                .await
                .expect("settlement must wake an already waiting sibling")
                .unwrap();
            reclaimed.commit_bytes(sent);
            (sent, accepted)
        };
        let mut reused = sent;
        while reused < 12_288 {
            let (bytes, permit) = second.acquire_prefix(12_288 - reused, None).await.unwrap();
            permit.commit_bytes(bytes);
            reused += bytes;
        }
        assert_eq!(accepted + reused, 16_384);
        assert!(
            !pacer.reserve_upload(1).delay().is_zero(),
            "accepted bytes remain charged"
        );
    }

    #[test]
    fn generated_body_is_not_reserved_twice() {
        let mut extensions = RequestExtensions::new();
        push_download_schedule(&mut extensions, Schedule::new(1_000, 0));
        reserve_generated_download(&mut extensions, 1_000);
        reserve_generated_download(&mut extensions, 1_000);
        assert_eq!(
            take_download(&mut extensions).unwrap().remaining(),
            1_000,
            "the second call must not duplicate the charge"
        );
    }

    #[test]
    fn stacked_upload_grants_share_the_longest_wait() {
        let mut extensions = RequestExtensions::new();
        let first = Schedule::new(1_000, 0);
        let second = Schedule::new(1_000, 0);
        push_upload(&mut extensions, first.reserve_at(1_000, 0));
        push_upload(&mut extensions, second.reserve_at(1_000, 0));
        assert_eq!(
            upload_pace_delay(&extensions),
            Some(Duration::from_secs(1)),
            "one wait satisfies both independent filters"
        );
    }

    #[test]
    fn a_zero_download_delay_is_hidden_from_pingora() {
        let mut extensions = RequestExtensions::new();
        let schedule = Schedule::new(1_000, 1_000);
        push_download(&mut extensions, schedule.reserve_at(100, 0));
        assert_eq!(
            download_pace_delay(&extensions),
            None,
            "a burst-covered chunk does not ask Pingora to sleep"
        );
        commit_download_pace(&mut extensions);
        assert_eq!(download_pace_delay(&extensions), None, "committed grants are gone");
    }

    #[test]
    fn cancel_refunds_an_uncommitted_upload() {
        let schedule = Schedule::new(1_000, 0);
        let mut extensions = RequestExtensions::new();
        push_upload(&mut extensions, schedule.reserve_at(1_000, 0));
        cancel_upload_pace(&mut extensions);
        let again = schedule.reserve_at(1_000, 0);
        assert_eq!(
            again.delay(),
            Duration::from_secs(1),
            "a cancelled tail reservation is refunded"
        );
    }

    #[test]
    fn a_failed_batch_refunds_every_unsent_grant() {
        let schedule = Schedule::new(1_000, 0);
        let mut extensions = RequestExtensions::new();
        push_download(&mut extensions, schedule.reserve_at(1_000, 0));
        push_download(&mut extensions, schedule.reserve_at(1_000, 0));
        cancel_download_pace(&mut extensions);

        let again = schedule.reserve_at(1_000, 0);
        assert_eq!(
            again.delay(),
            Duration::from_secs(1),
            "a failed batch returns every unsent byte"
        );
    }

    #[test]
    fn a_failed_download_write_refunds_its_grant() {
        let schedule = Schedule::new(1_000, 0);
        let mut extensions = RequestExtensions::new();
        push_download(&mut extensions, schedule.reserve_at(1_000, 0));
        settle_download_write(&mut extensions, false);
        settle_bandwidth(&mut extensions, false);

        let again = schedule.reserve_at(1_000, 0);
        assert_eq!(
            again.delay(),
            Duration::from_secs(1),
            "completion does not charge a chunk the client never received"
        );
    }

    #[test]
    fn a_successful_download_write_keeps_its_grant() {
        let schedule = Schedule::new(1_000, 0);
        let mut extensions = RequestExtensions::new();
        push_download(&mut extensions, schedule.reserve_at(1_000, 0));
        settle_download_write(&mut extensions, true);
        settle_bandwidth(&mut extensions, false);

        let later = schedule.reserve_at(1, 0);
        assert!(
            later.delay() >= Duration::from_secs(1),
            "a chunk that was written stays charged"
        );
    }

    #[test]
    fn a_failed_request_keeps_a_handed_off_download() {
        let upload = Schedule::new(1_000, 0);
        let download = Schedule::new(1_000, 0);
        let mut extensions = RequestExtensions::new();
        push_upload(&mut extensions, upload.reserve_at(1_000, 0));
        push_download(&mut extensions, download.reserve_at(1_000, 0));
        settle_bandwidth(&mut extensions, false);

        let refunded = upload.reserve_at(1_000, 0);
        assert_eq!(
            refunded.delay(),
            Duration::from_secs(1),
            "an upload still waiting is refunded"
        );
        let kept = download.reserve_at(1, 0);
        assert!(
            kept.delay() >= Duration::from_secs(1),
            "a download handed to the write path stays charged"
        );
    }

    #[test]
    fn a_close_reason_closes_the_connection() {
        let mut extensions = RequestExtensions::new();
        let _headed = Rejection::status(503).with_header("x-praxis-close-connection", "1");
        assert!(
            connection_close_reason(&extensions).is_none(),
            "headers cannot install trusted close metadata"
        );
        request_connection_close(&mut extensions, "bandwidth limit tracking table is full");
        assert_eq!(
            connection_close_reason(&extensions),
            Some("bandwidth limit tracking table is full")
        );
    }

    #[test]
    fn tcp_legs_share_the_longest_upload_wait() {
        let pacer = TcpBandwidthPacer::empty();
        pacer.push(Acquired {
            upload: Some(Schedule::new(1_000, 0)),
            download: None,
            guard: InFlightGuard::detached(),
        });
        pacer.push(Acquired {
            upload: Some(Schedule::new(1_000, 0)),
            download: None,
            guard: InFlightGuard::detached(),
        });
        let reservation = pacer.reserve_upload_at(1_000, 0);
        assert_eq!(
            reservation.delay(),
            Duration::from_secs(1),
            "one wait satisfies both legs"
        );
    }
}
