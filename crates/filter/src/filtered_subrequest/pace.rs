// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Prefix admission at the subrequest transport and output boundaries.

use std::{
    fmt,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use praxis_core::subrequest::{SubRequestClient, UploadControl};

use crate::{
    FilterError, PaceReservation, RequestExtensions,
    bandwidth::{take_download, take_upload},
};

/// Upload ownership shared only by one exchange and its cancellation guard.
pub(super) struct Upload {
    /// Prepared bytes, the current owned prefix, and any admission error.
    state: Mutex<UploadState>,
    /// Original charges at each limiter position, retained only as a replay template.
    #[cfg(feature = "chain-binding")]
    replay: PaceReservation,
    /// Absolute step deadline, including DNS and pacing.
    deadline: Instant,
    /// Distinguishes time spent pacing from time spent dialing or writing.
    in_transport: Arc<AtomicBool>,
}

/// No shared accounting lock survives an asynchronous wait.
struct UploadState {
    /// Unsent bytes have not spent capacity.
    plan: Option<PaceReservation>,
    /// The current prefix stays refundable until the writer accepts it.
    prefix: Option<PaceReservation>,
    /// Admission errors must not be classified as upstream failures.
    error: Option<String>,
}

impl fmt::Debug for Upload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubrequestUpload").finish_non_exhaustive()
    }
}

impl Upload {
    /// Take the body hook's prepared charges without spending any allowance.
    pub(super) fn from_extensions(
        extensions: &mut RequestExtensions,
        deadline: Instant,
        in_transport: &Arc<AtomicBool>,
    ) -> Option<Arc<Self>> {
        take_upload(extensions).map(|plan| {
            #[cfg(feature = "chain-binding")]
            let replay = plan.prepare_replay();
            Arc::new(Self {
                #[cfg(feature = "chain-binding")]
                replay,
                state: Mutex::new(UploadState {
                    plan: Some(plan),
                    prefix: None,
                    error: None,
                }),
                deadline,
                in_transport: Arc::clone(in_transport),
            })
        })
    }

    /// Scope admission to this request without altering the shared client.
    pub(super) fn client(self: &Arc<Self>, client: &SubRequestClient) -> SubRequestClient {
        let control: Arc<dyn UploadControl> = Arc::<Self>::clone(self);
        client.with_upload_control(control)
    }

    /// A replayed body spends the same shared budgets, without carrying unsent debt.
    #[cfg(feature = "chain-binding")]
    pub(super) fn prepare_retry(&self) {
        let mut state = self.lock();
        state.prefix = None;
        state.plan = Some(self.replay.prepare_replay());
    }

    /// Recover a pacing failure before response-origin classification.
    pub(super) fn take_error(&self) -> Option<FilterError> {
        self.lock().error.take().map(Into::into)
    }

    /// Lock only the exchange-local ownership slots.
    fn lock(&self) -> MutexGuard<'_, UploadState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl UploadControl for Upload {
    fn prepare(&self, available: usize) -> Pin<Box<dyn Future<Output = Result<usize, String>> + Send + '_>> {
        Box::pin(async move {
            self.in_transport.store(false, Ordering::Release);
            let mut plan = self.lock().plan.take().ok_or("upload admission was cancelled")?;
            let admitted = plan.acquire_prefix(available, Some(self.deadline)).await;
            match admitted {
                Ok((bytes, prefix)) => {
                    let mut state = self.lock();
                    state.plan = Some(plan);
                    state.prefix = Some(prefix);
                    drop(state);
                    self.in_transport.store(true, Ordering::Release);
                    Ok(bytes)
                },
                Err(error) => {
                    self.admission_failed(&error.to_string());
                    Err(error.to_string())
                },
            }
        })
    }

    fn sent(&self, bytes: usize) {
        let prefix = self.lock().prefix.take();
        if let Some(prefix) = prefix {
            prefix.commit_bytes(bytes);
        }
    }

    fn in_admission(&self) -> bool {
        !self.in_transport.load(Ordering::Acquire)
    }

    fn admission_failed(&self, reason: &str) {
        self.in_transport.store(false, Ordering::Release);
        self.lock().error = Some(reason.to_owned());
    }
}

/// Pace a buffered result after its body ceiling has already accepted it.
///
/// # Errors
/// Returns an error if a bounded portion cannot fit the absolute step deadline.
pub(super) async fn pace_download(extensions: &mut RequestExtensions, deadline: Instant) -> Result<(), FilterError> {
    finish_plan(take_download(extensions), deadline).await
}

/// Admit buffered output that is handed off as soon as this returns.
///
/// A failure or cancellation part way through revokes the prefixes already
/// admitted, because none of the output reaches the caller.
pub(super) async fn finish_plan(plan: Option<PaceReservation>, deadline: Instant) -> Result<(), FilterError> {
    let mut held = crate::HeldOutput::default();
    if let Some(plan) = plan {
        held.admit(plan, deadline).await?;
    }
    held.keep();
    Ok(())
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "test fixtures")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;
    use crate::bandwidth::{Schedule, push_download, push_upload};

    #[tokio::test]
    async fn buffered_output_missing_its_deadline_refunds_admitted_prefixes() {
        let schedule = Schedule::new(1, 100);
        let mut extensions = RequestExtensions::new();
        push_download(&mut extensions, schedule.prepare(101));
        let deadline = Instant::now() + std::time::Duration::from_millis(100);
        pace_download(&mut extensions, deadline).await.unwrap_err();
        assert!(
            schedule.prepare(100).delay().is_zero(),
            "a body that is never returned must not spend the burst"
        );

        push_download(&mut extensions, schedule.prepare(100));
        pace_download(&mut extensions, Instant::now() + std::time::Duration::from_secs(1))
            .await
            .unwrap();
        assert!(
            !schedule.prepare(1).delay().is_zero(),
            "a returned body keeps its charge"
        );
    }

    fn test_upload(schedule: &Arc<Schedule>) -> Arc<Upload> {
        let mut extensions = RequestExtensions::new();
        push_upload(&mut extensions, schedule.prepare(1));
        Upload::from_extensions(
            &mut extensions,
            Instant::now() + std::time::Duration::from_secs(1),
            &Arc::new(AtomicBool::new(true)),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn another_upload_uses_the_burst_while_a_prepared_write_is_stalled() {
        let schedule = Schedule::new(1, 1000);
        let stalled = test_upload(&schedule);
        let sibling = test_upload(&schedule);
        assert_eq!(stalled.prepare(1).await.unwrap(), 1);
        let admitted = tokio::time::timeout(std::time::Duration::from_millis(30), sibling.prepare(1)).await;
        assert_eq!(
            admitted.expect("999 unused burst bytes must remain available").unwrap(),
            1
        );
        sibling.sent(1);
        stalled.sent(0);
        drop(sibling);
        drop(stalled);
        assert!(schedule.prepare(999).delay().is_zero());
        assert!(schedule.prepare(1000).delay() > std::time::Duration::from_millis(900));
    }

    #[tokio::test]
    async fn dropping_after_admission_refunds_the_entire_unsent_initial_burst() {
        let schedule = Schedule::new(1, 1_000_000);
        let mut extensions = RequestExtensions::new();
        push_upload(&mut extensions, schedule.prepare(1_000_000));
        let in_transport = Arc::new(AtomicBool::new(true));
        let upload = Upload::from_extensions(
            &mut extensions,
            Instant::now() + std::time::Duration::from_secs(1),
            &in_transport,
        )
        .unwrap();
        let bytes = upload.prepare(1_000_000).await.unwrap();
        assert!(bytes > 0);
        assert!(in_transport.load(Ordering::Acquire));
        drop(upload);
        assert!(
            schedule.prepare(1_000_000).delay().is_zero(),
            "admission never commits unsent bytes"
        );
    }
}
