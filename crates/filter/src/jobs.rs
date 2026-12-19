// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Background job submission for filters.
//!
//! Filters submit work through [`JobHandle`], which wraps a
//! [`JobSubmitter`] implementation. The server crate provides the
//! concrete runtime; filters depend only on this trait.

use std::{fmt, pin::Pin, sync::Arc, time::Duration};

use tokio::sync::oneshot;

// -----------------------------------------------------------------------------
// JobId
// -----------------------------------------------------------------------------

/// Opaque identifier returned when a job is accepted.
///
/// ```
/// use praxis_filter::jobs::JobId;
///
/// let id = JobId::new(42);
/// assert_eq!(id.get(), 42);
/// assert_eq!(format!("{id}"), "job-42");
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct JobId(u64);

impl JobId {
    /// Create a new job identifier.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Return the underlying numeric identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "job-{}", self.0)
    }
}

// -----------------------------------------------------------------------------
// Job outcomes
// -----------------------------------------------------------------------------

/// The terminal state of one accepted background job.
///
/// Outcomes omit error and panic payloads. A process abort (including a panic
/// in a build with `panic = "abort"`) cannot deliver a result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobOutcome {
    /// The runtime discarded the job or stopped it before it finished.
    Cancelled,
    /// The job returned an error.
    Failed,
    /// The worker panicked and unwound.
    Panicked,
    /// The job returned `Ok(())`.
    Succeeded,
    /// The job exceeded its execution timeout.
    TimedOut,
}

/// The ID and single completion notification from [`JobHandle::submit_tracked`].
///
/// The runtime keeps no result history. Dropping a receipt abandons the
/// notification and lets the job continue. Keep the receipt to wait for the
/// result after the originating request ends.
///
/// ```
/// use praxis_filter::jobs::{JobId, JobOutcome, JobReceipt};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let (sender, receiver) = tokio::sync::oneshot::channel();
/// let receipt = JobReceipt::new(JobId::new(42), receiver);
/// let id = receipt.id();
/// sender.send(JobOutcome::Succeeded).unwrap();
/// assert_eq!(receipt.wait().await, (id, JobOutcome::Succeeded));
/// # }
/// ```
///
/// [`JobHandle::submit_tracked`]: JobHandle::submit_tracked
#[derive(Debug)]
pub struct JobReceipt {
    /// ID assigned at admission.
    id: JobId,
    /// The sole result slot, released when read or abandoned.
    receiver: oneshot::Receiver<JobOutcome>,
}

impl JobReceipt {
    /// Pair an accepted job with its result channel in a [`JobSubmitter`].
    /// Dropping the sender without a result signals cancellation.
    #[must_use]
    pub const fn new(id: JobId, receiver: oneshot::Receiver<JobOutcome>) -> Self {
        Self { id, receiver }
    }

    /// Identify the job before it finishes.
    #[must_use]
    pub const fn id(&self) -> JobId {
        self.id
    }

    /// Consume the receipt and return the job ID alongside its outcome.
    pub async fn wait(self) -> (JobId, JobOutcome) {
        (self.id, self.receiver.await.unwrap_or(JobOutcome::Cancelled))
    }
}

// -----------------------------------------------------------------------------
// JobSubmissionError
// -----------------------------------------------------------------------------

/// Why a job could not be enqueued.
#[derive(Clone, Debug)]
pub enum JobSubmissionError {
    /// The queue is full (slot count reached).
    QueueFull,
    /// Accepting the payload would exceed the byte budget.
    ByteBudgetExceeded,
    /// The payload exceeds the per-job size limit.
    PayloadTooLarge,
    /// No job runtime is configured.
    NoRuntime,
}

impl fmt::Display for JobSubmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull => f.write_str("job queue is full"),
            Self::ByteBudgetExceeded => f.write_str("queued job byte budget exceeded"),
            Self::PayloadTooLarge => f.write_str("job payload too large"),
            Self::NoRuntime => f.write_str("no background job runtime is configured"),
        }
    }
}

impl std::error::Error for JobSubmissionError {}

// -----------------------------------------------------------------------------
// JobSpec
// -----------------------------------------------------------------------------

/// Boxed, sendable future returned by a background job.
pub type JobFuture = Pin<Box<dyn Future<Output = Result<(), Box<dyn std::error::Error + Send + Sync>>> + Send>>;

/// A unit of background work to submit.
pub struct JobSpec {
    /// Human-readable label for logging and metrics.
    pub label: String,

    /// Per-job timeout override; `None` uses the configured default.
    pub timeout: Option<Duration>,

    /// The async closure to execute.
    pub task: JobFuture,
}

impl fmt::Debug for JobSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobSpec")
            .field("label", &self.label)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

// -----------------------------------------------------------------------------
// JobSubmitter
// -----------------------------------------------------------------------------

/// Trait for submitting background jobs from filters.
///
/// The server provides the concrete implementation backed by a bounded
/// channel and worker pool. Filters receive a [`JobHandle`] wrapper
/// that holds an `Arc<dyn JobSubmitter>`.
pub trait JobSubmitter: Send + Sync {
    /// Submit a job for background execution.
    ///
    /// Returns the assigned [`JobId`] on success. Submission is fire-and-forget.
    /// Use [`Self::submit_tracked`] to receive the outcome as well.
    ///
    /// # Errors
    ///
    /// Returns [`JobSubmissionError`] if the queue cannot accept the job.
    fn submit(&self, spec: JobSpec) -> Result<JobId, JobSubmissionError>;

    /// Submit work with a single completion notification.
    ///
    /// # Errors
    ///
    /// Returns [`JobSubmissionError`] if admission fails. Submitters without
    /// tracking support reject the job with [`JobSubmissionError::NoRuntime`].
    fn submit_tracked(&self, _spec: JobSpec) -> Result<JobReceipt, JobSubmissionError> {
        Err(JobSubmissionError::NoRuntime)
    }
}

// -----------------------------------------------------------------------------
// JobHandle
// -----------------------------------------------------------------------------

/// Cloneable handle that filters use to submit background jobs.
///
/// Wraps an `Arc<dyn JobSubmitter>` so it can be stored on
/// [`FilterPipeline`] and threaded into [`HttpFilterContext`] by
/// reference, following the same pattern as `KvStoreRegistry`.
///
/// [`FilterPipeline`]: crate::FilterPipeline
/// [`HttpFilterContext`]: crate::HttpFilterContext
#[derive(Clone)]
pub struct JobHandle(Arc<dyn JobSubmitter>);

impl JobHandle {
    /// Wrap a submitter implementation.
    pub fn new(submitter: Arc<dyn JobSubmitter>) -> Self {
        Self(submitter)
    }

    /// Submit a job through the underlying runtime.
    ///
    /// # Errors
    ///
    /// Returns [`JobSubmissionError`] if the queue cannot accept the job.
    pub fn submit(&self, spec: JobSpec) -> Result<JobId, JobSubmissionError> {
        self.0.submit(spec)
    }

    /// Submit a job and keep its [`JobReceipt`] to observe the outcome.
    ///
    /// # Errors
    ///
    /// Returns [`JobSubmissionError`] if no runtime supports tracking or the
    /// queue cannot accept the job.
    pub fn submit_tracked(&self, spec: JobSpec) -> Result<JobReceipt, JobSubmissionError> {
        self.0.submit_tracked(spec)
    }
}

impl fmt::Debug for JobHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobHandle").finish_non_exhaustive()
    }
}

// -----------------------------------------------------------------------------
// NullJobSubmitter
// -----------------------------------------------------------------------------

/// A submitter that always returns [`JobSubmissionError::NoRuntime`].
///
/// Used as the default when no `jobs:` section is configured.
///
/// ```
/// use std::sync::Arc;
///
/// use praxis_filter::jobs::{JobHandle, JobSpec, JobSubmissionError, NullJobSubmitter};
///
/// let handle = JobHandle::new(Arc::new(NullJobSubmitter));
/// let spec = JobSpec {
///     label: "test".to_owned(),
///     timeout: None,
///     task: Box::pin(async { Ok(()) }),
/// };
/// let err = handle.submit(spec).unwrap_err();
/// assert!(matches!(err, JobSubmissionError::NoRuntime));
/// ```
pub struct NullJobSubmitter;

impl JobSubmitter for NullJobSubmitter {
    fn submit(&self, _spec: JobSpec) -> Result<JobId, JobSubmissionError> {
        Err(JobSubmissionError::NoRuntime)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests use unwrap/expect for brevity"
)]
mod tests {
    use super::*;

    #[test]
    fn job_id_display() {
        assert_eq!(JobId::new(7).to_string(), "job-7");
    }

    #[test]
    fn null_submitter_returns_no_runtime() {
        let handle = JobHandle::new(Arc::new(NullJobSubmitter));
        let spec = || JobSpec {
            label: "noop".to_owned(),
            timeout: None,
            task: Box::pin(async { Ok(()) }),
        };
        assert!(
            matches!(handle.submit(spec()), Err(JobSubmissionError::NoRuntime)),
            "NullJobSubmitter should return NoRuntime"
        );
        assert!(
            matches!(handle.submit_tracked(spec()), Err(JobSubmissionError::NoRuntime)),
            "a submitter without tracking cannot promise an outcome"
        );
    }

    #[tokio::test]
    async fn dropping_the_sender_cancels_a_receipt() {
        let id = JobId::new(9);
        let (sender, receiver) = oneshot::channel();
        let receipt = JobReceipt::new(id, receiver);
        drop(sender);
        assert_eq!(receipt.wait().await, (id, JobOutcome::Cancelled), "cancelled job");
    }

    #[test]
    fn job_handle_is_clone() {
        let handle = JobHandle::new(Arc::new(NullJobSubmitter));
        let _cloned = handle.clone();
    }

    #[test]
    fn job_submission_error_display() {
        assert_eq!(JobSubmissionError::QueueFull.to_string(), "job queue is full");
        assert_eq!(
            JobSubmissionError::NoRuntime.to_string(),
            "no background job runtime is configured"
        );
    }
}
