// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Background job runtime.
//!
//! [`JobRuntime`] owns a bounded mpsc channel and a fixed-size worker
//! pool driven by a [`tokio::task::JoinSet`]. Jobs submitted through
//! the [`JobRuntimeSubmitter`] are executed with per-job timeouts and
//! panic isolation. The runtime has process lifetime: it is created
//! once at startup and survives config reloads. Shutdown discards waiting jobs
//! and gives running jobs until the cleanup deadline.
//!
//! # Panic isolation
//!
//! Worker panics are caught by `JoinSet` and logged without taking
//! down the process. This relies on the default `panic = "unwind"`
//! strategy; a profile compiled with `panic = "abort"` will abort the
//! process on any panic before the `JoinError` path is reached.

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use praxis_filter::jobs::{JobHandle, JobId, JobSpec, JobSubmissionError, JobSubmitter};
use tokio::{sync::mpsc, task::JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

// -----------------------------------------------------------------------------
// JobRuntime
// -----------------------------------------------------------------------------

/// Process-lifetime background job runtime.
///
/// Created once at startup from the `jobs:` config section and stored
/// in `ServerBackgroundTasks`. The runtime outlives config
/// reloads: filters submit through a [`JobHandle`] that wraps the
/// runtime's [`JobRuntimeSubmitter`].
pub(crate) struct JobRuntime {
    /// Shutdown signal that closes admission and starts cleanup.
    shutdown: CancellationToken,
    /// Deadline published before requesting graceful shutdown.
    deadline: Arc<OnceLock<Instant>>,
    /// Dedicated thread running the worker loop's Tokio runtime.
    thread: Option<std::thread::JoinHandle<()>>,
}

impl JobRuntime {
    /// Start a new runtime with the given configuration.
    ///
    /// Spawns a dedicated thread with its own Tokio current-thread
    /// runtime, since server startup runs before the backend runtime
    /// exists and a bare `tokio::spawn` would panic.
    ///
    /// Returns the runtime (for lifecycle management) and a
    /// [`JobHandle`] that filters use to submit work.
    #[expect(clippy::too_many_lines, reason = "startup assembly is one logical unit")]
    pub(crate) fn start(config: &praxis_core::config::JobsConfig) -> std::io::Result<(Self, JobHandle)> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let queue_size = usize::try_from(config.queue_size.get()).unwrap_or(usize::MAX);
        let worker_count = usize::try_from(config.workers.get()).unwrap_or(usize::MAX);
        let default_timeout = Duration::from_secs(config.timeout_secs.get());

        let max_queued_bytes = config.max_queued_bytes.get();
        let (submitter, rx) = JobRuntimeSubmitter::new(queue_size, max_queued_bytes);
        let shutdown = CancellationToken::new();

        let worker_shutdown = shutdown.clone();
        let deadline = Arc::new(OnceLock::new());
        let worker_deadline = Arc::clone(&deadline);
        #[cfg(test)]
        let observation = crate::server::background_observation::capture();
        let thread = std::thread::Builder::new()
            .name("praxis-jobs".to_owned())
            .spawn(move || {
                #[cfg(test)]
                let _observation = crate::server::background_observation::start("job runtime", observation);
                rt.block_on(run_workers(
                    rx,
                    worker_count,
                    default_timeout,
                    worker_shutdown,
                    worker_deadline,
                ));
            })?;

        let runtime = Self {
            shutdown,
            deadline,
            thread: Some(thread),
        };
        let handle = JobHandle::new(Arc::new(submitter));

        info!(
            max_queued_bytes,
            queue_size,
            worker_count,
            default_timeout_secs = config.timeout_secs.get(),
            "background job runtime started"
        );

        Ok((runtime, handle))
    }

    /// Close admission, discard queued jobs and give running jobs until the deadline.
    pub(crate) fn stop(&mut self, deadline: Instant) {
        let _existing_deadline = self.deadline.set(deadline);
        self.shutdown.cancel();
        if let Some(thread) = self.thread.take() {
            super::server::join_background_thread(thread, deadline, "job runtime");
        }
    }
}

impl Drop for JobRuntime {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

// -----------------------------------------------------------------------------
// Worker Loop
// -----------------------------------------------------------------------------

/// Receive jobs from the channel and execute them with bounded concurrency.
async fn run_workers(
    mut rx: mpsc::Receiver<QueuedJob>,
    max_workers: usize,
    default_timeout: Duration,
    shutdown: CancellationToken,
    deadline: Arc<OnceLock<Instant>>,
) {
    let mut tasks = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                debug!(pending = tasks.len(), "job runtime shutting down, draining workers");
                break;
            }
            job = rx.recv(), if tasks.len() < max_workers => {
                match job {
                    None => { debug!("job channel closed, draining workers"); break; }
                    Some(QueuedJob { reservation, spec }) => {
                        drop(reservation);
                        let timeout = spec.timeout.unwrap_or(default_timeout);
                        tasks.spawn(execute_job(spec.label, spec.task, timeout));
                    }
                }
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                log_completion(&result);
            }
        }
    }
    finish_shutdown(rx, tasks, deadline.get().copied()).await;
}

/// Close submission and stop remaining work within the server's cleanup budget.
async fn finish_shutdown(mut rx: mpsc::Receiver<QueuedJob>, tasks: JoinSet<()>, deadline: Option<Instant>) {
    rx.close();
    debug!(queued = rx.len(), "discarding waiting background jobs");

    // A sender can hold a reserved slot past the deadline. Keep discarding
    // late sends without delaying cancellation of jobs already running.
    let discard = async {
        while let Some(job) = rx.recv().await {
            drop(job);
        }
    };
    tokio::join!(finish_running(tasks, deadline), discard);
}

/// Give active jobs until the cleanup deadline, then cancel any that remain.
async fn finish_running(mut tasks: JoinSet<()>, deadline: Option<Instant>) {
    if let Some(deadline) = deadline
        && tokio::time::timeout_at(deadline.into(), drain(&mut tasks))
            .await
            .is_err()
    {
        warn!(
            running = tasks.len(),
            "cancelling background jobs at the shutdown deadline"
        );
    }
    // Dropping the JoinSet cancels any async jobs still running.
    drop(tasks);
}

/// Drain remaining tasks after the main loop exits.
async fn drain(tasks: &mut JoinSet<()>) {
    while let Some(result) = tasks.join_next().await {
        log_completion(&result);
    }
    info!("background job runtime stopped");
}

/// Execute a single job with a per-job timeout.
async fn execute_job(label: String, task: praxis_filter::jobs::JobFuture, timeout: Duration) {
    debug!(label, timeout_secs = timeout.as_secs(), "executing job");
    match tokio::time::timeout(timeout, task).await {
        Ok(Ok(())) => debug!(label, "job completed"),
        Ok(Err(err)) => warn!(label, error = %err, "job failed"),
        Err(_) => warn!(label, timeout_secs = timeout.as_secs(), "job timed out"),
    }
}

/// Log panics from worker tasks; normal completions are silent.
fn log_completion(result: &Result<(), tokio::task::JoinError>) {
    if let Err(err) = result
        && err.is_panic()
    {
        error!("job worker panicked: {err}");
    }
}

// -----------------------------------------------------------------------------
// JobRuntimeSubmitter
// -----------------------------------------------------------------------------

/// Channel-backed [`JobSubmitter`] implementation.
struct JobRuntimeSubmitter {
    /// Shared by every producer and waiting job in this runtime.
    available_bytes: Arc<AtomicU64>,
    /// A payload above this size can never fit, even in an empty queue.
    max_queued_bytes: u64,
    /// Monotonic job ID counter.
    next_id: AtomicU64,
    /// Bounded channel sender for job submission.
    tx: mpsc::Sender<QueuedJob>,
}

impl JobRuntimeSubmitter {
    /// Create a queue with independent slot and payload limits.
    fn new(queue_size: usize, max_queued_bytes: u64) -> (Self, mpsc::Receiver<QueuedJob>) {
        let (tx, rx) = mpsc::channel(queue_size);
        let submitter = Self {
            available_bytes: Arc::new(AtomicU64::new(max_queued_bytes)),
            max_queued_bytes,
            next_id: AtomicU64::new(1),
            tx,
        };

        (submitter, rx)
    }
}

impl JobSubmitter for JobRuntimeSubmitter {
    fn submit(&self, spec: JobSpec) -> Result<JobId, JobSubmissionError> {
        let slot = self.tx.try_reserve().map_err(|err| match err {
            mpsc::error::TrySendError::Full(()) => JobSubmissionError::QueueFull,
            mpsc::error::TrySendError::Closed(()) => JobSubmissionError::NoRuntime,
        })?;
        if spec.payload_bytes > self.max_queued_bytes {
            return Err(JobSubmissionError::PayloadTooLarge);
        }

        let reservation = ByteReservation::new(&self.available_bytes, spec.payload_bytes)?;
        slot.send(QueuedJob { reservation, spec });

        let id = JobId::new(self.next_id.fetch_add(1, Ordering::Relaxed));
        debug!(%id, "job submitted");
        Ok(id)
    }
}

/// Waiting jobs own their charge until a worker takes them or the queue is discarded.
struct QueuedJob {
    /// Returned before executing the job.
    reservation: ByteReservation,
    /// Work awaiting an available worker.
    spec: JobSpec,
}

/// Returns one payload's charge when the waiting job leaves the queue.
struct ByteReservation {
    /// Remaining payload capacity across all waiting jobs.
    available_bytes: Arc<AtomicU64>,
    /// Bytes reserved for this payload.
    bytes: u64,
}

impl ByteReservation {
    /// Reserve only if this whole payload fits alongside other waiting jobs.
    fn new(available_bytes: &Arc<AtomicU64>, bytes: u64) -> Result<Self, JobSubmissionError> {
        // The channel publishes the job. This atomic only accounts for bytes.
        available_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(bytes))
            .map_err(|_remaining| JobSubmissionError::ByteBudgetExceeded)?;

        Ok(Self {
            available_bytes: Arc::clone(available_bytes),
            bytes,
        })
    }
}

impl Drop for ByteReservation {
    fn drop(&mut self) {
        self.available_bytes.fetch_add(self.bytes, Ordering::Relaxed);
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
    fn default_limit_rejects_oversize_payloads_before_admission() -> Result<(), Box<dyn std::error::Error>> {
        let (mut runtime, handle) = JobRuntime::start(&praxis_core::config::JobsConfig::default())?;
        for bytes in [4_194_305, u64::MAX] {
            assert!(
                matches!(handle.submit(charged(bytes)), Err(JobSubmissionError::PayloadTooLarge)),
                "a single job cannot exceed the default 4 MiB budget"
            );
        }

        assert_eq!(
            handle.submit(charged(4_194_304))?.get(),
            1,
            "only accepted jobs take IDs"
        );
        shutdown(&mut runtime);
        Ok(())
    }

    #[test]
    fn byte_budget_counts_waiting_jobs_only() -> Result<(), Box<dyn std::error::Error>> {
        let config = serde_yaml::from_str("queue_size: 3\nworkers: 1\nmax_queued_bytes: 5")?;
        let (mut runtime, handle) = JobRuntime::start(&config)?;
        let release = hold_worker(&handle)?;

        handle.submit(charged(3))?;
        assert!(
            matches!(handle.submit(charged(3)), Err(JobSubmissionError::ByteBudgetExceeded)),
            "3 + 3 exceeds the budget"
        );
        assert_eq!(
            handle.submit(charged(2))?.get(),
            3,
            "rejection must leave room for an exact fit"
        );
        handle.submit(charged(0))?;
        assert!(
            matches!(handle.submit(charged(0)), Err(JobSubmissionError::QueueFull)),
            "empty payloads still occupy slots"
        );

        release.send(()).map_err(|()| "worker exited early")?;
        shutdown(&mut runtime);
        Ok(())
    }

    #[tokio::test]
    async fn rejected_and_discarded_jobs_return_capacity() -> Result<(), Box<dyn std::error::Error>> {
        let (submitter, mut queue) = JobRuntimeSubmitter::new(1, 8);
        assert!(
            matches!(submitter.submit(charged(9)), Err(JobSubmissionError::PayloadTooLarge)),
            "oversize charge must return its slot"
        );
        submitter.submit(charged(3))?;
        assert!(
            matches!(submitter.submit(charged(4)), Err(JobSubmissionError::QueueFull)),
            "full channel rejects without charging"
        );
        assert_eq!(submitter.available_bytes.load(Ordering::Relaxed), 5);
        drop(queue.try_recv()?);
        submitter.submit(charged(8))?;

        finish_shutdown(queue, JoinSet::new(), None).await;
        assert!(
            matches!(submitter.submit(charged(8)), Err(JobSubmissionError::NoRuntime)),
            "shutdown closes admission"
        );
        assert_eq!(
            submitter.available_bytes.load(Ordering::Relaxed),
            8,
            "shutdown must discard the entire charge"
        );
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_discards_jobs_admitted_just_before_close() -> Result<(), Box<dyn std::error::Error>> {
        let (submitter, queue) = JobRuntimeSubmitter::new(1, 8);
        let slot = submitter.tx.try_reserve()?;
        let reservation = ByteReservation::new(&submitter.available_bytes, 8)?;
        let send = async {
            submitter.tx.closed().await;
            slot.send(QueuedJob {
                reservation,
                spec: charged(8),
            });
        };

        tokio::join!(finish_shutdown(queue, JoinSet::new(), None), send);
        assert_eq!(
            submitter.available_bytes.load(Ordering::Relaxed),
            8,
            "late send must be discarded"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_reserved_slot_cannot_extend_the_running_job_deadline() -> Result<(), Box<dyn std::error::Error>> {
        let (submitter, queue) = JobRuntimeSubmitter::new(1, 8);
        let slot = submitter.tx.try_reserve()?;
        let (mut running, stopped) = tokio::sync::oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            running.closed().await;
        });
        let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(1)).unwrap();
        let hold_slot = async {
            submitter.tx.closed().await;
            tokio::time::timeout(Duration::from_secs(2), stopped)
                .await
                .expect("the job must stop while the sender still holds its slot")
                .expect_err("cancellation drops the sender");
            assert!(
                tokio::time::Instant::now() >= deadline,
                "running jobs get the full grace period"
            );
            drop(slot);
        };
        tokio::join!(finish_shutdown(queue, tasks, Some(deadline.into_std())), hold_slot);
        Ok(())
    }

    #[test]
    fn concurrent_submissions_share_one_byte_budget() -> Result<(), Box<dyn std::error::Error>> {
        let (submitter, queue) = JobRuntimeSubmitter::new(8, 10);
        let start = std::sync::Barrier::new(8);

        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    assert!(
                        matches!(
                            submitter.submit(charged(3)),
                            Ok(_) | Err(JobSubmissionError::ByteBudgetExceeded)
                        ),
                        "only the byte budget can reject a concurrent submission"
                    );
                });
            }
        });

        assert_eq!(queue.len(), 3, "exactly three 3-byte jobs fit");
        submitter.submit(charged(1))?;
        assert_eq!(submitter.available_bytes.load(Ordering::Relaxed), 0);
        drop(queue);
        assert_eq!(submitter.available_bytes.load(Ordering::Relaxed), 10);
        Ok(())
    }

    #[tokio::test]
    async fn submit_and_complete() {
        let (mut runtime, submitter) = JobRuntime::start(&test_config()).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();

        let id = submitter
            .submit(JobSpec {
                label: "test-job".to_owned(),
                payload_bytes: 0,
                timeout: None,
                task: Box::pin(async move {
                    tx.send(42).unwrap();
                    Ok(())
                }),
            })
            .unwrap();

        assert_eq!(id.get(), 1);
        let result = tokio::time::timeout(Duration::from_secs(2), rx).await.unwrap().unwrap();
        assert_eq!(result, 42);
        shutdown(&mut runtime);
    }

    #[tokio::test]
    async fn queue_full_returns_error() {
        let config: praxis_core::config::JobsConfig =
            serde_yaml::from_str("queue_size: 1\nworkers: 1\ntimeout_secs: 10").unwrap();
        let (mut runtime, submitter) = JobRuntime::start(&config).unwrap();

        let (block_tx, block_rx) = tokio::sync::oneshot::channel::<()>();
        let (started, ready) = tokio::sync::oneshot::channel();
        submitter
            .submit(JobSpec {
                label: "blocker".to_owned(),
                payload_bytes: 0,
                timeout: None,
                task: Box::pin(async move {
                    started.send(()).unwrap();
                    drop(block_rx.await);
                    Ok(())
                }),
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), ready)
            .await
            .unwrap()
            .unwrap();

        submitter.submit(noop_spec("queued")).unwrap();
        let err = submitter.submit(noop_spec("overflow")).unwrap_err();
        assert!(matches!(err, JobSubmissionError::QueueFull));

        drop(block_tx);
        shutdown(&mut runtime);
    }

    #[tokio::test]
    async fn job_timeout_does_not_block_workers() {
        let config: praxis_core::config::JobsConfig =
            serde_yaml::from_str("queue_size: 4\nworkers: 1\ntimeout_secs: 1").unwrap();
        let (mut runtime, submitter) = JobRuntime::start(&config).unwrap();

        submitter
            .submit(JobSpec {
                label: "forever".to_owned(),
                payload_bytes: 0,
                timeout: Some(Duration::from_millis(100)),
                task: Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    Ok(())
                }),
            })
            .unwrap();

        let (tx, rx) = tokio::sync::oneshot::channel();
        submitter
            .submit(JobSpec {
                label: "follower".to_owned(),
                payload_bytes: 0,
                timeout: None,
                task: Box::pin(async move {
                    tx.send(true).unwrap();
                    Ok(())
                }),
            })
            .unwrap();

        let done = tokio::time::timeout(Duration::from_secs(3), rx).await.unwrap().unwrap();
        assert!(done);
        shutdown(&mut runtime);
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "exercise both queued and running job cancellation")]
    fn shutdown_cancels_running_and_waiting_jobs() {
        let config = serde_yaml::from_str("queue_size: 1\nworkers: 1\ntimeout_secs: 30").unwrap();
        let (mut runtime, submitter) = JobRuntime::start(&config).unwrap();
        let (started, running) = std::sync::mpsc::channel();
        let (active, active_result) = std::sync::mpsc::channel::<()>();
        let (waiting, waiting_result) = std::sync::mpsc::channel();
        submitter
            .submit(JobSpec {
                label: "active".to_owned(),
                payload_bytes: 4_194_304,
                timeout: None,
                task: Box::pin(async move {
                    started.send(())?;
                    std::future::pending::<()>().await;
                    active.send(())?;
                    Ok(())
                }),
            })
            .unwrap();
        running.recv_timeout(Duration::from_secs(2)).unwrap();
        submitter
            .submit(JobSpec {
                label: "waiting".to_owned(),
                payload_bytes: 4_194_304,
                timeout: None,
                task: Box::pin(async move { Ok(waiting.send(())?) }),
            })
            .unwrap();
        runtime.stop(Instant::now().checked_add(Duration::from_millis(100)).unwrap());
        for result in [active_result, waiting_result] {
            assert_eq!(
                result.recv_timeout(Duration::from_secs(2)),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
            );
        }
    }

    #[tokio::test]
    async fn sequential_ids() {
        let (mut runtime, submitter) = JobRuntime::start(&test_config()).unwrap();

        let id1 = submitter
            .submit(JobSpec {
                label: "a".to_owned(),
                payload_bytes: 0,
                timeout: None,
                task: Box::pin(async { Ok(()) }),
            })
            .unwrap();
        let id2 = submitter
            .submit(JobSpec {
                label: "b".to_owned(),
                payload_bytes: 0,
                timeout: None,
                task: Box::pin(async { Ok(()) }),
            })
            .unwrap();

        assert_eq!(id1.get(), 1);
        assert_eq!(id2.get(), 2);
        shutdown(&mut runtime);
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// Give the runtime tests a small queue and short timeout.
    fn test_config() -> praxis_core::config::JobsConfig {
        serde_yaml::from_str("queue_size: 4\nworkers: 2\ntimeout_secs: 5").unwrap()
    }

    /// Work that completes immediately without a payload.
    fn noop_spec(label: &str) -> JobSpec {
        JobSpec {
            label: label.to_owned(),
            payload_bytes: 0,
            timeout: None,
            task: Box::pin(async { Ok(()) }),
        }
    }

    /// Stop the dedicated runtime thread within the test deadline.
    fn shutdown(runtime: &mut JobRuntime) {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .unwrap_or_else(Instant::now);
        runtime.stop(deadline);
    }

    /// Hold the sole worker until signalled so subsequent jobs stay queued.
    fn hold_worker(handle: &JobHandle) -> Result<tokio::sync::oneshot::Sender<()>, Box<dyn std::error::Error>> {
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let (started, running) = std::sync::mpsc::channel();

        handle.submit(JobSpec {
            label: "active".to_owned(),
            payload_bytes: 5,
            task: Box::pin(async move {
                started.send(())?;
                Ok(wait.await?)
            }),
            timeout: None,
        })?;
        running.recv_timeout(Duration::from_secs(2))?;

        Ok(release)
    }

    /// A waiting job with a declared payload charge.
    fn charged(payload_bytes: u64) -> JobSpec {
        JobSpec {
            payload_bytes,
            ..noop_spec("charged")
        }
    }
}
