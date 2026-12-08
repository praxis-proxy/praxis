// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Background job runtime.
//!
//! [`JobRuntime`] owns a bounded mpsc channel and a fixed-size worker
//! pool driven by a [`tokio::task::JoinSet`]. Jobs submitted through
//! the [`JobRuntimeSubmitter`] are executed with per-job timeouts and
//! panic isolation. The runtime has process lifetime: it is created
//! once at startup, survives config reloads, and drains on shutdown.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use praxis_filter::jobs::{JobHandle, JobId, JobSpec, JobSubmissionError, JobSubmitter};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

// -----------------------------------------------------------------------------
// JobRuntime
// -----------------------------------------------------------------------------

/// Process-lifetime background job runtime.
///
/// Created once at startup from the `jobs:` config section and stored
/// in [`ServerState`](super::ServerState). The runtime outlives config
/// reloads: filters submit through a [`JobHandle`] that wraps the
/// runtime's [`JobRuntimeSubmitter`].
pub(crate) struct JobRuntime {
    /// Shutdown signal — cancelling this drains the worker pool.
    shutdown: CancellationToken,
    /// Worker task set handle — consumed by [`Self::stop`].
    workers: Option<tokio::task::JoinHandle<()>>,
}

impl JobRuntime {
    /// Start a new runtime with the given configuration.
    ///
    /// Returns the runtime (for lifecycle management) and a
    /// [`JobHandle`] that filters use to submit work.
    pub(crate) fn start(config: &praxis_core::config::JobsConfig) -> (Self, JobHandle) {
        #[expect(clippy::as_conversions, reason = "u32 → usize is widening on all supported targets")]
        let queue_size = config.queue_size.get() as usize;
        #[expect(clippy::as_conversions, reason = "u32 → usize is widening on all supported targets")]
        let worker_count = config.workers.get() as usize;
        let default_timeout = Duration::from_secs(config.timeout_secs.get());

        let (tx, rx) = mpsc::channel::<JobSpec>(queue_size);
        let shutdown = CancellationToken::new();

        let submitter = Arc::new(JobRuntimeSubmitter {
            tx,
            next_id: AtomicU64::new(1),
        });

        let worker_shutdown = shutdown.clone();
        let workers = tokio::spawn(async move {
            run_workers(rx, worker_count, default_timeout, worker_shutdown).await;
        });

        let runtime = Self {
            shutdown,
            workers: Some(workers),
        };
        let handle = JobHandle::new(submitter);

        info!(
            queue_size,
            worker_count,
            default_timeout_secs = config.timeout_secs.get(),
            "background job runtime started"
        );

        (runtime, handle)
    }

    /// Drain workers and shut down within the given deadline.
    #[expect(dead_code, reason = "wired in the lifecycle commit")]
    pub(crate) fn stop(&mut self, deadline: std::time::Instant) {
        self.shutdown.cancel();
        if let Some(handle) = self.workers.take() {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                drop(rt.block_on(async { tokio::time::timeout(remaining, handle).await }));
            }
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
    mut rx: mpsc::Receiver<JobSpec>,
    max_workers: usize,
    default_timeout: Duration,
    shutdown: CancellationToken,
) {
    let mut tasks = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                debug!(pending = tasks.len(), "job runtime shutting down, draining workers");
                break;
            }
            spec = rx.recv() => {
                match spec {
                    None => { debug!("job channel closed, draining workers"); break; }
                    Some(spec) => dispatch(&mut tasks, spec, max_workers, default_timeout).await,
                }
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                log_completion(&result);
            }
        }
    }
    drain(&mut tasks).await;
}

/// Wait for capacity and spawn one job.
async fn dispatch(tasks: &mut JoinSet<()>, spec: JobSpec, max_workers: usize, default_timeout: Duration) {
    while tasks.len() >= max_workers {
        if let Some(result) = tasks.join_next().await {
            log_completion(&result);
        }
    }
    let timeout = spec.timeout.unwrap_or(default_timeout);
    let label = spec.label.clone();
    tasks.spawn(execute_job(label, spec.task, timeout));
}

/// Drain remaining tasks after the main loop exits.
async fn drain(tasks: &mut JoinSet<()>) {
    while let Some(result) = tasks.join_next().await {
        log_completion(&result);
    }
    info!("background job runtime stopped");
}

/// Execute a single job with a per-job timeout.
async fn execute_job(
    label: String,
    task: praxis_filter::jobs::JobFuture,
    timeout: Duration,
) {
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
    /// Bounded channel sender for job submission.
    tx: mpsc::Sender<JobSpec>,
    /// Monotonic job ID counter.
    next_id: AtomicU64,
}

impl JobSubmitter for JobRuntimeSubmitter {
    fn submit(&self, spec: JobSpec) -> Result<JobId, JobSubmissionError> {
        let id = JobId::new(self.next_id.fetch_add(1, Ordering::Relaxed));
        self.tx
            .try_send(spec)
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => JobSubmissionError::QueueFull,
                mpsc::error::TrySendError::Closed(_) => JobSubmissionError::NoRuntime,
            })?;
        debug!(%id, "job submitted");
        Ok(id)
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

    fn test_config() -> praxis_core::config::JobsConfig {
        serde_yaml::from_str(
            r#"
queue_size: 4
workers: 2
timeout_secs: 5
"#,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn submit_and_complete() {
        let (mut runtime, handle) = JobRuntime::start(&test_config());
        let (tx, rx) = tokio::sync::oneshot::channel();

        let id = handle
            .submit(JobSpec {
                label: "test-job".to_owned(),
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

        runtime.shutdown.cancel();
        if let Some(handle) = runtime.workers.take() {
            handle.await.unwrap();
        }
    }

    #[tokio::test]
    async fn queue_full_returns_error() {
        let config: praxis_core::config::JobsConfig = serde_yaml::from_str(
            r#"
queue_size: 1
workers: 1
timeout_secs: 10
"#,
        )
        .unwrap();

        let (mut runtime, handle) = JobRuntime::start(&config);

        let (block_tx, block_rx) = tokio::sync::oneshot::channel::<()>();
        handle
            .submit(JobSpec {
                label: "blocker".to_owned(),
                timeout: None,
                task: Box::pin(async move {
                    let _ = block_rx.await;
                    Ok(())
                }),
            })
            .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;

        handle
            .submit(JobSpec {
                label: "queued".to_owned(),
                timeout: None,
                task: Box::pin(async { Ok(()) }),
            })
            .unwrap();

        let err = handle
            .submit(JobSpec {
                label: "overflow".to_owned(),
                timeout: None,
                task: Box::pin(async { Ok(()) }),
            })
            .unwrap_err();

        assert!(matches!(err, JobSubmissionError::QueueFull));

        drop(block_tx);
        runtime.shutdown.cancel();
        if let Some(handle) = runtime.workers.take() {
            handle.await.unwrap();
        }
    }

    #[tokio::test]
    async fn job_timeout_does_not_block_workers() {
        let config: praxis_core::config::JobsConfig = serde_yaml::from_str(
            r#"
queue_size: 4
workers: 1
timeout_secs: 1
"#,
        )
        .unwrap();

        let (mut runtime, handle) = JobRuntime::start(&config);

        handle
            .submit(JobSpec {
                label: "forever".to_owned(),
                timeout: Some(Duration::from_millis(100)),
                task: Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    Ok(())
                }),
            })
            .unwrap();

        let (tx, rx) = tokio::sync::oneshot::channel();
        handle
            .submit(JobSpec {
                label: "follower".to_owned(),
                timeout: None,
                task: Box::pin(async move {
                    tx.send(true).unwrap();
                    Ok(())
                }),
            })
            .unwrap();

        let done = tokio::time::timeout(Duration::from_secs(3), rx).await.unwrap().unwrap();
        assert!(done);

        runtime.shutdown.cancel();
        if let Some(handle) = runtime.workers.take() {
            handle.await.unwrap();
        }
    }

    #[tokio::test]
    async fn sequential_ids() {
        let (mut runtime, handle) = JobRuntime::start(&test_config());

        let id1 = handle
            .submit(JobSpec {
                label: "a".to_owned(),
                timeout: None,
                task: Box::pin(async { Ok(()) }),
            })
            .unwrap();
        let id2 = handle
            .submit(JobSpec {
                label: "b".to_owned(),
                timeout: None,
                task: Box::pin(async { Ok(()) }),
            })
            .unwrap();

        assert_eq!(id1.get(), 1);
        assert_eq!(id2.get(), 2);

        runtime.shutdown.cancel();
        if let Some(handle) = runtime.workers.take() {
            handle.await.unwrap();
        }
    }
}
