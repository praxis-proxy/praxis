// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Terminal outcomes for accepted background jobs.

use super::*;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Bound every wait independently of the job's own execution deadline.
const WAIT: Duration = Duration::from_secs(5);

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn admitted_job_outlives_the_last_submitter() -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = mpsc::channel(1);
    let submitter = JobRuntimeSubmitter {
        tx,
        next_id: AtomicU64::new(1),
    };
    let receipt = submitter.submit_tracked(noop_spec("accepted"))?;
    drop(submitter);

    let shutdown = CancellationToken::new();
    let running = tokio::spawn(run_workers(rx, 2, WAIT, shutdown.clone(), Arc::default()));
    let result = tokio::time::timeout(WAIT, receipt.wait()).await?;
    shutdown.cancel();
    running.await?;

    assert_eq!(
        result,
        (JobId::new(1), JobOutcome::Succeeded),
        "losing the last submitter must not cancel an accepted job"
    );
    Ok(())
}

#[tokio::test]
async fn out_of_order_results_identify_their_jobs() -> Result<(), Box<dyn std::error::Error>> {
    let (mut runtime, handle) = JobRuntime::start(&test_config())?;
    let (first, release) = hold(&handle).await?;
    let failure = handle.submit_tracked(JobSpec {
        task: Box::pin(async { Err("job failed".into()) }),
        ..noop_spec("failure")
    })?;
    let success = handle.submit_tracked(noop_spec("immediate"))?;

    assert_eq!(first.id(), JobId::new(1), "first admission");
    assert_eq!(failure.id(), JobId::new(2), "second admission");
    assert_eq!(success.id(), JobId::new(3), "third admission");

    check(success, JobOutcome::Succeeded).await?;
    check(failure, JobOutcome::Failed).await?;
    release.send(()).map_err(|()| "first job stopped early")?;
    check(first, JobOutcome::Succeeded).await?;
    shutdown(&mut runtime);
    Ok(())
}

#[tokio::test]
async fn timeout_reports_the_overridden_and_configured_deadlines() -> Result<(), Box<dyn std::error::Error>> {
    for (settings, timeout) in [("timeout_secs: 30", Some(Duration::ZERO)), ("timeout_secs: 1", None)] {
        let (mut runtime, handle) = JobRuntime::start(&serde_yaml::from_str(settings)?)?;
        let pending = handle.submit_tracked(JobSpec {
            task: Box::pin(std::future::pending()),
            timeout,
            ..noop_spec("pending")
        })?;

        check(pending, JobOutcome::TimedOut).await?;
        shutdown(&mut runtime);
    }
    Ok(())
}

#[cfg(panic = "unwind")]
#[tokio::test]
async fn worker_panic_reports_the_correct_job_and_releases_the_worker() -> Result<(), Box<dyn std::error::Error>> {
    let config = serde_yaml::from_str("workers: 1")?;
    let (mut runtime, handle) = JobRuntime::start(&config)?;
    let panicked = handle.submit_tracked(JobSpec {
        task: Box::pin(async { panic!("fixture panic") }),
        ..noop_spec("panic")
    })?;
    let next = handle.submit_tracked(noop_spec("next"))?;

    check(panicked, JobOutcome::Panicked).await?;
    check(next, JobOutcome::Succeeded).await?;
    shutdown(&mut runtime);
    Ok(())
}

#[tokio::test]
async fn shutdown_discards_waiting_jobs_and_drains_running_jobs() -> Result<(), Box<dyn std::error::Error>> {
    let config = serde_yaml::from_str("queue_size: 1\nworkers: 1")?;
    let (mut runtime, handle) = JobRuntime::start(&config)?;
    let (active, release) = hold(&handle).await?;
    let queued = handle.submit_tracked(noop_spec("waiting"))?;
    assert!(
        matches!(
            handle.submit_tracked(noop_spec("overflow")),
            Err(JobSubmissionError::QueueFull)
        ),
        "queue rejection must not return a receipt"
    );

    let stopping = tokio::task::spawn_blocking(move || shutdown(&mut runtime));
    check(queued, JobOutcome::Cancelled).await?;
    release
        .send(())
        .map_err(|()| "active job stopped before its deadline")?;
    check(active, JobOutcome::Succeeded).await?;
    stopping.await?;
    assert!(
        matches!(
            handle.submit_tracked(noop_spec("late")),
            Err(JobSubmissionError::NoRuntime)
        ),
        "closed queue must reject tracked submissions"
    );
    Ok(())
}

#[tokio::test]
async fn expired_shutdown_deadline_cancels_the_active_job() -> Result<(), Box<dyn std::error::Error>> {
    let (mut runtime, handle) = JobRuntime::start(&test_config())?;
    let (active, _release) = hold(&handle).await?;

    runtime.stop(Instant::now());
    check(active, JobOutcome::Cancelled).await
}

#[tokio::test]
async fn dropping_runtime_cancels_queued_and_active_jobs() -> Result<(), Box<dyn std::error::Error>> {
    let config = serde_yaml::from_str("workers: 1")?;
    let (runtime, handle) = JobRuntime::start(&config)?;
    let (active, _release) = hold(&handle).await?;
    let queued = handle.submit_tracked(noop_spec("waiting"))?;

    drop(runtime);
    check(queued, JobOutcome::Cancelled).await?;
    check(active, JobOutcome::Cancelled).await
}

#[tokio::test]
async fn abandoning_the_receipt_does_not_cancel_the_job() -> Result<(), Box<dyn std::error::Error>> {
    let (mut runtime, handle) = JobRuntime::start(&test_config())?;
    let (release, wait) = oneshot::channel();
    let (done, finished) = oneshot::channel();
    let receipt = handle.submit_tracked(JobSpec {
        task: Box::pin(async move {
            wait.await?;
            done.send(()).map_err(|()| "test stopped early")?;
            Ok(())
        }),
        ..noop_spec("detached")
    })?;

    drop(receipt);
    release.send(()).map_err(|()| "job stopped after losing its receiver")?;
    tokio::time::timeout(WAIT, finished).await??;
    shutdown(&mut runtime);
    Ok(())
}

#[tokio::test]
async fn closing_with_an_outstanding_permit_cancels_its_job() -> Result<(), Box<dyn std::error::Error>> {
    let (tx, rx) = mpsc::channel(1);
    let slot = tx.try_reserve()?;
    let (sender, receiver) = oneshot::channel();
    let id = JobId::new(42);
    let closing = tokio::spawn(finish_shutdown(rx, JoinSet::new(), None));

    tokio::time::timeout(WAIT, tx.closed()).await?;
    slot.send(QueuedJob {
        completion: Completion {
            id,
            sender: Some(sender),
        },
        spec: noop_spec("reserved"),
    });
    check(JobReceipt::new(id, receiver), JobOutcome::Cancelled).await?;
    closing.await?;
    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Check both the admission ID and the state without a hanging test on a lost notification.
async fn check(receipt: JobReceipt, expected: JobOutcome) -> Result<(), Box<dyn std::error::Error>> {
    let id = receipt.id();
    let result = tokio::time::timeout(WAIT, receipt.wait()).await?;
    assert_eq!(result, (id, expected), "terminal outcome for {id}");
    Ok(())
}

/// Return only after the worker is running so shutdown cannot race its start.
async fn hold(handle: &JobHandle) -> Result<(JobReceipt, oneshot::Sender<()>), Box<dyn std::error::Error>> {
    let (started, ready) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    let receipt = handle.submit_tracked(JobSpec {
        task: Box::pin(async move {
            started.send(()).map_err(|()| "test stopped early")?;
            Ok(wait.await?)
        }),
        ..noop_spec("active")
    })?;

    tokio::time::timeout(WAIT, ready).await??;
    Ok((receipt, release))
}
