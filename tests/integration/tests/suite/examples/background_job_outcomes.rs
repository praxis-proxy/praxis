// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A filter can observe a background job after the submitting request ends.

use std::{
    collections::HashMap,
    process::{Child, Command},
    time::Duration,
};

use praxis_core::config::Config;
use praxis_filter::{
    FilterAction, FilterError, HttpFilter, HttpFilterContext, TerminalResponse,
    jobs::{JobReceipt, JobSpec},
};
use praxis_test_utils::{free_port, http_get, patch_yaml, registry_with, start_backend_with_shutdown, wait_for_http};
use tokio::sync::{Mutex, oneshot};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Configuration passed only to the child that starts the jobs runtime.
const CHILD_CONFIG: &str = "PRAXIS_TEST_JOB_OUTCOME_CONFIG";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn background_jobs_report_the_outcome_after_the_request_ends() -> Result<(), praxis::StartupError> {
    if let Ok(yaml) = std::env::var(CHILD_CONFIG) {
        let mut config = Config::from_yaml(&yaml)?;
        config.runtime.threads = 1;
        config.insecure_options.allow_root = true;
        config.filter_chains[0]
            .filters
            .insert(0, serde_yaml::from_str("filter: observe_job")?);
        let registry = registry_with("observe_job", || Box::<ObserveJob>::default());

        return praxis::try_run_server_with_registry(config, registry, None, None);
    }

    let backend = start_backend_with_shutdown("origin");
    let enabled = free_port();
    let disabled = free_port();
    let yaml = patch_yaml(
        include_str!("../../../../../examples/configs/operations/background-jobs.yaml"),
        enabled,
        &HashMap::from([("127.0.0.1:8081", disabled), ("127.0.0.1:9090", backend.port())]),
    );
    let _server = Server(
        Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "examples::background_job_outcomes::background_jobs_report_the_outcome_after_the_request_ends",
                "--nocapture",
            ])
            .env(CHILD_CONFIG, yaml)
            .spawn()?,
    );

    let enabled = format!("127.0.0.1:{enabled}");
    let disabled = format!("127.0.0.1:{disabled}");
    wait_for_http(&enabled);
    wait_for_http(&disabled);

    assert_eq!(
        http_get(&disabled, "/submit", None),
        (200, "origin".to_owned()),
        "the other listener cannot submit"
    );
    let (status, id) = http_get(&enabled, "/submit", None);
    assert_eq!(status, 202, "admission returns before the job is released");
    assert_eq!(id, "job-1", "first admitted job");
    assert_eq!(
        http_get(&enabled, "/result", None),
        (200, format!("{id} Failed")),
        "the consumer sees the job's own ID and terminal result"
    );
    Ok(())
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The lightweight proxy harness omits the runtime, so start the full server.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// Hold one receipt and release the job only on the next request.
#[derive(Default)]
struct ObserveJob(Mutex<Option<(oneshot::Sender<()>, JobReceipt)>>);

#[async_trait::async_trait]
impl HttpFilter for ObserveJob {
    fn name(&self) -> &'static str {
        "observe_job"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let Some(handle) = ctx.job_handle else {
            return Ok(FilterAction::Continue);
        };
        let response = match ctx.request.uri.path() {
            "/submit" => {
                let (release, wait) = oneshot::channel();
                let receipt = handle.submit_tracked(JobSpec {
                    label: "example".to_owned(),
                    task: Box::pin(async move {
                        wait.await?;
                        Err("fixture error".into())
                    }),
                    timeout: None,
                })?;
                let id = receipt.id();
                *self.0.lock().await = Some((release, receipt));
                TerminalResponse::new(202).with_body(id.to_string())
            },
            "/result" => {
                let (release, receipt) = self.0.lock().await.take().ok_or("no receipt")?;
                release.send(()).map_err(|()| "job already stopped")?;
                let (id, outcome) = tokio::time::timeout(Duration::from_secs(2), receipt.wait()).await?;
                TerminalResponse::new(200).with_body(format!("{id} {outcome:?}"))
            },
            _ => return Ok(FilterAction::Continue),
        };
        Ok(FilterAction::TerminalResponse(Box::new(response)))
    }
}
