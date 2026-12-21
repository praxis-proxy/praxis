// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Integration tests for the background-jobs example configuration.

#[cfg(feature = "jobs-config")]
mod with_feature {
    use std::{
        collections::HashMap,
        process::{Child, Command},
        time::Duration,
    };

    use praxis_core::config::Config;
    use praxis_filter::{
        FilterAction, FilterError, HttpFilter, HttpFilterContext, TerminalResponse,
        jobs::{JobSpec, JobSubmissionError},
    };
    use praxis_test_utils::{
        free_port, http_get, patch_yaml, registry_with, start_backend_with_shutdown, wait_for_http,
    };

    // -----------------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------------

    /// Patched example served by the child with the test filter installed.
    const CHILD_CONFIG: &str = "PRAXIS_TEST_JOBS_CONFIG";

    // -----------------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------------

    #[test]
    fn background_jobs_enforces_the_example_payload_limit() -> Result<(), praxis::StartupError> {
        if let Ok(yaml) = std::env::var(CHILD_CONFIG) {
            let mut config = Config::from_yaml(&yaml)?;
            config.runtime.threads = 1;
            config.insecure_options.allow_root = true;
            config.filter_chains[0]
                .filters
                .insert(0, serde_yaml::from_str("filter: submit_path")?);
            let registry = registry_with("submit_path", || Box::new(SubmitPath));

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
                    "examples::background_jobs::with_feature::background_jobs_enforces_the_example_payload_limit",
                    "--nocapture",
                ])
                .env(CHILD_CONFIG, yaml)
                .spawn()?,
        );

        let enabled = format!("127.0.0.1:{enabled}");
        let disabled = format!("127.0.0.1:{disabled}");
        wait_for_http(&enabled);
        wait_for_http(&disabled);

        let exact = format!("/{}", "a".repeat(1023));
        let over = format!("{exact}b");
        assert_eq!(http_get(&enabled, &over, None).0, 413, "the payload exceeds 1024 bytes");
        assert_eq!(
            http_get(&enabled, &exact, None),
            (200, exact),
            "the worker returns the entire payload"
        );
        assert_eq!(
            http_get(&disabled, &over, None),
            (200, "origin".to_owned()),
            "the other listener cannot submit"
        );
        Ok(())
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// The lightweight proxy harness does not start the jobs runtime.
    struct Server(Child);

    impl Drop for Server {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    /// Send the request path through the real queue and return the worker's result.
    struct SubmitPath;

    #[async_trait::async_trait]
    impl HttpFilter for SubmitPath {
        fn name(&self) -> &'static str {
            "submit_path"
        }

        async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
            let Some(handle) = ctx.job_handle else {
                return Ok(FilterAction::Continue);
            };
            let path = ctx.request.uri.path().to_owned();
            let (send, receive) = tokio::sync::oneshot::channel();
            let job = JobSpec {
                label: "path".to_owned(),
                payload_bytes: u64::try_from(path.len())?,
                task: Box::pin(async move {
                    drop(send.send(path));
                    Ok(())
                }),
                timeout: None,
            };

            let response = match handle.submit(job) {
                Ok(_) => {
                    let path = tokio::time::timeout(Duration::from_secs(2), receive).await??;
                    TerminalResponse::new(200).with_body(path)
                },
                Err(JobSubmissionError::PayloadTooLarge) => TerminalResponse::new(413),
                Err(error) => return Err(error.into()),
            };
            Ok(FilterAction::TerminalResponse(Box::new(response)))
        }
    }
}
