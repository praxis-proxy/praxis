// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Integration tests for the background-jobs example configuration.

#[cfg(feature = "jobs-config")]
mod with_feature {
    use praxis_core::config::Config;
    use praxis_test_utils::{free_port, http_get, start_backend_with_shutdown, start_full_proxy, wait_for_tcp};

    #[test]
    fn background_jobs_config_parses() {
        let config = load_config();
        assert_eq!(config.listeners.len(), 2, "expected two listeners");
        assert!(config.jobs.is_some(), "jobs section should be present");
        assert!(
            config.listeners[0].job_queue.is_some(),
            "first listener should have job_queue"
        );
        assert!(
            config.listeners[1].job_queue.is_none(),
            "second listener should not have job_queue"
        );
    }

    #[test]
    fn proxy_starts_and_serves_with_jobs_configured() {
        let backend = start_backend_with_shutdown("ok");
        let proxy_port = free_port();

        let yaml = format!(
            r#"
jobs:
  queue_size: 10
  workers: 2
  timeout_secs: 30

listeners:
  - name: with-jobs
    address: "127.0.0.1:{proxy_port}"
    job_queue: default
    filter_chains:
      - main

filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints:
              - "127.0.0.1:{backend_port}"

insecure_options:
  allow_private_endpoints: true
"#,
            backend_port = backend.port()
        );
        let config: Config = serde_yaml::from_str(&yaml).expect("config should parse");
        let _proxy = start_full_proxy(&config);
        wait_for_tcp(&format!("127.0.0.1:{proxy_port}"));

        let (status, _body) = http_get(&format!("127.0.0.1:{proxy_port}"), "/", None);
        assert_eq!(status, 200, "proxy should serve requests with jobs runtime active");
    }

    fn load_config() -> Config {
        let yaml = include_str!("../../../../../examples/configs/operations/background-jobs.yaml");
        serde_yaml::from_str(yaml).expect("example config should parse")
    }
}
