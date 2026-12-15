// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Integration tests for the background-jobs example configuration.

#[cfg(feature = "jobs-config")]
mod with_feature {
    use praxis_core::config::Config;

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

    fn load_config() -> Config {
        let yaml = include_str!("../../../../../examples/configs/operations/background-jobs.yaml");
        serde_yaml::from_str(yaml).expect("example config should parse")
    }
}
