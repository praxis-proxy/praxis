// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Check-mode command utilities shared by `--validate` and `--dump`.
//!
//! Both commands build an offline pipeline candidate. Resource availability
//! and listener binding are checked when the server starts.

use praxis_core::config::Config;

// -----------------------------------------------------------------------------
// Shared Validation
// -----------------------------------------------------------------------------

/// Load and fully validate configuration without starting the server.
///
/// Bootstrap logging sends warnings to stderr during offline checks.
///
/// # Errors
///
/// Returns an error if loading or pipeline validation fails.
pub(crate) fn load_and_validate_for_cli(
    explicit: Option<&str>,
) -> Result<Config, Box<dyn std::error::Error + Send + Sync>> {
    praxis::with_bootstrap_logging(|| praxis::ServerComposition::standard().load_and_validate(explicit))
        .map(|(config, _)| config)
}

// -----------------------------------------------------------------------------
// Dump
// -----------------------------------------------------------------------------

/// Load, validate, and dump effective configuration to stdout.
///
/// The "effective configuration" is the parsed, validated configuration
/// exactly as the server would see it at startup, including any defaults
/// applied during parsing. This is useful for inspecting what Praxis
/// actually uses after processing the YAML source.
///
/// # Errors
///
/// Returns an error if loading, validation, or serialization fails.
pub(crate) fn run_dump(explicit: Option<&str>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    praxis::with_bootstrap_logging(|| {
        praxis::ServerComposition::standard().dump_config(explicit, &mut std::io::stdout())
    })
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn load_and_validate_for_cli_with_valid_config() {
        // These call the CLI helpers directly, so they miss main()'s install.
        praxis_tls::provider::install();
        let path = example_config_path("traffic-management/basic-reverse-proxy.yaml");
        let result = load_and_validate_for_cli(Some(&path));
        assert!(
            result.is_ok(),
            "valid example config should pass: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn load_and_validate_for_cli_with_missing_file() {
        let result = load_and_validate_for_cli(Some("/nonexistent/praxis.yaml"));
        assert!(result.is_err(), "missing config file should fail");
    }

    #[test]
    fn run_dump_with_valid_config() {
        // These call the CLI helpers directly, so they miss main()'s install.
        praxis_tls::provider::install();
        let path = example_config_path("traffic-management/basic-reverse-proxy.yaml");
        let result = run_dump(Some(&path));
        assert!(
            result.is_ok(),
            "dump with valid config should succeed: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn load_and_validate_for_cli_rejects_invalid_log_overrides() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(
            br#"
runtime:
  log_overrides:
    "invalid module": "info"
    "praxis_core": "invalid_level"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters: []
"#,
        )
        .unwrap();
        let path = file.path().to_str().unwrap();
        let err = load_and_validate_for_cli(Some(path)).unwrap_err().to_string();
        assert!(
            err.contains("invalid module path 'invalid module'"),
            "error should mention invalid module path: {err}"
        );
        assert!(
            err.contains("invalid level 'invalid_level'"),
            "error should mention invalid level: {err}"
        );
    }

    #[test]
    fn validate_rejects_unknown_filter_type() {
        // These call the CLI helpers directly, so they miss main()'s install.
        praxis_tls::provider::install();
        let config = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: nonexistent_filter_type
"#,
        )
        .unwrap();
        let result = praxis::validate_parsed_config_pipelines(&config, praxis::ServerComposition::standard());
        assert!(result.is_err(), "unknown filter type should fail validation");
    }

    #[test]
    fn invalid_yaml_syntax_returns_error() {
        let result = Config::from_yaml("{{{{ not: valid: yaml: [");
        assert!(result.is_err(), "malformed YAML syntax should fail parsing");
    }

    #[test]
    fn empty_config_string_returns_error() {
        let result = Config::from_yaml("");
        assert!(result.is_err(), "empty config string should fail parsing");
    }

    #[test]
    fn config_with_invalid_chain_reference_returns_error() {
        let result = Config::from_yaml(
            r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [nonexistent_chain]
filter_chains:
  - name: main
    filters: []
"#,
        );
        assert!(
            result.is_err(),
            "listener referencing undefined chain should fail validation"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("nonexistent_chain"),
            "error should mention the missing chain name: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn example_config_path(filename: &str) -> String {
        format!("{}/../../examples/configs/{filename}", env!("CARGO_MANIFEST_DIR"),)
    }
}
