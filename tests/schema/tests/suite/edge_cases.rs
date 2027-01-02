// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Edge case and meta-tests.

use praxis_core::config::{Config, DEFAULT_MAX_BODY_BYTES};

use super::test_utils;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn reject_malformed_yaml() {
    let err = Config::from_yaml("not: [valid: yaml: {{").unwrap_err();
    assert!(err.to_string().contains("invalid YAML"), "got: {err}");
}

#[test]
fn reject_empty_yaml() {
    let err = Config::from_yaml("").unwrap_err();
    assert!(err.to_string().contains("invalid YAML"), "got: {err}");
}

#[test]
fn reject_unknown_protocol_variant() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    protocol: grpc
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("invalid YAML"), "got: {err}");
}

#[test]
fn accept_minimal_config() {
    let config = Config::from_yaml(&test_utils::minimal_valid_yaml()).unwrap();
    assert_eq!(config.listeners.len(), 1, "minimal config should have 1 listener");
    assert_eq!(
        config.filter_chains.len(),
        1,
        "minimal config should have 1 filter chain"
    );
}

#[test]
fn accept_all_fields_populated() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    tls:
      certificates:
        - cert_path: "/etc/ssl/cert.pem"
          key_path: "/etc/ssl/key.pem"
    filter_chains: [main]

admin:
  address: "127.0.0.1:9901"
shutdown_timeout_secs: 60

body_limits:
  max_request_bytes: 10485760
  max_response_bytes: 5242880

runtime:
  threads: 4
  work_stealing: false

filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/api"
            host: "api.example.com"
            headers:
              x-version: "v2"
            cluster: api
          - path_prefix: "/"
            cluster: web
      - filter: load_balancer
        clusters:
          - name: api
            endpoints:
              - address: "10.0.0.1:8080"
                weight: 3
              - address: "10.0.0.2:8080"
                weight: 1
            load_balancer_strategy: least_connections
            connection_timeout_ms: 5000
            total_connection_timeout_ms: 10000
            idle_timeout_ms: 30000
            read_timeout_ms: 10000
            write_timeout_ms: 10000
            tls:
              sni: "api.internal.example.com"
          - name: web
            endpoints: ["10.0.0.3:80"]
            load_balancer_strategy:
              consistent_hash:
                header: "X-User-Id"
"#;
    let config = Config::from_yaml(yaml).unwrap();
    assert_eq!(
        config.admin.address.as_deref(),
        Some("127.0.0.1:9901"),
        "admin address mismatch"
    );
    assert_eq!(config.shutdown_timeout_secs, 60, "shutdown_timeout_secs mismatch");
    assert_eq!(
        config.body_limits.max_request_bytes,
        Some(DEFAULT_MAX_BODY_BYTES),
        "max_request_bytes mismatch"
    );
    assert_eq!(
        config.body_limits.max_response_bytes,
        Some(5_242_880),
        "max_response_bytes mismatch"
    );
    assert_eq!(config.runtime.threads, 4, "runtime threads mismatch");
    assert!(!config.runtime.work_stealing, "work_stealing should be false");

    let tls = config.listeners[0].tls.as_ref().expect("TLS config must be present");
    let (cert, key) = tls.primary_cert_paths();
    assert_eq!(cert, "/etc/ssl/cert.pem", "cert_path mismatch");
    assert_eq!(key, "/etc/ssl/key.pem", "key_path mismatch");

    let lb_entry = &config.filter_chains[0].filters[1];
    assert_eq!(
        lb_entry.filter_type, "load_balancer",
        "second filter should be load_balancer"
    );
    let clusters = lb_entry
        .config
        .get("clusters")
        .and_then(|v| v.as_sequence())
        .expect("load_balancer must have clusters");
    let api_endpoints = clusters[0]
        .get("endpoints")
        .and_then(|v| v.as_sequence())
        .expect("api cluster must have endpoints");
    assert_eq!(api_endpoints.len(), 2, "api cluster should have 2 endpoints");
    let web_endpoints = clusters[1]
        .get("endpoints")
        .and_then(|v| v.as_sequence())
        .expect("web cluster must have endpoints");
    assert_eq!(web_endpoints.len(), 1, "web cluster should have 1 endpoint");
}

#[test]
fn default_shutdown_timeout_is_30() {
    let config = Config::from_yaml(&test_utils::minimal_valid_yaml()).unwrap();
    assert_eq!(
        config.shutdown_timeout_secs, 30,
        "default shutdown_timeout_secs should be 30"
    );
}

#[test]
fn accept_custom_shutdown_timeout() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
shutdown_timeout_secs: 120
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    let config = Config::from_yaml(yaml).unwrap();
    assert_eq!(
        config.shutdown_timeout_secs, 120,
        "custom shutdown_timeout_secs should be 120"
    );
}

#[test]
fn body_byte_limits_default_to_ten_mib() {
    let config = Config::from_yaml(&test_utils::minimal_valid_yaml()).unwrap();
    assert_eq!(
        config.body_limits.max_request_bytes,
        Some(DEFAULT_MAX_BODY_BYTES),
        "max_request_bytes should default to 10 MiB"
    );
    assert_eq!(
        config.body_limits.max_response_bytes,
        Some(DEFAULT_MAX_BODY_BYTES),
        "max_response_bytes should default to 10 MiB"
    );
}

#[test]
fn accept_runtime_config_defaults() {
    let config = Config::from_yaml(&test_utils::minimal_valid_yaml()).unwrap();
    assert_eq!(config.runtime.threads, 0, "default runtime threads should be 0");
    assert!(config.runtime.work_stealing, "work_stealing should default to true");
    assert!(
        !config.runtime.overload_actions,
        "overload actions must default to false"
    );
    assert!(
        config.runtime.log_overrides.is_empty(),
        "log_overrides should default to empty"
    );
}

#[test]
fn accept_runtime_overload_actions_enabled() {
    let yaml = format!(
        "runtime:\n  overload_actions: true\n{}",
        test_utils::minimal_valid_yaml()
    );
    let config = Config::from_yaml(&yaml).unwrap();
    assert!(
        config.runtime.overload_actions,
        "explicit overload actions must survive deserialization"
    );
}

#[test]
fn runtime_overload_purge_defaults_to_enabled() {
    let config = Config::from_yaml(&test_utils::minimal_valid_yaml()).unwrap();
    assert!(config.runtime.overload_purge);
}

#[test]
fn runtime_overload_purge_can_be_disabled() {
    let yaml = format!(
        "runtime:\n  overload_purge: false\n{}",
        test_utils::minimal_valid_yaml()
    );
    let config = Config::from_yaml(&yaml).unwrap();
    assert!(!config.runtime.overload_purge);
}

#[test]
fn runtime_overload_thresholds_preserve_custom_values_and_other_defaults() {
    let yaml = format!(
        "runtime:\n  overload_thresholds:\n    connections: {{ scaling: 0.2, saturation: 0.4 }}\n{}",
        test_utils::minimal_valid_yaml()
    );
    let config = Config::from_yaml(&yaml).unwrap();
    let bands = config.runtime.overload_thresholds;
    assert_eq!(
        bands.connections,
        serde_yaml::from_str("{scaling: 0.2, saturation: 0.4}").unwrap()
    );
    assert_eq!(bands.cpu, praxis_core::overload::Bands::default().cpu);
}

#[test]
fn invalid_overload_thresholds_name_the_resource_key() {
    for resource in ["cgroup_memory", "heap", "cpu", "connections", "file_descriptors"] {
        for values in [
            "{scaling: 0.9, saturation: 0.8}",
            "{scaling: .nan, saturation: 0.9}",
            "{scaling: 0.2, saturation: 1.1}",
        ] {
            let yaml = format!(
                "runtime:\n  overload_thresholds:\n    {resource}: {values}\n{}",
                test_utils::minimal_valid_yaml()
            );
            let error = Config::from_yaml(&yaml).unwrap_err().to_string();
            assert!(
                error.contains(&format!("runtime.overload_thresholds.{resource}")),
                "{error}"
            );
            assert!(error.contains("0 <= scaling < saturation <= 1"), "{error}");
        }
    }
}

#[test]
fn accept_conditions() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: headers
        request_add:
          - name: "X-Source"
            value: "gateway"
        conditions:
          - when:
              path_prefix: "/api"
          - unless:
              methods: ["OPTIONS"]
      - filter: headers
        response_set:
          - name: "Cache-Control"
            value: "no-store"
        response_conditions:
          - when:
              status: [200]
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["127.0.0.1:3000"]
insecure_options:
  allow_private_endpoints: true
"#;
    let config = Config::from_yaml(yaml).unwrap();
    let filters = &config.filter_chains[0].filters;

    assert_eq!(
        filters[1].conditions.len(),
        2,
        "headers filter should have 2 request conditions"
    );
    assert_eq!(
        filters[2].response_conditions.len(),
        1,
        "headers filter should have 1 response condition"
    );
}

#[test]
fn reject_condition_both_when_and_unless() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: headers
        request_add:
          - name: "X-Source"
            value: "gateway"
        conditions:
          - when:
              path_prefix: "/api"
            unless:
              methods: ["GET"]
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: backend
      - filter: load_balancer
        clusters:
          - name: backend
            endpoints: ["127.0.0.1:3000"]
insecure_options:
  allow_private_endpoints: true
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("exactly one"), "got: {err}");
}

#[test]
fn reject_no_listeners() {
    let err = Config::from_yaml("clusters: []").unwrap_err();
    assert!(
        err.to_string().contains("listeners"),
        "config with no listeners should fail to parse: {err}"
    );
}

#[test]
fn reject_unknown_filter_chain_reference() {
    let yaml = r#"
listeners:
  - name: default
    address: "127.0.0.1:0"
    filter_chains:
      - nonexistent
"#;
    let config = Config::from_yaml(yaml);

    match config {
        Err(_) => {},
        Ok(mut cfg) => {
            assert!(
                cfg.validate().is_err(),
                "referencing unknown chain should produce \
                 a validation error"
            );
        },
    }
}

#[test]
fn reject_oversized_yaml() {
    let huge = "x".repeat(5 * 1024 * 1024);
    let err = Config::from_yaml(&huge).unwrap_err();
    assert!(err.to_string().contains("too large"), "got: {err}");
}

#[test]
fn accept_omitted_services_defaults() {
    let config = Config::from_yaml(&test_utils::minimal_valid_yaml()).unwrap();
    assert!(
        config.services.is_empty(),
        "omitted services section must have no instances"
    );
    assert_eq!(config.services.runtime_threads, 2, "runtime_threads defaults to 2");
}

#[test]
fn accept_services_with_policy_overrides() {
    let yaml = format!(
        "{}\nservices:\n  runtime_threads: 4\n  startup_deadline: 45s\n  instances:\n    pg_pool:main:\n      type: pg_pool\n      policy:\n        readiness: advisory\n        stop_deadline: 20s\n      host: db.internal\n",
        test_utils::minimal_valid_yaml()
    );
    let config = Config::from_yaml(&yaml).unwrap();
    assert_eq!(config.services.runtime_threads, 4);
    let inst = config.services.instances.get("pg_pool:main").unwrap();
    assert_eq!(inst.service_type, "pg_pool");
    let resolved = config
        .services
        .resolve_policy(inst, praxis_core::config::ServicePolicy::default());
    assert_eq!(
        resolved.readiness,
        praxis_core::config::ReadinessImpact::Advisory,
        "instance policy override applies"
    );
    assert_eq!(
        resolved.startup_deadline,
        std::time::Duration::from_secs(45),
        "top-level startup_deadline override applies"
    );
}

#[test]
fn reject_invalid_services_bounds() {
    let yaml = format!(
        "{}\nservices:\n  runtime_threads: 0\n",
        test_utils::minimal_valid_yaml()
    );
    let err = Config::from_yaml(&yaml).unwrap_err();
    assert!(
        err.to_string().contains("services.runtime_threads"),
        "invalid services.runtime_threads must fail Config::from_yaml: {err}"
    );
}
