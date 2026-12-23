// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Listener validation tests.

use praxis_core::config::Config;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn reject_empty_listeners() {
    let yaml = "listeners: []\n";
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("at least one listener"), "got: {err}");
}

#[test]
fn reject_empty_listener_name() {
    let yaml = r#"
listeners:
  - name: ""
    address: "127.0.0.1:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(
        err.to_string().contains("name must not be empty"),
        "empty listener name should be rejected: {err}"
    );
}

#[test]
fn reject_invalid_socket_address() {
    let yaml = r#"
listeners:
  - name: web
    address: "not-valid"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("invalid socket address"), "got: {err}");
}

#[test]
fn reject_address_missing_port() {
    let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("invalid socket address"), "got: {err}");
}

#[test]
fn accept_ipv4_address() {
    let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    Config::from_yaml(yaml).unwrap();
}

#[test]
fn accept_ipv6_address() {
    let yaml = r#"
listeners:
  - name: web
    address: "[::1]:8080"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    Config::from_yaml(yaml).unwrap();
}

#[test]
fn reject_tcp_without_upstream() {
    let yaml = r#"
listeners:
  - name: db
    address: "127.0.0.1:5432"
    protocol: tcp
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("requires an upstream address"), "got: {err}");
}

#[test]
fn accept_tcp_with_upstream() {
    let yaml = r#"
listeners:
  - name: db
    address: "127.0.0.1:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
"#;
    Config::from_yaml(yaml).unwrap();
}

#[test]
fn reject_tls_cert_path_traversal() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:443"
    tls:
      certificates:
        - cert_path: "/etc/../../tmp/evil.pem"
          key_path: "/etc/ssl/key.pem"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("path traversal"), "got: {err}");
}

#[test]
fn reject_tls_key_path_traversal() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:443"
    tls:
      certificates:
        - cert_path: "/etc/ssl/cert.pem"
          key_path: "../secret/key.pem"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("path traversal"), "got: {err}");
}

#[test]
fn reject_tls_missing_key_path() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:443"
    tls:
      cert_path: "/etc/ssl/cert.pem"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("invalid YAML"), "got: {err}");
}

#[test]
fn reject_duplicate_listener_names() {
    let yaml = r#"
listeners:
  - name: web
    address: "127.0.0.1:8080"
    filter_chains: [main]
  - name: web
    address: "127.0.0.1:9090"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
"#;
    let err = Config::from_yaml(yaml).unwrap_err();
    assert!(err.to_string().contains("duplicate listener name"), "got: {err}");
}

#[test]
fn reject_too_many_listeners() {
    let mut yaml = String::from("listeners:\n");
    for i in 0..1001 {
        let port = 10_000 + i;
        yaml.push_str(&format!(
            "  - name: l{i}\n    address: \"127.0.0.1:{port}\"\n    protocol: tcp\n    upstream: \"10.0.0.1:80\"\n"
        ));
    }

    let err = Config::from_yaml(&yaml).unwrap_err();
    assert!(err.to_string().contains("too many listeners"), "got: {err}");
}

#[test]
fn accept_max_listeners() {
    let mut yaml = String::from("listeners:\n");
    for i in 0..1000 {
        let port = 10_000 + i;
        yaml.push_str(&format!(
            "  - name: l{i}\n    address: \"127.0.0.1:{port}\"\n    protocol: tcp\n    upstream: \"10.0.0.1:80\"\n"
        ));
    }

    Config::from_yaml(&yaml).unwrap();
}

/// Configure the HTTP listener in a minimal valid pipeline.
fn path_settings_yaml(settings: &str) -> String {
    super::test_utils::minimal_valid_yaml().replace(
        "    filter_chains: [main]",
        &format!("    filter_chains: [main]\n    {settings}"),
    )
}

#[cfg(not(feature = "path-normalization"))]
#[test]
fn path_settings_are_unknown_without_the_feature() {
    for setting in [
        "path_normalization: none",
        "escaped_slashes: reject",
        "path_parameters: reject",
    ] {
        let error = Config::from_yaml(&path_settings_yaml(setting)).unwrap_err();
        let (name, _) = setting.split_once(':').unwrap();
        let message = error.to_string();
        assert!(message.contains("unknown field") && message.contains(name), "{message}");
    }
}

#[cfg(feature = "path-normalization")]
#[test]
fn path_settings_defaults_and_explicit_values() {
    use praxis_core::{
        config::PathNormalization,
        path::{EscapedSlashes, PathParameters},
    };

    for (settings, mode, slashes, parameters) in [
        (
            "",
            PathNormalization::None,
            EscapedSlashes::Reject,
            PathParameters::Reject,
        ),
        (
            "path_normalization: canonical\n    escaped_slashes: keep\n    path_parameters: keep",
            PathNormalization::Canonical,
            EscapedSlashes::Keep,
            PathParameters::Keep,
        ),
        (
            "path_normalization: canonical\n    path_parameters: reject",
            PathNormalization::Canonical,
            EscapedSlashes::Reject,
            PathParameters::Reject,
        ),
    ] {
        let config = Config::from_yaml(&path_settings_yaml(settings)).unwrap();
        assert_eq!(config.listeners[0].path_normalization(), mode);
        assert_eq!(config.listeners[0].escaped_slashes(), slashes);
        assert_eq!(config.listeners[0].path_parameters(), parameters);
    }
}

#[cfg(feature = "path-normalization")]
#[test]
fn path_parameters_rejects_unknown_values() {
    let error = Config::from_yaml(&path_settings_yaml("path_parameters: strip")).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("unknown variant") && message.contains("`reject`") && message.contains("`keep`"),
        "{message}"
    );
}

#[cfg(feature = "path-normalization")]
#[test]
fn path_settings_are_http_only() {
    for (protocol, reason) in [
        ("tcp", "only applies to protocol: http"),
        #[cfg(feature = "udp-proxy")]
        ("udp", "has no UDP semantics"),
    ] {
        for setting in [
            "path_normalization: none",
            "escaped_slashes: reject",
            "path_parameters: reject",
        ] {
            let yaml = format!(
                "listeners:
  - name: dns
    protocol: {protocol}
    address: '127.0.0.1:1053'
    upstream: '8.8.8.8:53'
    {setting}"
            );
            let error = Config::from_yaml(&yaml).unwrap_err();
            let (name, _) = setting.split_once(':').unwrap();
            assert!(error.to_string().contains(&format!("'{name}' {reason}")), "{error}");
        }
    }
}
