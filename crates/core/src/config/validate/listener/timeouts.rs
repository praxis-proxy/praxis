// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Timeout and TCP duration validation for listeners.

use tracing::debug;

use super::super::cluster::MAX_TIMEOUT_MS;
use crate::{
    config::{Listener, ProtocolKind},
    errors::ProxyError,
};

// -----------------------------------------------------------------------------
// Timeout Constants
// -----------------------------------------------------------------------------

/// Default TCP session timeout in milliseconds (5 minutes).
const DEFAULT_TCP_SESSION_TIMEOUT_MS: u64 = 300_000;

/// Maximum allowed TCP max duration in seconds (24 hours).
const MAX_TCP_DURATION_SECS: u64 = 86_400;

// -----------------------------------------------------------------------------
// Timeout Defaults
// -----------------------------------------------------------------------------

/// Apply the default TCP session timeout when neither timeout overrides it.
///
/// Idle detection is opt-in. An idle window shorter than the historical
/// five-minute session default keeps that default: the idle timer fires first
/// for an idle session, and active sessions still end at five minutes. An idle
/// window of five minutes or longer suppresses the default, so the idle timer
/// can govern a session that stays active that long. Setting
/// `tcp_session_timeout_ms` explicitly always wins.
pub(super) fn apply_tcp_defaults(listener: &mut Listener) {
    if listener.protocol != ProtocolKind::Tcp {
        return;
    }
    let keeps_session_default = listener
        .tcp_idle_timeout_ms
        .is_none_or(|idle_ms| idle_ms < DEFAULT_TCP_SESSION_TIMEOUT_MS);
    if listener.tcp_session_timeout_ms.is_none() && keeps_session_default {
        debug!(
            listener = %listener.name,
            default_ms = DEFAULT_TCP_SESSION_TIMEOUT_MS,
            "applying default TCP session timeout"
        );
        listener.tcp_session_timeout_ms = Some(DEFAULT_TCP_SESSION_TIMEOUT_MS);
    }
}

// -----------------------------------------------------------------------------
// Timeout Validation
// -----------------------------------------------------------------------------

/// Validate listener-level timeout values are within the allowed maximum.
pub(super) fn validate_listener_timeouts(listener: &Listener) -> Result<(), ProxyError> {
    let name = &listener.name;

    for (field, value) in [
        ("tcp_session_timeout_ms", listener.tcp_session_timeout_ms),
        ("tcp_idle_timeout_ms", listener.tcp_idle_timeout_ms),
        ("downstream_read_timeout_ms", listener.downstream_read_timeout_ms),
        (
            "downstream_keepalive_timeout_ms",
            listener.downstream_keepalive_timeout_ms,
        ),
    ] {
        if let Some(millis) = value {
            if millis == 0 {
                return Err(ProxyError::Config(format!("listener '{name}': {field} must be > 0")));
            }
            if millis > MAX_TIMEOUT_MS {
                return Err(ProxyError::Config(format!(
                    "listener '{name}': {field} ({millis} ms) exceeds maximum ({MAX_TIMEOUT_MS} ms / 1 hour)"
                )));
            }
        }
    }

    Ok(())
}

/// Validate `tcp_max_duration_secs` is within a sane range.
pub(super) fn validate_tcp_max_duration(listener: &Listener) -> Result<(), ProxyError> {
    if let Some(secs) = listener.tcp_max_duration_secs {
        if secs == 0 {
            return Err(ProxyError::Config(format!(
                "listener '{}': tcp_max_duration_secs must be > 0",
                listener.name
            )));
        }
        if secs > MAX_TCP_DURATION_SECS {
            return Err(ProxyError::Config(format!(
                "listener '{name}': tcp_max_duration_secs ({secs}s) exceeds maximum ({MAX_TCP_DURATION_SECS}s / 24h)",
                name = listener.name
            )));
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::needless_raw_strings,
    clippy::needless_raw_string_hashes,
    reason = "tests use unwrap/expect/indexing/raw strings for brevity"
)]
mod tests {
    use crate::config::Config;

    #[test]
    fn reject_listener_timeout_exceeding_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    downstream_read_timeout_ms: 7200000
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "should reject listener timeout > 1 hour, got: {err}"
        );
    }

    #[test]
    fn reject_tcp_session_timeout_exceeding_maximum() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_session_timeout_ms: 7200000
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "should reject TCP session timeout > 1 hour, got: {err}"
        );
    }

    #[test]
    fn reject_tcp_idle_timeout_exceeding_maximum() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_idle_timeout_ms: 7200000
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "should reject TCP idle timeout > 1 hour, got: {err}"
        );
    }

    #[test]
    fn reject_zero_tcp_idle_timeout() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_idle_timeout_ms: 0
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("tcp_idle_timeout_ms must be > 0"),
            "a zero idle timeout would close every session at once: {err}"
        );
    }

    #[test]
    fn accept_listener_timeout_at_maximum() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    downstream_read_timeout_ms: 3600000
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn reject_zero_downstream_keepalive_timeout() {
        let err = Config::from_yaml(&keepalive_yaml(0)).unwrap_err();
        assert!(
            err.to_string().contains("downstream_keepalive_timeout_ms must be > 0"),
            "a zero keep-alive timeout would close every idle connection at once: {err}"
        );
    }

    #[test]
    fn reject_downstream_keepalive_timeout_exceeding_maximum() {
        let err = Config::from_yaml(&keepalive_yaml(3_600_001)).unwrap_err();
        assert!(
            err.to_string()
                .contains("downstream_keepalive_timeout_ms (3600001 ms) exceeds maximum"),
            "keep-alive timeout above 1 hour must be rejected: {err}"
        );
    }

    #[test]
    fn accept_downstream_keepalive_timeout_within_bounds() {
        for millis in [1_u64, 30_000, 3_600_000] {
            let config = Config::from_yaml(&keepalive_yaml(millis)).unwrap();
            assert_eq!(
                config.listeners[0].downstream_keepalive_timeout_ms,
                Some(millis),
                "{millis} ms is a valid keep-alive timeout"
            );
        }
    }

    #[test]
    fn reject_zero_downstream_read_timeout() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    downstream_read_timeout_ms: 0
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("must be > 0"),
            "zero timeout should be rejected: {err}"
        );
    }

    #[test]
    fn tcp_listener_gets_default_session_timeout() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].tcp_session_timeout_ms,
            Some(300_000),
            "TCP listener should get the historical 5-minute session deadline"
        );
        assert_eq!(
            config.listeners[0].tcp_idle_timeout_ms, None,
            "the idle timeout is opt-in, so no default is applied"
        );
    }

    #[test]
    fn explicit_idle_timeout_suppresses_session_default() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_idle_timeout_ms: 1800000
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].tcp_idle_timeout_ms,
            Some(1_800_000),
            "explicit idle timeout is preserved"
        );
        assert_eq!(
            config.listeners[0].tcp_session_timeout_ms, None,
            "setting an idle timeout must not silently impose the 5-minute session deadline"
        );
    }

    #[test]
    fn short_idle_timeout_keeps_session_default() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_idle_timeout_ms: 240000
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].tcp_idle_timeout_ms,
            Some(240_000),
            "a short idle timeout is preserved"
        );
        assert_eq!(
            config.listeners[0].tcp_session_timeout_ms,
            Some(300_000),
            "an idle timeout below five minutes keeps the session cap for extra protection"
        );
    }

    #[test]
    fn http_timeout_fields_require_http_listener() {
        for field in ["downstream_read_timeout_ms", "downstream_keepalive_timeout_ms"] {
            for (protocol, routing) in [
                ("http", "filter_chains: [main]"),
                ("tcp", "upstream: \"10.0.0.1:5432\""),
            ] {
                let yaml = timeout_listener_yaml(protocol, routing, Some(field));
                let result = Config::from_yaml(&yaml);
                if protocol == "http" {
                    assert!(result.is_ok(), "{field} should load for HTTP: {result:?}");
                } else {
                    let err = result.unwrap_err();
                    assert!(
                        err.to_string()
                            .contains(&format!("'{field}' only applies to protocol: http")),
                        "{field} should be rejected for TCP: {err}"
                    );
                }
            }
        }

        let yaml = timeout_listener_yaml("tcp", "upstream: \"10.0.0.1:5432\"", None);
        let config = Config::from_yaml(&yaml).unwrap();
        assert_eq!(config.listeners[0].tcp_session_timeout_ms, Some(300_000));
        assert_eq!(config.listeners[0].downstream_read_timeout_ms, None);
        assert_eq!(config.listeners[0].downstream_keepalive_timeout_ms, None);
    }

    #[test]
    fn tcp_listener_preserves_explicit_session_timeout() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_session_timeout_ms: 60000
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].tcp_session_timeout_ms,
            Some(60000),
            "explicit session timeout should be preserved"
        );
        assert_eq!(
            config.listeners[0].tcp_idle_timeout_ms, None,
            "the idle timeout stays opt-in when only the session timeout is set"
        );
    }

    #[test]
    fn accept_tcp_max_duration_secs() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_max_duration_secs: 3600
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].tcp_max_duration_secs,
            Some(3600),
            "tcp_max_duration_secs should be parsed"
        );
    }

    #[test]
    fn reject_zero_tcp_max_duration() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_max_duration_secs: 0
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("tcp_max_duration_secs must be > 0"),
            "got: {err}"
        );
    }

    #[test]
    fn accept_tcp_session_timeout_at_maximum() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_session_timeout_ms: 3600000
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].tcp_session_timeout_ms,
            Some(3_600_000),
            "TCP session timeout at maximum should be accepted"
        );
    }

    #[test]
    fn accept_tcp_idle_timeout_at_maximum() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_idle_timeout_ms: 3600000
"#;
        let config = Config::from_yaml(yaml).unwrap();
        assert_eq!(
            config.listeners[0].tcp_idle_timeout_ms,
            Some(3_600_000),
            "TCP idle timeout at maximum should be accepted"
        );
    }

    #[test]
    fn reject_tcp_max_duration_exceeding_24h() {
        let yaml = r#"
listeners:
  - name: db
    address: "0.0.0.0:5432"
    protocol: tcp
    upstream: "10.0.0.1:5432"
    tcp_max_duration_secs: 100000
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum"), "got: {err}");
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// HTTP listener config with `downstream_keepalive_timeout_ms: millis`.
    fn keepalive_yaml(millis: u64) -> String {
        format!(
            r#"
listeners:
  - name: web
    address: "0.0.0.0:8080"
    downstream_keepalive_timeout_ms: {millis}
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
"#
        )
    }

    /// Valid listener fixture with an optional HTTP-only timeout field.
    fn timeout_listener_yaml(protocol: &str, routing: &str, field: Option<&str>) -> String {
        let timeout = field.map_or_else(String::new, |name| format!("{name}: 1000"));
        format!(
            r#"
listeners:
  - name: service
    address: "0.0.0.0:8080"
    protocol: {protocol}
    {routing}
    {timeout}
filter_chains:
  - name: main
    filters:
      - filter: static_response
"#
        )
    }
}
