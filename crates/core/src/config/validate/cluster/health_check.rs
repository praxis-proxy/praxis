// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Health check validation: constraints, thresholds, and SSRF prevention.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tracing::warn;

use crate::{
    config::{Cluster, HealthCheckType, InsecureOptions},
    connectivity::{classify_without_nat64, normalize_mapped_ipv4, strip_root_dot},
    errors::ProxyError,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Maximum accepted `grpc_service` length, in bytes.
///
/// The name goes into the probe's protobuf request; bounding it keeps
/// that request frame small.
const MAX_GRPC_SERVICE_LEN: usize = 255;

// -----------------------------------------------------------------------------
// Health Check Validation
// -----------------------------------------------------------------------------

/// Classify socket literals with their IPv6 scope intact, bare IPs, and hostnames.
pub(super) fn is_sensitive_endpoint(address: &str, host: &str) -> bool {
    address
        .parse::<SocketAddr>()
        .map(|socket| socket.ip())
        .or_else(|_error| host.parse::<IpAddr>())
        .map_or_else(
            |_error| is_ssrf_sensitive_hostname(host),
            |ip| is_ssrf_sensitive(&normalize_mapped_ipv4(ip)),
        )
}

/// Validates health check configuration constraints.
pub(super) fn validate_health_check(
    hc: &crate::config::HealthCheckConfig,
    cluster_name: &str,
) -> Result<(), ProxyError> {
    validate_health_check_type(hc, cluster_name)?;
    validate_health_check_timing(hc, cluster_name)?;
    validate_health_check_thresholds(hc, cluster_name)?;
    if hc.check_type != HealthCheckType::Tls {
        validate_expected_status(hc, cluster_name)?;
    }
    validate_passive_thresholds(hc, cluster_name)
}

/// Reject `expected_status` values outside the valid HTTP range.
fn validate_expected_status(hc: &crate::config::HealthCheckConfig, cluster_name: &str) -> Result<(), ProxyError> {
    if !(100..=599).contains(&hc.expected_status) {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health check expected_status must be 100..=599, got {}",
            hc.expected_status
        )));
    }
    Ok(())
}

/// Validate the fields a probe type actually reads.
///
/// The match is exhaustive on purpose: a new probe type must be
/// considered here rather than silently inheriting HTTP's rules.
fn validate_health_check_type(hc: &crate::config::HealthCheckConfig, cluster_name: &str) -> Result<(), ProxyError> {
    match hc.check_type {
        HealthCheckType::Http | HealthCheckType::Tcp => Ok(()),
        HealthCheckType::Tls if cfg!(feature = "tls-health-check") => Ok(()),
        HealthCheckType::Tls => Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': TLS probes require the tls-health-check build feature"
        ))),
        HealthCheckType::Grpc => validate_grpc_service(&hc.grpc_service, cluster_name),
    }
}

/// Reject gRPC service names that are unbounded or not printable ASCII.
fn validate_grpc_service(service: &str, cluster_name: &str) -> Result<(), ProxyError> {
    if service.len() > MAX_GRPC_SERVICE_LEN {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health_check.grpc_service must be at most {MAX_GRPC_SERVICE_LEN} bytes, got {}",
            service.len()
        )));
    }
    if service.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health_check.grpc_service must be printable ASCII without spaces"
        )));
    }
    Ok(())
}

/// Require TLS configuration for TLS probes and reject it for gRPC probes.
///
/// The probe speaks plaintext h2c on its own connection. Without this
/// check a `tls:` cluster with `type: grpc` would drive every endpoint
/// unhealthy and give the operator no clue why.
pub(super) fn validate_probe_transport(cluster: &Cluster) -> Result<(), ProxyError> {
    #[cfg(feature = "tls-health-check")]
    if cluster
        .health_check
        .as_ref()
        .is_some_and(|hc| hc.check_type == HealthCheckType::Tls)
        && cluster.tls.is_none()
    {
        return Err(ProxyError::Config(format!(
            "cluster '{}': health check type 'tls' requires cluster.tls",
            cluster.name
        )));
    }
    let is_grpc = cluster
        .health_check
        .as_ref()
        .is_some_and(|hc| hc.check_type == HealthCheckType::Grpc);
    if is_grpc && cluster.tls.is_some() {
        return Err(ProxyError::Config(format!(
            "cluster '{}': health check type 'grpc' probes over plaintext h2c and cannot be used with cluster TLS",
            cluster.name
        )));
    }
    Ok(())
}

/// Validate interval, timeout, and path constraints.
fn validate_health_check_timing(hc: &crate::config::HealthCheckConfig, cluster_name: &str) -> Result<(), ProxyError> {
    if hc.interval_ms == 0 {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health check interval_ms must be > 0"
        )));
    }
    if hc.interval_ms > super::MAX_TIMEOUT_MS {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health check interval_ms ({}) exceeds maximum ({} ms / 1 hour)",
            hc.interval_ms,
            super::MAX_TIMEOUT_MS
        )));
    }
    if hc.timeout_ms == 0 {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health_check.timeout_ms must be greater than 0"
        )));
    }
    if hc.check_type != HealthCheckType::Tls {
        validate_health_check_path(&hc.path, cluster_name)?;
    }
    if hc.timeout_ms >= hc.interval_ms {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health check timeout_ms ({}) must be \
             less than interval_ms ({})",
            hc.timeout_ms, hc.interval_ms
        )));
    }
    Ok(())
}

/// Validate healthy/unhealthy threshold values.
fn validate_health_check_thresholds(
    hc: &crate::config::HealthCheckConfig,
    cluster_name: &str,
) -> Result<(), ProxyError> {
    if hc.healthy_threshold == 0 {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health check healthy_threshold must be >= 1"
        )));
    }
    if hc.unhealthy_threshold == 0 {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health check unhealthy_threshold must be >= 1"
        )));
    }
    Ok(())
}

/// Validate health check path for injection-prone characters.
fn validate_health_check_path(path: &str, cluster_name: &str) -> Result<(), ProxyError> {
    if !path.starts_with('/') {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health check path must start with '/'"
        )));
    }
    if path.contains('\r') || path.contains('\n') {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health_check.path must not contain CR or LF characters"
        )));
    }
    if path.contains('?') || path.contains('#') {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health_check.path must not contain '?' or '#'"
        )));
    }
    if path.contains("%00") || contains_encoded_crlf(path) {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health_check.path must not contain percent-encoded control characters"
        )));
    }
    if path.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': health_check.path must not contain non-printable characters"
        )));
    }
    Ok(())
}

/// Check for percent-encoded CR (%0d/%0D) or LF (%0a/%0A).
fn contains_encoded_crlf(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("%0d") || lower.contains("%0a")
}

/// Validate passive health check thresholds.
fn validate_passive_thresholds(hc: &crate::config::HealthCheckConfig, cluster_name: &str) -> Result<(), ProxyError> {
    if hc.passive_unhealthy_threshold == Some(0) {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': passive_unhealthy_threshold must be >= 1"
        )));
    }
    if hc.passive_healthy_threshold == Some(0) {
        return Err(ProxyError::Config(format!(
            "cluster '{cluster_name}': passive_healthy_threshold must be >= 1"
        )));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Health Check SSRF Prevention Validation
// -----------------------------------------------------------------------------

/// Reject health check endpoints that resolve to SSRF-sensitive addresses.
pub(super) fn validate_health_check_ssrf(
    cluster: &Cluster,
    insecure_options: &InsecureOptions,
) -> Result<(), ProxyError> {
    if cluster.health_check.is_none() {
        return Ok(());
    };

    for ep in &cluster.endpoints {
        let addr_str = ep.address();
        let host = extract_host(addr_str);
        if is_trusted_cluster_dns_name(cluster, host) {
            continue;
        }
        check_ssrf_host(
            host,
            &cluster.name,
            addr_str,
            insecure_options.allow_private_health_checks,
        )?;
    }

    Ok(())
}

/// Check a single host for SSRF sensitivity, emitting an error or
/// warning depending on the override flag.
fn check_ssrf_host(host: &str, cluster_name: &str, addr_str: &str, allowed: bool) -> Result<(), ProxyError> {
    if !is_sensitive_endpoint(addr_str, host) {
        return Ok(());
    }
    if allowed {
        warn!(
            cluster = %cluster_name,
            endpoint = %addr_str,
            "health check endpoint resolves to a sensitive address; \
             allowed by insecure_options.allow_private_health_checks"
        );
        return Ok(());
    }
    Err(ProxyError::Config(format!(
        "cluster '{cluster_name}': health check endpoint '{addr_str}' resolves to a \
         sensitive address; set insecure_options.allow_private_health_checks: true \
         (and allow_private_endpoints: true for the data plane) to allow"
    )))
}

// -----------------------------------------------------------------------------
// Utility Functions
// -----------------------------------------------------------------------------

/// Extract the host portion from an endpoint address string.
///
/// Handles bracketed IPv6 (`[::1]:80` -> `::1`) and plain
/// `host:port` (`127.0.0.1:80` -> `127.0.0.1`).
pub(super) fn extract_host(addr: &str) -> &str {
    if let Some(bracketed) = addr.strip_prefix('[') {
        bracketed.split_once(']').map_or(addr, |(host, _)| host)
    } else {
        addr.rsplit_once(':').map_or(addr, |(host, _)| host)
    }
}

/// Returns `true` for IP addresses that are SSRF-sensitive.
///
/// Composes the same classification categories as [`classify_ip`] — loopback,
/// link-local, and the unspecified / "this host" ranges (`0.0.0.0/8` and IPv6
/// `::`) for both families. The unspecified ranges are included because a
/// `connect()` to `0.0.0.0` (or any `0.x.x.x`) or `::` is routed to loopback on
/// Linux/BSD, so they reach the same services the loopback check is meant to
/// block. This is a context-specific policy: [RFC 1918] private ranges (10/8,
/// 172.16/12, 192.168/16) are intentionally *not* flagged, so an operator can
/// point a health check at an RFC 1918 backend without an override.
///
/// Like [`is_private_ip`] — and unlike [`classify_ip`] — this does **not**
/// unwrap NAT64 (`64:ff9b::/96`) wrappers, so `allow_private_endpoints` /
/// `allow_private_health_checks` keep their historical semantics.
///
/// Known cloud instance-metadata endpoints (for example `fd00:ec2::254` and
/// `100.100.100.200`) are also flagged, by exact address only, so ULA and
/// shared-address-space backends around them stay accepted.
///
/// [`classify_ip`]: crate::connectivity::classify_ip
/// [`is_private_ip`]: crate::connectivity::is_private_ip
/// [RFC 1918]: https://datatracker.ietf.org/doc/html/rfc1918
pub fn is_ssrf_sensitive(ip: &IpAddr) -> bool {
    let class = classify_without_nat64(ip);
    class.is_loopback()
        || class.is_link_local()
        || class.is_this_host()
        || class.is_unspecified()
        || class.is_cloud_metadata()
}

/// Returns `true` for hostnames that commonly resolve to
/// SSRF-sensitive addresses (loopback including the `.localhost`
/// subtree, cloud metadata) or alternate IP representations
/// (decimal, hex, octal).
pub(super) fn is_ssrf_sensitive_hostname(host: &str) -> bool {
    let host = strip_root_dot(host);
    if let Some(ip) = try_parse_alternate_ip(host) {
        return is_ssrf_sensitive(&normalize_mapped_ipv4(ip));
    }
    host.eq_ignore_ascii_case("localhost")
        || host.to_ascii_lowercase().ends_with(".localhost")
        || is_cluster_dns_name(host)
}

/// Whether `host` is listed and trips only the name rules, never localhost or an IP spelling.
pub(super) fn is_trusted_cluster_dns_name(cluster: &Cluster, host: &str) -> bool {
    let host = strip_root_dot(host);
    is_cluster_dns_name(host)
        && cluster
            .trusted_private_endpoints
            .iter()
            .any(|entry| strip_root_dot(entry).eq_ignore_ascii_case(host))
}

/// Whether `host` trips the `.local`, `.internal`, `metadata`, or `metadata.` name rules.
fn is_cluster_dns_name(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower.ends_with(".local") || lower.ends_with(".internal") || lower == "metadata" || lower.starts_with("metadata.")
}

/// Attempt to parse a host as an IPv4 address in an alternate
/// representation that [`IpAddr`] does not accept: pure decimal,
/// hexadecimal, or dotted notation with octal/hex octets.
///
/// [`IpAddr`]: std::net::IpAddr
fn try_parse_alternate_ip(host: &str) -> Option<IpAddr> {
    if host.contains('.') {
        let parts: Vec<&str> = host.split('.').collect();
        return match parts.as_slice() {
            [octet1, octet2, octet3, octet4] => {
                let octets = [
                    parse_flexible_octet(octet1)?,
                    parse_flexible_octet(octet2)?,
                    parse_flexible_octet(octet3)?,
                    parse_flexible_octet(octet4)?,
                ];
                Some(IpAddr::V4(Ipv4Addr::from(octets)))
            },
            [first, rest] => {
                let hi = parse_flexible_octet(first)?;
                let lo = parse_flexible_u32(rest).filter(|&value| value <= 0x00FF_FFFF)?;
                let packed = u32::from(hi) << 24 | lo;
                Some(IpAddr::V4(Ipv4Addr::from(packed)))
            },
            [first, second, rest] => {
                let o1 = parse_flexible_octet(first)?;
                let o2 = parse_flexible_octet(second)?;
                let lo = parse_flexible_u32(rest).filter(|&value| value <= 0xFFFF)?;
                let packed = u32::from(o1) << 24 | u32::from(o2) << 16 | lo;
                Some(IpAddr::V4(Ipv4Addr::from(packed)))
            },
            _ => None,
        };
    }
    let packed = parse_flexible_u32(host)?;
    Some(IpAddr::V4(Ipv4Addr::from(packed)))
}

/// Parse a value as decimal, octal (leading `0`), or hexadecimal
/// (`0x`) into a `u32`.
fn parse_flexible_u32(value: &str) -> Option<u32> {
    if value.is_empty() {
        return None;
    }
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if value.len() > 1 && value.starts_with('0') && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return u32::from_str_radix(value, 8).ok();
    }
    value.parse::<u32>().ok()
}

/// Parse a single octet that may use decimal, octal (leading `0`),
/// or hexadecimal (`0x`) notation.
fn parse_flexible_octet(value: &str) -> Option<u8> {
    if value.is_empty() {
        return None;
    }
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        return u8::from_str_radix(hex, 16).ok();
    }
    if value.len() > 1 && value.starts_with('0') && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return u8::from_str_radix(value, 8).ok();
    }
    value.parse::<u8>().ok()
}

/// Warn when a cluster terminates TLS but is health-checked with a plaintext
/// HTTP probe: the probe connects in plaintext and can never complete a TLS
/// handshake against a TLS backend, so the endpoint would be marked unhealthy
/// forever. A `tcp` probe (connect-only) works against a TLS backend. This is
/// a warning, not an error, so an existing deployment still boots.
pub(super) fn warn_tls_http_probe_mismatch(cluster: &Cluster) {
    if let Some(hc) = &cluster.health_check
        && tls_http_probe_mismatch(cluster.tls.is_some(), hc.check_type)
    {
        warn!(
            cluster = %cluster.name,
            "cluster has tls configured but a plaintext http health check; the probe cannot reach \
             a TLS backend and the endpoint will be marked unhealthy. Use health_check.type: tcp."
        );
    }
}

/// Whether a TLS cluster is health-checked with a plaintext HTTP probe.
fn tls_http_probe_mismatch(has_tls: bool, check_type: HealthCheckType) -> bool {
    !cfg!(feature = "tls-health-check") && has_tls && matches!(check_type, HealthCheckType::Http)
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
    use super::super::validate_clusters;
    use crate::config::{Cluster, Config, InsecureOptions};

    #[cfg(feature = "tls-health-check")]
    #[test]
    fn tls_probe_ignores_http_only_fields() {
        for (path, status) in [
            ("/", 99),
            ("/", 600),
            ("not/a/path", 200),
            ("/\r\nbad", 200),
            ("bad", 0),
        ] {
            let mut cluster = serde_yaml::from_str::<Cluster>(
                "name: secure\nendpoints: ['example.com:443']\ntls: { sni: example.com }\nhealth_check: { type: tls }",
            )
            .unwrap();
            let health_check = cluster.health_check.as_mut().unwrap();
            health_check.path = path.to_owned();
            health_check.expected_status = status;
            validate_clusters(&[cluster], &InsecureOptions::default())
                .expect("TLS probes do not use HTTP path or expected_status");
        }
    }

    #[test]
    fn existing_probe_types_keep_http_field_validation() {
        for kind in [
            super::HealthCheckType::Http,
            super::HealthCheckType::Tcp,
            super::HealthCheckType::Grpc,
        ] {
            for (fields, message) in [
                ("path: invalid", "path must start"),
                ("expected_status: 600", "expected_status must"),
            ] {
                let config = serde_yaml::from_str(&format!("type: {kind}\n{fields}")).unwrap();
                let error = super::validate_health_check(&config, "test").unwrap_err();
                assert!(error.to_string().contains(message), "{kind}: {error}");
            }
        }
    }

    #[cfg(feature = "tls-health-check")]
    #[test]
    fn tls_probe_still_validates_timing_and_thresholds() {
        for field in [
            "interval_ms: 0",
            "timeout_ms: 0",
            "timeout_ms: 30000",
            "healthy_threshold: 0",
            "unhealthy_threshold: 0",
            "passive_healthy_threshold: 0",
            "passive_unhealthy_threshold: 0",
        ] {
            let config =
                serde_yaml::from_str(&format!("type: tls\npath: ignored\nexpected_status: 0\n{field}")).unwrap();
            let error = super::validate_health_check(&config, "test").unwrap_err();
            assert!(
                error.to_string().contains(field.split_once(':').unwrap().0),
                "{field}: {error}"
            );
        }
    }

    #[cfg(not(feature = "tls-health-check"))]
    #[test]
    fn tls_probe_without_feature_rejects_ignored_http_fields() {
        let mut config: crate::config::HealthCheckConfig =
            serde_yaml::from_str("type: http\npath: ignored\nexpected_status: 0").unwrap();
        config.check_type = super::HealthCheckType::Tls;
        let error = super::validate_health_check(&config, "test").unwrap_err();
        assert!(error.to_string().contains("tls-health-check build feature"), "{error}");
    }

    #[cfg(feature = "tls-health-check")]
    #[test]
    fn tls_probe_verify_false_still_requires_insecure_opt_in() {
        let cluster = serde_yaml::from_str::<Cluster>(
            "name: secure\nendpoints: ['example.com:443']\ntls: { verify: false }\nhealth_check: { type: tls }",
        )
        .unwrap();
        let mut insecure = InsecureOptions::default();
        let error = super::super::tls::validate_tls_settings(&cluster, &insecure).unwrap_err();
        assert!(
            error.to_string().contains("allow_tls_no_verify"),
            "TLS probes cannot bypass the verification opt-in"
        );
        insecure.allow_tls_no_verify = true;
        super::super::tls::validate_tls_settings(&cluster, &insecure).unwrap();
    }

    #[cfg(feature = "tls-health-check")]
    #[test]
    fn tls_probe_requires_cluster_tls() {
        let cluster = serde_yaml::from_str::<Cluster>(
            "name: secure\nendpoints: ['example.com:443']\nhealth_check: { type: tls }",
        )
        .unwrap();
        let error = super::validate_probe_transport(&cluster).unwrap_err();
        assert!(
            error.to_string().contains("requires cluster.tls"),
            "error names required TLS settings"
        );
    }

    #[test]
    fn tls_http_probe_mismatch_flags_plaintext_http_on_tls_cluster() {
        use crate::config::HealthCheckType;
        assert_eq!(
            super::tls_http_probe_mismatch(true, HealthCheckType::Http),
            !cfg!(feature = "tls-health-check")
        );
        assert!(!super::tls_http_probe_mismatch(true, HealthCheckType::Tcp));
        assert!(!super::tls_http_probe_mismatch(false, HealthCheckType::Http));
    }

    #[test]
    fn tls_cluster_with_http_probe_is_non_fatal() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:443"]
    tls:
      sni: "api.example.com"
    health_check:
      type: http
      interval_ms: 5000
      timeout_ms: 2000
"#;
        Config::from_yaml(yaml).expect("tls + http health check must validate (warn, not error)");
    }

    #[test]
    fn accept_valid_http_health_check() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      path: "/healthz"
      interval_ms: 5000
      timeout_ms: 2000
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn accept_valid_tcp_health_check() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: tcp
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn accept_grpc_health_check() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:50051"]
    health_check:
      type: grpc
      grpc_service: "pkg.Svc"
"#;
        let config = Config::from_yaml(yaml).expect("a gRPC health check should be accepted");
        let hc = config.clusters[0].health_check.as_ref().expect("health check");
        assert_eq!(hc.grpc_service, "pkg.Svc", "the service name should round-trip");
    }

    #[test]
    fn reject_grpc_health_check_on_tls_cluster() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:50051"]
    tls:
      sni: "backend.internal"
    health_check:
      type: grpc
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("h2c"),
            "the error should explain the transport conflict: {err}"
        );
    }

    #[test]
    fn reject_grpc_service_with_a_space() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:50051"]
    health_check:
      type: grpc
      grpc_service: "bad name"
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("printable ASCII"), "got: {err}");
    }

    #[test]
    fn reject_overlong_grpc_service() {
        let long = "a".repeat(256);
        let yaml = format!(
            r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:50051"]
    health_check:
      type: grpc
      grpc_service: "{long}"
"#
        );
        let err = Config::from_yaml(&yaml).unwrap_err();
        assert!(err.to_string().contains("at most"), "got: {err}");
    }

    #[test]
    fn reject_unknown_health_check_type() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: websocket
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("websocket") || err.to_string().contains("unknown variant"),
            "serde should reject unknown health check type, got: {err}"
        );
    }

    #[test]
    fn reject_zero_interval() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      interval_ms: 0
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("interval_ms must be > 0"), "got: {err}");
    }

    #[test]
    fn reject_timeout_gte_interval() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      interval_ms: 2000
      timeout_ms: 2000
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string()
                .contains("timeout_ms (2000) must be less than interval_ms (2000)"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_zero_healthy_threshold() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      healthy_threshold: 0
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(err.to_string().contains("healthy_threshold must be >= 1"), "got: {err}");
    }

    #[test]
    fn reject_zero_unhealthy_threshold() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      unhealthy_threshold: 0
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("unhealthy_threshold must be >= 1"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_zero_timeout_ms() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      interval_ms: 5000
      timeout_ms: 0
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("timeout_ms must be greater than 0"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_health_check_path_with_cr() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health\r\nEvil: header".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
        assert!(err.to_string().contains("must not contain CR or LF"), "got: {err}");
    }

    #[test]
    fn reject_health_check_path_with_lf() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health\nEvil: header".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
        assert!(err.to_string().contains("must not contain CR or LF"), "got: {err}");
    }

    #[test]
    fn is_ssrf_sensitive_flags_loopback_v4() {
        assert!(
            super::is_ssrf_sensitive(&"127.0.0.1".parse().unwrap()),
            "127.0.0.1 should be flagged"
        );
        assert!(
            super::is_ssrf_sensitive(&"127.0.0.2".parse().unwrap()),
            "127.0.0.2 should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_flags_loopback_v6() {
        assert!(
            super::is_ssrf_sensitive(&"::1".parse().unwrap()),
            "::1 should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_flags_unspecified_this_host() {
        assert!(
            super::is_ssrf_sensitive(&"0.0.0.0".parse().unwrap()),
            "0.0.0.0 (unspecified) routes to loopback and must be flagged"
        );
        assert!(
            super::is_ssrf_sensitive(&"0.0.0.1".parse().unwrap()),
            "0.0.0.1 (0.0.0.0/8 this-host block) must be flagged"
        );
        assert!(
            super::is_ssrf_sensitive(&"::".parse().unwrap()),
            ":: (IPv6 unspecified) routes to loopback and must be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_flags_cloud_metadata() {
        assert!(
            super::is_ssrf_sensitive(&"169.254.169.254".parse().unwrap()),
            "cloud metadata address should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_flags_link_local_range() {
        assert!(
            super::is_ssrf_sensitive(&"169.254.0.1".parse().unwrap()),
            "169.254.0.1 (link-local) should be flagged"
        );
        assert!(
            super::is_ssrf_sensitive(&"169.254.255.255".parse().unwrap()),
            "169.254.255.255 (link-local upper bound) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_allows_rfc1918() {
        assert!(
            !super::is_ssrf_sensitive(&"10.0.0.1".parse().unwrap()),
            "RFC 1918 addresses should NOT be flagged"
        );
        assert!(
            !super::is_ssrf_sensitive(&"192.168.1.1".parse().unwrap()),
            "RFC 1918 addresses should NOT be flagged"
        );
        assert!(
            !super::is_ssrf_sensitive(&"172.16.0.1".parse().unwrap()),
            "RFC 1918 addresses should NOT be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_allows_public() {
        assert!(
            !super::is_ssrf_sensitive(&"8.8.8.8".parse().unwrap()),
            "public addresses should NOT be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_does_not_unwrap_nat64() {
        assert!(
            !super::is_ssrf_sensitive(&"64:ff9b::127.0.0.1".parse().unwrap()),
            "NAT64 wrappers are not unwrapped, preserving allow_private_* semantics"
        );
        assert!(
            !super::is_ssrf_sensitive(&"64:ff9b::169.254.169.254".parse().unwrap()),
            "NAT64-wrapped metadata endpoint is not flagged by the endpoint guard"
        );
        assert!(
            !super::is_ssrf_sensitive(&"64:ff9b::8.8.8.8".parse().unwrap()),
            "NAT64-wrapped public address is not flagged"
        );
    }

    #[test]
    fn reject_ssrf_health_check_loopback() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["127.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &data_plane_allowed()).unwrap_err();
        assert!(
            err.to_string().contains("health check endpoint"),
            "should reject loopback health check: {err}"
        );
    }

    #[test]
    fn allow_ssrf_health_check_with_override() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["127.0.0.1:80".into()])
        }];
        let opts = InsecureOptions {
            allow_private_endpoints: true,
            allow_private_health_checks: true,
            ..InsecureOptions::default()
        };
        validate_clusters(&clusters, &opts).expect("allow_private_health_checks should demote error to warning");
    }

    #[test]
    fn health_check_interval_upper_bound() {
        for (interval_ms, accepted) in [(3_600_000, true), (3_600_001, false)] {
            let clusters = vec![Cluster {
                health_check: Some(crate::config::HealthCheckConfig {
                    check_type: crate::config::HealthCheckType::Http,
                    expected_status: 200,
                    grpc_service: String::new(),
                    healthy_threshold: 2,
                    interval_ms,
                    passive_healthy_threshold: None,
                    passive_unhealthy_threshold: None,
                    path: "/health".to_owned(),
                    timeout_ms: 2000,
                    unhealthy_threshold: 3,
                }),
                ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
            }];
            let result = validate_clusters(&clusters, &InsecureOptions::default());
            assert_eq!(result.is_ok(), accepted, "interval_ms {interval_ms}: {result:?}");
        }
    }

    #[test]
    fn is_ssrf_sensitive_flags_cloud_metadata_addresses() {
        for addr in ["fd00:ec2::254", "100.100.100.200"] {
            assert!(
                super::is_ssrf_sensitive(&addr.parse().unwrap()),
                "{addr} is a cloud metadata endpoint and should be flagged"
            );
        }
        for addr in ["fd00::1", "100.64.0.1"] {
            assert!(
                !super::is_ssrf_sensitive(&addr.parse().unwrap()),
                "{addr} is an ordinary private backend and should not be flagged"
            );
        }
    }

    #[test]
    fn reject_bare_metadata_and_localhost_subtree_endpoints() {
        for endpoint in ["metadata:80", "api.localhost:80", "API.LOCALHOST.:80"] {
            let clusters = vec![Cluster::with_defaults("web", vec![endpoint.into()])];
            let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
            assert!(
                err.to_string().contains("sensitive address"),
                "{endpoint} should be rejected: {err}"
            );
        }
    }

    #[test]
    fn localhost_subtree_cannot_be_trusted_listed() {
        let mut cluster = Cluster::with_defaults("web", vec!["api.localhost:80".into()]);
        cluster.trusted_private_endpoints = vec!["api.localhost".to_owned()];
        let result = validate_clusters(&[cluster], &InsecureOptions::default());
        assert!(
            result.is_err(),
            "api.localhost must stay rejected when listed: {result:?}"
        );
    }

    #[test]
    fn listed_hosts_skip_the_health_check_name_check() {
        // (endpoint, listed entry, accepted)
        let cases = [
            ("x.ns.svc.cluster.local:8000", Some("x.ns.svc.cluster.local"), true),
            ("x.ns.svc.cluster.local.:8000", Some("x.ns.svc.cluster.local"), true),
            ("x.ns.svc.cluster.local:8000", None, false),
            ("x.ns.svc.cluster.local.:8000", None, false),
            ("metadata.google.internal.:80", None, false),
            ("localhost:8000", Some("localhost"), false),
        ];
        for (endpoint, entry, accepted) in cases {
            let mut cluster = Cluster {
                health_check: Some(crate::config::HealthCheckConfig {
                    check_type: crate::config::HealthCheckType::Tcp,
                    expected_status: 200,
                    grpc_service: String::new(),
                    healthy_threshold: 2,
                    interval_ms: 5000,
                    passive_healthy_threshold: None,
                    passive_unhealthy_threshold: None,
                    path: "/health".to_owned(),
                    timeout_ms: 2000,
                    unhealthy_threshold: 3,
                }),
                ..Cluster::with_defaults("web", vec![endpoint.into()])
            };
            cluster.trusted_private_endpoints = entry.map(str::to_owned).into_iter().collect();
            let result = validate_clusters(&[cluster], &InsecureOptions::default());
            assert_eq!(result.is_ok(), accepted, "{endpoint} listed as {entry:?}: {result:?}");
        }
    }

    #[test]
    fn ssrf_check_passes_for_rfc1918() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        validate_clusters(&clusters, &InsecureOptions::default()).expect("RFC 1918 addresses should not be flagged");
    }

    #[test]
    fn reject_zero_passive_unhealthy_threshold() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: Some(0),
                path: "/".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
        assert!(
            err.to_string().contains("passive_unhealthy_threshold must be >= 1"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_zero_passive_healthy_threshold() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: Some(0),
                passive_unhealthy_threshold: None,
                path: "/".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
        assert!(
            err.to_string().contains("passive_healthy_threshold must be >= 1"),
            "got: {err}"
        );
    }

    #[test]
    fn is_ssrf_sensitive_flags_ipv4_mapped_loopback() {
        let ip: std::net::IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let normalized = crate::connectivity::normalize_mapped_ipv4(ip);
        assert!(
            super::is_ssrf_sensitive(&normalized),
            "IPv4-mapped ::ffff:127.0.0.1 should be flagged after normalization"
        );
    }

    #[test]
    fn is_ssrf_sensitive_flags_ipv4_mapped_metadata() {
        let ip: std::net::IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        let normalized = crate::connectivity::normalize_mapped_ipv4(ip);
        assert!(
            super::is_ssrf_sensitive(&normalized),
            "IPv4-mapped ::ffff:169.254.169.254 should be flagged after normalization"
        );
    }

    #[test]
    fn reject_ssrf_ipv4_mapped_loopback_endpoint() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["::ffff:127.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &data_plane_allowed()).unwrap_err();
        assert!(
            err.to_string().contains("health check endpoint"),
            "IPv4-mapped loopback should be rejected: {err}"
        );
    }

    #[test]
    fn reject_ssrf_bracketed_ipv6_loopback() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["[::1]:80".into()])
        }];
        let err = validate_clusters(&clusters, &data_plane_allowed()).unwrap_err();
        assert!(
            err.to_string().contains("health check endpoint"),
            "bracketed IPv6 loopback should be rejected: {err}"
        );
    }

    #[test]
    fn extract_host_plain_ipv4() {
        assert_eq!(super::extract_host("127.0.0.1:80"), "127.0.0.1");
    }

    #[test]
    fn extract_host_bracketed_ipv6() {
        assert_eq!(super::extract_host("[::1]:80"), "::1");
    }

    #[test]
    fn extract_host_bare_hostname() {
        assert_eq!(super::extract_host("example.com"), "example.com");
    }

    #[test]
    fn accept_expected_status_at_lower_bound() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      expected_status: 100
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn reject_expected_status_below_lower_bound() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      expected_status: 99
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("expected_status must be 100..=599"),
            "got: {err}"
        );
    }

    #[test]
    fn accept_expected_status_at_upper_bound() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      expected_status: 599
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn reject_expected_status_above_upper_bound() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      expected_status: 600
"#;
        let err = Config::from_yaml(yaml).unwrap_err();
        assert!(
            err.to_string().contains("expected_status must be 100..=599"),
            "got: {err}"
        );
    }

    #[test]
    fn reject_health_check_path_with_query() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health?foo=bar".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
        assert!(
            err.to_string().contains("'?' or '#'"),
            "query string in path should be rejected: {err}"
        );
    }

    #[test]
    fn reject_health_check_path_with_fragment() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health#frag".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
        assert!(
            err.to_string().contains("'?' or '#'"),
            "fragment in path should be rejected: {err}"
        );
    }

    #[test]
    fn reject_health_check_path_with_encoded_null() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health%00z".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
        assert!(
            err.to_string().contains("percent-encoded control"),
            "encoded null byte should be rejected: {err}"
        );
    }

    #[test]
    fn reject_health_check_path_with_encoded_crlf() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health%0D%0AEvil: header".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["10.0.0.1:80".into()])
        }];
        let err = validate_clusters(&clusters, &InsecureOptions::default()).unwrap_err();
        assert!(
            err.to_string().contains("percent-encoded control"),
            "encoded CRLF should be rejected: {err}"
        );
    }

    #[test]
    fn is_ssrf_sensitive_flags_ipv6_link_local() {
        assert!(
            super::is_ssrf_sensitive(&"fe80::1".parse().unwrap()),
            "fe80::1 (link-local) should be flagged"
        );
        assert!(
            super::is_ssrf_sensitive(&"fe80::abcd:1234".parse().unwrap()),
            "fe80::abcd:1234 (link-local) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_allows_global_ipv6() {
        assert!(
            !super::is_ssrf_sensitive(&"2001:db8::1".parse().unwrap()),
            "global IPv6 should NOT be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_localhost() {
        assert!(
            super::is_ssrf_sensitive_hostname("localhost"),
            "localhost should be flagged"
        );
        assert!(
            super::is_ssrf_sensitive_hostname("LOCALHOST"),
            "LOCALHOST should be flagged (case-insensitive)"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_internal() {
        assert!(
            super::is_ssrf_sensitive_hostname("metadata.google.internal"),
            "metadata.google.internal should be flagged"
        );
        assert!(
            super::is_ssrf_sensitive_hostname("foo.internal"),
            "foo.internal should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_local() {
        assert!(
            super::is_ssrf_sensitive_hostname("myhost.local"),
            "myhost.local should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_metadata_prefix() {
        assert!(
            super::is_ssrf_sensitive_hostname("metadata.example.com"),
            "metadata.* should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_root_dot_forms() {
        for host in [
            "x.svc.cluster.local.",
            "metadata.google.internal.",
            "LOCALHOST.",
            "127.1.",
        ] {
            assert!(super::is_ssrf_sensitive_hostname(host), "{host} should be flagged");
        }
    }

    #[test]
    fn is_ssrf_sensitive_hostname_allows_normal() {
        assert!(
            !super::is_ssrf_sensitive_hostname("example.com"),
            "example.com should NOT be flagged"
        );
        assert!(
            !super::is_ssrf_sensitive_hostname("api.internal.example.com"),
            "internal as a subdomain should NOT be flagged"
        );
    }

    #[test]
    fn reject_ssrf_health_check_localhost_hostname() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["localhost:80".into()])
        }];
        let err = validate_clusters(&clusters, &data_plane_allowed()).unwrap_err();
        assert!(
            err.to_string().contains("health check endpoint"),
            "hostname 'localhost' should be rejected: {err}"
        );
    }

    #[test]
    fn reject_ssrf_health_check_ipv6_link_local() {
        let clusters = vec![Cluster {
            health_check: Some(crate::config::HealthCheckConfig {
                check_type: crate::config::HealthCheckType::Http,
                expected_status: 200,
                grpc_service: String::new(),
                healthy_threshold: 2,
                interval_ms: 5000,
                passive_healthy_threshold: None,
                passive_unhealthy_threshold: None,
                path: "/health".to_owned(),
                timeout_ms: 2000,
                unhealthy_threshold: 3,
            }),
            ..Cluster::with_defaults("web", vec!["[fe80::1]:80".into()])
        }];
        let err = validate_clusters(&clusters, &data_plane_allowed()).unwrap_err();
        assert!(
            err.to_string().contains("health check endpoint"),
            "IPv6 link-local should be rejected: {err}"
        );
    }

    #[test]
    fn accept_valid_passive_thresholds() {
        let yaml = r#"
listeners:
  - name: web
    address: "0.0.0.0:80"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: static_response
        status: 200
clusters:
  - name: "backend"
    endpoints: ["10.0.0.1:80"]
    health_check:
      type: http
      passive_unhealthy_threshold: 5
      passive_healthy_threshold: 3
"#;
        Config::from_yaml(yaml).unwrap();
    }

    #[test]
    fn try_parse_alternate_ip_decimal() {
        let ip = super::try_parse_alternate_ip("2130706433").unwrap();
        assert_eq!(
            ip,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "decimal 2130706433 should parse as 127.0.0.1"
        );
    }

    #[test]
    fn try_parse_alternate_ip_hex() {
        let ip = super::try_parse_alternate_ip("0x7f000001").unwrap();
        assert_eq!(
            ip,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "hex 0x7f000001 should parse as 127.0.0.1"
        );
    }

    #[test]
    fn try_parse_alternate_ip_hex_uppercase() {
        let ip = super::try_parse_alternate_ip("0X7F000001").unwrap();
        assert_eq!(
            ip,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "hex 0X7F000001 should parse as 127.0.0.1"
        );
    }

    #[test]
    fn try_parse_alternate_ip_octal_dotted() {
        let ip = super::try_parse_alternate_ip("0177.0.0.01").unwrap();
        assert_eq!(
            ip,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "octal 0177.0.0.01 should parse as 127.0.0.1"
        );
    }

    #[test]
    fn try_parse_alternate_ip_hex_dotted() {
        let ip = super::try_parse_alternate_ip("0x7f.0.0.0x01").unwrap();
        assert_eq!(
            ip,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "hex dotted 0x7f.0.0.0x01 should parse as 127.0.0.1"
        );
    }

    #[test]
    fn try_parse_alternate_ip_none_for_hostname() {
        assert!(
            super::try_parse_alternate_ip("example.com").is_none(),
            "hostnames should return None"
        );
    }

    #[test]
    fn try_parse_alternate_ip_none_for_empty() {
        assert!(
            super::try_parse_alternate_ip("").is_none(),
            "empty string should return None"
        );
    }

    #[test]
    fn try_parse_alternate_ip_two_part_loopback() {
        let ip = super::try_parse_alternate_ip("127.1").unwrap();
        assert_eq!(
            ip,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "2-part 127.1 should parse as 127.0.0.1"
        );
    }

    #[test]
    fn try_parse_alternate_ip_three_part_loopback() {
        let ip = super::try_parse_alternate_ip("127.0.1").unwrap();
        assert_eq!(
            ip,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            "3-part 127.0.1 should parse as 127.0.0.1"
        );
    }

    #[test]
    fn try_parse_alternate_ip_two_part_link_local() {
        let ip = super::try_parse_alternate_ip("169.16646144").unwrap();
        assert_eq!(
            ip,
            "169.254.0.0".parse::<std::net::IpAddr>().unwrap(),
            "2-part 169.16646144 should parse as 169.254.0.0"
        );
    }

    #[test]
    fn try_parse_alternate_ip_two_part_overflow_rejected() {
        assert!(
            super::try_parse_alternate_ip("127.16777216").is_none(),
            "2-part with value > 0x00FFFFFF should be rejected"
        );
    }

    #[test]
    fn try_parse_alternate_ip_three_part_overflow_rejected() {
        assert!(
            super::try_parse_alternate_ip("127.0.65536").is_none(),
            "3-part with value > 0xFFFF should be rejected"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_two_part_loopback() {
        assert!(
            super::is_ssrf_sensitive_hostname("127.1"),
            "2-part 127.1 (127.0.0.1) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_three_part_loopback() {
        assert!(
            super::is_ssrf_sensitive_hostname("127.0.1"),
            "3-part 127.0.1 (127.0.0.1) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_decimal_loopback() {
        assert!(
            super::is_ssrf_sensitive_hostname("2130706433"),
            "decimal 2130706433 (127.0.0.1) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_hex_loopback() {
        assert!(
            super::is_ssrf_sensitive_hostname("0x7f000001"),
            "hex 0x7f000001 (127.0.0.1) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_octal_dotted_loopback() {
        assert!(
            super::is_ssrf_sensitive_hostname("0177.0.0.01"),
            "octal 0177.0.0.01 (127.0.0.1) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_hex_dotted_loopback() {
        assert!(
            super::is_ssrf_sensitive_hostname("0x7f.0.0.0x01"),
            "hex dotted 0x7f.0.0.0x01 (127.0.0.1) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_flags_decimal_link_local() {
        assert!(
            super::is_ssrf_sensitive_hostname("2852039166"),
            "decimal 2852039166 (169.254.169.254) should be flagged"
        );
    }

    #[test]
    fn is_ssrf_sensitive_hostname_allows_decimal_public() {
        assert!(
            !super::is_ssrf_sensitive_hostname("134744072"),
            "decimal 134744072 (8.8.8.8) should NOT be flagged"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Options that pass the data-plane endpoint check, so only the
    /// health check SSRF gate can reject.
    fn data_plane_allowed() -> InsecureOptions {
        InsecureOptions {
            allow_private_endpoints: true,
            ..InsecureOptions::default()
        }
    }
}
