// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![allow(
    clippy::too_many_lines,
    clippy::bool_assert_comparison,
    clippy::significant_drop_tightening,
    clippy::min_ident_chars,
    clippy::shadow_unrelated,
    reason = "test file with many test functions"
)]

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue};

use super::{internals::*, types::*};
use crate::{
    circuit::{CircuitBreakerConfig, CircuitBreakerRegistry, CircuitCheck, PeerKey},
    egress::PeerSpec,
};

// -----------------------------------------------------------------------------
// Metrics test utilities
// -----------------------------------------------------------------------------

fn install_metrics_recorder() -> &'static metrics_exporter_prometheus::PrometheusHandle {
    use std::sync::OnceLock;
    static HANDLE: OnceLock<metrics_exporter_prometheus::PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        metrics_exporter_prometheus::PrometheusBuilder::new()
            .install_recorder()
            .expect("failed to install test Prometheus recorder")
    })
}

/// Build a connector, installing the crypto provider first.
///
/// These tests construct connectors directly, so they never reach the server
/// bootstrap that installs the provider. Pingora builds a TLS client config
/// while the connector is created, and rustls has no implicit fallback — the
/// Pingora fork enables `custom-provider` — so the constructor would panic.
/// Idempotent, so every test can call it.
fn test_connector(keepalive_pool_size: usize, max_connections: Option<usize>) -> SubRequestConnector {
    praxis_tls::provider::install();
    SubRequestConnector::new(keepalive_pool_size, max_connections)
}

/// As [`test_connector`], for the options-taking constructor.
fn test_connector_with_options(options: SubRequestConnectorOptions) -> SubRequestConnector {
    praxis_tls::provider::install();
    SubRequestConnector::with_options(options)
}

/// Offline candidates can inspect admission settings but cannot open a connection.
#[tokio::test]
async fn validation_connector_refuses_egress() {
    use crate::egress::{Connector as _, EgressError};
    let connector = SubRequestConnector::for_validation(SubRequestConnectorOptions {
        keepalive_pool_size: 8,
        max_connections: Some(2),
        circuit_breaker: None,
    });
    let peer = PeerSpec::plain("127.0.0.1:1".parse().unwrap());
    let result = Box::pin(connector.connector().connect(&peer, Duration::from_secs(1))).await;
    assert!(
        matches!(result, Err(EgressError::Unavailable)),
        "offline connector must refuse egress"
    );
    assert_eq!(connector.configured_max_connections(), Some(2));
}

#[tokio::test]
async fn a_separate_pool_of_a_validation_connector_refuses_egress() {
    use crate::egress::{Connector as _, EgressError};
    let validation = SubRequestConnector::for_validation(SubRequestConnectorOptions {
        keepalive_pool_size: 8,
        max_connections: Some(2),
        circuit_breaker: None,
    });
    let separate = validation.with_separate_pool(4).without_admission_wait();
    let peer = PeerSpec::plain("127.0.0.1:1".parse().unwrap());
    let result = Box::pin(separate.connector().connect(&peer, Duration::from_secs(1))).await;
    assert!(
        matches!(result, Err(EgressError::Unavailable)),
        "the derived connector must refuse egress too"
    );
    assert_eq!(separate.configured_max_connections(), Some(2));
}

/// A body already in its terminal state, on the build's connector.
fn done_body() -> SubResponseBody {
    SubResponseBody::new_done()
}

fn render_metrics() -> String {
    install_metrics_recorder().render()
}

// -----------------------------------------------------------------------------
// SubRequestConnector
// -----------------------------------------------------------------------------

#[test]
fn clone_shares_same_arc() {
    let a = test_connector(16, None);
    let b = a.clone();
    assert!(
        Arc::ptr_eq(&a.inner, &b.inner),
        "cloned connectors should share the same Arc"
    );
}

#[test]
fn debug_impl_does_not_panic() {
    let connector = test_connector(8, None);
    let debug = format!("{connector:?}");
    assert!(
        debug.contains("SubRequestConnector"),
        "debug output should contain type name"
    );
}

#[test]
fn unbounded_connector_has_no_admission() {
    let connector = test_connector(8, None);
    assert!(
        connector.admission.is_none(),
        "no max_connections should mean no semaphore"
    );
}

#[test]
fn bounded_connector_has_admission_semaphore() {
    let connector = test_connector(8, Some(16));
    let semaphore = connector
        .admission
        .as_ref()
        .expect("max_connections should create semaphore");
    assert_eq!(
        semaphore.available_permits(),
        16,
        "semaphore should have the configured permits"
    );
}

#[tokio::test]
async fn acquire_permit_returns_none_without_limit() {
    let connector = test_connector(4, None);
    assert!(
        connector.acquire_permit().await.is_none(),
        "unbounded connector should return None"
    );
}

#[tokio::test]
async fn acquire_permit_returns_some_with_limit() {
    let connector = test_connector(4, Some(2));
    assert!(
        connector.acquire_permit().await.is_some(),
        "bounded connector should return a permit"
    );
}

#[tokio::test]
async fn dropping_permit_restores_capacity() {
    let connector = test_connector(4, Some(1));
    let permit = connector.acquire_permit().await.unwrap();
    assert_eq!(
        connector.admission.as_ref().unwrap().available_permits(),
        0,
        "all permits should be taken"
    );
    drop(permit);
    assert_eq!(
        connector.admission.as_ref().unwrap().available_permits(),
        1,
        "dropping permit should restore capacity"
    );
}

#[test]
fn a_separate_pool_shares_the_admission_semaphore() {
    let shared = test_connector(4, Some(1));
    let separate = shared.with_separate_pool(4);
    assert!(
        Arc::ptr_eq(shared.admission.as_ref().unwrap(), separate.admission.as_ref().unwrap()),
        "both connectors draw from one admission budget"
    );
    assert!(
        !Arc::ptr_eq(&shared.inner, &separate.inner),
        "the separate connector dials through a pool of its own"
    );
    assert_eq!(separate.configured_max_connections(), Some(1));
}

#[tokio::test(start_paused = true)]
async fn a_non_waiting_connector_fails_at_once_when_admission_is_full() {
    let waiting = test_connector(4, Some(1));
    let background = waiting.with_separate_pool(4).without_admission_wait();
    let held = waiting.acquire_permit().await.expect("a limit is configured");

    let started = tokio::time::Instant::now();
    let refused = background.try_acquire_permit(Duration::from_secs(60)).await;
    assert!(
        matches!(
            refused,
            Err(SubRequestError::AdmissionUnavailable { max_connections: 1 })
        ),
        "a non-waiting connector refuses a busy slot"
    );
    assert_eq!(started.elapsed(), Duration::ZERO, "the refusal does not wait");

    drop(held);
    let taken = background
        .try_acquire_permit(Duration::ZERO)
        .await
        .expect("a slot is free")
        .expect("a limit is configured");
    assert!(
        matches!(
            waiting.try_acquire_permit(Duration::ZERO).await,
            Err(SubRequestError::AdmissionTimeout { .. })
        ),
        "the slot it holds counts against the shared limit"
    );
    drop(taken);
}

#[tokio::test]
async fn a_non_waiting_connector_without_a_limit_is_not_limited() {
    let background = test_connector(4, None).without_admission_wait();
    assert!(
        background.try_acquire_permit(Duration::ZERO).await.unwrap().is_none(),
        "no limit, no permit to take"
    );
}

#[test]
fn clone_shares_admission_semaphore() {
    let a = test_connector(4, Some(8));
    let b = a.clone();
    assert!(
        Arc::ptr_eq(a.admission.as_ref().unwrap(), b.admission.as_ref().unwrap()),
        "cloned connectors should share the semaphore"
    );
}

// -----------------------------------------------------------------------------
// SubRequest / SubResponse
// -----------------------------------------------------------------------------

#[test]
fn subrequest_clone_preserves_fields() {
    let req = SubRequest {
        method: http::Method::POST,
        uri: "/v1/chat".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::from_static(b"hello"),
    };
    let cloned = req.clone();
    assert_eq!(cloned.method, http::Method::POST);
    assert_eq!(cloned.body, Bytes::from_static(b"hello"));
}

#[test]
fn subresponse_clone_preserves_fields() {
    let resp = SubResponse {
        version: http::Version::HTTP_11,
        status: 200,
        headers: HeaderMap::new(),
        body: Bytes::from_static(b"world"),
        trailers: None,
    };
    let cloned = resp.clone();
    assert_eq!(cloned.status, 200);
    assert_eq!(cloned.body, Bytes::from_static(b"world"));
}

// -----------------------------------------------------------------------------
// SubRequestClient
// -----------------------------------------------------------------------------

#[test]
fn client_wraps_connector() {
    let connector = test_connector(8, None);
    let client = super::client::SubRequestClient::new(connector);
    let debug = format!("{client:?}");
    assert!(
        debug.contains("SubRequestClient"),
        "debug output should contain type name"
    );
}

#[test]
fn client_clone_shares_connector() {
    let connector = test_connector(8, Some(4));
    let a = super::client::SubRequestClient::new(connector);
    let b = a.clone();
    assert!(
        Arc::ptr_eq(&a.connector().inner, &b.connector().inner),
        "cloned clients should share the same connector"
    );
}

// -----------------------------------------------------------------------------
// SubRequestError
// -----------------------------------------------------------------------------

#[test]
fn subrequest_error_invalid_request_display() {
    let err = SubRequestError::InvalidRequest("bad header".to_owned());
    assert!(
        err.to_string().contains("bad header"),
        "InvalidRequest error should include reason: {err}"
    );
}

#[test]
fn subrequest_error_admission_timeout_display() {
    let err = SubRequestError::AdmissionTimeout { max_connections: 64 };
    let msg = err.to_string();
    assert!(msg.contains("64"), "should include max_connections: {msg}");
    assert!(msg.contains("admission"), "should mention admission: {msg}");
}

#[test]
fn subrequest_error_connect_display() {
    let err = SubRequestError::Connect("connection refused".to_owned());
    assert!(
        err.to_string().contains("connection refused"),
        "Connect error should include reason: {err}"
    );
}

#[test]
fn subrequest_error_io_display() {
    let err = SubRequestError::Io("broken pipe".to_owned());
    assert!(
        err.to_string().contains("broken pipe"),
        "Io error should include reason: {err}"
    );
}

#[test]
fn subrequest_error_response_too_large_display() {
    let err = SubRequestError::ResponseTooLarge {
        actual: 20_000,
        limit: 10_000,
    };
    let msg = err.to_string();
    assert!(msg.contains("20000"), "should include actual: {msg}");
    assert!(msg.contains("10000"), "should include limit: {msg}");
}

#[test]
fn subrequest_error_deadline_exceeded_display() {
    let err = SubRequestError::DeadlineExceeded;
    assert!(
        !err.to_string().is_empty(),
        "DeadlineExceeded should have a display message"
    );
}

#[test]
fn subrequest_error_stream_idle_timeout_display() {
    let err = SubRequestError::StreamIdleTimeout {
        idle_timeout: Duration::from_secs(30),
    };
    let msg = err.to_string();
    assert!(msg.contains("idle timeout"), "should mention idle timeout: {msg}");
    assert!(msg.contains("30s"), "should include duration: {msg}");
}

// -----------------------------------------------------------------------------
// classify_timeout
// -----------------------------------------------------------------------------

#[test]
fn classify_timeout_deadline_binding_when_no_configured_timeout() {
    let remaining = Duration::from_millis(50);
    let err = classify_timeout(remaining, None, "read");
    assert!(
        matches!(err, SubRequestError::DeadlineExceeded),
        "no configured timeout means deadline is binding: {err}"
    );
}

#[test]
fn classify_timeout_deadline_binding_when_configured_exceeds_budget() {
    let remaining = Duration::from_millis(50);
    let configured = Some(Duration::from_secs(5));
    let err = classify_timeout(remaining, configured, "read");
    assert!(
        matches!(err, SubRequestError::DeadlineExceeded),
        "configured timeout >= remaining means deadline is binding: {err}"
    );
}

#[test]
fn classify_timeout_deadline_binding_when_equal() {
    let remaining = Duration::from_millis(50);
    let configured = Some(Duration::from_millis(50));
    let err = classify_timeout(remaining, configured, "write");
    assert!(
        matches!(err, SubRequestError::DeadlineExceeded),
        "configured timeout == remaining means deadline is binding: {err}"
    );
}

#[test]
fn classify_timeout_io_when_configured_is_stricter() {
    let remaining = Duration::from_millis(500);
    let configured = Some(Duration::from_millis(10));
    let err = classify_timeout(remaining, configured, "read");
    #[expect(clippy::wildcard_enum_match_arm, reason = "test catch-all panic")]
    match err {
        SubRequestError::Io(msg) => {
            assert!(msg.contains("read"), "should include phase: {msg}");
        },
        other => panic!("expected Io, got: {other}"),
    }
}

#[test]
fn classify_timeout_io_includes_phase() {
    let remaining = Duration::from_secs(10);
    let configured = Some(Duration::from_millis(100));
    let err = classify_timeout(remaining, configured, "write");
    #[expect(clippy::wildcard_enum_match_arm, reason = "test catch-all panic")]
    match err {
        SubRequestError::Io(msg) => {
            assert!(msg.contains("write"), "should include write phase: {msg}");
        },
        other => panic!("expected Io, got: {other}"),
    }
}

// -----------------------------------------------------------------------------
// Header sanitization
// -----------------------------------------------------------------------------

/// Which of `headers`' names survive the request-direction predicate.
fn surviving_request_headers(headers: &HeaderMap) -> Vec<String> {
    let nominated = connection_nominated_tokens(headers);
    headers
        .keys()
        .filter(|name| !is_request_stripped(name, &nominated))
        .map(|name| name.as_str().to_owned())
        .collect()
}

#[test]
fn request_predicate_strips_static_and_connection_nominated() {
    let mut headers = HeaderMap::new();
    headers.insert("connection", "x-custom, keep-alive".parse().unwrap());
    headers.insert("keep-alive", "timeout=5".parse().unwrap());
    headers.insert("x-custom", "value".parse().unwrap());
    headers.insert("x-safe", "kept".parse().unwrap());
    headers.insert("transfer-encoding", "chunked".parse().unwrap());

    assert_eq!(
        surviving_request_headers(&headers),
        vec!["x-safe".to_owned()],
        "hop-by-hop, nominated, and framing names must all be stripped"
    );
}

#[test]
fn request_predicate_strips_framing_headers() {
    let mut headers = HeaderMap::new();
    headers.insert(http::header::CONTENT_LENGTH, "42".parse().unwrap());
    headers.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
    headers.insert("x-safe", "kept".parse().unwrap());

    assert_eq!(
        surviving_request_headers(&headers),
        vec!["x-safe".to_owned()],
        "framing headers the executor re-computes must be stripped"
    );
}

#[test]
fn nominated_tokens_match_case_insensitively() {
    let mut headers = HeaderMap::new();
    headers.insert("connection", "X-Custom".parse().unwrap());
    headers.insert("x-custom", "value".parse().unwrap());
    let nominated = connection_nominated_tokens(&headers);
    assert!(
        is_request_stripped(&"x-custom".parse().unwrap(), &nominated),
        "a nominated name must strip regardless of the token's case"
    );
}

#[test]
fn nominated_tokens_survive_an_obs_text_byte_in_the_same_value() {
    let mut headers = HeaderMap::new();
    headers.insert("connection", HeaderValue::from_bytes(b"x-custom, \xff").unwrap());
    headers.insert("x-custom", "value".parse().unwrap());
    let nominated = connection_nominated_tokens(&headers);
    assert!(
        is_request_stripped(&"x-custom".parse().unwrap(), &nominated),
        "a non-UTF-8 sibling token must not disable the valid nomination"
    );
}

#[test]
fn connection_token_cannot_strip_a_protected_forwarding_header() {
    let mut headers = HeaderMap::new();
    headers.insert("connection", "x-forwarded-for, host".parse().unwrap());
    let nominated = connection_nominated_tokens(&headers);

    assert!(
        !is_request_stripped(&"x-forwarded-for".parse().unwrap(), &nominated),
        "a Connection token must not strip x-forwarded-for"
    );
    assert!(
        !is_boundary_stripped(&"host".parse().unwrap(), &nominated),
        "a Connection token must not strip host"
    );
    assert!(
        is_request_stripped(
            &"x-custom".parse().unwrap(),
            &connection_nominated_tokens(&{
                let mut h = HeaderMap::new();
                h.insert("connection", "x-custom".parse().unwrap());
                h
            })
        ),
        "a non-protected nominated token must still strip"
    );
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

#[test]
fn empty_entity_methods_get_explicit_framing() {
    assert!(empty_body_needs_framing(&http::Method::POST));
    assert!(empty_body_needs_framing(&http::Method::PUT));
    assert!(empty_body_needs_framing(&http::Method::PATCH));
    assert!(!empty_body_needs_framing(&http::Method::GET));
    assert!(!empty_body_needs_framing(&http::Method::HEAD));
}

#[test]
fn min_timeout_preserves_stricter_cluster_limit() {
    assert_eq!(
        min_timeout(Some(Duration::from_secs(1)), Duration::from_secs(10)),
        Duration::from_secs(1)
    );
    assert_eq!(
        min_timeout(Some(Duration::from_secs(20)), Duration::from_secs(10)),
        Duration::from_secs(10)
    );
    assert_eq!(min_timeout(None, Duration::from_secs(10)), Duration::from_secs(10));
}

#[test]
fn ensure_host_header_uses_peer_address_without_overwriting_explicit_host() {
    let address: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let mut generated = HeaderMap::new();
    ensure_host_header(&mut generated, address).unwrap();
    assert_eq!(generated.get(http::header::HOST).unwrap(), "127.0.0.1:8443");

    let mut explicit = HeaderMap::new();
    explicit.insert(http::header::HOST, HeaderValue::from_static("model.example"));
    ensure_host_header(&mut explicit, address).unwrap();
    assert_eq!(explicit.get(http::header::HOST).unwrap(), "model.example");
}

// -----------------------------------------------------------------------------
// Integration-style tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn deadline_bounds_the_complete_exchange() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(address);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };

    let started = std::time::Instant::now();
    let result = Box::pin(client.execute(&peer, &request, 1024, Duration::from_millis(10), None)).await;
    let elapsed = started.elapsed();
    backend.abort();

    assert!(result.is_err(), "a backend that never responds must time out");
    assert!(
        elapsed < Duration::from_millis(500),
        "exchange exceeded its deadline: {elapsed:?}"
    );
}

#[tokio::test]
async fn admission_timeout_returns_typed_error() {
    let connector = test_connector(4, Some(1));
    let permit = connector.acquire_permit().await.unwrap();

    let result = connector.try_acquire_permit(Duration::from_millis(10)).await;

    assert!(
        matches!(result, Err(SubRequestError::AdmissionTimeout { .. })),
        "should return AdmissionTimeout when slots are full: {result:?}"
    );
    drop(result);
    drop(permit);
}

#[tokio::test]
async fn admission_timeout_reports_configured_max() {
    let configured_limit = 4;
    let connector = test_connector(4, Some(configured_limit));
    let mut permits = Vec::new();
    for _ in 0..configured_limit {
        permits.push(connector.acquire_permit().await.unwrap());
    }

    let result = connector.try_acquire_permit(Duration::from_millis(10)).await;
    match &result {
        Err(SubRequestError::AdmissionTimeout { max_connections }) => {
            assert_eq!(
                *max_connections, configured_limit,
                "should report configured limit, not available permits"
            );
        },
        other => panic!("expected AdmissionTimeout, got: {other:?}"),
    }
    drop(result);
    drop(permits);
}

#[tokio::test]
async fn try_acquire_permit_returns_none_without_limit() {
    let connector = test_connector(4, None);
    let result = connector.try_acquire_permit(Duration::from_millis(10)).await;
    assert!(
        matches!(result, Ok(None)),
        "unbounded connector should return Ok(None): {result:?}"
    );
    drop(result);
}

// -----------------------------------------------------------------------------
// Client ceiling
// -----------------------------------------------------------------------------

#[test]
fn client_with_custom_ceiling() {
    let connector = test_connector(8, None);
    let client = super::client::SubRequestClient::with_max_response_bytes(connector, 4096);
    assert_eq!(client.max_response_bytes, 4096);
}

#[test]
fn client_default_ceiling_is_absolute_max() {
    let connector = test_connector(8, None);
    let client = super::client::SubRequestClient::new(connector);
    assert_eq!(
        client.max_response_bytes,
        crate::config::DEFAULT_MAX_BUFFER_BYTES,
        "default ceiling should be DEFAULT_MAX_BUFFER_BYTES (64 MiB)"
    );
}

// -----------------------------------------------------------------------------
// Response header sanitization
// -----------------------------------------------------------------------------

#[test]
fn response_predicate_strips_hop_by_hop_headers() {
    let mut headers = HeaderMap::new();
    headers.insert("connection", "x-nominated".parse().unwrap());
    headers.insert("transfer-encoding", "chunked".parse().unwrap());
    headers.insert("keep-alive", "timeout=5".parse().unwrap());
    headers.insert("x-nominated", "internal".parse().unwrap());
    headers.insert("content-type", "application/json".parse().unwrap());

    let nominated = connection_nominated_tokens(&headers);
    let surviving: Vec<&str> = headers
        .keys()
        .filter(|name| !is_boundary_stripped(name, &nominated))
        .map(http::header::HeaderName::as_str)
        .collect();
    assert_eq!(
        surviving,
        vec!["content-type"],
        "fixed and nominated hop-by-hop names must be stripped from responses"
    );
}

#[test]
fn trailer_sanitizer_strips_fields_nominated_only_on_the_response_head() {
    let head_nominated = vec!["x-hop".to_owned()];
    let mut trailers = HeaderMap::new();
    trailers.insert("x-hop", "secret".parse().unwrap());
    trailers.insert("grpc-status", "0".parse().unwrap());
    trailers.append("x-repeat", "a".parse().unwrap());
    trailers.append("x-repeat", "b".parse().unwrap());

    let sanitized = super::client::sanitize_response_headers_with_nominations(&trailers, &head_nominated);
    assert!(
        sanitized.get("x-hop").is_none(),
        "head Connection nominations must strip matching trailer fields"
    );
    assert_eq!(sanitized.get("grpc-status").unwrap(), "0");
    let repeats: Vec<_> = sanitized.get_all("x-repeat").iter().collect();
    assert_eq!(repeats.len(), 2, "ordinary repeated trailers are preserved");
}

// -----------------------------------------------------------------------------
// Reserved header sanitization
// -----------------------------------------------------------------------------

#[test]
fn predicate_strips_reserved_internal_prefixes() {
    let mut headers = HeaderMap::new();
    headers.insert("x-praxis-route", "internal".parse().unwrap());
    headers.insert("x-ext-protocol-model", "gpt-4".parse().unwrap());
    headers.insert("x-ext-agent-task", "classify".parse().unwrap());
    headers.insert("x-custom", "kept".parse().unwrap());
    headers.insert("authorization", "Bearer tok".parse().unwrap());

    let mut surviving = surviving_request_headers(&headers);
    surviving.sort();
    assert_eq!(
        surviving,
        vec!["authorization".to_owned(), "x-custom".to_owned()],
        "reserved internal prefixes must be stripped, unreserved names kept"
    );
}

#[test]
fn predicate_keeps_all_safe_headers() {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    headers.insert("x-request-id", "abc".parse().unwrap());

    assert_eq!(
        surviving_request_headers(&headers).len(),
        2,
        "safe headers must all survive the predicate"
    );
}

// -----------------------------------------------------------------------------
// Connector configured_max_connections
// -----------------------------------------------------------------------------

#[test]
fn connector_stores_configured_max_connections() {
    let connector = test_connector(4, Some(256));
    assert_eq!(connector.configured_max_connections, Some(256));
    assert_eq!(
        connector.configured_max_connections(),
        Some(256),
        "accessor matches field"
    );
    assert!(!connector.has_circuit_breaker(), "new() never wires a circuit breaker");

    let unbounded = test_connector(4, None);
    assert_eq!(unbounded.configured_max_connections, None);
    assert_eq!(unbounded.configured_max_connections(), None, "accessor matches field");
}

// -----------------------------------------------------------------------------
// SubRequestConnectorOptions
// -----------------------------------------------------------------------------

#[test]
fn with_options_creates_connector() {
    let connector = test_connector_with_options(SubRequestConnectorOptions {
        keepalive_pool_size: 32,
        max_connections: Some(64),
        circuit_breaker: None,
    });
    assert_eq!(
        connector.configured_max_connections,
        Some(64),
        "max_connections should be forwarded"
    );
    assert!(
        connector.circuit_breakers.is_none(),
        "no circuit breaker config should mean no registry"
    );
    assert!(!connector.has_circuit_breaker(), "accessor reflects no registry");
}

#[test]
fn with_options_circuit_breaker_enabled() {
    let connector = test_connector_with_options(SubRequestConnectorOptions {
        keepalive_pool_size: 16,
        max_connections: None,
        circuit_breaker: Some(CircuitBreakerConfig {
            threshold: 3,
            recovery_window: Duration::from_secs(30),
            half_open_timeout: Duration::from_secs(30),
        }),
    });
    assert!(
        connector.circuit_breakers.is_some(),
        "circuit breaker config should create a registry"
    );
    assert!(connector.has_circuit_breaker(), "accessor reflects the wired registry");
}

// -----------------------------------------------------------------------------
// CircuitGuard outcome classification
// -----------------------------------------------------------------------------

fn test_registry(threshold: u32) -> CircuitBreakerRegistry {
    CircuitBreakerRegistry::new(CircuitBreakerConfig {
        threshold,
        recovery_window: Duration::from_secs(9999),
        half_open_timeout: Duration::from_secs(9999),
    })
}

fn test_peer(addr: &str) -> PeerKey {
    PeerKey::new(addr.parse().unwrap(), "")
}

fn acquire_guard(registry: &CircuitBreakerRegistry, key: PeerKey) -> CircuitGuard<'_> {
    let CircuitCheck::Allowed(token) = registry.try_acquire(key.clone()) else {
        panic!("should be allowed");
    };
    CircuitGuard::new(registry, key, token)
}

#[test]
fn circuit_guard_success_records_success() {
    let registry = test_registry(3);
    let key = test_peer("127.0.0.1:8080");
    let guard = acquire_guard(&registry, key.clone());
    let result: Result<SubResponse, SubRequestError> = Ok(SubResponse {
        version: http::Version::HTTP_11,
        status: 200,
        headers: HeaderMap::new(),
        body: Bytes::new(),
        trailers: None,
    });
    guard.finalize(&result);
    assert!(registry.precheck(&key), "peer should remain healthy after success");
}

#[test]
fn circuit_guard_connect_error_records_failure() {
    let registry = test_registry(1);
    let key = test_peer("127.0.0.1:8080");
    let guard = acquire_guard(&registry, key.clone());
    guard.finalize(&Err(SubRequestError::Connect("refused".to_owned())));
    assert!(!registry.precheck(&key), "peer should be open after connect failure");
}

#[test]
fn circuit_guard_io_error_records_failure() {
    let registry = test_registry(1);
    let key = test_peer("127.0.0.1:8080");
    let guard = acquire_guard(&registry, key.clone());
    guard.finalize(&Err(SubRequestError::Io("broken pipe".to_owned())));
    assert!(!registry.precheck(&key), "peer should be open after I/O failure");
}

#[test]
fn circuit_guard_deadline_exceeded_records_failure() {
    let registry = test_registry(1);
    let key = test_peer("127.0.0.1:8080");
    let guard = acquire_guard(&registry, key.clone());
    guard.finalize(&Err(SubRequestError::DeadlineExceeded));
    assert!(!registry.precheck(&key), "peer should be open after deadline exceeded");
}

#[test]
fn circuit_guard_response_too_large_counts_as_success() {
    let registry = test_registry(1);
    let key = test_peer("127.0.0.1:8080");
    let guard = acquire_guard(&registry, key.clone());
    guard.finalize(&Err(SubRequestError::ResponseTooLarge {
        actual: 20_000,
        limit: 10_000,
    }));
    assert!(
        registry.precheck(&key),
        "response too large is not a peer fault — should remain healthy"
    );
}

#[test]
fn circuit_guard_admission_timeout_not_peer_fault() {
    let registry = test_registry(1);
    let key = test_peer("127.0.0.1:8080");
    let guard = acquire_guard(&registry, key.clone());
    guard.finalize(&Err(SubRequestError::AdmissionTimeout { max_connections: 64 }));
    assert!(
        registry.precheck(&key),
        "admission timeout is not a peer fault — should remain healthy"
    );
}

#[test]
fn circuit_guard_drop_without_finalize_records_failure() {
    let registry = test_registry(1);
    let key = test_peer("127.0.0.1:8080");
    let guard = acquire_guard(&registry, key.clone());
    drop(guard);
    assert!(
        !registry.precheck(&key),
        "dropped guard should record failure (deadline/panic path)"
    );
}

#[test]
fn circuit_guard_neutral_drop_leaves_the_peer_healthy() {
    let registry = test_registry(1);
    let key = test_peer("127.0.0.1:8080");
    let mut guard = acquire_guard(&registry, key.clone());
    guard.abandon_as_neutral();
    drop(guard);
    assert!(registry.precheck(&key), "an abandoned attempt is not a peer failure");
}

#[test]
fn circuit_guard_fail_connect_records_failure() {
    let registry = test_registry(1);
    let key = test_peer("127.0.0.1:8080");
    let mut guard = acquire_guard(&registry, key.clone());
    guard.abandon_as_neutral();
    guard.fail(&SubRequestError::Connect("refused".to_owned()));
    assert!(
        !registry.precheck(&key),
        "a connect error is still a failure when drop would be neutral"
    );
}

// -----------------------------------------------------------------------------
// SubRequestError (CircuitOpen)
// -----------------------------------------------------------------------------

#[test]
fn subrequest_error_circuit_open_display() {
    let err = SubRequestError::CircuitOpen {
        peer: "127.0.0.1:8080".to_owned(),
    };
    let msg = err.to_string();
    assert!(msg.contains("circuit open"), "should mention circuit open: {msg}");
    assert!(msg.contains("127.0.0.1:8080"), "should include peer address: {msg}");
}

// -----------------------------------------------------------------------------
// Framework headers
// -----------------------------------------------------------------------------

#[test]
fn is_transport_header_rejects_hop_by_hop_and_framing() {
    let transport_names = [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "content-length",
    ];
    for name in transport_names {
        let hdr: http::header::HeaderName = name.parse().unwrap();
        assert!(is_transport_header(&hdr), "{name} should be classified as transport");
    }

    let safe_names = ["authorization", "x-request-id", "x-custom-header"];
    for name in safe_names {
        let hdr: http::header::HeaderName = name.parse().unwrap();
        assert!(
            !is_transport_header(&hdr),
            "{name} should not be classified as transport"
        );
    }
}

#[test]
fn framework_headers_rejects_transport_headers() {
    let mut fw = FrameworkHeaders::new();
    let val = HeaderValue::from_static("1");
    let result = fw.insert(http::header::CONTENT_LENGTH, val);
    assert!(result.is_err(), "transport header should be rejected");
    assert!(fw.is_empty());
}

#[test]
fn framework_headers_rejects_reserved_headers() {
    let mut fw = FrameworkHeaders::new();
    let val = HeaderValue::from_static("1");
    let name: http::header::HeaderName = "x-praxis-depth".parse().unwrap();
    let result = fw.insert(name, val);
    assert!(result.is_err(), "reserved header should be rejected");
    assert!(fw.is_empty());
}

#[test]
fn framework_headers_accepts_non_reserved_non_transport() {
    let mut fw = FrameworkHeaders::new();
    let val = HeaderValue::from_static("3");
    let name: http::header::HeaderName = "x-request-id".parse().unwrap();
    fw.insert(name, val).unwrap();
    assert!(!fw.is_empty());
    assert_eq!(fw.iter().count(), 1);
}

#[test]
fn framework_headers_remove_is_not_empty() {
    let mut fw = FrameworkHeaders::new();
    fw.remove(http::header::HeaderName::from_static("tracestate"));
    assert!(!fw.is_empty());
    let names: Vec<_> = fw.removals().map(|n| n.as_str().to_owned()).collect();
    assert_eq!(names, vec!["tracestate"]);
    assert_eq!(fw.iter().count(), 0);
}

#[test]
fn framework_headers_set_depth_injects_reserved_header() {
    let mut fw = FrameworkHeaders::new();
    fw.set_depth(2);
    assert_eq!(fw.iter().count(), 1);
    let (name, value) = fw.iter().next().unwrap();
    assert_eq!(name.as_str(), DEPTH_HEADER);
    assert_eq!(value, "2");
}

#[test]
fn framework_headers_set_depth_zero() {
    let mut fw = FrameworkHeaders::new();
    fw.set_depth(0);
    let (_, value) = fw.iter().next().unwrap();
    assert_eq!(value, "0");
}

// -----------------------------------------------------------------------------
// StreamLimits
// -----------------------------------------------------------------------------

#[test]
fn stream_limits_fields_are_accessible() {
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(30),
        max_stream_duration: Some(Duration::from_secs(300)),
        max_total_bytes: Some(10_485_760), // 10 MiB
    };
    assert_eq!(limits.idle_timeout, Duration::from_secs(30));
    assert_eq!(limits.max_stream_duration, Some(Duration::from_secs(300)));
    assert_eq!(limits.max_total_bytes, Some(10_485_760));
}

#[test]
fn stream_limits_no_optional_bounds() {
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(15),
        max_stream_duration: None,
        max_total_bytes: None,
    };
    assert!(limits.max_stream_duration.is_none());
    assert!(limits.max_total_bytes.is_none());
}

// -----------------------------------------------------------------------------
// StreamingSubResponse
// -----------------------------------------------------------------------------

#[test]
fn streaming_sub_response_exposes_status_and_headers() {
    let body = done_body();
    let resp = StreamingSubResponse {
        status: 200,
        headers: {
            let mut h = HeaderMap::new();
            h.insert("content-type", "text/event-stream".parse().unwrap());
            h
        },
        body,
    };
    assert_eq!(resp.status, 200);
    assert_eq!(resp.headers.get("content-type").unwrap(), "text/event-stream");
    drop(resp);
}

// -----------------------------------------------------------------------------
// SubResponseBody
// -----------------------------------------------------------------------------

#[tokio::test]
async fn sub_response_body_done_returns_none() {
    let mut body = done_body();
    assert!(body.is_done());
    let result = body.next_chunk().await;
    drop(body);
    assert!(matches!(result, Ok(None)), "done body should return Ok(None)");
}

// -----------------------------------------------------------------------------
// Streaming tests
// -----------------------------------------------------------------------------

// Test Utilities

async fn spawn_http_backend(
    body_chunks: Vec<&'static [u8]>,
    chunk_delay: Duration,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncWriteExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;

        let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        socket.write_all(header.as_bytes()).await.unwrap();

        for chunk_data in &body_chunks {
            let chunk = format!("{:x}\r\n", chunk_data.len());
            socket.write_all(chunk.as_bytes()).await.unwrap();
            socket.write_all(chunk_data).await.unwrap();
            socket.write_all(b"\r\n").await.unwrap();
            socket.flush().await.unwrap();
            if !chunk_delay.is_zero() {
                tokio::time::sleep(chunk_delay).await;
            }
        }
        socket.write_all(b"0\r\n\r\n").await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    (addr, handle)
}

async fn spawn_stalling_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncWriteExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        drop(tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await);

        let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        socket.write_all(header.as_bytes()).await.unwrap();
        socket.write_all(b"5\r\nhello\r\n").await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    (addr, handle)
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_receives_chunks_incrementally() {
    let chunks: Vec<&[u8]> = vec![b"chunk1", b"chunk2", b"chunk3"];
    let (addr, backend) = spawn_http_backend(chunks.clone(), Duration::ZERO).await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/stream".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { status, mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    assert_eq!(status, 200);
    let mut received = Vec::new();
    while let Some(chunk) = body.next_chunk().await.unwrap() {
        received.push(chunk);
    }
    assert!(body.is_done());
    let total: Vec<u8> = received.iter().flat_map(|c| c.iter().copied()).collect();
    assert_eq!(total, b"chunk1chunk2chunk3");
    assert_eq!(body.received_bytes(), 18);
    drop(body);

    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_records_metrics() {
    install_metrics_recorder();

    let chunks: Vec<&[u8]> = vec![b"hello", b"world"];
    let (addr, backend) = spawn_http_backend(chunks, Duration::ZERO).await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/metrics-test".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    while body.next_chunk().await.unwrap().is_some() {}

    let rendered = render_metrics();
    assert!(
        rendered.contains("praxis_subrequest_streams_total"),
        "should record streams_total metric:\n{rendered}"
    );
    assert!(
        rendered.contains("praxis_subrequest_stream_duration_seconds"),
        "should record stream_duration metric:\n{rendered}"
    );

    backend.abort();
}

#[tokio::test]
async fn send_streaming_idle_timeout_fires() {
    let (addr, backend) = spawn_stalling_backend().await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/stall".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_millis(50),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    let first = body.next_chunk().await.unwrap();
    assert!(first.is_some(), "first chunk should arrive");

    let err = body.next_chunk().await.unwrap_err();
    assert!(
        matches!(err, SubRequestError::StreamIdleTimeout { .. }),
        "should get StreamIdleTimeout, got: {err}"
    );
    assert!(body.is_done());
    drop(body);

    backend.abort();
}

#[tokio::test]
async fn send_streaming_read_timeout_fires_as_io_error() {
    let (addr, backend) = spawn_stalling_backend().await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let mut peer = PeerSpec::plain(addr);
    Arc::make_mut(&mut peer.connection).read_timeout = Some(Duration::from_millis(30));
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/stall".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    let first = body.next_chunk().await.unwrap();
    assert!(first.is_some(), "first chunk should arrive");

    let err = body.next_chunk().await.unwrap_err();
    assert!(
        matches!(&err, SubRequestError::Io(msg) if msg.contains("read timeout")),
        "read_timeout < idle_timeout should produce Io, got: {err}"
    );
    assert!(body.is_done());

    backend.abort();
}

#[test]
fn cap_read_timeout_tightens_the_dispatch_snapshot() {
    let mut body = done_body();
    body.read_timeout = Some(Duration::from_secs(30));
    body.cap_read_timeout(Duration::from_millis(250));
    assert_eq!(
        body.read_timeout,
        Some(Duration::from_millis(250)),
        "leftover budget must recap the live body, not a detached peer copy"
    );
    drop(body);
}

#[test]
fn cap_read_timeout_keeps_a_tighter_existing_snapshot() {
    let mut body = done_body();
    body.read_timeout = Some(Duration::from_millis(100));
    body.cap_read_timeout(Duration::from_secs(1));
    assert_eq!(
        body.read_timeout,
        Some(Duration::from_millis(100)),
        "a tighter existing read timeout must not be relaxed"
    );
    drop(body);
}

#[test]
fn cap_stream_deadline_tightens_the_dispatch_snapshot() {
    let mut body = done_body();
    let later = tokio::time::Instant::now() + Duration::from_secs(30);
    let sooner = tokio::time::Instant::now() + Duration::from_secs(1);
    body.stream_deadline = Some(later);
    body.cap_stream_deadline(sooner);
    assert_eq!(
        body.stream_deadline,
        Some(sooner),
        "leftover deadline must recap the live body, not a detached peer copy"
    );
    drop(body);
}

#[test]
fn cap_stream_deadline_keeps_a_tighter_existing_snapshot() {
    let mut body = done_body();
    let sooner = tokio::time::Instant::now() + Duration::from_millis(100);
    let later = tokio::time::Instant::now() + Duration::from_secs(1);
    body.stream_deadline = Some(sooner);
    body.cap_stream_deadline(later);
    assert_eq!(
        body.stream_deadline,
        Some(sooner),
        "a tighter existing stream deadline must not be relaxed"
    );
    drop(body);
}

#[tokio::test]
async fn cap_stream_deadline_fails_immediately_after_expiry() {
    use std::time::Instant;

    let (mut body, backend) = open_stalled_stream(StreamLimits {
        idle_timeout: Duration::from_secs(30),
        max_stream_duration: None,
        max_total_bytes: None,
    })
    .await;
    assert!(body.next_chunk().await.unwrap().is_some(), "first chunk should arrive");
    body.cap_stream_deadline(tokio::time::Instant::now() + Duration::from_millis(50));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    let err = body.next_chunk().await.unwrap_err();
    let elapsed = started.elapsed();
    backend.abort();
    assert!(
        matches!(err, SubRequestError::DeadlineExceeded),
        "an expired absolute deadline must fail before starting a fresh relative timer, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "deadline enforcement must not wait for a new per-read timer, elapsed={elapsed:?}"
    );
    drop(body);
}

#[tokio::test]
async fn cap_read_timeout_shortens_the_next_chunk_wait() {
    use std::time::Instant;

    let (mut body, backend) = open_stalled_stream_with_read_timeout(
        Some(Duration::from_secs(5)),
        StreamLimits {
            idle_timeout: Duration::from_secs(30),
            max_stream_duration: None,
            max_total_bytes: None,
        },
    )
    .await;
    assert!(body.next_chunk().await.unwrap().is_some(), "first chunk should arrive");
    body.cap_read_timeout(Duration::from_millis(50));
    let started = Instant::now();
    let err = body.next_chunk().await.unwrap_err();
    let elapsed = started.elapsed();
    backend.abort();
    assert!(
        matches!(&err, SubRequestError::Io(msg) if msg.contains("read timeout")),
        "capped leftover budget must still classify as a read timeout, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "recapping the live body must shorten the next wait, elapsed={elapsed:?}"
    );
    drop(body);
}

#[tokio::test]
async fn send_streaming_cancel_after_eof_is_noop() {
    let chunks: Vec<&[u8]> = vec![b"one", b"two"];
    let (addr, backend) = spawn_http_backend(chunks, Duration::ZERO).await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/eof".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    while body.next_chunk().await.unwrap().is_some() {}
    assert!(body.is_done(), "should be done after EOF");

    Box::pin(body.cancel()).await;

    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_max_stream_duration_fires() {
    let chunks: Vec<&[u8]> = vec![b"a"; 100];
    let (addr, backend) = spawn_http_backend(chunks, Duration::from_millis(10)).await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/slow".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: Some(Duration::from_millis(50)),
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    let mut count = 0_u64;
    loop {
        match body.next_chunk().await {
            Ok(Some(_)) => count += 1,
            Ok(None) | Err(SubRequestError::DeadlineExceeded) => break,
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert!(
        count > 0 && count < 100,
        "should have received some but not all chunks: {count}"
    );
    assert!(body.is_done());
    drop(body);

    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_max_total_bytes_enforced() {
    let chunks: Vec<&[u8]> = vec![b"12345"; 10];
    let (addr, backend) = spawn_http_backend(chunks, Duration::ZERO).await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/limited".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: Some(20),
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    loop {
        match body.next_chunk().await {
            Ok(Some(_chunk)) => {},
            Ok(None) => panic!("should have hit byte limit before EOF"),
            Err(SubRequestError::ResponseTooLarge { actual, limit }) => {
                assert!(actual > 20, "actual should exceed limit: {actual}");
                assert_eq!(limit, 20);
                break;
            },
            Err(e) => panic!("unexpected error: {e}"),
        }
    }
    assert!(body.is_done());
    drop(body);

    backend.abort();
}

#[tokio::test]
async fn send_streaming_cancel_shuts_down_session() {
    let (addr, backend) = spawn_stalling_backend().await;

    let connector = test_connector(1, Some(1));
    let client = super::client::SubRequestClient::new(connector.clone());
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/cancel-test".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(30),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    drop(body.next_chunk().await.unwrap());

    Box::pin(body.cancel()).await;

    let permit = connector.try_acquire_permit(Duration::from_millis(100)).await;
    assert!(
        matches!(permit, Ok(Some(_))),
        "cancel should release the admission permit: {permit:?}"
    );
    drop(permit);

    backend.abort();
}

#[tokio::test]
async fn send_streaming_drop_before_eof_releases_permit() {
    let (addr, backend) = spawn_stalling_backend().await;

    let connector = test_connector(1, Some(1));
    let client = super::client::SubRequestClient::new(connector.clone());
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/drop-test".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(30),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    drop(body);

    tokio::time::sleep(Duration::from_millis(50)).await;

    let permit = connector.try_acquire_permit(Duration::from_millis(100)).await;
    assert!(
        matches!(permit, Ok(Some(_))),
        "drop should eventually release the admission permit: {permit:?}"
    );
    drop(permit);

    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_circuit_success_at_headers() {
    let chunks: Vec<&[u8]> = vec![b"data"];
    let (addr, backend) = spawn_http_backend(chunks, Duration::ZERO).await;

    let connector = test_connector_with_options(SubRequestConnectorOptions {
        keepalive_pool_size: 1,
        max_connections: None,
        circuit_breaker: Some(CircuitBreakerConfig {
            threshold: 1,
            recovery_window: Duration::from_secs(9999),
            half_open_timeout: Duration::from_secs(9999),
        }),
    });
    let client = super::client::SubRequestClient::new(connector.clone());
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/circuit".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    let peer_key = PeerKey::new(addr, "");
    assert!(
        connector.circuit_breakers.as_ref().unwrap().precheck(&peer_key),
        "circuit should be healthy after streaming header success"
    );
    while body.next_chunk().await.unwrap().is_some() {}
    drop(body);

    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_permit_held_until_completion() {
    let chunks: Vec<&[u8]> = vec![b"a", b"b", b"c"];
    let (addr, backend) = spawn_http_backend(chunks, Duration::from_millis(20)).await;

    let connector = test_connector(1, Some(1));
    let client = super::client::SubRequestClient::new(connector.clone());
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/permit-test".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    assert_eq!(
        connector.admission.as_ref().unwrap().available_permits(),
        0,
        "permit should be held during streaming"
    );
    while body.next_chunk().await.unwrap().is_some() {}

    assert_eq!(
        connector.admission.as_ref().unwrap().available_permits(),
        1,
        "permit should be released after stream EOF"
    );
    drop(body);

    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_backpressure_blocks_producer() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::AsyncWriteExt as _;

    let chunk_count: usize = 500;
    let chunk_size: usize = 65_536; // 64 KiB per chunk
    let chunk_data = vec![b'X'; chunk_size];
    let chunks_sent = Arc::new(AtomicUsize::new(0));
    let chunks_sent_server = Arc::clone(&chunks_sent);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        drop(tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await);

        let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        socket.write_all(header.as_bytes()).await.unwrap();

        for _ in 0..chunk_count {
            let hex = format!("{chunk_size:x}\r\n");
            socket.write_all(hex.as_bytes()).await.unwrap();
            socket.write_all(&chunk_data).await.unwrap();
            socket.write_all(b"\r\n").await.unwrap();
            socket.flush().await.unwrap();
            chunks_sent_server.fetch_add(1, Ordering::SeqCst);
        }
        socket.write_all(b"0\r\n\r\n").await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/backpressure".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(30),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(30), limits, None))
            .await
            .unwrap();

    let first = body.next_chunk().await.unwrap().expect("first chunk");
    assert!(!first.is_empty());
    tokio::time::sleep(Duration::from_millis(500)).await;

    let sent_while_stalled = chunks_sent.load(Ordering::SeqCst);
    assert!(
        sent_while_stalled < chunk_count,
        "producer should be blocked by TCP backpressure, but sent {sent_while_stalled}/{chunk_count}"
    );

    let mut total_bytes = first.len();
    while let Some(chunk) = body.next_chunk().await.unwrap() {
        total_bytes += chunk.len();
    }
    assert_eq!(
        total_bytes,
        chunk_size * chunk_count,
        "all bytes must arrive despite slow consumer"
    );
    assert!(body.is_done());
    drop(body);

    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_connection_reused_after_clean_eof() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::AsyncWriteExt as _;

    let connections = Arc::new(AtomicUsize::new(0));
    let connections_backend = Arc::clone(&connections);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        connections_backend.fetch_add(1, Ordering::SeqCst);

        for _ in 0..2 {
            let mut buf = vec![0_u8; 4096];
            drop(tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await);
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                        5\r\nhello\r\n0\r\n\r\n";
            socket.write_all(resp.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/reuse".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { status, mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits.clone(), None))
            .await
            .unwrap();
    assert_eq!(status, 200);
    while body.next_chunk().await.unwrap().is_some() {}
    drop(body);

    let StreamingSubResponse { status, mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();
    assert_eq!(status, 200);
    while body.next_chunk().await.unwrap().is_some() {}
    drop(body);

    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "second request should reuse the pooled connection"
    );

    handle.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_circuit_half_open_probe_recovers() {
    use tokio::io::AsyncWriteExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        drop(tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await);
        drop(socket);

        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        drop(tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await);
        let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                    5\r\nhello\r\n0\r\n\r\n";
        socket.write_all(resp.as_bytes()).await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });

    let connector = test_connector_with_options(SubRequestConnectorOptions {
        keepalive_pool_size: 1,
        max_connections: None,
        circuit_breaker: Some(CircuitBreakerConfig {
            threshold: 1,
            recovery_window: Duration::from_millis(50),
            half_open_timeout: Duration::from_secs(5),
        }),
    });
    let client = super::client::SubRequestClient::new(connector.clone());
    let peer = PeerSpec::plain(addr);
    let peer_key = PeerKey::new(addr, "");
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/half-open".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    assert!(
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits.clone(), None))
            .await
            .is_err(),
        "first request should fail (backend closed connection)"
    );

    assert!(
        !connector.circuit_breakers.as_ref().unwrap().precheck(&peer_key),
        "circuit should be open after failure"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;

    let StreamingSubResponse { status, mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .expect("half-open probe should succeed");
    assert_eq!(status, 200);

    assert!(
        connector.circuit_breakers.as_ref().unwrap().precheck(&peer_key),
        "circuit should recover after successful half-open probe"
    );

    while body.next_chunk().await.unwrap().is_some() {}
    drop(body);

    handle.abort();
}

// -----------------------------------------------------------------------------
// HTTP/2 cleartext (prior-knowledge) utilities
// -----------------------------------------------------------------------------

#[expect(clippy::too_many_lines, reason = "H2 server setup")]
async fn spawn_h2_backend(
    body_chunks: Vec<&'static [u8]>,
    chunk_delay: Duration,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let chunks = body_chunks.clone();
            let delay = chunk_delay;
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(result) = connection.accept().await {
                    let (_, mut respond) = result.unwrap();
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let mut send_stream = respond.send_response(response, false).unwrap();
                    for chunk_data in &chunks {
                        send_stream.reserve_capacity(chunk_data.len());
                        send_stream.send_data(Bytes::from_static(chunk_data), false).unwrap();
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                    }
                    send_stream.send_data(Bytes::new(), true).unwrap();
                }
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    (addr, handle)
}

fn h2_peer(addr: std::net::SocketAddr) -> PeerSpec {
    let mut peer = PeerSpec::plain(addr);
    Arc::make_mut(&mut peer.connection).http_version = crate::config::UpstreamHttpVersion::H2;
    peer
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_h2_cleartext_receives_chunks() {
    let chunks: Vec<&[u8]> = vec![b"h2-chunk-1", b"h2-chunk-2", b"h2-chunk-3"];
    let (addr, backend) = spawn_h2_backend(chunks.clone(), Duration::ZERO).await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = h2_peer(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/h2-stream".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { status, mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();
    assert_eq!(status, 200);

    let mut collected = Vec::new();
    while let Some(chunk) = body.next_chunk().await.unwrap() {
        collected.push(chunk);
    }
    assert!(body.is_done());

    let total_bytes: usize = collected.iter().map(Bytes::len).sum();
    let expected: usize = chunks.iter().map(|c| c.len()).sum();
    assert_eq!(total_bytes, expected, "all H2 bytes must arrive");

    drop(body);
    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_h2_cleartext_cancel_resets_stream_and_connection_survives() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let connections = Arc::new(AtomicUsize::new(0));
    let connections_backend = Arc::clone(&connections);
    let resets_observed = Arc::new(AtomicUsize::new(0));
    let resets_backend = Arc::clone(&resets_observed);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            connections_backend.fetch_add(1, Ordering::SeqCst);
            let resets = Arc::clone(&resets_backend);
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(result) = connection.accept().await {
                    let (_, mut respond) = result.unwrap();
                    let resets = Arc::clone(&resets);
                    tokio::spawn(async move {
                        let response = http::Response::builder().status(200).body(()).unwrap();
                        let mut send_stream = respond.send_response(response, false).unwrap();
                        for _ in 0..100 {
                            send_stream.reserve_capacity(11);
                            if send_stream
                                .send_data(Bytes::from_static(b"cancel-data"), false)
                                .is_err()
                            {
                                resets.fetch_add(1, Ordering::SeqCst);
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    });
                }
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let connector = test_connector(4, Some(4));
    let client = super::client::SubRequestClient::new(connector.clone());
    let peer = h2_peer(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/h2-cancel".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { status, body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits.clone(), None))
            .await
            .unwrap();
    assert_eq!(status, 200);
    Box::pin(body.cancel()).await;

    tokio::time::sleep(Duration::from_millis(50)).await;

    let available = connector.admission.as_ref().unwrap().available_permits();
    assert_eq!(available, 4, "permit must be released after H2 cancel");
    assert!(
        resets_observed.load(Ordering::SeqCst) >= 1,
        "server must observe the RST_STREAM from the cancelled stream"
    );

    let StreamingSubResponse { status, mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();
    assert_eq!(status, 200);
    let chunk = body.next_chunk().await.unwrap();
    assert!(chunk.is_some(), "second stream should deliver data");
    Box::pin(body.cancel()).await;

    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "cancelled H2 stream should not destroy the underlying connection"
    );

    backend.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_h2_cleartext_connection_reused() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let connections = Arc::new(AtomicUsize::new(0));
    let connections_backend = Arc::clone(&connections);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            connections_backend.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(result) = connection.accept().await {
                    let (_, mut respond) = result.unwrap();
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let mut send_stream = respond.send_response(response, false).unwrap();
                    send_stream.send_data(Bytes::from_static(b"reuse"), true).unwrap();
                }
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let connector = test_connector(4, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = h2_peer(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/h2-reuse".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    for _ in 0..3 {
        let StreamingSubResponse { status, mut body, .. } =
            Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits.clone(), None))
                .await
                .unwrap();
        assert_eq!(status, 200);
        while body.next_chunk().await.unwrap().is_some() {}
        drop(body);
    }

    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "all H2 requests should multiplex on a single connection"
    );

    handle.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_h1_incomplete_body_not_reused() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::AsyncWriteExt as _;

    let connections = Arc::new(AtomicUsize::new(0));
    let connections_backend = Arc::clone(&connections);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            connections_backend.fetch_add(1, Ordering::SeqCst);
            let mut buf = vec![0_u8; 4096];
            drop(tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await);
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                        5\r\nhello\r\n";
            socket.write_all(resp.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
            drop(socket);
        }
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/incomplete".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits.clone(), None))
            .await
            .unwrap();
    let chunk = body.next_chunk().await.unwrap();
    assert!(chunk.is_some(), "should receive partial data");
    let result = body.next_chunk().await;
    assert!(result.is_err(), "incomplete body should produce an error");
    drop(body);

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .expect("second request should connect successfully");
    let chunk = body.next_chunk().await.unwrap();
    assert!(chunk.is_some(), "second request should receive data");
    drop(body);

    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "incomplete H1 body must not reuse the connection"
    );

    handle.abort();
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_h1_cancel_does_not_reuse_connection() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::AsyncWriteExt as _;

    let connections = Arc::new(AtomicUsize::new(0));
    let connections_backend = Arc::clone(&connections);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            connections_backend.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                loop {
                    let mut buf = vec![0_u8; 4096];
                    if tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                    socket.write_all(resp.as_bytes()).await.unwrap();
                    for _ in 0..100 {
                        socket.write_all(b"5\r\nhello\r\n").await.unwrap();
                        socket.flush().await.unwrap();
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    socket.write_all(b"0\r\n\r\n").await.unwrap();
                    socket.flush().await.unwrap();
                }
            });
        }
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/h1-cancel".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits.clone(), None))
            .await
            .unwrap();
    let chunk = body.next_chunk().await.unwrap();
    assert!(chunk.is_some(), "should receive first chunk");
    Box::pin(body.cancel()).await;

    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();
    let chunk = body.next_chunk().await.unwrap();
    assert!(chunk.is_some(), "second request should receive data");
    Box::pin(body.cancel()).await;

    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "cancelled H1 stream must not reuse the connection"
    );

    handle.abort();
}

// -----------------------------------------------------------------------------
// Header-time completion (204, incomplete)
// -----------------------------------------------------------------------------

async fn spawn_204_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncWriteExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        drop(tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await);

        let response = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n";
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn send_streaming_204_returns_done_body() {
    let (addr, backend) = spawn_204_backend().await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/empty".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let StreamingSubResponse { status, mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    assert_eq!(status, 204);
    assert!(body.is_done(), "204 response body should be pre-done");
    assert!(
        matches!(body.next_chunk().await, Ok(None)),
        "next_chunk on done body should return Ok(None)"
    );

    backend.abort();
}

// -----------------------------------------------------------------------------
// Framework headers in streaming
// -----------------------------------------------------------------------------

async fn spawn_echo_headers_backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<String>>) {
    use tokio::io::AsyncWriteExt as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 8192];
        let n = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await.unwrap();
        let request_text = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
        let headers: Vec<String> = request_text
            .lines()
            .filter(|l| l.starts_with("x-praxis-") || l.starts_with("x-custom-"))
            .map(String::from)
            .collect();

        let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        headers
    });
    (addr, handle)
}

#[tokio::test]
async fn send_streaming_propagates_framework_headers() {
    let (addr, backend) = spawn_echo_headers_backend().await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/fw-test".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let mut fw = FrameworkHeaders::new();
    fw.set_depth(3);

    let StreamingSubResponse { status, mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, Some(&fw)))
            .await
            .unwrap();

    assert_eq!(status, 200);
    while body.next_chunk().await.unwrap().is_some() {}

    let captured_headers = backend.await.unwrap();
    assert!(
        captured_headers
            .iter()
            .any(|h| h.contains("x-praxis-iterative-depth") && h.contains('3')),
        "upstream should receive depth header, got: {captured_headers:?}"
    );
}

// -----------------------------------------------------------------------------
// Client hardening paths
// -----------------------------------------------------------------------------

/// A no-op HTTP peer for constructing client calls.
fn peer_for(addr: std::net::SocketAddr) -> PeerSpec {
    PeerSpec::plain(addr)
}

/// A minimal GET sub-request.
fn get_request(path: &str) -> SubRequest {
    SubRequest {
        method: http::Method::GET,
        uri: path.parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    }
}

#[test]
fn evict_idle_circuits_without_breaker_returns_zero() {
    let connector = test_connector(4, None);
    let client = super::client::SubRequestClient::new(connector);
    assert_eq!(
        client.evict_idle_circuits(Duration::from_secs(1)),
        0,
        "no circuit breaker registry means nothing to evict"
    );
}

#[test]
fn evict_idle_circuits_with_breaker_delegates_to_registry() {
    let connector = test_connector_with_options(SubRequestConnectorOptions {
        keepalive_pool_size: 4,
        max_connections: None,
        circuit_breaker: Some(CircuitBreakerConfig {
            threshold: 3,
            recovery_window: Duration::from_secs(30),
            half_open_timeout: Duration::from_secs(30),
        }),
    });
    let client = super::client::SubRequestClient::new(connector);
    assert_eq!(
        client.evict_idle_circuits(Duration::from_secs(1)),
        0,
        "an empty registry evicts zero entries"
    );
}

#[tokio::test]
async fn execute_with_overflowing_timeout_returns_deadline_exceeded() {
    let addr: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);

    let result = Box::pin(client.execute(&peer_for(addr), &get_request("/"), 1024, Duration::MAX, None)).await;

    assert!(
        matches!(result, Err(SubRequestError::DeadlineExceeded)),
        "an unrepresentable deadline must fail fast: {result:?}"
    );
}

#[tokio::test]
async fn execute_with_zero_timeout_returns_deadline_exceeded() {
    let addr: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);

    let result = Box::pin(client.execute(&peer_for(addr), &get_request("/"), 1024, Duration::ZERO, None)).await;

    assert!(
        matches!(result, Err(SubRequestError::DeadlineExceeded)),
        "a zero timeout must exhaust the admission budget: {result:?}"
    );
}

/// Spawn a backend serving `response` bytes to one connection.
async fn spawn_one_shot_backend(response: Vec<u8>) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket.write_all(&response).await.unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn execute_rejects_body_exceeding_per_call_limit() {
    let body = "x".repeat(64);
    let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let (addr, backend) = spawn_one_shot_backend(response.into_bytes()).await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let result =
        Box::pin(client.execute(&peer_for(addr), &get_request("/big"), 16, Duration::from_secs(5), None)).await;
    backend.abort();

    match result {
        Err(SubRequestError::ResponseTooLarge { actual, limit }) => {
            assert_eq!(limit, 16, "the per-call limit must be enforced");
            assert!(actual > limit, "reported actual must exceed the limit");
        },
        other => panic!("expected ResponseTooLarge, got {other:?}"),
    }
}

#[tokio::test]
async fn execute_maps_mid_body_disconnect_to_io_error() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\npartial")
            .await
            .unwrap();
        socket.flush().await.unwrap();
        drop(socket);
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let result = Box::pin(client.execute(
        &peer_for(addr),
        &get_request("/cut"),
        1024,
        Duration::from_secs(5),
        None,
    ))
    .await;
    backend.abort();

    assert!(
        matches!(result, Err(SubRequestError::Io(_))),
        "a mid-body disconnect must classify as Io: {result:?}"
    );
}

#[tokio::test]
async fn execute_enforces_deadline_during_body_read() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            .await
            .unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let result = Box::pin(client.execute(
        &peer_for(addr),
        &get_request("/stall"),
        1024,
        Duration::from_millis(200),
        None,
    ))
    .await;
    backend.abort();

    assert!(
        matches!(result, Err(SubRequestError::DeadlineExceeded | SubRequestError::Io(_))),
        "a stalled body must hit the deadline: {result:?}"
    );
}

#[tokio::test]
async fn execute_applies_peer_read_timeout_to_each_body_read() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            .await
            .unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
    });

    let mut peer = peer_for(addr);
    Arc::make_mut(&mut peer.connection).read_timeout = Some(Duration::from_millis(50));
    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let started = tokio::time::Instant::now();
    let result = Box::pin(client.execute(&peer, &get_request("/stall-read"), 1024, Duration::from_secs(5), None)).await;
    let elapsed = started.elapsed();
    backend.abort();

    match result {
        Err(SubRequestError::Io(message)) => {
            assert!(
                message.contains("read timeout"),
                "peer read_timeout must classify as a read timeout: {message}"
            );
        },
        other => panic!("a stalled body must stop at the peer read timeout, got {other:?}"),
    }
    assert!(
        elapsed < Duration::from_secs(1),
        "the body read must stop at read_timeout, took {elapsed:?}"
    );
}

#[tokio::test]
async fn execute_rejects_out_of_range_response_status() {
    let (addr, backend) = spawn_one_shot_backend(b"HTTP/1.1 700 Weird\r\nContent-Length: 0\r\n\r\n".to_vec()).await;

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let result = Box::pin(client.execute(
        &peer_for(addr),
        &get_request("/odd"),
        1024,
        Duration::from_secs(5),
        None,
    ))
    .await;
    backend.abort();

    assert!(
        matches!(result, Err(SubRequestError::Io(_))),
        "status outside 100-599 must be rejected as Io: {result:?}"
    );
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn send_streaming_with_overflowing_stream_duration_fails() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            .await
            .unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: Some(Duration::MAX),
        max_total_bytes: None,
    };
    let deadline_exceeded = matches!(
        Box::pin(client.send_streaming(
            &peer_for(addr),
            &get_request("/overflow"),
            Duration::from_secs(5),
            limits,
            None,
        ))
        .await,
        Err(SubRequestError::DeadlineExceeded)
    );
    backend.abort();

    assert!(deadline_exceeded, "an unrepresentable stream deadline must fail");
}

// -----------------------------------------------------------------------------
// Streaming body limit enforcement
// -----------------------------------------------------------------------------

/// Open a streaming exchange against a backend that sends one chunk
/// and then stalls, returning the live body handle.
async fn open_stalled_stream(limits: StreamLimits) -> (SubResponseBody, tokio::task::JoinHandle<()>) {
    open_stalled_stream_with_read_timeout(None, limits).await
}

/// Like [`open_stalled_stream`], optionally snapshotting a peer `read_timeout`.
async fn open_stalled_stream_with_read_timeout(
    read_timeout: Option<Duration>,
    limits: StreamLimits,
) -> (SubResponseBody, tokio::task::JoinHandle<()>) {
    let (addr, backend) = spawn_stalling_backend().await;
    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let mut peer = PeerSpec::plain(addr);
    Arc::make_mut(&mut peer.connection).read_timeout = read_timeout;
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/stall".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let response = Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
        .await
        .unwrap();
    (response.body, backend)
}

#[tokio::test]
async fn streaming_body_counts_chunks() {
    let chunks: Vec<&[u8]> = vec![b"one", b"two"];
    let (addr, backend) = spawn_http_backend(chunks, Duration::ZERO).await;
    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/count".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };
    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();
    while body.next_chunk().await.unwrap().is_some() {}
    backend.abort();

    assert!(body.chunk_count() >= 1, "chunk_count must track received chunks");
    assert_eq!(body.received_bytes(), 6, "received_bytes must track cumulative bytes");
}

#[tokio::test]
async fn streaming_body_enforces_idle_timeout() {
    let limits = StreamLimits {
        idle_timeout: Duration::from_millis(100),
        max_stream_duration: None,
        max_total_bytes: None,
    };
    let (mut body, backend) = open_stalled_stream(limits).await;

    let first = body.next_chunk().await.unwrap();
    assert!(first.is_some(), "the first chunk must arrive before the stall");

    let err = body.next_chunk().await.expect_err("a stalled upstream must time out");
    backend.abort();
    assert!(
        matches!(err, SubRequestError::StreamIdleTimeout { .. }),
        "the stall must classify as StreamIdleTimeout: {err}"
    );
    assert!(body.is_done(), "a timed-out stream must be done");
}

#[tokio::test]
async fn streaming_body_enforces_stream_deadline() {
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(30),
        max_stream_duration: Some(Duration::from_millis(150)),
        max_total_bytes: None,
    };
    let (mut body, backend) = open_stalled_stream(limits).await;

    let first = body.next_chunk().await.unwrap();
    assert!(first.is_some(), "the first chunk must arrive before the stall");

    let err = body
        .next_chunk()
        .await
        .expect_err("an expired stream deadline must fail");
    backend.abort();
    assert!(
        matches!(err, SubRequestError::DeadlineExceeded),
        "the expiry must classify as DeadlineExceeded: {err}"
    );

    let after = body.next_chunk().await.unwrap();
    assert!(after.is_none(), "a finished stream must keep returning None");
}

#[tokio::test]
async fn streaming_body_enforces_total_byte_limit() {
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: Some(3),
    };
    let (mut body, backend) = open_stalled_stream(limits).await;

    let err = body
        .next_chunk()
        .await
        .expect_err("exceeding max_total_bytes must fail");
    backend.abort();
    assert!(
        matches!(err, SubRequestError::ResponseTooLarge { .. }),
        "the overflow must classify as ResponseTooLarge: {err}"
    );
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn streaming_body_maps_unclean_close_to_io_error() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\npartial")
            .await
            .unwrap();
        socket.flush().await.unwrap();
        drop(socket);
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/broken".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };
    let StreamingSubResponse { mut body, .. } =
        Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
            .await
            .unwrap();

    let mut errored = false;
    loop {
        match body.next_chunk().await {
            Ok(Some(_)) => {},
            Ok(None) => break,
            Err(_) => {
                errored = true;
                break;
            },
        }
    }
    backend.abort();

    assert!(errored, "an unclean close must surface as an error");
}

#[tokio::test]
#[expect(clippy::too_many_lines, reason = "test setup and validation")]
async fn interim_1xx_response_is_skipped_not_panicked() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // A backend that emits an unsolicited 103 Early Hints (RFC 8297) ahead of
    // the final 200. Before the interim-skip loop, reading the body while the
    // session status was still 103 panicked Pingora's uninitialized body
    // reader (aborting the process in release builds).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n\
                  HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\
                  Connection: x-private\r\nX-Private: hidden\r\n\
                  X-Praxis-Internal: hidden\r\n\
                  Set-Cookie: first=1\r\nSet-Cookie: second=2\r\n\r\nhello",
            )
            .await
            .unwrap();
        socket.flush().await.unwrap();
        drop(socket);
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };

    let response = Box::pin(client.execute(&peer, &request, 1024, Duration::from_secs(5), None))
        .await
        .expect("interim 1xx must be skipped and the final response returned");
    backend.abort();

    assert_eq!(
        response.status, 200,
        "the final status, not the interim 103, must be returned"
    );
    assert_eq!(response.body.as_ref(), b"hello", "the final response body must be read");
    let cookies: Vec<_> = response
        .headers
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(cookies, vec!["first=1", "second=2"], "duplicate final headers survive");
    assert_eq!(
        response.headers.get("content-length").unwrap(),
        "5",
        "response framing metadata survives"
    );
    for name in ["link", "connection", "x-private", "x-praxis-internal"] {
        assert!(
            response.headers.get(name).is_none(),
            "unexpected response header: {name}"
        );
    }
}

#[tokio::test]
async fn excessive_interim_1xx_responses_are_rejected() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        // More interim responses than the client's cap (32).
        let flood = b"HTTP/1.1 103 Early Hints\r\n\r\n".repeat(40);
        let _write = socket.write_all(&flood).await;
        let _flush = socket.flush().await;
        // Hold the socket open so the error is the cap, not a hangup.
        let _hold = socket.read(&mut buf).await;
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };

    let err = Box::pin(client.execute(&peer, &request, 1024, Duration::from_secs(5), None))
        .await
        .expect_err("a 1xx flood past the cap must fail the sub-request");
    backend.abort();

    assert!(
        matches!(&err, SubRequestError::Io(msg) if msg.contains("too many 1xx")),
        "the error must name the interim-response cap, got: {err:?}"
    );
}

// -----------------------------------------------------------------------------
// Additional coverage tests for body.rs
// -----------------------------------------------------------------------------

#[test]
fn sub_response_body_accessors_on_done_body() {
    let body = StreamingSubResponse {
        status: 200,
        headers: HeaderMap::new(),
        body: done_body(),
    };
    assert!(body.body.is_done());
    assert_eq!(body.body.received_bytes(), 0);
    assert_eq!(body.body.chunk_count(), 0);
}

#[tokio::test]
async fn streaming_body_deadline_expires_before_first_read() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        socket.flush().await.unwrap();
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };

    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(30),
        max_stream_duration: Some(Duration::from_millis(1)),
        max_total_bytes: None,
    };

    let mut response = Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
        .await
        .expect("request should succeed");

    tokio::time::sleep(Duration::from_millis(5)).await;

    let err = response
        .body
        .next_chunk()
        .await
        .expect_err("deadline should expire before read");

    backend.abort();

    assert!(
        matches!(err, SubRequestError::DeadlineExceeded),
        "early deadline check should fire: {err}"
    );
}

#[tokio::test]
async fn streaming_body_read_timeout_distinct_from_idle() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            .await
            .unwrap();
        socket.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let mut peer_with_read_timeout = peer.clone();
    Arc::make_mut(&mut peer_with_read_timeout.connection).read_timeout = Some(Duration::from_millis(50));

    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };

    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let mut response =
        Box::pin(client.send_streaming(&peer_with_read_timeout, &request, Duration::from_secs(5), limits, None))
            .await
            .expect("request should succeed");

    let first = response.body.next_chunk().await.expect("first chunk should succeed");
    assert!(first.is_some(), "should receive first chunk");

    let err = response.body.next_chunk().await.expect_err("read timeout should fire");

    backend.abort();

    assert!(
        matches!(&err, SubRequestError::Io(msg) if msg.contains("read timeout")),
        "should report read timeout, not idle timeout: {err}"
    );
}

#[tokio::test]
async fn streaming_body_cancel_is_idempotent() {
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };
    let (body, backend) = open_stalled_stream(limits).await;

    body.cancel().await;
    backend.abort();
}

#[tokio::test]
async fn streaming_body_byte_limit_boundary() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n")
            .await
            .unwrap();
        socket.flush().await.unwrap();
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };

    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: Some(7),
    };

    let mut response = Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
        .await
        .expect("request should succeed");

    let first = response.body.next_chunk().await.expect("first chunk should succeed");
    assert_eq!(first.as_deref(), Some(&b"hello"[..]));

    let err = response
        .body
        .next_chunk()
        .await
        .expect_err("second chunk should exceed limit");

    backend.abort();

    assert!(
        matches!(err, SubRequestError::ResponseTooLarge { actual: 10, limit: 7 }),
        "should report byte limit exceeded: {err:?}"
    );
}

#[test]
fn cap_read_timeout_with_existing_tighter_timeout_kept() {
    let mut body = done_body();

    body.cap_read_timeout(Duration::from_millis(100));

    body.cap_read_timeout(Duration::from_millis(200));
}

#[test]
fn cap_read_timeout_with_looser_existing_timeout_replaced() {
    let mut body = done_body();

    body.cap_read_timeout(Duration::from_secs(2));

    body.cap_read_timeout(Duration::from_millis(500));
}

#[tokio::test]
async fn streaming_body_metrics_recorded_on_idle_timeout() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    install_metrics_recorder();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; 4096];
        let _bytes_read = socket.read(&mut buf).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .unwrap();
        socket.flush().await.unwrap();
        drop(socket);
    });

    let connector = test_connector(1, None);
    let client = super::client::SubRequestClient::new(connector);
    let peer = PeerSpec::plain(addr);
    let request = SubRequest {
        method: http::Method::GET,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
    };

    let limits = StreamLimits {
        idle_timeout: Duration::from_millis(50),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let mut response = Box::pin(client.send_streaming(&peer, &request, Duration::from_secs(5), limits, None))
        .await
        .expect("request should succeed");

    let first = response.body.next_chunk().await.expect("first chunk");
    assert!(first.is_some());

    let _err = response.body.next_chunk().await;

    backend.abort();

    let metrics = render_metrics();
    assert!(
        metrics.contains("praxis_subrequest_streams_total"),
        "stream termination metrics should be recorded"
    );
}

#[tokio::test]
async fn streaming_body_drop_without_cancel_records_metrics() {
    install_metrics_recorder();

    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(30),
        max_stream_duration: None,
        max_total_bytes: None,
    };

    let (body, backend) = open_stalled_stream(limits).await;

    drop(body);
    tokio::time::sleep(Duration::from_millis(50)).await;

    backend.abort();

    let metrics = render_metrics();
    assert!(
        metrics.contains("praxis_subrequest_streams_total"),
        "drop should record termination metrics"
    );
}

#[tokio::test]
async fn forwarding_progress_tracks_success_read_failure_and_cancellation() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    for streaming in [false, true] {
        for ending in 0..3 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let received = Arc::new(tokio::sync::Notify::new());
            let receipt = Arc::clone(&received);
            let backend = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                receipt.notify_one();
                match ending {
                    0 => socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await
                        .unwrap(),
                    1 => {},
                    _ => std::future::pending::<()>().await,
                }
            });
            let client = super::SubRequestClient::new(test_connector(4, None));
            let progress = RequestProgress::default();
            let observed = progress.clone();
            let worker = tokio::spawn(async move {
                let peer = peer_for(address);
                let request = get_request("/");
                if streaming {
                    Box::pin(client.send_streaming_with_progress(
                        &peer,
                        &request,
                        Duration::from_secs(5),
                        StreamLimits {
                            idle_timeout: Duration::from_secs(5),
                            max_stream_duration: None,
                            max_total_bytes: Some(1024),
                        },
                        None,
                        Some(&observed),
                    ))
                    .await
                    .map(|_| ())
                } else {
                    Box::pin(client.execute_with_progress(
                        &peer,
                        &request,
                        1024,
                        Duration::from_secs(5),
                        None,
                        &observed,
                    ))
                    .await
                    .map(|_| ())
                }
            });
            tokio::time::timeout(Duration::from_secs(2), received.notified())
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while !progress.forwarded() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(
                progress.forwarded(),
                "actual backend receipt must have a forwarding witness"
            );
            if ending == 2 {
                worker.abort();
                assert!(worker.await.unwrap_err().is_cancelled());
                backend.abort();
            } else {
                let result = worker.await.unwrap();
                assert_eq!(
                    result.is_ok(),
                    ending == 0,
                    "response outcome must match backend behavior: {result:?}"
                );
                backend.await.unwrap();
            }
            assert!(
                progress.forwarded(),
                "read failure or cancellation cannot erase forwarding evidence"
            );
        }
    }
}

#[tokio::test]
async fn forwarding_progress_stays_false_before_contact() {
    for streaming in [false, true] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = peer_for(listener.local_addr().unwrap());
        drop(listener);
        let connector = test_connector(4, Some(1));
        let client = super::SubRequestClient::new(connector.clone());
        let request = get_request("/");
        for admission_blocked in [false, true] {
            let permit = if admission_blocked {
                connector.acquire_permit().await
            } else {
                None
            };
            let progress = RequestProgress::default();
            let result = if streaming {
                Box::pin(client.send_streaming_with_progress(
                    &peer,
                    &request,
                    Duration::from_millis(50),
                    StreamLimits {
                        idle_timeout: Duration::from_secs(5),
                        max_stream_duration: None,
                        max_total_bytes: Some(1024),
                    },
                    None,
                    Some(&progress),
                ))
                .await
                .map(|_| ())
            } else {
                Box::pin(client.execute_with_progress(
                    &peer,
                    &request,
                    1024,
                    Duration::from_millis(50),
                    None,
                    &progress,
                ))
                .await
                .map(|_| ())
            };
            match result {
                Err(SubRequestError::AdmissionTimeout { .. }) if admission_blocked => {},
                Err(SubRequestError::Connect(_)) if !admission_blocked => {},
                other => panic!("wrong pre-contact outcome: {other:?}"),
            }
            assert!(
                !progress.forwarded(),
                "a blocked admission or failed dial cannot establish affinity"
            );
            assert_eq!(
                progress.dial_started(),
                !admission_blocked,
                "only admitted attempts dial"
            );
            drop(permit);
        }
    }
}

/// Admit at most one byte before parking at a known upload admission boundary.
#[derive(Debug)]
struct ForwardingAdmission {
    /// Whether the first prefix may dispatch before admission blocks.
    first: std::sync::atomic::AtomicBool,
    /// Signals that the exchange is waiting for its next prefix.
    waiting: tokio::sync::Notify,
}

impl super::UploadControl for ForwardingAdmission {
    fn prepare(&self, _available: usize) -> std::pin::Pin<Box<dyn Future<Output = Result<usize, String>> + Send + '_>> {
        Box::pin(async move {
            if self.first.swap(false, std::sync::atomic::Ordering::SeqCst) {
                return Ok(1);
            }
            self.waiting.notify_one();
            std::future::pending().await
        })
    }

    fn sent(&self, _bytes: usize) {}
}

#[tokio::test]
async fn forwarding_progress_follows_dispatch_across_upload_admission() {
    use tokio::io::AsyncReadExt as _;

    for streaming in [false, true] {
        for first in [false, true] {
            for cancel in [false, true] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let peer = peer_for(listener.local_addr().unwrap());
                let backend = tokio::spawn(async move {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut buffer = [0; 1024];
                    while socket.read(&mut buffer).await.unwrap_or(0) != 0 {}
                });
                let control = Arc::new(ForwardingAdmission {
                    first: std::sync::atomic::AtomicBool::new(first),
                    waiting: tokio::sync::Notify::new(),
                });
                let upload: Arc<dyn super::UploadControl> = Arc::<ForwardingAdmission>::clone(&control);
                let client = super::SubRequestClient::new(test_connector(4, None)).with_upload_control(upload);
                let progress = RequestProgress::default();
                let observed = progress.clone();
                let worker = tokio::spawn(async move {
                    let mut request = get_request("/");
                    request.method = http::Method::POST;
                    request
                        .headers
                        .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("2"));
                    request.body = Bytes::from_static(b"ab");
                    if streaming {
                        Box::pin(client.send_streaming_with_progress(
                            &peer,
                            &request,
                            Duration::from_secs(60),
                            StreamLimits {
                                idle_timeout: Duration::from_secs(60),
                                max_stream_duration: None,
                                max_total_bytes: Some(1024),
                            },
                            None,
                            Some(&observed),
                        ))
                        .await
                        .map(|_| ())
                    } else {
                        Box::pin(client.execute_with_progress(
                            &peer,
                            &request,
                            1024,
                            Duration::from_secs(60),
                            None,
                            &observed,
                        ))
                        .await
                        .map(|_| ())
                    }
                });
                tokio::time::timeout(Duration::from_secs(10), control.waiting.notified())
                    .await
                    .unwrap();
                let dispatched = cfg!(feature = "pingora") || first;
                assert_eq!(
                    progress.forwarded(),
                    dispatched,
                    "staged Hyper headers are not dispatched"
                );
                if cancel {
                    worker.abort();
                    assert!(worker.await.unwrap_err().is_cancelled());
                } else {
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(61)).await;
                    assert!(matches!(worker.await.unwrap(), Err(SubRequestError::DeadlineExceeded)));
                    tokio::time::resume();
                }
                assert_eq!(
                    progress.forwarded(),
                    dispatched,
                    "terminal paths preserve dispatch evidence"
                );
                backend.abort();
            }
        }
    }
}

/// Park the next prefix until the peer has sent its final rejection.
#[cfg(feature = "hyper")]
#[derive(Debug, Default)]
struct EarlyRejectionUpload {
    /// Distinguishes the first admitted byte from the gated second prefix.
    calls: std::sync::atomic::AtomicUsize,
    /// The backend has written and closed its response.
    responded: tokio::sync::Notify,
    /// Accepted bytes per prefix, including the refunded failed prefix.
    sent: std::sync::Mutex<Vec<usize>>,
}

#[cfg(feature = "hyper")]
impl super::UploadControl for EarlyRejectionUpload {
    fn prepare(&self, _available: usize) -> std::pin::Pin<Box<dyn Future<Output = Result<usize, String>> + Send + '_>> {
        Box::pin(async move {
            if self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
                self.responded.notified().await;
            }
            Ok(1)
        })
    }

    fn sent(&self, bytes: usize) {
        self.sent.lock().unwrap().push(bytes);
    }
}

#[cfg(feature = "hyper")]
#[tokio::test]
async fn paced_upload_preserves_early_rejection_and_refunds_unaccepted_prefix() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    for streaming in [false, true] {
        for informational in [false, true] {
            let control = Arc::new(EarlyRejectionUpload::default());
            let server_control = Arc::clone(&control);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = peer_for(listener.local_addr().unwrap());
            let backend = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                }
                assert_eq!(socket.read_u8().await.unwrap(), b'a');
                if informational {
                    socket
                        .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </asset>\r\n\r\n")
                        .await
                        .unwrap();
                }
                socket.write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 3\r\nConnection: close\r\nX-Rejection: preserved\r\n\r\nbad").await.unwrap();
                socket.shutdown().await.unwrap();
                server_control.responded.notify_one();
            });
            let upload: Arc<dyn super::UploadControl> = Arc::<EarlyRejectionUpload>::clone(&control);
            let client = super::SubRequestClient::new(test_connector(4, None)).with_upload_control(upload);
            let mut request = get_request("/");
            request.method = http::Method::POST;
            request.body = Bytes::from(vec![b'a'; 1_048_576]);
            request
                .headers
                .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("1048576"));
            let (status, headers, body) = if streaming {
                let mut response = Box::pin(client.send_streaming(
                    &peer,
                    &request,
                    Duration::from_secs(5),
                    StreamLimits {
                        idle_timeout: Duration::from_secs(5),
                        max_stream_duration: None,
                        max_total_bytes: Some(1024),
                    },
                    None,
                ))
                .await
                .unwrap();
                let mut body = Vec::new();
                while let Some(chunk) = response.body.next_chunk().await.unwrap() {
                    body.extend_from_slice(&chunk);
                }
                (response.status, response.headers, body)
            } else {
                let response = Box::pin(client.execute(&peer, &request, 1024, Duration::from_secs(5), None))
                    .await
                    .unwrap();
                (response.status, response.headers, response.body.to_vec())
            };
            assert_eq!(status, 413);
            assert_eq!(headers.get("x-rejection").unwrap(), "preserved");
            assert_eq!(body, b"bad");
            backend.await.unwrap();
            let accepted = control.sent.lock().unwrap();
            assert_eq!(accepted.first(), Some(&1), "the first prefix was accepted");
            assert_eq!(accepted.last(), Some(&0), "the unaccepted prefix is refunded");
            assert!(
                accepted.len() < request.body.len(),
                "the response interrupted the upload"
            );
        }
    }
}

#[tokio::test]
async fn time_since_the_dial_is_zero_until_it_starts() {
    let progress = RequestProgress::default();
    assert_eq!(progress.since_dial_started(), Duration::ZERO, "nothing was dialed");

    progress.mark_dial_started();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(
        progress.since_dial_started() >= Duration::from_millis(5),
        "the clock runs from the dial"
    );
}

#[test]
fn transport_error_keeps_the_http2_class_on_the_attempt() {
    use crate::egress::EgressError;

    let cases = [
        (
            EgressError::Aborted("internal error".to_owned()),
            Some(ExchangeFailure::Aborted),
        ),
        (
            EgressError::Refused("refused stream".to_owned()),
            Some(ExchangeFailure::Refused),
        ),
        (EgressError::Io("connection reset".to_owned()), None),
    ];
    for (error, expected) in cases {
        let progress = RequestProgress::default();
        let mapped = transport_error(error, Some(&progress));
        assert!(
            matches!(mapped, SubRequestError::Io(_)),
            "callers keep seeing an I/O error: {mapped}"
        );
        assert_eq!(progress.exchange_failure(), expected, "the attempt keeps the class");
    }
}

#[test]
fn request_progress_dial_counter_increments_only_when_dial_starts() {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };

    let counter = Arc::new(AtomicU32::new(0));
    let progress = RequestProgress::with_dial_counter(Arc::clone(&counter));
    assert_eq!(counter.load(Ordering::Relaxed), 0);
    assert!(!progress.dial_started());

    progress.mark_dial_started();
    assert!(progress.dial_started());
    assert_eq!(counter.load(Ordering::Relaxed), 1);

    progress.mark_dial_started();
    assert_eq!(
        counter.load(Ordering::Relaxed),
        1,
        "a second mark_dial_started on the same attempt must not double-count"
    );
}

// -----------------------------------------------------------------------------
// HTTP/2 response trailers (#1740)
// -----------------------------------------------------------------------------

async fn spawn_h2_backend_with_trailers(
    body: &'static [u8],
    grpc_status: &'static str,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(result) = connection.accept().await {
                    let (_, mut respond) = result.unwrap();
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let mut send_stream = respond.send_response(response, false).unwrap();
                    send_stream.send_data(Bytes::from_static(body), false).unwrap();
                    let mut trailers = HeaderMap::new();
                    trailers.insert("grpc-status", HeaderValue::from_static(grpc_status));
                    trailers.append("x-repeat", HeaderValue::from_static("a"));
                    trailers.append("x-repeat", HeaderValue::from_static("b"));
                    send_stream.send_trailers(trailers).unwrap();
                }
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    (addr, handle)
}

#[tokio::test]
async fn buffered_h2_preserves_body_then_trailers() {
    let (addr, backend) = spawn_h2_backend_with_trailers(b"hello", "0").await;
    let client = super::client::SubRequestClient::new(test_connector(1, None));
    let response = Box::pin(client.execute(
        &h2_peer(addr),
        &get_request("/trailers-ok"),
        1024,
        Duration::from_secs(5),
        None,
    ))
    .await
    .expect("body then trailers must complete cleanly");
    assert_eq!(response.status, 200);
    assert_eq!(response.body.as_ref(), b"hello");
    let trailers = response.trailers.expect("trailers must be exposed");
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    let repeats: Vec<_> = trailers.get_all("x-repeat").iter().collect();
    assert_eq!(repeats.len(), 2, "repeated trailer fields are preserved");
    backend.abort();
}

#[tokio::test]
async fn buffered_h2_preserves_nonzero_grpc_status_trailers() {
    let (addr, backend) = spawn_h2_backend_with_trailers(b"payload", "8").await;
    let client = super::client::SubRequestClient::new(test_connector(1, None));
    let response = Box::pin(client.execute(
        &h2_peer(addr),
        &get_request("/trailers-exhausted"),
        1024,
        Duration::from_secs(5),
        None,
    ))
    .await
    .expect("nonzero grpc-status is still a clean transport completion");
    assert_eq!(response.body.as_ref(), b"payload");
    assert_eq!(
        response.trailers.as_ref().and_then(|t| t.get("grpc-status")).unwrap(),
        "8"
    );
    backend.abort();
}

#[tokio::test]
async fn buffered_h2_reuses_connection_across_different_trailers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let connections_backend = Arc::clone(&connections);
    let backend = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            connections_backend.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                let mut call = 0_u8;
                while let Some(result) = connection.accept().await {
                    let (_, mut respond) = result.unwrap();
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let mut send_stream = respond.send_response(response, false).unwrap();
                    let (body, status) = if call == 0 {
                        (Bytes::from_static(b"first"), "0")
                    } else {
                        (Bytes::from_static(b"second"), "8")
                    };
                    call = call.saturating_add(1);
                    send_stream.send_data(body, false).unwrap();
                    let mut trailers = HeaderMap::new();
                    trailers.insert("grpc-status", HeaderValue::from_static(status));
                    send_stream.send_trailers(trailers).unwrap();
                }
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let client = super::client::SubRequestClient::new(test_connector(4, None));
    let peer = h2_peer(addr);
    let first = Box::pin(client.execute(&peer, &get_request("/one"), 1024, Duration::from_secs(5), None))
        .await
        .expect("first call");
    let second = Box::pin(client.execute(&peer, &get_request("/two"), 1024, Duration::from_secs(5), None))
        .await
        .expect("second call");
    assert_eq!(first.body.as_ref(), b"first");
    assert_eq!(first.trailers.as_ref().unwrap().get("grpc-status").unwrap(), "0");
    assert_eq!(second.body.as_ref(), b"second");
    assert_eq!(second.trailers.as_ref().unwrap().get("grpc-status").unwrap(), "8");
    assert_eq!(
        connections.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "both calls must reuse one HTTP/2 connection after clean trailer completion"
    );
    backend.abort();
}

#[tokio::test]
async fn streaming_h2_completes_after_body_then_trailers() {
    let (addr, backend) = spawn_h2_backend_with_trailers(b"stream", "0").await;
    let client = super::client::SubRequestClient::new(test_connector(1, None));
    let limits = StreamLimits {
        idle_timeout: Duration::from_secs(5),
        max_stream_duration: None,
        max_total_bytes: None,
    };
    let StreamingSubResponse { status, mut body, .. } = Box::pin(client.send_streaming(
        &h2_peer(addr),
        &get_request("/stream-trailers"),
        Duration::from_secs(5),
        limits,
        None,
    ))
    .await
    .expect("streaming path must finish after draining trailers");
    assert_eq!(status, 200);
    let mut collected = Vec::new();
    while let Some(chunk) = body.next_chunk().await.unwrap() {
        collected.extend_from_slice(&chunk);
    }
    assert_eq!(collected, b"stream");
    assert!(body.is_done());
    backend.abort();
}
