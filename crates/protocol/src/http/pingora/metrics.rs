// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Prometheus metrics: recorder installation, metric recording for the HTTP
//! and upstream paths, config-reload counters, and scrape rendering.
//!
//! Every recorder guards on `is_recorder_installed`, so recording stays a
//! cheap no-op until the exporter is installed. Label emission then takes one
//! of two shapes: the default, all-enabled configuration keeps the
//! static-label macro form so it emits exactly the series it did before label
//! selection existed, while disabling a dimension drops it from the emitted
//! labels (`selected_labels` builds the reduced set for the multi-label
//! metrics; the single-label recorders check the flag inline).
//!
//! The request, body, error and upstream recorders are driven by a
//! backend's data path. A build with no backend compiles them but calls
//! none, which the module-level expectation below accounts for; a new
//! backend adds its feature to that `not(...)` list.

#![cfg_attr(
    not(any(feature = "pingora", feature = "hyper")),
    expect(dead_code, reason = "the recording surface is only driven by a backend's data path")
)]

use std::sync::OnceLock;

use metrics::{Label, SharedString, counter, gauge, histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use praxis_core::config::{MetricLabel, MetricLabelsConfig};

// -----------------------------------------------------------------------------
// Metric Names
// -----------------------------------------------------------------------------

/// Counter for completed HTTP requests.
const HTTP_REQUESTS_TOTAL: &str = "praxis_http_requests_total";

/// Histogram for HTTP request duration in seconds.
const HTTP_REQUEST_DURATION_SECONDS: &str = "praxis_http_request_duration_seconds";

/// Histogram for HTTP request body size in bytes.
const HTTP_REQUEST_BODY_BYTES: &str = "praxis_http_request_body_bytes";

/// Histogram for HTTP response body size in bytes.
const HTTP_RESPONSE_BODY_BYTES: &str = "praxis_http_response_body_bytes";

/// Gauge for in-flight HTTP requests per listener.
///
/// Each active request holds an RAII guard for its lifetime, so the
/// decrement runs on every terminal path, including client aborts and
/// reset HTTP/2 streams. TCP connections are tracked separately by
/// [`TCP_ACTIVE_CONNECTIONS`].
const HTTP_ACTIVE_REQUESTS: &str = "praxis_http_active_requests";

/// Gauge for open TCP sessions per listener.
const TCP_ACTIVE_CONNECTIONS: &str = "praxis_tcp_active_connections";

/// Counter for connections rejected by overload protection.
const OVERLOAD_REJECTS_TOTAL: &str = "praxis_overload_rejects_total";

/// Gauge for smoothed overload pressure, from 0 to 1, per resource.
const OVERLOAD_PRESSURE: &str = "praxis_overload_pressure";

/// Gauge for engaged overload actions. 1 when an action is engaged, 0 when not.
const OVERLOAD_ACTION: &str = "praxis_overload_action";

/// Gauge for file descriptors the process holds open.
const PROCESS_OPEN_FDS: &str = "praxis_process_open_fds";

/// Gauge for the process's open file descriptor limit.
const PROCESS_MAX_FDS: &str = "praxis_process_max_fds";

/// Counter for requests sent to upstream endpoints.
const UPSTREAM_REQUESTS_TOTAL: &str = "praxis_upstream_requests_total";

/// Histogram for upstream connect duration in seconds.
const UPSTREAM_CONNECT_DURATION_SECONDS: &str = "praxis_upstream_connect_duration_seconds";

/// Counter for upstream connect failures.
const UPSTREAM_CONNECT_FAILURES_TOTAL: &str = "praxis_upstream_connect_failures_total";

/// Counter for upstream connect-failure retries.
const UPSTREAM_RETRIES_TOTAL: &str = "praxis_upstream_retries_total";

/// Counter for initial and retry attempts, including failed connects.
const UPSTREAM_ATTEMPTS_TOTAL: &str = "praxis_upstream_attempts_total";

/// Counter for completed requests that started at least one retry.
const HTTP_RETRIED_REQUESTS_TOTAL: &str = "praxis_http_retried_requests_total";

/// Gauge for healthy endpoints per cluster.
const UPSTREAM_HEALTHY_ENDPOINTS: &str = "praxis_upstream_healthy_endpoints";

/// Gauge for total endpoints per cluster.
const UPSTREAM_TOTAL_ENDPOINTS: &str = "praxis_upstream_total_endpoints";

/// Counter for endpoint health state transitions.
const UPSTREAM_HEALTH_TRANSITIONS_TOTAL: &str = "praxis_upstream_health_transitions_total";

/// Counter for config reload attempts.
const CONFIG_RELOAD_TOTAL: &str = "praxis_config_reload_total";

/// Counter for startup namespace-migration executions per service.
const SERVICE_PROVISION_TOTAL: &str = "praxis_service_provision_total";

/// Histogram for startup namespace-migration duration in seconds.
const SERVICE_PROVISION_DURATION_SECONDS: &str = "praxis_service_provision_duration_seconds";

/// Counter for service `create` invocations across startup and reload.
const SERVICE_STARTUP_TOTAL: &str = "praxis_service_startup_total";

/// Histogram for service `create` duration in seconds.
const SERVICE_STARTUP_DURATION_SECONDS: &str = "praxis_service_startup_duration_seconds";

/// Counter for reloads that reused an unchanged live service instance.
const SERVICE_REUSED_TOTAL: &str = "praxis_service_reused_total";

/// Counter for reloads rejected per service by the overlap cap or a
/// restart-only transition.
const SERVICE_RESTART_BLOCKED_TOTAL: &str = "praxis_service_restart_blocked_total";

/// Counter for completed service retirements by stop outcome.
const SERVICE_STOPPED_TOTAL: &str = "praxis_service_stopped_total";

/// Gauge for a service's currently draining (retiring) instances.
const SERVICE_DRAINING_INSTANCES: &str = "praxis_service_draining_instances";

/// Gauge for a service's retired instances abandoned by an exhausted stop
/// budget while leases were outstanding.
const SERVICE_ABANDONED_INSTANCES: &str = "praxis_service_abandoned_instances";

/// Gauge for a live service's current health state; `1` on the current
/// `(state, stale)` series, `0` on the others.
const SERVICE_HEALTH_STATE: &str = "praxis_service_health_state";

/// Gauge for unix timestamp of last successful config reload.
const CONFIG_RELOAD_LAST_SUCCESS_TIMESTAMP: &str = "praxis_config_reload_last_success_timestamp";

/// Counter for proxy errors not already counted by a dedicated metric.
const ERRORS_TOTAL: &str = "praxis_errors_total";

// -----------------------------------------------------------------------------
// Label Values
// -----------------------------------------------------------------------------

/// Error type: a filter rejected the request.
pub(crate) const ERROR_TYPE_FILTER_REJECT: &str = "filter_reject";

/// Error type: an upstream connect, read or write timed out.
pub(crate) const ERROR_TYPE_TIMEOUT: &str = "timeout";

/// Error type: the upstream could not be reached.
pub(crate) const ERROR_TYPE_UPSTREAM_UNAVAILABLE: &str = "upstream_unavailable";

/// Error type: the upstream was reached but the exchange failed.
pub(crate) const ERROR_TYPE_UPSTREAM_PROTOCOL: &str = "upstream_protocol";

/// Error type: the downstream client connection failed.
pub(crate) const ERROR_TYPE_DOWNSTREAM: &str = "downstream";

/// Error type: an internal proxy fault.
pub(crate) const ERROR_TYPE_INTERNAL: &str = "internal";

/// Overload reject reason: process memory pressure.
pub(crate) const OVERLOAD_REASON_MEMORY: &str = "memory";

/// Overload reject reason: process-wide connection limit.
pub(crate) const OVERLOAD_REASON_GLOBAL_CONNECTIONS: &str = "global_connections";

/// Overload reject reason: per-listener connection limit.
pub(crate) const OVERLOAD_REASON_LISTENER_CONNECTIONS: &str = "listener_connections";

/// Overload reject reason: open file descriptors near the process limit.
pub(crate) const OVERLOAD_REASON_FILE_DESCRIPTORS: &str = "file_descriptors";

/// Retry result: connect eventually succeeded after at least one retry.
pub(crate) const RETRY_RESULT_SUCCESS: &str = "success";

/// Retry result: retries gave up or were exhausted.
pub(crate) const RETRY_RESULT_EXHAUSTED: &str = "exhausted";

/// Health transition result: endpoint became healthy.
pub(crate) const HEALTH_RESULT_HEALTHY: &str = "healthy";

/// Health transition result: endpoint became unhealthy.
pub(crate) const HEALTH_RESULT_UNHEALTHY: &str = "unhealthy";

/// Config reload result: success.
pub(crate) const RELOAD_RESULT_SUCCESS: &str = "success";

/// Config reload result: failure.
pub(crate) const RELOAD_RESULT_FAILURE: &str = "failure";

// -----------------------------------------------------------------------------
// Histogram Buckets
// -----------------------------------------------------------------------------

/// Histogram bucket upper bounds for HTTP body sizes in bytes.
///
/// `PrometheusBuilder` has no default buckets: a metric with no bucket
/// override renders as a summary of quantiles rather than a bucketed
/// histogram. Setting these byte-scaled bounds is what makes the body-size
/// metrics true histograms.
const BODY_SIZE_BUCKETS_BYTES: &[f64] = &[
    64.0,
    256.0,
    1_024.0,
    4_096.0,
    16_384.0,
    65_536.0,
    262_144.0,
    1_048_576.0,
    10_485_760.0,
];

/// Histogram bucket upper bounds for service durations (startup migrations
/// and `create` calls) in seconds, spanning fast in-process starts through
/// the default 30s startup deadline.
const SERVICE_DURATION_BUCKETS_SECONDS: &[f64] = &[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

// -----------------------------------------------------------------------------
// Recorder Installation
// -----------------------------------------------------------------------------

/// Global handle to the Prometheus exporter.
static PROMETHEUS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

/// Label dimensions to emit, installed once at startup.
static LABEL_CONFIG: OnceLock<MetricLabelsConfig> = OnceLock::new();

/// The default label set: every dimension at `MetricLabel::default_on`, used
/// as the fallback before install.
static DEFAULT_LABELS: OnceLock<MetricLabelsConfig> = OnceLock::new();

/// Install the label dimensions to emit.
///
/// Must be called once during startup, before any metric is recorded.
/// Later calls are ignored: a gauge guard acquired before a change and
/// released after it would increment one series and decrement another.
pub fn install_metric_labels(labels: MetricLabelsConfig) {
    let _existing = LABEL_CONFIG.set(labels);
}

/// The installed label dimensions, falling back to the default set.
pub(crate) fn metric_labels() -> &'static MetricLabelsConfig {
    LABEL_CONFIG
        .get()
        .unwrap_or_else(|| DEFAULT_LABELS.get_or_init(MetricLabelsConfig::default))
}

/// Build a label set, dropping the dimensions that are turned off.
///
/// Only reached when the configured dimensions differ from the default set;
/// the default path uses the static-label macro form.
fn selected_labels(pairs: &[(&'static str, Option<SharedString>)]) -> Vec<Label> {
    pairs
        .iter()
        .filter_map(|(name, value)| value.clone().map(|value| Label::new(*name, value)))
        .collect()
}

/// The value for a dimension, or `None` when that dimension is disabled.
fn label_if(enabled: bool, value: SharedString) -> Option<SharedString> {
    enabled.then_some(value)
}

/// Install the global Prometheus metrics recorder.
///
/// Must be called exactly once during server startup. Subsequent
/// calls are no-ops and return the existing handle.
///
/// # Panics
///
/// Panics if the global recorder cannot be installed (another
/// recorder was already set by a different subsystem).
pub fn install_prometheus_recorder() -> &'static PrometheusHandle {
    #[expect(
        clippy::expect_used,
        reason = "recorder installation is a one-time startup operation"
    )]
    PROMETHEUS_HANDLE.get_or_init(|| {
        PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Full(HTTP_REQUEST_BODY_BYTES.to_owned()),
                BODY_SIZE_BUCKETS_BYTES,
            )
            .expect("body request histogram buckets must be non-empty")
            .set_buckets_for_metric(
                Matcher::Full(HTTP_RESPONSE_BODY_BYTES.to_owned()),
                BODY_SIZE_BUCKETS_BYTES,
            )
            .expect("body response histogram buckets must be non-empty")
            .set_buckets_for_metric(
                Matcher::Full(SERVICE_PROVISION_DURATION_SECONDS.to_owned()),
                SERVICE_DURATION_BUCKETS_SECONDS,
            )
            .expect("service provision histogram buckets must be non-empty")
            .set_buckets_for_metric(
                Matcher::Full(SERVICE_STARTUP_DURATION_SECONDS.to_owned()),
                SERVICE_DURATION_BUCKETS_SECONDS,
            )
            .expect("service startup histogram buckets must be non-empty")
            .install_recorder()
            .expect("failed to install Prometheus recorder")
    })
}

/// Render all collected metrics in Prometheus text exposition format.
///
/// Returns `None` if the recorder has not been installed.
pub fn render_prometheus() -> Option<String> {
    PROMETHEUS_HANDLE.get().map(PrometheusHandle::render)
}

/// Returns `true` if the Prometheus recorder has been installed.
pub(crate) fn is_recorder_installed() -> bool {
    PROMETHEUS_HANDLE.get().is_some()
}

// -----------------------------------------------------------------------------
// Stats snapshot (`GET /api/stats`)
// -----------------------------------------------------------------------------

/// Parsed operational counters for [`collect_stats_metrics`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StatsMetricsSnapshot {
    /// In-flight HTTP requests per listener (`praxis_http_active_requests`).
    pub http_active_by_listener: std::collections::HashMap<String, u64>,
    /// Aggregate in-flight HTTP requests when the listener label is disabled.
    pub http_active_aggregate: Option<u64>,
    /// Open TCP sessions per listener (`praxis_tcp_active_connections`).
    pub tcp_active_by_listener: std::collections::HashMap<String, u64>,
    /// Aggregate open TCP sessions when the listener label is disabled.
    pub tcp_active_aggregate: Option<u64>,
    /// Aggregate live UDP flows when the listener label is disabled.
    #[cfg(feature = "udp-proxy")]
    pub udp_active_aggregate: Option<u64>,
    /// Live UDP flows per listener (`praxis_udp_active_sessions`).
    #[cfg(feature = "udp-proxy")]
    pub udp_active_by_listener: std::collections::HashMap<String, u64>,
    /// Upstream requests grouped by cluster (`praxis_upstream_requests_total`).
    pub upstream_requests_by_cluster: std::collections::HashMap<String, u64>,
    /// Aggregate upstream requests when the cluster label is disabled.
    pub upstream_requests_aggregate: Option<u64>,
    /// Upstream connect failures grouped by cluster.
    pub connect_failures_by_cluster: std::collections::HashMap<String, u64>,
    /// Aggregate upstream connect failures when the cluster label is disabled.
    pub connect_failures_aggregate: Option<u64>,
}

/// Extract operational counters needed by `/api/stats` from Prometheus text.
pub fn collect_stats_metrics(prometheus_text: &str) -> StatsMetricsSnapshot {
    let mut snapshot = StatsMetricsSnapshot::default();
    for line in prometheus_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, labels, value)) = parse_prometheus_sample(line) {
            match name {
                HTTP_ACTIVE_REQUESTS => snapshot.record_http_active(&labels, value),
                TCP_ACTIVE_CONNECTIONS => snapshot.record_tcp_active(&labels, value),
                #[cfg(feature = "udp-proxy")]
                "praxis_udp_active_sessions" => record_by_listener(
                    &mut snapshot.udp_active_by_listener,
                    &mut snapshot.udp_active_aggregate,
                    &labels,
                    value,
                ),
                UPSTREAM_REQUESTS_TOTAL => snapshot.add_upstream_requests(&labels, value),
                UPSTREAM_CONNECT_FAILURES_TOTAL => snapshot.add_connect_failures(&labels, value),
                _ => {},
            }
        }
    }
    snapshot
}

impl StatsMetricsSnapshot {
    /// Record an HTTP active-requests gauge sample.
    fn record_http_active(&mut self, labels: &std::collections::HashMap<String, String>, value: u64) {
        record_by_listener(
            &mut self.http_active_by_listener,
            &mut self.http_active_aggregate,
            labels,
            value,
        );
    }

    /// Record a TCP active-connections gauge sample.
    fn record_tcp_active(&mut self, labels: &std::collections::HashMap<String, String>, value: u64) {
        record_by_listener(
            &mut self.tcp_active_by_listener,
            &mut self.tcp_active_aggregate,
            labels,
            value,
        );
    }

    /// Accumulate an upstream-requests counter sample.
    fn add_upstream_requests(&mut self, labels: &std::collections::HashMap<String, String>, value: u64) {
        accumulate_by_cluster(
            &mut self.upstream_requests_by_cluster,
            &mut self.upstream_requests_aggregate,
            labels,
            value,
        );
    }

    /// Accumulate an upstream connect-failures counter sample.
    fn add_connect_failures(&mut self, labels: &std::collections::HashMap<String, String>, value: u64) {
        accumulate_by_cluster(
            &mut self.connect_failures_by_cluster,
            &mut self.connect_failures_aggregate,
            labels,
            value,
        );
    }
}

/// Record a by-listener gauge sample: keyed by the `listener` label, or the
/// aggregate when the label is absent.
fn record_by_listener(
    by_listener: &mut std::collections::HashMap<String, u64>,
    aggregate: &mut Option<u64>,
    labels: &std::collections::HashMap<String, String>,
    value: u64,
) {
    match labels.get("listener") {
        Some(listener) => {
            by_listener.insert(listener.clone(), value);
        },
        None => *aggregate = Some(value),
    }
}

/// Accumulate a by-cluster counter sample: added to the `cluster` label's
/// running total, or to the aggregate when the label is absent.
fn accumulate_by_cluster(
    by_cluster: &mut std::collections::HashMap<String, u64>,
    aggregate: &mut Option<u64>,
    labels: &std::collections::HashMap<String, String>,
    value: u64,
) {
    match labels.get("cluster") {
        Some(cluster) => {
            *by_cluster.entry(cluster.clone()).or_insert(0) += value;
        },
        None => *aggregate = Some(aggregate.unwrap_or(0) + value),
    }
}

// -----------------------------------------------------------------------------
// Prometheus Text Parsing
// -----------------------------------------------------------------------------

/// Parsed Prometheus sample: metric name, label map, and integer value.
type PrometheusSample<'a> = (&'a str, std::collections::HashMap<String, String>, u64);

/// Parse one Prometheus text sample line into metric name, labels, and value.
fn parse_prometheus_sample(line: &str) -> Option<PrometheusSample<'_>> {
    let (name_and_labels, value_str) = line.rsplit_once(' ')?;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "Prometheus counter/gauge values are non-negative integers"
    )]
    let value = {
        let parsed = value_str.parse::<f64>().ok()?;
        parsed.round() as u64
    };
    let (name, labels) = if let Some((name, label_blob)) = name_and_labels.split_once('{') {
        let label_blob = label_blob.strip_suffix('}')?;
        (name, parse_prometheus_labels(label_blob))
    } else {
        (name_and_labels, std::collections::HashMap::new())
    };
    Some((name, labels, value))
}

/// Parse `{key="value",...}` label sets from Prometheus text exposition.
///
/// Splits on commas only outside double-quoted values so embedded commas in
/// label values parse correctly.
fn parse_prometheus_labels(input: &str) -> std::collections::HashMap<String, String> {
    let mut labels = std::collections::HashMap::new();
    let mut rest = input.trim();
    while !rest.is_empty() {
        let (pair, tail) = split_prometheus_label_pair(rest);
        if let Some((key, value)) = parse_prometheus_label_pair(pair) {
            labels.insert(key, value);
        }
        rest = tail;
    }
    labels
}

/// Split one `key="value"` pair from the head of a label-set fragment.
fn split_prometheus_label_pair(input: &str) -> (&str, &str) {
    let bytes = input.as_bytes();
    let mut in_quotes = false;
    for (index, byte) in bytes.iter().enumerate() {
        match *byte {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                let head = input.get(..index).unwrap_or(input);
                let tail = input.get(index + 1..).unwrap_or("").trim_start();
                return (head, tail);
            },
            _ => {},
        }
    }
    (input, "")
}

/// Parse one `key="value"` pair from a Prometheus label set fragment.
fn parse_prometheus_label_pair(pair: &str) -> Option<(String, String)> {
    let (key, value) = pair.split_once('=')?;
    let value = value.strip_prefix('"')?.strip_suffix('"')?;
    Some((key.to_owned(), value.to_owned()))
}

// -----------------------------------------------------------------------------
// Status & Method Labels
// -----------------------------------------------------------------------------

/// Map an HTTP status code to its class label (`"1xx"`, `"2xx"`, etc.).
///
/// Returns `"unknown"` for zero (no response written) or codes
/// outside the 100–599 range.
///
/// ```
/// use praxis_protocol::http::pingora::metrics::status_class;
///
/// assert_eq!(status_class(200), "2xx");
/// assert_eq!(status_class(404), "4xx");
/// assert_eq!(status_class(0), "unknown");
/// ```
pub fn status_class(code: u16) -> &'static str {
    match code {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "unknown",
    }
}

/// Map an HTTP status code to its bounded `status_code` label value.
///
/// The codes Praxis returns from its own filters each keep their own value;
/// anything else collapses to the class [`status_class`] would give it.
///
/// ```
/// use praxis_protocol::http::pingora::metrics::status_code_label;
///
/// assert_eq!(status_code_label(429), "429");
/// assert_eq!(status_code_label(418), "4xx");
/// assert_eq!(status_code_label(200), "2xx");
/// ```
pub fn status_code_label(code: u16) -> &'static str {
    match code {
        400 => "400",
        401 => "401",
        403 => "403",
        404 => "404",
        405 => "405",
        413 => "413",
        429 => "429",
        500 => "500",
        502 => "502",
        503 => "503",
        504 => "504",
        other => status_class(other),
    }
}

/// Map an HTTP method to a bounded label value.
///
/// Returns the method string for the nine standard methods
/// defined in [RFC 9110]; all others collapse to `"OTHER"`.
///
/// ```
/// use praxis_protocol::http::pingora::metrics::method_label;
///
/// assert_eq!(method_label("GET"), "GET");
/// assert_eq!(method_label("PURGE"), "OTHER");
/// ```
///
/// [RFC 9110]: https://datatracker.ietf.org/doc/html/rfc9110#section-9.1
pub fn method_label(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "CONNECT" => "CONNECT",
        _ => "OTHER",
    }
}

// -----------------------------------------------------------------------------
// Request Metrics
// -----------------------------------------------------------------------------

/// Labels for a completed HTTP request.
///
/// Static labels (`method`, `status_class`) use `&'static str`;
/// `cluster` and `route` are dynamic [`SharedString`] values.
///
/// [`SharedString`]: ::metrics::SharedString
pub(crate) struct RequestMetricLabels {
    /// Cluster name or `"none"`.
    pub cluster: SharedString,
    /// HTTP method (e.g. `"GET"`).
    pub method: &'static str,
    /// Route path-match pattern or `"unknown"`.
    pub route: SharedString,
    /// Status class (e.g. `"2xx"`).
    pub status_class: &'static str,
    /// Bounded status code (e.g. `"429"`), emitted only when opted in.
    pub status_code: &'static str,
}

/// Build the enabled subset of the request-metric labels.
///
/// Returns the counter's labels first, then the duration metric's. They differ
/// only by `status_code`, which the duration metric never carries.
///
/// Takes the selection as an argument rather than reading the installed one,
/// so the label choice can be unit-tested without installing a recorder.
fn selected_request_labels(selected: &MetricLabelsConfig, labels: RequestMetricLabels) -> (Vec<Label>, Vec<Label>) {
    let shared = [
        (
            "method",
            label_if(
                selected.is_enabled(MetricLabel::Method),
                SharedString::const_str(labels.method),
            ),
        ),
        (
            "status_class",
            label_if(
                selected.is_enabled(MetricLabel::StatusClass),
                SharedString::const_str(labels.status_class),
            ),
        ),
        ("route", label_if(selected.is_enabled(MetricLabel::Route), labels.route)),
        (
            "cluster",
            label_if(selected.is_enabled(MetricLabel::Cluster), labels.cluster),
        ),
    ];
    let duration = selected_labels(&shared);
    let mut request = duration.clone();
    if selected.is_enabled(MetricLabel::StatusCode) {
        request.push(Label::new("status_code", SharedString::const_str(labels.status_code)));
    }
    (request, duration)
}

/// Record HTTP request metrics for a completed request.
pub(crate) fn record_request_metrics(labels: RequestMetricLabels, duration_secs: f64) {
    if !is_recorder_installed() {
        return;
    }
    let selected = metric_labels();
    if !selected.default_set() {
        let (request, duration) = selected_request_labels(selected, labels);
        counter!(HTTP_REQUESTS_TOTAL, request).increment(1);
        histogram!(HTTP_REQUEST_DURATION_SECONDS, duration).record(duration_secs);
        return;
    }
    record_request_metrics_all_labels(labels, duration_secs);
}

/// Record request metrics with the full default label set.
///
/// Kept on the static-label macro form so the default configuration emits
/// exactly the series it did before label selection existed.
fn record_request_metrics_all_labels(labels: RequestMetricLabels, duration_secs: f64) {
    let cluster = labels.cluster;
    let route = labels.route;
    counter!(
        HTTP_REQUESTS_TOTAL,
        "method" => labels.method,
        "status_class" => labels.status_class,
        "route" => route.clone(),
        "cluster" => cluster.clone()
    )
    .increment(1);
    histogram!(
        HTTP_REQUEST_DURATION_SECONDS,
        "method" => labels.method,
        "status_class" => labels.status_class,
        "route" => route,
        "cluster" => cluster
    )
    .record(duration_secs);
}

// -----------------------------------------------------------------------------
// Body-Size Metrics
// -----------------------------------------------------------------------------

/// Build the enabled subset of the body-size histogram labels.
///
/// Takes the selection as an argument rather than reading the installed one,
/// so the label choice can be unit-tested without installing a recorder.
fn selected_body_labels(
    selected: &MetricLabelsConfig,
    method: &'static str,
    status_class: &'static str,
    cluster: SharedString,
) -> Vec<Label> {
    let pairs = [
        (
            "method",
            label_if(
                selected.is_enabled(MetricLabel::Method),
                SharedString::const_str(method),
            ),
        ),
        (
            "status_class",
            label_if(
                selected.is_enabled(MetricLabel::StatusClass),
                SharedString::const_str(status_class),
            ),
        ),
        ("cluster", label_if(selected.is_enabled(MetricLabel::Cluster), cluster)),
    ];
    selected_labels(&pairs)
}

/// Record body-size histograms with the full default label set.
fn record_body_size_all_labels(
    method: &'static str,
    status_class: &'static str,
    cluster: SharedString,
    request_bytes: f64,
    response_bytes: f64,
) {
    histogram!(
        HTTP_REQUEST_BODY_BYTES,
        "method" => method,
        "status_class" => status_class,
        "cluster" => cluster.clone()
    )
    .record(request_bytes);
    histogram!(
        HTTP_RESPONSE_BODY_BYTES,
        "method" => method,
        "status_class" => status_class,
        "cluster" => cluster
    )
    .record(response_bytes);
}

/// Record HTTP request and response body size histograms.
pub(crate) fn record_body_size_metrics(
    method: &'static str,
    status_class: &'static str,
    cluster: SharedString,
    request_body_bytes: u64,
    response_body_bytes: u64,
) {
    if !is_recorder_installed() {
        return;
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "body byte counts as histogram observations; exact integer precision not required"
    )]
    let (request_bytes, response_bytes) = (request_body_bytes as f64, response_body_bytes as f64);

    let selected = metric_labels();
    if !selected.default_set() {
        let emitted = selected_body_labels(selected, method, status_class, cluster);
        histogram!(HTTP_REQUEST_BODY_BYTES, emitted.clone()).record(request_bytes);
        histogram!(HTTP_RESPONSE_BODY_BYTES, emitted).record(response_bytes);
        return;
    }
    record_body_size_all_labels(method, status_class, cluster, request_bytes, response_bytes);
}

// -----------------------------------------------------------------------------
// Active Request Tracking
// -----------------------------------------------------------------------------

/// RAII guard that decrements `praxis_http_active_requests` on drop.
///
/// Acquired once per HTTP request. Pingora owns the request context by
/// value, so the drop runs on every terminal path (including a client
/// abort or an HTTP/2 stream reset, which skip the `logging` callback
/// entirely).
pub struct ActiveRequestGuard {
    /// Listener name label.
    listener: SharedString,
}

impl ActiveRequestGuard {
    /// Increment the gauge and return a guard that decrements on drop.
    pub(crate) fn acquire(listener: SharedString) -> Self {
        if is_recorder_installed() {
            if metric_labels().is_enabled(MetricLabel::Listener) {
                gauge!(HTTP_ACTIVE_REQUESTS, "listener" => listener.clone()).increment(1.0);
            } else {
                gauge!(HTTP_ACTIVE_REQUESTS).increment(1.0);
            }
        }
        Self { listener }
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        if is_recorder_installed() {
            if metric_labels().is_enabled(MetricLabel::Listener) {
                gauge!(HTTP_ACTIVE_REQUESTS, "listener" => self.listener.clone()).decrement(1.0);
            } else {
                gauge!(HTTP_ACTIVE_REQUESTS).decrement(1.0);
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Error Classification
// -----------------------------------------------------------------------------

/// Record a proxy error.
///
/// Counted once per request, from the logging hook. Overload rejections and
/// upstream connect failures have dedicated counters and are not repeated
/// here; this counter covers the causes those miss.
pub(crate) fn record_error(error_type: &'static str) {
    if !is_recorder_installed() {
        return;
    }
    counter!(ERRORS_TOTAL, "type" => error_type).increment(1);
}

/// Classify a Pingora error into a bounded `type` label value.
///
/// Connect failures map to `upstream_unavailable` and are also counted by
/// `praxis_upstream_connect_failures_total`; the overlap is deliberate so
/// that `praxis_errors_total` is a complete error denominator on its own.
#[cfg(feature = "pingora")]
pub(crate) fn error_type_for(etype: &::pingora_core::ErrorType, source: &::pingora_core::ErrorSource) -> &'static str {
    use ::pingora_core::ErrorSource::{Downstream, Internal, Unset};

    if matches!(source, Downstream) {
        return ERROR_TYPE_DOWNSTREAM;
    }
    if is_timeout(etype) {
        return ERROR_TYPE_TIMEOUT;
    }
    if is_unreachable(etype) {
        return ERROR_TYPE_UPSTREAM_UNAVAILABLE;
    }
    if matches!(source, Internal | Unset) {
        return ERROR_TYPE_INTERNAL;
    }
    ERROR_TYPE_UPSTREAM_PROTOCOL
}

/// Whether the error is a connect, handshake, read or write timeout.
#[cfg(feature = "pingora")]
fn is_timeout(etype: &::pingora_core::ErrorType) -> bool {
    use ::pingora_core::ErrorType::{ConnectTimedout, ReadTimedout, TLSHandshakeTimedout, WriteTimedout};

    matches!(
        etype,
        ConnectTimedout | TLSHandshakeTimedout | ReadTimedout | WriteTimedout
    )
}

/// Whether the error means the upstream was never reached.
#[cfg(feature = "pingora")]
fn is_unreachable(etype: &::pingora_core::ErrorType) -> bool {
    use ::pingora_core::ErrorType::{BindError, ConnectError, ConnectNoRoute, ConnectRefused, SocketError};

    matches!(
        etype,
        ConnectRefused | ConnectNoRoute | ConnectError | BindError | SocketError
    )
}

// -----------------------------------------------------------------------------
// Overload Rejections
// -----------------------------------------------------------------------------

/// Record an overload rejection.
pub(crate) fn record_overload_reject(reason: &'static str) {
    if !is_recorder_installed() {
        return;
    }
    counter!(OVERLOAD_REJECTS_TOTAL, "reason" => reason).increment(1);
}

/// Publish one resource's smoothed overload pressure, from 0 to 1.
pub fn set_overload_pressure(resource: &'static str, pressure: f64, server: u64) {
    if !is_recorder_installed() {
        return;
    }
    gauge!(OVERLOAD_PRESSURE, "resource" => resource, "server" => server.to_string()).set(pressure);
}

/// Publish whether a protective overload action is currently engaged.
pub fn set_overload_action(action: &'static str, engaged: bool, server: u64) {
    if !is_recorder_installed() {
        return;
    }
    gauge!(OVERLOAD_ACTION, "action" => action, "server" => server.to_string()).set(if engaged { 1.0 } else { 0.0 });
}

/// Publish a file descriptor usage sample as the
/// `praxis_process_open_fds` and `praxis_process_max_fds` gauges.
pub fn set_process_fd_gauges(usage: praxis_core::fd::FdUsage) {
    if !is_recorder_installed() {
        return;
    }
    #[expect(clippy::cast_precision_loss, reason = "descriptor counts fit f64 exactly below 2^53")]
    {
        gauge!(PROCESS_OPEN_FDS).set(usage.open as f64);
        gauge!(PROCESS_MAX_FDS).set(usage.limit as f64);
    }
}

// -----------------------------------------------------------------------------
// Upstream Metrics
// -----------------------------------------------------------------------------

/// Record upstream connect duration for a cluster.
pub(crate) fn record_upstream_connect_duration(cluster: SharedString, duration_secs: f64) {
    if !is_recorder_installed() {
        return;
    }
    if metric_labels().is_enabled(MetricLabel::Cluster) {
        histogram!(UPSTREAM_CONNECT_DURATION_SECONDS, "cluster" => cluster).record(duration_secs);
    } else {
        histogram!(UPSTREAM_CONNECT_DURATION_SECONDS).record(duration_secs);
    }
}

/// Build the enabled subset of the upstream-request counter labels.
///
/// Takes the selection as an argument rather than reading the installed one,
/// so the label choice can be unit-tested without installing a recorder.
fn selected_upstream_labels(
    selected: &MetricLabelsConfig,
    cluster: SharedString,
    endpoint: SharedString,
    status_class: &'static str,
) -> Vec<Label> {
    let pairs = [
        ("cluster", label_if(selected.is_enabled(MetricLabel::Cluster), cluster)),
        (
            "endpoint",
            label_if(selected.is_enabled(MetricLabel::Endpoint), endpoint),
        ),
        (
            "status_class",
            label_if(
                selected.is_enabled(MetricLabel::StatusClass),
                SharedString::const_str(status_class),
            ),
        ),
    ];
    selected_labels(&pairs)
}

/// Record a request that reached an upstream endpoint.
///
/// Counted once per request, from the logging hook, so a request retried
/// across endpoints increments once against the endpoint that answered
/// rather than once per attempt. Requests that never reached an upstream
/// (filter rejections, connect failures) are not counted here.
pub(crate) fn record_upstream_request(cluster: SharedString, endpoint: SharedString, status_class: &'static str) {
    if !is_recorder_installed() {
        return;
    }
    let selected = metric_labels();
    if !selected.default_set() {
        let emitted = selected_upstream_labels(selected, cluster, endpoint, status_class);
        counter!(UPSTREAM_REQUESTS_TOTAL, emitted).increment(1);
        return;
    }
    counter!(
        UPSTREAM_REQUESTS_TOTAL,
        "cluster" => cluster,
        "endpoint" => endpoint,
        "status_class" => status_class
    )
    .increment(1);
}

/// Record an upstream connect failure.
pub(crate) fn record_upstream_connect_failure(cluster: SharedString) {
    if !is_recorder_installed() {
        return;
    }
    if metric_labels().is_enabled(MetricLabel::Cluster) {
        counter!(UPSTREAM_CONNECT_FAILURES_TOTAL, "cluster" => cluster).increment(1);
    } else {
        counter!(UPSTREAM_CONNECT_FAILURES_TOTAL).increment(1);
    }
}

/// Record an upstream connect-failure retry outcome.
pub(crate) fn record_upstream_retry(cluster: SharedString, result: &'static str) {
    if !is_recorder_installed() {
        return;
    }
    if metric_labels().is_enabled(MetricLabel::Cluster) {
        counter!(UPSTREAM_RETRIES_TOTAL, "cluster" => cluster, "result" => result).increment(1);
    } else {
        counter!(UPSTREAM_RETRIES_TOTAL, "result" => result).increment(1);
    }
}

/// Count an HTTP upstream attempt before its connection outcome is known.
pub(crate) fn record_upstream_attempt(cluster: Option<&SharedString>, retry: bool) {
    if !is_recorder_installed() {
        return;
    }
    let attempt = if retry { "retry" } else { "initial" };
    if metric_labels().is_enabled(MetricLabel::Cluster) {
        let cluster = cluster.cloned().unwrap_or_else(cluster_none);
        counter!(UPSTREAM_ATTEMPTS_TOTAL, "cluster" => cluster, "attempt" => attempt).increment(1);
    } else {
        counter!(UPSTREAM_ATTEMPTS_TOTAL, "attempt" => attempt).increment(1);
    }
}

/// Count a retried HTTP request by the status class sent to the client.
pub(crate) fn record_retried_request(cluster: SharedString, status_class: &'static str) {
    if !is_recorder_installed() {
        return;
    }
    let selected = metric_labels();
    let by_cluster = selected.is_enabled(MetricLabel::Cluster);
    let by_status = selected.is_enabled(MetricLabel::StatusClass);
    match (by_cluster, by_status) {
        (true, true) => counter!(HTTP_RETRIED_REQUESTS_TOTAL, "cluster" => cluster, "status_class" => status_class),
        (true, false) => counter!(HTTP_RETRIED_REQUESTS_TOTAL, "cluster" => cluster),
        (false, true) => counter!(HTTP_RETRIED_REQUESTS_TOTAL, "status_class" => status_class),
        (false, false) => counter!(HTTP_RETRIED_REQUESTS_TOTAL),
    }
    .increment(1);
}

// -----------------------------------------------------------------------------
// Upstream Health
// -----------------------------------------------------------------------------

/// Refresh cluster endpoint health gauges.
///
/// The `cluster` label is structural here and is kept even when the
/// `cluster` dimension is disabled: these gauges are keyed by cluster and
/// set (not incremented), so dropping the label would collapse every
/// cluster onto one last-writer-wins series rather than merely lowering
/// cardinality. Disabling `cluster` therefore drops it from the additive
/// cluster metrics (counters and the connect-duration histogram) but not
/// from the per-cluster health gauges.
pub(crate) fn set_upstream_endpoint_gauges(cluster: SharedString, healthy: usize, total: usize) {
    if !is_recorder_installed() {
        return;
    }
    #[expect(clippy::cast_precision_loss, reason = "endpoint counts fit f64 exactly below 2^53")]
    {
        gauge!(UPSTREAM_HEALTHY_ENDPOINTS, "cluster" => cluster.clone()).set(healthy as f64);
        gauge!(UPSTREAM_TOTAL_ENDPOINTS, "cluster" => cluster).set(total as f64);
    }
}

/// Zero health gauges for clusters that lost active health checks on reload.
///
/// Prometheus does not drop series automatically; clearing removed clusters
/// prevents stale `healthy`/`total` values from lingering after config change.
pub fn clear_stale_upstream_health_gauges<'a, P: IntoIterator<Item = &'a str>, C: IntoIterator<Item = &'a str>>(
    previous_health_clusters: P,
    current_health_clusters: C,
) {
    if !is_recorder_installed() {
        return;
    }
    let current: std::collections::HashSet<&str> = current_health_clusters.into_iter().collect();
    for name in previous_health_clusters {
        if !current.contains(name) {
            set_upstream_endpoint_gauges(SharedString::from(name.to_owned()), 0, 0);
        }
    }
}

/// Publish current healthy/total gauges for every cluster in a health registry.
///
/// Seed only before activating probes. Running probe loops own their gauge
/// updates; a concurrent optimistic seed could overwrite a newer probe result.
pub fn seed_upstream_health_gauges(registry: &praxis_core::health::HealthRegistry) {
    if !is_recorder_installed() {
        return;
    }
    for (name, state) in registry.iter() {
        let (healthy, total) = state.endpoint_counts();
        set_upstream_endpoint_gauges(SharedString::from(name.as_ref().to_owned()), healthy, total);
    }
}

/// Record an endpoint health state transition and refresh gauges.
pub(crate) fn record_health_transition(cluster: SharedString, result: &'static str, healthy: usize, total: usize) {
    if !is_recorder_installed() {
        return;
    }
    if metric_labels().is_enabled(MetricLabel::Cluster) {
        counter!(
            UPSTREAM_HEALTH_TRANSITIONS_TOTAL,
            "cluster" => cluster.clone(),
            "result" => result
        )
        .increment(1);
    } else {
        counter!(UPSTREAM_HEALTH_TRANSITIONS_TOTAL, "result" => result).increment(1);
    }
    set_upstream_endpoint_gauges(cluster, healthy, total);
}

/// Count healthy endpoints in a cluster health entry.
pub(crate) fn count_healthy_endpoints(health: &praxis_core::health::ClusterHealthEntry) -> (usize, usize) {
    health.endpoint_counts()
}

// -----------------------------------------------------------------------------
// Config Reload
// -----------------------------------------------------------------------------

/// Record a successful config reload.
pub fn record_config_reload_success() {
    if !is_recorder_installed() {
        return;
    }
    counter!(CONFIG_RELOAD_TOTAL, "result" => RELOAD_RESULT_SUCCESS).increment(1);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    gauge!(CONFIG_RELOAD_LAST_SUCCESS_TIMESTAMP).set(ts);
}

/// Record a failed config reload.
pub fn record_config_reload_failure() {
    if !is_recorder_installed() {
        return;
    }
    counter!(CONFIG_RELOAD_TOTAL, "result" => RELOAD_RESULT_FAILURE).increment(1);
}

// -----------------------------------------------------------------------------
// Service Registry
// -----------------------------------------------------------------------------

/// Record one registry metric event against the `praxis_service_*`
/// counters and histograms.
///
/// This is the observer the embedding server installs on the service
/// registry; labels carry configured service names, static factory ids, and
/// fixed outcome tokens only — never client input, raw error text, or
/// configuration values (SEC-SECRET-LEAK).
#[expect(
    clippy::too_many_lines,
    reason = "one arm per frozen metric family keeps the labels next to their series"
)]
pub fn record_service_event(event: &praxis_filter::service::registry::ServiceMetricEvent<'_>) {
    use praxis_filter::service::registry::ServiceMetricEvent;

    if !is_recorder_installed() {
        return;
    }
    match *event {
        ServiceMetricEvent::Provision {
            service,
            factory,
            success,
            duration_secs,
        } => {
            let result = if success { "success" } else { "failure" };
            counter!(
                SERVICE_PROVISION_TOTAL,
                "service" => service.to_owned(),
                "factory" => factory.to_owned(),
                "result" => result
            )
            .increment(1);
            histogram!(
                SERVICE_PROVISION_DURATION_SECONDS,
                "service" => service.to_owned(),
                "factory" => factory.to_owned()
            )
            .record(duration_secs);
        },
        ServiceMetricEvent::Startup {
            service,
            factory,
            result,
            duration_secs,
        } => {
            counter!(
                SERVICE_STARTUP_TOTAL,
                "service" => service.to_owned(),
                "factory" => factory.to_owned(),
                "result" => result
            )
            .increment(1);
            histogram!(
                SERVICE_STARTUP_DURATION_SECONDS,
                "service" => service.to_owned(),
                "factory" => factory.to_owned()
            )
            .record(duration_secs);
        },
        ServiceMetricEvent::Reused { service, factory } => {
            counter!(SERVICE_REUSED_TOTAL, "service" => service.to_owned(), "factory" => factory.to_owned())
                .increment(1);
        },
        ServiceMetricEvent::RestartBlocked { service, reason } => {
            counter!(SERVICE_RESTART_BLOCKED_TOTAL, "service" => service.to_owned(), "reason" => reason).increment(1);
        },
        ServiceMetricEvent::Stopped {
            service,
            outcome,
            reason,
        } => {
            counter!(
                SERVICE_STOPPED_TOTAL,
                "service" => service.to_owned(),
                "outcome" => outcome,
                "reason" => reason
            )
            .increment(1);
        },
        ServiceMetricEvent::Overlap {
            service,
            draining,
            abandoned,
        } => set_service_overlap_gauges(service, draining, abandoned),
    }
}

/// Publish a service's current overlap counts as the
/// `praxis_service_draining_instances` and `praxis_service_abandoned_instances`
/// gauges.
pub fn set_service_overlap_gauges(service: &str, draining: usize, abandoned: usize) {
    if !is_recorder_installed() {
        return;
    }
    #[expect(clippy::cast_precision_loss, reason = "instance counts fit f64 exactly below 2^53")]
    {
        gauge!(SERVICE_DRAINING_INSTANCES, "service" => service.to_owned()).set(draining as f64);
        gauge!(SERVICE_ABANDONED_INSTANCES, "service" => service.to_owned()).set(abandoned as f64);
    }
}

/// Publish one live service's health-state gauge: `1` on its current
/// `(state, stale)` series, `0` on the others, so a scrape shows the whole
/// state domain per service.
pub fn set_service_health_state(service: &str, ready: bool, stale: bool) {
    if !is_recorder_installed() {
        return;
    }
    let service = SharedString::from(service.to_owned());
    for (state, state_current) in [("ready", ready), ("degraded", !ready)] {
        for (stale_value, stale_current) in [("true", stale), ("false", !stale)] {
            gauge!(
                SERVICE_HEALTH_STATE,
                "service" => service.clone(),
                "state" => state,
                "stale" => stale_value
            )
            .set(f64::from(state_current && stale_current));
        }
    }
}

/// Zero every `praxis_service_health_state` series for `service`, for a
/// service that left the serving snapshot: Prometheus never drops series on
/// its own, so the last `(state, stale)` verdict must be cleared rather
/// than left to linger.
pub fn clear_service_health_state(service: &str) {
    if !is_recorder_installed() {
        return;
    }
    let service = SharedString::from(service.to_owned());
    for state in ["ready", "degraded"] {
        for stale in ["true", "false"] {
            gauge!(
                SERVICE_HEALTH_STATE,
                "service" => service.clone(),
                "state" => state,
                "stale" => stale
            )
            .set(0.0);
        }
    }
}

// -----------------------------------------------------------------------------
// Shared Label Values
// -----------------------------------------------------------------------------

/// [`SharedString`] for the `"none"` cluster label.
///
/// [`SharedString`]: ::metrics::SharedString
pub(crate) fn cluster_none() -> SharedString {
    SharedString::const_str("none")
}

/// [`SharedString`] for the `"unknown"` route label.
///
/// [`SharedString`]: ::metrics::SharedString
pub(crate) fn route_unknown() -> SharedString {
    SharedString::const_str("unknown")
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
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[test]
    fn status_class_1xx() {
        assert_eq!(status_class(100), "1xx", "100 should be 1xx");
        assert_eq!(status_class(199), "1xx", "199 should be 1xx");
    }

    #[test]
    fn status_class_2xx() {
        assert_eq!(status_class(200), "2xx", "200 should be 2xx");
        assert_eq!(status_class(204), "2xx", "204 should be 2xx");
        assert_eq!(status_class(299), "2xx", "299 should be 2xx");
    }

    #[test]
    fn status_class_3xx() {
        assert_eq!(status_class(301), "3xx", "301 should be 3xx");
        assert_eq!(status_class(399), "3xx", "399 should be 3xx");
    }

    #[test]
    fn status_class_4xx() {
        assert_eq!(status_class(400), "4xx", "400 should be 4xx");
        assert_eq!(status_class(404), "4xx", "404 should be 4xx");
        assert_eq!(status_class(499), "4xx", "499 should be 4xx");
    }

    #[test]
    fn status_class_5xx() {
        assert_eq!(status_class(500), "5xx", "500 should be 5xx");
        assert_eq!(status_class(503), "5xx", "503 should be 5xx");
        assert_eq!(status_class(599), "5xx", "599 should be 5xx");
    }

    #[test]
    fn status_class_zero_is_unknown() {
        assert_eq!(status_class(0), "unknown", "0 should be unknown");
    }

    #[test]
    fn status_class_out_of_range_is_unknown() {
        assert_eq!(status_class(600), "unknown", "600 should be unknown");
        assert_eq!(status_class(99), "unknown", "99 should be unknown");
    }

    #[test]
    fn status_code_label_keeps_allowlisted_codes() {
        for code in [400_u16, 401, 403, 404, 405, 413, 429, 500, 502, 503, 504] {
            assert_eq!(
                status_code_label(code),
                code.to_string(),
                "{code} is returned by a filter and must keep its own series"
            );
        }
    }

    #[test]
    fn status_code_label_collapses_everything_else() {
        assert_eq!(status_code_label(200), "2xx", "a success needs no per-code series");
        assert_eq!(status_code_label(301), "3xx", "a redirect needs no per-code series");
        assert_eq!(status_code_label(418), "4xx", "an unlisted 4xx collapses to its class");
        assert_eq!(status_code_label(599), "5xx", "an unlisted 5xx collapses to its class");
    }

    #[test]
    fn status_code_label_stays_bounded() {
        let distinct: std::collections::BTreeSet<&str> = (0_u16..=1000).map(status_code_label).collect();
        assert!(
            distinct.len() <= 17,
            "the dimension must stay bounded, saw {} values: {distinct:?}",
            distinct.len()
        );
    }

    #[test]
    fn status_code_label_agrees_with_status_class() {
        for code in 0_u16..=1000 {
            let label = status_code_label(code);
            let class = status_class(code);
            let consistent = label == class || label.parse::<u16>().map(status_class) == Ok(class);
            assert!(
                consistent,
                "{code} labelled {label} must stay inside class {class}, so the two \
                 dimensions never contradict each other"
            );
        }
    }

    /// Parse a `metrics.labels` block from the YAML an operator would write.
    fn label_settings(yaml: &str) -> MetricLabelsConfig {
        serde_yaml::from_str(yaml).expect("label settings should parse")
    }

    /// A representative set of request labels for the selection tests.
    fn sample_request_labels() -> RequestMetricLabels {
        RequestMetricLabels {
            cluster: SharedString::const_str("backend"),
            method: "GET",
            route: SharedString::const_str("/api*"),
            status_class: "4xx",
            status_code: "429",
        }
    }

    /// The label names in `labels`, in order.
    fn names(labels: &[Label]) -> Vec<&str> {
        labels.iter().map(Label::key).collect()
    }

    #[test]
    fn request_labels_carry_status_code_only_when_turned_on() {
        let (request, duration) =
            selected_request_labels(&label_settings("status_code: true"), sample_request_labels());
        assert_eq!(
            names(&request),
            vec!["method", "status_class", "route", "cluster", "status_code"],
            "the counter should gain the status_code dimension"
        );
        assert_eq!(
            names(&duration),
            vec!["method", "status_class", "route", "cluster"],
            "the duration metric must never carry status_code: it renders as a \
             summary, whose quantiles cannot be aggregated back across a label"
        );
    }

    #[test]
    fn request_labels_omit_status_code_by_default() {
        let (request, duration) = selected_request_labels(&MetricLabelsConfig::default(), sample_request_labels());
        assert_eq!(
            names(&request),
            vec!["method", "status_class", "route", "cluster"],
            "status_code must stay off until it is asked for"
        );
        assert_eq!(names(&duration), names(&request), "both metrics share the default set");
    }

    #[test]
    fn request_labels_drop_the_dimensions_turned_off() {
        let (request, _duration) = selected_request_labels(
            &label_settings("route: false\ncluster: false\nstatus_code: true"),
            sample_request_labels(),
        );
        assert_eq!(
            names(&request),
            vec!["method", "status_class", "status_code"],
            "turning two dimensions off must drop exactly those two"
        );
    }

    #[test]
    fn request_label_values_follow_the_request() {
        let (request, _duration) =
            selected_request_labels(&label_settings("status_code: true"), sample_request_labels());
        let pairs: Vec<(&str, &str)> = request.iter().map(|l| (l.key(), l.value())).collect();
        assert!(
            pairs.contains(&("status_code", "429")),
            "the status_code value should come from the request, got: {pairs:?}"
        );
        assert!(
            pairs.contains(&("status_class", "4xx")),
            "the aggregated class stays alongside it, got: {pairs:?}"
        );
    }

    #[test]
    fn body_labels_ignore_status_code() {
        let emitted = selected_body_labels(
            &label_settings("status_code: true"),
            "GET",
            "4xx",
            SharedString::const_str("backend"),
        );
        assert_eq!(
            names(&emitted),
            vec!["method", "status_class", "cluster"],
            "the body-size histograms do not carry status_code, on or off"
        );
    }

    #[test]
    fn upstream_labels_drop_the_dimensions_turned_off() {
        let emitted = selected_upstream_labels(
            &label_settings("endpoint: false"),
            SharedString::const_str("backend"),
            SharedString::const_str("127.0.0.1:3000"),
            "2xx",
        );
        assert_eq!(
            names(&emitted),
            vec!["cluster", "status_class"],
            "turning endpoint off must drop it from the upstream counter"
        );
    }

    #[test]
    fn upstream_labels_ignore_status_code() {
        let emitted = selected_upstream_labels(
            &label_settings("status_code: true"),
            SharedString::const_str("backend"),
            SharedString::const_str("127.0.0.1:3000"),
            "2xx",
        );
        assert_eq!(
            names(&emitted),
            vec!["cluster", "endpoint", "status_class"],
            "the upstream counter does not carry status_code, on or off"
        );
    }

    #[test]
    fn body_labels_drop_the_dimensions_turned_off() {
        let emitted = selected_body_labels(
            &label_settings("cluster: false"),
            "GET",
            "4xx",
            SharedString::const_str("backend"),
        );
        assert_eq!(
            names(&emitted),
            vec!["method", "status_class"],
            "turning cluster off must drop it from the body-size histograms"
        );
    }

    #[test]
    fn method_label_standard_methods() {
        for m in [
            "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT",
        ] {
            assert_eq!(method_label(m), m, "{m} should pass through");
        }
    }

    #[test]
    fn method_label_custom_methods_collapse_to_other() {
        assert_eq!(method_label("PURGE"), "OTHER", "PURGE should be OTHER");
        assert_eq!(method_label("FOOBAR"), "OTHER", "FOOBAR should be OTHER");
        assert_eq!(method_label(""), "OTHER", "empty should be OTHER");
    }

    #[test]
    fn record_utilities_do_not_panic() {
        record_overload_reject(OVERLOAD_REASON_MEMORY);
        set_overload_pressure("cpu", 0.0, 0);
        set_overload_action("fail_readiness", false, 0);
        record_upstream_connect_failure(cluster_none());
        record_error(ERROR_TYPE_INTERNAL);
        record_upstream_request(cluster_none(), SharedString::const_str("10.0.0.1:80"), "2xx");
        record_upstream_retry(cluster_none(), RETRY_RESULT_SUCCESS);
        record_upstream_connect_duration(cluster_none(), 0.01);
        set_upstream_endpoint_gauges(cluster_none(), 1, 2);
        record_health_transition(cluster_none(), HEALTH_RESULT_HEALTHY, 1, 2);
        record_config_reload_success();
        record_config_reload_failure();
        clear_stale_upstream_health_gauges(["gone"], std::iter::empty::<&str>());
        let _request_guard = ActiveRequestGuard::acquire(SharedString::const_str("test"));
    }

    /// Startup, reload reuse, an overlap block, and a retirement must each
    /// land their `praxis_service_*` series with secret-free fixed labels.
    #[test]
    fn service_metrics_record_provision_startup_reuse_blocks_and_stop_outcomes() {
        use praxis_filter::service::registry::ServiceMetricEvent;

        install_prometheus_recorder();
        let events = [
            ServiceMetricEvent::Provision {
                service: "pg_pool:main",
                factory: "pg_pool",
                success: true,
                duration_secs: 0.05,
            },
            ServiceMetricEvent::Provision {
                service: "pg_pool:main",
                factory: "pg_pool",
                success: false,
                duration_secs: 0.01,
            },
            ServiceMetricEvent::Startup {
                service: "pg_pool:main",
                factory: "pg_pool",
                result: "success",
                duration_secs: 0.02,
            },
            ServiceMetricEvent::Startup {
                service: "pg_pool:main",
                factory: "pg_pool",
                result: "cancelled",
                duration_secs: 0.0,
            },
            ServiceMetricEvent::Reused {
                service: "audit_sink:main",
                factory: "audit_sink",
            },
            ServiceMetricEvent::RestartBlocked {
                service: "pg_pool:main",
                reason: "overlap",
            },
            ServiceMetricEvent::RestartBlocked {
                service: "old_pool:legacy",
                reason: "restart_required",
            },
            ServiceMetricEvent::Stopped {
                service: "old_pool:legacy",
                outcome: "stopped",
                reason: "none",
            },
            ServiceMetricEvent::Stopped {
                service: "old_pool:legacy",
                outcome: "failed",
                reason: "backend_unreachable",
            },
            ServiceMetricEvent::Stopped {
                service: "old_pool:legacy",
                outcome: "timed_out",
                reason: "none",
            },
            ServiceMetricEvent::Stopped {
                service: "old_pool:legacy",
                outcome: "cancelled",
                reason: "none",
            },
            ServiceMetricEvent::Overlap {
                service: "old_pool:legacy",
                draining: 1,
                abandoned: 0,
            },
        ];
        for event in &events {
            record_service_event(event);
        }
        set_service_overlap_gauges("old_pool:legacy", 1, 2);
        set_service_health_state("pg_pool:main", false, true);
        set_service_health_state("removed:main", true, false);
        clear_service_health_state("removed:main");

        let body = render_prometheus().expect("recorder should render");
        let expected_series = [
            r#"praxis_service_provision_total{service="pg_pool:main",factory="pg_pool",result="success"}"#,
            r#"praxis_service_provision_total{service="pg_pool:main",factory="pg_pool",result="failure"}"#,
            r#"praxis_service_provision_duration_seconds_bucket{service="pg_pool:main",factory="pg_pool",le="#,
            r#"praxis_service_startup_total{service="pg_pool:main",factory="pg_pool",result="success"}"#,
            r#"praxis_service_startup_total{service="pg_pool:main",factory="pg_pool",result="cancelled"}"#,
            r#"praxis_service_startup_duration_seconds_bucket{service="pg_pool:main",factory="pg_pool",le="#,
            r#"praxis_service_reused_total{service="audit_sink:main",factory="audit_sink"}"#,
            r#"praxis_service_restart_blocked_total{service="pg_pool:main",reason="overlap"}"#,
            r#"praxis_service_restart_blocked_total{service="old_pool:legacy",reason="restart_required"}"#,
            r#"praxis_service_stopped_total{service="old_pool:legacy",outcome="stopped",reason="none"}"#,
            r#"praxis_service_stopped_total{service="old_pool:legacy",outcome="failed",reason="backend_unreachable"}"#,
            r#"praxis_service_stopped_total{service="old_pool:legacy",outcome="timed_out",reason="none"}"#,
            r#"praxis_service_stopped_total{service="old_pool:legacy",outcome="cancelled",reason="none"}"#,
            r#"praxis_service_draining_instances{service="old_pool:legacy"} 1"#,
            r#"praxis_service_abandoned_instances{service="old_pool:legacy"} 2"#,
            r#"praxis_service_health_state{service="pg_pool:main",state="degraded",stale="true"} 1"#,
            r#"praxis_service_health_state{service="pg_pool:main",state="ready",stale="false"} 0"#,
            r#"praxis_service_health_state{service="removed:main",state="ready",stale="false"} 0"#,
            r#"praxis_service_health_state{service="removed:main",state="degraded",stale="true"} 0"#,
        ];
        for needle in expected_series {
            assert!(body.contains(needle), "expected `{needle}` in scrape:\n{body}");
        }
    }

    #[test]
    fn active_request_guard_returns_to_zero_on_drop() {
        install_prometheus_recorder();
        let listener = SharedString::const_str("active-request-guard-listener");
        let guard = ActiveRequestGuard::acquire(listener.clone());
        let held = render_prometheus().expect("recorder should render");
        assert!(
            held.contains("praxis_http_active_requests{listener=\"active-request-guard-listener\"} 1"),
            "gauge should read 1 while the guard is held:\n{held}"
        );
        drop(guard);
        let released = render_prometheus().expect("recorder should render");
        assert!(
            released.contains("praxis_http_active_requests{listener=\"active-request-guard-listener\"} 0"),
            "gauge should return to 0 once the guard drops:\n{released}"
        );
    }

    #[test]
    fn overload_reject_reasons_appear_in_scrape() {
        install_prometheus_recorder();
        record_overload_reject(OVERLOAD_REASON_MEMORY);
        record_overload_reject(OVERLOAD_REASON_GLOBAL_CONNECTIONS);
        record_overload_reject(OVERLOAD_REASON_LISTENER_CONNECTIONS);
        record_overload_reject(OVERLOAD_REASON_FILE_DESCRIPTORS);
        let body = render_prometheus().expect("recorder should render");
        for reason in [
            OVERLOAD_REASON_MEMORY,
            OVERLOAD_REASON_GLOBAL_CONNECTIONS,
            OVERLOAD_REASON_LISTENER_CONNECTIONS,
            OVERLOAD_REASON_FILE_DESCRIPTORS,
        ] {
            let needle = format!("praxis_overload_rejects_total{{reason=\"{reason}\"}}");
            assert!(body.contains(&needle), "expected `{needle}` in scrape:\n{body}");
        }
    }

    #[test]
    fn overload_pressure_gauge_appears_in_scrape() {
        install_prometheus_recorder();
        set_overload_pressure("connections", 0.5, 0);
        let body = render_prometheus().expect("recorder should render");
        assert!(
            body.contains("praxis_overload_pressure{resource=\"connections\",server=\"0\"} 0.5"),
            "expected the pressure gauge in the scrape:\n{body}"
        );
    }

    #[test]
    fn overload_action_gauge_appears_in_scrape() {
        install_prometheus_recorder();
        set_overload_action("purge_heap", true, 0);
        set_overload_action("disable_keepalive", false, 0);
        let body = render_prometheus().expect("recorder should render");
        assert!(
            body.contains("praxis_overload_action{action=\"purge_heap\",server=\"0\"} 1"),
            "expected engaged action gauge in the scrape:\n{body}"
        );
        assert!(
            body.contains("praxis_overload_action{action=\"disable_keepalive\",server=\"0\"} 0"),
            "expected disengaged action gauge in the scrape:\n{body}"
        );
    }

    #[test]
    fn process_fd_gauges_appear_in_scrape() {
        install_prometheus_recorder();
        set_process_fd_gauges(praxis_core::fd::FdUsage { limit: 1_024, open: 37 });
        let body = render_prometheus().expect("recorder should render");
        assert!(
            body.contains("praxis_process_open_fds 37"),
            "open descriptors gauge expected in scrape:\n{body}"
        );
        assert!(
            body.contains("praxis_process_max_fds 1024"),
            "descriptor limit gauge expected in scrape:\n{body}"
        );
    }

    #[test]
    fn upstream_requests_carry_cluster_endpoint_and_status_class() {
        install_prometheus_recorder();
        record_upstream_request(
            SharedString::const_str("api"),
            SharedString::const_str("10.0.0.7:8080"),
            "5xx",
        );
        let body = render_prometheus().expect("recorder should render");
        assert!(
            body.contains(
                "praxis_upstream_requests_total{cluster=\"api\",endpoint=\"10.0.0.7:8080\",status_class=\"5xx\"} 1"
            ),
            "counter should carry all three labels:\n{body}"
        );
    }

    #[test]
    fn selected_labels_drops_disabled_dimensions() {
        let pairs = [
            ("method", Some(SharedString::const_str("GET"))),
            ("route", None),
            ("cluster", Some(SharedString::const_str("api"))),
        ];
        let emitted = selected_labels(&pairs);
        let names: Vec<&str> = emitted.iter().map(Label::key).collect();
        assert_eq!(names, vec!["method", "cluster"], "a disabled dimension must be absent");
    }

    #[test]
    fn selected_labels_preserves_order_and_values() {
        let pairs = [
            ("cluster", Some(SharedString::const_str("api"))),
            ("endpoint", Some(SharedString::const_str("10.0.0.1:80"))),
        ];
        let emitted = selected_labels(&pairs);
        let rendered: Vec<(&str, &str)> = emitted.iter().map(|l| (l.key(), l.value())).collect();
        assert_eq!(
            rendered,
            vec![("cluster", "api"), ("endpoint", "10.0.0.1:80")],
            "enabled dimensions keep their order and values"
        );
    }

    #[test]
    fn label_if_gates_on_the_flag() {
        assert_eq!(
            label_if(true, SharedString::const_str("x")).as_deref(),
            Some("x"),
            "an enabled dimension keeps its value"
        );
        assert_eq!(
            label_if(false, SharedString::const_str("x")),
            None,
            "a disabled dimension yields no value"
        );
    }

    #[test]
    fn metric_labels_default_to_the_default_set() {
        assert!(
            metric_labels().default_set(),
            "without an explicit install the label set must stay the default one, so \
             the recorders keep their allocation-free fast path"
        );
    }

    #[test]
    fn error_types_appear_in_scrape() {
        install_prometheus_recorder();
        for error_type in [
            ERROR_TYPE_FILTER_REJECT,
            ERROR_TYPE_TIMEOUT,
            ERROR_TYPE_UPSTREAM_UNAVAILABLE,
            ERROR_TYPE_UPSTREAM_PROTOCOL,
            ERROR_TYPE_DOWNSTREAM,
            ERROR_TYPE_INTERNAL,
        ] {
            record_error(error_type);
            let body = render_prometheus().expect("recorder should render");
            let needle = format!("praxis_errors_total{{type=\"{error_type}\"}}");
            assert!(body.contains(&needle), "expected `{needle}` in scrape:\n{body}");
        }
    }

    #[test]
    #[cfg(feature = "pingora")]
    fn error_type_for_maps_pingora_errors_to_bounded_values() {
        use ::pingora_core::{ErrorSource, ErrorType};

        assert_eq!(
            error_type_for(&ErrorType::ConnectTimedout, &ErrorSource::Upstream),
            ERROR_TYPE_TIMEOUT,
            "connect timeout is a timeout"
        );
        assert_eq!(
            error_type_for(&ErrorType::ConnectRefused, &ErrorSource::Upstream),
            ERROR_TYPE_UPSTREAM_UNAVAILABLE,
            "a refused connect means the upstream was unreachable"
        );
        assert_eq!(
            error_type_for(&ErrorType::ReadError, &ErrorSource::Upstream),
            ERROR_TYPE_UPSTREAM_PROTOCOL,
            "a mid-exchange read error is a protocol failure"
        );
        assert_eq!(
            error_type_for(&ErrorType::ReadTimedout, &ErrorSource::Downstream),
            ERROR_TYPE_DOWNSTREAM,
            "downstream source wins over the error kind"
        );
        assert_eq!(
            error_type_for(&ErrorType::InternalError, &ErrorSource::Internal),
            ERROR_TYPE_INTERNAL,
            "internal source is an internal fault"
        );
    }

    #[test]
    fn body_size_histograms_use_byte_buckets() {
        install_prometheus_recorder();
        record_body_size_metrics("GET", "2xx", cluster_none(), 500, 4_000);
        let body = render_prometheus().expect("recorder should render");
        assert!(
            body.contains("praxis_http_request_body_bytes_bucket") && body.contains("le=\"1024\""),
            "request body histogram should use byte buckets, not duration defaults:\n{body}"
        );
        assert!(
            body.contains("praxis_http_response_body_bytes_bucket") && body.contains("le=\"4096\""),
            "response body histogram should use byte buckets:\n{body}"
        );
        assert!(
            !body.contains("praxis_http_request_body_bytes_bucket{le=\"0.005\"}")
                && !body.contains("praxis_http_request_body_bytes_bucket{method=\"GET\",status_class=\"2xx\",cluster=\"\",le=\"0.005\"}"),
            "request body histogram must not use duration default buckets:\n{body}"
        );
    }

    #[test]
    fn clear_stale_upstream_health_gauges_zeros_removed_clusters() {
        install_prometheus_recorder();
        set_upstream_endpoint_gauges(SharedString::from("old-cluster".to_owned()), 2, 3);
        set_upstream_endpoint_gauges(SharedString::from("kept-cluster".to_owned()), 1, 1);
        clear_stale_upstream_health_gauges(["old-cluster", "kept-cluster"], ["kept-cluster"]);
        let body = render_prometheus().expect("recorder should render");
        assert!(
            body.contains("praxis_upstream_healthy_endpoints{cluster=\"old-cluster\"} 0"),
            "removed cluster healthy gauge should be zeroed:\n{body}"
        );
        assert!(
            body.contains("praxis_upstream_total_endpoints{cluster=\"old-cluster\"} 0"),
            "removed cluster total gauge should be zeroed:\n{body}"
        );
        assert!(
            body.contains("praxis_upstream_healthy_endpoints{cluster=\"kept-cluster\"} 1"),
            "kept cluster should retain its value:\n{body}"
        );
    }

    #[cfg(feature = "udp-proxy")]
    #[test]
    fn udp_listener_stats_include_the_live_flow_count() {
        let snapshot = collect_stats_metrics("praxis_udp_active_sessions{listener=\"dns\"} 7");
        assert_eq!(snapshot.udp_active_by_listener.get("dns"), Some(&7));
        assert_eq!(
            collect_stats_metrics("praxis_udp_active_sessions 9").udp_active_aggregate,
            Some(9)
        );
    }

    #[test]
    fn collect_stats_metrics_sums_cluster_counters() {
        let text = r#"
praxis_http_active_requests{listener="web"} 2
praxis_tcp_active_connections{listener="tcp-in"} 1
praxis_upstream_requests_total{cluster="backend",endpoint="127.0.0.1:1",status_class="2xx"} 3
praxis_upstream_requests_total{cluster="backend",endpoint="127.0.0.1:2",status_class="5xx"} 1
praxis_upstream_connect_failures_total{cluster="backend"} 2
"#;
        let snap = collect_stats_metrics(text);
        assert_eq!(
            snap.http_active_by_listener.get("web"),
            Some(&2),
            "HTTP active per listener should parse"
        );
        assert_eq!(
            snap.tcp_active_by_listener.get("tcp-in"),
            Some(&1),
            "TCP active per listener should parse"
        );
        assert_eq!(
            snap.upstream_requests_by_cluster.get("backend"),
            Some(&4),
            "upstream requests should sum by cluster"
        );
        assert_eq!(
            snap.connect_failures_by_cluster.get("backend"),
            Some(&2),
            "connect failures should parse by cluster"
        );
    }

    #[test]
    fn parse_prometheus_labels_handles_commas_inside_quoted_values() {
        let labels = parse_prometheus_labels(r#"tag="a,b",listener="web""#);
        assert_eq!(labels.get("tag"), Some(&"a,b".to_owned()), "comma inside quotes");
        assert_eq!(labels.get("listener"), Some(&"web".to_owned()), "second label");
    }

    #[test]
    fn collect_stats_metrics_parses_unlabeled_upstream_counters() {
        let text = r#"
praxis_upstream_requests_total{status_class="2xx"} 5
praxis_upstream_connect_failures_total 2
"#;
        let snap = collect_stats_metrics(text);
        assert_eq!(
            snap.upstream_requests_aggregate,
            Some(5),
            "unlabeled upstream requests should aggregate"
        );
        assert_eq!(
            snap.connect_failures_aggregate,
            Some(2),
            "unlabeled connect failures should aggregate"
        );
    }

    #[test]
    fn seed_upstream_health_gauges_publishes_registry_counts() {
        use std::sync::Arc;

        use praxis_core::health::{ClusterHealthEntry, EndpointHealth};

        install_prometheus_recorder();
        let endpoints = vec![EndpointHealth::new(), EndpointHealth::new()];
        endpoints[0].mark_unhealthy();
        let entry = Arc::new(ClusterHealthEntry::new(
            endpoints,
            vec![Arc::from("a:1"), Arc::from("b:1")],
            None,
            None,
        ));
        let registry = Arc::new([(Arc::from("backend"), entry)].into_iter().collect());
        seed_upstream_health_gauges(&registry);
        let body = render_prometheus().expect("recorder should render");
        assert!(
            body.contains("praxis_upstream_healthy_endpoints{cluster=\"backend\"} 1"),
            "seed should publish healthy count:\n{body}"
        );
        assert!(
            body.contains("praxis_upstream_total_endpoints{cluster=\"backend\"} 2"),
            "seed should publish total count:\n{body}"
        );
    }

    #[test]
    fn count_healthy_endpoints_counts_correctly() {
        use std::sync::Arc;

        use praxis_core::health::{ClusterHealthEntry, EndpointHealth};

        let endpoints = vec![EndpointHealth::new(), EndpointHealth::new(), EndpointHealth::new()];
        endpoints[1].mark_unhealthy();
        let entry = ClusterHealthEntry::new(
            endpoints,
            vec![Arc::from("a:1"), Arc::from("b:1"), Arc::from("c:1")],
            None,
            None,
        );
        let (healthy, total) = count_healthy_endpoints(&entry);
        assert_eq!(total, 3, "total should be 3");
        assert_eq!(healthy, 2, "two endpoints should be healthy");
    }
}
