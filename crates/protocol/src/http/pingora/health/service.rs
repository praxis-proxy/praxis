// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Admin and health-check HTTP handlers.
//!
//! Backend-neutral: the services here decide what to answer from an
//! [`AdminRequest`]; the backend's listener glue (for Pingora, the
//! `pingora_glue` sibling) parses the request and serves the response.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

use http::Response;
use praxis_core::{
    config::{ReadinessImpact, ReadinessMode},
    health::HealthRegistry,
    kv::KvStoreRegistry,
    server::LifecycleHandle,
};
use praxis_filter::{ServiceHealth, ServiceOverlapView};
use tokio::{sync::watch, time::Duration};
use tracing::{error, warn};

use super::{
    admin_host, admin_request::AdminRequest, listener_meta::ListenerMetaStore, log_level_admin, pipelines_admin,
    services_admin, stats_admin,
};
use crate::http::pingora::{json::json_response, kv::dispatch_kv_request, metrics};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Recorder upkeep runs independently of Prometheus scrape traffic.
#[cfg_attr(
    not(any(feature = "pingora", feature = "hyper")),
    expect(dead_code, reason = "only a backend's upkeep service uses the default interval")
)]
pub(crate) const PROMETHEUS_UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

// -----------------------------------------------------------------------------
// JSON Escaping
// -----------------------------------------------------------------------------

/// Escape a string for safe inclusion in a JSON string value
/// per [RFC 8259 Section 7].
///
/// Escapes `\`, `"`, and all control characters (U+0000 through
/// U+001F). Uses short escapes for `\n`, `\r`, and `\t`; all other
/// control characters use `\uXXXX` format.
///
/// ```ignore
/// use praxis_protocol::http::pingora::health::escape_json_string;
///
/// assert_eq!(escape_json_string("simple"), "simple");
/// assert_eq!(escape_json_string(r#"a"b"#), r#"a\"b"#);
/// assert_eq!(escape_json_string("a\nb"), r"a\nb");
/// ```
///
/// [RFC 8259 Section 7]: https://datatracker.ietf.org/doc/html/rfc8259#section-7
pub(in crate::http::pingora) fn escape_json_string(s: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() && (c as u32) <= 0x1F => {
                _ = write!(out, "\\u{:04x}", c as u32);
            },
            c => out.push(c),
        }
    }
    out
}

// -----------------------------------------------------------------------------
// PingoraHealthService
// -----------------------------------------------------------------------------

/// HTTP service for health check endpoints.
///
/// `/healthy` returns 200 once the server is accepting connections (liveness).
/// `/ready` returns cluster health details when a [`HealthRegistry`] is
/// present, or a simple `{"status":"ok"}` otherwise.
///
/// When the live serving snapshot carries `ReadinessImpact::Gate` services,
/// they compose into `/ready`: it returns `200` only when the cluster
/// policy passes and every gate service is `Ready` and fresh. With no gate
/// services the response is unchanged from the cluster-only behavior.
///
/// When `verbose` is `false` (default), `/ready` returns aggregate counts
/// only (total clusters, healthy, degraded) without cluster or service
/// names. When `verbose` is `true`, per-cluster and per-service detail is
/// included.
///
/// [`HealthRegistry`]: praxis_core::health::HealthRegistry
///
/// ```ignore
/// use praxis_protocol::http::pingora::health::PingoraHealthService;
///
/// let _svc = PingoraHealthService::new(None, false);
/// ```
pub struct PingoraHealthService {
    /// Shared health registry for per-cluster status reporting.
    registry: Option<HealthRegistry>,

    /// Live pipelines + metadata used to resolve `/ready` after reloads.
    pipelines: Option<pipelines_admin::PipelinesAdminState>,

    /// When `true`, include per-cluster detail in `/ready` responses.
    verbose: bool,

    /// When `true`, reject requests whose `Host` is not loopback.
    require_loopback_host: bool,

    /// Lifecycle gate shared by the runtime and management service.
    lifecycle: Option<LifecycleHandle>,

    /// Policy controlling whether upstream health affects readiness status.
    readiness: ReadinessMode,

    /// Service names whose health-state gauges the last `/metrics` scrape
    /// published, so a later scrape can zero the series of a service that
    /// left the serving snapshot.
    observed_services: Mutex<BTreeSet<String>>,
}

impl PingoraHealthService {
    /// Create a health service with an optional health registry.
    ///
    /// When `verbose` is `true`, per-cluster detail is included
    /// in `/ready` responses.
    ///
    /// ```
    /// use praxis_protocol::http::pingora::health::PingoraHealthService;
    ///
    /// let svc = PingoraHealthService::new(None, false);
    /// assert_eq!(svc.ready_response().0, 200);
    /// ```
    pub fn new(registry: Option<HealthRegistry>, verbose: bool) -> Self {
        Self {
            registry,
            pipelines: None,
            verbose,
            require_loopback_host: false,
            lifecycle: None,
            readiness: ReadinessMode::Serving,
            observed_services: Mutex::new(BTreeSet::new()),
        }
    }

    /// Attach the shared process lifecycle gate.
    #[must_use]
    pub fn with_lifecycle(mut self, lifecycle: LifecycleHandle) -> Self {
        self.lifecycle = Some(lifecycle);
        self
    }

    /// Select the readiness policy.
    #[must_use]
    pub fn with_readiness(mut self, readiness: ReadinessMode) -> Self {
        self.readiness = readiness;
        self
    }

    /// Resolve readiness against current pipelines after a config reload.
    #[cfg_attr(
        all(not(any(feature = "pingora", feature = "hyper")), not(test)),
        expect(
            dead_code,
            reason = "only a backend's listener glue or tests configure live readiness"
        )
    )]
    pub(crate) fn with_live_pipelines(
        mut self,
        pipelines: Arc<crate::ListenerPipelines>,
        meta: ListenerMetaStore,
    ) -> Self {
        self.pipelines = Some(pipelines_admin::PipelinesAdminState { pipelines, meta });
        self
    }

    /// Answer only requests whose `Host` names loopback (off by default).
    ///
    /// Enable this when the service is bound to a loopback address, so a web
    /// page that rebinds its DNS name to `127.0.0.1` cannot reach the metrics endpoints
    /// through the operator's browser. Rejected requests get `421`.
    #[must_use]
    pub fn require_loopback_host(mut self, enabled: bool) -> Self {
        self.require_loopback_host = enabled;
        self
    }

    /// Build the `/ready` response status and body.
    ///
    /// When a health registry is present, returns health status.
    /// In non-verbose mode (default), returns aggregate counts only
    /// (total, healthy, degraded) without cluster names. In verbose
    /// mode, includes per-cluster detail.
    ///
    /// ```
    /// use praxis_protocol::http::pingora::health::PingoraHealthService;
    ///
    /// let svc = PingoraHealthService::new(None, false);
    /// let (status, body) = svc.ready_response();
    /// assert_eq!(status, 200);
    /// assert!(body.contains("ok"));
    /// ```
    pub fn ready_response(&self) -> (u16, String) {
        self.ready_response_with(|| {})
    }

    /// Build the readiness response, running `between_reads` after the first
    /// lifecycle read so tests can drive a concurrent transition.
    fn ready_response_with(&self, between_reads: impl FnOnce()) -> (u16, String) {
        if let Some(response) = self.lifecycle_readiness() {
            return response;
        }

        // Resolve the live health registry and the gate-service aggregate
        // under ONE snapshot load guard (post-reload, not the startup
        // snapshot), so cluster readiness and gate readiness can never tear
        // across a reload publication.
        between_reads();
        let (registry, gates) = match self.pipelines.as_ref() {
            Some(state) => {
                let snap = state.pipelines.snapshot();
                let registry = stats_admin::resolve_health_registry_from_snapshot(&state.pipelines, &snap);
                (registry, GateServices::from_snapshot(&snap, self.verbose))
            },
            None => (self.registry.clone(), None),
        };
        self.lifecycle_readiness()
            .unwrap_or_else(|| self.serving_ready_response(registry.as_ref(), gates.as_ref()))
    }

    /// Resolve readiness gates before applying the configured upstream mode.
    fn lifecycle_readiness(&self) -> Option<(u16, String)> {
        use praxis_core::server::{LifecyclePhase, RuntimeServicesStatus};

        let lifecycle = self.lifecycle.as_ref()?;
        let status = match lifecycle.phase() {
            LifecyclePhase::Draining => r#"{"status":"draining"}"#,
            LifecyclePhase::Stopped => r#"{"status":"stopped"}"#,
            phase @ (LifecyclePhase::Initializing | LifecyclePhase::Serving) => match lifecycle
                .runtime_services_status()
            {
                RuntimeServicesStatus::StartupFailed(_) | RuntimeServicesStatus::Unavailable => {
                    r#"{"status":"unavailable","runtime_services":"not_ready"}"#
                },
                RuntimeServicesStatus::Initializing => r#"{"status":"initializing"}"#,
                RuntimeServicesStatus::Ready if phase == LifecyclePhase::Initializing => r#"{"status":"initializing"}"#,
                RuntimeServicesStatus::Ready => return None,
            },
        };
        Some((503, status.to_owned()))
    }

    /// Apply overload and upstream readiness policy after checking lifecycle state.
    ///
    /// `Gate` services compose into the verdict: `/ready` is `200` only when
    /// the cluster policy passes and every gate service is `Ready` and fresh.
    fn serving_ready_response(&self, registry: Option<&HealthRegistry>, gates: Option<&GateServices>) -> (u16, String) {
        if self
            .pipelines
            .as_ref()
            .is_some_and(|state| state.pipelines.overload().is_saturated())
        {
            return (503, r#"{"status":"overloaded"}"#.to_owned());
        }
        compute_ready_response(registry, self.verbose, self.readiness, gates)
    }

    /// Refresh the per-service health-state gauges from the live serving
    /// snapshot, so a `/metrics` scrape publishes current state without a
    /// `/api/services` call.
    ///
    /// Services that left the snapshot since the previous scrape have every
    /// `(state, stale)` series zeroed: Prometheus never drops series on its
    /// own, so a lingering verdict would outlive the service it described.
    fn refresh_service_health_metrics(&self) {
        let Some(state) = self.pipelines.as_ref() else {
            return;
        };
        let snap = state.pipelines.snapshot();
        let now = Instant::now();
        let mut current = BTreeSet::new();
        for (name, entry) in snap.services.iter() {
            let health = entry.snapshot();
            metrics::set_service_health_state(
                name,
                matches!(health.state, ServiceHealth::Ready),
                health.is_stale(now, entry.policy.health_max_age),
            );
            current.insert(name.to_owned());
        }
        let mut observed = self
            .observed_services
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for gone in observed.iter().filter(|name| !current.contains(name.as_str())) {
            metrics::clear_service_health_state(gone);
        }
        *observed = current;
    }

    /// Answer one request on the health and metrics listener.
    ///
    /// The backend that parsed the request serves whatever this returns.
    pub fn respond<R: AdminRequest>(&self, req: &R) -> Response<Vec<u8>> {
        if self.require_loopback_host
            && let Some(resp) = admin_host::reject_non_loopback_host(req.uri(), req.headers())
        {
            return resp;
        }

        match req.uri().path() {
            "/healthy" => json_response(200, br#"{"status":"ok"}"#),
            "/metrics" => {
                self.refresh_service_health_metrics();
                prometheus_response()
            },
            "/ready" => {
                let (status, body) = self.ready_response();
                json_response(status, body.as_bytes())
            },
            _ => json_response(404, br#"{"error":"not found"}"#),
        }
    }
}

// -----------------------------------------------------------------------------
// PingoraAdminService
// -----------------------------------------------------------------------------

/// Optional state for the `/api/*` admin endpoints.
#[derive(Default)]
pub struct AdminEndpointOptions {
    /// Shared health registry used by `/api/stats`.
    pub health_registry: Option<HealthRegistry>,

    /// Shared KV stores for `/api/kv/*`.
    pub kv_registry: Option<KvStoreRegistry>,

    /// Live pipelines + metadata for `GET /api/pipelines` and the
    /// `ServingSnapshot` behind `GET /api/services`.
    pub pipelines: Option<(Arc<crate::ListenerPipelines>, ListenerMetaStore)>,

    /// Runtime log-level state for `/api/log-level`.
    pub log_level: Option<Arc<praxis_core::logging::LogLevelState>>,

    /// Runtime stats snapshot state for `/api/stats`.
    pub stats: Option<stats_admin::StatsAdminState>,

    /// Lock-free service overlap view for `GET /api/services`.
    pub services: Option<ServiceOverlapView>,

    /// Retained for API compatibility; readiness is served by the metrics listener.
    pub verbose: bool,
}

/// Admin API service that routes `/api/*` endpoints.
///
/// The backend's listener glue hands it each parsed request as an
/// [`AdminRequest`] through [`respond`].
///
/// [`respond`]: PingoraAdminService::respond
pub struct PingoraAdminService {
    /// Shared health registry for per-cluster status reporting.
    health_registry: Option<HealthRegistry>,

    /// Optional KV store registry for admin CRUD endpoints.
    kv_registry: Option<KvStoreRegistry>,

    /// Optional live pipelines + metadata for `GET /api/pipelines` and the
    /// serving snapshot behind `GET /api/services`.
    pipelines: Option<pipelines_admin::PipelinesAdminState>,

    /// Optional runtime log-level state for `/api/log-level`.
    log_level: Option<Arc<praxis_core::logging::LogLevelState>>,

    /// Optional lock-free overlap view for `GET /api/services`.
    services: Option<ServiceOverlapView>,

    /// When `true`, reject requests whose `Host` is not loopback.
    require_loopback_host: bool,

    /// Optional `/api/stats` snapshot state.
    stats: Option<stats_admin::StatsAdminState>,

    /// Whether a legacy health or metrics route warning has been emitted.
    legacy_probe_warning_logged: AtomicBool,
}

impl PingoraAdminService {
    /// Create an admin API service.
    ///
    /// `kv_registry` enables `/api/kv/*` endpoints when `Some`.
    /// `pipelines` enables `GET /api/pipelines` when `Some`.
    /// `services` enables `GET /api/services` when `Some`.
    #[expect(clippy::too_many_arguments, reason = "admin service optional endpoint wiring")]
    pub fn new(
        health_registry: Option<HealthRegistry>,
        kv_registry: Option<KvStoreRegistry>,
        pipelines: Option<(Arc<crate::ListenerPipelines>, ListenerMetaStore)>,
        services: Option<ServiceOverlapView>,
        log_level: Option<Arc<praxis_core::logging::LogLevelState>>,
        stats: Option<stats_admin::StatsAdminState>,
        _verbose: bool,
    ) -> Self {
        Self {
            health_registry,
            kv_registry,
            pipelines: pipelines.map(|(pipelines, meta)| pipelines_admin::PipelinesAdminState { pipelines, meta }),
            services,
            log_level,
            require_loopback_host: false,
            stats,
            legacy_probe_warning_logged: AtomicBool::new(false),
        }
    }

    /// Build the service [`AdminEndpointOptions`] describe, guarding a
    /// loopback bind against rebound hosts.
    pub fn from_options(admin_addr: &str, options: AdminEndpointOptions) -> Self {
        let verbose = options.verbose;
        Self::new(
            options.health_registry,
            options.kv_registry,
            options.pipelines,
            options.services,
            options.log_level,
            options.stats,
            verbose,
        )
        .require_loopback_host(admin_host::is_loopback_host(admin_addr))
    }

    /// Answer only requests whose `Host` names loopback (off by default).
    ///
    /// Enable this when the service is bound to a loopback address, so a web
    /// page that rebinds its DNS name to `127.0.0.1` cannot reach the admin
    /// API through the operator's browser. Rejected requests get `421`.
    #[must_use]
    pub fn require_loopback_host(mut self, enabled: bool) -> Self {
        self.require_loopback_host = enabled;
        self
    }

    /// Answer one request on the admin API listener.
    ///
    /// The backend that parsed the request serves whatever this returns.
    pub async fn respond<R: AdminRequest>(&self, req: &mut R) -> Response<Vec<u8>> {
        if self.require_loopback_host
            && let Some(resp) = admin_host::reject_non_loopback_host(req.uri(), req.headers())
        {
            return resp;
        }

        let path = req.uri().path().to_owned();
        let method = req.method().as_str().to_owned();
        let query = req.uri().query().map(str::to_owned);

        if let Some(resp) = self.dispatch_admin_api(req, &path, &method, query.as_deref()).await {
            return resp;
        }

        if self.should_warn_for_legacy_probe(&path) {
            warn!(
                path = %path,
                "health and metrics endpoints moved to admin.metrics_address; update probes and scrapers"
            );
        }

        json_response(404, br#"{"error":"not found"}"#)
    }

    /// Dispatch `/api/*` admin routes when configured.
    #[expect(clippy::too_many_lines, reason = "admin route table")]
    async fn dispatch_admin_api<R: AdminRequest>(
        &self,
        req: &mut R,
        path: &str,
        method: &str,
        query: Option<&str>,
    ) -> Option<Response<Vec<u8>>> {
        if path.starts_with("/api/kv/") {
            return Some(match &self.kv_registry {
                Some(registry) => dispatch_kv_request(registry, req).await,
                None => json_response(404, br#"{"error":"not found"}"#),
            });
        }

        if path == "/api/pipelines" {
            return Some(match &self.pipelines {
                Some(state) => pipelines_admin::pipelines_response(&state.pipelines, &state.meta, method, query),
                None => json_response(404, br#"{"error":"not found"}"#),
            });
        }

        if path == "/api/services" {
            return Some(match (&self.services, &self.pipelines) {
                (Some(overlap), Some(state)) => {
                    services_admin::services_response(overlap, &state.pipelines, method, query)
                },
                _ => json_response(404, br#"{"error":"not found"}"#),
            });
        }

        if path == "/api/log-level" {
            return Some(match &self.log_level {
                Some(state) => log_level_admin::log_level_response(state, req, method, query).await,
                None => json_response(404, br#"{"error":"not found"}"#),
            });
        }

        if path == "/api/stats" {
            return Some(match &self.stats {
                Some(state) => {
                    let registry = stats_admin::resolve_health_registry(
                        self.health_registry.as_ref(),
                        self.pipelines.as_ref(),
                        &state.listener_meta,
                    );
                    stats_admin::stats_response(registry.as_ref(), state, method)
                },
                None => json_response(404, br#"{"error":"not found"}"#),
            });
        }

        None
    }

    /// Emit one migration warning if an old health or metrics path hits this listener.
    fn should_warn_for_legacy_probe(&self, path: &str) -> bool {
        matches!(path, "/healthy" | "/ready" | "/metrics")
            && !self.legacy_probe_warning_logged.swap(true, Ordering::Relaxed)
    }
}

// -----------------------------------------------------------------------------
// Metrics (Recorder Upkeep)
// -----------------------------------------------------------------------------

/// Closure used for one recorder maintenance pass.
pub(crate) type UpkeepFn = Arc<dyn Fn() + Send + Sync>;

/// Run non-overlapping upkeep passes until `shutdown` flips.
///
/// Backend-neutral: the backend runs this as one of its background
/// services and hands it its own shutdown watch.
#[cfg_attr(
    all(not(any(feature = "pingora", feature = "hyper")), not(test)),
    expect(
        dead_code,
        reason = "only a backend's upkeep service or tests run recorder maintenance"
    )
)]
pub(crate) async fn run_prometheus_upkeep(mut shutdown: watch::Receiver<bool>, interval: Duration, upkeep: UpkeepFn) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            () = tokio::time::sleep(interval) => {
                let upkeep = Arc::clone(&upkeep);
                let task = tokio::task::spawn_blocking(move || upkeep());
                tokio::select! {
                    // Dropping the JoinHandle does not cancel a pass that is already
                    // running, but shutdown remains responsive and no new pass is
                    // scheduled.
                    _ = shutdown.changed() => break,
                    result = task => {
                        if let Err(error) = result {
                            error!(?error, "Prometheus recorder upkeep task failed");
                        }
                    }
                }
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Metrics (PrometheusAdminRecorder)
// -----------------------------------------------------------------------------

/// Recorder used by `/metrics` and `/api/stats`, with managed upkeep.
///
/// The concrete exporter handle stays private so applications cannot create a
/// second lifecycle for the recorder. Hand this value to the backend's
/// upkeep registration (`backend::admin::add_prometheus_upkeep`).
pub struct PrometheusAdminRecorder {
    /// Exporter handle shared by metrics rendering and recorder upkeep.
    #[cfg_attr(
        not(any(feature = "pingora", feature = "hyper")),
        expect(dead_code, reason = "only a backend's upkeep service reads the recorder handle")
    )]
    pub(crate) handle: metrics_exporter_prometheus::PrometheusHandle,
}

/// Install the Prometheus recorder before startup instrumentation runs.
/// Register its upkeep service with the backend's
/// `backend::admin::add_prometheus_upkeep`.
#[must_use]
pub fn install_prometheus_admin_recorder() -> PrometheusAdminRecorder {
    PrometheusAdminRecorder {
        handle: metrics::install_prometheus_recorder().clone(),
    }
}

// -----------------------------------------------------------------------------
// Ready Response
// -----------------------------------------------------------------------------

/// Aggregate gate-service health for a composed `/ready` response.
struct GateServices {
    /// Gate services in the serving snapshot.
    total: u32,
    /// Gate services that are `Ready` and fresh.
    healthy: u32,
    /// Gate services that are `Degraded`, never observed, or stale.
    degraded: u32,
    /// Verbose per-service JSON detail (only when verbose mode is on).
    verbose_detail: Option<String>,
}

impl GateServices {
    /// Count the snapshot's gate services against their own freshness
    /// policy; `None` when the snapshot serves none.
    fn from_snapshot(snap: &crate::ServingSnapshot, verbose: bool) -> Option<Self> {
        let now = Instant::now();
        let mut total = 0_u32;
        let mut healthy = 0_u32;
        let mut details: BTreeMap<String, String> = BTreeMap::new();
        for (name, entry) in snap.services.iter() {
            if entry.policy.readiness != ReadinessImpact::Gate {
                continue;
            }
            total += 1;
            let health = entry.snapshot();
            let stale = health.is_stale(now, entry.policy.health_max_age);
            if matches!(health.state, ServiceHealth::Ready) && !stale {
                healthy += 1;
            }
            // Only verbose responses read the detail: a non-verbose probe
            // pays for the counts alone, not for escaped per-service detail.
            if verbose {
                details.insert(escape_json_string(name), gate_detail_entry(health, stale));
            }
        }
        if total == 0 {
            return None;
        }
        Some(Self {
            total,
            healthy,
            degraded: total - healthy,
            verbose_detail: verbose.then(|| gate_detail_json(&details)),
        })
    }

    /// Whether any gate service fails its readiness policy.
    fn any_degraded(&self) -> bool {
        self.degraded > 0
    }

    /// The `"services"` JSON value for the `/ready` body.
    fn to_json(&self) -> String {
        let mut fields = vec![
            format!(r#""total":{}"#, self.total),
            format!(r#""healthy":{}"#, self.healthy),
            format!(r#""degraded":{}"#, self.degraded),
        ];
        if let Some(detail) = &self.verbose_detail {
            fields.push(format!(r#""detail":{detail}"#));
        }
        json_object(&fields)
    }
}

/// One gate service's verbose detail entry: state, reason, and staleness.
fn gate_detail_entry(health: praxis_filter::HealthSnapshot, stale: bool) -> String {
    let state = services_admin::health_state_token(health.state);
    let reason = match services_admin::health_reason_token(health.state) {
        Some(reason) => format!(r#""{reason}""#),
        None => "null".to_owned(),
    };
    format!(r#""state":"{state}","reason":{reason},"stale":{stale}"#)
}

/// Render the verbose gate-detail object: names pre-escaped, order
/// deterministic.
fn gate_detail_json(details: &BTreeMap<String, String>) -> String {
    let entries: Vec<String> = details
        .iter()
        .map(|(name, value)| format!(r#""{name}":{{{value}}}"#))
        .collect();
    json_object(&entries)
}

/// Render `{...}` from ordered `"key":value` fragments.
fn json_object(fields: &[String]) -> String {
    format!("{{{}}}", fields.join(","))
}

/// Build the `/ready` response status and body from a health registry and
/// the gate-service aggregate.
///
/// Used by [`PingoraHealthService`] to build a `/ready` response. With no
/// gate services (`gates == None`) the status and body are byte-identical
/// to the cluster-only behavior.
fn compute_ready_response(
    registry: Option<&HealthRegistry>,
    verbose: bool,
    readiness: ReadinessMode,
    gates: Option<&GateServices>,
) -> (u16, String) {
    let mut degraded = gates.is_some_and(GateServices::any_degraded);
    let clusters = registry.map(|registry| cluster_health_json(registry, verbose, readiness, &mut degraded));
    let (status_str, status_code) = if degraded { ("degraded", 503) } else { ("ok", 200) };
    (status_code, format_ready_body(status_str, clusters.as_deref(), gates))
}

/// Build the `"clusters"` JSON value from a non-empty registry.
fn cluster_health_json(
    registry: &HealthRegistry,
    verbose: bool,
    readiness: ReadinessMode,
    degraded: &mut bool,
) -> String {
    if registry.is_empty() {
        return r#"{"total":0,"healthy":0,"degraded":0}"#.to_owned();
    }
    let agg = aggregate_health(registry, verbose);
    if agg.any_down && readiness == ReadinessMode::Upstreams {
        *degraded = true;
    }
    let mut fields = vec![
        format!(r#""total":{}"#, agg.total),
        format!(r#""healthy":{}"#, agg.healthy),
        format!(r#""degraded":{}"#, agg.degraded),
    ];
    if let Some(detail) = &agg.verbose_detail {
        fields.push(format!(r#""detail":{detail}"#));
    }
    json_object(&fields)
}

/// Assemble the `/ready` body: status, then the cluster and gate-service
/// sections that exist.
fn format_ready_body(status_str: &str, clusters: Option<&str>, gates: Option<&GateServices>) -> String {
    use std::fmt::Write as _;

    let mut body = format!(r#"{{"status":"{status_str}""#);
    if let Some(clusters) = clusters {
        _ = write!(body, r#","clusters":{clusters}"#);
    }
    if let Some(gates) = gates {
        _ = write!(body, r#","services":{}"#, gates.to_json());
    }
    body.push('}');
    body
}

// -----------------------------------------------------------------------------
// Aggregation Utilities
// -----------------------------------------------------------------------------

/// Aggregated cluster health counts for `/ready` responses.
struct HealthAggregate {
    /// Total number of clusters.
    total: u32,

    /// Clusters with at least one healthy endpoint.
    healthy: u32,

    /// Clusters with zero healthy endpoints.
    degraded: u32,

    /// Whether any cluster has zero healthy endpoints.
    any_down: bool,

    /// Verbose per-cluster JSON detail (only when verbose mode is on).
    verbose_detail: Option<String>,
}

/// Walk the registry and compute aggregate counts.
fn aggregate_health(registry: &HealthRegistry, verbose: bool) -> HealthAggregate {
    let mut agg = HealthAggregate {
        total: 0,
        healthy: 0,
        degraded: 0,
        any_down: false,
        verbose_detail: verbose.then(|| String::from("{")),
    };
    let mut first = true;
    for (name, state) in registry.iter() {
        let (h, total) = state.endpoint_counts();
        agg.total += 1;
        if h == 0 {
            agg.any_down = true;
            agg.degraded += 1;
        } else {
            agg.healthy += 1;
        }
        append_verbose_detail(&mut agg.verbose_detail, &mut first, name, h, total);
    }
    if let Some(vj) = &mut agg.verbose_detail {
        vj.push('}');
    }
    agg
}

/// Append a single cluster's detail to the verbose JSON string.
fn append_verbose_detail(detail: &mut Option<String>, first: &mut bool, name: &str, healthy: usize, total: usize) {
    use std::fmt::Write as _;

    let Some(vj) = detail else { return };
    if !*first {
        vj.push(',');
    }
    *first = false;
    let escaped = escape_json_string(name);
    let unhealthy = total - healthy;
    _ = write!(
        vj,
        r#""{escaped}":{{"healthy":{healthy},"unhealthy":{unhealthy},"total":{total}}}"#,
    );
}

// -----------------------------------------------------------------------------
// Utilities (Generators)
// -----------------------------------------------------------------------------

/// Build an HTTP response containing Prometheus text exposition format.
///
/// Returns 200 with `text/plain; version=0.0.4` content type when the
/// recorder is installed, or 503 if it has not been initialised.
#[expect(clippy::expect_used, reason = "valid static response")]
fn prometheus_response() -> Response<Vec<u8>> {
    match metrics::render_prometheus() {
        Some(body) => Response::builder()
            .status(200)
            .header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            .body(body.into_bytes())
            .expect("valid prometheus response"),
        None => Response::builder()
            .status(503)
            .header("Content-Type", "text/plain")
            .body(b"metrics recorder not installed\n".to_vec())
            .expect("valid error response"),
    }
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
    use std::{collections::HashMap, sync::atomic::AtomicUsize};

    use praxis_core::health::{ClusterHealthEntry, EndpointHealth};
    use tokio::sync::Notify;

    use super::*;
    use crate::http::pingora::health::new_listener_meta_store;

    #[tokio::test(start_paused = true)]
    async fn prometheus_upkeep_waits_for_interval_and_does_not_catch_up() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(Notify::new());
        let observed = Arc::clone(&calls);
        let observed_completed = Arc::clone(&completed);
        let task = tokio::spawn(run_prometheus_upkeep(
            shutdown_rx,
            Duration::from_secs(5),
            Arc::new(move || {
                observed.fetch_add(1, Ordering::SeqCst);
                observed_completed.notify_one();
            }),
        ));

        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 0, "upkeep must not run immediately");

        tokio::time::advance(Duration::from_secs(15)).await;
        completed.notified().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "missed intervals must not queue passes"
        );

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn readiness_uses_only_its_own_server_controller() {
        let first = Arc::new(crate::ListenerPipelines::new(HashMap::new()));
        let signal = first.overload();
        let second = Arc::new(crate::ListenerPipelines::new(HashMap::new()));
        let one =
            PingoraHealthService::new(None, false).with_live_pipelines(first, new_listener_meta_store(HashMap::new()));
        let two =
            PingoraHealthService::new(None, false).with_live_pipelines(second, new_listener_meta_store(HashMap::new()));
        signal.update(
            praxis_core::overload::EngagedActions {
                fail_readiness: true,
                ..Default::default()
            },
            1.0,
        );
        assert_eq!(one.ready_response().0, 503);
        assert_eq!(two.ready_response().0, 200);
        assert_eq!(PingoraHealthService::new(None, false).ready_response().0, 200);
        signal.clear();
        assert_eq!(one.ready_response().0, 200);
    }

    #[test]
    fn readiness_prioritizes_drain_over_saturated_overload() {
        let lifecycle = LifecycleHandle::new();
        let pipelines = Arc::new(crate::ListenerPipelines::new(HashMap::new()));
        let signal = pipelines.overload();
        signal.update(
            praxis_core::overload::EngagedActions {
                fail_readiness: true,
                ..Default::default()
            },
            1.0,
        );
        let service = PingoraHealthService::new(None, false)
            .with_lifecycle(lifecycle.clone())
            .with_live_pipelines(pipelines, new_listener_meta_store(HashMap::new()));
        assert_eq!(
            service.ready_response(),
            (503, r#"{"status":"initializing"}"#.to_owned())
        );
        lifecycle.mark_serving().unwrap();
        assert_eq!(service.ready_response(), (503, r#"{"status":"overloaded"}"#.to_owned()));
        let response = service.ready_response_with(|| {
            assert!(lifecycle.begin_drain());
        });
        assert_eq!(response, (503, r#"{"status":"draining"}"#.to_owned()));
        signal.clear();
        assert_eq!(service.ready_response(), (503, r#"{"status":"draining"}"#.to_owned()));
        lifecycle.mark_stopped();
        assert_eq!(service.ready_response(), (503, r#"{"status":"stopped"}"#.to_owned()));
    }

    #[test]
    fn ready_resolves_from_live_pipelines_not_stale_startup_snapshot() {
        let entry = ClusterHealthEntry::new(vec![EndpointHealth::new()], vec![Arc::from("10.0.0.1:80")], None, None);
        entry.endpoints()[0].mark_unhealthy();
        let degraded: HealthRegistry = Arc::new([(Arc::from("backend"), Arc::new(entry))].into_iter().collect());

        let stale = PingoraHealthService::new(Some(Arc::clone(&degraded)), false);
        assert_eq!(
            stale.ready_response().0,
            200,
            "serving readiness ignores a fully degraded startup snapshot"
        );

        let pipelines = Arc::new(crate::ListenerPipelines::new(HashMap::new()));
        let meta = new_listener_meta_store(HashMap::new());
        let live = PingoraHealthService::new(Some(degraded), false)
            .with_readiness(ReadinessMode::Upstreams)
            .with_live_pipelines(pipelines, meta);
        assert_eq!(
            live.ready_response().0,
            200,
            "/ready must resolve from live pipelines, not the frozen startup snapshot"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn prometheus_upkeep_stops_before_the_first_pass() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&calls);
        let task = tokio::spawn(run_prometheus_upkeep(
            shutdown_rx,
            Duration::from_secs(5),
            Arc::new(move || {
                observed.fetch_add(1, Ordering::SeqCst);
            }),
        ));

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn prometheus_upkeep_observes_shutdown_during_a_blocking_pass() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let started = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicUsize::new(0));
        let started_signal = Arc::new(Notify::new());
        let observed_started = Arc::clone(&started);
        let observed_release = Arc::clone(&release);
        let observed_signal = Arc::clone(&started_signal);
        let task = tokio::spawn(run_prometheus_upkeep(
            shutdown_rx,
            Duration::from_secs(5),
            Arc::new(move || {
                observed_started.store(1, Ordering::SeqCst);
                observed_signal.notify_one();
                while observed_release.load(Ordering::SeqCst) == 0 {
                    std::thread::yield_now();
                }
            }),
        ));

        tokio::time::advance(Duration::from_secs(5)).await;
        started_signal.notified().await;
        assert_eq!(started.load(Ordering::SeqCst), 1);

        shutdown_tx.send(true).unwrap();
        task.await.unwrap();
        release.store(1, Ordering::SeqCst);
    }

    #[test]
    fn json_response_200() {
        let resp = json_response(200, b"{}");
        assert_eq!(resp.status(), 200, "status should be 200");
        assert_eq!(
            resp.headers()["Content-Type"],
            "application/json",
            "content-type should be JSON"
        );
        assert_eq!(resp.body(), b"{}", "body should match input");
    }

    #[test]
    fn json_response_404() {
        let resp = json_response(404, br#"{"error":"not found"}"#);
        assert_eq!(resp.status(), 404, "status should be 404");
        assert_eq!(resp.body(), br#"{"error":"not found"}"#, "body should match input");
    }

    #[test]
    fn json_response_content_type_is_application_json() {
        let resp = json_response(503, b"{}");
        assert_eq!(
            resp.headers()["Content-Type"],
            "application/json",
            "content-type should be application/json"
        );
    }

    #[test]
    /// A missing health registry keeps `/ready` ready.
    fn ready_no_registry_returns_200() {
        let svc = PingoraHealthService::new(None, false);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 200, "no registry should return 200");
        assert!(body.contains("ok"), "body should contain ok");
    }

    #[test]
    /// Lifecycle phases gate readiness before the upstream policy.
    fn ready_follows_lifecycle_before_upstream_policy() {
        let lifecycle = LifecycleHandle::new();
        let svc = PingoraHealthService::new(None, false).with_lifecycle(lifecycle.clone());

        assert_eq!(svc.ready_response(), (503, r#"{"status":"initializing"}"#.to_owned()));
        lifecycle.mark_serving().unwrap();
        assert_eq!(svc.ready_response(), (200, r#"{"status":"ok"}"#.to_owned()));
        assert!(lifecycle.begin_drain());
        assert_eq!(svc.ready_response(), (503, r#"{"status":"draining"}"#.to_owned()));
    }

    #[test]
    /// Upstreams mode still follows lifecycle phases.
    fn ready_upstreams_mode_follows_lifecycle() {
        let lifecycle = LifecycleHandle::new();
        let registry: HealthRegistry = Arc::new([(Arc::from("backend"), make_health_entry(1))].into_iter().collect());
        let svc = PingoraHealthService::new(Some(registry), false)
            .with_readiness(ReadinessMode::Upstreams)
            .with_lifecycle(lifecycle.clone());

        assert_eq!(svc.ready_response().0, 503);
        lifecycle.mark_serving().unwrap();
        assert_eq!(svc.ready_response().0, 200);
        assert!(lifecycle.begin_drain());
        assert_eq!(svc.ready_response(), (503, r#"{"status":"draining"}"#.to_owned()));
    }

    #[test]
    /// A stopped lifecycle reports readiness distinctly.
    fn ready_reports_stopped_lifecycle_distinctly() {
        let lifecycle = LifecycleHandle::new();
        let svc = PingoraHealthService::new(None, false).with_lifecycle(lifecycle.clone());

        lifecycle.mark_stopped();

        assert_eq!(svc.ready_response(), (503, r#"{"status":"stopped"}"#.to_owned()));
    }

    #[test]
    /// A stop between the two lifecycle reads still reports stopped.
    fn ready_reports_a_stop_that_lands_between_lifecycle_reads() {
        let lifecycle = LifecycleHandle::new();
        let svc = PingoraHealthService::new(None, false).with_lifecycle(lifecycle.clone());

        lifecycle.mark_serving().unwrap();
        let response = svc.ready_response_with(|| lifecycle.mark_stopped());

        assert_eq!(response, (503, r#"{"status":"stopped"}"#.to_owned()));
    }

    #[test]
    /// An empty health registry keeps `/ready` ready.
    fn ready_empty_registry_returns_200() {
        let registry: HealthRegistry = Arc::new(HashMap::new());
        let svc = PingoraHealthService::new(Some(registry), false);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 200, "empty registry should return 200");
        assert!(body.contains("ok"), "body should contain ok");
        assert!(body.contains("clusters"), "body should contain clusters key");
    }

    #[test]
    /// An all-healthy registry reports ready with the aggregate body.
    fn ready_all_healthy_returns_200_aggregate() {
        let mut map = HashMap::new();
        map.insert(Arc::from("backend"), make_health_entry(2));
        let registry: HealthRegistry = Arc::new(map);
        let svc = PingoraHealthService::new(Some(registry), false);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 200, "all-healthy should return 200");
        assert!(body.contains(r#""total":1"#), "should report 1 total cluster: {body}");
        assert!(
            body.contains(r#""healthy":1"#),
            "should report 1 healthy cluster: {body}"
        );
        assert!(body.contains(r#""degraded":0"#), "should report 0 degraded: {body}");
        assert!(
            !body.contains("backend"),
            "non-verbose should not contain cluster names: {body}"
        );
    }

    #[test]
    /// Verbose readiness includes per-cluster detail.
    fn ready_all_healthy_verbose_returns_detail() {
        let mut map = HashMap::new();
        map.insert(Arc::from("backend"), make_health_entry(2));
        let registry: HealthRegistry = Arc::new(map);
        let svc = PingoraHealthService::new(Some(registry), true);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 200, "all-healthy verbose should return 200");
        assert!(body.contains("backend"), "verbose should contain cluster names: {body}");
        assert!(body.contains("detail"), "verbose should contain detail key: {body}");
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&body);
        assert!(parsed.is_ok(), "output should be valid JSON: {body}");
    }

    #[test]
    /// Serving mode ignores upstream health for readiness.
    fn ready_some_unhealthy_returns_200() {
        let mut map = HashMap::new();
        let entry = make_health_entry(2);
        entry.endpoints()[1].mark_unhealthy();
        map.insert(Arc::from("backend"), entry);
        let registry: HealthRegistry = Arc::new(map);
        let svc = PingoraHealthService::new(Some(registry), false);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 200, "partial healthy should return 200");
        assert!(
            body.contains(r#""healthy":1"#),
            "should report 1 healthy cluster: {body}"
        );
        assert!(
            body.contains(r#""degraded":0"#),
            "partially healthy still counts as healthy: {body}"
        );
    }

    #[test]
    /// Serving mode stays ready when all upstreams are unhealthy.
    fn ready_all_unhealthy_is_ready_by_default() {
        let mut map = HashMap::new();
        let entry = make_health_entry(1);
        entry.endpoints()[0].mark_unhealthy();
        map.insert(Arc::from("backend"), entry);
        let registry: HealthRegistry = Arc::new(map);
        let svc = PingoraHealthService::new(Some(registry), false);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 200, "serving readiness should ignore upstream health");
        assert!(body.contains(r#""status":"ok""#), "status should be ok: {body}");
        assert!(body.contains(r#""degraded":1"#), "should report 1 degraded: {body}");
        assert!(
            !body.contains("backend"),
            "non-verbose should not contain cluster names: {body}"
        );
    }

    #[test]
    /// Upstreams mode returns 503 for a degraded cluster.
    fn ready_upstreams_mode_returns_503_for_degraded_cluster() {
        let mut map = HashMap::new();
        map.insert(Arc::from("good"), make_health_entry(1));
        let bad = make_health_entry(1);
        bad.endpoints()[0].mark_unhealthy();
        map.insert(Arc::from("bad"), bad);
        let registry: HealthRegistry = Arc::new(map);
        let svc = PingoraHealthService::new(Some(registry), false).with_readiness(ReadinessMode::Upstreams);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 503, "any cluster with zero healthy should trigger 503");
        assert!(body.contains(r#""total":2"#), "should report 2 total clusters: {body}");
        assert!(
            !body.contains("good"),
            "non-verbose should not contain cluster names: {body}"
        );
        assert!(
            !body.contains("bad"),
            "non-verbose should not contain cluster names: {body}"
        );
    }

    #[test]
    fn ready_verbose_escapes_cluster_names_with_special_chars() {
        let mut map = HashMap::new();
        map.insert(Arc::from(r#"back"end"#), make_health_entry(1));
        let registry: HealthRegistry = Arc::new(map);
        let svc = PingoraHealthService::new(Some(registry), true);
        let (_status, body) = svc.ready_response();
        assert!(
            body.contains(r#"back\"end"#),
            "cluster name with quotes should be escaped in verbose mode: {body}"
        );
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&body);
        assert!(parsed.is_ok(), "output should be valid JSON: {body}");
    }

    /// Gate services compose into `/ready`: freshness policy, advisory
    /// isolation, and verbose gating all hold against a real registry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ready_composes_cluster_and_gate_services_respecting_freshness_and_verbose() {
        use praxis_core::config::{ReadinessImpact, ServicePolicyOverrides};

        use super::services_admin::fixture::{commit_generation, instance, registry, serving_pipelines};

        let control = praxis_filter::TestServiceControl::new();
        let (factories, registry_arc) = registry(&control);
        let tiny_max_age = ServicePolicyOverrides {
            health_max_age: Some(Duration::from_millis(10)),
            ..ServicePolicyOverrides::default()
        };
        let generation = commit_generation(
            &registry_arc,
            &factories,
            vec![
                // A state-driven gate service: never expires.
                instance("pg_pool:main", "label: pg\n", tiny_max_age.clone()),
                // A heartbeat gate service: fails closed until a sample lands,
                // and expires after the tiny max age.
                instance("hb:main", "label: hb\nhealth: heartbeat\n", tiny_max_age.clone()),
                // An advisory service: reported, never gating.
                instance(
                    "audit:main",
                    "label: audit\n",
                    ServicePolicyOverrides {
                        readiness: Some(ReadinessImpact::Advisory),
                        ..ServicePolicyOverrides::default()
                    },
                ),
            ],
        )
        .await;
        let pipelines = serving_pipelines(BTreeMap::new(), Arc::clone(&generation));
        let meta = new_listener_meta_store(HashMap::new());

        // A heartbeat gate with no sample yet fails closed.
        let svc = PingoraHealthService::new(None, false).with_live_pipelines(Arc::clone(&pipelines), Arc::clone(&meta));
        let (status, body) = svc.ready_response();
        assert_eq!(status, 503, "never-observed heartbeat gate must fail readiness: {body}");
        assert!(
            body.contains(r#""services":{"total":2,"healthy":1,"degraded":1}"#),
            "non-verbose counts gate services only, without names: {body}"
        );
        assert!(
            !body.contains("pg_pool:main"),
            "non-verbose must not name services: {body}"
        );
        assert!(
            !body.contains("audit:main"),
            "advisory services never enter the counts: {body}"
        );

        // A recorded heartbeat sample restores readiness.
        control.record_heartbeat("hb", ServiceHealth::Ready);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 200, "a fresh heartbeat sample keeps readiness: {body}");

        // A degraded gate service fails readiness; an advisory one never does.
        control.set_degraded("pg", true);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 503, "a degraded gate service must fail readiness: {body}");
        control.set_degraded("pg", false);
        control.set_degraded("audit", true);
        let (status, body) = svc.ready_response();
        assert_eq!(status, 200, "an advisory service never fails readiness: {body}");
        assert!(
            !body.contains("audit:main"),
            "advisory services stay invisible to non-verbose readiness: {body}"
        );
        control.set_degraded("audit", false);

        // A stale heartbeat sample fails readiness; state-driven never expires.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (status, body) = svc.ready_response();
        assert_eq!(status, 503, "an aged heartbeat sample must fail readiness: {body}");
        control.record_heartbeat("hb", ServiceHealth::Ready);
        let (status, _body) = svc.ready_response();
        assert_eq!(status, 200, "a re-recorded sample restores readiness");
        // The state-driven gate service stayed ready across the same sleep.

        // Verbose mode adds per-service detail without changing the verdict.
        let verbose = PingoraHealthService::new(None, true).with_live_pipelines(pipelines, meta);
        let (status, body) = verbose.ready_response();
        assert_eq!(status, 200, "verbose keeps the aggregate verdict: {body}");
        assert!(
            body.contains(r#""pg_pool:main":{"state":"ready""#),
            "verbose names gate services: {body}"
        );
        assert!(
            body.contains(r#""hb:main":{"state":"ready","reason":null,"stale":false}"#),
            "verbose carries per-service state, reason, and staleness: {body}"
        );
        assert!(
            !body.contains("audit:main"),
            "advisory services stay out of gate detail: {body}"
        );
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&body);
        assert!(parsed.is_ok(), "output should be valid JSON: {body}");

        // Zero gate services in the snapshot keep the response byte-identical.
        let none = serving_pipelines(BTreeMap::new(), Arc::new(praxis_filter::ServiceGeneration::empty(0)));
        let empty_snap =
            PingoraHealthService::new(None, false).with_live_pipelines(none, new_listener_meta_store(HashMap::new()));
        assert_eq!(
            empty_snap.ready_response(),
            (200, r#"{"status":"ok"}"#.to_owned()),
            "no gate services means the pre-services body"
        );
    }

    #[test]
    fn escape_json_string_handles_backslash() {
        assert_eq!(escape_json_string(r"a\b"), r"a\\b", "backslash should be escaped");
    }

    #[test]
    fn escape_json_string_handles_quote() {
        assert_eq!(escape_json_string(r#"a"b"#), r#"a\"b"#, "quote should be escaped");
    }

    #[test]
    fn escape_json_string_handles_newline_cr_tab() {
        assert_eq!(
            escape_json_string("a\nb\rc\td"),
            "a\\nb\\rc\\td",
            "newline, carriage return, tab should use short escapes"
        );
    }

    #[test]
    fn escape_json_string_handles_other_control_chars() {
        let input = String::from_utf8(vec![0x00, 0x01, 0x1F]).unwrap();
        let expected = ["\\u0000", "\\u0001", "\\u001f"].concat();
        assert_eq!(
            escape_json_string(&input),
            expected,
            "other control chars should use \\uXXXX format"
        );
    }

    #[test]
    fn escape_json_string_noop_for_plain() {
        assert_eq!(
            escape_json_string("simple"),
            "simple",
            "plain string should pass through"
        );
    }

    #[test]
    fn prometheus_response_returns_200_with_valid_content_type() {
        metrics::install_prometheus_recorder();
        ::metrics::counter!("praxis_test_prometheus_response_total").increment(1);
        let resp = prometheus_response();
        assert_eq!(resp.status(), 200, "should be 200 when recorder is installed");
        assert_eq!(
            resp.headers()["Content-Type"],
            "text/plain; version=0.0.4; charset=utf-8",
            "content-type should be Prometheus text format"
        );
        let body = std::str::from_utf8(resp.body()).expect("prometheus body should be valid UTF-8");
        assert!(!body.is_empty(), "prometheus body should not be empty");
        assert!(
            body.contains("praxis_test_prometheus_response_total"),
            "prometheus body should contain recorded test metric: {body}"
        );
    }

    #[tokio::test]
    #[cfg(feature = "pingora")]
    async fn loopback_bound_admin_rejects_rebound_host_on_every_route() {
        let (svc, _registry) = kv_admin(true);
        for path in [
            "/healthy",
            "/ready",
            "/metrics",
            "/api/kv/test",
            "/api/kv/test/color",
            "/api/pipelines",
            "/api/services",
            "/api/stats",
            "/api/log-level",
            "/unknown",
        ] {
            let raw = format!("GET {path} HTTP/1.1\r\nHost: attacker.example:9901\r\n\r\n");
            let resp = serve(&svc, raw.as_bytes()).await;
            assert_eq!(
                resp.status().as_u16(),
                421,
                "GET {path} with a rebound Host must be 421"
            );
            assert_eq!(
                resp.body(),
                br#"{"error":"misdirected request"}"#,
                "GET {path} rejection must be the JSON error"
            );
        }
    }

    #[tokio::test]
    #[cfg(feature = "pingora")]
    async fn loopback_bound_admin_rejects_rebound_kv_mutations() {
        let (svc, registry) = kv_admin(true);

        let put = b"PUT /api/kv/test/color HTTP/1.1\r\nHost: attacker.example\r\nContent-Length: 3\r\n\r\nred";
        assert_eq!(serve(&svc, put).await.status().as_u16(), 421, "rebound PUT must be 421");

        let delete = b"DELETE /api/kv/test/color HTTP/1.1\r\nHost: attacker.example\r\n\r\n";
        assert_eq!(
            serve(&svc, delete).await.status().as_u16(),
            421,
            "rebound DELETE must be 421"
        );

        assert_eq!(
            registry.get("test").unwrap().get("color").as_deref(),
            Some("blue"),
            "rejected mutations must leave the store untouched"
        );
    }

    #[tokio::test]
    #[cfg(feature = "pingora")]
    async fn loopback_bound_admin_serves_loopback_hosts() {
        let (svc, registry) = kv_admin(true);

        let put = b"PUT /api/kv/test/color HTTP/1.1\r\nHost: 127.0.0.1:9901\r\nContent-Length: 3\r\n\r\nred";
        assert_eq!(
            serve(&svc, put).await.status().as_u16(),
            200,
            "IPv4 loopback PUT must pass"
        );
        assert_eq!(
            registry.get("test").unwrap().get("color").as_deref(),
            Some("red"),
            "loopback PUT must update the store"
        );

        for host in ["localhost", "LOCALHOST.:9901", "[::1]:9901"] {
            let raw = format!("GET /api/kv/test HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let resp = serve(&svc, raw.as_bytes()).await;
            assert_eq!(resp.status().as_u16(), 200, "Host {host} must be served");
        }

        let healthy = serve(&svc, b"GET /healthy HTTP/1.1\r\nHost: localhost:9901\r\n\r\n").await;
        assert_eq!(
            healthy.status().as_u16(),
            404,
            "health routes are not exposed on the admin API listener"
        );
    }

    #[tokio::test]
    #[cfg(feature = "pingora")]
    async fn loopback_bound_admin_serves_http10_request_without_host() {
        let (svc, _registry) = kv_admin(true);
        let resp = serve(&svc, b"GET /api/stats HTTP/1.0\r\n\r\n").await;
        assert_eq!(
            resp.status().as_u16(),
            404,
            "a Host-less HTTP/1.0 admin request must be served"
        );
    }

    #[tokio::test]
    #[cfg(feature = "pingora")]
    async fn loopback_bound_health_listener_guards_all_routes_and_only_serves_health_routes() {
        let svc = PingoraHealthService::new(None, false).require_loopback_host(true);

        for path in ["/healthy", "/ready", "/metrics"] {
            let rebound = format!("GET {path} HTTP/1.1\r\nHost: attacker.example\r\n\r\n");
            assert_eq!(serve(&svc, rebound.as_bytes()).await.status().as_u16(), 421, "{path}");
            let loopback = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            assert_ne!(serve(&svc, loopback.as_bytes()).await.status().as_u16(), 404, "{path}");
        }

        let admin_route = serve(&svc, b"GET /api/stats HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(
            admin_route.status().as_u16(),
            404,
            "the health listener must not serve admin API routes"
        );
    }

    /// `/api/services` is admin-only: the metrics listener 404s it, only
    /// GET/HEAD are allowed, and a rebound Host on a loopback bind is 421.
    #[tokio::test]
    #[cfg(feature = "pingora")]
    async fn api_services_enforces_admin_only_mount_405_method_and_421_host_guards() {
        let (_factories, registry) = services_admin::fixture::registry(&praxis_filter::TestServiceControl::new());
        let pipelines = Arc::new(crate::ListenerPipelines::new(HashMap::new()));
        let admin = PingoraAdminService::new(
            None,
            None,
            Some((pipelines, new_listener_meta_store(HashMap::new()))),
            Some(registry.overlap_view()),
            None,
            None,
            false,
        )
        .require_loopback_host(true);

        let served = serve(&admin, b"GET /api/services HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(served.status().as_u16(), 200, "the admin listener serves the aggregate");

        let posted = serve(&admin, b"POST /api/services HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(posted.status().as_u16(), 405, "POST must be method-not-allowed");
        assert_eq!(
            posted.headers().get("Allow").map(http::HeaderValue::as_bytes),
            Some(b"GET, HEAD".as_slice()),
            "the Allow header is fixed"
        );

        let rebound = serve(&admin, b"GET /api/services HTTP/1.1\r\nHost: evil.example.com\r\n\r\n").await;
        assert_eq!(rebound.status().as_u16(), 421, "a rebound Host must be misdirected");

        let health = PingoraHealthService::new(None, false);
        let metrics_listener = serve(&health, b"GET /api/services HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(
            metrics_listener.status().as_u16(),
            404,
            "the health listener must not serve admin API routes"
        );
    }

    /// A `/metrics` scrape on the health listener refreshes the per-service
    /// gauges straight from the serving snapshot and the retirement
    /// transitions, without any `/api/services` call.
    #[tokio::test]
    #[cfg(feature = "pingora")]
    async fn metrics_scrape_refreshes_service_gauges_without_the_services_api() {
        metrics::install_prometheus_recorder();
        let control = praxis_filter::TestServiceControl::new();
        let (factories, registry) = services_admin::fixture::registry(&control);
        registry.set_metric_observer(Arc::new(metrics::record_service_event));

        let hanging_stop = praxis_core::config::ServicePolicyOverrides {
            stop_deadline: Some(Duration::from_secs(600)),
            ..praxis_core::config::ServicePolicyOverrides::default()
        };
        // Generation 1 carries a live pool plus a service whose stop hangs;
        // generation 2 removes it, leaving one draining instance.
        services_admin::fixture::commit_generation(
            &registry,
            &factories,
            vec![
                services_admin::fixture::instance("old:main", "label: old\nstop: hang\n", hanging_stop),
                services_admin::fixture::instance(
                    "pg:main",
                    "label: pg\n",
                    praxis_core::config::ServicePolicyOverrides::default(),
                ),
            ],
        )
        .await;
        let generation = services_admin::fixture::commit_generation(
            &registry,
            &factories,
            vec![services_admin::fixture::instance(
                "pg:main",
                "label: pg\n",
                praxis_core::config::ServicePolicyOverrides::default(),
            )],
        )
        .await;

        let pipelines = services_admin::fixture::serving_pipelines(BTreeMap::new(), Arc::clone(&generation));
        let svc = PingoraHealthService::new(None, false)
            .with_live_pipelines(pipelines, new_listener_meta_store(HashMap::new()));
        let resp = serve(&svc, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert_eq!(resp.status().as_u16(), 200, "the metrics scrape must succeed");
        let body = String::from_utf8_lossy(resp.body());
        assert!(
            body.contains(r#"praxis_service_health_state{service="pg:main",state="ready",stale="false"} 1"#),
            "the scrape publishes the live service's health state:\n{body}"
        );
        assert!(
            body.contains(r#"praxis_service_draining_instances{service="old:main"} 1"#),
            "the scrape carries the retirement's draining gauge:\n{body}"
        );
        assert!(
            body.contains(r#"praxis_service_abandoned_instances{service="old:main"} 0"#),
            "the scrape carries the abandoned gauge:\n{body}"
        );
    }

    #[tokio::test]
    #[cfg(feature = "pingora")]
    async fn admin_without_loopback_requirement_serves_any_host() {
        let (svc, registry) = kv_admin(false);
        let put = b"PUT /api/kv/test/color HTTP/1.1\r\nHost: admin.internal.example\r\nContent-Length: 3\r\n\r\nred";
        assert_eq!(
            serve(&svc, put).await.status().as_u16(),
            200,
            "a non-loopback bind must accept DNS-name Hosts"
        );
        assert_eq!(
            registry.get("test").unwrap().get("color").as_deref(),
            Some("red"),
            "a non-loopback bind must keep mutations working"
        );
    }

    #[test]
    fn admin_host_check_is_off_by_default() {
        let svc = PingoraAdminService::new(None, None, None, None, None, None, false);
        assert!(
            !svc.require_loopback_host,
            "PingoraAdminService::new must not change behaviour for embedders"
        );
    }

    #[test]
    fn legacy_probe_warning_is_once_per_admin_service() {
        for path in ["/healthy", "/ready", "/metrics"] {
            let svc = PingoraAdminService::new(None, None, None, None, None, None, false);
            assert!(svc.should_warn_for_legacy_probe(path), "first {path} should warn");
            assert!(
                !svc.should_warn_for_legacy_probe(path),
                "repeated {path} should not warn"
            );
        }

        let svc = PingoraAdminService::new(None, None, None, None, None, None, false);
        assert!(
            !svc.should_warn_for_legacy_probe("/api/stats"),
            "API paths should not warn"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Build an admin service with a `test` KV store holding `color=blue`.
    #[cfg(feature = "pingora")]
    fn kv_admin(require_loopback_host: bool) -> (PingoraAdminService, KvStoreRegistry) {
        let registry = KvStoreRegistry::new();
        registry.get_or_create_memory("test").set("color", Arc::from("blue"));
        let svc = PingoraAdminService::new(None, Some(registry.clone()), None, None, None, None, false)
            .require_loopback_host(require_loopback_host);
        (svc, registry)
    }

    /// Serve one raw HTTP request through `svc` over an in-memory stream.
    #[cfg(feature = "pingora")]
    async fn serve<S: pingora_core::apps::http_app::ServeHttp + Sync>(svc: &S, raw: &[u8]) -> Response<Vec<u8>> {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(65_536); // 64 KiB
        client.write_all(raw).await.unwrap();
        client.shutdown().await.unwrap();
        let mut session = pingora_core::protocols::http::ServerSession::new_http1(Box::new(server));
        assert!(session.read_request().await.unwrap(), "request header must parse");
        svc.response(&mut session).await
    }

    /// Build a [`ClusterHealthState`] with `n` healthy endpoints for tests.
    fn make_health_entry(n: usize) -> praxis_core::health::ClusterHealthState {
        let eps: Vec<EndpointHealth> = std::iter::repeat_with(EndpointHealth::new).take(n).collect();
        let addrs: Vec<Arc<str>> = (0..n).map(|i| Arc::from(format!("10.0.0.{i}:80"))).collect();
        Arc::new(ClusterHealthEntry::new(eps, addrs, None, None))
    }
}
