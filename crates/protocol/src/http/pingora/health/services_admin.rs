// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! `GET /api/services` admin handler.
//!
//! Combines one `ServingSnapshot` load guard with lock-free
//! `ServiceOverlapView` atomic reads: the response observes the exact
//! generation live traffic serves, holds zero `ServiceHandle`s and zero
//! leases, and never renders a factory configuration
//! (`ErasedService::factory_config` is unreachable from here).

use std::{collections::BTreeSet, time::Instant};

use http::Response;
use praxis_core::config::ReadinessImpact;
use praxis_filter::{HealthFreshness, RetiringServiceView, ServiceHealth, ServiceOverlapView, ServiceReason};
use serde::Serialize;

use crate::{
    ListenerPipelines,
    http::pingora::{json::json_response, metrics},
};

// -----------------------------------------------------------------------------
// Response Bodies
// -----------------------------------------------------------------------------

/// Aggregate `GET /api/services` body.
#[derive(Serialize)]
pub(super) struct ServicesAggregateResponse {
    /// The snapshot's serving generation id.
    pub(super) generation: u64,
    /// Views of the live services, sorted by name.
    pub(super) services: Vec<ServiceAdminView>,
    /// Removed services that still have draining or abandoned instances.
    pub(super) retiring_only: Vec<RetiringServiceView>,
}

/// Per-service `GET /api/services?service=<name>` body.
#[derive(Serialize)]
pub(super) struct ServiceSingleResponse {
    /// The snapshot's serving generation id.
    pub(super) generation: u64,
    /// The requested service's view.
    pub(super) service: ServiceAdminView,
}

/// Read-only view of one live service, carrying only fixed wire tokens and
/// configured names — never configuration values or raw error text.
#[derive(Serialize)]
pub(super) struct ServiceAdminView {
    /// The service's configured name.
    name: String,
    /// The payload type name, for diagnostics.
    type_name: String,
    /// `ready` or `degraded`.
    state: &'static str,
    /// Fixed `snake_case` reason token; `null` when ready.
    reason: Option<&'static str>,
    /// `state_driven`, `observed`, or `never_observed`.
    freshness: &'static str,
    /// Milliseconds since the observed sample; `null` otherwise.
    sample_age_ms: Option<u64>,
    /// Whether health is stale against the policy's `health_max_age`.
    stale: bool,
    /// `gate` or `advisory`.
    readiness: &'static str,
    /// Generation id in which this instance was created.
    created_generation: u64,
    /// Old-generation instances currently draining.
    draining_instances: usize,
    /// Retired instances kept alive only by outstanding leases.
    abandoned_instances: usize,
    /// Dependency names this instance declared in `validate_config`.
    dependencies: BTreeSet<String>,
    /// Live services that declared this one as a dependency.
    dependents: BTreeSet<String>,
    /// Pipeline names referencing this service.
    pipelines: BTreeSet<String>,
}

// -----------------------------------------------------------------------------
// Dispatch
// -----------------------------------------------------------------------------

/// Handle `GET`/`HEAD` `/api/services` (optional `?service=<name>`).
///
/// The whole response is built from one [`ListenerPipelines::snapshot`] load
/// guard, so services, their pipeline references, and the generation id
/// always come from the generation live traffic serves. Overlap counts come
/// from lock-free atomic loads on the registry's overlap view.
pub(super) fn services_response(
    overlap: &ServiceOverlapView,
    pipelines: &ListenerPipelines,
    method: &str,
    query: Option<&str>,
) -> Response<Vec<u8>> {
    if method != "GET" && method != "HEAD" {
        return method_not_allowed();
    }

    let snap = pipelines.snapshot();
    let now = Instant::now();
    let view = overlap.snapshot(&snap.services, &snap.usage, now);
    record_service_view_metrics(&view);
    let resp = match parse_service_query(query) {
        Some(name) => single_service_response(&view, &name, now),
        None => aggregate_services_response(&view, now),
    };

    if method == "HEAD" { as_head_response(resp) } else { resp }
}

/// Parse `service=<name>` from a raw query string.
fn parse_service_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next()?;
        if key != "service" {
            continue;
        }
        let value = parts.next().unwrap_or("");
        if value.is_empty() {
            return None;
        }
        return Some(percent_decode_basic(value));
    }
    None
}

// -----------------------------------------------------------------------------
// View Construction
// -----------------------------------------------------------------------------

/// Build the aggregate `GET /api/services` JSON response.
fn aggregate_services_response(view: &praxis_filter::ServiceSnapshot, now: Instant) -> Response<Vec<u8>> {
    let body = ServicesAggregateResponse {
        generation: view.generation,
        services: view
            .services
            .iter()
            .map(|service| service_admin_view(service, now))
            .collect(),
        retiring_only: view.retiring_only.clone(),
    };
    match serde_json::to_vec(&body) {
        Ok(bytes) => json_response(200, &bytes),
        Err(error) => serialization_failed_response(&error),
    }
}

/// Build the `?service=<name>` JSON response, or the 404 for an unknown name.
fn single_service_response(view: &praxis_filter::ServiceSnapshot, name: &str, now: Instant) -> Response<Vec<u8>> {
    let Some(service) = view.services.iter().find(|service| service.name == name) else {
        return json_response(404, br#"{"error":"service not found"}"#);
    };
    let body = ServiceSingleResponse {
        generation: view.generation,
        service: service_admin_view(service, now),
    };
    match serde_json::to_vec(&body) {
        Ok(bytes) => json_response(200, &bytes),
        Err(error) => serialization_failed_response(&error),
    }
}

/// Convert one [`praxis_filter::ServiceView`] into its wire form.
fn service_admin_view(view: &praxis_filter::ServiceView, now: Instant) -> ServiceAdminView {
    ServiceAdminView {
        name: view.name.clone(),
        type_name: view.type_name.clone(),
        state: health_state_token(view.health.state),
        reason: health_reason_token(view.health.state),
        freshness: freshness_token(view.health.freshness),
        sample_age_ms: sample_age_ms(view.health.freshness, now),
        stale: view.stale,
        readiness: readiness_token(view.policy.readiness),
        created_generation: view.created_generation,
        draining_instances: view.draining_instances,
        abandoned_instances: view.abandoned_instances,
        dependencies: view.dependencies.clone(),
        dependents: view.dependents.clone(),
        pipelines: view.pipelines.clone(),
    }
}

/// Publish the per-service gauges a scrape refreshes: health state and the
/// overlap counts.
fn record_service_view_metrics(view: &praxis_filter::ServiceSnapshot) {
    for service in &view.services {
        metrics::set_service_health_state(
            &service.name,
            matches!(service.health.state, ServiceHealth::Ready),
            service.stale,
        );
        metrics::set_service_overlap_gauges(&service.name, service.draining_instances, service.abandoned_instances);
    }
    for retiring in &view.retiring_only {
        metrics::set_service_overlap_gauges(
            &retiring.name,
            retiring.draining_instances,
            retiring.abandoned_instances,
        );
    }
}

// -----------------------------------------------------------------------------
// Wire Tokens
// -----------------------------------------------------------------------------

/// The fixed `state` wire token for a health state.
pub(super) fn health_state_token(state: ServiceHealth) -> &'static str {
    match state {
        ServiceHealth::Ready => "ready",
        ServiceHealth::Degraded(_) => "degraded",
    }
}

/// The fixed `snake_case` reason token, or `None` when the state is ready.
///
/// `ServiceReason` is open: unknown reasons collapse to `"other"` without
/// detail, so no future variant can leak a secret through this token.
pub(super) fn health_reason_token(state: ServiceHealth) -> Option<&'static str> {
    match state {
        ServiceHealth::Ready => None,
        ServiceHealth::Degraded(reason) => Some(match reason {
            ServiceReason::BackendUnreachable => "backend_unreachable",
            ServiceReason::CredentialsRejected => "credentials_rejected",
            ServiceReason::ShuttingDown => "shutting_down",
            ServiceReason::Other | _ => "other",
        }),
    }
}

/// The fixed `freshness` wire token for a health freshness.
pub(super) fn freshness_token(freshness: HealthFreshness) -> &'static str {
    match freshness {
        HealthFreshness::StateDriven => "state_driven",
        HealthFreshness::Observed(_) => "observed",
        HealthFreshness::NeverObserved => "never_observed",
    }
}

/// The fixed `readiness` wire token for a readiness impact.
pub(super) fn readiness_token(readiness: ReadinessImpact) -> &'static str {
    match readiness {
        ReadinessImpact::Gate => "gate",
        ReadinessImpact::Advisory => "advisory",
    }
}

/// Milliseconds since an observed sample was recorded; `None` otherwise.
fn sample_age_ms(freshness: HealthFreshness, now: Instant) -> Option<u64> {
    match freshness {
        HealthFreshness::Observed(at) => {
            Some(u64::try_from(now.saturating_duration_since(at).as_millis()).unwrap_or(u64::MAX))
        },
        HealthFreshness::StateDriven | HealthFreshness::NeverObserved => None,
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Log and return a generic 500 when the services view fails to serialize.
fn serialization_failed_response(error: &serde_json::Error) -> Response<Vec<u8>> {
    tracing::error!(%error, "services view serialization failed");
    json_response(500, br#"{"error":"serialization failed"}"#)
}

/// Strip the body for HEAD. [`json_response`] sets `Content-Length` from the GET
/// body; remove it after clearing the body so framing follows the empty vec
/// (RFC 9110 §8.6: do not send a misleading `Content-Length: 0`).
fn as_head_response(mut resp: Response<Vec<u8>>) -> Response<Vec<u8>> {
    *resp.body_mut() = Vec::new();
    resp.headers_mut().remove(http::header::CONTENT_LENGTH);
    resp
}

/// 405 with `Allow: GET, HEAD` per RFC 9110 Section 15.5.6.
#[expect(clippy::expect_used, reason = "valid static response")]
fn method_not_allowed() -> Response<Vec<u8>> {
    let body = br#"{"error":"method not allowed"}"#;
    Response::builder()
        .status(405)
        .header("Content-Type", "application/json")
        .header("Content-Length", body.len())
        .header("Allow", "GET, HEAD")
        .body(body.to_vec())
        .expect("valid 405 response")
}

/// Minimal percent-decoding for query values.
fn percent_decode_basic(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let Some(&c) = bytes.get(i) else {
            break;
        };
        match c {
            b'%' if i + 2 < bytes.len() => {
                let h1 = bytes.get(i + 1).copied().and_then(from_hex);
                let h2 = bytes.get(i + 2).copied().and_then(from_hex);
                if let (Some(a), Some(b)) = (h1, h2) {
                    out.push((a << 4) | b);
                    i += 3;
                    continue;
                }
                out.push(c);
                i += 1;
            },
            b'+' => {
                out.push(b' ');
                i += 1;
            },
            other => {
                out.push(other);
                i += 1;
            },
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse one hex nibble.
fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// -----------------------------------------------------------------------------
// Test Fixture (shared with the health service tests)
// -----------------------------------------------------------------------------

/// Builders for the health-module service tests: a real registry running
/// `test_service` instances, committed as real generations.
#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket fixture suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "test fixture")]
pub(crate) mod fixture {
    use std::{
        collections::{BTreeMap, BTreeSet, HashMap},
        sync::Arc,
    };

    use praxis_core::config::{ServiceInstanceConfig, ServicePolicyOverrides, ServicesConfig};
    use praxis_filter::{
        RuntimeMode, ServiceFactoryRegistry, ServiceGeneration, ServiceRegistry, ServiceRuntime, TestServiceControl,
        TestServiceFactory,
    };
    use tokio_util::sync::CancellationToken;

    /// One `test_service` instance entry: typed config from `body` plus
    /// policy overrides.
    pub(crate) fn instance(name: &str, body: &str, policy: ServicePolicyOverrides) -> (String, ServiceInstanceConfig) {
        (
            name.to_owned(),
            ServiceInstanceConfig {
                service_type: "test_service".to_owned(),
                policy,
                config: serde_yaml::from_str(body).expect("test service config should parse"),
            },
        )
    }

    /// A registry running `test_service` on a dedicated one-thread runtime,
    /// with the factory registry kept for later validations.
    pub(crate) fn registry(control: &TestServiceControl) -> (Arc<ServiceFactoryRegistry>, Arc<ServiceRegistry>) {
        let mut factories = ServiceFactoryRegistry::new();
        factories
            .register("test_service", TestServiceFactory::new(control.clone()))
            .expect("test factory should register");
        let factories = Arc::new(factories);
        let runtime = ServiceRuntime::new(RuntimeMode::Owned { threads: 1 }).expect("service runtime should build");
        let registry = Arc::new(ServiceRegistry::shared(runtime, Arc::clone(&factories)));
        (factories, registry)
    }

    /// Validate, provision, and commit one generation of `instances`,
    /// returning the committed generation.
    pub(crate) async fn commit_generation(
        registry: &ServiceRegistry,
        factories: &ServiceFactoryRegistry,
        instances: Vec<(String, ServiceInstanceConfig)>,
    ) -> Arc<ServiceGeneration> {
        let cfg = ServicesConfig {
            instances: instances.into_iter().collect(),
            ..ServicesConfig::default()
        };
        let validated = ServiceRegistry::validate(&cfg, factories).expect("services config should validate");
        let direct: BTreeSet<String> = validated_topological_direct(&cfg);
        let refs = validated.topological_closure(&direct);
        registry
            .provision_startup(&validated, &refs)
            .await
            .expect("startup provisioning should succeed");
        let prepared = registry
            .prepare(validated, &refs, &BTreeSet::new(), &CancellationToken::new())
            .await
            .expect("generation should prepare");
        let generation = Arc::clone(&prepared.candidate);
        registry.commit_and_retire(prepared);
        generation
    }

    /// The direct reference set for a test config: every declared instance
    /// name (the topological closure adds dependencies).
    fn validated_topological_direct(cfg: &ServicesConfig) -> BTreeSet<String> {
        cfg.instances.keys().cloned().collect()
    }

    /// Bind a generation as a `ListenerPipelines` serving snapshot with the
    /// given service-to-listener usage ledger.
    pub(crate) fn serving_pipelines(
        usage: BTreeMap<String, BTreeSet<String>>,
        generation: Arc<ServiceGeneration>,
    ) -> Arc<crate::ListenerPipelines> {
        Arc::new(crate::ListenerPipelines::with_serving_generation(
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            usage,
            generation,
        ))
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
    clippy::type_complexity,
    reason = "tests"
)]
mod tests {
    use std::{collections::BTreeMap, sync::Arc, time::Duration};

    use praxis_core::config::ServicePolicyOverrides;
    use praxis_filter::TestServiceControl;
    use serde_json::json;

    use super::{
        fixture::{commit_generation, instance, registry, serving_pipelines},
        *,
    };

    #[test]
    fn parse_service_query_extracts_name() {
        assert_eq!(
            parse_service_query(Some("service=pg_pool:main")),
            Some("pg_pool:main".to_owned()),
            "a raw service= name should parse"
        );
        assert_eq!(
            parse_service_query(Some("foo=1&service=pg_pool%3Amain")),
            Some("pg_pool:main".to_owned()),
            "a percent-encoded name should decode"
        );
        assert_eq!(
            parse_service_query(Some("foo=1")),
            None,
            "missing service should be None"
        );
        assert_eq!(parse_service_query(None), None, "absent query should be None");
        assert_eq!(
            parse_service_query(Some("service=")),
            None,
            "empty value should be None"
        );
    }

    #[test]
    fn non_get_returns_405_with_allow_header() {
        let (_factories, registry) = registry(&TestServiceControl::new());
        let pipelines = serving_pipelines(BTreeMap::new(), Arc::new(praxis_filter::ServiceGeneration::empty(0)));
        let resp = services_response(&registry.overlap_view(), &pipelines, "POST", None);
        assert_eq!(resp.status().as_u16(), 405, "POST should be method not allowed");
        assert_eq!(
            resp.headers().get("Allow").map(http::HeaderValue::as_bytes),
            Some(b"GET, HEAD".as_slice()),
            "Allow should advertise GET and HEAD"
        );
    }

    #[test]
    fn head_returns_200_with_empty_body() {
        let (_factories, registry) = registry(&TestServiceControl::new());
        let pipelines = serving_pipelines(BTreeMap::new(), Arc::new(praxis_filter::ServiceGeneration::empty(0)));
        let resp = services_response(&registry.overlap_view(), &pipelines, "HEAD", None);
        assert_eq!(resp.status().as_u16(), 200, "HEAD should succeed like GET");
        assert!(resp.body().is_empty(), "HEAD must not include a body");
        assert_eq!(
            resp.headers().get("Content-Length"),
            None,
            "HEAD should not send Content-Length after body is cleared"
        );
    }

    /// A services-free server answers the aggregate with empty arrays.
    #[test]
    fn empty_generation_lists_no_services() {
        let (_factories, registry) = registry(&TestServiceControl::new());
        let pipelines = serving_pipelines(BTreeMap::new(), Arc::new(praxis_filter::ServiceGeneration::empty(0)));
        let resp = services_response(&registry.overlap_view(), &pipelines, "GET", None);
        assert_eq!(resp.status().as_u16(), 200, "an empty generation is still 200");
        let body: serde_json::Value = serde_json::from_slice(resp.body()).unwrap();
        assert_eq!(body["services"], json!([]), "no services are live: {body}");
        assert_eq!(body["retiring_only"], json!([]), "nothing is retiring: {body}");
        assert_eq!(body["generation"], 0, "the empty generation carries id 0: {body}");
    }

    /// Generation, DAG edges, overlap counts, `retiring_only`, the
    /// `?service=` filter, and zero-lease inspection all hold on a real
    /// registry whose removed instance is still draining.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn api_services_returns_generation_views_dag_edges_and_retiring_only_with_zero_leases() {
        let control = TestServiceControl::new();
        let (factories, registry) = registry(&control);

        // Generation 1 carries a service whose stop hangs, so its removal
        // keeps a draining instance visible for the life of the test.
        let hanging_stop = ServicePolicyOverrides {
            stop_deadline: Some(Duration::from_secs(600)),
            ..ServicePolicyOverrides::default()
        };
        commit_generation(
            &registry,
            &factories,
            vec![
                instance("old_pool:legacy", "label: old\nstop: hang\n", hanging_stop),
                instance("pg_pool:main", "label: pg\n", ServicePolicyOverrides::default()),
            ],
        )
        .await;
        assert_eq!(
            registry.overlap_counts("old_pool:legacy"),
            (0, 0),
            "a live instance is neither draining nor abandoned"
        );

        // Generation 2 removes it, reuses pg_pool:main unchanged, and adds a
        // dependent audit sink.
        let generation = commit_generation(
            &registry,
            &factories,
            vec![
                instance("pg_pool:main", "label: pg\n", ServicePolicyOverrides::default()),
                instance(
                    "audit_sink:main",
                    "label: audit\ndepends_on: pg_pool:main\n",
                    ServicePolicyOverrides {
                        readiness: Some(ReadinessImpact::Advisory),
                        ..ServicePolicyOverrides::default()
                    },
                ),
            ],
        )
        .await;
        assert_eq!(
            registry.overlap_counts("old_pool:legacy"),
            (1, 0),
            "commit marks the removed instance draining synchronously"
        );
        control.set_degraded("pg", true);

        let usage = BTreeMap::from([
            ("audit_sink:main".to_owned(), BTreeSet::from(["web".to_owned()])),
            ("pg_pool:main".to_owned(), BTreeSet::from(["web".to_owned()])),
        ]);
        let pipelines = serving_pipelines(usage, Arc::clone(&generation));
        let overlap = registry.overlap_view();

        let resp = services_response(&overlap, &pipelines, "GET", None);
        assert_eq!(resp.status().as_u16(), 200, "the aggregate view must be 200");
        let body: serde_json::Value = serde_json::from_slice(resp.body()).unwrap();
        assert_eq!(
            body["generation"],
            json!(generation.id),
            "the response names the live generation"
        );

        let services = body["services"].as_array().unwrap();
        assert_eq!(services.len(), 2, "both live services are listed: {body}");
        assert_eq!(services[0]["name"], "audit_sink:main", "services are sorted by name");
        assert_eq!(services[0]["readiness"], "advisory", "the audit sink is advisory");
        assert_eq!(services[0]["state"], "ready", "the audit sink reports ready");
        assert_eq!(
            services[0]["reason"],
            serde_json::Value::Null,
            "ready carries no reason"
        );
        assert_eq!(
            services[0]["freshness"], "state_driven",
            "state-driven health never expires"
        );
        assert_eq!(
            services[0]["sample_age_ms"],
            serde_json::Value::Null,
            "state-driven health has no sample age"
        );
        assert_eq!(services[0]["stale"], false, "state-driven health is never stale");
        assert_eq!(
            services[0]["pipelines"],
            json!(["web"]),
            "the usage ledger feeds pipelines"
        );
        assert_eq!(
            services[0]["dependencies"],
            json!(["pg_pool:main"]),
            "the audit sink declares the pool as its dependency"
        );

        assert_eq!(services[1]["name"], "pg_pool:main", "the pool sorts second");
        assert_eq!(
            services[1]["state"], "degraded",
            "the degraded flag flows into the view"
        );
        assert_eq!(
            services[1]["reason"], "backend_unreachable",
            "reasons use fixed snake_case tokens"
        );
        assert_eq!(
            services[1]["readiness"], "gate",
            "the pool keeps the default gate policy"
        );
        assert_eq!(
            services[1]["dependencies"],
            json!([]),
            "the pool declares no dependencies"
        );
        assert_eq!(
            services[1]["dependents"],
            json!(["audit_sink:main"]),
            "dependents derive from the DAG"
        );

        let retiring = body["retiring_only"].as_array().unwrap();
        assert_eq!(retiring.len(), 1, "only the removed pool is retiring: {body}");
        assert_eq!(retiring[0]["name"], "old_pool:legacy");
        assert_eq!(retiring[0]["draining_instances"], 1);
        assert_eq!(retiring[0]["abandoned_instances"], 0);

        // Zero leases: an inspection scrape changes nothing about the state.
        assert_eq!(
            services_response(&overlap, &pipelines, "GET", None).body(),
            resp.body(),
            "repeated scrapes are byte-identical"
        );
        assert_eq!(
            registry.overlap_counts("old_pool:legacy"),
            (1, 0),
            "scraping must not lease, drain, or complete retirements"
        );

        // The ?service= filter.
        let single = services_response(&overlap, &pipelines, "GET", Some("service=pg_pool:main"));
        assert_eq!(single.status().as_u16(), 200, "a known name returns the single view");
        let single_body: serde_json::Value = serde_json::from_slice(single.body()).unwrap();
        assert_eq!(single_body["generation"], json!(generation.id));
        assert_eq!(single_body["service"]["name"], "pg_pool:main");
        assert_eq!(single_body["service"]["dependents"], json!(["audit_sink:main"]));

        let missing = services_response(&overlap, &pipelines, "GET", Some("service=nope"));
        assert_eq!(missing.status().as_u16(), 404, "an unknown name is 404");
        assert_eq!(
            String::from_utf8_lossy(missing.body()),
            r#"{"error":"service not found"}"#,
            "the 404 body names the failure"
        );
        assert_eq!(
            health_reason_token(ServiceHealth::Degraded(ServiceReason::CredentialsRejected)),
            Some("credentials_rejected")
        );
        assert_eq!(
            health_reason_token(ServiceHealth::Degraded(ServiceReason::ShuttingDown)),
            Some("shutting_down")
        );
        assert_eq!(
            health_reason_token(ServiceHealth::Degraded(ServiceReason::Other)),
            Some("other")
        );
        let now = Instant::now();
        assert_eq!(freshness_token(HealthFreshness::Observed(now)), "observed");
        assert_eq!(freshness_token(HealthFreshness::NeverObserved), "never_observed");
        assert_eq!(sample_age_ms(HealthFreshness::Observed(now), now), Some(0));
        assert_eq!(percent_decode_basic("a+b%3a%gg%"), "a b:%gg%");
    }
}
