// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025 Praxis Contributors

//! Functional integration tests for traffic-management example configurations.

use std::collections::HashMap;
#[cfg(feature = "candidate-constraints")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "candidate-constraints")]
use praxis_core::config::{Cluster, Config};
#[cfg(feature = "upstream-binding")]
use praxis_test_utils::start_full_proxy;
use praxis_test_utils::{
    free_port, free_port_v6, http_get, http_get_v6, http_send, ipv6_available, parse_header, parse_status,
    start_backend_with_shutdown, start_proxy,
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn timeout_example_fast_request_succeeds() {
    let backend_guard = start_backend_with_shutdown("fast");
    let proxy_port = free_port();
    let config = super::load_example_config(
        "traffic-management/timeout.yaml",
        proxy_port,
        HashMap::from([("127.0.0.1:3000", backend_guard.port())]),
    );
    let proxy = start_proxy(&config);

    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(status, 200, "fast request should succeed within 5s timeout");
    assert_eq!(body, "fast", "response body should match backend");
}

#[test]
fn redirect_example_returns_301_with_location() {
    let proxy_port = free_port();
    let migration_port = free_port();
    let config = super::load_example_config(
        "traffic-management/redirect.yaml",
        proxy_port,
        HashMap::from([("127.0.0.1:8081", migration_port)]),
    );
    let proxy = start_proxy(&config);

    let raw = http_send(
        proxy.addr(),
        "GET /old-page HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&raw), 301, "redirect example should return 301");
    assert_eq!(
        parse_header(&raw, "Location").as_deref(),
        Some("https://example.com/old-page"),
        "redirect Location should expand path template"
    );
}

#[test]
fn rate_limiting_example_allows_then_rejects() {
    let backend_guard = start_backend_with_shutdown("ok");
    let proxy_port = free_port();
    let global_port = free_port();
    let config = super::load_example_config(
        "traffic-management/rate-limiting.yaml",
        proxy_port,
        HashMap::from([
            ("127.0.0.1:3000", backend_guard.port()),
            ("127.0.0.1:8081", global_port),
        ]),
    );
    let proxy = start_proxy(&config);

    let (first_status, _) = http_get(proxy.addr(), "/", None);
    assert_eq!(first_status, 200, "first request within burst should succeed");

    let mut got_429 = false;
    for _ in 0..50 {
        let (status, _) = http_get(proxy.addr(), "/", None);
        if status == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "rate limiter should return 429 after exhausting burst");
}

#[test]
fn rate_limiting_example_limits_ipv6_clients_by_prefix() {
    if !ipv6_available() {
        eprintln!("SKIPPED: IPv6 loopback not available");
        return;
    }

    let backend_guard = start_backend_with_shutdown("ok");
    let proxy_port = free_port_v6();
    let global_port = free_port();
    let mut config = super::load_example_config(
        "traffic-management/rate-limiting.yaml",
        proxy_port,
        HashMap::from([
            ("127.0.0.1:3000", backend_guard.port()),
            ("127.0.0.1:8081", global_port),
        ]),
    );
    // Serve the per-IP chain (`ipv6_prefix_len: 64`) to an IPv6 client.
    config.listeners[0].address = format!("[::1]:{proxy_port}");
    let proxy = start_proxy(&config);

    let (first_status, body) = http_get_v6(proxy.addr(), "/");
    assert_eq!(first_status, 200, "first IPv6 request within burst should succeed");
    assert_eq!(body, "ok", "IPv6 request should reach the backend");

    let got_429 = (0..50).any(|_| http_get_v6(proxy.addr(), "/").0 == 429);
    assert!(got_429, "IPv6 client should be limited by its /64 bucket");
}

#[test]
fn rate_limiting_example_returns_rate_limit_headers() {
    let backend_guard = start_backend_with_shutdown("ok");
    let proxy_port = free_port();
    let global_port = free_port();
    let config = super::load_example_config(
        "traffic-management/rate-limiting.yaml",
        proxy_port,
        HashMap::from([
            ("127.0.0.1:3000", backend_guard.port()),
            ("127.0.0.1:8081", global_port),
        ]),
    );
    let proxy = start_proxy(&config);

    for _ in 0..50 {
        let raw = http_send(
            proxy.addr(),
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        if parse_status(&raw) == 429 {
            assert!(
                parse_header(&raw, "Retry-After").is_some(),
                "429 response should include Retry-After header"
            );
            return;
        }
    }
    panic!("rate limiter should have returned 429 within 50 requests");
}

/// Report the selected cluster's image declaration to the echo backend.
struct ReportImageModality;

#[async_trait::async_trait]
impl praxis_filter::HttpFilter for ReportImageModality {
    fn name(&self) -> &'static str {
        "report_image_modality"
    }

    async fn on_request(
        &self,
        _ctx: &mut praxis_filter::HttpFilterContext<'_>,
    ) -> Result<praxis_filter::FilterAction, praxis_filter::FilterError> {
        Ok(praxis_filter::FilterAction::Continue)
    }

    fn selected_upstream_request_body_access(&self) -> praxis_filter::BodyAccess {
        praxis_filter::BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional)
    }

    fn request_body_mode(&self) -> praxis_filter::BodyMode {
        praxis_filter::BodyMode::StreamBuffer { max_bytes: Some(4096) }
    }

    async fn on_selected_upstream_request_body(
        &self,
        ctx: &mut praxis_filter::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
    ) -> Result<praxis_filter::SelectedUpstreamBodyOutcome, praxis_filter::FilterError> {
        use praxis_core::config::InputModality;

        if ctx.selected_application_provider() != Some("vllm") {
            return Err(format!("expected vLLM, selected {:?}", ctx.selected_application_provider()).into());
        }
        if ctx.selected_application_protocol() != Some("openai_chat_completions") {
            return Err(format!(
                "expected Chat Completions, selected {:?}",
                ctx.selected_application_protocol()
            )
            .into());
        }
        if !ctx.selected_input_modality_declared(InputModality::Text) {
            return Err("the selected cluster must declare text input".into());
        }
        let modality = if ctx.selected_input_modality_declared(InputModality::Image) {
            "image"
        } else {
            "text"
        };
        ctx.extra_request_headers
            .push(("x-test-input-modality".into(), modality.to_owned()));
        Ok(praxis_filter::SelectedUpstreamBodyOutcome::Continue)
    }
}

#[test]
fn cluster_application_metadata_example_reports_selected_modalities() {
    use praxis_test_utils::{http_post, registry_with, start_proxy_with_registry, start_tagged_header_echo_backend};

    let text = start_tagged_header_echo_backend("text backend");
    let vision = start_tagged_header_echo_backend("vision backend");
    let mut config = super::load_example_config(
        "traffic-management/cluster-application-metadata.yaml",
        free_port(),
        HashMap::from([("127.0.0.1:3001", text.port()), ("127.0.0.1:3002", vision.port())]),
    );
    let chain = config
        .filter_chains
        .iter_mut()
        .find(|chain| chain.name == "main")
        .unwrap();
    chain
        .filters
        .push(serde_yaml::from_str("filter: report_image_modality").unwrap());
    let registry = registry_with("report_image_modality", || Box::new(ReportImageModality));
    let proxy = start_proxy_with_registry(&config, &registry);

    for (path, backend, expected) in [
        ("/v1/chat/completions", "text backend", "text"),
        ("/vision", "vision backend", "image"),
    ] {
        let (status, body) = http_post(proxy.addr(), path, "same request");
        assert_eq!(status, 200, "{path} returned {body}");
        assert_eq!(body.lines().next(), Some(backend), "{path} reached the wrong backend");
        let modality = format!("x-test-input-modality: {expected}");
        assert!(
            body.lines().any(|line| line.eq_ignore_ascii_case(&modality)),
            "{path} returned {body}"
        );
    }
}

#[cfg(feature = "candidate-constraints")]
/// Records the policy-eligible candidate names visible after their publisher.
struct PolicyEligibleCandidatesProbe(Arc<Mutex<Option<Vec<String>>>>);

#[cfg(feature = "candidate-constraints")]
#[async_trait::async_trait]
impl praxis_filter::HttpFilter for PolicyEligibleCandidatesProbe {
    fn name(&self) -> &'static str {
        "policy_eligible_candidates_probe"
    }

    async fn on_request(
        &self,
        ctx: &mut praxis_filter::HttpFilterContext<'_>,
    ) -> Result<praxis_filter::FilterAction, praxis_filter::FilterError> {
        let candidates = ctx
            .policy_eligible_clusters()
            .ok_or("policy_candidates should publish an eligible-cluster list")?
            .iter()
            .map(ToString::to_string)
            .collect();
        *self.0.lock().unwrap() = Some(candidates);
        Ok(praxis_filter::FilterAction::Continue)
    }
}

#[cfg(feature = "candidate-constraints")]
#[test]
fn cluster_candidate_labels_example_proxies_request() {
    let backend_guard = start_backend_with_shutdown("eu-model");
    let proxy_port = free_port();
    let mut config = super::load_example_config(
        "traffic-management/cluster-candidate-labels.yaml",
        proxy_port,
        HashMap::from([("127.0.0.1:3001", backend_guard.port())]),
    );

    let clusters = inline_clusters(&config, "main", "load_balancer");
    let cluster = clusters
        .iter()
        .find(|cluster| &*cluster.name == "eu_model")
        .expect("example should define the eu_model cluster");
    assert_eq!(
        cluster.http.labels.get("region").map(String::as_str),
        Some("eu"),
        "region label should survive parsing on the logical cluster"
    );
    assert_eq!(
        cluster.http.labels.get("data_class").map(String::as_str),
        Some("restricted"),
        "custom labels should survive parsing on the logical cluster"
    );

    config
        .filter_chains
        .iter_mut()
        .find(|chain| chain.name == "main")
        .unwrap()
        .filters
        .insert(
            1,
            serde_yaml::from_str("filter: policy_eligible_candidates_probe").unwrap(),
        );
    let observed = Arc::new(Mutex::new(None));
    let probe = Arc::clone(&observed);
    let mut registry = praxis_filter::FilterRegistry::with_builtins();
    registry
        .register(
            "policy_eligible_candidates_probe",
            praxis_filter::FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(PolicyEligibleCandidatesProbe(Arc::clone(&probe))))
            })),
        )
        .unwrap();
    let proxy = praxis_test_utils::start_proxy_with_registry(&config, &registry);
    let response = http_send(
        proxy.addr(),
        "GET /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );

    assert_eq!(
        parse_status(&response),
        200,
        "labelled-cluster example should proxy successfully"
    );
    assert_eq!(
        praxis_test_utils::parse_body(&response),
        "eu-model",
        "the labelled logical cluster should reach its backend"
    );
    assert_eq!(
        observed.lock().unwrap().clone(),
        Some(vec!["eu_model".to_owned()]),
        "the publisher should expose the eligible logical-cluster name to later filters"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn bound_upstream_condition_example_gates_on_bound_cluster() {
    let openai = start_backend_with_shutdown("openai");
    let generic = start_backend_with_shutdown("generic");
    let proxy_port = free_port();
    let config = super::load_example_config(
        "traffic-management/bound-upstream-condition.yaml",
        proxy_port,
        HashMap::from([("127.0.0.1:3001", openai.port()), ("127.0.0.1:3002", generic.port())]),
    );
    let proxy = start_full_proxy(&config);

    let matched = http_send(
        proxy.addr(),
        "GET /openai/v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&matched), 200, "bound route should proxy successfully");
    assert_eq!(
        parse_header(&matched, "X-Bound-Pool"),
        None,
        "the generic pool filter must skip this request"
    );
    assert_eq!(
        praxis_test_utils::parse_body(&matched),
        "openai",
        "the bound route should reach the openai backend"
    );
    assert_eq!(
        parse_header(&matched, "X-Bound-Provider").as_deref(),
        Some("openai"),
        "the bound_upstream condition matches the tagged cluster, so the headers filter adds the provider header"
    );

    let unmatched = http_send(
        proxy.addr(),
        "GET /anything HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&unmatched), 200, "generic route should proxy successfully");
    assert_eq!(
        parse_header(&unmatched, "X-Bound-Pool").as_deref(),
        Some("generic"),
        "cluster-only matching works without application tags"
    );
    assert_eq!(
        praxis_test_utils::parse_body(&unmatched),
        "generic",
        "the generic route should reach the generic backend"
    );
    assert_eq!(
        parse_header(&unmatched, "X-Bound-Provider"),
        None,
        "the bound_upstream condition must not match the untagged cluster, so no provider header"
    );
}

// ---------------------------------------------------------------------------
// Test Utilities
// ---------------------------------------------------------------------------

/// Read back the inline `clusters:` list of one filter entry.
///
/// Example clusters are declared inside the load balancer's opaque filter
/// config rather than the top-level `clusters:` block, so recovering the
/// typed [`Cluster`] means re-deserializing that YAML value — the same way
/// `validate_inline_clusters` reaches them.
#[cfg(feature = "candidate-constraints")]
fn inline_clusters(config: &Config, chain_name: &str, filter_type: &str) -> Vec<Cluster> {
    let chain = config
        .filter_chains
        .iter()
        .find(|chain| chain.name == chain_name)
        .unwrap_or_else(|| panic!("chain '{chain_name}' not found"));
    let entry = chain
        .filters
        .iter()
        .find(|filter| filter.filter_type == filter_type)
        .unwrap_or_else(|| panic!("filter '{filter_type}' not found in chain '{chain_name}'"));
    let serde_yaml::Value::Mapping(mapping) = &entry.config else {
        panic!("filter '{filter_type}' config should be a mapping");
    };
    let clusters = mapping
        .get("clusters")
        .unwrap_or_else(|| panic!("filter '{filter_type}' should declare inline clusters"));
    serde_yaml::from_value(clusters.clone()).expect("inline clusters should deserialize")
}
