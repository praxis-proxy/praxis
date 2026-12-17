// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A route decision, and what later filters add for it, stay with the chosen
//! cluster through every attempt Praxis makes.

use std::sync::Arc;

use bytes::Bytes;
use praxis_core::config::{Config, HedgePolicy};
use praxis_filter::{
    BodyAccess, BodyMode, BodyRequirement, CredentialReference, CredentialRequirement, CredentialStrategy,
    FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext, RouteDecision,
    RouteDecisionPublisher, SelectedUpstreamBodyOutcome,
};
use praxis_test_utils::{
    free_port, http_get, http_post, start_echo_backend, start_full_proxy_with_registry,
    start_tagged_header_echo_backend,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_retry_stays_in_the_decided_cluster() {
    let dead_port = free_port();
    let chosen = start_tagged_header_echo_backend("chosen");
    let other = start_tagged_header_echo_backend("other");
    let retry = "retry_policy: {max_retries: 2, retriable_conditions: [connect_failure]}";
    let proxy_port = free_port();
    let yaml = proxy_yaml(proxy_port, "", [dead_port, chosen.port()], other.port(), retry);
    let proxy = start_full_proxy_with_registry(&Config::from_yaml(&yaml).unwrap(), &registry());

    for _ in 0..4 {
        let (status, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(status, 200, "a retry must reach the live endpoint");
        assert_chosen(&body);
    }
}

#[cfg(feature = "hedged-requests")]
#[test]
fn a_hedged_copy_stays_in_the_decided_cluster() {
    let slow_port = praxis_test_utils::start_slow_backend("slow", std::time::Duration::from_millis(800));
    let chosen = start_tagged_header_echo_backend("chosen");
    let other = start_tagged_header_echo_backend("other");
    let proxy_port = free_port();
    let yaml = proxy_yaml(proxy_port, "hedge: true", [slow_port, chosen.port()], other.port(), "");
    let proxy = start_full_proxy_with_registry(&Config::from_yaml(&yaml).unwrap(), &registry());

    for _ in 0..4 {
        let (status, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(status, 200, "the faster endpoint must answer");
        assert_chosen(&body);
    }
}

#[test]
fn the_selected_upstream_body_phase_reads_the_decision() {
    let backends = [start_echo_backend(), start_echo_backend()];
    let proxy_port = free_port();
    let ports = [backends[0].port(), backends[1].port()];
    let yaml = proxy_yaml(proxy_port, "", ports, free_port(), "");
    let proxy = start_full_proxy_with_registry(&Config::from_yaml(&yaml).unwrap(), &registry());

    let (status, body) = http_post(proxy.addr(), "/", "payload");

    assert_eq!(status, 200, "the request must reach the backend");
    assert_eq!(
        body, "payload|chosen",
        "the body phase must read the decision the request phase published"
    );
}

#[cfg(feature = "policy-engine")]
#[test]
fn a_filter_after_the_binder_may_not_write_its_headers() {
    let policies = Policies::new();
    let headers = |names: &[&str]| {
        let set: Vec<String> = names
            .iter()
            .map(|name| format!("{{ name: {name}, value: x }}"))
            .collect();
        format!("{{ filter: headers, request_set: [{}] }}", set.join(", "))
    };
    for header in ["authorization", "x-api-key", "x-goog-api-key", "x-extra-key"] {
        let error = load_error(&[&policies.binder(), &headers(&["x-trace", header])]);
        assert!(
            error.contains(&format!("filter 'headers' can write `{header}` after 'policy'")),
            "{header}: {error}"
        );
    }
    assert_loads(&[&headers(&["authorization"]), &policies.binder()]);
    assert_loads(&[&policies.binder(), &headers(&["x-trace"])]);
    for (filter, promoter) in [
        (
            "json_body_field",
            "{ filter: json_body_field, field: key, header: Authorization }",
        ),
        ("json_rpc", "{ filter: json_rpc, headers: { method: Authorization } }"),
        (
            "json_body",
            "{ filter: json_body, request_extract: [{ pointer: /key, header: Authorization }] }",
        ),
    ] {
        let error = load_error(&[&policies.binder(), promoter]);
        assert!(
            error.contains(&format!("filter '{filter}' can write `authorization` after 'policy'")),
            "{filter}: {error}"
        );
    }
}

#[cfg(feature = "policy-engine")]
#[test]
fn a_second_policy_after_the_binder_may_not_assert_its_headers() {
    let policies = Policies::new();
    let asserting = |header: &str| {
        policies.policy(&format!(
            "global:\n  assertions:\n    request:\n      headers:\n        - {{ name: {header}, from: subject.id }}\n"
        ))
    };
    let error = load_error(&[&policies.binder(), &asserting("x-api-key")]);
    assert!(
        error.contains("filter 'policy' can write `x-api-key` after 'policy'"),
        "{error}"
    );
    assert_loads(&[&policies.binder(), &asserting("x-subject")]);
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Policy files for load checks, with the secret mounts their table reads.
#[cfg(feature = "policy-engine")]
struct Policies {
    /// Holds the policies and the mounted secrets.
    dir: tempfile::TempDir,
}

#[cfg(feature = "policy-engine")]
impl Policies {
    /// A directory with two mounted provider keys.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temporary directory");
        for (path, key) in [("openai/token", "sk-openai"), ("google/api-key", "sk-google")] {
            let file = dir.path().join("mounts").join(path);
            std::fs::create_dir_all(file.parent().expect("a parent")).expect("mount dir");
            std::fs::write(file, key).expect("write the key");
        }
        Self { dir }
    }

    /// A `policy` filter that binds a routed credential on every request.
    fn binder(&self) -> String {
        let mounts = self.dir.path().join("mounts");
        self.policy(&format!(
            "secrets:
  providers:
    mounts: {{ kind: file, base_dir: {mounts} }}
  values:
    openai: {{ provider: mounts, ref: openai/token }}
    google: {{ provider: mounts, ref: google/api-key }}
global:
  assertions:
    request:
      credential:
        mapping:
          - {{ ref: {{ kubernetes_secret: {{ name: openai, namespace: grid, key: token }} }}, secret: openai, clusters: [chosen], present: bearer }}
          - {{ ref: {{ kubernetes_secret: {{ name: google, namespace: grid, key: api-key }} }}, secret: google, clusters: [chosen], present: {{ api_key: x-goog-api-key }} }}
        strip: [x-extra-key]
routes:
  - http: {{ path_prefix: / }}
    assertions: {{ request: {{ credential: {{ allow: [openai, google] }} }} }}
",
            mounts = mounts.display()
        ))
    }

    /// A `policy` filter entry over a new file holding `body`.
    fn policy(&self, body: &str) -> String {
        let path = self.dir.path().join(format!("policy-{}.yaml", body_digest(body)));
        std::fs::write(&path, body).expect("write the policy");
        format!("{{ filter: policy, config_path: {} }}", path.display())
    }
}

/// Build `test_publisher`, the given filters, then a load balancer, and run
/// the load checks.
#[cfg(feature = "policy-engine")]
fn build_chain(filters: &[&str]) -> Result<(), String> {
    let port = free_port();
    let filters: String = filters.iter().map(|filter| format!("      - {filter}\n")).collect();
    let yaml = format!(
        "listeners:
  - {{ name: default, address: \"127.0.0.1:{port}\", filter_chains: [main] }}
filter_chains:
  - name: main
    filters:
      - filter: test_publisher
{filters}      - filter: load_balancer
        clusters: [{{ name: chosen, endpoints: [\"127.0.0.1:{port}\"] }}]
insecure_options:
  allow_private_endpoints: true
"
    );
    let config = Config::from_yaml(&yaml).map_err(|error| error.to_string())?;
    let mut entries = config.filter_chains[0].filters.clone();
    let pipeline =
        praxis_filter::FilterPipeline::build(&mut entries, &registry()).map_err(|error| error.to_string())?;
    let errors = pipeline.ordering_errors(&entries, false, &praxis_core::config::SkipPipelineChecks::default());
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Assert the chain loads.
#[cfg(feature = "policy-engine")]
fn assert_loads(filters: &[&str]) {
    if let Err(error) = build_chain(filters) {
        panic!("the chain must load: {error}");
    }
}

/// The reason the chain does not load.
#[cfg(feature = "policy-engine")]
fn load_error(filters: &[&str]) -> String {
    build_chain(filters).expect_err("the chain must not load")
}

/// A file name that differs for each policy body.
#[cfg(feature = "policy-engine")]
fn body_digest(body: &str) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    body.hash(&mut hasher);
    hasher.finish()
}

/// A proxy with a `chosen` cluster of two endpoints beside an `other` cluster
/// the router never picks.
fn proxy_yaml(proxy_port: u16, publisher: &str, chosen: [u16; 2], other: u16, policy: &str) -> String {
    let [first, second] = chosen;
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: test_publisher
        {publisher}
      - filter: test_binder
      - filter: load_balancer
        clusters:
          - name: chosen
            load_balancer_strategy: round_robin
            endpoints: ["127.0.0.1:{first}", "127.0.0.1:{second}"]
            {policy}
          - name: other
            endpoints: ["127.0.0.1:{other}"]
insecure_options:
  allow_private_endpoints: true
"#
    )
}

/// Assert the backend that answered is in `chosen` and got its credential.
fn assert_chosen(body: &str) {
    assert!(body.starts_with("chosen\n"), "the decided cluster must answer: {body}");
    assert!(
        body.to_lowercase().contains("x-upstream-key: chosen-key"),
        "every attempt must carry the decided cluster's key: {body}"
    );
}

/// The built-ins plus the two filters below.
fn registry() -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "test_publisher",
            FilterFactory::Http(Arc::new(|config| {
                let hedge = config.get("hedge").is_some();
                Ok(Box::new(Publisher {
                    hedge: hedge.then(hedge_policy).transpose()?,
                    publisher: RouteDecisionPublisher::new(),
                }))
            })),
        )
        .unwrap();
    registry
        .register("test_binder", FilterFactory::Http(Arc::new(|_| Ok(Box::new(Binder)))))
        .unwrap();
    registry
}

/// Start a copy of every request right away.
fn hedge_policy() -> Result<Arc<HedgePolicy>, FilterError> {
    Ok(Arc::new(serde_yaml::from_str(
        "{initial_requests: 2, max_attempts: 2, budget_percent: 100}",
    )?))
}

/// Decides every request for `chosen`.
struct Publisher {
    /// Hedging to apply, as the built-in router would from its route.
    hedge: Option<Arc<HedgePolicy>>,

    /// The handle under test.
    publisher: RouteDecisionPublisher,
}

#[async_trait::async_trait]
impl HttpFilter for Publisher {
    fn name(&self) -> &'static str {
        "test_publisher"
    }

    fn route_decision_publisher(&self) -> Option<&RouteDecisionPublisher> {
        Some(&self.publisher)
    }

    fn selects_cluster(&self) -> bool {
        true
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let credential = CredentialRequirement::required(
            CredentialReference::kubernetes_secret("chosen-key", "grid", "token")?,
            CredentialStrategy::ApiKey,
        );
        let decision = RouteDecision::new("test_publisher", "chosen", "chosen-1", credential)?;
        self.publisher.publish(ctx, decision)?;
        ctx.hedge_policy.clone_from(&self.hedge);
        Ok(FilterAction::Continue)
    }
}

/// Sends the decided Secret's name as the key, and appends the decided cluster
/// to a request body.
struct Binder;

#[async_trait::async_trait]
impl HttpFilter for Binder {
    fn name(&self) -> &'static str {
        "test_binder"
    }

    fn binds_route_credential(&self) -> bool {
        true
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(4096) }
    }

    fn selected_upstream_request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadWrite(BodyRequirement::Optional)
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let Some(CredentialRequirement::Required {
            reference: CredentialReference::KubernetesSecret(secret),
            ..
        }) = ctx.route_decision().map(RouteDecision::credential)
        else {
            return Err("no credential was decided".into());
        };
        let key = secret.name().parse()?;
        ctx.request_headers_to_set
            .push((http::HeaderName::from_static("x-upstream-key"), key));
        Ok(FilterAction::Continue)
    }

    async fn on_selected_upstream_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
    ) -> Result<SelectedUpstreamBodyOutcome, FilterError> {
        let (Some(bytes), Some(decision)) = (body.as_ref(), ctx.route_decision()) else {
            return Ok(SelectedUpstreamBodyOutcome::Continue);
        };
        let tagged = [bytes.as_ref(), b"|", decision.cluster().as_bytes()].concat();
        *body = Some(Bytes::from(tagged));
        Ok(SelectedUpstreamBodyOutcome::Continue)
    }
}
