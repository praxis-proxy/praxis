// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional tests for the routed provider credential example.

use std::{
    collections::HashMap,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use praxis_core::config::Config;
use praxis_filter::{
    CredentialReference, CredentialRequirement, CredentialStrategy, FilterAction, FilterError, FilterFactory,
    FilterRegistry, HttpFilter, HttpFilterContext, RouteDecision, RouteDecisionPublisher,
};
use praxis_test_utils::{
    BackendGuard, RequestLog, example_config_path, free_port, http_get, http_send, parse_body, parse_status,
    patch_yaml, start_full_proxy_with_registry, start_recording_backend, wait_for_tcp,
};
use serde::Deserialize;

/// The fixture both the example and the fallback tests load.
const FIXTURE: &str = include_str!("../../../fixtures/routed-credential-policy.yaml");

/// A policy for one `iterative_request_router` step. It authenticates nobody:
/// a step after the first starts without the caller's headers.
#[cfg(feature = "iterative-request-router")]
const STEP_POLICY: &str = "
secrets:
  providers:
    mounts: { kind: file, base_dir: /run/secrets/grid }
  values:
    openai_key: { provider: mounts, ref: openai-provider/token }
    anthropic_key: { provider: mounts, ref: anthropic-provider/api-key }
global:
  assertions:
    request:
      credential:
        mapping:
          - ref: { kubernetes_secret: { name: openai-provider, namespace: grid, key: token } }
            secret: openai_key
            clusters: [openai]
            present: bearer
          - ref: { kubernetes_secret: { name: anthropic-provider, namespace: grid, key: api-key } }
            secret: anthropic_key
            clusters: [anthropic]
            present: { api_key: x-api-key }
routes:
  - llm: gpt-4o
    assertions:
      request:
        credential: { allow: [openai_key, anthropic_key] }
";

/// Shared secret of the fixture's identity provider.
const FIXTURE_SECRET: &str = "REPLACE-WITH-A-PROPERLY-RANDOM-SHARED-SECRET-DO-NOT-COMMIT";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn each_provider_receives_only_its_own_key() {
    let gateway = Gateway::start();

    for (model, cluster, expected) in [
        ("gpt-4o", "openai", vec![header("authorization", "Bearer sk-openai")]),
        ("claude-sonnet", "anthropic", vec![header("x-api-key", "sk-anthropic")]),
        ("local-llama", "local", vec![]),
    ] {
        let raw = gateway.complete(model, &[]);

        assert_eq!(parse_status(&raw), 200, "{model} must be forwarded: {raw}");
        assert_eq!(gateway.credentials_at(cluster), [expected], "{model}");
    }
}

#[test]
fn later_filters_read_the_alias_and_metrics_report_the_bind_outcomes() {
    let gateway = Gateway::start_with("- filter: load_balancer", |_| {
        "- filter: observe_bound_alias\n      - filter: load_balancer".to_owned()
    });
    for (model, expected) in [("gpt-4o", "openai_key"), ("local-llama", "<none>")] {
        let raw = gateway.complete(model, &[]);
        assert_eq!(parse_status(&raw), 200);
        assert!(
            raw.lines()
                .any(|line| { line.eq_ignore_ascii_case(&format!("x-fixture-bound-credential: {expected}")) }),
            "the later filter must observe the policy's alias for {model}"
        );
    }
    assert_eq!(parse_status(&gateway.complete("claude-sonnet", &["contractor"])), 403);
    wait_for_tcp(&gateway.metrics_addr);
    let (status, scrape) = http_get(&gateway.metrics_addr, "/metrics", None);
    assert_eq!(status, 200);
    for (cluster, secret, outcome) in [
        ("openai", "openai_key", "bound"),
        ("local", "<none>", "not_required"),
        ("anthropic", "<none>", "credential.reference_not_allowed"),
    ] {
        assert_bind_sample(&scrape, cluster, secret, outcome);
    }
}

#[cfg(feature = "upstream-binding")]
#[test]
fn a_load_balancer_on_the_frozen_binding_sends_the_decided_key() {
    let gateway = Gateway::start_with("- filter: load_balancer", |_openai| {
        "- filter: load_balancer\n        cluster_source: bound_upstream".to_owned()
    });

    let raw = gateway.complete("claude-sonnet", &[]);

    assert_eq!(parse_status(&raw), 200, "{raw}");
    assert_eq!(
        gateway.credentials_at("anthropic"),
        [[header("x-api-key", "sk-anthropic")]],
        "the balancer and the policy must use the same cluster"
    );
}

#[test]
fn an_earlier_headers_filter_does_not_replace_the_key() {
    let gateway = Gateway::start_with("- filter: policy", |_openai| {
        "- filter: headers\n        request_set: [{ name: X-Api-Key, value: static }]\n\n      - filter: policy"
            .to_owned()
    });

    let raw = gateway.complete("claude-sonnet", &[]);

    assert_eq!(parse_status(&raw), 200, "{raw}");
    assert_eq!(
        gateway.credentials_at("anthropic"),
        [[header("x-api-key", "sk-anthropic")]]
    );
}

#[test]
fn a_caller_narrowed_to_one_key_is_refused_the_other() {
    let gateway = Gateway::start();

    let allowed = gateway.complete("gpt-4o", &["contractor"]);
    let refused = gateway.complete("claude-sonnet", &["contractor"]);

    assert_eq!(parse_status(&allowed), 200, "{allowed}");
    assert_eq!(parse_status(&refused), 403, "{refused}");
    let body: serde_json::Value = serde_json::from_str(&parse_body(&refused)).expect("a JSON denial");
    assert_eq!(body["error"]["code"], "credential.reference_not_allowed", "{body}");
    assert!(
        !refused.contains("anthropic"),
        "a denial must name neither the Secret nor the declared secret: {refused}"
    );
    assert_eq!(
        gateway.credentials_at("anthropic"),
        Vec::<Vec<_>>::new(),
        "nothing may be forwarded"
    );
}

#[test]
fn a_chain_without_a_router_decision_does_not_load() {
    praxis_test_utils::ensure_crypto_provider();
    let secrets = provider_secrets();
    let yaml = example_yaml(secrets.policy(FIXTURE), free_port(), &HashMap::new());
    let mut config: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("the example must parse");
    config["filter_chains"][0]["filters"]
        .as_sequence_mut()
        .expect("filters")
        .remove(0);
    let yaml = serde_yaml::to_string(&config).expect("the example must render");
    let config = Config::from_yaml(&yaml).expect("the configuration itself is valid");

    let error = praxis::resolve_pipelines(
        &config,
        &registry(),
        &praxis_core::health::HealthRegistry::default(),
        &praxis_core::kv::KvStoreRegistry::new(),
        &Arc::new(praxis_filter::SessionStoreRegistry::new()),
        &praxis::build_subrequest_client(&config).expect("a sub-request client"),
    )
    .map(|_| ())
    .expect_err("a binder needs a publisher");

    assert!(
        error
            .to_string()
            .contains("no filter in this pipeline publishes a route decision"),
        "{error}"
    );
}

#[cfg(feature = "iterative-request-router")]
#[test]
fn a_fallback_to_another_provider_gets_that_providers_key() {
    let (_, after_plugins) = FIXTURE.split_once("plugins:").expect("the fixture declares plugins");
    let (jwt_user, _) = after_plugins
        .split_once("global:")
        .expect("plugins precede the global block");
    let judged_by_route = STEP_POLICY
        .replace(
            "global:",
            &format!("plugins:{jwt_user}global:\n  authentication: [jwt-user]"),
        )
        .replace(
            "    assertions:",
            "    authentication: { replace_inherited: true, steps: [] }\n    assertions:",
        );
    for (head_mode, policy) in [("gate", STEP_POLICY.to_owned()), ("defer", judged_by_route)] {
        let (openai, openai_log) = recording_backend(503);
        let (anthropic, anthropic_log) = recording_backend(200);
        let secrets = provider_secrets();
        let proxy_port = free_port();
        let yaml = fallback_yaml(proxy_port, &secrets.policy(&policy), openai.port(), anthropic.port());
        let config = Config::from_yaml(&yaml).expect("the fallback chain must parse");
        let proxy = start_full_proxy_with_registry(&config, &registry());

        let raw = post_completion(proxy.addr(), "gpt-4o", &[]);

        assert_eq!(parse_status(&raw), 200, "{head_mode}: the fallback must answer: {raw}");
        assert_eq!(
            credentials(&openai_log),
            [[header("authorization", "Bearer sk-openai")]],
            "{head_mode}: the caller's token must not reach the first provider"
        );
        assert_eq!(
            credentials(&anthropic_log),
            [[header("x-api-key", "sk-anthropic")]],
            "{head_mode}: the first provider's key must not follow the request"
        );
    }
}

#[test]
fn a_retry_sends_the_key_only_within_the_chosen_cluster() {
    let gateway = Gateway::start_with("- \"127.0.0.1:3001\"", |live| {
        let dead = free_port();
        format!(
            "- \"127.0.0.1:{dead}\"\n              - \"127.0.0.1:{live}\"\n            \
             retry_policy: {{ allow_non_idempotent: true, max_retries: 2, retriable_conditions: [connect_failure] }}"
        )
    });

    for _ in 0..4 {
        let raw = gateway.complete("gpt-4o", &[]);
        assert_eq!(parse_status(&raw), 200, "a retry must reach the live endpoint: {raw}");
    }

    let sent = gateway.credentials_at("openai");
    assert_eq!(sent, vec![vec![header("authorization", "Bearer sk-openai")]; 4]);
    assert_eq!(gateway.credentials_at("anthropic"), Vec::<Vec<_>>::new());
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Check for a bind outcome without depending on scrape label ordering.
fn assert_bind_sample(scrape: &str, cluster: &str, secret: &str, outcome: &str) {
    let labels = [("cluster", cluster), ("secret", secret), ("outcome", outcome)]
        .map(|(name, value)| format!(r#"{name}="{value}""#));
    assert!(
        scrape.lines().any(|line| {
            line.starts_with("praxis_policy_credential_binds_total{") && labels.iter().all(|label| line.contains(label))
        }),
        "the scrape must contain the {outcome} bind for {cluster}"
    );
}

/// The example running in front of one recording backend per provider.
struct Gateway {
    /// Each cluster's backend and what it received.
    backends: HashMap<&'static str, (BackendGuard, RequestLog)>,

    /// The example's Prometheus scrape listener.
    metrics_addr: String,

    /// The running proxy.
    proxy: praxis_test_utils::ProxyGuard,

    /// Keeps the mounted keys on disk.
    _secrets: Secrets,
}

impl Gateway {
    /// Start the example as written.
    fn start() -> Self {
        Self::start_with("- \"127.0.0.1:3001\"", |live| format!("- \"127.0.0.1:{live}\""))
    }

    /// Start the example with a configuration fragment replaced.
    fn start_with<F: FnOnce(u16) -> String>(endpoint: &str, replacement: F) -> Self {
        let secrets = provider_secrets();
        let backends = HashMap::from(["openai", "anthropic", "local"].map(|name| (name, recording_backend(200))));
        let port = |name: &str| backends[name].0.port();
        let metrics_port = free_port();
        let ports = HashMap::from([
            ("127.0.0.1:9902", metrics_port),
            ("127.0.0.1:3002", port("anthropic")),
            ("127.0.0.1:3003", port("local")),
        ]);
        let openai = port("openai");
        let yaml = example_yaml(secrets.policy(FIXTURE), free_port(), &ports)
            .replace(endpoint, &replacement(openai))
            .replace("127.0.0.1:3001", &format!("127.0.0.1:{openai}"));
        let config = Config::from_yaml(&yaml).expect("the example must parse");
        let proxy = start_full_proxy_with_registry(&config, &registry());
        Self {
            backends,
            metrics_addr: format!("127.0.0.1:{metrics_port}"),
            proxy,
            _secrets: secrets,
        }
    }

    /// Ask for `model` as a caller with `roles`.
    fn complete(&self, model: &str, roles: &[&str]) -> String {
        post_completion(self.proxy.addr(), model, roles)
    }

    /// The credential headers of every request `cluster` received.
    fn credentials_at(&self, cluster: &str) -> Vec<Vec<(String, String)>> {
        credentials(&self.backends[cluster].1)
    }
}

/// Both providers' keys, mounted as a deployment would mount them.
struct Secrets(tempfile::TempDir);

impl Secrets {
    /// Write `policy` with its mount pointed here and return its path.
    fn policy(&self, policy: &str) -> String {
        let mount = self.0.path().display().to_string();
        let path = self.0.path().join("policy.yaml");
        std::fs::write(&path, policy.replace("/run/secrets/grid", &mount)).expect("write the policy");
        path.display().to_string()
    }
}

/// Write both providers' keys.
fn provider_secrets() -> Secrets {
    let dir = tempfile::tempdir().expect("temporary directory");
    for (secret, key, value) in [
        ("openai-provider", "token", "sk-openai"),
        ("anthropic-provider", "api-key", "sk-anthropic"),
    ] {
        std::fs::create_dir(dir.path().join(secret)).expect("create the Secret's directory");
        std::fs::write(dir.path().join(secret).join(key), value).expect("write the key");
    }
    Secrets(dir)
}

/// The example with its policy path and ports filled in.
#[expect(clippy::needless_pass_by_value, reason = "callers construct the path inline")]
fn example_yaml(policy_path: String, proxy_port: u16, ports: &HashMap<&str, u16>) -> String {
    let path = example_config_path("security/policy-routed-credential.yaml");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let with_policy = raw.replace("/etc/praxis/routed-credential-policy.yaml", &policy_path);
    patch_yaml(&with_policy, proxy_port, ports)
}

/// A chain that tries `OpenAI`, then `Anthropic`.
#[cfg(feature = "iterative-request-router")]
fn fallback_yaml(proxy_port: u16, policy_path: &str, openai: u16, anthropic: u16) -> String {
    let step = |name: &str, credential: &str, port: u16, on_result: &str| {
        format!(
            r#"
          - name: {name}
            filters:
              - filter: provider_router
                candidates: [{{ model: gpt-4o, cluster: {name}, credential: {credential} }}]
              - filter: policy
                config_path: {policy_path}
              - filter: load_balancer
                clusters: [{{ name: {name}, endpoints: ["127.0.0.1:{port}"] }}]
            on_result: {on_result}"#
        )
    };
    let first = step(
        "openai",
        "{ name: openai-provider, namespace: grid, key: token, strategy: bearer }",
        openai,
        "[{ status: [503], next: anthropic }, { default: true, done: true }]",
    );
    let second = step(
        "anthropic",
        "{ name: anthropic-provider, namespace: grid, key: api-key, strategy: api_key }",
        anthropic,
        "[{ default: true, done: true }]",
    );
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: iterative_request_router
        initial_step: openai
        steps:{first}{second}
insecure_options:
  allow_private_endpoints: true
"#
    )
}

/// A backend that answers `status` and records its requests.
fn recording_backend(status: u16) -> (BackendGuard, RequestLog) {
    start_recording_backend(move |_request| {
        format!("HTTP/1.1 {status} Recorded\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").into_bytes()
    })
}

/// The credential headers of every recorded request.
fn credentials(log: &RequestLog) -> Vec<Vec<(String, String)>> {
    let requests = log.lock().expect("request log");
    requests
        .iter()
        .map(|request| {
            let mut sent: Vec<_> = request
                .headers
                .iter()
                .filter(|(name, _)| matches!(name.as_str(), "authorization" | "x-api-key"))
                .cloned()
                .collect();
            sent.sort();
            sent
        })
        .collect()
}

/// One owned header.
fn header(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

/// Send a chat completion carrying the caller's token and a forged key.
fn post_completion(addr: &str, model: &str, roles: &[&str]) -> String {
    let token = mint_token(roles);
    let body = format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}]}}"#);
    http_send(
        addr,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\n\
             Host: localhost\r\n\
             Authorization: Bearer {token}\r\n\
             X-Api-Key: forged\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {body}",
            body.len(),
        ),
    )
}

/// Mint a token the fixture accepts.
fn mint_token(roles: &[&str]) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs();
    let claims = serde_json::json!({
        "iss": "https://idp.example.com",
        "aud": "praxis-policy-example",
        "sub": "alice",
        "roles": roles,
        "iat": now,
        "exp": now + 300,
    });
    super::jwt::hs256(&claims, None, FIXTURE_SECRET.as_bytes())
}

/// The built-ins plus `provider_router`.
fn registry() -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    let factory = FilterFactory::Http(Arc::new(|config| {
        let candidates = config.get("candidates").cloned().unwrap_or_default();
        Ok(Box::new(ProviderRouter {
            candidates: serde_yaml::from_value(candidates)?,
            publisher: RouteDecisionPublisher::new(),
        }))
    }));
    registry.register("provider_router", factory).expect("a unique name");
    let observer = FilterFactory::Http(Arc::new(|_| Ok(Box::new(ObserveBoundAlias))));
    registry
        .register("observe_bound_alias", observer)
        .expect("a unique name");
    registry
}

/// An embedding filter that reads the alias through the consumer API.
struct ObserveBoundAlias;

#[async_trait::async_trait]
impl HttpFilter for ObserveBoundAlias {
    fn name(&self) -> &'static str {
        "observe_bound_alias"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.filter_metadata
            .insert("bound_credential_name", "synthetic-caller-text")?;
        ctx.extensions.insert("synthetic-caller-text".to_owned());
        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let alias = http::HeaderValue::from_str(ctx.bound_credential_name().unwrap_or("<none>"))?;
        if let Some(response) = &mut ctx.response_header {
            response.headers.insert("x-fixture-bound-credential", alias);
            ctx.response_headers_modified = true;
        }
        Ok(FilterAction::Continue)
    }
}

/// Sends each model to its one candidate.
struct ProviderRouter {
    /// What the router chooses from.
    candidates: Vec<Candidate>,

    /// Publishes the choice.
    publisher: RouteDecisionPublisher,
}

/// One provider of one model.
#[derive(Deserialize)]
struct Candidate {
    /// The cluster that serves the model.
    cluster: String,

    /// The credential the cluster needs, if any.
    credential: Option<CandidateCredential>,

    /// The model served.
    model: String,
}

/// The Secret a candidate's key comes from.
#[derive(Deserialize)]
struct CandidateCredential {
    /// The data key.
    key: String,

    /// The Secret's name.
    name: String,

    /// The Secret's namespace.
    namespace: String,

    /// How the provider expects the key.
    strategy: Strategy,
}

/// How a provider expects its key.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Strategy {
    /// In a vendor header.
    ApiKey,

    /// As a bearer token.
    Bearer,
}

#[async_trait::async_trait]
impl HttpFilter for ProviderRouter {
    fn name(&self) -> &'static str {
        "provider_router"
    }

    fn route_decision_publisher(&self) -> Option<&RouteDecisionPublisher> {
        Some(&self.publisher)
    }

    fn selected_clusters(&self) -> Vec<String> {
        self.candidates
            .iter()
            .map(|candidate| candidate.cluster.clone())
            .collect()
    }

    fn selects_cluster(&self) -> bool {
        true
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let model = ctx.filter_metadata.get("llm.model").unwrap_or_default();
        let candidate = self
            .candidates
            .iter()
            .find(|candidate| candidate.model == model)
            .ok_or("no candidate serves this model")?;
        let credential = match &candidate.credential {
            None => CredentialRequirement::NotRequired,
            Some(needed) => CredentialRequirement::required(
                CredentialReference::kubernetes_secret(&needed.name, &needed.namespace, &needed.key)?,
                match needed.strategy {
                    Strategy::ApiKey => CredentialStrategy::ApiKey,
                    Strategy::Bearer => CredentialStrategy::Bearer,
                },
            ),
        };
        let decision = RouteDecision::new("provider_router", &candidate.cluster, &candidate.model, credential)?;
        self.publisher.publish(ctx, decision)?;
        Ok(FilterAction::Continue)
    }
}
