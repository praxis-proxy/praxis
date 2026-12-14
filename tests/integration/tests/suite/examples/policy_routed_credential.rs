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
    BackendGuard, RequestLog, example_config_path, free_port, http_send, parse_body, parse_status, patch_yaml,
    start_full_proxy_with_registry, start_recording_backend,
};
use serde::Deserialize;

/// The fixture the example loads.
const FIXTURE: &str = include_str!("../../../fixtures/routed-credential-policy.yaml");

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

/// The example running in front of one recording backend per provider.
struct Gateway {
    /// Each cluster's backend and what it received.
    backends: HashMap<&'static str, (BackendGuard, RequestLog)>,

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

    /// Start the example with the `OpenAI` endpoint line replaced.
    fn start_with<F: FnOnce(u16) -> String>(endpoint: &str, replacement: F) -> Self {
        let secrets = provider_secrets();
        let backends = HashMap::from(["openai", "anthropic", "local"].map(|name| (name, recording_backend(200))));
        let port = |name: &str| backends[name].0.port();
        let ports = HashMap::from([("127.0.0.1:3002", port("anthropic")), ("127.0.0.1:3003", port("local"))]);
        let yaml =
            example_yaml(secrets.policy(FIXTURE), free_port(), &ports).replace(endpoint, &replacement(port("openai")));
        let config = Config::from_yaml(&yaml).expect("the example must parse");
        let proxy = start_full_proxy_with_registry(&config, &registry());
        Self {
            backends,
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
    registry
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
            Some(needed) => CredentialRequirement::Required {
                reference: CredentialReference::kubernetes_secret(&needed.name, &needed.namespace, &needed.key)?,
                strategy: match needed.strategy {
                    Strategy::ApiKey => CredentialStrategy::ApiKey,
                    Strategy::Bearer => CredentialStrategy::Bearer,
                },
            },
        };
        let decision = RouteDecision::new("provider_router", &candidate.cluster, &candidate.model, credential)?;
        self.publisher.publish(ctx, decision)?;
        Ok(FilterAction::Continue)
    }
}
