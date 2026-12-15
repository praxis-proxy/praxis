// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! End-to-end policy candidate-constraint coverage.

use std::{
    sync::{Arc, Mutex, atomic::Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use praxis_core::config::Config;
use praxis_filter::{FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext};
use praxis_test_utils::{
    free_port, http_send, parse_body, parse_status, start_proxy_with_registry, start_request_counting_backend,
};

const SECRET: &str = "REPLACE-WITH-A-PROPERLY-RANDOM-SHARED-SECRET-DO-NOT-COMMIT";

/// Shared observation of the eligible names exposed to the downstream probe.
type ObservedCandidates = Arc<Mutex<Option<Vec<String>>>>;

/// Record the policy-eligible names that a downstream router would consume.
struct EligibleCandidatesProbe(ObservedCandidates);

#[async_trait::async_trait]
impl HttpFilter for EligibleCandidatesProbe {
    fn name(&self) -> &'static str {
        "eligible_candidates_probe"
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let candidates = ctx
            .policy_eligible_clusters()
            .ok_or("policy_candidates should publish an eligible-cluster list")?
            .iter()
            .map(ToString::to_string)
            .collect();
        *self.0.lock().unwrap() = Some(candidates);
        Ok(FilterAction::Continue)
    }
}

/// Create the signed bearer token accepted by the temporary PPE policy.
fn bearer_token() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    let claims = serde_json::json!({
        "iss": "https://idp.example.com",
        "aud": "praxis-policy-example",
        "sub": "candidate-constraint-test",
        "iat": now,
        "exp": now + 300,
    });
    let header = serde_json::json!({"alg": "HS256", "typ": "JWT"});
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let key = PKey::hmac(SECRET.as_bytes()).expect("HMAC key");
    let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("HMAC signer");
    signer.update(input.as_bytes()).expect("signing input");
    format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(signer.sign_to_vec().expect("signature"))
    )
}

/// Write an authenticated global HTTP policy that restricts candidate regions.
fn policy_file(region: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::TempDir::new().expect("policy directory");
    let path = dir.path().join("policy.yaml");
    let yaml = format!(
        "plugins:\n  - name: jwt-user\n    kind: identity/jwt\n    hooks:\n      - identity.resolve\n    on_error: fail\n    config:\n      header: Authorization\n      trusted_issuers:\n        - issuer: https://idp.example.com\n          audiences: [praxis-policy-example]\n          algorithms: [HS256]\n          decoding_key:\n            kind: secret\n            secret: {SECRET}\n          leeway_seconds: 60\n      claim_mapper: standard\nglobal:\n  authentication:\n    - jwt-user\n  authorization:\n    pre_invocation:\n      - \"require(authenticated)\"\n      - restrict: {{ allow_regions: [{region}], on_empty: deny }}\n"
    );
    std::fs::write(&path, yaml).expect("write policy");
    (dir, path.to_str().expect("UTF-8 path").to_owned())
}

/// Configure policy, candidate publication, and ordinary endpoint selection.
fn proxy_config(proxy_port: u16, eu_port: u16, us_port: u16, policy: &str) -> Config {
    let yaml = format!(
        "listeners:\n  - name: default\n    address: 127.0.0.1:{proxy_port}\n    filter_chains: [main]\nfilter_chains:\n  - name: main\n    filters:\n      - filter: policy\n        config_path: {policy}\n      - filter: load_balancer\n        cluster_source: policy_candidates\n        clusters:\n          - name: eu\n            http:\n              labels: {{ region: eu }}\n            endpoints: [\"127.0.0.1:{eu_port}\"]\n          - name: us\n            http:\n              labels: {{ region: us }}\n            endpoints: [\"127.0.0.1:{us_port}\"]\n      - filter: eligible_candidates_probe\n      - filter: router\n        routes:\n          - path_prefix: /\n            cluster: eu\n      - filter: load_balancer\n        clusters:\n          - name: eu\n            endpoints: [\"127.0.0.1:{eu_port}\"]\n          - name: us\n            endpoints: [\"127.0.0.1:{us_port}\"]\ninsecure_options:\n  allow_private_endpoints: true\n"
    );
    Config::from_yaml(&yaml).expect("candidate-constraint proxy config")
}

/// Start the proxy with a downstream probe and return its recorded candidates.
fn start_test_proxy(policy: &str, eu_port: u16, us_port: u16) -> (praxis_test_utils::ProxyGuard, ObservedCandidates) {
    let observed = Arc::new(Mutex::new(None));
    let probe = Arc::clone(&observed);
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "eligible_candidates_probe",
            FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(EligibleCandidatesProbe(Arc::clone(&probe))))
            })),
        )
        .expect("register candidate probe");
    let proxy = start_proxy_with_registry(&proxy_config(free_port(), eu_port, us_port, policy), &registry);
    (proxy, observed)
}

/// Send an authenticated request through the proxy under test.
fn request(addr: &str) -> String {
    let token = bearer_token();
    http_send(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"),
    )
}

/// A PPE restriction reaches the publisher and removes ineligible cluster names.
#[test]
fn ppe_restrict_publishes_only_matching_logical_clusters() {
    let (eu, eu_hits) = start_request_counting_backend("eu backend");
    let (us, us_hits) = start_request_counting_backend("us backend");
    let (_policy_dir, policy) = policy_file("eu");
    let (proxy, observed) = start_test_proxy(&policy, eu.port(), us.port());

    let response = request(proxy.addr());

    assert_eq!(
        parse_status(&response),
        200,
        "EU request should be admitted: {response}"
    );
    assert_eq!(
        parse_body(&response),
        "eu backend",
        "router should reach the selected EU cluster"
    );
    assert_eq!(
        observed.lock().unwrap().clone(),
        Some(vec!["eu".to_owned()]),
        "PPE's EU restriction must publish only the matching logical cluster"
    );
    assert_eq!(
        eu_hits.load(Ordering::SeqCst),
        1,
        "EU backend should receive the request"
    );
    assert_eq!(
        us_hits.load(Ordering::SeqCst),
        0,
        "US backend must not receive the request"
    );
}

/// An unmatched `on_empty: deny` restriction stops the request before routing.
#[test]
fn unmatched_ppe_restrict_denies_before_any_upstream_request() {
    let (eu, eu_hits) = start_request_counting_backend("eu backend");
    let (us, us_hits) = start_request_counting_backend("us backend");
    let (_policy_dir, policy) = policy_file("apac");
    let (proxy, observed) = start_test_proxy(&policy, eu.port(), us.port());

    let response = request(proxy.addr());

    assert_eq!(
        parse_status(&response),
        403,
        "unmatched candidates must fail closed: {response}"
    );
    assert_eq!(
        observed.lock().unwrap().clone(),
        None,
        "the publisher must reject before a downstream routing consumer runs"
    );
    assert_eq!(eu_hits.load(Ordering::SeqCst), 0, "denied requests must not reach EU");
    assert_eq!(us_hits.load(Ordering::SeqCst), 0, "denied requests must not reach US");
}
