// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for `mode: authorize`: a `policy` instance that consumes a prior
//! `standard` instance's verified identity instead of authenticating itself,
//! and binds a `tools/call` to [`AuthorizedMcpTool`] once its decision
//! completes.

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderValue, Method};
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use serde_json::json;
use tempfile::TempDir;

use super::{
    config::{BodyAccessMode, ContextMetaConfig, PolicyFilterConfig, PolicyMode, SecretRefreshConfig},
    filter::PolicyFilter,
};
use crate::{
    FilterAction, Request,
    extensions::{AuthorizedMcpTool, PreparedMcpTool},
    filter::HttpFilter as _,
    test_utils::{make_filter_context, make_request},
};

const TEST_SECRET: &str = "praxis-authz-mode-test-secret-not-for-production-use";
const TEST_ISSUER: &str = "https://idp.authz-mode.test.local";
const TEST_AUDIENCE: &str = "test-api";

/// Mint a compact HS256 JWT over `claims` (RFC 7515 section 5.1).
fn mint_jwt(claims: &serde_json::Value) -> String {
    let header = json!({ "alg": "HS256", "typ": "JWT" });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let key = PKey::hmac(TEST_SECRET.as_bytes()).expect("HMAC key");
    let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("HMAC-SHA256 signer");
    signer
        .update(signing_input.as_bytes())
        .expect("feed the JWT signing input");
    let signature = signer.sign_to_vec().expect("HMAC-SHA256 signature");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock should not be before unix epoch")
        .as_secs()
}

/// A token for `subject`, carrying a non-string `admin` claim so a test can
/// prove it survives the authN → authZ instance boundary with its original
/// JSON type, not stringified.
fn token_with_admin_claim(subject: &str, admin: bool) -> String {
    mint_jwt(&json!({
        "iss": TEST_ISSUER,
        "aud": TEST_AUDIENCE,
        "sub": subject,
        "admin": admin,
        "exp": now_unix() + 300,
        "iat": now_unix(),
    }))
}

fn base_config(config_path: String, mode: PolicyMode) -> PolicyFilterConfig {
    PolicyFilterConfig {
        environment: None,
        config_path,
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadOnly,
        require_protocol_metadata: true,
        init_timeout_secs: 30,
        max_buffer_bytes: 10_485_760,
        llm: super::config::LlmOptions::default(),
        context_headers: HashMap::default(),
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
        mode,
    }
}

/// Write the identity-only (`standard`, the default) authN file: a single
/// HS256 JWT plugin, no entity routes.
fn write_authn_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("authn.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
    mode: sequential
    on_error: fail
    config:
      header: Authorization
      trusted_issuers:
        - issuer: "{TEST_ISSUER}"
          audiences: ["{TEST_AUDIENCE}"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "{TEST_SECRET}"
          leeway_seconds: 60
      claim_mapper: standard
global:
  authentication:
    - jwt-user
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write authn.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write an authorize-only file with a `tool:` route gated on the typed
/// (non-string) `admin` claim.
fn write_authz_config_with_cel_route() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("authz.yaml");
    let yaml = "global:
  pdp:
    - kind: cel
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - cel:
            expr: |
              claim.admin == true
";
    std::fs::write(&cfg_path, yaml).expect("write authz.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write an authorize-only file declaring no routes at all: every
/// `tools/call` vacuously passes ("no applicable rule adds no restriction").
fn write_authz_config_with_no_routes() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("authz_vacuous.yaml");
    std::fs::write(&cfg_path, "routes: []\n").expect("write authz_vacuous.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// An authorize-only file that also (incorrectly) declares an identity
/// plugin, which construction must reject.
fn write_authz_config_with_identity_plugin() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("authz_with_authn.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
    mode: sequential
    on_error: fail
    config:
      header: Authorization
      trusted_issuers:
        - issuer: "{TEST_ISSUER}"
          audiences: ["{TEST_AUDIENCE}"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "{TEST_SECRET}"
          leeway_seconds: 60
      claim_mapper: standard
global:
  authentication:
    - jwt-user
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write authz_with_authn.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

fn build(config_path: String, mode: PolicyMode) -> Result<PolicyFilter, crate::FilterError> {
    PolicyFilter::new(base_config(config_path, mode), None)
}

/// A `tools/call` request carrying `subject`'s token, classified as `echo`.
/// Kept alive by the caller for the lifetime of the [`HttpFilterContext`]
/// [`echo_call_ctx`] borrows from it.
fn echo_call_request(subject: &str, admin: bool) -> Request {
    let token = token_with_admin_claim(subject, admin);
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    req
}

/// A context for `req`, classified as a `tools/call` for `echo`, with a
/// `PreparedMcpTool` already resolved (simulating the broker's lookup stage
/// running earlier in the chain).
fn echo_call_ctx(req: &Request) -> crate::HttpFilterContext<'_> {
    let mut ctx = make_filter_context(req);
    ctx.current_filter_id = Some(0);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    ctx.extensions.insert(PreparedMcpTool {
        name: "echo_backend".to_owned(),
        server_id: "srv1".to_owned(),
    });
    ctx
}

const ECHO_CALL_BODY: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;

#[tokio::test(flavor = "multi_thread")]
async fn authorize_mode_rebuilds_typed_claims_and_authorizes_the_prepared_tool() {
    let (_authn_dir, authn_path) = write_authn_config();
    let (_authz_dir, authz_path) = write_authz_config_with_cel_route();
    let mut authn = build(authn_path, PolicyMode::default()).expect("authn filter should construct");
    // These filters are driven directly, without a FilterPipeline to pair them.
    authn.enable_request_policy_identity_handoff();
    let authz = build(authz_path, PolicyMode::Authorize).expect("authz filter should construct");

    let req = echo_call_request("alice", true);
    let mut ctx = echo_call_ctx(&req);
    let body = bytes::Bytes::from_static(ECHO_CALL_BODY);

    let authn_action = authn
        .on_request_body(&mut ctx, &mut Some(body.clone()), true)
        .await
        .expect("authn filter ran");
    assert!(matches!(authn_action, FilterAction::BodyDone), "{authn_action:?}");

    ctx.current_filter_id = Some(1);
    let authz_action = authz
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("authz filter ran");
    assert!(matches!(authz_action, FilterAction::BodyDone), "{authz_action:?}");

    let authorized = ctx
        .extensions
        .get::<AuthorizedMcpTool>()
        .expect("a passing decision over a tools/call with a PreparedMcpTool authorizes it");
    assert!(
        authorized.matches(&PreparedMcpTool {
            name: "echo_backend".to_owned(),
            server_id: "srv1".to_owned(),
        }),
        "authorization must bind to the exact prepared target",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn authorize_mode_denies_when_the_cel_predicate_fails() {
    let (_authn_dir, authn_path) = write_authn_config();
    let (_authz_dir, authz_path) = write_authz_config_with_cel_route();
    let mut authn = build(authn_path, PolicyMode::default()).expect("authn filter should construct");
    // These filters are driven directly, without a FilterPipeline to pair them.
    authn.enable_request_policy_identity_handoff();
    let authz = build(authz_path, PolicyMode::Authorize).expect("authz filter should construct");

    let req = echo_call_request("eve", false);
    let mut ctx = echo_call_ctx(&req);
    let body = bytes::Bytes::from_static(ECHO_CALL_BODY);

    let admission = authn
        .on_request_body(&mut ctx, &mut Some(body.clone()), true)
        .await
        .expect("authn filter ran");
    assert!(matches!(admission, FilterAction::BodyDone), "{admission:?}");
    ctx.current_filter_id = Some(1);
    let action = authz
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("authz filter ran");

    assert!(
        matches!(action, FilterAction::Reject(_)),
        "admin==false must fail the CEL predicate; got {action:?}",
    );
    assert!(
        ctx.extensions.get::<AuthorizedMcpTool>().is_none(),
        "a denied decision must not authorize the prepared tool",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn authorize_mode_fails_closed_without_a_prior_identity_instance() {
    let (_authz_dir, authz_path) = write_authz_config_with_cel_route();
    let authz = build(authz_path, PolicyMode::Authorize).expect("authz filter should construct");

    // No prior `standard` policy instance ran on this context, so no
    // verified identity was ever published.
    let req = echo_call_request("alice", true);
    let mut ctx = echo_call_ctx(&req);
    let body = bytes::Bytes::from_static(ECHO_CALL_BODY);

    let action = authz
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("authz filter ran");

    assert!(
        matches!(action, FilterAction::Reject(_)),
        "a skipped or missing authN predecessor must fail closed, not authorize an \
         anonymous caller; got {action:?}",
    );
    assert!(
        ctx.extensions.get::<AuthorizedMcpTool>().is_none(),
        "a fail-closed rejection must not authorize the prepared tool",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn authorize_mode_with_no_routes_vacuously_authorizes_every_call() {
    let (_authn_dir, authn_path) = write_authn_config();
    let (_authz_dir, authz_path) = write_authz_config_with_no_routes();
    let mut authn = build(authn_path, PolicyMode::default()).expect("authn filter should construct");
    // These filters are driven directly, without a FilterPipeline to pair them.
    authn.enable_request_policy_identity_handoff();
    let authz = build(authz_path, PolicyMode::Authorize).expect("authz filter should construct");

    let req = echo_call_request("alice", false);
    let mut ctx = echo_call_ctx(&req);
    let body = bytes::Bytes::from_static(ECHO_CALL_BODY);

    let admission = authn
        .on_request_body(&mut ctx, &mut Some(body.clone()), true)
        .await
        .expect("authn filter ran");
    assert!(matches!(admission, FilterAction::BodyDone), "{admission:?}");
    ctx.current_filter_id = Some(1);
    let action = authz
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("authz filter ran");

    assert!(
        matches!(action, FilterAction::BodyDone),
        "no applicable rule (no routes declared at all) adds no restriction; got {action:?}",
    );
    let authorized = ctx
        .extensions
        .get::<AuthorizedMcpTool>()
        .expect("a vacuous pass must still authorize the prepared tool for dispatch");
    assert!(authorized.matches(&PreparedMcpTool {
        name: "echo_backend".to_owned(),
        server_id: "srv1".to_owned(),
    }));
}

#[tokio::test(flavor = "multi_thread")]
async fn authorize_mode_without_entity_routes_enforces_global_http_rules() {
    let (_authn_dir, authn_path) = write_authn_config();
    let dir = TempDir::new().unwrap();
    let authz_path = dir.path().join("authz.yaml");
    std::fs::write(
        &authz_path,
        r#"global:
  authorization:
    pre_invocation:
      - "subject.id == 'alice': deny('caller blocked', 'test.subject_blocked')"
"#,
    )
    .unwrap();
    let mut authn = build(authn_path, PolicyMode::Standard).unwrap();
    authn.enable_request_policy_identity_handoff();
    let authz = build(authz_path.display().to_string(), PolicyMode::Authorize).unwrap();

    let req = echo_call_request("alice", false);
    let mut ctx = echo_call_ctx(&req);
    let mut body = Some(bytes::Bytes::from_static(ECHO_CALL_BODY));
    let admission = authn.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(matches!(admission, FilterAction::BodyDone), "{admission:?}");
    ctx.current_filter_id = Some(1);
    let action = authz.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(matches!(action, FilterAction::Reject(_)), "{action:?}");
    assert!(ctx.extensions.get::<AuthorizedMcpTool>().is_none());
}

#[test]
fn authorize_mode_rejects_a_policy_document_that_also_declares_identity_plugins() {
    let (_dir, path) = write_authz_config_with_identity_plugin();
    let err = build(path, PolicyMode::Authorize)
        .err()
        .expect("mode: authorize with identity plugins must be rejected at construction")
        .to_string();
    assert!(
        err.contains("mode: authorize") && err.contains("identity"),
        "got: {err}",
    );
}
