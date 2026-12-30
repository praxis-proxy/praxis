// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for the `policy` security filter.
//!
//! Uses HMAC (HS256) JWTs throughout for setup simplicity — the
//! identity validation pipeline is symmetric across signing
//! algorithms, and HS256 lets us skip RSA keypair generation. Real
//! deployments use RS256 with JWKS endpoints; the YAML schema
//! supports both via the `decoding_key.kind` discriminant.

use std::{collections::HashMap, sync::Arc};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderValue, Method};
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use serde_json::json;
use tempfile::TempDir;

use super::{
    config::{BodyAccessMode, ContextField, ContextMetaConfig, PolicyFilterConfig, SecretRefreshConfig},
    context::{PolicyResponseContext, PolicyResponseOutput},
    filter::{HeadAdmission, PolicyFilter, ResponseCustomState},
};
use crate::{
    AuthenticatedIdentity, BodyAccess, BodyMode, FilterAction, FilterEntry, FilterFactory, FilterPipeline,
    FilterRegistry,
    filter::HttpFilter as _,
    test_utils::{make_filter_context, make_request},
};

const TEST_SECRET: &str = "praxis-cpex-test-secret-not-for-production-use";
const TEST_ISSUER: &str = "https://idp.test.local";
const TEST_AUDIENCE: &str = "test-api";

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock should not be before unix epoch")
        .as_secs()
}

/// Mint a compact HS256 JWT over `claims`, signed with `secret` through the
/// system OpenSSL (RFC 7515 section 5.1).
fn hs256(claims: &serde_json::Value, secret: &[u8]) -> String {
    let header = json!({ "alg": "HS256", "typ": "JWT" });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let key = PKey::hmac(secret).expect("HMAC key");
    let mut signer = Signer::new(MessageDigest::sha256(), &key).expect("HMAC-SHA256 signer");
    signer
        .update(signing_input.as_bytes())
        .expect("feed the JWT signing input");
    let signature = signer.sign_to_vec().expect("HMAC-SHA256 signature");
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// Mint an HS256 JWT signed with [`TEST_SECRET`].
pub(super) fn mint_jwt(claims: &serde_json::Value) -> String {
    hs256(claims, TEST_SECRET.as_bytes())
}

/// Standard token claims: test issuer + audience, fresh `exp`.
pub(super) fn standard_claims(subject: &str) -> serde_json::Value {
    json!({
        "iss": TEST_ISSUER,
        "aud": TEST_AUDIENCE,
        "sub": subject,
        "exp": now_unix() + 300,
        "iat": now_unix(),
    })
}

/// Claims for a workload / agent token. Includes `azp` (authorized
/// party) so the `client`-role claim mapper can populate the
/// caller-workload identity slot.
fn agent_claims(client_id: &str) -> serde_json::Value {
    json!({
        "iss": TEST_ISSUER,
        "aud": TEST_AUDIENCE,
        "sub": client_id,
        "azp": client_id,
        "exp": now_unix() + 300,
        "iat": now_unix(),
    })
}

/// Write a single-plugin policy document referencing the HS256 test secret.
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
fn write_single_plugin_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");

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
  # Under `dispatch: policy` a plugin runs only where a policy names it, so an
  # identity plugin no `authentication:` list reaches fails the load.
  authentication:
    - jwt-user
"#
    );

    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Write a policy document with a single entity route (`echo` tool) gated by a
/// native `require(authenticated)` and no global HTTP policy. The filter
/// derives `entity_routes = true`, so it authorizes at the body phase and
/// requires classifier metadata.
fn write_tool_route_config() -> (TempDir, String) {
    write_tool_route_config_for_header("Authorization")
}

/// Variant used to prove that temporary gate results stay isolated when a
/// pipeline contains multiple policy instances with different credentials.
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
fn write_tool_route_config_for_header(header: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
    on_error: fail
    config:
      header: {header}
      trusted_issuers:
        - issuer: "{TEST_ISSUER}"
          audiences: ["{TEST_AUDIENCE}"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "{TEST_SECRET}"
          leeway_seconds: 60
      claim_mapper: standard
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "require(authenticated)"
global:
  # Under `dispatch: policy` a plugin runs only where a policy names it, so an
  # identity plugin no `authentication:` list reaches fails the load.
  authentication:
    - jwt-user
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy document whose `echo` tool route rule references BOTH `http.*`
/// and identity attributes in one CEL step. Proves the body-phase entity
/// evaluation sees the HTTP request line alongside entity/identity
/// attributes (the enrichment). `entity_routes = true`.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_http_entity_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  # Under `dispatch: policy` a plugin runs only where a policy names it, so an
  # identity plugin no `authentication:` list reaches fails the load. This is
  # the list that reaches it.
  authentication:
    - jwt-user
  pdp:
    - kind: cel
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - cel:
            expr: |
              http.method == "POST" && subject.id == "alice"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy document with only a `global` HTTP policy and no entity routes —
/// the pure L7 shape. The filter derives `http_global = true`,
/// `entity_routes = false`, and authorizes at `on_request` with no
/// classifier.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_l7_global_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  authorization:
    pre_invocation:
      - "require(authenticated)"
      - cel: {{ expr: "http.method == 'GET'" }}
  pdp:
    - kind: cel
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// API key the `identity/api-key` fixture resolves to subject `alice`.
const TEST_API_KEY: &str = "sk-test-alice";

/// `sha256:` digest of [`TEST_API_KEY`], the form the file directory indexes.
const TEST_API_KEY_DIGEST: &str = "sha256:4d692786b022a5d5a48381dcaf1e5e346366feb5579a1d699de2991d153b05f9";

/// Write a pure-L7 policy whose only identity resolver is `identity/api-key`,
/// backed by a one-record file directory.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture, the YAML literal is the bulk; splitting it would obscure the shape under test"
)]
fn write_api_key_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let keys_path = dir.path().join("keys.yaml");
    std::fs::write(
        &keys_path,
        format!("keys:\n  - hash: \"{TEST_API_KEY_DIGEST}\"\n    user: alice\n"),
    )
    .expect("write keys.yaml");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: api-keys
    kind: identity/api-key
    hooks:
      - identity.resolve
    on_error: fail
    config:
      credential:
        kind: header
        name: Authorization
      prefix: "Bearer sk-test-"
      provider:
        kind: file
        path: "{keys}"
        index: sha256
      record_map:
        subject:
          id: user
global:
  authentication:
    - api-keys
  authorization:
    pre_invocation:
      - "require(authenticated)"
"#,
        keys = keys_path.display()
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy document that declares BOTH a `global` HTTP policy (canonical
/// `authentication:`/`authorization:` form, admitting only GET) AND an entity
/// route (the `echo` tool). Derives the combined shape
/// `(http_global = true, entity_routes = true)`.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_combined_global_and_routes_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  authorization:
    pre_invocation:
      - "require(authenticated)"
      - cel: {{ expr: "http.method == 'GET'" }}
  pdp:
    - kind: cel
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - cel:
            expr: |
              subject.id == "alice"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy document that gates the `echo` tool through a CEL PDP step.
/// Single HS256 identity plugin (so `subject.id` resolves from the JWT
/// `sub`), a `kind: cel` PDP declared globally, and a route whose `cel:`
/// expression allows only `alice`. Exercises the `apl-pdp-cel` backend
/// end-to-end through the filter's CMF dispatch.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_cel_policy_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");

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
  # Under `dispatch: policy` a plugin runs only where a policy names it, so an
  # identity plugin no `authentication:` list reaches fails the load. This is
  # the list that reaches it.
  authentication:
    - jwt-user
  pdp:
    - kind: cel
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - cel:
            expr: |
              subject.id == "alice"
"#
    );

    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Run a `tools/call` for the `echo` tool as `subject`, returning the
/// filter's body-phase action. Shared by the CEL allow/deny cases.
async fn dispatch_echo_as(filter: &PolicyFilter, subject: &str) -> FilterAction {
    dispatch_echo_method(filter, subject, Method::POST).await
}

/// Like [`dispatch_echo_as`] but with a caller-chosen HTTP method, so a test
/// can vary `http.method` and observe an entity route's `http.*` predicate.
async fn dispatch_echo_method(filter: &PolicyFilter, subject: &str, method: Method) -> FilterAction {
    let token = mint_jwt(&standard_claims(subject));
    let mut req = make_request(method, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    );
    filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran")
}

/// Write a policy document demonstrating session tainting: a `read-secret`
/// tool taints the session, and a `send-out` tool denies when the
/// session carries that taint. Identity is the HS256 jwt plugin so
/// `subject.id` resolves; the taint persists in the in-process session
/// store keyed by the resolved session id.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_taint_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");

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
routes:
  - tool: record-marker
    authorization:
      pre_invocation:
        - "taint(marked, session)"
  - tool: check-marker
    authorization:
      pre_invocation:
        - "security.labels contains \"marked\": deny('session already marked', 'session_marked')"
global:
  # Under `dispatch: policy` a plugin runs only where a policy names it, so an
  # identity plugin no `authentication:` list reaches fails the load.
  authentication:
    - jwt-user
"#
    );

    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Dispatch a `tools/call` with a signed token and optional request header.
async fn dispatch_tool_session(
    filter: &PolicyFilter,
    token: &str,
    tool: &str,
    session_header: Option<&str>,
) -> FilterAction {
    dispatch_tool_session_after(filter, token, tool, session_header, |_ctx| {}).await
}

/// Like [`dispatch_tool_session`], with `earlier` standing in for header
/// writes queued before `policy` reads the session. In a pipeline, an entity
/// route reads it during the body pre-read, so only writers that run before
/// that, such as body hooks, reach it; see
/// `a_headers_filter_cannot_set_the_session_for_an_entity_route`.
async fn dispatch_tool_session_after(
    filter: &PolicyFilter,
    token: &str,
    tool: &str,
    session_header: Option<&str>,
    earlier: impl FnOnce(&mut crate::filter::HttpFilterContext<'_>),
) -> FilterAction {
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    if let Some(value) = session_header {
        req.headers
            .insert("X-Session-Id", HeaderValue::from_str(value).expect("session header"));
    }
    let mut ctx = make_filter_context(&req);
    earlier(&mut ctx);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", tool)
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}})
            .to_string(),
    );
    filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran")
}

/// Write a policy document that independently validates user and agent JWTs
/// from separate headers and contributes both identities to `Extensions`.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_multi_source_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");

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
      role: user
      trusted_issuers:
        - issuer: "{TEST_ISSUER}"
          audiences: ["{TEST_AUDIENCE}"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "{TEST_SECRET}"
      claim_mapper: standard
  - name: jwt-agent
    kind: identity/jwt
    hooks:
      - identity.resolve
    mode: sequential
    on_error: fail
    config:
      header: X-Agent-Token
      role: client
      trusted_issuers:
        - issuer: "{TEST_ISSUER}"
          audiences: ["{TEST_AUDIENCE}"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "{TEST_SECRET}"
      claim_mapper: standard
global:
  # Under `dispatch: policy` a plugin runs only where a policy names it, so an
  # identity plugin no `authentication:` list reaches fails the load.
  authentication:
    - jwt-user
    - jwt-agent
"#
    );

    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Write a policy document that exercises ROUTE-SCOPED identity. A global
/// resolver (`id-global`, reads `Authorization`) is listed in
/// `global.authentication`; a second resolver (`id-route`, reads
/// `X-Route-Token`) is bound ONLY to the `scoped-tool` route via a
/// `replace_inherited` `authentication:` block. `open-tool` carries no
/// route-level `authentication:`, so it inherits the global resolver.
/// Both plugins validate the same HS256 material — only the HEADER each
/// reads and the route each is bound to differ, which is precisely what
/// route-scoping must select on.
fn write_route_scoped_identity_config() -> (TempDir, String) {
    write_two_resolver_config(
        r#"  # `apl` is required for a route to run identity/policy at all — without
  # a policy the body phase treats the route as passthrough.
  - tool: open-tool
    authorization:
      pre_invocation:
        - "require(authenticated)"
  - tool: scoped-tool
    authentication:
      replace_inherited: true
      steps:
        - id-route
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#,
    )
}

/// Write the `id-global` and `id-route` resolvers, with `global.authentication`
/// naming `id-global`, followed by the given `routes:` entries.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_two_resolver_config(routes: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");

    let yaml = format!(
        r#"engine_settings:
  # Route-scoped dispatch only engages when routing is enabled.
  dispatch: policy
plugins:
  - name: id-global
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
  - name: id-route
    kind: identity/jwt
    hooks:
      - identity.resolve
    mode: sequential
    on_error: fail
    config:
      header: X-Route-Token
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
    - id-global
routes:
{routes}"#
    );

    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Drive a `tools/call` for `tool`, carrying `token` in `header` as the
/// ONLY identity header on the request, and return the body-phase
/// action. The classifier metadata (`mcp.method` / `mcp.name`) is what
/// tells the filter which route this is — and therefore which identity
/// resolvers to scope to.
async fn dispatch_tool_with_header(
    filter: &PolicyFilter,
    tool: &str,
    header: &'static str,
    token: &str,
) -> FilterAction {
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        header,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", tool)
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}}}"#,
    );
    filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran")
}

/// A route whose `authentication:` block names `id-route` (with
/// `replace_inherited`) resolves identity with ONLY that resolver: a
/// request carrying just `X-Route-Token` — no `Authorization` — is
/// accepted. This is the wiring under test: the filter must stamp the
/// route coordinates onto the `Extensions` so the identity hook scopes
/// to the route's `authentication:` list instead of running every
/// registered resolver.
#[tokio::test(flavor = "multi_thread")]
async fn route_authentication_scopes_identity_to_its_resolver() {
    let (_dir, path) = write_route_scoped_identity_config();
    let filter = build_filter(path);
    let token = mint_jwt(&standard_claims("alice"));

    let action = dispatch_tool_with_header(&filter, "scoped-tool", "X-Route-Token", &token).await;
    assert!(
        !matches!(action, FilterAction::Reject(_)),
        "scoped-tool must scope to id-route (reads X-Route-Token); a reject means the global \
         id-global (reads Authorization, absent here) wrongly ran; got {action:?}",
    );
}

/// `replace_inherited` genuinely DROPS the inherited global resolver:
/// `scoped-tool` carrying only `Authorization` (which the global
/// `id-global` reads) and NO `X-Route-Token` is rejected — `id-global`
/// never runs, and the route's `id-route` finds no header. Pins that the
/// scoping EXCLUDES the inherited resolver rather than merely adding the
/// route's on top. (Before the fix, `id-global` ran for every route, so
/// this request would have been accepted.)
#[tokio::test(flavor = "multi_thread")]
async fn route_replace_inherited_excludes_global_resolver() {
    let (_dir, path) = write_route_scoped_identity_config();
    let filter = build_filter(path);
    let token = mint_jwt(&standard_claims("alice"));

    let action = dispatch_tool_with_header(&filter, "scoped-tool", "Authorization", &token).await;
    assert!(
        matches!(&action, FilterAction::Reject(rej) if rej.status == 401),
        "scoped-tool must NOT run the global resolver; Authorization-only must 401; got {action:?}",
    );
}

/// A route whose only declaration is `authentication:` still runs it: the
/// body is buffered and classified and the route's resolver decides, so a
/// caller carrying only the replaced global credential is refused.
#[tokio::test(flavor = "multi_thread")]
async fn route_with_only_authentication_runs_its_resolver() {
    let replace = "    authentication:\n      replace_inherited: true\n      steps:\n        - id-route\n";
    let tool_call: &[u8] =
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"admin-delete","arguments":{}}}"#;
    let inference: &[u8] = br#"{"model":"admin-model","messages":[]}"#;
    let cases = [
        (format!("  - tool: admin-delete\n{replace}"), "/mcp", tool_call),
        (
            format!("  - llm: admin-model\n{replace}"),
            "/v1/chat/completions",
            inference,
        ),
    ];
    let token = mint_jwt(&standard_claims("alice"));
    for (routes, path, body) in cases {
        let (_dir, config) = write_two_resolver_config(&routes);
        let filter = build_filter(config);
        let global = drive_buffered(&filter, path, "Authorization", &token, body).await;
        assert!(
            matches!(&global, FilterAction::Reject(rej) if rej.status == 401),
            "{path}: the route replaced the global resolver; got {global:?}",
        );
        let routed = drive_buffered(&filter, path, "X-Route-Token", &token, body).await;
        assert!(matches!(routed, FilterAction::Continue), "{path}: got {routed:?}");
    }
}

/// Run a request carrying `token` in `header` through the buffered order:
/// head, body, then headers. Returns the first action that is not a pass.
async fn drive_buffered(
    filter: &PolicyFilter,
    path: &str,
    header: &'static str,
    token: &str,
    body: &[u8],
) -> FilterAction {
    let mut req = make_request(Method::POST, path);
    req.headers.insert(
        header,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    if path == "/mcp" {
        ctx.filter_metadata
            .insert("mcp.method", "tools/call")
            .expect("entry must fit in the filter's metadata");
        ctx.filter_metadata
            .insert("mcp.name", "admin-delete")
            .expect("entry must fit in the filter's metadata");
    }
    let head = filter.on_request_head(&mut ctx).await.expect("head ran");
    if !matches!(head, FilterAction::Continue) {
        return head;
    }
    let mut chunk = Some(bytes::Bytes::copy_from_slice(body));
    let action = filter
        .on_request_body(&mut ctx, &mut chunk, true)
        .await
        .expect("body phase ran");
    if !matches!(action, FilterAction::BodyDone) {
        return action;
    }
    filter.on_request(&mut ctx).await.expect("header phase ran")
}

/// Control: a route with NO `authentication:` block inherits the global
/// resolver. `open-tool` with only `Authorization` is accepted (global
/// `id-global` runs); with only `X-Route-Token` it is rejected (the
/// route resolver is not in scope here). Together with the scoped-tool
/// cases, this shows the filter selects resolvers PER ROUTE — not one
/// global set for all traffic.
#[tokio::test(flavor = "multi_thread")]
async fn route_without_authentication_inherits_global_resolver() {
    let (_dir, path) = write_route_scoped_identity_config();
    let filter = build_filter(path);
    let token = mint_jwt(&standard_claims("alice"));

    let allowed = dispatch_tool_with_header(&filter, "open-tool", "Authorization", &token).await;
    assert!(
        !matches!(allowed, FilterAction::Reject(_)),
        "open-tool inherits id-global (reads Authorization); a reject means id-route \
         (reads X-Route-Token, absent here) wrongly ran; got {allowed:?}",
    );

    let rejected = dispatch_tool_with_header(&filter, "open-tool", "X-Route-Token", &token).await;
    assert!(
        matches!(&rejected, FilterAction::Reject(rej) if rej.status == 401),
        "open-tool does not use the route resolver; X-Route-Token-only must 401; got {rejected:?}",
    );
}

/// The header-phase gate has no route coordinates and therefore must not
/// publish its unscoped identity result. Once body classification selects
/// `open-tool`, the route-scoped resolution is authoritative and publishes the
/// global resolver's subject even when a different route token is also present.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "linear two-phase route identity regression")]
async fn route_scoped_identity_is_published_only_after_authoritative_resolution() {
    let (_dir, path) = write_route_scoped_identity_config();
    let filter = build_filter(path);
    let global_token = mint_jwt(&standard_claims("alice"));
    let route_token = mint_jwt(&standard_claims("bob"));

    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {global_token}")).expect("header value"),
    );
    req.headers.insert(
        "X-Route-Token",
        HeaderValue::from_str(&format!("Bearer {route_token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);

    let head = filter.on_request_head(&mut ctx).await.expect("head ran");
    assert!(
        matches!(&head, FilterAction::Continue),
        "the head should continue before route resolution; got {head:?}",
    );
    assert!(
        ctx.extensions.get::<AuthenticatedIdentity>().is_none(),
        "the head must not publish a route-dependent principal",
    );

    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "open-tool")
        .expect("entry must fit in the filter's metadata");
    let mut body = Some(bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"open-tool","arguments":{}}}"#,
    ));
    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("route policy ran");

    assert!(
        matches!(&action, FilterAction::BodyDone),
        "authoritative route policy should complete body processing; got {action:?}",
    );
    assert_eq!(
        ctx.extensions
            .get::<AuthenticatedIdentity>()
            .map(AuthenticatedIdentity::subject_id),
        Some("alice"),
        "open-tool inherits the global resolver; the route-only Bob token must not win",
    );
    let request = filter.on_request(&mut ctx).await.expect("request phase ran");
    assert!(
        matches!(&request, FilterAction::Continue),
        "the request phase finds the route's admission; got {request:?}",
    );
}

// ---------------------------------------------------------------------------
// context_meta.scope → identity_extensions + llm_route_selects
// ---------------------------------------------------------------------------

/// Policy config identical to `write_route_scoped_identity_config` except
/// the `scoped-tool` route carries `meta.scope: staging` so it matches ONLY
/// when the request scope equals `staging`. This verifies that the proxy
/// passes `context_meta.scope` through `identity_extensions` — without it
/// the PPE's route resolver never sees the scope and the scoped
/// authentication block is unreachable.
#[expect(clippy::too_many_lines, reason = "test fixture — YAML literal is the bulk")]
fn write_meta_scope_identity_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");

    let yaml = format!(
        r#"engine_settings:
  dispatch: policy
plugins:
  - name: id-global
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
  - name: id-route
    kind: identity/jwt
    hooks:
      - identity.resolve
    mode: sequential
    on_error: fail
    config:
      header: X-Route-Token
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
    - id-global
routes:
  - tool: scoped-tool
    meta:
      scope: staging
    authentication:
      replace_inherited: true
      steps:
        - id-route
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#
    );

    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Build a `PolicyFilter` with a custom `ContextMetaConfig`.
fn build_filter_with_meta(config_path: String, context_meta: ContextMetaConfig) -> PolicyFilter {
    PolicyFilter::new(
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
            dpop_replay_store: super::config::DpopReplayStore::Memory,
            session_id_header: None,
            context_meta,
            secrets: SecretRefreshConfig::default(),
        },
        None,
    )
    .expect("filter should construct")
}

/// When `context_meta.scope` matches a route's `meta.scope`, the route's
/// `authentication: replace_inherited` block must run — i.e. a request
/// carrying only `X-Route-Token` (read by the route-specific `id-route`
/// resolver) is accepted because `identity_extensions` now passes the
/// scope so the PPE sees the scoped route during authentication.
#[tokio::test(flavor = "multi_thread")]
async fn context_meta_scope_enables_scoped_authentication() {
    let (_dir, path) = write_meta_scope_identity_config();
    let filter = build_filter_with_meta(
        path,
        ContextMetaConfig {
            scope: Some("staging".to_owned()),
            ..Default::default()
        },
    );
    let token = mint_jwt(&standard_claims("alice"));

    let action = dispatch_tool_with_header(&filter, "scoped-tool", "X-Route-Token", &token).await;
    assert!(
        !matches!(action, FilterAction::Reject(_)),
        "scoped-tool with meta.scope: staging must resolve via id-route when \
         context_meta.scope = staging; got {action:?}",
    );
}

/// Without a matching `context_meta.scope` the scoped route is invisible
/// to the identity resolver and the request must be rejected (no matching
/// authentication block).
#[tokio::test(flavor = "multi_thread")]
async fn context_meta_scope_mismatch_rejects_scoped_route() {
    let (_dir, path) = write_meta_scope_identity_config();
    let filter = build_filter_with_meta(
        path,
        ContextMetaConfig {
            scope: Some("production".to_owned()),
            ..Default::default()
        },
    );
    let token = mint_jwt(&standard_claims("alice"));

    let action = dispatch_tool_with_header(&filter, "scoped-tool", "X-Route-Token", &token).await;
    assert!(
        matches!(&action, FilterAction::Reject(rej) if rej.status == 401),
        "scope mismatch (production vs staging) must leave the scoped route unreachable; got {action:?}",
    );
}

// ---------------------------------------------------------------------------
// context_headers flow through extensions_from_identity into APL evaluation
// ---------------------------------------------------------------------------

/// Policy config where the `tool: ctx-tool` route's APL rule references
/// `agent.agent_id`. If `context_headers` injects the value, the rule fires
/// and denies the request with `agent_id_seen`; if the plumbing is broken
/// the value never reaches the bag and the request is allowed.
#[expect(clippy::too_many_lines, reason = "test fixture — YAML literal is the bulk")]
fn write_context_headers_apl_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");

    let yaml = format!(
        r#"engine_settings:
  dispatch: policy
plugins:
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
routes:
  - tool: ctx-tool
    authorization:
      pre_invocation:
        - "agent.agent_id == 'planner': deny('agent_id reached the bag', 'agent_id_seen')"
"#
    );

    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Build a filter with custom `context_headers` and `context_meta`.
fn build_filter_with_context(
    config_path: String,
    context_headers: HashMap<ContextField, String>,
    context_meta: ContextMetaConfig,
) -> PolicyFilter {
    PolicyFilter::new(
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
            context_headers,
            dpop_replay_store: super::config::DpopReplayStore::Memory,
            session_id_header: None,
            context_meta,
            secrets: SecretRefreshConfig::default(),
        },
        None,
    )
    .expect("filter should construct")
}

/// Dispatch a tool call carrying `Authorization` plus optional extra headers.
async fn dispatch_tool_with_extra_headers(
    filter: &PolicyFilter,
    tool: &str,
    subject: &str,
    extra: &[(&'static str, &str)],
) -> FilterAction {
    let token = mint_jwt(&standard_claims(subject));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    for &(name, value) in extra {
        req.headers
            .insert(name, HeaderValue::from_str(value).expect("header value"));
    }
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", tool)
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}}}"#,
    );
    filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran")
}

/// `context_headers` maps `agent.agent_id` → `x-ext-agent-id`. When the
/// request carries that header the value flows through
/// `extensions_from_identity` into the APL bag so the rule fires.
#[tokio::test(flavor = "multi_thread")]
async fn context_headers_flow_into_apl_evaluation() {
    let (_dir, path) = write_context_headers_apl_config();
    let mut ch = HashMap::new();
    ch.insert(ContextField::AgentAgentId, "x-ext-agent-id".to_owned());

    let filter = build_filter_with_context(path, ch, ContextMetaConfig::default());

    let action = dispatch_tool_with_extra_headers(&filter, "ctx-tool", "alice", &[("x-ext-agent-id", "planner")]).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("the APL rule referencing agent.agent_id must fire; got {action:?}");
    };
    assert!(
        has_header(&rejection, "x-policy-violation", "agent_id_seen"),
        "`agent.agent_id` from context_headers must be readable in APL; got {:?}",
        rejection.headers,
    );
}

/// Without the mapped header, `agent.agent_id` is absent and the APL rule
/// does not fire — the request proceeds normally.
#[tokio::test(flavor = "multi_thread")]
async fn context_headers_absent_header_skips_apl_rule() {
    let (_dir, path) = write_context_headers_apl_config();
    let mut ch = HashMap::new();
    ch.insert(ContextField::AgentAgentId, "x-ext-agent-id".to_owned());

    let filter = build_filter_with_context(path, ch, ContextMetaConfig::default());

    let action = dispatch_tool_with_extra_headers(&filter, "ctx-tool", "alice", &[]).await;
    assert!(
        !matches!(action, FilterAction::Reject(_)),
        "without the header the rule must not fire; got {action:?}",
    );
}

/// A header set via `request_headers_to_set` (pending mutation from an
/// earlier filter) must be visible to `apply_context_headers` through
/// the `EffectiveHeaders` overlay, even though it is absent from the
/// original request.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "inline setup for pending-mutation scenario")]
async fn context_headers_pending_mutation_flows_into_apl() {
    let (_dir, path) = write_context_headers_apl_config();
    let mut ch = HashMap::new();
    ch.insert(ContextField::AgentAgentId, "x-ext-agent-id".to_owned());

    let filter = build_filter_with_context(path, ch, ContextMetaConfig::default());

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    // Header is NOT on the original request — it comes from a pending mutation.
    let mut ctx = make_filter_context(&req);
    ctx.request_headers_to_set.push((
        http::header::HeaderName::from_static("x-ext-agent-id"),
        HeaderValue::from_static("planner"),
    ));
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "ctx-tool")
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}}}"#,
    );
    let action = filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran");
    let FilterAction::Reject(rejection) = action else {
        panic!("a pending-mutation header must reach the APL bag via EffectiveHeaders; got {action:?}");
    };
    assert!(
        has_header(&rejection, "x-policy-violation", "agent_id_seen"),
        "`agent.agent_id` from a pending mutation must be readable in APL; got {:?}",
        rejection.headers,
    );
}

// ---------------------------------------------------------------------------
// entity-less response fallback — stamp_operator_context
// ---------------------------------------------------------------------------

/// Identity-only policy (authentication plus a response half, no request
/// authorization and no entity route). The response half is run with no
/// admitted identity in filter state, so `response_extensions` takes the
/// entity-less fallback. The post rules read `meta.tags`,
/// `meta.properties.region`, and `agent.agent_id`. Dropping
/// `stamp_operator_context` from that fallback makes the allow case deny
/// with `tags_missing`.
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
fn write_entity_less_response_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  authorization:
    post_invocation:
      - "!(meta.tags contains 'regulated'): deny('operator tags missing on the response half', 'tags_missing')"
      - "!(meta.properties.region == 'us-east-1'): deny('operator region missing on the response half', 'region_missing')"
      - "!(agent.agent_id == 'planner-v2'): deny('mapped header missing on the response half', 'agent_id_missing')"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

fn regulated_context() -> ContextMetaConfig {
    ContextMetaConfig {
        tags: vec!["regulated".to_owned()],
        properties: HashMap::from([("region".to_owned(), "us-east-1".to_owned())]),
        ..Default::default()
    }
}

fn agent_id_header() -> HashMap<ContextField, String> {
    HashMap::from([(ContextField::AgentAgentId, "x-ext-agent-id".to_owned())])
}

/// Admit through the identity gate, clear the identity `admitted_identity`
/// reads, then run the response half on the entity-less fallback.
async fn respond_without_stashed_identity(filter: &PolicyFilter) -> FilterAction {
    let mut req = request_for_alice();
    req.headers
        .insert("x-ext-agent-id", HeaderValue::from_static("planner-v2"));
    let mut ctx = make_filter_context(&req);
    let admitted = filter.on_request(&mut ctx).await.expect("request phase ran");
    assert!(
        matches!(admitted, FilterAction::Continue),
        "the identity gate must admit alice; got {admitted:?}",
    );
    super::request_state::state_mut(&mut ctx).identity = None;
    assert!(
        super::request_state::state(&ctx).is_none_or(|state| state.identity.is_none()),
        "the response half must see no admitted identity",
    );
    let mut response = crate::test_utils::make_response();
    ctx.response_header = Some(&mut response);
    filter.on_response(&mut ctx).await.expect("response phase ran")
}

#[tokio::test(flavor = "multi_thread")]
async fn entity_less_response_keeps_operator_context() {
    let (_dir, path) = write_entity_less_response_config();
    let filter = build_filter_with_context(path, agent_id_header(), regulated_context());
    assert_eq!(
        filter.derived_shape(),
        (false, false),
        "a post-only global policy is identity-only; the response half must use the entity-less fallback",
    );

    let action = respond_without_stashed_identity(&filter).await;
    assert!(
        matches!(action, FilterAction::Continue),
        "stamped tags, region, and agent.agent_id must satisfy the response rules; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn entity_less_response_denies_without_regulated_tag() {
    let (_dir, path) = write_entity_less_response_config();
    let filter = build_filter_with_context(
        path,
        agent_id_header(),
        ContextMetaConfig {
            properties: HashMap::from([("region".to_owned(), "us-east-1".to_owned())]),
            ..Default::default()
        },
    );

    let action = respond_without_stashed_identity(&filter).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("without the regulated tag the response rule must deny; got {action:?}");
    };
    assert!(
        has_header(&rejection, "x-policy-violation", "tags_missing"),
        "the deny must report tags_missing; got {:?}",
        rejection.headers,
    );
}

/// Write a policy document selecting the Valkey-backed session store via a
/// flat `global.session_store` block. The `valkey` factory connects
/// lazily (the pool dials on first request), so this config loads
/// without a running Valkey — it pins that the factory is registered
/// and the flat `session_store` block parses and resolves.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_valkey_session_store_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");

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
  # Under `dispatch: policy` a plugin runs only where a policy names it, so an
  # identity plugin no `authentication:` list reaches fails the load. This is
  # the list that reaches it.
  authentication:
    - jwt-user
  session_store:
    kind: valkey
    endpoint: localhost:6379
routes:
  - tool: read-secret
    authorization:
      pre_invocation:
        - "taint(secret, session)"
"#
    );

    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Build a `PolicyFilter` from a YAML config path. Defaults
/// `require_protocol_metadata` to true so the test surface matches the
/// production default; individual tests that want to test the
/// fail-open knob construct their own config.
fn build_filter(config_path: String) -> PolicyFilter {
    PolicyFilter::new(filter_config(config_path), None).expect("filter should construct")
}

fn filter_config(config_path: String) -> PolicyFilterConfig {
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
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    }
}

/// Body filter that records the authenticated subject visible at its position
/// in the pipeline. Its `StreamBuffer` mode forces body-first pre-read.
struct IdentityBodyObserver {
    observed_subjects: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl crate::HttpFilter for IdentityBodyObserver {
    fn name(&self) -> &'static str {
        "identity_body_observer"
    }

    async fn on_request(&self, _ctx: &mut crate::HttpFilterContext<'_>) -> Result<FilterAction, crate::FilterError> {
        Ok(FilterAction::Continue)
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(crate::BodyRequirement::Optional)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer { max_bytes: Some(1_024) }
    }

    async fn on_request_body(
        &self,
        ctx: &mut crate::HttpFilterContext<'_>,
        _body: &mut Option<bytes::Bytes>,
        _end_of_stream: bool,
    ) -> Result<FilterAction, crate::FilterError> {
        let subject = ctx
            .extensions
            .get::<AuthenticatedIdentity>()
            .map_or("<missing>", AuthenticatedIdentity::subject_id)
            .to_owned();
        self.observed_subjects.lock().expect("observer lock").push(subject);
        Ok(FilterAction::BodyDone)
    }
}

/// Build a real two-filter pipeline so lifecycle state is keyed by the policy
/// filter's runtime ID exactly as it is in production.
fn build_policy_observer_pipeline(config_path: &str, observed_subjects: &Arc<Mutex<Vec<String>>>) -> FilterPipeline {
    let mut registry = FilterRegistry::with_builtins();
    let observer_state = Arc::clone(observed_subjects);
    registry
        .register(
            "identity_body_observer",
            FilterFactory::Http(Arc::new(move |_| {
                let filter: Box<dyn crate::HttpFilter> = Box::new(IdentityBodyObserver {
                    observed_subjects: Arc::clone(&observer_state),
                });
                Ok(filter)
            })),
        )
        .expect("register observer");

    let mut entries: Vec<FilterEntry> = serde_yaml::from_str(&format!(
        "- filter: policy\n  config_path: {config_path}\n- filter: identity_body_observer\n"
    ))
    .expect("pipeline config");
    FilterPipeline::build(&mut entries, &registry).expect("build pipeline")
}

/// Exercise the protocol's body-first ordering: a partial body chunk reaches
/// the policy and then the downstream observer before the header phase. The
/// observer must see identity, and the later header phase must use the
/// completion marker rather than requiring the credential again.
#[expect(
    clippy::too_many_lines,
    reason = "linear body-first and header-second lifecycle regression"
)]
async fn assert_pre_read_admission(config_path: &str, method: Method) {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let pipeline = build_policy_observer_pipeline(config_path, &observed);
    assert!(
        matches!(
            pipeline.body_capabilities().request_body_mode,
            BodyMode::StreamBuffer { .. }
        ),
        "observer must force body-first StreamBuffer mode",
    );

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(method, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut body_ctx = make_filter_context(&req);
    let mut partial_body = Some(bytes::Bytes::from_static(b"{"));
    let body_action = pipeline
        .execute_http_request_body(&mut body_ctx, &mut partial_body, false)
        .await
        .expect("pre-read body pipeline ran");
    assert!(
        matches!(&body_action, FilterAction::Continue),
        "partial pre-read body processing should continue; got {body_action:?}",
    );
    assert_eq!(
        *observed.lock().expect("observer lock"),
        ["alice"],
        "downstream body consumer must see authenticated identity on its first invocation",
    );

    let extensions = std::mem::take(&mut body_ctx.extensions);
    let filter_state = std::mem::take(&mut body_ctx.filter_state);
    drop(body_ctx);
    req.headers.remove("Authorization");

    let mut header_ctx = make_filter_context(&req);
    header_ctx.extensions = extensions;
    header_ctx.filter_state = filter_state;
    let header_action = pipeline
        .execute_http_request(&mut header_ctx)
        .await
        .expect("header pipeline ran");
    assert!(
        matches!(header_action, FilterAction::Continue),
        "body-phase completion marker must prevent credential revalidation",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_read_authenticates_before_identity_only_body_consumer() {
    let (_dir, path) = write_single_plugin_config();
    Box::pin(assert_pre_read_admission(&path, Method::POST)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pre_read_authorizes_before_pure_l7_body_consumer() {
    let (_dir, path) = write_l7_global_config();
    Box::pin(assert_pre_read_admission(&path, Method::GET)).await;
}

/// Each policy instance owns its early gate result. The observer between two
/// metadata-optional entity policies must see the first policy's Alice subject,
/// not the second policy's Bob subject that was gated later in header order.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "two-policy lifecycle isolation regression")]
async fn gated_identity_is_isolated_between_policy_instances() {
    let (_first_dir, first_path) = write_tool_route_config_for_header("Authorization");
    let (_second_dir, second_path) = write_tool_route_config_for_header("X-Second-Token");
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observer_state = Arc::clone(&observed);
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register(
            "identity_body_observer",
            FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(IdentityBodyObserver {
                    observed_subjects: Arc::clone(&observer_state),
                }))
            })),
        )
        .expect("register observer");
    let mut entries: Vec<FilterEntry> = serde_yaml::from_str(&format!(
        "- filter: policy\n  config_path: {first_path}\n  require_protocol_metadata: false\n\
         - filter: identity_body_observer\n\
         - filter: policy\n  config_path: {second_path}\n  require_protocol_metadata: false\n"
    ))
    .expect("pipeline config");
    let pipeline = FilterPipeline::build(&mut entries, &registry).expect("build pipeline");

    let alice_token = mint_jwt(&standard_claims("alice"));
    let bob_token = mint_jwt(&standard_claims("bob"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {alice_token}")).expect("header value"),
    );
    req.headers.insert(
        "X-Second-Token",
        HeaderValue::from_str(&format!("Bearer {bob_token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);

    let header_action = pipeline
        .execute_http_request(&mut ctx)
        .await
        .expect("header pipeline ran");
    assert!(
        matches!(&header_action, FilterAction::Continue),
        "both policy header gates should continue; got {header_action:?}",
    );
    assert!(
        ctx.extensions.get::<AuthenticatedIdentity>().is_none(),
        "route-dependent header gates must not publish an unscoped identity",
    );

    let body_action = pipeline
        .execute_http_request_body(&mut ctx, &mut Some(bytes::Bytes::new()), true)
        .await
        .expect("body pipeline ran");
    assert!(
        matches!(&body_action, FilterAction::Continue),
        "body pipeline should continue after both policy evaluations; got {body_action:?}",
    );
    assert_eq!(*observed.lock().expect("observer lock"), ["alice"]);
    assert_eq!(
        ctx.extensions
            .get::<AuthenticatedIdentity>()
            .map(AuthenticatedIdentity::subject_id),
        Some("bob"),
    );
}

// -----------------------------------------------------------------------------
// Config parsing
// -----------------------------------------------------------------------------

#[test]
fn config_parses_minimal_yaml() {
    let yaml = "config_path: /etc/praxis/policy.yaml";
    let cfg: PolicyFilterConfig = serde_yaml::from_str(yaml).expect("parse");
    assert_eq!(cfg.config_path, "/etc/praxis/policy.yaml", "config_path round-trips",);
    assert_eq!(cfg.max_buffer_bytes, 10_485_760, "max_buffer_bytes defaults to 10 MiB",);
}

#[test]
fn rejects_zero_max_buffer_bytes() {
    let cfg = PolicyFilterConfig {
        environment: None,
        config_path: "/nonexistent/policy.yaml".to_owned(),
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadWrite,
        require_protocol_metadata: true,
        init_timeout_secs: 30,
        max_buffer_bytes: 0,
        llm: super::config::LlmOptions::default(),
        context_headers: HashMap::default(),
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    };
    let err = match PolicyFilter::new(cfg, None) {
        Ok(_) => panic!("zero max_buffer_bytes must be rejected"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("max_buffer_bytes must be > 0"), "got: {err}");
}

#[test]
fn rejects_oversized_max_buffer_bytes() {
    let cfg = PolicyFilterConfig {
        environment: None,
        config_path: "/nonexistent/policy.yaml".to_owned(),
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadWrite,
        require_protocol_metadata: true,
        init_timeout_secs: 30,
        max_buffer_bytes: praxis_core::config::MAX_BUFFER_BYTES + 1,
        llm: super::config::LlmOptions::default(),
        context_headers: HashMap::default(),
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    };
    let err = match PolicyFilter::new(cfg, None) {
        Ok(_) => panic!("oversized max_buffer_bytes must be rejected"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("exceeds the maximum"), "got: {err}");
}

#[test]
fn referenced_files_declares_the_policy_document() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path.clone());
    assert_eq!(
        filter.referenced_files(),
        vec![std::path::PathBuf::from(&path)],
        "the policy document must be declared so edits to it trigger a reload"
    );
}

#[test]
fn config_max_buffer_bytes_override() {
    let yaml = "config_path: /etc/praxis/policy.yaml\nmax_buffer_bytes: 1048576";
    let cfg: PolicyFilterConfig = serde_yaml::from_str(yaml).expect("parse");
    assert_eq!(cfg.max_buffer_bytes, 1_048_576, "explicit max_buffer_bytes wins");
}

#[test]
fn config_requires_config_path() {
    let yaml = "{}";
    let res: Result<PolicyFilterConfig, _> = serde_yaml::from_str(yaml);
    assert!(res.is_err(), "config_path is mandatory");
}

// -----------------------------------------------------------------------------
// Identity-resolution scenarios
// -----------------------------------------------------------------------------

/// A YAML config carrying a single identity plugin should construct
/// without error. Pins the schema we ship — any drift in the
/// identity/jwt plugin's config shape will surface here.
#[tokio::test(flavor = "multi_thread")]
async fn filter_constructs_from_valid_yaml() {
    let (_dir, path) = write_single_plugin_config();
    let _filter = build_filter(path);
}

/// Write a policy whose issuer uses a loopback `jwks_url`.
fn write_jwks_url_config(capabilities: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
    mode: sequential
    on_error: fail
{capabilities}    config:
      header: Authorization
      trusted_issuers:
        - issuer: "{TEST_ISSUER}"
          audiences: ["{TEST_AUDIENCE}"]
          algorithms: ["RS256"]
          decoding_key:
            kind: jwks_url
            url: "http://127.0.0.1:1/jwks.json"
            insecure_http: true
          leeway_seconds: 60
      claim_mapper: standard

global:
  authentication:
    - jwt-user
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// A validation candidate checks policy configuration without initializing JWKS clients.
#[test]
fn policy_validation_skips_jwks_initialization() {
    praxis_tls::provider::install();
    let (_dir, path) = write_jwks_url_config("    capabilities:\n      - perform_http\n");
    let registry = FilterRegistry::with_builtins().with_validation_only(true);

    let filter = registry
        .build_policy(&policy_filter_config(&path))
        .expect("static policy validation");
    assert!(!filter.engine_is_initialized());
}

/// Authentication overrides must meet the same JWKS transport requirements as base plugins.
#[test]
fn jwks_override_is_checked_before_serving() {
    praxis_tls::provider::install();
    let (_dir, path) = write_single_plugin_config();
    let base = std::fs::read_to_string(&path).expect("policy fixture");
    for (grant, insecure, expected) in [
        ("", "true", Some("perform_http")),
        ("    capabilities: [perform_http]\n", "false", Some("insecure_http")),
        ("    capabilities: [perform_http]\n", "true", None),
    ] {
        let yaml = base.replace("    config:", &format!("{grant}    config:")).replace(
            "    - jwt-user",
            &format!("    - name: jwt-user\n      config:\n        trusted_issuers:\n          - issuer: https://issuer.example\n            audiences: [gateway]\n            algorithms: [RS256]\n            decoding_key:\n              kind: jwks_url\n              url: http://127.0.0.1:1/jwks.json\n              insecure_http: {insecure}"),
        );
        std::fs::write(&path, yaml).expect("write override");
        for validation_only in [true, false] {
            let result = FilterRegistry::with_builtins()
                .with_validation_only(validation_only)
                .build_policy(&policy_filter_config(&path));
            match expected {
                Some(message) => assert!(
                    result.is_err_and(|error| error.to_string().contains(message)),
                    "expected {message}"
                ),
                None => assert!(result.is_ok(), "explicitly opted-in override should build"),
            }
        }
    }
}

/// Plaintext JWKS needs explicit opt-in even when the HTTP capability is granted.
#[test]
fn validation_refuses_plaintext_jwks_without_opt_in() {
    praxis_tls::provider::install();
    let (_dir, path) = write_jwks_url_config("    capabilities: [perform_http]\n");
    let yaml = std::fs::read_to_string(&path).expect("JWKS fixture");
    std::fs::write(&path, yaml.replace("insecure_http: true", "insecure_http: false")).expect("disable plaintext");
    let registry = FilterRegistry::with_builtins().with_validation_only(true);
    let err = registry
        .build_policy(&policy_filter_config(&path))
        .err()
        .expect("plaintext must be rejected");
    assert!(
        err.to_string().contains("insecure_http"),
        "expected the 'insecure_http' diagnostic"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jwks_issuer_constructs_with_the_installed_transport() {
    let (_dir, path) = write_jwks_url_config("    capabilities:\n      - perform_http\n");
    if let Err(e) = try_build_filter_allowing_private(path, true) {
        panic!("a refused connection is recoverable and must still boot; got {e}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_jwks_issuer_without_perform_http_fails_to_construct() {
    let (_dir, path) = write_jwks_url_config("");
    let registry = FilterRegistry::with_builtins().with_validation_only(true);
    let offline = registry
        .build_policy(&policy_filter_config(&path))
        .err()
        .expect("offline validation must reject a missing HTTP grant");
    assert!(
        offline.to_string().contains("perform_http"),
        "expected the 'perform_http' diagnostic"
    );
    let err = try_build_filter_allowing_private(path, true)
        .err()
        .expect("a withheld capability must refuse to start");
    let msg = err.to_string();
    assert!(
        msg.contains("perform_http"),
        "the error must name the capability to add; got {msg}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_loopback_idp_policy_constructs_when_private_access_is_disabled() {
    let (_dir, path) = write_jwks_url_config("    capabilities:\n      - perform_http\n");
    if let Err(e) = try_build_filter_allowing_private(path, false) {
        panic!("a refused destination is recoverable and must still boot; got {e}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_inline_key_config_needs_no_egress_capability() {
    let (_dir, path) = write_single_plugin_config();
    let _filter = build_filter(path);
}

/// Write a policy covering the supported request assertion shapes.
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
fn write_assertions_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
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
  assertions:
    request:
      headers:
        - name: x-auth-user-id
          from: subject.id
        - name: x-auth-roles
          from: subject.roles
          encode: csv
        - name: x-auth-context
          members:
            tenant: claim.tenant
      strip:
        - x-drop-me

routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "linear assertion contract coverage")]
async fn request_assertions_reach_the_upstream_request() {
    let (_dir, path) = write_assertions_config();
    let filter = build_filter(path);

    let mut claims = standard_claims("alice");
    claims["roles"] = json!(["admin", "writer"]);
    claims["tenant"] = json!("acme");
    let token = mint_jwt(&claims);

    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    req.headers.insert("x-auth-user-id", HeaderValue::from_static("root"));
    req.headers.insert("x-drop-me", HeaderValue::from_static("secret"));
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");

    let mut body = Some(bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    ));
    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("body phase ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "the route allows, and the body phase signals that with BodyDone; got {action:?}"
    );

    let set: HashMap<String, String> = ctx
        .request_headers_to_set
        .iter()
        .map(|(n, v)| (n.as_str().to_owned(), v.to_str().unwrap_or_default().to_owned()))
        .collect();

    assert_eq!(
        set.get("x-auth-user-id").map(String::as_str),
        Some("alice"),
        "the client sent `root` under this name and must not have it forwarded: \
         an entry removes its target before injecting"
    );
    assert_eq!(
        set.get("x-auth-roles").map(String::as_str),
        Some("admin,writer"),
        "a collection renders under its declared encoding, sorted"
    );
    assert_eq!(
        set.get("x-auth-context").map(String::as_str),
        Some(r#"{"tenant":"acme"}"#),
        "a members entry renders one JSON object with the operator's keys"
    );

    let removed: Vec<&str> = ctx
        .request_headers_to_remove
        .iter()
        .map(http::header::HeaderName::as_str)
        .collect();
    assert!(
        removed.contains(&"x-drop-me"),
        "a `strip:` entry removes a name no header entry targets; got {removed:?}"
    );
    assert!(
        !removed.contains(&"authorization"),
        "nothing here strips the credential, and praxis must not invent removals: \
         got {removed:?}"
    );
}

/// The queued upstream sets and removals of an admitted request.
fn queued_header_mutations(ctx: &crate::HttpFilterContext<'_>) -> (HashMap<String, String>, Vec<String>) {
    let set = ctx
        .request_headers_to_set
        .iter()
        .map(|(n, v)| (n.as_str().to_owned(), v.to_str().unwrap_or_default().to_owned()))
        .collect();
    let removed = ctx
        .request_headers_to_remove
        .iter()
        .map(|n| n.as_str().to_owned())
        .collect();
    (set, removed)
}

/// A `POST` carrying a valid bearer, a forged asserted header and a stripped one.
fn request_with_forged_headers(path: &str, token: &str) -> crate::Request {
    let mut req = make_request(Method::POST, path);
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    req.headers.insert("x-auth-user-id", HeaderValue::from_static("root"));
    req.headers.insert("x-drop-me", HeaderValue::from_static("secret"));
    req
}

/// Assert identity-only admission kept no client value under an asserted or
/// stripped name, and left the unstripped credential alone.
fn assert_identity_only_admission_governs_headers(ctx: &crate::HttpFilterContext<'_>) {
    let (set, removed) = queued_header_mutations(ctx);
    assert!(
        removed.iter().any(|name| name == "x-auth-user-id"),
        "the client's `root` under an asserted name must not reach the upstream; \
         set={set:?} removed={removed:?}"
    );
    assert!(
        set.get("x-auth-user-id").is_none_or(|value| value != "root"),
        "the forged value must not be re-queued; set={set:?}"
    );
    assert!(
        removed.iter().any(|name| name == "x-drop-me"),
        "a `strip:` entry applies to every admitted request; removed={removed:?}"
    );
    assert!(
        !removed.iter().any(|name| name == "authorization"),
        "nothing here strips the credential; removed={removed:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_method_naming_no_entity_drops_asserted_and_stripped_headers() {
    let (_dir, path) = write_assertions_config();
    let filter = build_filter(path);
    let token = mint_jwt(&standard_claims("alice"));

    for method in ["tools/list", "initialize", "notifications/initialized"] {
        let req = request_with_forged_headers("/mcp", &token);
        let mut ctx = make_filter_context(&req);
        ctx.filter_metadata
            .insert("mcp.method", method)
            .expect("entry must fit in the filter's metadata");

        let head = filter.on_request_head(&mut ctx).await.expect("head phase ran");
        assert!(matches!(head, FilterAction::Continue), "{method}: head; got {head:?}");
        let header = filter.on_request(&mut ctx).await.expect("header phase ran");
        assert!(
            matches!(header, FilterAction::Continue),
            "{method}: header; got {header:?}"
        );
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#);
        let action = filter
            .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from(body)), true)
            .await
            .expect("body phase ran");
        assert!(
            matches!(action, FilterAction::BodyDone),
            "{method} is admitted on identity; got {action:?}"
        );
        assert_identity_only_admission_governs_headers(&ctx);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unclassified_request_drops_asserted_and_stripped_headers() {
    let (_dir, path) = write_assertions_config();
    let filter = PolicyFilter::new(
        PolicyFilterConfig {
            require_protocol_metadata: false,
            ..filter_config(path)
        },
        None,
    )
    .expect("filter should construct");
    let token = mint_jwt(&standard_claims("alice"));
    let req = request_with_forged_headers("/", &token);
    let mut ctx = make_filter_context(&req);

    let action = filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from_static(b"{}")), true)
        .await
        .expect("body phase ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "an unclassified request is admitted on identity; got {action:?}"
    );
    assert_identity_only_admission_governs_headers(&ctx);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_without_assertions_touches_no_upstream_header() {
    let (_dir, path) = write_tool_route_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");

    let mut body = Some(bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    ));
    drop(
        filter
            .on_request_body(&mut ctx, &mut body, true)
            .await
            .expect("body phase ran"),
    );

    assert!(
        ctx.request_headers_to_remove.is_empty(),
        "no contract means no removals; got {:?}",
        ctx.request_headers_to_remove
    );
}

/// A config selecting the Valkey session store (`global.session_store`,
/// flat form) loads without a running Valkey: the `valkey` factory is
/// registered and its pool dials lazily on first request. Proves the
/// factory wiring and that the flat `session_store` block resolves.
#[tokio::test(flavor = "multi_thread")]
async fn valkey_session_store_config_builds() {
    let (_dir, path) = write_valkey_session_store_config();
    let _filter = build_filter(path);
}

/// A request with no `Authorization` header has no token for the JWT
/// plugin to validate; the identity hook chain denies and the filter
/// emits HTTP 401.
#[tokio::test(flavor = "multi_thread")]
async fn request_without_auth_header_rejects_401() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("filter ran");

    match action {
        FilterAction::Reject(rej) => assert_eq!(rej.status, 401),
        other => panic!("expected Reject(401); got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_gate_skips_when_body_phase_already_resolved() {
    use ppe::praxis_policy_core::identity::{IdentityPayload, TokenSource};

    let (_dir, path) = write_cel_policy_config();
    let filter = build_filter(path);

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);

    super::request_state::state_mut(&mut ctx).identity = Some(IdentityPayload::new(String::new(), TokenSource::Bearer));

    let action = filter.on_request(&mut ctx).await.expect("on_request ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "gate must be skipped when this instance already admitted an identity; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_gate_rejects_when_identity_not_yet_resolved() {
    let (_dir, path) = write_cel_policy_config();
    let filter = build_filter(path);

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.expect("on_request ran");
    assert!(
        matches!(action, FilterAction::Reject(_)),
        "no resolved identity → gate must reject; got {action:?}",
    );
}

/// A valid HS256 JWT in the configured header passes the identity
/// chain and the filter emits Continue.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "linear identity projection contract assertions")]
async fn valid_hs256_jwt_continues() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);

    let mut claims = standard_claims("alice");
    claims["roles"] = json!(["admin", "writer", "admin"]);
    claims["teams"] = json!(["platform"]);
    claims["tenant"] = json!("acme");
    claims["profile"] = json!({"tier": "gold"});
    claims["authorization"] = json!("custom-value");
    claims["projects"] = json!(["alpha", "beta"]);
    claims["seat_count"] = json!(7);
    claims["ratio"] = json!(1.5);
    claims["is_admin"] = json!(true);
    claims["absent"] = json!(null);
    let token = mint_jwt(&claims);
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.expect("filter ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "expected Continue; got {action:?}"
    );

    let identity = ctx
        .extensions
        .get::<AuthenticatedIdentity>()
        .expect("validated subject should be published");
    assert_eq!(identity.subject_id(), "alice");
    assert_eq!(
        identity.roles().iter().map(String::as_str).collect::<Vec<_>>(),
        ["admin", "writer"],
    );
    assert_eq!(
        identity.teams().iter().map(String::as_str).collect::<Vec<_>>(),
        ["platform"]
    );
    assert_eq!(identity.custom_claims().get("tenant").map(String::as_str), Some("acme"));
    assert_eq!(
        identity.custom_claims().get("authorization").map(String::as_str),
        Some("custom-value"),
    );
    assert_eq!(
        identity.custom_claims().get("profile").map(String::as_str),
        Some(r#"{"tier":"gold"}"#),
    );
    for (claim, want) in [
        ("projects", r#"["alpha","beta"]"#),
        ("seat_count", "7"),
        ("ratio", "1.5"),
        ("is_admin", "true"),
        ("absent", "null"),
    ] {
        assert_eq!(
            identity.custom_claims().get(claim).map(String::as_str),
            Some(want),
            "claim `{claim}` must render as its compact JSON form",
        );
    }
    for excluded in ["iss", "aud", "sub", "exp", "iat", "roles", "teams"] {
        assert!(
            !identity.custom_claims().contains_key(excluded),
            "registered and promoted claims must not be exposed as custom claims: {excluded}",
        );
    }
}

/// The pure-L7 authorization path resolves identity independently of the
/// identity-only gate and publishes the same stable extension.
#[tokio::test(flavor = "multi_thread")]
async fn pure_l7_allow_publishes_authenticated_identity() {
    let (_dir, path) = write_l7_global_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::GET, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.expect("filter ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "expected Continue; got {action:?}"
    );
    assert_eq!(
        ctx.extensions
            .get::<AuthenticatedIdentity>()
            .map(AuthenticatedIdentity::subject_id),
        Some("alice"),
    );
}

/// Run one pure-L7 request through the `identity/api-key` policy, with
/// `authorization` as the `Authorization` header when present. Returns the
/// reject status (`None` on Continue) and the published subject, so no
/// key-derived value reaches an assertion message.
async fn dispatch_api_key(authorization: Option<&str>) -> (Option<u16>, Option<String>) {
    let (_dir, path) = write_api_key_config();
    let filter = build_filter(path);
    let mut req = make_request(Method::GET, "/");
    if let Some(value) = authorization {
        req.headers
            .insert("Authorization", HeaderValue::from_str(value).expect("header value"));
    }
    let mut ctx = make_filter_context(&req);
    let status = match filter.on_request(&mut ctx).await.expect("filter ran") {
        FilterAction::Continue => None,
        FilterAction::Reject(rej) => Some(rej.status),
        _ => panic!("api-key dispatch must Continue or Reject"),
    };
    let subject = ctx
        .extensions
        .get::<AuthenticatedIdentity>()
        .map(|id| id.subject_id().to_owned());
    (status, subject)
}

#[tokio::test(flavor = "multi_thread")]
async fn api_key_known_key_resolves_identity() {
    let (status, subject) = dispatch_api_key(Some(&format!("Bearer {TEST_API_KEY}"))).await;
    assert_eq!(status, None, "a known key must Continue");
    assert_eq!(subject.as_deref(), Some("alice"));
}

#[tokio::test(flavor = "multi_thread")]
async fn api_key_unknown_key_is_rejected() {
    let (status, subject) = dispatch_api_key(Some("Bearer sk-test-mallory")).await;
    assert_eq!(status, Some(401), "an unknown key must be rejected 401");
    assert_eq!(subject, None, "no identity is published on a rejection");
}

#[tokio::test(flavor = "multi_thread")]
async fn api_key_missing_key_is_rejected() {
    let (status, subject) = dispatch_api_key(None).await;
    assert_eq!(status, Some(401), "a request with no key must be rejected 401");
    assert_eq!(subject, None, "no identity is published on a rejection");
}

/// Write a pure-L7 JWT policy whose one authorization rule is `rule`.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture, the YAML literal is the bulk; splitting it would obscure the shape under test"
)]
fn write_l7_rule_config(rule: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  authorization:
    pre_invocation:
      - {rule}
  pdp:
    - kind: cel
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Dispatch one GET as `alice` holding `roles` through a policy whose one rule is `rule`.
async fn dispatch_with_roles(rule: &str, roles: &[&str]) -> FilterAction {
    let (_dir, path) = write_l7_rule_config(rule);
    let filter = build_filter(path);
    let mut claims = standard_claims("alice");
    claims["roles"] = json!(roles);
    let token = mint_jwt(&claims);
    let mut req = make_request(Method::GET, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    filter.on_request(&mut ctx).await.expect("filter ran")
}

/// A dotted role gets no `role.<name>` alias, so the DSL form denies and
/// membership must be tested against `subject.roles`.
#[tokio::test(flavor = "multi_thread")]
async fn dotted_role_matches_only_by_membership() {
    let action = dispatch_with_roles(r#""require(role.admin.readonly)""#, &["admin.readonly"]).await;
    assert!(
        matches!(&action, FilterAction::Reject(_)),
        "a dotted role must not satisfy require(role.<name>); got {action:?}"
    );

    let action = dispatch_with_roles(
        r#"cel: { expr: "'admin.readonly' in subject.roles" }"#,
        &["admin.readonly"],
    )
    .await;
    assert!(
        matches!(action, FilterAction::Continue),
        "a dotted role must match by membership; got {action:?}"
    );
}

/// `role.admin` must not match a subject holding only `admin.readonly`.
#[tokio::test(flavor = "multi_thread")]
async fn dotted_role_does_not_satisfy_its_prefix() {
    let action = dispatch_with_roles(r#""require(role.admin)""#, &["admin.readonly"]).await;
    assert!(
        matches!(&action, FilterAction::Reject(_)),
        "admin.readonly must not grant role.admin; got {action:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn apl_settled_operand_decides_past_an_unorderable_one() {
    for rule in [
        r#""subject.id > 10 & role.guest: deny('blocked', 'blocked')""#,
        r#""role.guest & subject.id > 10: deny('blocked', 'blocked')""#,
        r#""require(subject.id <= 10 | role.admin)""#,
        r#""require(role.admin | subject.id <= 10)""#,
    ] {
        let action = dispatch_with_roles(rule, &["admin"]).await;
        assert!(
            matches!(action, FilterAction::Continue),
            "a settled operand must decide {rule}; got {action:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn apl_unsettled_unorderable_operand_fails_closed() {
    for rule in [
        r#""subject.id > 10: deny('blocked', 'blocked')""#,
        r#""subject.id <= 10: deny('blocked', 'blocked')""#,
        r#""require(subject.id <= 10 | role.guest)""#,
        r#""subject.id > 10 & role.admin: deny('blocked', 'blocked')""#,
    ] {
        let action = dispatch_with_roles(rule, &["admin"]).await;
        assert!(
            matches!(&action, FilterAction::Reject(_)),
            "an unsettled unorderable predicate must deny {rule}; got {action:?}"
        );
    }
}

/// Write a pure-L7 JWT policy decided by `data.authz.allow` over `modules`,
/// each an inline Rego module.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture, the YAML literal is the bulk; splitting it would obscure the shape under test"
)]
fn write_opa_config(modules: &[&str]) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let modules = modules
        .iter()
        .map(|m| {
            format!(
                "        - |\n{}",
                m.lines().map(|l| format!("          {l}\n")).collect::<String>()
            )
        })
        .collect::<String>();
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  authorization:
    pre_invocation:
      - opa: {{ query: "data.authz.allow" }}
  pdp:
    - kind: opa
      modules:
{modules}"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Dispatch one GET as `subject` through an OPA policy over `modules`.
async fn dispatch_opa_as(modules: &[&str], subject: &str) -> FilterAction {
    let (_dir, path) = write_opa_config(modules);
    let filter = build_filter(path);
    let token = mint_jwt(&standard_claims(subject));
    let mut req = make_request(Method::GET, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    filter.on_request(&mut ctx).await.expect("filter ran")
}

/// A partial set built from several rule bodies unions every body.
#[tokio::test(flavor = "multi_thread")]
async fn opa_multi_body_partial_rule_unions_bodies() {
    let module = r#"package authz
default allow := false
permitted contains "alice" if input.subject.id == "alice"
permitted contains "bob" if input.subject.id == "bob"
allow if input.subject.id in permitted"#;
    for (subject, allowed) in [("alice", true), ("bob", true), ("carol", false)] {
        let action = dispatch_opa_as(&[module], subject).await;
        assert_eq!(
            matches!(action, FilterAction::Continue),
            allowed,
            "{subject}: got {action:?}"
        );
    }
}

/// A function called through an aliased import resolves to the imported package.
#[tokio::test(flavor = "multi_thread")]
async fn opa_aliased_import_function_resolves() {
    let lib = r#"package lib
is_admin(id) if id == "alice""#;
    let authz = "package authz
import data.lib as l
default allow := false
allow if l.is_admin(input.subject.id)";
    for (subject, allowed) in [("alice", true), ("bob", false)] {
        let action = dispatch_opa_as(&[lib, authz], subject).await;
        assert_eq!(
            matches!(action, FilterAction::Continue),
            allowed,
            "{subject}: got {action:?}"
        );
    }
}

/// Entity-aware policies resolve identity in the body phase. That producer
/// path must publish the extension before later body filters execute.
#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear scenario; seeded metadata writes span several lines"
)]
async fn entity_allow_publishes_authenticated_identity() {
    let (_dir, path) = write_tool_route_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let mut body = Some(bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    ));

    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("filter ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "expected BodyDone; got {action:?}"
    );
    assert_eq!(
        ctx.extensions
            .get::<AuthenticatedIdentity>()
            .map(AuthenticatedIdentity::subject_id),
        Some("alice"),
    );
}

/// A JWT whose signature byte has been flipped fails verification and
/// the filter emits HTTP 401.
#[tokio::test(flavor = "multi_thread")]
async fn tampered_jwt_signature_rejects_401() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);

    let mut token = mint_jwt(&standard_claims("alice"));
    let last = token.pop().unwrap_or('A');
    token.push(if last == 'A' { 'B' } else { 'A' });

    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.expect("filter ran");
    assert!(
        matches!(&action, FilterAction::Reject(rej) if rej.status == 401),
        "expected Reject(401); got {action:?}"
    );
}

/// Auth rejections must carry the `WWW-Authenticate: Bearer` header
/// so clients know to retry with credentials, plus our
/// `X-Policy-Violation` diagnostic header.
#[tokio::test(flavor = "multi_thread")]
async fn auth_rejection_carries_diagnostic_headers() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.expect("filter ran");
    let FilterAction::Reject(rej) = action else {
        panic!("expected Reject; got {action:?}");
    };

    let www_auth = rej
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("WWW-Authenticate"));
    assert!(www_auth.is_some(), "WWW-Authenticate header is required");

    let violation = rej
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("X-Policy-Violation"));
    assert!(violation.is_some(), "X-Policy-Violation header is expected");
}

#[tokio::test(flavor = "multi_thread")]
async fn multi_source_both_identities_continue() {
    let (_dir, path) = write_multi_source_config();
    let filter = build_filter(path);

    let user_token = mint_jwt(&standard_claims("alice"));
    let agent_token = mint_jwt(&agent_claims("agent-007"));

    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {user_token}")).expect("header"),
    );
    req.headers.insert(
        "X-Agent-Token",
        HeaderValue::from_str(&format!("Bearer {agent_token}")).expect("header"),
    );
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.expect("filter ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "expected Continue with both identities; got {action:?}"
    );
}

#[tokio::test]
async fn current_thread_runtime_is_accepted() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);

    let action = filter
        .on_request(&mut ctx)
        .await
        .expect("current-thread runtime must be accepted");
    assert!(
        matches!(action, FilterAction::Reject(_)),
        "unauthenticated request should be rejected; got {action:?}",
    );
}

#[tokio::test]
async fn current_thread_runtime_allows_pure_l7() {
    let (_dir, path) = write_l7_global_config();
    let filter = build_filter(path); // ReadOnly, http_global && !entity_routes

    let req = make_request(Method::GET, "/");
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await;
    assert!(
        action.is_ok(),
        "pure-L7 must not be refused on a current-thread runtime; got {action:?}",
    );
}

// -----------------------------------------------------------------------------
// Config-schema guards
// -----------------------------------------------------------------------------

#[test]
fn config_rejects_unknown_fields() {
    let yaml = "
config_path: /etc/praxis/policy.yaml
body_acces: read_write
";
    let res: Result<PolicyFilterConfig, _> = serde_yaml::from_str(yaml);
    assert!(res.is_err(), "deny_unknown_fields must reject `body_acces` typo",);
    let msg = format!("{}", res.unwrap_err());
    assert!(
        msg.contains("body_acces") || msg.contains("unknown field"),
        "error should name the bad field; got: {msg}",
    );
}

#[test]
fn config_require_protocol_metadata_defaults_to_true() {
    let yaml = "config_path: /etc/praxis/policy.yaml";
    let cfg: PolicyFilterConfig = serde_yaml::from_str(yaml).expect("parse");
    assert!(cfg.require_protocol_metadata, "default must be fail-closed");
}

#[test]
fn config_init_timeout_defaults_to_30s() {
    let yaml = "config_path: /etc/praxis/policy.yaml";
    let cfg: PolicyFilterConfig = serde_yaml::from_str(yaml).expect("parse");
    assert_eq!(cfg.init_timeout_secs, 30);
}

#[test]
fn config_init_timeout_honors_override() {
    let yaml = "config_path: /etc/praxis/policy.yaml\ninit_timeout_secs: 5";
    let cfg: PolicyFilterConfig = serde_yaml::from_str(yaml).expect("parse");
    assert_eq!(cfg.init_timeout_secs, 5);
}

// End-to-end exercise of the `init_timeout_secs` knob via the JWKS
// path is intentionally NOT a unit test: the bundled identity-jwt
// plugin has its own JWKS connect/request timeouts plus soft-fail-at-
// boot, so a hung JWKS endpoint never propagates a hang through
// `PolicyEngine::initialize` in the first place. The wrap-timeout in
// `PolicyFilter::new` is defense-in-depth for OTHER init paths (custom
// plugins, future hooks) where a future could legitimately stall.
// The unit tests above pin the surface; the timeout's behavior is
// exercised by `tokio::time::timeout` itself.

// -----------------------------------------------------------------------------
// Fail-closed policy gate (require_protocol_metadata)
// -----------------------------------------------------------------------------

/// For an entity-aware policy (declares tool/prompt/resource routes) with
/// `require_protocol_metadata: true` (default), a request with a body that
/// reaches the body phase without `mcp.method` is rejected with
/// HTTP 500 + `X-Policy-Violation: config.missing_protocol_metadata`. This
/// catches a misconfigured chain (protocol classifier filter missing or ordered
/// after policy) loudly at the first body-phase request.
#[tokio::test(flavor = "multi_thread")]
async fn missing_protocol_metadata_rejects_when_required() {
    let (_dir, path) = write_tool_route_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);

    let action = filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from_static(b"{}")), true)
        .await
        .expect("filter ran");
    match action {
        FilterAction::Reject(rej) => {
            assert_eq!(rej.status, 500);
            let violation = rej
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("X-Policy-Violation"));
            assert!(violation.is_some(), "violation header expected");
            assert_eq!(
                violation.unwrap().1,
                "config.missing_protocol_metadata",
                "violation code should name the missing metadata",
            );
        },
        other => panic!("expected Reject(500); got {other:?}"),
    }
}

/// A bodyless request is exempt from the classification gate, not from
/// identity: an unauthenticated `GET` or `DELETE` on an entity-aware policy
/// is still denied.
#[tokio::test(flavor = "multi_thread")]
async fn bodyless_request_without_credentials_is_denied_on_entity_policy() {
    let (_dir, path) = write_tool_route_config();
    let filter = build_filter(path);
    for method in [Method::GET, Method::DELETE] {
        for header_first in [false, true] {
            let req = make_request(method.clone(), "/mcp");
            let mut ctx = make_filter_context(&req);
            let gate = if header_first {
                filter.on_request(&mut ctx).await.expect("identity gate ran")
            } else {
                FilterAction::Continue
            };
            let action = match gate {
                FilterAction::Continue => filter
                    .on_request_body(&mut ctx, &mut None, true)
                    .await
                    .expect("body policy ran"),
                rejected => rejected,
            };
            assert!(
                matches!(&action, FilterAction::Reject(rejection) if rejection.status == 401),
                "{method} header_first={header_first}: expected 401, got {action:?}",
            );
            assert!(ctx.extensions.get::<AuthenticatedIdentity>().is_none(), "{method}");
        }
    }
}

/// An entity-bound method without its entity name cannot select the
/// route-scoped resolver. The filter must reject instead of admitting the
/// request with neither authorization nor a trusted identity projection.
#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear scenario; seeded metadata writes span several lines"
)]
async fn missing_entity_name_rejects_after_successful_identity_gate() {
    let (_dir, path) = write_tool_route_config();
    let filter = build_filter(path);
    let authorization =
        HeaderValue::from_str(&format!("Bearer {}", mint_jwt(&standard_claims("alice")))).expect("header value");
    let mut req = make_request(Method::POST, "/");
    req.headers.insert("Authorization", authorization);
    let mut ctx = make_filter_context(&req);

    let gate = filter.on_request(&mut ctx).await.expect("identity gate ran");
    assert!(
        matches!(&gate, FilterAction::Continue),
        "identity gate should continue before entity metadata is available; got {gate:?}",
    );
    assert!(
        ctx.extensions.get::<AuthenticatedIdentity>().is_none(),
        "header gate must not publish identity before authoritative entity resolution",
    );
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");

    let action = filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::new()), true)
        .await
        .expect("body policy ran");
    assert!(
        matches!(&action, FilterAction::Reject(rejection) if rejection.status == 500),
        "missing entity name must reject fail-closed; got {action:?}",
    );
    assert!(
        ctx.extensions.get::<AuthenticatedIdentity>().is_none(),
        "failed entity resolution must not publish authenticated identity",
    );
}

/// For an entity-aware policy with `require_protocol_metadata: false`, a
/// request with no `mcp.method` passes through (identity-only mode for
/// non-classified traffic). Pins the opt-out behavior.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "full identity-only fallback lifecycle")]
async fn missing_protocol_metadata_passes_when_not_required() {
    let (_dir, path) = write_tool_route_config();
    let cfg = PolicyFilterConfig {
        environment: None,
        config_path: path,
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadOnly,
        require_protocol_metadata: false,
        init_timeout_secs: 30,
        max_buffer_bytes: 10_485_760,
        llm: super::config::LlmOptions::default(),
        context_headers: HashMap::default(),
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    };
    let filter = PolicyFilter::new(cfg, None).expect("filter should construct");

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);

    let action = filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::new()), true)
        .await
        .expect("filter ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "expected BodyDone passthrough; got {action:?}",
    );
    assert_eq!(
        ctx.extensions
            .get::<AuthenticatedIdentity>()
            .map(AuthenticatedIdentity::subject_id),
        Some("alice"),
        "identity-only fallback should publish the validated unscoped principal",
    );
}

// -----------------------------------------------------------------------------
// Post-phase deny envelope (json_rpc_error_envelope_bytes)
// -----------------------------------------------------------------------------

#[test]
fn json_rpc_error_envelope_has_expected_shape() {
    use ppe::praxis_policy_core::error::PluginViolation;

    use super::error::json_rpc_error_envelope_bytes;

    let violation = PluginViolation::new("test.deny", "policy says no");
    let id = serde_json::json!(42);
    let bytes = json_rpc_error_envelope_bytes(Some(&violation), &id);

    let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("envelope must be valid JSON");

    assert_eq!(parsed["jsonrpc"], "2.0");
    assert_eq!(parsed["id"], 42);
    assert_eq!(parsed["error"]["code"], -32001);
    assert_eq!(parsed["error"]["message"], "policy says no");
    assert_eq!(parsed["error"]["data"]["violation"], "test.deny");
}

#[test]
fn json_rpc_error_envelope_preserves_string_request_id() {
    use super::error::json_rpc_error_envelope_bytes;
    let id = serde_json::json!("req-abc-123");
    let bytes = json_rpc_error_envelope_bytes(None, &id);
    let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(parsed["id"], "req-abc-123");
}

#[test]
fn json_rpc_error_envelope_handles_missing_violation() {
    use super::error::json_rpc_error_envelope_bytes;
    let id = serde_json::json!(null);
    let bytes = json_rpc_error_envelope_bytes(None, &id);
    let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(parsed["error"]["data"]["violation"], "gateway.unknown");
    assert_eq!(parsed["error"]["message"], "denied by gateway");
}

// -----------------------------------------------------------------------------
// auth_rejection (transport-level 401)
// -----------------------------------------------------------------------------

#[test]
fn auth_rejection_shape_when_violation_present() {
    use ppe::praxis_policy_core::error::PluginViolation;

    use super::error::auth_rejection;

    let violation = PluginViolation::new("auth.invalid_token", "bad signature");
    let rej = auth_rejection(Some(&violation));
    assert_eq!(rej.status, 401);

    let www_auth = rej
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("WWW-Authenticate"));
    assert_eq!(www_auth.expect("WWW-Authenticate header").1, "Bearer");

    let viol = rej
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Policy-Violation"));
    assert_eq!(viol.expect("X-Policy-Violation header").1, "auth.invalid_token");

    let body_bytes = rej.body.as_ref().expect("body present");
    let body = std::str::from_utf8(body_bytes).expect("utf8 body");
    assert!(
        body.contains("auth.invalid_token") && body.contains("bad signature"),
        "body should surface both code and reason; got {body:?}",
    );
}

#[test]
fn auth_rejection_uses_a_safe_plugin_challenge_else_bearer() {
    use ppe::praxis_policy_core::error::PluginViolation;

    use super::error::auth_rejection;

    let challenge = |value: &str| {
        let violation = PluginViolation::new("auth.invalid_credentials", "denied").with_details(HashMap::from([(
            "http.headers".to_owned(),
            serde_json::json!({ "WWW-Authenticate": value, "X-Other": "dropped" }),
        )]));
        let rej = auth_rejection(Some(&violation));
        assert!(
            !rej.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("X-Other")),
            "only the challenge is taken from an identity violation"
        );
        rej.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("WWW-Authenticate"))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        challenge(r#"Basic realm="ops""#).as_deref(),
        Some(r#"Basic realm="ops""#)
    );
    for unusable in ["Basic realm=\"ops\"\r\nSet-Cookie: x=1", "  "] {
        assert_eq!(
            challenge(unusable).as_deref(),
            Some("Bearer"),
            "a challenge with control characters or only whitespace falls back to Bearer"
        );
    }
}

#[test]
fn auth_rejection_falls_back_to_sentinel_when_no_violation() {
    use super::error::auth_rejection;
    let rej = auth_rejection(None);
    assert_eq!(rej.status, 401);
    let viol = rej
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Policy-Violation"));
    assert_eq!(viol.expect("X-Policy-Violation header").1, "auth.unknown");
}

// -----------------------------------------------------------------------------
// http_authz_rejection (generic-HTTP / L7 deny mapping)
// -----------------------------------------------------------------------------

#[test]
fn http_authz_rejection_defaults_without_details() {
    use ppe::praxis_policy_core::error::PluginViolation;

    use super::error::http_authz_rejection;

    let violation = PluginViolation::new("policy.method_denied", "only GET is permitted");
    let rej = http_authz_rejection(Some(&violation));
    assert_eq!(rej.status, 403, "default L7 deny status is 403");

    let viol = rej
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Policy-Violation"));
    assert_eq!(viol.expect("X-Policy-Violation header").1, "policy.method_denied");

    let body = std::str::from_utf8(rej.body.as_ref().expect("body present")).expect("utf8 body");
    assert!(
        body.contains("policy.method_denied") && body.contains("only GET is permitted"),
        "default body carries code and reason; got {body:?}",
    );
}

#[test]
fn http_authz_rejection_applies_custom_denywith() {
    use ppe::praxis_policy_core::error::PluginViolation;

    use super::error::http_authz_rejection;

    let mut details = HashMap::new();
    details.insert("http.status".to_owned(), serde_json::json!(401));
    details.insert("http.body".to_owned(), serde_json::json!("{\"error\":\"nope\"}"));
    details.insert(
        "http.headers".to_owned(),
        serde_json::json!({ "X-Authz-Denied": "method-not-allowed" }),
    );
    let violation = PluginViolation::new("policy.deny", "denied").with_details(details);

    let rej = http_authz_rejection(Some(&violation));
    assert_eq!(rej.status, 401, "custom denyWith status wins");
    let body = std::str::from_utf8(rej.body.as_ref().expect("body present")).expect("utf8 body");
    assert_eq!(body, "{\"error\":\"nope\"}", "custom denyWith body wins");
    let custom = rej
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Authz-Denied"));
    assert_eq!(custom.expect("custom denyWith header").1, "method-not-allowed");
}

#[test]
fn http_authz_rejection_clamps_out_of_range_status() {
    use ppe::praxis_policy_core::error::PluginViolation;

    use super::error::http_authz_rejection;

    let mut details = HashMap::new();
    details.insert("http.status".to_owned(), serde_json::json!(700));
    let violation = PluginViolation::new("policy.deny", "denied").with_details(details);
    let rej = http_authz_rejection(Some(&violation));
    assert_eq!(rej.status, 403, "an out-of-range denyWith status falls back to 403");
}

#[test]
fn http_authz_rejection_drops_control_char_headers() {
    use ppe::praxis_policy_core::error::PluginViolation;

    use super::error::http_authz_rejection;

    let mut details = HashMap::new();
    details.insert(
        "http.headers".to_owned(),
        serde_json::json!({
            "X-Safe": "ok",
            "X-Bad": "value\r\nInjected: evil",
        }),
    );
    let violation = PluginViolation::new("policy.deny", "denied").with_details(details);
    let rej = http_authz_rejection(Some(&violation));

    assert!(
        rej.headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("X-Safe") && v == "ok"),
        "a safe denyWith header must attach",
    );
    assert!(
        !rej.headers.iter().any(|(_, v)| v.contains("Injected")),
        "a header value with CR/LF must be dropped, not injected",
    );
}

#[test]
fn http_authz_rejection_falls_back_to_sentinel_when_no_violation() {
    use super::error::http_authz_rejection;

    let rej = http_authz_rejection(None);
    assert_eq!(rej.status, 403);
    let viol = rej
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("X-Policy-Violation"));
    assert_eq!(viol.expect("X-Policy-Violation header").1, "policy.deny");
}

// -----------------------------------------------------------------------------
// fit_to_original_length (request/response body framing)
// -----------------------------------------------------------------------------

#[test]
fn fit_to_original_length_pads_on_shrink() {
    use super::filter::fit_to_original_length;
    let new = bytes::Bytes::from_static(b"abc");
    let out = fit_to_original_length(new, 8, "tools/call", "test");
    assert_eq!(out.len(), 8, "padded length must match original");
    assert_eq!(&out[..3], b"abc");
    assert!(
        out[3..].iter().all(|b| *b == b' '),
        "shrink padding must be ASCII spaces; got {:?}",
        &out[3..],
    );
}

#[test]
fn fit_to_original_length_passes_through_on_equal() {
    use super::filter::fit_to_original_length;
    let new = bytes::Bytes::from_static(b"redacted");
    let out = fit_to_original_length(new.clone(), 8, "tools/call", "test");
    assert_eq!(out, new);
}

#[test]
fn fit_to_original_length_truncates_on_grow() {
    use super::filter::fit_to_original_length;
    let new = bytes::Bytes::from_static(b"a much longer rewritten payload");
    let out = fit_to_original_length(new.clone(), 4, "tools/call", "test");
    assert_eq!(out.len(), 4, "grow path must truncate to the original length");
    assert_eq!(&*out, &new[..4], "truncation keeps the leading bytes");
}

// -----------------------------------------------------------------------------
// cmf.rs — JSON-RPC method → entity coords
// -----------------------------------------------------------------------------

#[test]
fn entity_for_protocol_method_covers_known_methods() {
    use super::common_message_format::entity_for_protocol_method;
    assert!(entity_for_protocol_method("tools/call").is_some());
    assert!(entity_for_protocol_method("prompts/get").is_some());
    assert!(entity_for_protocol_method("resources/read").is_some());
    assert!(entity_for_protocol_method("service/list").is_none());
    assert!(entity_for_protocol_method("initialize").is_none());
    assert!(entity_for_protocol_method("tools/list").is_none());
    assert!(entity_for_protocol_method("unknown/method").is_none());
}

#[test]
fn mcp_extension_uses_the_selected_entity_coordinates() {
    use super::common_message_format::{entity_for_protocol_method, mcp_entity_extension};

    for (method, name, field) in [
        ("tools/call", "echo", "/tool/name"),
        ("prompts/get", "summarize", "/prompt/name"),
        ("resources/read", "file:///report.csv", "/resource/uri"),
    ] {
        let (entity, _) = entity_for_protocol_method(method).expect("entity method");
        let extension = mcp_entity_extension(entity, name).expect("MCP extension");
        let value = serde_json::to_value(extension.as_ref()).expect("serializable MCP extension");
        assert_eq!(value.pointer(field).and_then(serde_json::Value::as_str), Some(name));
        assert_eq!(value.as_object().expect("MCP object").len(), 1);
    }
    assert!(mcp_entity_extension("http", "global").is_none());
}

#[test]
fn entity_for_protocol_method_post_covers_known_methods() {
    use super::common_message_format::entity_for_protocol_method_post;
    assert!(entity_for_protocol_method_post("tools/call").is_some());
    assert!(entity_for_protocol_method_post("prompts/get").is_some());
    assert!(entity_for_protocol_method_post("resources/read").is_some());
    assert!(entity_for_protocol_method_post("service/list").is_none());
    assert!(entity_for_protocol_method_post("initialize").is_none());
}

// -----------------------------------------------------------------------------
// json_rpc.rs — id extraction + content builders + re-serializers
// -----------------------------------------------------------------------------

#[test]
fn json_rpc_id_handles_string_numeric_and_malformed() {
    use super::json_rpc::ParsedEnvelope;
    let str_id = bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":"req-1","method":"x"}"#);
    let num_id = bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":42,"method":"x"}"#);
    let no_id = bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","method":"x"}"#);
    let bad = bytes::Bytes::from_static(b"not json");
    assert_eq!(ParsedEnvelope::parse(&str_id).id_string(), "req-1");
    assert_eq!(ParsedEnvelope::parse(&num_id).id_string(), "42");
    assert_eq!(ParsedEnvelope::parse(&no_id).id_string(), "");
    assert_eq!(ParsedEnvelope::parse(&bad).id_string(), "");
}

#[test]
fn json_rpc_message_id_requires_a_string_or_number() {
    use super::json_rpc::ParsedEnvelope;

    for (body, expected) in [
        (r#"{"id":"request-1"}"#, true),
        (r#"{"id":42}"#, true),
        (r#"{"id":""}"#, true),
        (r#"{"id":null}"#, false),
        (r#"{"id":true}"#, false),
        (r#"{"id":{}}"#, false),
        (r#"{"id":[]}"#, false),
        ("{}", false),
        ("{", false),
    ] {
        assert_eq!(
            ParsedEnvelope::parse(&bytes::Bytes::from_static(body.as_bytes())).has_message_id(),
            expected
        );
    }
}

#[test]
fn json_rpc_id_value_preserves_json_type() {
    use super::json_rpc::ParsedEnvelope;
    let str_id = bytes::Bytes::from_static(br#"{"id":"req-1"}"#);
    let num_id = bytes::Bytes::from_static(br#"{"id":42}"#);
    let bad = bytes::Bytes::from_static(b"{");
    assert_eq!(ParsedEnvelope::parse(&str_id).id_value(), serde_json::json!("req-1"));
    assert_eq!(ParsedEnvelope::parse(&num_id).id_value(), serde_json::json!(42));
    assert_eq!(ParsedEnvelope::parse(&bad).id_value(), serde_json::Value::Null);
}

#[test]
fn json_rpc_error_requires_result_to_be_absent() {
    use super::json_rpc::ParsedEnvelope;
    let error = bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"oops"}}"#);
    let both = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"secret":"SSN 123-45-6789"},"error":{"code":-32000,"message":"oops"}}"#,
    );
    assert!(
        ParsedEnvelope::parse(&error).is_json_rpc_error(),
        "an error-only envelope is an error"
    );
    assert!(
        !ParsedEnvelope::parse(&both).is_json_rpc_error(),
        "an envelope with both result and error is not an error, so its result is not exempt from inspection",
    );
}

#[test]
fn build_content_for_method_tools_call() {
    use ppe::praxis_policy_core::cmf::ContentPart;

    use super::json_rpc::build_content_for_method;

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call",
             "params":{"name":"echo","arguments":{"text":"hi","n":7}}}"#,
    );
    let parts = build_content_for_method(
        "tools/call",
        "echo",
        "corr-1",
        &super::json_rpc::ParsedEnvelope::parse(&body),
    );
    assert_eq!(parts.len(), 1);
    match &parts[0] {
        ContentPart::ToolCall { content } => {
            assert_eq!(content.name, "echo");
            assert_eq!(content.tool_call_id, "corr-1");
            assert_eq!(content.arguments.get("text"), Some(&serde_json::json!("hi")));
            assert_eq!(content.arguments.get("n"), Some(&serde_json::json!(7)));
        },
        other => panic!("expected ToolCall; got {other:?}"),
    }
}

#[test]
fn build_content_for_method_resources_read() {
    use ppe::praxis_policy_core::cmf::ContentPart;

    use super::json_rpc::build_content_for_method;

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"resources/read",
             "params":{"uri":"file:///etc/example"}}"#,
    );
    let parts = build_content_for_method(
        "resources/read",
        "file:///etc/example",
        "corr-1",
        &super::json_rpc::ParsedEnvelope::parse(&body),
    );
    assert_eq!(parts.len(), 1);
    match &parts[0] {
        ContentPart::ResourceRef { content } => {
            assert_eq!(content.uri, "file:///etc/example");
            assert_eq!(content.resource_request_id, "corr-1");
        },
        other => panic!("expected ResourceRef; got {other:?}"),
    }
}

#[test]
fn build_content_for_method_unknown_method_yields_empty() {
    use super::json_rpc::build_content_for_method;
    let body = bytes::Bytes::from_static(br#"{"method":"tools/list"}"#);
    let parts = build_content_for_method(
        "tools/list",
        "n/a",
        "corr-1",
        &super::json_rpc::ParsedEnvelope::parse(&body),
    );
    assert!(parts.is_empty());
}

#[test]
fn reserialize_tools_call_round_trips_with_mutated_args() {
    use ppe::praxis_policy_core::cmf::{ContentPart, Message, Role, ToolCall};

    use super::json_rpc::reserialize_json_rpc_body;

    let original = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call",
             "params":{"name":"echo","arguments":{"a":1}}}"#,
    );
    let mut new_args: HashMap<String, serde_json::Value> = HashMap::new();
    new_args.insert("a".to_owned(), serde_json::json!("[REDACTED]"));
    let message = Message::with_content(
        Role::User,
        vec![ContentPart::ToolCall {
            content: ToolCall {
                tool_call_id: String::new(),
                name: "echo".to_owned(),
                arguments: new_args,
                namespace: None,
            },
        }],
    );
    let new_bytes = reserialize_json_rpc_body(parse_dom(&original), "tools/call", &message).expect("rewrite Some");
    let parsed: serde_json::Value = serde_json::from_slice(&new_bytes).expect("valid JSON");
    assert_eq!(parsed["jsonrpc"], "2.0");
    assert_eq!(parsed["id"], 1);
    assert_eq!(parsed["method"], "tools/call");
    assert_eq!(parsed["params"]["name"], "echo");
    assert_eq!(parsed["params"]["arguments"]["a"], "[REDACTED]");
}

#[test]
fn build_response_content_for_method_text_fallback() {
    use ppe::praxis_policy_core::cmf::ContentPart;

    use super::json_rpc::build_response_content_for_method;

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{
             "content":[{"type":"text","text":"{\"k\":\"v\"}"}],
             "isError":false}}"#,
    );
    let parts = build_response_content_for_method(
        "tools/call",
        "echo",
        "corr-1",
        &super::json_rpc::ParsedEnvelope::parse(&body),
    );
    assert_eq!(parts.len(), 1);
    match &parts[0] {
        ContentPart::ToolResult { content } => {
            assert!(!content.is_error);
            assert_eq!(content.content, serde_json::json!({"k":"v"}));
        },
        other => panic!("expected ToolResult; got {other:?}"),
    }
}

#[test]
fn build_response_content_for_method_prefers_structured_content() {
    use ppe::praxis_policy_core::cmf::ContentPart;

    use super::json_rpc::build_response_content_for_method;

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{
             "content":[{"type":"text","text":"ignored"}],
             "structuredContent":{"hi":"there"},
             "isError":true}}"#,
    );
    let parts = build_response_content_for_method(
        "tools/call",
        "echo",
        "corr-1",
        &super::json_rpc::ParsedEnvelope::parse(&body),
    );
    assert_eq!(parts.len(), 2);
    match &parts[0] {
        ContentPart::ToolResult { content } => {
            assert!(content.is_error);
            assert_eq!(content.content, serde_json::json!({"hi":"there"}));
        },
        other => panic!("expected ToolResult; got {other:?}"),
    }
    assert!(matches!(&parts[1], ContentPart::Text { text } if text == "ignored"));
}

#[test]
fn build_response_content_for_method_folds_all_text_blocks() {
    use ppe::praxis_policy_core::cmf::ContentPart;

    use super::json_rpc::build_response_content_for_method;

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{
             "content":[
               {"type":"text","text":"first secret"},
               {"type":"text","text":"second secret"}
             ],
             "isError":false}}"#,
    );
    let parts = build_response_content_for_method(
        "tools/call",
        "echo",
        "corr-1",
        &super::json_rpc::ParsedEnvelope::parse(&body),
    );
    assert_eq!(parts.len(), 1);
    match &parts[0] {
        ContentPart::ToolResult { content } => {
            let text = content.content["text"].as_str().expect("text field present");
            assert!(
                text.contains("first secret") && text.contains("second secret"),
                "folded view must include every text block; got {text:?}",
            );
        },
        other => panic!("expected ToolResult; got {other:?}"),
    }
}

#[test]
fn reserialize_response_collapses_to_single_vetted_block() {
    use ppe::praxis_policy_core::cmf::{ContentPart, Message, Role, ToolResult};

    use super::json_rpc::reserialize_json_rpc_response_body;

    let original = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"old one"},{"type":"text","text":"old two"},{"type":"image","data":"B64","mimeType":"image/png"}],"structuredContent":{"ssn":"555-12-3456"},"isError":false}}"#,
    );
    let vetted = serde_json::json!({ "ssn": "[REDACTED]" });
    let message = Message::with_content(
        Role::Assistant,
        vec![ContentPart::ToolResult {
            content: ToolResult {
                tool_call_id: String::new(),
                tool_name: "echo".to_owned(),
                content: vetted.clone(),
                is_error: false,
            },
        }],
    );
    let out = reserialize_json_rpc_response_body(parse_dom(&original), "tools/call", &message).expect("Some");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    let content = parsed["result"]["content"].as_array().expect("content array");
    assert_eq!(content.len(), 1, "extra blocks must be dropped; got {content:?}");
    let inner: serde_json::Value =
        serde_json::from_str(content[0]["text"].as_str().expect("text")).expect("vetted JSON");
    assert_eq!(inner, vetted, "emitted block must hold exactly the vetted value");
    assert_eq!(
        parsed["result"]["structuredContent"], vetted,
        "structuredContent mirrors vetted"
    );
}

/// The `Resource` parts of a message, in order.
fn resource_parts(parts: &[ppe::praxis_policy_core::cmf::ContentPart]) -> Vec<&ppe::praxis_policy_core::cmf::Resource> {
    parts
        .iter()
        .filter_map(|part| match part {
            ppe::praxis_policy_core::cmf::ContentPart::Resource { content } => Some(content),
            _ => None,
        })
        .collect()
}

#[test]
fn build_resource_result_rejects_more_than_one_entry() {
    use super::json_rpc::{ParsedEnvelope, build_response_content_for_method};

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[
             {"uri":"hr://a","mimeType":"application/json","text":"hello"},
             {"uri":"hr://b","mimeType":"application/json","text":"SSN 123-45-6789"}]}}"#,
    );
    let parts = build_response_content_for_method("resources/read", "hr://a", "corr-1", &ParsedEnvelope::parse(&body));
    assert!(
        parts.is_empty(),
        "PPE inspects only the first entry, so a multi-entry read yields no parts and fails closed; got {parts:?}"
    );
}

#[test]
fn build_resource_result_keeps_a_single_blob_entry_as_one_part() {
    use super::json_rpc::{ParsedEnvelope, build_response_content_for_method};

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[
             {"uri":"hr://b","mimeType":"image/png","blob":"QUJD"}]}}"#,
    );
    let parts = build_response_content_for_method("resources/read", "hr://b", "corr-1", &ParsedEnvelope::parse(&body));
    let resources = resource_parts(&parts);
    assert_eq!(
        resources.len(),
        1,
        "a blob-only entry still yields a part; got {parts:?}"
    );
    assert_eq!(resources[0].uri, "hr://b");
    assert_eq!(resources[0].mime_type.as_deref(), Some("image/png"));
    assert_eq!(resources[0].content, None, "a blob entry carries no text");
}

#[test]
fn build_resource_result_keeps_an_empty_read_inspectable() {
    use super::json_rpc::{ParsedEnvelope, build_response_content_for_method};

    let empty = bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[]}}"#);
    let parts = build_response_content_for_method("resources/read", "hr://a", "corr-1", &ParsedEnvelope::parse(&empty));
    let resources = resource_parts(&parts);
    assert_eq!(resources.len(), 1, "an empty read still yields a part; got {parts:?}");
    assert_eq!(
        resources[0].content.as_deref(),
        Some(""),
        "an empty read projects empty text"
    );

    let shapeless = bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"result":{"contents":"oops"}}"#);
    assert!(
        build_response_content_for_method("resources/read", "hr://a", "corr-1", &ParsedEnvelope::parse(&shapeless))
            .is_empty(),
        "a `contents` that is not a list yields no part, so the response fails closed"
    );
}

#[test]
fn build_prompt_result_reads_a_single_message() {
    use ppe::praxis_policy_core::cmf::{ContentPart, Role};

    use super::json_rpc::{ParsedEnvelope, build_response_content_for_method};

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"description":"a report","messages":[
             {"role":"user","content":{"type":"text","text":"SSN 123-45-6789"}}]}}"#,
    );
    let parts = build_response_content_for_method("prompts/get", "summarize", "corr-1", &ParsedEnvelope::parse(&body));
    let [ContentPart::PromptResult { content: prompt }] = parts.as_slice() else {
        panic!("expected one PromptResult; got {parts:?}");
    };
    assert_eq!(prompt.prompt_name, "summarize");
    assert_eq!(prompt.description.as_deref(), Some("a report"));
    assert_eq!(prompt.content.as_deref(), Some("SSN 123-45-6789"));
    assert_eq!(prompt.messages.len(), 1);
    assert_eq!(prompt.messages[0].role, Role::User);
}

#[test]
fn build_prompt_result_rejects_more_than_one_message() {
    use super::json_rpc::{ParsedEnvelope, build_response_content_for_method};

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"messages":[
             {"role":"user","content":{"type":"text","text":"hello"}},
             {"role":"assistant","content":{"type":"text","text":"SSN 123-45-6789"}}]}}"#,
    );
    let parts = build_response_content_for_method("prompts/get", "summarize", "corr-1", &ParsedEnvelope::parse(&body));
    assert!(
        parts.is_empty(),
        "PPE inspects only the first message, so a multi-message prompt yields no parts and fails closed; got {parts:?}"
    );
}

/// `resources/read` `contents` arrays whose only entry is not inspectable.
const MALFORMED_RESOURCE_CONTENTS: [(&str, &str); 8] = [
    ("a bare string", r#"["SSN 123-45-6789"]"#),
    ("null", "[null]"),
    ("a missing uri", r#"[{"text":"SSN 123-45-6789"}]"#),
    ("a non-string uri", r#"[{"uri":7,"text":"SSN 123-45-6789"}]"#),
    ("neither text nor blob", r#"[{"uri":"hr://a"}]"#),
    (
        "both text and blob",
        r#"[{"uri":"hr://a","text":"SSN 123-45-6789","blob":"QUJD"}]"#,
    ),
    (
        "a non-string text",
        r#"[{"uri":"hr://a","text":{"ssn":"123-45-6789"}}]"#,
    ),
    (
        "a non-string mimeType",
        r#"[{"uri":"hr://a","mimeType":1,"text":"hello"}]"#,
    ),
];

#[test]
fn build_resource_result_rejects_malformed_entries() {
    use super::json_rpc::{ParsedEnvelope, build_response_content_for_method};

    for (case, contents) in MALFORMED_RESOURCE_CONTENTS {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"contents":{contents}}}}}"#);
        let envelope = ParsedEnvelope::parse(&bytes::Bytes::from(body));
        let parts = build_response_content_for_method("resources/read", "hr://a", "corr-1", &envelope);
        assert!(
            parts.is_empty(),
            "an entry with {case} must yield no parts and fail closed; got {parts:?}"
        );
    }
}

/// `prompts/get` results whose only message (or description) is not inspectable.
const MALFORMED_PROMPT_RESULTS: [(&str, &str); 10] = [
    ("a bare string message", r#"{"messages":["SSN 123-45-6789"]}"#),
    (
        "an unknown role",
        r#"{"messages":[{"role":"system","content":{"type":"text","text":"SSN 123-45-6789"}}]}"#,
    ),
    (
        "a missing role",
        r#"{"messages":[{"content":{"type":"text","text":"SSN 123-45-6789"}}]}"#,
    ),
    (
        "string content",
        r#"{"messages":[{"role":"user","content":"SSN 123-45-6789"}]}"#,
    ),
    (
        "a list of blocks",
        r#"{"messages":[{"role":"user","content":[{"type":"text","text":"SSN 123-45-6789"}]}]}"#,
    ),
    (
        "an image block",
        r#"{"messages":[{"role":"user","content":{"type":"image","data":"QUJD","mimeType":"image/png"}}]}"#,
    ),
    (
        "an audio block",
        r#"{"messages":[{"role":"user","content":{"type":"audio","data":"QUJD","mimeType":"audio/wav"}}]}"#,
    ),
    (
        "an embedded resource",
        r#"{"messages":[{"role":"user","content":{"type":"resource","resource":{"uri":"hr://a","text":"SSN 123-45-6789"}}}]}"#,
    ),
    (
        "a non-string text",
        r#"{"messages":[{"role":"user","content":{"type":"text","text":{"ssn":"123-45-6789"}}}]}"#,
    ),
    (
        "a non-string description",
        r#"{"description":{"ssn":"123-45-6789"},"messages":[{"role":"user","content":{"type":"text","text":"hi"}}]}"#,
    ),
];

#[test]
fn build_prompt_result_rejects_malformed_or_non_text_messages() {
    use super::json_rpc::{ParsedEnvelope, build_response_content_for_method};

    for (case, result) in MALFORMED_PROMPT_RESULTS {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
        let envelope = ParsedEnvelope::parse(&bytes::Bytes::from(body));
        let parts = build_response_content_for_method("prompts/get", "summarize", "corr-1", &envelope);
        assert!(
            parts.is_empty(),
            "a prompt with {case} must yield no parts and fail closed; got {parts:?}"
        );
    }
}

/// `resources/read` result with a text entry, a blob entry, and an entry policy empties.
const RESOURCE_RESULT_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[
     {"uri":"hr://a","mimeType":"application/json","text":"SSN 123-45-6789"},
     {"uri":"hr://b","mimeType":"image/png","blob":"QUJD"},
     {"uri":"hr://c","text":"removed by policy"}]}}"#;

/// A `Resource` content part for `uri` carrying optional text `content`.
fn resource_part(uri: &str, content: Option<&str>) -> ppe::praxis_policy_core::cmf::ContentPart {
    use ppe::praxis_policy_core::cmf::{ContentPart, Resource};

    ContentPart::Resource {
        content: Resource {
            uri: uri.to_owned(),
            content: content.map(str::to_owned),
            ..Resource::default()
        },
    }
}

#[test]
fn reserialize_resource_follows_the_vetted_mime_type() {
    use ppe::praxis_policy_core::cmf::{ContentPart, Message, Resource, Role};

    use super::json_rpc::reserialize_json_rpc_response_body;

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"hr://a","mimeType":"text/plain","text":"hello"}]}}"#,
    );
    for (case, vetted, expected) in [
        ("an omitted MIME type", None, None),
        ("a changed MIME type", Some("text/markdown"), Some("text/markdown")),
    ] {
        let part = ContentPart::Resource {
            content: Resource {
                uri: "hr://a".to_owned(),
                mime_type: vetted.map(str::to_owned),
                content: Some("hello".to_owned()),
                ..Resource::default()
            },
        };
        let message = Message::with_content(Role::Assistant, vec![part]);
        let out = reserialize_json_rpc_response_body(parse_dom(&body), "resources/read", &message).expect("Some");
        let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        assert_eq!(
            parsed["result"]["contents"][0]
                .get("mimeType")
                .and_then(serde_json::Value::as_str),
            expected,
            "{case} must be sent as policy left it; got {parsed}",
        );
    }
}

#[test]
fn reserialize_resource_writes_each_part_back_to_its_entry() {
    use ppe::praxis_policy_core::cmf::{Message, Role};

    use super::json_rpc::reserialize_json_rpc_response_body;

    let original = bytes::Bytes::from_static(RESOURCE_RESULT_BODY);
    let message = Message::with_content(
        Role::Assistant,
        vec![
            resource_part("hr://a", Some("[REDACTED]")),
            resource_part("hr://b", None),
            resource_part("hr://c", None),
        ],
    );
    let out = reserialize_json_rpc_response_body(parse_dom(&original), "resources/read", &message).expect("Some");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    let entries = parsed["result"]["contents"].as_array().expect("contents array");
    assert_eq!(entries.len(), 3, "the response keeps its entries; got {entries:?}");
    assert_eq!(entries[0]["text"], "[REDACTED]");
    assert_eq!(entries[0]["uri"], "hr://a", "uri is never rewritten");
    assert_eq!(entries[1]["blob"], "QUJD", "a blob entry is left as sent");
    assert!(entries[1].get("text").is_none(), "no text is invented for a blob entry");
    assert_eq!(
        entries[2]["text"], "",
        "text policy removed is sent empty, never the original"
    );
    assert!(!String::from_utf8_lossy(&out).contains("123-45-6789"));
}

#[test]
fn reserialize_resource_skips_malformed_entry_without_discarding_rewrites() {
    use ppe::praxis_policy_core::cmf::{Message, Role};

    use super::json_rpc::reserialize_json_rpc_response_body;

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[
             {"uri":"hr://a","text":"SSN 123-45-6789"},
             null]}}"#,
    );
    let message = Message::with_content(
        Role::Assistant,
        vec![
            resource_part("hr://a", Some("[REDACTED]")),
            resource_part("hr://null", None),
        ],
    );
    let out = reserialize_json_rpc_response_body(parse_dom(&body), "resources/read", &message).expect("Some");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    let entries = parsed["result"]["contents"].as_array().expect("contents array");
    assert_eq!(entries[0]["text"], "[REDACTED]", "valid entry must be rewritten");
    assert!(
        !String::from_utf8_lossy(&out).contains("123-45-6789"),
        "original SSN must not leak"
    );
}

#[test]
fn reserialize_resource_refuses_parts_that_do_not_map_to_entries() {
    use ppe::praxis_policy_core::cmf::{Message, Role};

    use super::json_rpc::reserialize_json_rpc_response_body;

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"hr://a","text":"SSN 123-45-6789"}]}}"#,
    );
    for (case, parts) in [
        ("a removed part", vec![]),
        (
            "an added part",
            vec![
                resource_part("hr://a", Some("[REDACTED]")),
                resource_part("hr://b", Some("extra")),
            ],
        ),
        (
            "a part with another URI",
            vec![resource_part("hr://b", Some("[REDACTED]"))],
        ),
    ] {
        let message = Message::with_content(Role::Assistant, parts);
        assert!(
            reserialize_json_rpc_response_body(parse_dom(&body), "resources/read", &message).is_none(),
            "{case} must not be paired with an entry by position",
        );
    }
}

/// `prompts/get` result with one text message carrying an SSN.
const PROMPT_REWRITE_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"description":"old","messages":[
     {"role":"user","content":{"type":"text","text":"SSN 123-45-6789"}}]}}"#;

/// The original text of the message in [`PROMPT_REWRITE_BODY`].
///
/// [`PROMPT_REWRITE_BODY`]: PROMPT_REWRITE_BODY
const PROMPT_ORIGINAL_TEXT: &str = "SSN 123-45-6789";

/// A successful `summarize` prompt result part with the given vetted fields.
fn prompt_result_part(
    description: &str,
    messages: Vec<ppe::praxis_policy_core::cmf::Message>,
    content: &str,
) -> ppe::praxis_policy_core::cmf::ContentPart {
    use ppe::praxis_policy_core::cmf::{ContentPart, PromptResult};

    ContentPart::PromptResult {
        content: PromptResult {
            prompt_request_id: "corr-1".to_owned(),
            prompt_name: "summarize".to_owned(),
            description: Some(description.to_owned()),
            messages,
            content: Some(content.to_owned()),
            is_error: false,
            error_message: None,
        },
    }
}

/// Write back a vetted `content` and `messages[0]` text over [`PROMPT_REWRITE_BODY`].
///
/// [`PROMPT_REWRITE_BODY`]: PROMPT_REWRITE_BODY
fn rewrite_prompt(content: &str, nested: &str) -> Option<bytes::Bytes> {
    use ppe::praxis_policy_core::cmf::{Message, Role};

    use super::json_rpc::reserialize_json_rpc_response_body;

    let original = bytes::Bytes::from_static(PROMPT_REWRITE_BODY);
    let part = prompt_result_part("new", vec![Message::text(Role::User, nested)], content);
    let message = Message::with_content(Role::Assistant, vec![part]);
    reserialize_json_rpc_response_body(parse_dom(&original), "prompts/get", &message)
}

#[test]
fn reserialize_prompt_writes_the_authoritative_content_keeping_the_role() {
    for (case, content, nested) in [
        ("only `content` changed", "[REDACTED]", PROMPT_ORIGINAL_TEXT),
        ("both copies changed the same way", "[REDACTED]", "[REDACTED]"),
    ] {
        let out = rewrite_prompt(content, nested).unwrap_or_else(|| panic!("{case}: the edit must be written back"));
        let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
        let messages = parsed["result"]["messages"].as_array().expect("messages array");
        assert_eq!(messages.len(), 1, "{case}: the response keeps its message");
        assert_eq!(messages[0]["role"], "user", "{case}: the role is kept");
        assert_eq!(
            messages[0]["content"]["text"], "[REDACTED]",
            "{case}: the text comes from `content`"
        );
        assert_eq!(parsed["result"]["description"], "new", "{case}");
        assert!(
            !String::from_utf8_lossy(&out).contains("123-45-6789"),
            "{case}: the SSN must not reach the client"
        );
    }
}

#[test]
fn reserialize_prompt_keeps_an_unedited_message() {
    let out = rewrite_prompt(PROMPT_ORIGINAL_TEXT, PROMPT_ORIGINAL_TEXT).expect("an unedited prompt is written back");
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON");
    assert_eq!(parsed["result"]["messages"][0]["content"]["text"], PROMPT_ORIGINAL_TEXT);
}

#[test]
fn reserialize_prompt_refuses_a_conflicting_messages_edit() {
    for (case, content, nested) in [
        ("only `messages[0]` changed", PROMPT_ORIGINAL_TEXT, "[REDACTED]"),
        ("the two copies changed differently", "[REDACTED]", "[MASKED]"),
    ] {
        assert!(
            rewrite_prompt(content, nested).is_none(),
            "{case}: an edit to `messages[0]` that conflicts with `content` must be refused so the response is denied",
        );
    }
}

#[test]
fn reserialize_prompt_refuses_more_than_one_message() {
    use ppe::praxis_policy_core::cmf::{Message, Role};

    use super::json_rpc::reserialize_json_rpc_response_body;

    let original = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"messages":[
             {"role":"user","content":{"type":"text","text":"first"}},
             {"role":"assistant","content":{"type":"text","text":"second SSN 123-45-6789"}}]}}"#,
    );
    let part = prompt_result_part("new", vec![Message::text(Role::User, "first")], "first");
    let message = Message::with_content(Role::Assistant, vec![part]);
    assert!(
        reserialize_json_rpc_response_body(parse_dom(&original), "prompts/get", &message).is_none(),
        "later messages are never vetted, so a multi-message prompt must not be written back",
    );
}

/// Routes that redact PII from a `summarize` prompt result and a CSV resource.
const RESULT_REDACTION_ROUTES: &str = r#"routes:
  - prompt: summarize
    result:
      content: "str | pii.redact"
  - resource: "file:///data.csv"
    result:
      content: "str | pii.redact"
"#;

/// `prompts/get` result whose only message carries an SSN.
const PROMPT_PII_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"text","text":"Jane Smith, SSN 123-45-6789, salary 125000"}}]}}"#;

/// `resources/read` result whose only entry carries an SSN.
const RESOURCE_PII_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///data.csv","text":"Jane Smith, SSN 123-45-6789, salary 125000"}]}}"#;

/// One redaction case: (method, name, request, response, JSON pointer to the redacted text).
type RedactionCase = (&'static str, &'static str, &'static [u8], &'static str, &'static str);

/// Redaction cases for a prompt result and a resource result.
const RESULT_REDACTION_CASES: [RedactionCase; 2] = [
    (
        "prompts/get",
        "summarize",
        PROMPT_REQUEST,
        PROMPT_PII_RESPONSE,
        "/result/messages/0/content/text",
    ),
    (
        "resources/read",
        "file:///data.csv",
        RESOURCE_REQUEST,
        RESOURCE_PII_RESPONSE,
        "/result/contents/0/text",
    ),
];

#[tokio::test(flavor = "multi_thread")]
async fn prompt_and_resource_result_redaction_reaches_the_served_bytes() {
    for (method, name, request, response, pointer) in RESULT_REDACTION_CASES {
        let (_dir, path) = write_entity_config_with_routes(RESULT_REDACTION_ROUTES);
        let served = post_only_round_trip(path, method, name, request, response).await;
        assert_eq!(
            served.len(),
            response.len(),
            "the served body fits the committed length"
        );
        assert!(
            !String::from_utf8_lossy(&served).contains("123-45-6789"),
            "{method}: the SSN must not reach the client; got {served:?}",
        );
        let parsed: serde_json::Value = serde_json::from_slice(&served).expect("served body is JSON");
        assert_eq!(
            parsed.pointer(pointer),
            Some(&serde_json::json!("[REDACTED]")),
            "{method}: {parsed}"
        );
    }
}

#[test]
fn deny_envelope_fits_committed_length() {
    use ppe::praxis_policy_core::error::PluginViolation;

    use super::{error::json_rpc_error_envelope_bytes, filter::fit_to_original_length};

    let violation = PluginViolation::new("gateway.response_rewrite_overflow", "too large to fit");
    let envelope = json_rpc_error_envelope_bytes(Some(&violation), &serde_json::json!(1));
    let original_len = envelope.len() + 64;
    let fitted = fit_to_original_length(envelope, original_len, "tools/call", "overflow");
    assert_eq!(
        fitted.len(),
        original_len,
        "deny envelope must be padded to exactly the committed length",
    );
}

// -----------------------------------------------------------------------------
// on_request_body — CMF dispatch path (identity-only policy, no routes)
// -----------------------------------------------------------------------------

/// `on_request_body` for an identity-only policy (no entity routes): even
/// with `mcp.method` / `mcp.name` present, there are no entity
/// routes to authorize, so the body phase short-circuits to `BodyDone`.
/// (Actual per-entity CMF dispatch is covered by the routed-policy tests.)
#[tokio::test(flavor = "multi_thread")]
async fn on_request_body_dispatches_cmf_when_metadata_present() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");

    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call",
             "params":{"name":"echo","arguments":{}}}"#,
    );

    let action = filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "no APL route should yield BodyDone; got {action:?}",
    );
}

/// A `cel:` route step gates the call through the `apl-pdp-cel` backend.
/// `alice` satisfies `subject.id == "alice"` → Allow (`BodyDone`); any
/// other subject fails the predicate → fail-closed Deny (`Reject`).
/// Proves praxis registers `CelPdpFactory` and the CEL PDP decision
/// flows through CMF dispatch alongside Cedar.
#[tokio::test(flavor = "multi_thread")]
async fn cel_route_allows_matching_subject_and_denies_others() {
    let (_dir, path) = write_cel_policy_config();
    let filter = build_filter(path);

    let allow = dispatch_echo_as(&filter, "alice").await;
    assert!(
        matches!(allow, FilterAction::BodyDone),
        "alice satisfies the CEL predicate; expected BodyDone, got {allow:?}",
    );

    let deny = dispatch_echo_as(&filter, "eve").await;
    assert!(
        matches!(deny, FilterAction::Reject(_)),
        "eve fails the CEL predicate; expected Reject, got {deny:?}",
    );
}

/// A single entity-route rule can combine `http.*` with entity/identity
/// attributes: the `echo` tool is gated by `http.method == "POST" &&
/// subject.id == "alice"`. Proves the body-phase evaluation is enriched with
/// the HTTP request line (via the engine's `read_headers` grant to entity routes),
/// so the same policy sees both dimensions. `alice` over POST passes; the
/// same caller over GET is denied by the `http.method` half of the predicate.
#[tokio::test(flavor = "multi_thread")]
async fn entity_route_rule_sees_http_attributes() {
    let (_dir, path) = write_http_entity_config();
    let filter = build_filter(path);

    let allow = dispatch_echo_method(&filter, "alice", Method::POST).await;
    assert!(
        matches!(allow, FilterAction::BodyDone),
        "POST + alice satisfies the combined http+identity predicate; got {allow:?}",
    );

    let deny = dispatch_echo_method(&filter, "alice", Method::GET).await;
    assert!(
        matches!(deny, FilterAction::Reject(_)),
        "GET must be denied by the http.method half of the rule (proves http.* is present \
         at the body phase); got {deny:?}",
    );
}

#[test]
fn derives_l7_shape_for_global_only_policy() {
    let (_dir, path) = write_l7_global_config();
    let filter = build_filter(path);
    assert_eq!(
        filter.derived_shape(),
        (true, false),
        "global-only policy should derive (http_global, !entity_routes)",
    );
}

#[test]
fn derives_entity_shape_for_routed_policy() {
    let (_dir, path) = write_cel_policy_config();
    let filter = build_filter(path);
    assert_eq!(
        filter.derived_shape(),
        (false, true),
        "a routes-only policy derives (!http_global, entity_routes)",
    );
}

#[tokio::test]
async fn combined_shape_on_request_uses_identity_gate_not_http_authz() {
    let (_dir, path) = write_combined_global_and_routes_config();
    let filter = build_filter(path);
    assert_eq!(
        filter.derived_shape(),
        (true, true),
        "a global + routes policy derives the combined shape",
    );

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.expect("on_request ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "combined shape must pass on_request via the identity gate (not L7 http-authz, \
         which would 403 this POST under the GET-only global policy); got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_derived_session_labels_follow_the_verified_subject() {
    let (_dir, path) = write_taint_config();
    let filter = build_filter(path);
    let first = mint_jwt(&standard_claims("test-user"));
    let second = mint_jwt(&standard_claims("other-user"));

    let taint = dispatch_tool_session(&filter, &first, "record-marker", None).await;
    assert!(
        matches!(taint, FilterAction::BodyDone),
        "recording the marker should pass; got {taint:?}",
    );

    for header in [None, Some("conversation-one"), Some("conversation-two")] {
        let marked = dispatch_tool_session(&filter, &first, "check-marker", header).await;
        assert!(
            matches!(&marked, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked")),
            "expected the session marker with header {header:?}; got {marked:?}"
        );
    }

    let clean = dispatch_tool_session(&filter, &second, "check-marker", Some("conversation-one")).await;
    assert!(
        matches!(clean, FilterAction::BodyDone),
        "a different subject has its own history; got {clean:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn issuer_session_claim_selects_the_session_for_the_subject() {
    let (_dir, path) = write_taint_config();
    let filter = build_filter(path);
    let with_session_claim = |subject, session| {
        let mut claims = standard_claims(subject);
        claims["session_id"] = json!(session);
        mint_jwt(&claims)
    };
    let first = with_session_claim("test-user", "issuer-session-one");
    let second = with_session_claim("test-user", "issuer-session-two");
    let other_subject = with_session_claim("other-user", "issuer-session-one");
    let identity = mint_jwt(&standard_claims("test-user"));

    let taint = dispatch_tool_session(&filter, &first, "record-marker", Some("conversation-one")).await;
    assert!(matches!(taint, FilterAction::BodyDone), "{taint:?}");

    let marked = dispatch_tool_session(&filter, &first, "check-marker", Some("conversation-two")).await;
    assert!(
        matches!(&marked, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked")),
        "expected the marker for the issuer-established session; got {marked:?}"
    );

    for token in [&second, &other_subject, &identity] {
        let clean = dispatch_tool_session(&filter, token, "check-marker", None).await;
        assert!(matches!(clean, FilterAction::BodyDone), "{clean:?}");
    }
}

/// A filter that maps `X-Session-Id` into `agent.session_id`.
fn build_session_header_filter(config_path: String) -> PolicyFilter {
    let cfg = PolicyFilterConfig {
        session_id_header: Some("X-Session-Id".into()),
        ..filter_config(config_path)
    };
    PolicyFilter::new(cfg, None).expect("filter should construct")
}

/// With `session_id_header` set, the header selects the session: a label
/// recorded under one value is seen under that value only, and the same value
/// under another subject is a separate session.
#[tokio::test(flavor = "multi_thread")]
async fn session_id_header_selects_the_session_when_configured() {
    let (_dir, path) = write_taint_config();
    let filter = build_session_header_filter(path);
    let first = mint_jwt(&standard_claims("test-user"));
    let second = mint_jwt(&standard_claims("other-user"));

    let taint = dispatch_tool_session(&filter, &first, "record-marker", Some("conversation-one")).await;
    assert!(matches!(taint, FilterAction::BodyDone), "{taint:?}");

    let marked = dispatch_tool_session(&filter, &first, "check-marker", Some("conversation-one")).await;
    assert!(
        matches!(&marked, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked")),
        "expected the marker in the header's session; got {marked:?}"
    );

    for (token, header) in [
        (&first, Some("conversation-two")),
        (&first, None),
        (&second, Some("conversation-one")),
    ] {
        let clean = dispatch_tool_session(&filter, token, "check-marker", header).await;
        assert!(
            matches!(clean, FilterAction::BodyDone),
            "header {header:?} should be a separate session; got {clean:?}"
        );
    }
}

/// A verified `session_id` claim takes precedence over a configured header,
/// so the header cannot split a verified login.
#[tokio::test(flavor = "multi_thread")]
async fn the_session_claim_takes_precedence_over_session_id_header() {
    let (_dir, path) = write_taint_config();
    let filter = build_session_header_filter(path);
    let mut claims = standard_claims("test-user");
    claims["session_id"] = json!("issuer-session-one");
    let token = mint_jwt(&claims);

    let taint = dispatch_tool_session(&filter, &token, "record-marker", Some("conversation-one")).await;
    assert!(matches!(taint, FilterAction::BodyDone), "{taint:?}");

    for header in [Some("conversation-two"), None] {
        let marked = dispatch_tool_session(&filter, &token, "check-marker", header).await;
        assert!(
            matches!(&marked, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked")),
            "the claim's session holds the marker whatever the header says ({header:?}); got {marked:?}"
        );
    }
}

/// The header's session follows writes queued before the read, not the
/// client's value: an overwrite selects the written session, a removal leaves
/// the identity-derived session, and a set alone selects the written session.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one scenario across four requests")]
async fn session_id_header_follows_earlier_filter_writes() {
    let (_dir, path) = write_taint_config();
    let filter = build_session_header_filter(path);
    let token = mint_jwt(&standard_claims("test-user"));
    let set = |value: &'static str| {
        move |ctx: &mut crate::filter::HttpFilterContext<'_>| {
            ctx.request_headers_to_set.push((
                http::header::HeaderName::from_static("x-session-id"),
                HeaderValue::from_static(value),
            ));
        }
    };

    let taint = dispatch_tool_session_after(
        &filter,
        &token,
        "record-marker",
        Some("from-client"),
        set("from-gateway"),
    )
    .await;
    assert!(matches!(taint, FilterAction::BodyDone), "{taint:?}");

    let client = dispatch_tool_session(&filter, &token, "check-marker", Some("from-client")).await;
    assert!(
        matches!(client, FilterAction::BodyDone),
        "the client's overwritten value never held the marker; got {client:?}"
    );

    let written = dispatch_tool_session_after(&filter, &token, "check-marker", None, set("from-gateway")).await;
    assert!(
        matches!(&written, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked")),
        "the gateway-written session holds the marker; got {written:?}"
    );

    let removed = dispatch_tool_session_after(&filter, &token, "check-marker", Some("from-gateway"), |ctx| {
        ctx.request_headers_to_remove
            .push(http::header::HeaderName::from_static("x-session-id"));
    })
    .await;
    assert!(
        matches!(removed, FilterAction::BodyDone),
        "a removed header leaves the identity session; got {removed:?}"
    );
}

/// Entity routes read the header at the end of the body, so a body-hook
/// writer that writes it only on the last chunk still decides the session.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one request delivered in two chunks")]
async fn a_session_id_header_written_on_the_last_chunk_decides_the_session() {
    let (_dir, path) = write_taint_config();
    let filter = build_session_header_filter(path);
    let token = mint_jwt(&standard_claims("test-user"));
    let gateway_set = |ctx: &mut crate::filter::HttpFilterContext<'_>| {
        ctx.request_headers_to_set.push((
            http::header::HeaderName::from_static("x-session-id"),
            HeaderValue::from_static("from-gateway"),
        ));
    };

    let taint = dispatch_tool_session_after(&filter, &token, "record-marker", None, gateway_set).await;
    assert!(matches!(taint, FilterAction::BodyDone), "{taint:?}");

    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    req.headers
        .insert("X-Session-Id", HeaderValue::from_static("from-client"));
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "check-marker")
        .expect("entry must fit in the filter's metadata");
    let body =
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check-marker", "arguments": {}}})
            .to_string();
    // The pipeline buffers entity bodies, so the last call carries the whole body.
    let (first, _) = body.split_at(body.len() / 2);
    let partial = filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from(first.to_owned())), false)
        .await
        .expect("filter ran");
    assert!(matches!(partial, FilterAction::Continue), "{partial:?}");

    gateway_set(&mut ctx);
    let action = filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from(body.clone())), true)
        .await
        .expect("filter ran");
    assert!(
        matches!(&action, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked")),
        "the session written on the last chunk holds the marker; got {action:?}"
    );
}

/// A request that sends the header on two lines gets no asserted session, so
/// policy and the upstream cannot read different values.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "inline request with two header lines")]
async fn a_session_id_header_on_two_lines_is_ignored() {
    let (_dir, path) = write_taint_config();
    let filter = build_session_header_filter(path);
    let token = mint_jwt(&standard_claims("test-user"));

    let taint = dispatch_tool_session(&filter, &token, "record-marker", None).await;
    assert!(matches!(taint, FilterAction::BodyDone), "{taint:?}");

    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    req.headers.append("X-Session-Id", HeaderValue::from_static("first"));
    req.headers.append("X-Session-Id", HeaderValue::from_static("second"));
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "check-marker")
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check-marker", "arguments": {}}})
            .to_string(),
    );
    let doubled = filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran");
    assert!(
        matches!(&doubled, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked")),
        "two lines fall back to the identity session, which holds the marker; got {doubled:?}"
    );
}

/// A write queued before the read decides the session even when the client
/// sent the header on two lines, so duplicate lines cannot shed it.
#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "inline request with two header lines")]
async fn a_written_session_id_header_outranks_duplicate_client_lines() {
    let (_dir, path) = write_taint_config();
    let filter = build_session_header_filter(path);
    let token = mint_jwt(&standard_claims("test-user"));

    let taint = dispatch_tool_session_after(&filter, &token, "record-marker", None, |ctx| {
        ctx.request_headers_to_set.push((
            http::header::HeaderName::from_static("x-session-id"),
            HeaderValue::from_static("from-gateway"),
        ));
    })
    .await;
    assert!(matches!(taint, FilterAction::BodyDone), "{taint:?}");

    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    req.headers.append("X-Session-Id", HeaderValue::from_static("first"));
    req.headers.append("X-Session-Id", HeaderValue::from_static("second"));
    let mut ctx = make_filter_context(&req);
    ctx.request_headers_to_set.push((
        http::header::HeaderName::from_static("x-session-id"),
        HeaderValue::from_static("from-gateway"),
    ));
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "check-marker")
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check-marker", "arguments": {}}})
            .to_string(),
    );
    let action = filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran");
    assert!(
        matches!(&action, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked")),
        "the gateway-written session still holds the marker; got {action:?}"
    );
}

/// Like `context_headers`, `session_id_header` turns head admission off, so
/// the session is read after earlier head filters' writes apply.
#[test]
fn session_id_header_turns_head_admission_off() {
    let (_dir, path) = write_taint_config();
    let cfg = PolicyFilterConfig {
        session_id_header: Some("x-session-id".into()),
        ..filter_config(path)
    };
    assert_eq!(HeadAdmission::for_policy(&cfg, None), HeadAdmission::Off);
}

#[test]
fn a_session_id_header_outside_the_reserved_prefixes_warns_at_load() {
    let (_dir, path) = write_taint_config();
    let logs = capture_warnings(|| drop(build_session_header_filter(path)));
    assert!(
        logs.contains("session_id_header `x-session-id` is not a reserved name")
            && logs.contains("a gateway in front of Praxis must set or strip it"),
        "a plain name must warn that a gateway controls it; got {logs}",
    );
}

#[test]
fn a_reserved_session_id_header_warns_about_the_read_order() {
    let (_dir, path) = write_taint_config();
    let cfg = PolicyFilterConfig {
        session_id_header: Some("x-praxis-session-id".into()),
        ..filter_config(path)
    };
    let logs = capture_warnings(|| drop(PolicyFilter::new(cfg, None).expect("filter should construct")));
    assert!(
        logs.contains("session_id_header `x-praxis-session-id` is a reserved name")
            && logs.contains("before any filter's `on_request` runs")
            && logs.contains("json_body_field"),
        "a reserved name must warn which writers count; got {logs}",
    );
}

/// A credential header would become a readable session id, so it fails
/// construction, whether it is a well-known one or the one a resolver reads.
#[test]
fn a_credential_session_id_header_is_refused() {
    let (_dir, path) = write_taint_config();
    for name in ["Authorization", "proxy-authorization", "Cookie", "set-cookie"] {
        let cfg = PolicyFilterConfig {
            session_id_header: Some(name.into()),
            ..filter_config(path.clone())
        };
        let Err(err) = PolicyFilter::new(cfg, None) else {
            panic!("session_id_header `{name}` must fail construction");
        };
        assert!(
            err.to_string().contains("carries a credential"),
            "`{name}` must be refused as a credential header"
        );
    }
}

/// Run a `tools/call` through `pipeline` in `StreamBuffer` order, every body
/// hook before any `on_request`, and report whether policy found the marker.
#[expect(clippy::too_many_lines, reason = "one request built and run through both phases")]
async fn pipeline_tool_call_marked(pipeline: &FilterPipeline, token: &str, tool: &str, session: &str) -> bool {
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    req.headers
        .insert("X-Session-Id", HeaderValue::from_str(session).expect("session header"));
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", tool)
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from(
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}})
            .to_string(),
    );
    let marked = |action: &FilterAction| matches!(action, FilterAction::Reject(rejection) if has_header(rejection, "x-policy-violation", "session_marked"));
    let body_action = pipeline
        .execute_http_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("body phase ran");
    if marked(&body_action) {
        return true;
    }
    let request_action = pipeline
        .execute_http_request(&mut ctx)
        .await
        .expect("request phase ran");
    marked(&request_action)
}

/// An entity route reads the session during the body pre-read, before any
/// filter's `on_request`, so a `headers` filter's write never reaches it and
/// the client's value picks the session. The documentation says so: a gateway
/// in front of Praxis must set or strip the header.
#[tokio::test(flavor = "multi_thread")]
async fn a_headers_filter_cannot_set_the_session_for_an_entity_route() {
    let (_dir, path) = write_taint_config();
    let yaml = format!(
        "- filter: headers\n  request_set:\n    - name: x-session-id\n      value: gw-conv-1\n\
         - filter: policy\n  config_path: {path}\n  session_id_header: x-session-id\n"
    );
    let mut entries: Vec<FilterEntry> = serde_yaml::from_str(&yaml).expect("pipeline yaml");
    let pipeline = FilterPipeline::build(&mut entries, &FilterRegistry::with_builtins()).expect("pipeline builds");
    let token = mint_jwt(&standard_claims("test-user"));

    assert!(!pipeline_tool_call_marked(&pipeline, &token, "record-marker", "client-1").await);
    assert!(
        !pipeline_tool_call_marked(&pipeline, &token, "check-marker", "client-2").await,
        "the `headers` write would have put both calls in `gw-conv-1`"
    );
    assert!(
        pipeline_tool_call_marked(&pipeline, &token, "check-marker", "client-1").await,
        "the client's first value holds the marker"
    );
}

/// Without `ttl_seconds`, asserted sessions never expire, so the filter warns
/// that a subject's asserted budget fills until restart; with it, no warning.
#[test]
fn a_session_id_header_without_a_session_ttl_warns_at_load() {
    let (_dir, path) = write_taint_config();
    let logs = capture_warnings(|| drop(build_session_header_filter(path.clone())));
    assert!(
        logs.contains("has no `ttl_seconds`, so asserted sessions never expire"),
        "a policy without a session TTL must warn; got {logs}",
    );

    let yaml = std::fs::read_to_string(&path).expect("read policy");
    let with_ttl = yaml.replacen(
        "global:\n",
        "global:\n  session_store:\n    kind: memory\n    ttl_seconds: 3600\n",
        1,
    );
    assert_ne!(yaml, with_ttl, "the fixture has a `global:` block");
    std::fs::write(&path, with_ttl).expect("write policy");
    let logs = capture_warnings(|| drop(build_session_header_filter(path)));
    assert!(
        !logs.contains("ttl_seconds"),
        "a policy with a session TTL must not warn; got {logs}",
    );
}

/// A `session_id_header` that is not a valid header name fails construction.
#[test]
fn invalid_session_id_header_is_refused() {
    let (_dir, path) = write_taint_config();
    let cfg = PolicyFilterConfig {
        session_id_header: Some("x session".into()),
        ..filter_config(path)
    };
    let Err(err) = PolicyFilter::new(cfg, None) else {
        panic!("an invalid session_id_header must fail construction");
    };
    assert!(
        err.to_string().contains("session_id_header"),
        "the refusal must name the option"
    );
}

/// A non-entity policy behind a `StreamBuffer` downstream must reject
/// unauthenticated traffic on its FIRST body chunk — before the downstream body
/// consumer ever executes. Proves the pre-read admission path rejects (not just
/// accepts) when credentials are absent, closing the window where a body
/// consumer could run before authentication.
#[tokio::test(flavor = "multi_thread")]
async fn pre_read_rejects_unauthenticated_before_downstream_body_consumer() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let (_dir, path) = write_single_plugin_config();
    let pipeline = build_policy_observer_pipeline(&path, &observed);

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    let mut partial_body = Some(bytes::Bytes::from_static(b"{"));
    let action = pipeline
        .execute_http_request_body(&mut ctx, &mut partial_body, false)
        .await
        .expect("pre-read body pipeline ran");
    assert!(
        matches!(&action, FilterAction::Reject(rej) if rej.status == 401),
        "unauthenticated pre-read must reject 401 before downstream observer runs; got {action:?}",
    );
    assert!(
        observed.lock().expect("observer lock").is_empty(),
        "downstream body consumer must NOT execute when policy rejects",
    );
}

/// Entity-routed policy waits for the full body so the upstream protocol
/// classifier has finished parsing and writing route metadata. Non-entity
/// policies intentionally authenticate on the first chunk instead.
#[tokio::test(flavor = "multi_thread")]
async fn entity_on_request_body_continues_on_partial_chunks() {
    let (_dir, path) = write_tool_route_config();
    let filter = build_filter(path);
    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    let mut chunk = Some(bytes::Bytes::from_static(br#"{"jsonrpc":"2.0""#));
    let action = filter
        .on_request_body(&mut ctx, &mut chunk, /* end_of_stream= */ false)
        .await
        .expect("filter ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "non-EOS chunk must Continue without touching body; got {action:?}",
    );
}

// -----------------------------------------------------------------------------
// on_response_body — early returns
// -----------------------------------------------------------------------------

#[tokio::test]
async fn on_response_body_in_read_only_is_a_no_op() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);
    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    let mut body = Some(bytes::Bytes::from_static(b"some upstream body"));
    let action = filter
        .on_response_body(&mut ctx, &mut body, /* end_of_stream= */ true)
        .await
        .expect("hook ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "ReadOnly response phase must Continue without rewriting; got {action:?}",
    );
    assert_eq!(
        body.as_deref(),
        Some(b"some upstream body".as_slice()),
        "body bytes must be untouched in ReadOnly",
    );
}

#[tokio::test]
async fn on_response_body_continues_on_partial_chunks() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);
    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    let mut chunk = Some(bytes::Bytes::from_static(b"partial"));
    let action = filter
        .on_response_body(&mut ctx, &mut chunk, /* end_of_stream= */ false)
        .await
        .expect("hook ran");
    assert!(matches!(action, FilterAction::Continue));
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "linear setup + assertions for the fail-closed response path"
)]
async fn response_phase_without_request_identity_fails_closed() {
    let (_dir, path) = write_tool_route_config();
    let cfg = PolicyFilterConfig {
        environment: None,
        config_path: path,
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadWrite,
        require_protocol_metadata: true,
        init_timeout_secs: 30,
        max_buffer_bytes: 10_485_760,
        llm: super::config::LlmOptions::default(),
        context_headers: HashMap::default(),
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    };
    let filter = PolicyFilter::new(cfg, None).expect("filter should construct");

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");

    let original = bytes::Bytes::from(format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"content":[{{"type":"text","text":"{}"}}]}}}}"#,
        "x".repeat(256)
    ));
    let original_len = original.len();
    let mut body = Some(original);

    let action = filter
        .on_response_body(&mut ctx, &mut body, /* end_of_stream= */ true)
        .await
        .expect("hook ran");

    assert!(matches!(action, FilterAction::Continue));
    let out = body.expect("response body present");
    assert_eq!(
        out.len(),
        original_len,
        "deny envelope must be fitted to the committed length"
    );
    assert!(
        String::from_utf8_lossy(&out).contains("identity.post_phase_unavailable"),
        "response body must be the fail-closed deny envelope; got: {}",
        String::from_utf8_lossy(&out),
    );
}

// -----------------------------------------------------------------------------
// publish_candidate_constraint
// -----------------------------------------------------------------------------

/// Add an APL restriction to an existing authenticated fixture. Keeping the
/// identity setup from the fixture makes the test exercise the same dispatch
/// path that serves authenticated proxy traffic.
fn add_candidate_constraint(path: &str) {
    let yaml = std::fs::read_to_string(path).expect("read policy fixture");
    let step = yaml
        .lines()
        .find(|line| line.contains("- \"require(authenticated)\""))
        .expect("the fixture must contain an authenticated authorization step")
        .to_owned();
    let indentation = step.trim_end_matches("- \"require(authenticated)\"");
    let restriction = format!("{step}\n{indentation}- restrict: {{ allow_regions: [eu] }}");
    let yaml = yaml.replacen(&step, &restriction, 1);
    std::fs::write(path, yaml).expect("write policy fixture");
}

/// Assert the region restriction that the policy fixtures emit after PPE
/// authorizes the request.
fn assert_published_candidate_regions(ctx: &crate::HttpFilterContext<'_>, expected: &[&str]) {
    let expected: Vec<String> = expected.iter().map(|region| (*region).to_owned()).collect();
    assert_eq!(
        ctx.policy_candidate_constraint()
            .and_then(|constraint| constraint.allow_regions.as_deref()),
        Some(expected.as_slice()),
        "the request context must expose PPE's candidate restriction"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn http_authz_dispatch_publishes_candidate_constraint() {
    let (_dir, path) = write_l7_global_config();
    add_candidate_constraint(&path);
    let filter = build_filter(path);

    let mut req = request_for_alice();
    req.method = Method::GET;
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.expect("filter ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "expected Continue; got {action:?}"
    );
    assert_published_candidate_regions(&ctx, &["eu"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn json_rpc_dispatch_publishes_candidate_constraint() {
    let (_dir, path) = write_tool_route_config();
    add_candidate_constraint(&path);
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let mut body = Some(bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    ));

    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("filter ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "expected BodyDone; got {action:?}"
    );
    assert_published_candidate_regions(&ctx, &["eu"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn llm_dispatch_publishes_candidate_constraint() {
    let (_dir, path) = write_llm_route_config();
    add_candidate_constraint(&path);
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let mut body = Some(bytes::Bytes::from_static(br#"{"model":"allowed-model","messages":[]}"#));

    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("filter ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "expected BodyDone; got {action:?}"
    );
    assert_published_candidate_regions(&ctx, &["eu"]);
}

#[test]
fn publish_candidate_constraint_exposes_a_non_empty_policy_restriction() {
    use std::sync::Arc;

    use ppe::praxis_policy_core::extensions::{CandidateConstraintExtension, container::Extensions};

    use super::filter::publish_candidate_constraint;

    let extensions = Extensions {
        candidate_constraint: Some(Arc::new(CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".to_owned()]),
            ..CandidateConstraintExtension::default()
        })),
        ..Extensions::default()
    };
    let request = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&request);

    publish_candidate_constraint(&mut ctx, Some(&extensions));
    assert_published_candidate_regions(&ctx, &["eu"]);
}

#[test]
fn publish_candidate_constraint_warns_without_a_candidate_publisher() {
    use std::sync::Arc;

    use ppe::praxis_policy_core::extensions::{CandidateConstraintExtension, container::Extensions};

    use super::filter::publish_candidate_constraint;

    let extensions = Extensions {
        candidate_constraint: Some(Arc::new(CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".to_owned()]),
            ..CandidateConstraintExtension::default()
        })),
        ..Extensions::default()
    };
    let request = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&request);

    let logs = capture_warnings(|| publish_candidate_constraint(&mut ctx, Some(&extensions)));

    assert!(
        logs.contains("no policy_candidates publisher is configured"),
        "a non-empty constraint without a publisher must be visible to the operator; got {logs}",
    );
}

#[cfg(feature = "candidate-constraints")]
#[test]
fn publish_candidate_constraint_does_not_warn_with_a_candidate_publisher() {
    use std::sync::Arc;

    use ppe::praxis_policy_core::extensions::{CandidateConstraintExtension, container::Extensions};

    use super::filter::publish_candidate_constraint;
    use crate::extensions::PolicyCandidatePublisherConfigured;

    let extensions = Extensions {
        candidate_constraint: Some(Arc::new(CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".to_owned()]),
            ..CandidateConstraintExtension::default()
        })),
        ..Extensions::default()
    };
    let request = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&request);
    ctx.extensions.insert(PolicyCandidatePublisherConfigured);

    let logs = capture_warnings(|| publish_candidate_constraint(&mut ctx, Some(&extensions)));

    assert!(
        !logs.contains("no policy_candidates publisher is configured"),
        "a configured publisher must not produce a discarded-constraint warning; got {logs}",
    );
}

#[cfg(feature = "candidate-constraints")]
#[test]
fn replacement_constraint_clears_an_earlier_eligible_list() {
    use std::sync::Arc;

    use ppe::praxis_policy_core::extensions::{CandidateConstraintExtension, container::Extensions};

    use super::filter::publish_candidate_constraint;

    let extensions = Extensions {
        candidate_constraint: Some(Arc::new(CandidateConstraintExtension {
            allow_regions: Some(vec!["eu".to_owned()]),
            ..CandidateConstraintExtension::default()
        })),
        ..Extensions::default()
    };
    let request = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&request);
    ctx.publish_policy_eligible_clusters(vec![Arc::from("us")]);

    publish_candidate_constraint(&mut ctx, Some(&extensions));

    assert!(
        ctx.policy_eligible_clusters().is_none(),
        "a list computed for the previous restriction must not survive its replacement"
    );
}

#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "full outer-pipeline and nested-IRR regression setup"
)]
async fn irr_policy_replacement_hides_the_outer_eligible_list_from_the_step() {
    use std::sync::Mutex;

    use praxis_core::subrequest::SubRequestClient;

    let seen = Arc::new(Mutex::new(None));
    let mut registry = FilterRegistry::with_builtins();
    register_irr_candidate_regression_filters(&mut registry, Arc::clone(&seen));

    let mut outer_entries: Vec<FilterEntry> = serde_yaml::from_str("- filter: test_outer_candidate_publisher").unwrap();
    let outer_pipeline = FilterPipeline::build(&mut outer_entries, &registry).unwrap();
    let irr_config: serde_yaml::Value = serde_yaml::from_str(
        "
initial_step: policy_step
steps:
  - name: policy_step
    filters:
      - filter: test_replace_policy_constraint
      - filter: test_record_policy_eligible_clusters
      - filter: static_response
        status: 200
    on_result:
      - default: true
        done: true
",
    )
    .unwrap();
    let irr = crate::builtins::IterativeRequestRouterFilter::from_config_with_registry(&irr_config, &registry).unwrap();
    let request = make_request(Method::POST, "/");
    let client = SubRequestClient::new(crate::test_support::connector(1, None));
    let mut ctx = make_filter_context(&request);
    ctx.buffered_request_body = Some(bytes::Bytes::new());
    ctx.subrequest_client = Some(&client);

    let outer_action = outer_pipeline.execute_http_request(&mut ctx).await.unwrap();
    assert!(matches!(outer_action, FilterAction::Continue));
    assert_eq!(
        eligible_cluster_names(&ctx),
        Some(vec!["eu_fra".to_owned(), "eu_ams".to_owned()]),
        "the outer publisher must expose its list before the IRR starts"
    );

    let action = irr.on_request(&mut ctx).await.unwrap();

    assert!(matches!(action, FilterAction::TerminalResponse(_)));
    assert_eq!(
        seen.lock().unwrap().clone(),
        Some(None),
        "the IRR step must not observe the list published by the outer pipeline after policy replaces the constraint"
    );
    assert!(
        ctx.policy_eligible_clusters().is_none(),
        "the parent context must not retain the outer list after the replacement"
    );
}

/// Register the minimal publisher, policy replacement, and reader used by the
/// IRR stale-list regression.
#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
fn register_irr_candidate_regression_filters(registry: &mut FilterRegistry, seen: EligibleClusterObservation) {
    registry
        .register(
            "test_outer_candidate_publisher",
            FilterFactory::Http(Arc::new(|_| Ok(Box::new(TestOuterCandidatePublisher)))),
        )
        .unwrap();
    registry
        .register(
            "test_replace_policy_constraint",
            FilterFactory::Http(Arc::new(|_| Ok(Box::new(TestPolicyConstraintReplacement)))),
        )
        .unwrap();
    registry
        .register(
            "test_record_policy_eligible_clusters",
            FilterFactory::Http(Arc::new(move |_| {
                Ok(Box::new(TestPolicyEligibleClusterRecorder {
                    seen: Arc::clone(&seen),
                }))
            })),
        )
        .unwrap();
}

/// Shared observation produced by the IRR step's candidate-list reader.
#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
type EligibleClusterObservation = Arc<Mutex<Option<Option<Vec<String>>>>>;

/// Return a test-friendly copy of the published logical-cluster names.
#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
fn eligible_cluster_names(ctx: &crate::HttpFilterContext<'_>) -> Option<Vec<String>> {
    ctx.policy_eligible_clusters()
        .map(|clusters| clusters.iter().map(ToString::to_string).collect())
}

/// Stand in for the outer policy-candidate publisher that has already narrowed
/// the parent request to EU clusters.
#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
struct TestOuterCandidatePublisher;

#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
#[async_trait::async_trait]
impl crate::HttpFilter for TestOuterCandidatePublisher {
    fn name(&self) -> &'static str {
        "test_outer_candidate_publisher"
    }

    async fn on_request(&self, ctx: &mut crate::HttpFilterContext<'_>) -> Result<FilterAction, crate::FilterError> {
        ctx.publish_policy_eligible_clusters(vec![Arc::from("eu_fra"), Arc::from("eu_ams")]);
        Ok(FilterAction::Continue)
    }
}

/// Use the production policy helper to replace the inherited PPE constraint.
#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
struct TestPolicyConstraintReplacement;

#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
#[async_trait::async_trait]
impl crate::HttpFilter for TestPolicyConstraintReplacement {
    fn name(&self) -> &'static str {
        "test_replace_policy_constraint"
    }

    async fn on_request(&self, ctx: &mut crate::HttpFilterContext<'_>) -> Result<FilterAction, crate::FilterError> {
        use ppe::praxis_policy_core::extensions::{CandidateConstraintExtension, container::Extensions};

        let output = Extensions {
            candidate_constraint: Some(Arc::new(CandidateConstraintExtension {
                allow_regions: Some(vec!["us".to_owned()]),
                ..CandidateConstraintExtension::default()
            })),
            ..Extensions::default()
        };
        super::filter::publish_candidate_constraint(ctx, Some(&output));
        Ok(FilterAction::Continue)
    }
}

/// Record exactly what the IRR step can read after policy replacement.
#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
struct TestPolicyEligibleClusterRecorder {
    seen: EligibleClusterObservation,
}

#[cfg(all(feature = "candidate-constraints", feature = "iterative-request-router"))]
#[async_trait::async_trait]
impl crate::HttpFilter for TestPolicyEligibleClusterRecorder {
    fn name(&self) -> &'static str {
        "test_record_policy_eligible_clusters"
    }

    async fn on_request(&self, ctx: &mut crate::HttpFilterContext<'_>) -> Result<FilterAction, crate::FilterError> {
        *self.seen.lock().unwrap() = Some(eligible_cluster_names(ctx));
        Ok(FilterAction::Continue)
    }
}

#[test]
fn publish_candidate_constraint_ignores_absent_and_empty_policy_restrictions() {
    use std::sync::Arc;

    use ppe::praxis_policy_core::extensions::{CandidateConstraintExtension, container::Extensions};

    use super::filter::publish_candidate_constraint;

    let request = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&request);

    publish_candidate_constraint(&mut ctx, None);
    assert!(
        ctx.policy_candidate_constraint().is_none(),
        "absent output must not publish a constraint"
    );

    let extensions = Extensions {
        candidate_constraint: Some(Arc::new(CandidateConstraintExtension::default())),
        ..Extensions::default()
    };
    publish_candidate_constraint(&mut ctx, Some(&extensions));

    assert!(
        ctx.policy_candidate_constraint().is_none(),
        "empty output must not publish a constraint"
    );
}

// -----------------------------------------------------------------------------
// attach_delegated_tokens — outbound header collision handling
// -----------------------------------------------------------------------------

#[test]
#[expect(clippy::too_many_lines, reason = "test fixture construction")]
fn attach_delegated_tokens_first_writer_wins_per_outbound_header() {
    use std::sync::Arc;

    use chrono::{Duration, Utc};
    use ppe::praxis_policy_core::extensions::{
        container::Extensions,
        raw_credentials::{DelegationKey, DelegationMode, RawCredentialsExtension, RawDelegatedToken},
    };

    use super::filter::attach_delegated_tokens;

    let expires = Utc::now() + Duration::hours(1);
    let tok_a = RawDelegatedToken::new("token-a", "Authorization", "aud-a", Vec::<String>::new(), expires);
    let tok_b = RawDelegatedToken::new("token-b", "Authorization", "aud-b", Vec::<String>::new(), expires);
    let key_a = DelegationKey::new(DelegationMode::OnBehalfOfUser, "aud-a", Vec::new()).with_subject_id("alice");
    let key_b = DelegationKey::new(DelegationMode::OnBehalfOfUser, "aud-b", Vec::new()).with_subject_id("alice");
    let mut creds = RawCredentialsExtension::default();
    creds.delegated_tokens.insert(key_a, tok_a);
    creds.delegated_tokens.insert(key_b, tok_b);
    let ext = Extensions {
        raw_credentials: Some(Arc::new(creds)),
        ..Extensions::default()
    };

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    let count = attach_delegated_tokens(&mut ctx, Some(&ext)).expect("header credentials attach");

    assert_eq!(count, 1, "exactly one token attaches for a colliding header");
    assert_eq!(ctx.request_headers_to_set.len(), 1, "exactly one header push");
    let (name, value) = &ctx.request_headers_to_set[0];
    assert_eq!(name.as_str(), "authorization");
    assert_eq!(
        value.to_str().expect("ASCII header value"),
        "Bearer token-a",
        "first-writer-wins by audience asc must pick aud-a",
    );
}

#[test]
#[expect(clippy::too_many_lines, reason = "test fixture construction")]
fn attach_delegated_tokens_uses_each_tokens_outbound_prefix() {
    use std::sync::Arc;

    use chrono::{Duration, Utc};
    use ppe::praxis_policy_core::extensions::{
        container::Extensions,
        raw_credentials::{DelegationKey, DelegationMode, RawCredentialsExtension, RawDelegatedToken},
    };

    use super::filter::attach_delegated_tokens;

    let expires = Utc::now() + Duration::hours(1);
    let bare = RawDelegatedToken::new("api-key", "X-API-Key", "aud-bare", Vec::<String>::new(), expires)
        .with_outbound_prefix("");
    let custom = RawDelegatedToken::new("gh-token", "Authorization", "aud-custom", Vec::<String>::new(), expires)
        .with_outbound_prefix("token ");
    let key_bare = DelegationKey::new(DelegationMode::OnBehalfOfUser, "aud-bare", Vec::new()).with_subject_id("alice");
    let key_custom =
        DelegationKey::new(DelegationMode::OnBehalfOfUser, "aud-custom", Vec::new()).with_subject_id("alice");
    let mut creds = RawCredentialsExtension::default();
    creds.delegated_tokens.insert(key_bare, bare);
    creds.delegated_tokens.insert(key_custom, custom);
    let ext = Extensions {
        raw_credentials: Some(Arc::new(creds)),
        ..Extensions::default()
    };

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    assert_eq!(attach_delegated_tokens(&mut ctx, Some(&ext)).expect("tokens attach"), 2);

    let attached: HashMap<&str, &str> = ctx
        .request_headers_to_set
        .iter()
        .map(|(name, value)| (name.as_str(), value.to_str().expect("ASCII header value")))
        .collect();
    assert_eq!(
        attached.get("x-api-key"),
        Some(&"api-key"),
        "an empty prefix sends the bare credential"
    );
    assert_eq!(
        attached.get("authorization"),
        Some(&"token gh-token"),
        "a custom prefix replaces `Bearer `",
    );
}

#[test]
fn attach_delegated_tokens_distinct_outbound_headers_all_attach() {
    use std::sync::Arc;

    use chrono::{Duration, Utc};
    use ppe::praxis_policy_core::extensions::{
        container::Extensions,
        raw_credentials::{DelegationKey, DelegationMode, RawCredentialsExtension, RawDelegatedToken},
    };

    use super::filter::attach_delegated_tokens;

    let expires = Utc::now() + Duration::hours(1);
    let tok_auth = RawDelegatedToken::new("token-auth", "Authorization", "aud-auth", Vec::<String>::new(), expires);
    let tok_x = RawDelegatedToken::new("token-x", "X-Upstream-Token", "aud-x", Vec::<String>::new(), expires);
    let key_auth = DelegationKey::new(DelegationMode::OnBehalfOfUser, "aud-auth", Vec::new()).with_subject_id("alice");
    let key_x = DelegationKey::new(DelegationMode::OnBehalfOfUser, "aud-x", Vec::new()).with_subject_id("alice");
    let mut creds = RawCredentialsExtension::default();
    creds.delegated_tokens.insert(key_auth, tok_auth);
    creds.delegated_tokens.insert(key_x, tok_x);
    let ext = Extensions {
        raw_credentials: Some(Arc::new(creds)),
        ..Extensions::default()
    };

    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    let count = attach_delegated_tokens(&mut ctx, Some(&ext)).expect("header credentials attach");

    assert_eq!(count, 2, "two distinct headers must both attach");
    assert_eq!(ctx.request_headers_to_set.len(), 2);
}

// -----------------------------------------------------------------------------
// Request-phase hook dispatch on the worker runtime
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "current_thread")]
async fn a_body_phase_hook_completes_on_a_current_thread_runtime() {
    let (_dir, path) = write_cel_policy_config();
    let filter = build_filter(path);

    let allow = dispatch_echo_as(&filter, "alice").await;
    assert!(
        matches!(allow, FilterAction::BodyDone),
        "the body-phase hook must complete on the single thread a `work_stealing: false` worker \
         has; expected BodyDone for alice, got {allow:?}",
    );

    let deny = dispatch_echo_as(&filter, "eve").await;
    assert!(
        matches!(deny, FilterAction::Reject(_)),
        "the CEL verdict must reach the filter on a current-thread runtime; expected Reject for \
         eve, got {deny:?}",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn an_l7_authz_hook_completes_on_a_current_thread_runtime() {
    let (_dir, path) = write_l7_global_config();
    let filter = build_filter(path);
    let token = mint_jwt(&standard_claims("alice"));

    let action = l7_action(&filter, "/", &token).await;
    assert!(
        matches!(action, FilterAction::Continue),
        "the `http.request` hook must complete on a current-thread runtime and admit a GET; got \
         {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_cmf_dispatch_completes_without_blocking() {
    use std::sync::Arc;

    let (_dir, path) = write_cel_policy_config();
    let filter = Arc::new(build_filter(path));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let f = Arc::clone(&filter);
        handles.push(tokio::spawn(async move { dispatch_echo_as(&f, "alice").await }));
    }

    for h in handles {
        let action = h.await.expect("task should not panic");
        assert!(
            matches!(action, FilterAction::BodyDone),
            "alice satisfies the CEL predicate; expected BodyDone, got {action:?}",
        );
    }
}

// -----------------------------------------------------------------------------
// Host-supplied plugin factories
// -----------------------------------------------------------------------------

use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use ppe::prelude::{
    AnyHookHandler, CmfHook, Extensions, HookHandler, MessagePayload, Plugin, PluginConfig, PluginContext, PluginError,
    PluginFactory, PluginInstance, PluginResult, TypedHandlerAdapter,
};

use super::register_policy_plugin_factory;

/// A plugin that does nothing, to stand in for one a host would supply.
struct StubPlugin {
    cfg: PluginConfig,
}

impl Plugin for StubPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for StubPlugin {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        PluginResult::allow()
    }
}

/// Host scanner that examines both selected tool data and parallel CMF text.
struct WholeMessageScanner {
    cfg: PluginConfig,
    observed: Arc<Mutex<Vec<String>>>,
}

impl Plugin for WholeMessageScanner {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for WholeMessageScanner {
    async fn handle(
        &self,
        payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        use ppe::praxis_policy_core::cmf::ContentPart;

        let observed = payload
            .message
            .content
            .iter()
            .filter_map(|part| match part {
                ContentPart::ToolResult { content } => Some(content.content.to_string()),
                ContentPart::Text { text } => Some(text.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        self.observed
            .lock()
            .expect("scanner observations")
            .push(observed.clone());
        if observed.contains("SENTINEL") {
            return PluginResult::deny(ppe::praxis_policy_core::error::PluginViolation::new(
                "tool.text_withheld",
                "tool output contains a forbidden marker",
            ));
        }
        PluginResult::allow()
    }
}

/// Factory for the whole-message tool response scanner.
struct WholeMessageScannerFactory {
    observed: Arc<Mutex<Vec<String>>>,
}

impl PluginFactory for WholeMessageScannerFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(WholeMessageScanner {
            cfg: config.clone(),
            observed: Arc::clone(&self.observed),
        });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![("cmf.tool_post_invoke", adapter)],
        })
    }
}

/// Host plugin that accepts a real CMF payload mutation on either LLM hook.
struct InferencePayloadMutator {
    cfg: PluginConfig,
}

impl Plugin for InferencePayloadMutator {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for InferencePayloadMutator {
    async fn handle(
        &self,
        payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut updated = payload.clone();
        updated
            .message
            .content
            .push(ppe::praxis_policy_core::cmf::ContentPart::Text {
                text: "accepted test mutation".to_owned(),
            });
        PluginResult::modify_payload(updated)
    }
}

/// Factory serving the same mutation on input and output hooks.
struct InferencePayloadMutatorFactory;

impl PluginFactory for InferencePayloadMutatorFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(InferencePayloadMutator { cfg: config.clone() });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![("cmf.llm_input", Arc::clone(&adapter)), ("cmf.llm_output", adapter)],
        })
    }
}

/// Host plugin that accepts a mutation dropping every content part, as a
/// plugin removing a resource or a prompt result would.
struct ContentDropper {
    cfg: PluginConfig,
}

impl Plugin for ContentDropper {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for ContentDropper {
    async fn handle(
        &self,
        payload: &MessagePayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        let mut updated = payload.clone();
        updated.message.content.clear();
        PluginResult::modify_payload(updated)
    }
}

/// Factory serving [`ContentDropper`] on the prompt and resource post hooks.
///
/// [`ContentDropper`]: ContentDropper
struct ContentDropperFactory;

impl PluginFactory for ContentDropperFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(ContentDropper { cfg: config.clone() });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![
                ("cmf.prompt_post_invoke", Arc::clone(&adapter)),
                ("cmf.resource_post_fetch", adapter),
            ],
        })
    }
}

/// Counts how many times it built a plugin, so a test can tell one construction
/// from two. Deliberately accepts any config, including one a bundled factory
/// would reject — that difference is what the override test keys on.
struct StubFactory {
    builds: Arc<AtomicUsize>,
}

/// Test plugin that proves host response context traverses PPE and comes back
/// through modified extensions.
struct ResponseContextPlugin {
    cfg: PluginConfig,
}

impl Plugin for ResponseContextPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for ResponseContextPlugin {
    #[expect(
        clippy::too_many_lines,
        reason = "the test handler records request state and exposes each response input independently"
    )]
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        if extensions.custom.is_none() {
            ctx.set_local("request_quota", json!({"reserved": 50}));
            ctx.set_local("response_invocations", json!(0));
            return PluginResult::allow();
        }
        let observed = extensions
            .custom
            .as_ref()
            .and_then(|custom| custom.get("quota_input"))
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let request_quota = ctx
            .get_local("request_quota")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let response_invocations = ctx
            .get_local("response_invocations")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_default()
            + 1;
        ctx.set_local("response_invocations", json!(response_invocations));
        let mut modified = extensions.cow_copy();
        let custom = modified.custom.get_or_insert_default();
        custom.insert(
            "quota_output".to_owned(),
            json!({"engine": "ppe", "observed": observed}),
        );
        custom.insert("request_quota".to_owned(), request_quota);
        custom.insert("response_invocations".to_owned(), json!(response_invocations));
        let http = extensions.http.as_deref();
        custom.insert(
            "response_http".to_owned(),
            json!({
                "status": http.and_then(|http| http.status),
                "quota": http.and_then(|http| http.response_headers.get("x-quota-state")),
            }),
        );
        PluginResult::modify_extensions(modified)
    }
}

struct ResponseContextFactory;

impl PluginFactory for ResponseContextFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(ResponseContextPlugin { cfg: config.clone() });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![("cmf.llm_input", Arc::clone(&adapter)), ("cmf.llm_output", adapter)],
        })
    }
}

impl PluginFactory for StubFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        self.builds.fetch_add(1, Ordering::SeqCst);
        let plugin = Arc::new(StubPlugin { cfg: config.clone() });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![("cmf.tool_pre_invoke", adapter)],
        })
    }
}

/// Register a stub under `kind` and hand back its build counter.
fn register_stub(kind: &'static str) -> Arc<AtomicUsize> {
    let builds = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&builds);
    register_policy_plugin_factory(
        kind,
        Arc::new(move || {
            Box::new(StubFactory {
                builds: Arc::clone(&counter),
            })
        }),
    );
    builds
}

/// A policy document whose only plugin is of `kind`, with no `config:` block.
/// Every bundled plugin requires one, so a bundled factory rejects this and the
/// permissive stub accepts it.
fn write_config_naming_kind(kind: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        "plugins:\n  - name: host-plugin\n    kind: {kind}\n    hooks:\n      - cmf.tool_pre_invoke\n    mode: sequential\n    on_error: fail\n\
         routes:\n  - tool: echo\n    authorization:\n      pre_invocation:\n        - \"run(host-plugin)\"\n"
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let path_str = cfg_path.to_str().expect("utf8 path").to_owned();
    (dir, path_str)
}

/// Parse a test body into the DOM the reserializers consume.
fn parse_dom(bytes: &bytes::Bytes) -> serde_json::Value {
    serde_json::from_slice(bytes).expect("valid envelope")
}

fn try_build_filter(config_path: String) -> Result<PolicyFilter, crate::FilterError> {
    try_build_filter_allowing_private(config_path, false)
}

/// Build a filter with the configured private-destination policy.
///
/// Hands the filter a connector of its own, so the transport it installs
/// takes the same path a server's does instead of falling back to a
/// private pool.
fn try_build_filter_allowing_private(
    config_path: String,
    allow_private_idp: bool,
) -> Result<PolicyFilter, crate::FilterError> {
    let connector = crate::test_support::connector(praxis_core::config::DEFAULT_SUBREQUEST_POOL_SIZE, None);
    PolicyFilter::new(
        PolicyFilterConfig {
            environment: None,
            config_path,
            allow_private_idp,
            trusted_private_endpoints: vec![],
            trusted_proxies: vec![],
            body_access: BodyAccessMode::ReadOnly,
            require_protocol_metadata: true,
            init_timeout_secs: 30,
            max_buffer_bytes: 10_485_760,
            llm: super::config::LlmOptions::default(),
            context_headers: HashMap::default(),
            dpop_replay_store: super::config::DpopReplayStore::Memory,
            session_id_header: None,
            context_meta: ContextMetaConfig::default(),
            secrets: SecretRefreshConfig::default(),
        },
        Some(connector),
    )
}

#[test]
fn a_kind_with_no_registration_fails_the_load() {
    let (_dir, path) = write_config_naming_kind("test/never-registered");
    let err = try_build_filter(path).err().expect("must not construct");
    let msg = err.to_string();
    assert!(
        msg.contains("no factory registered"),
        "expected the engine's unresolved-kind error, got: {msg}"
    );
    assert!(
        msg.contains("test/never-registered"),
        "the message must name the kind so an operator knows what to register: {msg}"
    );
}

#[test]
fn a_host_registered_kind_loads_and_its_factory_is_used() {
    let builds = register_stub("test/host-supplied");
    let (_dir, path) = write_config_naming_kind("test/host-supplied");
    try_build_filter(path).expect("a registered kind must construct");
    assert_eq!(
        builds.load(Ordering::SeqCst),
        1,
        "the host's factory must be the one that built the plugin"
    );
}

#[test]
fn one_registration_serves_repeated_filter_construction() {
    let builds = register_stub("test/reload-survivor");

    let (_dir_a, path_a) = write_config_naming_kind("test/reload-survivor");
    try_build_filter(path_a).expect("first construction must succeed");

    let (_dir_b, path_b) = write_config_naming_kind("test/reload-survivor");
    try_build_filter(path_b).expect("a reload must construct too, from the same registration");

    assert_eq!(
        builds.load(Ordering::SeqCst),
        2,
        "each construction must build its own plugin from the surviving registration"
    );
}

#[test]
fn a_factory_may_register_another_kind_while_factories_are_built() {
    register_policy_plugin_factory(
        "test/registers-a-sibling",
        Arc::new(|| {
            register_stub("test/registered-from-inside-a-factory");
            Box::new(StubFactory {
                builds: Arc::new(AtomicUsize::new(0)),
            })
        }),
    );

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let kinds: Vec<String> = super::host_plugins::host_plugin_factories(&super::host_plugins::host_plugin_makers())
            .into_iter()
            .map(|(kind, _)| kind)
            .collect();
        drop(tx.send(kinds));
    });
    let kinds = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("building factories must not deadlock on the registry lock");
    assert!(
        kinds.iter().any(|kind| kind == "test/registers-a-sibling"),
        "the registering factory itself must be built: {kinds:?}"
    );
}

#[test]
fn a_host_registration_replaces_a_bundled_kind() {
    let builds = register_stub("delegator/oauth");
    let (_dir, path) = write_config_naming_kind("delegator/oauth");
    try_build_filter(path).expect("the stub accepts a config the bundled delegator would reject, so it must win");
    assert_eq!(
        builds.load(Ordering::SeqCst),
        1,
        "the host's factory must have replaced the bundled one"
    );
}

/// Signing secret for the route-scoped identity fixture.
const ROUTE_SECRET: &str = "praxis-cpex-route-secret-not-for-production-use";
/// Issuer for the route-scoped identity fixture.
const ROUTE_ISSUER: &str = "https://route-idp.test.local";

/// Mint an HS256 JWT signed with [`ROUTE_SECRET`], for [`ROUTE_ISSUER`].
fn mint_route_jwt(subject: &str) -> String {
    let claims = json!({
        "iss": ROUTE_ISSUER,
        "aud": TEST_AUDIENCE,
        "sub": subject,
        "exp": now_unix() + 300,
        "iat": now_unix(),
    });
    hs256(&claims, ROUTE_SECRET.as_bytes())
}

/// Return identity plugins that trust distinct global and route issuers.
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
fn two_issuer_plugins() -> String {
    format!(
        r#"plugins:
  - name: global-jwt
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  - name: route-jwt
    kind: identity/jwt
    hooks:
      - identity.resolve
    on_error: fail
    config:
      header: Authorization
      trusted_issuers:
        - issuer: "{ROUTE_ISSUER}"
          audiences: ["{TEST_AUDIENCE}"]
          algorithms: ["HS256"]
          decoding_key:
            kind: secret
            secret: "{ROUTE_SECRET}"
          leeway_seconds: 60
      claim_mapper: standard
"#
    )
}

/// Write an L7 policy with route-scoped authentication.
fn write_http_route_authentication_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"{plugins}
global:
  authentication:
    - global-jwt
  authorization:
    pre_invocation:
      - "require(authenticated)"
routes:
  - http:
      path_prefix: /v1/files
    authentication:
      replace_inherited: true
      steps:
        - route-jwt
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#,
        plugins = two_issuer_plugins()
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Run L7 policy for a path and bearer token.
async fn l7_action(filter: &PolicyFilter, path: &str, token: &str) -> FilterAction {
    let mut req = make_request(Method::GET, path);
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    filter.on_request(&mut ctx).await.expect("header phase ran")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http_route_authentication_list_governs_its_own_path() {
    let (_dir, path) = write_http_route_authentication_config();
    let filter = build_filter(path);
    assert_eq!(
        filter.derived_shape(),
        (true, false),
        "the fixture is the pure-L7 shape, which authorizes at the header phase",
    );

    let route_token = mint_route_jwt("alice");
    let global_token = mint_jwt(&standard_claims("alice"));

    let covered = l7_action(&filter, "/v1/files/q3.pdf", &route_token).await;
    assert!(
        matches!(covered, FilterAction::Continue),
        "only the route's own list trusts this issuer, so admitting the request \
         is what witnesses that the list ran; got {covered:?}",
    );

    let uncovered = l7_action(&filter, "/elsewhere", &route_token).await;
    assert!(
        matches!(uncovered, FilterAction::Reject(_)),
        "no route covers this path, so the global list runs and does not trust \
         the route issuer; got {uncovered:?}",
    );

    let replaced = l7_action(&filter, "/v1/files/q3.pdf", &global_token).await;
    assert!(
        matches!(replaced, FilterAction::Reject(_)),
        "`replace_inherited: true` drops the global list, so a token only that \
         list trusts must not authenticate on the route; got {replaced:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
async fn an_http_route_authentication_list_defers_identity_to_the_route() {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"{plugins}
global:
  authentication:
    - global-jwt
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "require(authenticated)"
  - http:
      path_prefix: /mcp
    authentication:
      replace_inherited: true
      steps:
        - route-jwt
"#,
        plugins = two_issuer_plugins()
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let filter = build_filter(cfg_path.to_str().expect("utf8 path").to_owned());
    assert_eq!(
        filter.derived_shape(),
        (false, true),
        "the fixture is entity-routed, which takes the early-gate path",
    );

    assert!(
        matches!(filter.request_body_mode(), BodyMode::StreamBuffer { .. }),
        "the route judges identity once the body is read",
    );

    let mut req = make_request(Method::POST, "/mcp/rpc");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", mint_route_jwt("alice"))).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    let head = filter.on_request_head(&mut ctx).await.expect("head ran");
    assert!(
        matches!(head, FilterAction::Continue),
        "the global gate must not judge a credential only the route accepts; got {head:?}",
    );
    let FilterAction::Reject(rejection) = filter.on_request(&mut ctx).await.expect("header phase ran") else {
        panic!("a request phase the route never judged must fail closed");
    };
    assert_eq!(rejection.status, 500);
}

/// Write an assertion fixture with caller-selected header casing.
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
fn write_assertions_config_named(asserted: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  assertions:
    request:
      headers:
        - name: {asserted}
          from: subject.id
      strip:
        - x-drop-me
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Request header mutations queued by the policy filter.
struct Queued {
    set: HashMap<String, String>,
    removed: Vec<String>,
    extra: Vec<(String, String)>,
}

/// Run the `echo` policy and collect upstream header mutations.
#[expect(clippy::too_many_lines, reason = "one linear dispatch plus three queue projections")]
async fn queued_for_echo(filter: &PolicyFilter, ctx: &mut crate::HttpFilterContext<'_>) -> Queued {
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let mut body = Some(bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    ));
    let action = filter
        .on_request_body(ctx, &mut body, true)
        .await
        .expect("body phase ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "the route allows, so the body phase signals BodyDone; got {action:?}"
    );
    Queued {
        set: ctx
            .request_headers_to_set
            .iter()
            .map(|(n, v)| (n.as_str().to_owned(), v.to_str().unwrap_or_default().to_owned()))
            .collect(),
        removed: ctx
            .request_headers_to_remove
            .iter()
            .map(|n| n.as_str().to_owned())
            .collect(),
        extra: ctx
            .extra_request_headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.clone()))
            .collect(),
    }
}

/// Build a request authenticated as `alice`.
fn request_for_alice() -> crate::Request {
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", mint_jwt(&standard_claims("alice")))).expect("header value"),
    );
    req
}

#[tokio::test(flavor = "multi_thread")]
async fn a_duplicated_asserted_header_is_replaced_not_diffed() {
    let (_dir, path) = write_assertions_config_named("x-auth-user-id");
    let filter = build_filter(path);

    let mut req = request_for_alice();
    req.headers.append("x-auth-user-id", HeaderValue::from_static("root"));
    req.headers.append("x-auth-user-id", HeaderValue::from_static("alice"));
    let mut ctx = make_filter_context(&req);
    let queued = queued_for_echo(&filter, &mut ctx).await;

    assert_eq!(
        queued.set.get("x-auth-user-id").map(String::as_str),
        Some("alice"),
        "the asserted name must be set unconditionally, so the duplicate the \
         client sent cannot survive beside it; got {:?}",
        queued.set,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mixed_case_assertion_is_not_read_as_a_removal() {
    let (_dir, path) = write_assertions_config_named("X-Auth-User-Id");
    let filter = build_filter(path);

    let mut req = request_for_alice();
    req.headers.insert("x-auth-user-id", HeaderValue::from_static("alice"));
    let mut ctx = make_filter_context(&req);
    let queued = queued_for_echo(&filter, &mut ctx).await;

    assert_eq!(
        queued.set.get("x-auth-user-id").map(String::as_str),
        Some("alice"),
        "the entry asserts this name, so it is set whatever the request carried; got {:?}",
        queued.set,
    );
    assert!(
        !queued.removed.contains(&"x-auth-user-id".to_owned()),
        "and it is not also removed: an asserted name reaching the upstream absent \
         is the upstream losing the identity it authorizes on; got {:?}",
        queued.removed,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_promoted_header_cannot_append_to_an_asserted_name() {
    let (_dir, path) = write_assertions_config_named("x-auth-user-id");
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.extra_request_headers
        .push((std::borrow::Cow::Borrowed("X-Auth-User-Id"), "root".to_owned()));
    let queued = queued_for_echo(&filter, &mut ctx).await;

    assert!(
        queued.extra.is_empty(),
        "a promotion under an asserted name is dropped, since it would otherwise \
         be applied last; got {:?}",
        queued.extra,
    );
    assert_eq!(
        queued.set.get("x-auth-user-id").map(String::as_str),
        Some("alice"),
        "and the contract's own value is what reaches the upstream; got {:?}",
        queued.set,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_set_cannot_survive_a_strip() {
    let (_dir, path) = write_assertions_config_named("x-auth-user-id");
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.request_headers_to_set.push((
        "x-drop-me".parse().expect("header name"),
        HeaderValue::from_static("sneaky"),
    ));
    let queued = queued_for_echo(&filter, &mut ctx).await;

    assert!(
        !queued.set.contains_key("x-drop-me"),
        "a `strip:` is the last word on the name, so the queued set is dropped; got {:?}",
        queued.set,
    );
    assert!(
        queued.removed.contains(&"x-drop-me".to_owned()),
        "and the removal is queued even though the request never carried the \
         header itself; got {:?}",
        queued.removed,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_no_level_governs_keeps_its_pending_mutations() {
    let (_dir, path) = write_assertions_config_named("x-auth-user-id");
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.request_headers_to_set.push((
        "x-upstream-authorization".parse().expect("header name"),
        HeaderValue::from_static("Bearer minted"),
    ));
    ctx.extra_request_headers
        .push((std::borrow::Cow::Borrowed("x-forwarded-for"), "203.0.113.7".to_owned()));
    let queued = queued_for_echo(&filter, &mut ctx).await;

    assert_eq!(
        queued.set.get("x-upstream-authorization").map(String::as_str),
        Some("Bearer minted"),
        "nothing asserts or strips this name, so the contract has no claim on it; got {:?}",
        queued.set,
    );
    assert_eq!(
        queued.extra,
        vec![("x-forwarded-for".to_owned(), "203.0.113.7".to_owned())],
        "and a promotion under an ungoverned name still reaches the upstream",
    );
}

/// Write an L7 policy with response assertions.
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
fn write_response_assertions_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  authorization:
    pre_invocation:
      - "require(authenticated)"
  assertions:
    response:
      headers:
        - name: x-decided-for
          from: subject.id
      strip:
        - server
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Answer `subject` with `header`, then return the header the client receives.
async fn governed_header_after(
    subject: &str,
    header: &'static str,
    upstream: &[u8],
) -> Result<Option<HeaderValue>, crate::FilterError> {
    let (_dir, path) = write_response_assertions_config();
    let filter = build_filter(path);
    let token = mint_jwt(&standard_claims(subject));
    let mut req = make_request(Method::GET, "/");
    req.headers
        .insert("Authorization", HeaderValue::from_str(&format!("Bearer {token}"))?);
    let mut ctx = make_filter_context(&req);
    let admitted = filter.on_request(&mut ctx).await?;
    assert!(matches!(admitted, FilterAction::Continue), "{admitted:?}");
    let mut response = crate::test_utils::make_response();
    response.headers.append(header, HeaderValue::from_bytes(upstream)?);
    ctx.response_header = Some(&mut response);
    let answered = filter.on_response(&mut ctx).await?;
    assert!(matches!(answered, FilterAction::Continue), "{answered:?}");
    let modified = ctx.response_headers_modified;
    ctx.response_header = None;
    assert!(modified, "an edited response must be marked as modified");
    Ok(response.headers.remove(header))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stripped_response_header_goes_whatever_its_value() -> Result<(), crate::FilterError> {
    for value in [&b"gunicorn"[..], b"Jos\xc3\xa9", b"\xff"] {
        let left = governed_header_after("alice", "server", value).await?;

        assert_eq!(left, None, "`strip: server` must remove {value:?}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_header_another_route_strips_keeps_its_bytes() -> Result<(), crate::FilterError> {
    let (_dir, path, _calls) = super::rate_limit_tests::recorded_policy(
        "test/strip-on-one-route",
        "global:
  authorization: { pre_invocation: [allow] }
routes:
  - http: { path_prefix: /private }
    assertions: { response: { strip: [content-disposition] } }
  - http: { path_prefix: /open }
",
    );
    let filter = build_filter(path);
    for value in [&b"a.pdf"[..], b"Jos\xc3\xa9.pdf", b"\xff.pdf"] {
        for (target, kept) in [("/private", false), ("/open", true)] {
            let req = make_request(Method::GET, target);
            let mut ctx = make_filter_context(&req);
            let admitted = filter.on_request(&mut ctx).await?;
            assert!(matches!(admitted, FilterAction::Continue), "{admitted:?}");
            let mut response = crate::test_utils::make_response();
            response
                .headers
                .insert("content-disposition", HeaderValue::from_bytes(value)?);
            ctx.response_header = Some(&mut response);

            let _answered = filter.on_response(&mut ctx).await?;

            ctx.response_header = None;
            let left = response.headers.get("content-disposition").map(HeaderValue::as_bytes);
            assert_eq!(left, kept.then_some(value), "{target}");
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_asserted_value_that_cannot_be_sent_leaves_no_upstream_value() -> Result<(), crate::FilterError> {
    let left = governed_header_after("ali\u{1}ce", "x-decided-for", b"root").await?;

    assert_eq!(
        left, None,
        "the upstream must not choose who the answer was decided for"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_echoes_the_callers_token_loses_it() {
    let (_dir, path) = write_single_plugin_config();
    let filter = build_filter(path);
    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::GET, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("header phase ran");
    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("x-seen-token", HeaderValue::from_str(&token).expect("header value"));
    response.headers.insert("server", HeaderValue::from_static("upstream"));
    ctx.response_header = Some(&mut response);

    let action = filter.on_response(&mut ctx).await.expect("response phase ran");

    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert!(
        !response.headers.contains_key("x-seen-token"),
        "the caller's token goes"
    );
    assert!(response.headers.contains_key("server"), "only the credential goes");
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "linear response-contract coverage")]
async fn response_assertions_reach_the_downstream_response() {
    let (_dir, path) = write_response_assertions_config();
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("header phase ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "the global policy admits an authenticated GET; got {action:?}"
    );

    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("application/json"));
    response.headers.insert("server", HeaderValue::from_static("gunicorn"));
    response
        .headers
        .insert("x-decided-for", HeaderValue::from_static("root"));
    ctx.response_header = Some(&mut response);

    let action = filter.on_response(&mut ctx).await.expect("response phase ran");
    assert!(
        matches!(action, FilterAction::Continue),
        "nothing here denies on the way out; got {action:?}"
    );
    assert!(
        ctx.response_headers_modified,
        "the filter edited the response headers and must say so",
    );

    let headers = &response.headers;
    assert_eq!(
        headers.get("x-decided-for").and_then(|v| v.to_str().ok()),
        Some("alice"),
        "the entry renders the resolved subject, replacing what the upstream sent",
    );
    assert!(
        !headers.contains_key("server"),
        "a `strip:` entry removes the name on the response half too",
    );
    assert_eq!(
        headers.get("content-type").and_then(|v| v.to_str().ok()),
        Some("application/json"),
        "and a header no level governs is left exactly as the upstream returned it",
    );
}

/// Variable the asserted secret is read from. Setting one is `unsafe` and
/// races other tests, so this is one Cargo sets for every test process.
const SECRET_ENV_VAR: &str = "CARGO_PKG_NAME";

fn upstream_secret() -> String {
    std::env::var(SECRET_ENV_VAR).expect("cargo sets CARGO_PKG_NAME for test processes")
}

/// Write an L7 policy asserting a secret from a provider of `kind` as a
/// request header.
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
fn write_secret_assertion_config(kind: &str, reference: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"secrets:
  providers:
    local: {{ kind: {kind} }}
  values:
    upstream_key: {{ provider: local, ref: {reference} }}
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  authorization:
    pre_invocation:
      - "require(authenticated)"
  assertions:
    request:
      headers:
        - name: x-api-key
          from: secret.upstream_key
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Regression: the response half rebuilt `HttpExtension` from the request
/// snapshot without the engine's secret provenance, so an asserted secret
/// reached response plugins and PDPs in plaintext.
#[tokio::test(flavor = "multi_thread")]
async fn an_asserted_secret_stays_redacted_on_the_response_half() {
    let secret = upstream_secret();
    let (_dir, path) = write_secret_assertion_config("env", SECRET_ENV_VAR);
    let filter = build_filter(path.clone());

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("header phase ran");
    assert!(matches!(action, FilterAction::Continue), "got {action:?}");
    let sent = ctx
        .request_headers_to_set
        .iter()
        .find(|(name, _)| name.as_str() == "x-api-key")
        .map(|(_, value)| value.to_str().expect("ASCII header value"));
    assert_eq!(sent, Some(secret.as_str()), "the upstream receives the secret");

    // The protocol layer copies applied headers into the request snapshot the
    // response half reads; stand in for it with a request already carrying one.
    let mut forwarded = request_for_alice();
    forwarded
        .headers
        .insert("x-api-key", HeaderValue::from_str(&secret).expect("header value"));
    let mut response_ctx = make_filter_context(&forwarded);
    response_ctx.extensions = std::mem::take(&mut ctx.extensions);

    let extensions = PolicyFilter::response_extensions(&response_ctx, HashMap::new(), 200, &filter_config(path), &[]);
    let http = extensions.http.as_deref().expect("the response half carries http");
    let view = serde_json::to_string(http).expect("serialize http extension");
    assert!(!view.contains(&secret), "response view leaks the secret: {view}");
    assert!(
        view.contains("<redacted secret.upstream_key>"),
        "the header is present under its marker: {view}",
    );
}

/// A `kind: file` provider body confined to `base_dir`, for
/// [`write_secret_assertion_config`].
///
/// [`write_secret_assertion_config`]: write_secret_assertion_config
fn file_provider(base_dir: &std::path::Path) -> String {
    format!("file, base_dir: {:?}", base_dir.to_str().expect("utf8 path"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_backed_secret_loads_and_resolves() {
    let secrets = TempDir::new().expect("create secrets dir");
    std::fs::write(secrets.path().join("upstream.key"), "file-secret\n").expect("write secret");
    let (_dir, path) = write_secret_assertion_config(&file_provider(secrets.path()), "upstream.key");
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("header phase ran");
    assert!(matches!(action, FilterAction::Continue), "got {action:?}");
    assert_eq!(
        asserted_api_key(&ctx).as_deref(),
        Some("file-secret"),
        "the file's bytes, less the trailing newline, are asserted"
    );
}

#[test]
fn a_file_secret_provider_without_base_dir_fails_to_load() {
    let secrets = TempDir::new().expect("create secrets dir");
    let key = secrets.path().join("upstream.key");
    std::fs::write(&key, "file-secret").expect("write secret");
    let (_dir, path) = write_secret_assertion_config("file", &format!("{:?}", key.to_str().expect("utf8 path")));

    let message = PolicyFilter::new(filter_config(path), None)
        .err()
        .expect("a `file` provider without `base_dir` must not load")
        .to_string();
    assert!(
        message.contains("'local'") && message.contains("base_dir: /"),
        "the error names the provider and the explicit opt-in"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_file_secret_provider_rooted_at_slash_reads_any_path() {
    let secrets = TempDir::new().expect("create secrets dir");
    let key = secrets
        .path()
        .canonicalize()
        .expect("canonical dir")
        .join("upstream.key");
    std::fs::write(&key, "file-secret").expect("write secret");
    let reference = key.to_str().expect("utf8 path").trim_start_matches('/').to_owned();
    let (_dir, path) =
        write_secret_assertion_config(&file_provider(std::path::Path::new("/")), &format!("{reference:?}"));
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("header phase ran");
    assert!(matches!(action, FilterAction::Continue), "got {action:?}");
    assert_eq!(
        asserted_api_key(&ctx).as_deref(),
        Some("file-secret"),
        "`base_dir: /` reads a reference relative to the root"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_file_secret_symlinked_outside_base_dir_is_refused() {
    let root = TempDir::new().expect("create tempdir");
    let base = root.path().join("secrets");
    std::fs::create_dir(&base).expect("create base_dir");
    std::fs::write(root.path().join("outside.key"), "outside").expect("write outside file");
    std::os::unix::fs::symlink("../outside.key", base.join("upstream.key")).expect("symlink");
    let (_dir, path) = write_secret_assertion_config(&file_provider(&base), "upstream.key");

    let message = PolicyFilter::new(filter_config(path), None)
        .err()
        .expect("a secret leaving `base_dir` must not load")
        .to_string();
    assert!(message.contains("base_dir"), "the error names the containment");
    assert!(!message.contains("outside"), "the error must not echo the file");
}

/// A CMF handler that is also an audit sink, so the engine records a digest.
struct ProvenanceProbe {
    cfg: PluginConfig,
}

impl Plugin for ProvenanceProbe {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }

    fn as_audit_handler(self: Arc<Self>) -> Option<Arc<dyn ppe::praxis_policy_core::audit::AuditHandler>> {
        Some(self)
    }
}

impl HookHandler<CmfHook> for ProvenanceProbe {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        PluginResult::allow()
    }
}

#[async_trait::async_trait]
impl ppe::praxis_policy_core::audit::AuditHandler for ProvenanceProbe {
    async fn handle(
        &self,
        _payload: &dyn ppe::prelude::PluginPayload,
        _extensions: &Extensions,
        _decisions: &ppe::praxis_policy_core::decision::DecisionLog,
    ) {
    }
}

/// Write a policy that keys content provenance with a `file` secret under
/// `base_dir`.
fn write_provenance_policy(base_dir: &std::path::Path) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let path = dir.path().join("cpex.yaml");
    let file = file_provider(base_dir);
    std::fs::write(
        &path,
        format!(
            "engine_settings:
  capture_content_provenance: true
  content_provenance_key: provenance_key
secrets:
  providers:
    local: {{ kind: {file} }}
  values:
    provenance_key: {{ provider: local, ref: provenance.key }}
"
        ),
    )
    .expect("write policy");
    (dir, path.to_str().expect("utf8 path").to_owned())
}

/// Invoke `cmf.tool_pre_invoke` with an audit probe attached and return the
/// recorded input digest.
async fn audited_input_hash(filter: &PolicyFilter, payload: MessagePayload) -> Option<String> {
    let cfg = PluginConfig {
        name: "provenance_probe".to_owned(),
        kind: "test".to_owned(),
        hooks: vec!["cmf.tool_pre_invoke".to_owned()],
        ..PluginConfig::default()
    };
    filter
        .engine()
        .register_handler_for_names::<CmfHook, _>(
            Arc::new(ProvenanceProbe { cfg: cfg.clone() }),
            cfg,
            &["cmf", "cmf.tool_pre_invoke"],
        )
        .expect("probe registers");
    let (result, _) = Box::pin(filter.engine().invoke_by_name(
        "cmf.tool_pre_invoke",
        Box::new(payload),
        Extensions::default(),
        None,
    ))
    .await;
    result.decision_log.input_hash().map(str::to_owned)
}

/// Hex HMAC-SHA256 of `bytes` under `key`.
fn hmac_sha256_hex(key: &[u8], bytes: &[u8]) -> String {
    let pkey = PKey::hmac(key).expect("hmac key");
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey).expect("hmac signer");
    signer.update(bytes).expect("hmac update");
    signer
        .sign_to_vec()
        .expect("hmac sign")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_backed_content_provenance_key_keys_the_digest() {
    use ppe::{
        praxis_policy_core::{
            cmf::{Message, Role},
            hooks::payload::ContentKey,
        },
        prelude::PluginPayload as _,
    };

    const KEY: &str = "file-backed-content-provenance-key-0123456789";
    let secrets = TempDir::new().expect("create secrets dir");
    std::fs::write(secrets.path().join("provenance.key"), KEY).expect("write key");
    let (_dir, path) = write_provenance_policy(secrets.path());
    let filter = build_filter(path);

    let payload = MessagePayload {
        message: Message::text(Role::User, "unchanged content"),
    };
    let bytes = payload.audit_bytes().expect("CMF audit bytes");
    let digest = audited_input_hash(&filter, payload)
        .await
        .expect("an audited invocation records a digest");

    assert!(digest.starts_with("hmac-sha256:"), "the digest is keyed");
    assert!(
        digest.ends_with(&format!(":{}", hmac_sha256_hex(KEY.as_bytes(), &bytes))),
        "the digest is an HMAC under the file's bytes"
    );
    assert_ne!(
        Some(digest),
        ContentKey::Unkeyed.digest(&bytes),
        "a keyed digest differs from plain SHA-256"
    );
}

/// A `kind: vault` provider body for [`write_secret_assertion_config`], which
/// splices it after `kind:` in a flow mapping.
///
/// [`write_secret_assertion_config`]: write_secret_assertion_config
const VAULT_PROVIDER: &str =
    r#"vault, address: "https://vault.example.test:8200", auth: { method: kubernetes, role: praxis }"#;

#[test]
fn a_vault_secret_provider_loads_in_validation() {
    let (_dir, path) = write_secret_assertion_config(VAULT_PROVIDER, r#""secret/app#api_key""#);
    let registry = FilterRegistry::with_builtins().with_validation_only(true);

    assert!(
        registry.build_policy(&policy_filter_config(&path)).is_ok(),
        "a `vault` provider must load without contacting Vault"
    );
}

#[test]
fn a_vault_secret_provider_without_auth_is_refused_by_the_vault_backend() {
    let provider = r#"vault, address: "https://vault.example.test:8200""#;
    let (_dir, path) = write_secret_assertion_config(provider, r#""secret/app#api_key""#);
    let registry = FilterRegistry::with_builtins().with_validation_only(true);

    let message = registry
        .build_policy(&policy_filter_config(&path))
        .err()
        .expect("a `vault` provider without `auth` must not load")
        .to_string();
    assert!(
        message.contains("auth") && !message.contains("not registered"),
        "the Vault backend, not a missing registration, rejects it"
    );
}

// -----------------------------------------------------------------------------
// Host-supplied secret providers
// -----------------------------------------------------------------------------

use std::sync::atomic::AtomicBool;

use ppe::praxis_policy_core::secrets::{
    SecretError, SecretProvider, SecretProviderConfig, SecretProviderFactory, SecretsHealth,
    backends::EnvSecretProviderFactory,
};

use super::register_secret_provider_factory;

#[tokio::test(flavor = "multi_thread")]
async fn a_host_registered_secret_provider_kind_resolves_secrets() {
    let kind = "test-host-echo-secrets";
    register_secret_provider_factory(kind, Arc::new(move || Box::new(EchoSecretProviderFactory(kind))));
    let (_dir, path) = write_secret_assertion_config(kind, "echoed-value");
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("header phase ran");
    assert!(matches!(action, FilterAction::Continue), "got {action:?}");
    assert_eq!(
        asserted_api_key(&ctx).as_deref(),
        Some("echoed-value"),
        "the host provider resolves the asserted secret"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_registered_secret_provider_replaces_env() {
    register_secret_provider_factory("env", Arc::new(|| Box::new(MarkerEnvFactory)));
    let (_dir, path) = write_secret_assertion_config("env", ENV_REPLACEMENT_MARKER_REF);
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let action = filter.on_request(&mut ctx).await.expect("header phase ran");
    assert!(matches!(action, FilterAction::Continue), "got {action:?}");
    assert!(
        asserted_api_key(&ctx).as_deref() == Some(ENV_REPLACEMENT_MARKER_VALUE),
        "only the host `env` provider resolves this test's marker reference"
    );
}

#[test]
fn host_secret_providers_survive_a_rebuild() {
    let kind = "test-host-reload-secrets";
    register_secret_provider_factory(kind, Arc::new(move || Box::new(EchoSecretProviderFactory(kind))));
    let (_dir, path) = write_secret_assertion_config(kind, "stable");
    let registry = FilterRegistry::with_builtins().with_validation_only(true);

    for build in ["startup", "reload"] {
        assert!(
            registry.build_policy(&policy_filter_config(&path)).is_ok(),
            "the {build} validation must accept the host kind"
        );
        assert!(
            PolicyFilter::new(filter_config(path.clone()), None).is_ok(),
            "the {build} build must accept the host kind"
        );
    }
}

#[test]
fn a_provider_blocked_in_synchronous_io_fails_construction_at_the_deadline() {
    let kind = "test-host-blocking-secrets";
    register_secret_provider_factory(kind, Arc::new(|| Box::new(BlockingSecretProviderFactory)));
    let (_dir, path) = write_secret_assertion_config(kind, "never-read");
    let mut config = filter_config(path);
    config.init_timeout_secs = 1;

    // Build on another thread so a constructor that ignores its deadline
    // fails this test instead of hanging it.
    let (sender, receiver) = std::sync::mpsc::channel();
    let builder = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        let outcome = PolicyFilter::new(config, None).map(drop).map_err(|e| e.to_string());
        drop(sender.send((outcome, started.elapsed())));
    });
    let result = receiver.recv_timeout(std::time::Duration::from_secs(10));
    release_blocked_secret_reads();
    builder.join().expect("the construction thread does not panic");

    let Ok((outcome, elapsed)) = result else {
        panic!("construction must return near the deadline, not when the read ends");
    };
    let Err(error) = outcome else {
        panic!("a blocked secret read must fail construction");
    };
    assert!(
        error.contains("did not return within 1s"),
        "the error names the init deadline"
    );
    // The deadline, its join grace, and room for a loaded scheduler.
    assert!(
        elapsed <= std::time::Duration::from_millis(1_000 + 500 + 3_000),
        "construction fails at the deadline, not long after it"
    );
}

/// Released by [`release_blocked_secret_reads`]; [`BlockingSecretProvider`]
/// blocks its thread until then.
///
/// [`BlockingSecretProvider`]: BlockingSecretProvider
/// [`release_blocked_secret_reads`]: release_blocked_secret_reads
static BLOCKED_SECRET_READS: (Mutex<bool>, std::sync::Condvar) = (Mutex::new(false), std::sync::Condvar::new());

/// Let every read blocked in [`BlockingSecretProvider`] return.
///
/// [`BlockingSecretProvider`]: BlockingSecretProvider
fn release_blocked_secret_reads() {
    let (released, wake) = &BLOCKED_SECRET_READS;
    *released.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    wake.notify_all();
}

/// A provider that blocks its thread without yielding, like a synchronous
/// read on a stalled mount.
struct BlockingSecretProvider;

#[async_trait::async_trait]
impl SecretProvider for BlockingSecretProvider {
    async fn get_secret(&self, _reference: &str) -> Result<zeroize::Zeroizing<String>, SecretError> {
        let (released, wake) = &BLOCKED_SECRET_READS;
        let guard = released.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(
            wake.wait_while(guard, |released| !*released)
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        Err(SecretError::Backend {
            reason: "released after the test".to_owned(),
        })
    }
}

/// Builds [`BlockingSecretProvider`].
///
/// [`BlockingSecretProvider`]: BlockingSecretProvider
struct BlockingSecretProviderFactory;

impl SecretProviderFactory for BlockingSecretProviderFactory {
    fn kind(&self) -> &'static str {
        "test-host-blocking-secrets"
    }

    fn build(&self, _config: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
        Ok(Arc::new(BlockingSecretProvider))
    }
}

#[test]
fn a_policy_at_its_blocked_init_cap_is_refused() {
    let kind = "test-host-capped-secrets";
    register_secret_provider_factory(kind, Arc::new(move || Box::new(EchoSecretProviderFactory(kind))));
    let (_dir, path) = write_secret_assertion_config(kind, "capped");
    let (_other_dir, other) = write_secret_assertion_config(kind, "capped");
    let yaml = std::fs::read_to_string(&path).expect("read the policy");
    let stalled = PolicyFilter::stall_inits(&path, &yaml);

    let refused = PolicyFilter::new(filter_config(path), None).map(drop);
    let other = PolicyFilter::new(filter_config(other), None).map(drop);
    drop(stalled);

    let Err(error) = refused else {
        panic!("a policy at its cap must be refused");
    };
    assert!(
        error.to_string().contains("still blocked"),
        "the refusal names the blocked initializations"
    );
    assert!(other.is_ok(), "a different policy still loads");
}

/// An isolated host registry, so no build elsewhere holds its makers.
type TestRegistry = std::sync::RwLock<std::collections::BTreeMap<String, Arc<dyn Fn() + Send + Sync>>>;

/// The registry [`replacing_a_maker_whose_capture_registers_on_drop_does_not_deadlock`] owns.
///
/// [`replacing_a_maker_whose_capture_registers_on_drop_does_not_deadlock`]: replacing_a_maker_whose_capture_registers_on_drop_does_not_deadlock
static REPLACED_MAKERS: TestRegistry = std::sync::RwLock::new(std::collections::BTreeMap::new());

/// Registers another kind in [`REPLACED_MAKERS`] when dropped, as a host
/// maker's capture might.
///
/// [`REPLACED_MAKERS`]: REPLACED_MAKERS
struct RegistersOnDrop;

impl Drop for RegistersOnDrop {
    fn drop(&mut self) {
        super::replace_maker(&REPLACED_MAKERS, "registered-on-drop".to_owned(), Arc::new(|| {}));
    }
}

#[test]
fn replacing_a_maker_whose_capture_registers_on_drop_does_not_deadlock() {
    let (sender, receiver) = std::sync::mpsc::channel();
    // Registered on another thread, so a deadlock fails this test instead of
    // hanging it.
    std::thread::spawn(move || {
        let capture = RegistersOnDrop;
        super::replace_maker(
            &REPLACED_MAKERS,
            "replaced".to_owned(),
            Arc::new(move || {
                let _held = &capture;
            }),
        );
        // The registry holds the only reference, so this drops the capture.
        super::replace_maker(&REPLACED_MAKERS, "replaced".to_owned(), Arc::new(|| {}));
        let registered = REPLACED_MAKERS
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key("registered-on-drop");
        let _unused = sender.send(registered);
    });

    assert_eq!(
        receiver.recv_timeout(std::time::Duration::from_secs(10)).ok(),
        Some(true),
        "the replaced maker is dropped after the lock is released, and its registration completes"
    );
}

/// Set once the build thread of the mid-build registration test has built
/// the kind it registered after its snapshot.
static MID_BUILD_KIND_BUILT: AtomicBool = AtomicBool::new(false);

/// Set once the build thread of the mid-build registration test has made
/// its registration, so the test proves the snapshot boundary was crossed.
static MID_BUILD_REGISTERED: AtomicBool = AtomicBool::new(false);

/// A reference only [`MarkerEnvFactory`] resolves. The bundled `env`
/// provider fails on it, since no such variable is set, so a resolved value
/// shows the replacement built this test's provider, whatever other tests do.
///
/// [`MarkerEnvFactory`]: MarkerEnvFactory
const ENV_REPLACEMENT_MARKER_REF: &str = "PRAXIS_TEST_ENV_REPLACEMENT_MARKER_UNSET";

/// The value [`MarkerEnvFactory`] returns for [`ENV_REPLACEMENT_MARKER_REF`].
///
/// [`ENV_REPLACEMENT_MARKER_REF`]: ENV_REPLACEMENT_MARKER_REF
/// [`MarkerEnvFactory`]: MarkerEnvFactory
const ENV_REPLACEMENT_MARKER_VALUE: &str = "env-replacement-marker";

/// A secret provider that returns the reference as the value.
struct EchoSecretProvider;

#[async_trait::async_trait]
impl SecretProvider for EchoSecretProvider {
    async fn get_secret(&self, reference: &str) -> Result<zeroize::Zeroizing<String>, SecretError> {
        Ok(zeroize::Zeroizing::new(reference.to_owned()))
    }
}

/// Builds [`EchoSecretProvider`] under the kind it holds.
///
/// [`EchoSecretProvider`]: EchoSecretProvider
struct EchoSecretProviderFactory(&'static str);

impl SecretProviderFactory for EchoSecretProviderFactory {
    fn kind(&self) -> &str {
        self.0
    }

    fn build(&self, _config: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
        Ok(Arc::new(EchoSecretProvider))
    }
}

/// An `env` factory whose provider answers [`ENV_REPLACEMENT_MARKER_REF`]
/// and otherwise behaves like the bundled one, so tests sharing the process
/// still read real variables.
///
/// [`ENV_REPLACEMENT_MARKER_REF`]: ENV_REPLACEMENT_MARKER_REF
struct MarkerEnvFactory;

impl SecretProviderFactory for MarkerEnvFactory {
    fn kind(&self) -> &'static str {
        "env"
    }

    fn build(&self, config: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
        Ok(Arc::new(MarkerEnvProvider(EnvSecretProviderFactory.build(config)?)))
    }
}

/// Built by [`MarkerEnvFactory`]: the marker, or a read through the bundled
/// `env` provider.
struct MarkerEnvProvider(Arc<dyn SecretProvider>);

#[async_trait::async_trait]
impl SecretProvider for MarkerEnvProvider {
    async fn get_secret(&self, reference: &str) -> Result<zeroize::Zeroizing<String>, SecretError> {
        if reference == ENV_REPLACEMENT_MARKER_REF {
            return Ok(zeroize::Zeroizing::new(ENV_REPLACEMENT_MARKER_VALUE.to_owned()));
        }
        self.0.get_secret(reference).await
    }

    fn tracks_rotation(&self) -> bool {
        self.0.tracks_rotation()
    }
}

/// Reads served by [`CountingSecretProvider`].
///
/// [`CountingSecretProvider`]: CountingSecretProvider
static RESPONSE_ENGINE_SECRET_READS: AtomicUsize = AtomicUsize::new(0);

/// A secret provider that counts its reads and returns the reference.
struct CountingSecretProvider;

#[async_trait::async_trait]
impl SecretProvider for CountingSecretProvider {
    async fn get_secret(&self, reference: &str) -> Result<zeroize::Zeroizing<String>, SecretError> {
        RESPONSE_ENGINE_SECRET_READS.fetch_add(1, Ordering::SeqCst);
        Ok(zeroize::Zeroizing::new(reference.to_owned()))
    }
}

/// Builds [`CountingSecretProvider`] for the response-engine test kind.
///
/// [`CountingSecretProvider`]: CountingSecretProvider
struct CountingSecretProviderFactory;

impl SecretProviderFactory for CountingSecretProviderFactory {
    fn kind(&self) -> &'static str {
        "test-host-response-engine-secrets"
    }

    fn build(&self, _config: &SecretProviderConfig) -> Result<Arc<dyn SecretProvider>, SecretError> {
        Ok(Arc::new(CountingSecretProvider))
    }
}

/// Prepend a `secrets:` block to the policy at `path`.
fn declare_secrets(path: &str, block: &str) {
    let yaml = std::fs::read_to_string(path).expect("read policy");
    std::fs::write(path, format!("{block}{yaml}")).expect("write policy");
}

/// Write an inference policy with a response-context engine and secrets
/// from a counting host provider and a `file` provider under `base_dir`.
fn write_response_context_secrets_config(base_dir: &std::path::Path) -> (TempDir, String) {
    register_secret_provider_factory(
        "test-host-response-engine-secrets",
        Arc::new(|| Box::new(CountingSecretProviderFactory)),
    );
    std::fs::write(base_dir.join("upstream.key"), "file-secret").expect("write secret");
    let (dir, path) = write_llm_response_context_config(false);
    let file = file_provider(base_dir);
    declare_secrets(
        &path,
        &format!(
            "secrets:
  providers:
    host: {{ kind: test-host-response-engine-secrets }}
    local: {{ kind: {file} }}
  values:
    host_key: {{ provider: host, ref: host-value }}
    file_key: {{ provider: local, ref: upstream.key }}
"
        ),
    );
    (dir, path)
}

#[test]
fn declared_secrets_resolve_on_the_response_context_engine() {
    let secrets = TempDir::new().expect("create secrets dir");
    let (_dir, path) = write_response_context_secrets_config(secrets.path());
    // Refresh off, so only initialization reads the provider.
    let config = PolicyFilterConfig {
        body_access: BodyAccessMode::ReadWrite,
        secrets: SecretRefreshConfig {
            refresh_interval_secs: super::config::RefreshInterval::try_from(0).expect("0 turns refresh off"),
            watch_files: false,
        },
        ..filter_config(path)
    };
    let filter = PolicyFilter::new(config, None).expect("filter should construct");

    let engine = filter
        .response_context_engine()
        .expect("an inference post hook builds a response-context engine");
    for provider in ["host", "local"] {
        assert!(
            matches!(engine.secrets_health(provider), SecretsHealth::Resolved(_)),
            "the response-context engine resolves `{provider}`"
        );
    }
    assert_eq!(
        RESPONSE_ENGINE_SECRET_READS.load(Ordering::SeqCst),
        2,
        "each engine reads the host secret itself"
    );
}

/// Register a kind from inside a build on `owner`'s thread, after the build
/// took its snapshot, and record that the registration happened.
fn register_after_snapshot(owner: std::thread::ThreadId) {
    register_secret_provider_factory(
        "test-host-registered-mid-build",
        Arc::new(move || {
            if std::thread::current().id() == owner {
                MID_BUILD_KIND_BUILT.store(true, Ordering::SeqCst);
            }
            Box::new(EchoSecretProviderFactory("test-host-registered-mid-build"))
        }),
    );
    MID_BUILD_REGISTERED.store(true, Ordering::SeqCst);
}

#[test]
fn a_registration_made_mid_build_reaches_no_engine_of_that_build() {
    let owner = std::thread::current().id();
    register_secret_provider_factory(
        "test-host-registers-mid-build",
        Arc::new(move || {
            if std::thread::current().id() == owner {
                register_after_snapshot(owner);
            }
            Box::new(EchoSecretProviderFactory("test-host-registers-mid-build"))
        }),
    );
    let (_dir, path) = write_llm_response_context_config(false);
    let filter = build_read_write_filter(path);

    assert!(
        filter.response_context_engine().is_some(),
        "an inference post hook builds a second engine"
    );
    assert!(
        MID_BUILD_REGISTERED.load(Ordering::SeqCst),
        "the build must run the registering factory"
    );
    assert!(
        !MID_BUILD_KIND_BUILT.load(Ordering::SeqCst),
        "every engine installs the registrations the FIPS check counted, not later ones"
    );
}

#[test]
fn a_vault_secret_loads_with_a_response_context_engine_in_validation() -> Result<(), crate::FilterError> {
    let (_dir, path) = write_llm_response_context_config(false);
    declare_secrets(
        &path,
        &format!(
            r#"secrets:
  providers:
    vault: {{ kind: {VAULT_PROVIDER} }}
  values:
    vault_key: {{ provider: vault, ref: "secret/app#api_key" }}
"#
        ),
    );
    let registry = FilterRegistry::with_builtins().with_validation_only(true);

    let filter = registry.build_policy(&policy_filter_config(&path))?;
    let engine = filter
        .response_context_engine()
        .expect("validation builds the response-context engine");
    assert!(
        !engine.is_initialized(),
        "validation builds the response-context engine without initializing it"
    );
    Ok(())
}

/// The `x-api-key` value the request phase asserted, if any.
fn asserted_api_key(ctx: &crate::HttpFilterContext<'_>) -> Option<String> {
    ctx.request_headers_to_set
        .iter()
        .find(|(name, _)| name.as_str() == "x-api-key")
        .and_then(|(_, value)| value.to_str().ok())
        .map(str::to_owned)
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "test fixture: the YAML literal is the bulk")]
async fn an_entity_route_response_contract_is_refused_at_load() {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
routes:
  - tool: echo
    assertions:
      response:
        strip:
          - server
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    let cfg = PolicyFilterConfig {
        environment: None,
        config_path: cfg_path.to_str().expect("utf8 path").to_owned(),
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadOnly,
        require_protocol_metadata: true,
        init_timeout_secs: 30,
        max_buffer_bytes: 10_485_760,
        llm: super::config::LlmOptions::default(),
        context_headers: HashMap::default(),
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    };
    let err = PolicyFilter::new(cfg, None)
        .err()
        .expect("an unappliable response contract must refuse to start");
    let msg = err.to_string();
    assert!(
        msg.contains("tool: echo") && msg.contains("assertions.response"),
        "the error must name the level to move; got {msg}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_without_a_response_contract_touches_no_response_header() {
    let (_dir, path) = write_tool_route_config();
    let filter = build_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let mut response = crate::test_utils::make_response();
    response.headers.insert("server", HeaderValue::from_static("gunicorn"));
    ctx.response_header = Some(&mut response);

    drop(filter.on_response(&mut ctx).await.expect("response phase ran"));
    assert!(!ctx.response_headers_modified, "no contract means no edit",);
    assert!(
        response.headers.contains_key("server"),
        "and the upstream's headers reach the client unchanged",
    );
}
#[tokio::test(flavor = "multi_thread")]
async fn the_response_half_is_gated_on_the_policy_declaring_one() {
    let (_dir, path) = write_l7_global_config();
    assert_eq!(
        build_filter(path).response_hook(),
        None,
        "a `pre_invocation`-only global policy has no response half",
    );

    let (_dir, path) = write_tool_route_config();
    assert_eq!(
        build_filter(path).response_hook(),
        None,
        "nor does an entity-routed policy with no response contract",
    );

    let (_dir, path) = write_response_assertions_config();
    assert_eq!(
        build_filter(path).response_hook(),
        Some("http.response"),
        "a declared response contract opens the half; the engine applies a \
         contract at every return site of the hook, registered handler or not",
    );
}

// -----------------------------------------------------------------------------
// Inference (LLM) authorization
// -----------------------------------------------------------------------------

/// Write a policy with named and catch-all inference routes.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_llm_route_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
routes:
  - llm: allowed-model
    authorization:
      pre_invocation:
        - "require(authenticated)"
  - llm: "*"
    authorization:
      pre_invocation:
        - "deny('model is not permitted', 'model_not_allowed')"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy with inference and MCP tool routes.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_llm_and_tool_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "require(authenticated)"
      post_invocation:
        - "completion.tokens.total > 100: deny('completion too long', 'completion_too_long')"
  - llm: "*"
    authorization:
      pre_invocation:
        - "deny('model is not permitted', 'model_not_allowed')"
      post_invocation:
        - "completion.tokens.total > 100: deny('completion too long', 'completion_too_long')"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy with only an inference response hook.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_llm_post_only_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
routes:
  - llm: "*"
    authorization:
      post_invocation:
        - "completion.tokens.total > 100: deny('completion too long', 'completion_too_long')"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write an inference policy with request and response field mutators.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_llm_mutator_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - "require(authenticated)"
    args:
      messages: "redact(authenticated)"
    result:
      content: "redact(authenticated)"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy that denies a configured inference provider.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_llm_provider_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - "llm.provider == 'contoso': deny('provider reached the bag', 'provider_seen')"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy with one named inference route and no catch-all.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_llm_and_tool_config_without_catch_all() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
routes:
  - llm: allowed-model
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy that denies large inference responses.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_llm_post_config() -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - "require(authenticated)"
      post_invocation:
        - "completion.tokens.total > 100: deny('completion too long', 'completion_too_long')"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write the inference output policy plus an `unprotected` model without output checks.
fn write_llm_post_config_with_unprotected_model() -> (TempDir, String) {
    let (dir, path) = write_llm_post_config();
    let mut yaml = std::fs::read_to_string(&path).expect("read inference policy");
    yaml.push_str(
        "  - llm: unprotected\n    authorization:\n      pre_invocation:\n        - \"require(authenticated)\"\n",
    );
    std::fs::write(&path, yaml).expect("write inference policy");
    (dir, path)
}

/// Write an inference policy with the requested output rule.
fn write_llm_output_rule(rule: &str) -> (TempDir, String) {
    let (dir, path) = write_llm_post_config();
    let original = std::fs::read_to_string(&path).expect("read inference policy");
    let updated = original.replace(
        "completion.tokens.total > 100: deny('completion too long', 'completion_too_long')",
        rule,
    );
    std::fs::write(&path, updated).expect("write inference policy");
    (dir, path)
}

/// Result of both policy response phases for one admitted inference request.
struct InferenceResponseResult {
    /// The head-phase action, including an early rejection when present.
    head: FilterAction,
    /// The bytes after the body hook, if it ran.
    body: Option<bytes::Bytes>,
    /// Metadata-only output returned to a host filter.
    output: Option<PolicyResponseOutput>,
}

/// Run a response with adapter-like body context after admitting the request.
async fn evaluate_inference_response(
    filter: &PolicyFilter,
    mut response: crate::context::Response,
    upstream: &[u8],
    host: Option<PolicyResponseContext>,
) -> InferenceResponseResult {
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(filter, &mut ctx).await;
    if let Some(host) = host {
        ctx.extensions.insert(host);
    }
    ctx.response_header = Some(&mut response);
    let head = filter.on_response(&mut ctx).await.expect("response head policy");
    ctx.response_header = None;
    let body = if matches!(head, FilterAction::Reject(_)) {
        None
    } else {
        apply_inference_response_body(filter, &mut ctx, upstream).await
    };
    InferenceResponseResult {
        head,
        body,
        output: ctx.extensions.get::<PolicyResponseOutput>().cloned(),
    }
}

/// Evaluate a buffered body after the final head has left the filter context.
async fn apply_inference_response_body(
    filter: &PolicyFilter,
    ctx: &mut crate::HttpFilterContext<'_>,
    upstream: &[u8],
) -> Option<bytes::Bytes> {
    let mut body = Some(bytes::Bytes::copy_from_slice(upstream));
    let action = filter
        .on_response_body(ctx, &mut body, true)
        .await
        .expect("response body policy");
    assert!(matches!(action, FilterAction::Continue), "body action: {action:?}");
    body
}

/// Build a final JSON response head for policy boundary tests.
pub(super) fn json_response() -> crate::context::Response {
    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("application/json"));
    response
}

/// Require a denied completion to suppress the upstream sentinel.
async fn assert_json_completion_withheld(filter: &PolicyFilter, upstream: &[u8]) {
    let result = evaluate_inference_response(filter, json_response(), upstream, None).await;
    let served = result.body.expect("body hook ran");
    assert!(
        !served.windows(8).any(|part| part == b"SENTINEL"),
        "uninspected bytes escaped"
    );
    assert_eq!(served.len(), upstream.len(), "committed response length remains valid");
}

/// Require clean JSON to retain its original bytes.
async fn assert_json_completion_unchanged(filter: &PolicyFilter, upstream: &[u8]) {
    let result = evaluate_inference_response(filter, json_response(), upstream, None).await;
    assert_eq!(
        result.body.as_deref(),
        Some(upstream),
        "clean JSON keeps original bytes"
    );
}

/// Write an inference response policy whose decision depends on the request path.
fn write_llm_http_response_config() -> (TempDir, String) {
    let (dir, path) = write_llm_post_config();
    let yaml = std::fs::read_to_string(&path)
        .expect("read inference policy")
        .replace(
            "global:\n  authentication:\n    - jwt-user\nroutes:",
            "global:\n  authentication:\n    - jwt-user\n  pdp:\n    - kind: cel\nroutes:",
        )
        .replace(
            "        - \"completion.tokens.total > 100: deny('completion too long', 'completion_too_long')\"",
            "        - cel:\n            expr: \"http.path == '/v1/chat/completions'\"",
        );
    std::fs::write(&path, yaml).expect("rewrite inference policy");
    (dir, path)
}

/// Write an inference policy that runs a host plugin over metadata-only
/// response context.
#[expect(
    clippy::too_many_lines,
    reason = "test fixture — the YAML literal is the bulk; splitting utilities would obscure the shape under test"
)]
fn write_llm_response_context_config(deny: bool) -> (TempDir, String) {
    register_policy_plugin_factory("test/response-context", Arc::new(|| Box::new(ResponseContextFactory)));
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let metadata_deny = if deny {
        "        - \"deny('metadata denied', 'metadata_denied')\"\n"
    } else {
        ""
    };
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  - name: response-context
    kind: test/response-context
    hooks:
      - cmf.llm_output
    capabilities:
      - metadata_only_response
      - read_headers
    mode: sequential
    on_error: fail
global:
  authentication:
    - jwt-user
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - "require(authenticated)"
      post_invocation:
        - "require(completion.tokens.total > 100)"
{metadata_deny}        - "run(response-context)"
"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write a policy that taints the session on a response and denies a tainted request.
fn write_llm_response_taint_config(session_store: &str) -> Result<(TempDir, String), std::io::Error> {
    let (dir, path) = write_llm_response_context_config(false);
    let yaml = std::fs::read_to_string(&path)?
        .replace("require(completion.tokens.total > 100)", "taint(answered, session)")
        .replace(
            "        - \"require(authenticated)\"\n",
            "        - \"require(authenticated)\"\n        - \"security.labels contains 'answered': deny('answered')\"\n",
        )
        .replace("global:\n", &format!("global:\n{session_store}"));
    std::fs::write(&path, yaml)?;
    Ok((dir, path))
}

/// Write a policy that observes trusted metadata without also checking content.
fn write_llm_metadata_only_config(deny: bool) -> (TempDir, String) {
    let (dir, path) = write_llm_response_context_config(deny);
    let yaml = std::fs::read_to_string(&path)
        .expect("read response-context policy")
        .replace("        - \"require(completion.tokens.total > 100)\"\n", "")
        .replace(
            "deny('metadata denied', 'metadata_denied')",
            "!exists(custom.allowed): deny('metadata denied', 'metadata_denied')",
        );
    std::fs::write(&path, yaml).expect("write metadata-only policy");
    (dir, path)
}

/// Write a hook-dispatch policy whose plugin-local state crosses LLM phases.
fn write_llm_hook_response_context_config() -> (TempDir, String) {
    let (dir, path) = write_llm_response_context_config(false);
    let yaml = std::fs::read_to_string(&path)
        .expect("read response-context policy")
        .replace(
            "    hooks:\n      - cmf.llm_output\n    capabilities:",
            "    hooks:\n      - cmf.llm_input\n      - cmf.llm_output\n    capabilities:",
        );
    let mut document: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("parse response-context policy");
    let root = document.as_mapping_mut().expect("policy document is a mapping");
    root.remove("global");
    root.remove("routes");
    root.insert(
        serde_yaml::Value::String("engine_settings".to_owned()),
        serde_yaml::from_str("dispatch: hooks").expect("parse engine settings"),
    );
    std::fs::write(&path, serde_yaml::to_string(&document).expect("render hook policy"))
        .expect("write hook-dispatch response-context policy");
    (dir, path)
}

/// Write metadata-only rules that depend on upstream response facts.
fn write_llm_response_fact_config() -> (TempDir, String) {
    let (dir, path) = write_llm_response_context_config(false);
    let yaml = std::fs::read_to_string(&path)
        .expect("read response-context policy")
        .replace(
            "        - \"require(completion.tokens.total > 100)\"",
            "        - \"require(authenticated, http.status == 429)\"\n        - \"require(http.response_headers.server == 'quota')\"",
        );
    std::fs::write(&path, yaml).expect("write response-fact policy");
    (dir, path)
}

/// Build a policy filter with custom inference options.
fn build_filter_with_llm(config_path: String, llm: super::config::LlmOptions) -> PolicyFilter {
    PolicyFilter::new(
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
            llm,
            context_headers: HashMap::default(),
            dpop_replay_store: super::config::DpopReplayStore::Memory,
            session_id_header: None,
            context_meta: ContextMetaConfig::default(),
            secrets: SecretRefreshConfig::default(),
        },
        None,
    )
    .expect("filter should construct")
}

/// Whether a rejection contains the requested header.
fn has_header(rejection: &crate::Rejection, name: &str, value: &str) -> bool {
    rejection
        .headers
        .iter()
        .any(|(header, held)| header.eq_ignore_ascii_case(name) && held == value)
}

/// Run an authenticated inference request through the body phase.
async fn dispatch_inference_as(filter: &PolicyFilter, subject: &str, body: &str) -> FilterAction {
    let token = mint_jwt(&standard_claims(subject));
    let mut req = make_request(Method::POST, "/v1/chat/completions");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from(body.to_owned())), true)
        .await
        .expect("filter ran")
}

#[test]
fn derives_the_inference_shape_for_an_llm_only_policy() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);
    assert_eq!(
        filter.derived_shape(),
        (false, true),
        "`llm:` routes are entity routes: authorization belongs at the body phase",
    );
    assert_eq!(
        filter.derived_llm_shape(),
        (true, false),
        "a pre-invocation-only inference policy declares no response half",
    );
}

#[test]
fn derives_the_inference_response_half_when_the_policy_declares_one() {
    let (_dir, path) = write_llm_post_config();
    assert_eq!(build_filter(path).derived_llm_shape(), (true, true));
}

#[tokio::test(flavor = "multi_thread")]
async fn inference_request_is_authorized_without_classifier_metadata() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"allowed-model","messages":[]}"#).await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "the per-model route must admit an authenticated caller with no classifier in the chain; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_outside_the_policy_is_denied_with_a_provider_error() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"other-model","messages":[]}"#).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("a model the policy excludes must be denied; got {action:?}");
    };
    assert_eq!(rejection.status, 403, "an inference client expects a real HTTP status");
    assert!(
        has_header(&rejection, "content-type", "application/json"),
        "an SDK parses error.message out of the body, so the media type has to be named; got {:?}",
        rejection.headers,
    );
    assert!(
        rejection
            .headers
            .iter()
            .any(|(name, value)| name == "X-Policy-Violation" && value == "model_not_allowed"),
        "the violation code must be on the response for audit pipelines; got {:?}",
        rejection.headers,
    );
    let body: serde_json::Value =
        serde_json::from_slice(&rejection.body.expect("deny body")).expect("deny body is JSON");
    assert_eq!(body["error"]["code"], "model_not_allowed");
    assert_eq!(body["error"]["type"], "policy_violation");
    assert_eq!(
        body["error"]["message"], "model is not permitted",
        "an OpenAI SDK surfaces error.message, so the policy's reason has to land there",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_with_no_usable_model_fails_closed() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    for body in [r#"{"messages":[]}"#, r#"{"model":42}"#, r#"{"model":""}"#, "not json"] {
        let action = dispatch_inference_as(&filter, "alice", body).await;
        let FilterAction::Reject(rejection) = action else {
            panic!("body {body} must be denied; got {action:?}");
        };
        assert!(
            rejection
                .headers
                .iter()
                .any(|(name, value)| name == "X-Policy-Violation" && value == "llm.model_missing"),
            "body {body} must deny with the missing-model violation; got {:?}",
            rejection.headers,
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_no_route_selects_is_denied() {
    let (_dir, path) = write_llm_and_tool_config_without_catch_all();
    let filter = build_filter(path);

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"unlisted-model","messages":[]}"#).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("a model outside every route must be denied; got {action:?}");
    };
    assert!(
        rejection
            .headers
            .iter()
            .any(|(name, value)| name == "X-Policy-Violation" && value == "llm.no_route"),
        "the deny must say no route covers the model; got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn require_route_false_admits_a_model_no_route_selects() {
    let (_dir, path) = write_llm_and_tool_config_without_catch_all();
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            require_route: false,
            ..Default::default()
        },
    );

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"unlisted-model","messages":[]}"#).await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "with the gate off an unlisted model takes the identity-only path; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_catch_all_route_satisfies_the_route_requirement() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"other-model","messages":[]}"#).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("the catch-all denies this model by policy; got {action:?}");
    };
    assert!(
        rejection
            .headers
            .iter()
            .any(|(name, value)| name == "X-Policy-Violation" && value == "model_not_allowed"),
        "the catch-all's own rule must decide it, not the route gate; got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bodyless_request_is_not_asked_for_a_model() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
        let mut req = make_request(method.clone(), "/v1/models");
        req.headers.insert(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
        );
        let mut ctx = make_filter_context(&req);
        let action = filter
            .on_request_body(&mut ctx, &mut None, true)
            .await
            .expect("filter ran");
        assert!(
            matches!(action, FilterAction::BodyDone),
            "{method} carries no body, so it must not be denied for carrying no model; got {action:?}",
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bodyless_request_still_needs_a_token() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let req = make_request(Method::GET, "/v1/models");
    let mut ctx = make_filter_context(&req);
    let action = filter
        .on_request_body(&mut ctx, &mut None, true)
        .await
        .expect("filter ran");
    assert!(
        matches!(&action, FilterAction::Reject(rejection) if rejection.status == 401),
        "an unauthenticated discovery call is still an identity failure; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_configured_provider_reaches_the_attribute_bag() {
    let (_dir, path) = write_llm_provider_config();
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            provider: Some("contoso".to_owned()),
            ..Default::default()
        },
    );

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"any-model","messages":[]}"#).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("the provider-keyed rule must fire; got {action:?}");
    };
    assert!(
        has_header(&rejection, "x-policy-violation", "provider_seen"),
        "`llm.provider` must be readable by a rule; got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unset_provider_leaves_the_attribute_absent() {
    let (_dir, path) = write_llm_provider_config();
    let filter = build_filter(path);

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"any-model","messages":[]}"#).await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "an absent provider must not match the comparison; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn require_model_false_admits_a_request_with_no_model() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            require_model: false,
            ..Default::default()
        },
    );

    let action = dispatch_inference_as(&filter, "alice", r#"{"messages":[]}"#).await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "with the gate off, a body carrying no model takes the identity-only path; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_json_rpc_batch_is_refused_like_the_calls_in_it() -> Result<(), crate::FilterError> {
    let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            require_model: false,
            ..Default::default()
        },
    );
    for body in [
        call.to_owned(),
        format!("[{call}]"),
        format!(" [{call},{call}]"),
        format!(r#"[{{}},"text",{call}]"#),
        call.replace("jsonrpc", "JSONRPC").replace("method", "Method"),
    ] {
        let action = dispatch_inference_as(&filter, "alice", &body).await;

        assert!(
            matches!(&action, FilterAction::Reject(rejection) if rejection.status == 500),
            "no classifier read {body}, so no tool rule ran; got {action:?}",
        );
    }
    let action = dispatch_inference_as(&filter, "alice", r#"[{"text":"not JSON-RPC"}]"#).await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "`require_model: false` admits other bodies; got {action:?}",
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "each body is one way to be unreadable")]
async fn a_call_policy_cannot_parse_is_not_admitted_as_a_plain_body() -> Result<(), crate::FilterError> {
    let call = |arguments: &str| {
        format!(r#"{{"jsonrpc":"2.0","method":"tools/call","params":{{"name":"echo","arguments":{arguments}}}}}"#)
    };
    let deep = call(&format!("{}{}", "[".repeat(200), "]".repeat(200)));
    let plain = call("{}");
    let escaped = deep
        .replace("jsonrpc", r"\u006asonrpc")
        .replace("method", r"\u006dethod");
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            require_model: false,
            ..Default::default()
        },
    );
    for body in [
        deep.clone(),
        format!("[1,{deep}]"),
        escaped,
        format!("\u{feff}[{plain}]"),
        format!("{plain}\n{plain}"),
        deep.replace("jsonrpc", "JSONRPC").replace("method", "Method"),
        plain.chars().flat_map(|letter| [letter, '\0']).collect(),
        plain.chars().flat_map(|letter| ['\0', letter]).collect(),
    ] {
        let action = dispatch_inference_as(&filter, "alice", &body).await;

        assert!(
            matches!(&action, FilterAction::Reject(rejection) if rejection.status == 500),
            "an upstream may still read the call in {body:?}; got {action:?}",
        );
    }
    for body in [
        "{\"text\":\"payment method failed\"}\n{\"text\":\"\\u0040\"}",
        r"{\rtf1 The method}",
        r#"[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","id":2,"error":{}}]"#,
        "method=post&jsonrpc=no",
        "\0\0\0\u{18}ftypmp42 method",
        "{\"text\":\"cut off",
        "{\"a\":1}\n{\"b\":2}",
    ] {
        let action = dispatch_inference_as(&filter, "alice", body).await;

        assert!(
            matches!(action, FilterAction::BodyDone),
            "{body} is no call; got {action:?}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_batch_classified_as_one_call_is_refused() -> Result<(), crate::FilterError> {
    let allowed = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;
    let hidden = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete","arguments":{}}}"#;
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_filter(path);
    let deep = hidden.replace("{}", &format!("{}{}", "[".repeat(200), "]".repeat(200)));
    for (body, refused) in [
        (allowed.to_owned(), false),
        (format!("[{allowed},{hidden}]"), true),
        (format!("[{allowed},{deep}]"), true),
        (format!("\u{feff}[{allowed},{hidden}]"), true),
        (format!("{allowed}\n{hidden}"), true),
    ] {
        let req = request_for_alice();
        let mut ctx = make_filter_context(&req);
        ctx.filter_metadata.insert("mcp.method", "tools/call")?;
        ctx.filter_metadata.insert("mcp.name", "echo")?;

        let action = filter
            .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from(body.clone())), true)
            .await?;

        assert_eq!(
            matches!(&action, FilterAction::Reject(rejection) if rejection.status == 400),
            refused,
            "policy judged only the call the classifier named in {body}; got {action:?}",
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear scenario; seeded metadata writes span several lines"
)]
async fn a_body_carrying_both_entity_coordinates_is_denied() {
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}},"model":"other-model"}"#,
    );

    let action = filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran");
    let FilterAction::Reject(rejection) = action else {
        panic!("an ambiguous body must be denied; got {action:?}");
    };
    assert!(
        rejection
            .headers
            .iter()
            .any(|(name, value)| name == "X-Policy-Violation" && value == "llm.ambiguous_entity"),
        "the deny must name the ambiguity, not a route decision; got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_mcp_request_still_takes_the_mcp_path() {
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let body = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#,
    );

    let action = filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "the tool route must decide a request with no top-level `model`; got {action:?}",
    );
}

#[test]
fn inference_routes_buffer_the_request_body_in_read_only() {
    let (_dir, path) = write_llm_route_config();
    assert!(
        matches!(
            build_filter(path).request_body_mode(),
            BodyMode::StreamBuffer {
                max_bytes: Some(10_485_760)
            }
        ),
        "an inference policy must ask for the whole body, bounded by llm.max_request_bytes",
    );
}

#[test]
fn entity_routes_hold_the_request_body_until_admission_in_read_only() {
    // Nothing else may buffer: no classifier is required, and none may apply.
    let (_dir, path) = write_tool_route_config();
    let filter = PolicyFilter::new(
        PolicyFilterConfig {
            require_protocol_metadata: false,
            max_buffer_bytes: 4096,
            ..filter_config(path)
        },
        None,
    )
    .expect("filter should construct");
    assert_eq!(
        filter.request_body_mode(),
        BodyMode::StreamBuffer { max_bytes: Some(4096) },
        "no chunk of an entity request may reach the upstream before the decision",
    );
}

#[test]
fn http_only_policies_keep_streaming_the_request_body() {
    let (_dir, path) = write_l7_global_config();
    assert_eq!(build_filter(path).request_body_mode(), BodyMode::Stream);
}

#[test]
fn the_inference_ceiling_defaults_to_the_json_rpc_one() {
    let cfg = super::config::LlmOptions::default();
    assert_eq!(
        cfg.max_request_bytes, 10_485_760,
        "a deployment that set neither knob must keep the ceiling it had",
    );
}

#[test]
fn the_lower_ceiling_binds_when_both_apply() {
    let (_dir, path) = write_llm_route_config();
    let filter = PolicyFilter::new(
        PolicyFilterConfig {
            body_access: BodyAccessMode::ReadWrite,
            llm: super::config::LlmOptions {
                max_request_bytes: 4096,
                ..Default::default()
            },
            ..filter_config(path)
        },
        None,
    )
    .expect("filter should construct");

    assert!(
        matches!(
            filter.request_body_mode(),
            BodyMode::StreamBuffer { max_bytes: Some(4096) }
        ),
        "the smaller of the two ceilings must win",
    );
}

#[test]
fn policy_body_capabilities_reflect_both_limits_and_access_tiers() {
    for (access, inference, buffer, expected_request, expected_response) in [
        (BodyAccessMode::ReadOnly, 4_096, 8_192, 4_096, None),
        (BodyAccessMode::ReadWrite, 4_096, 8_192, 4_096, Some(8_192)),
        (BodyAccessMode::ReadWrite, 8_192, 4_096, 4_096, Some(4_096)),
    ] {
        assert_policy_body_capabilities(access, inference, buffer, expected_request, expected_response);
    }
}

/// Verify request and response body capabilities for one configuration.
fn assert_policy_body_capabilities(
    access: BodyAccessMode,
    inference: usize,
    buffer: usize,
    expected_request: usize,
    expected_response: Option<usize>,
) {
    let (_dir, path) = write_llm_route_config();
    let mut cfg = filter_config(path);
    cfg.body_access = access;
    cfg.max_buffer_bytes = buffer;
    cfg.llm.max_request_bytes = inference;
    let filter = PolicyFilter::new(cfg, None).unwrap();
    assert_eq!(
        filter.request_body_mode(),
        BodyMode::StreamBuffer {
            max_bytes: Some(expected_request)
        }
    );
    assert_eq!(
        filter.response_body_mode(),
        expected_response.map_or(BodyMode::Stream, |limit| BodyMode::StreamBuffer {
            max_bytes: Some(limit)
        })
    );
    let expected_access = if matches!(access, BodyAccessMode::ReadWrite) {
        BodyAccess::ReadWrite(crate::BodyRequirement::Required)
    } else {
        BodyAccess::ReadOnly(crate::BodyRequirement::Required)
    };
    assert_eq!(filter.request_body_access(), expected_access);
}

#[test]
fn rejects_an_out_of_range_inference_ceiling() {
    for (max_request_bytes, expected) in [
        (0, "llm.max_request_bytes must be > 0"),
        (praxis_core::config::MAX_BUFFER_BYTES + 1, "exceeds the maximum"),
    ] {
        let (_dir, path) = write_llm_route_config();
        let err = PolicyFilter::new(
            PolicyFilterConfig {
                llm: super::config::LlmOptions {
                    max_request_bytes,
                    ..Default::default()
                },
                ..filter_config(path)
            },
            None,
        )
        .err()
        .unwrap_or_else(|| panic!("{max_request_bytes} must be rejected"))
        .to_string();
        assert!(err.contains(expected), "got: {err}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_parsed_model_reaches_filter_metadata() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/v1/chat/completions");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    let body = bytes::Bytes::from_static(br#"{"model":"allowed-model","stream":true,"messages":[]}"#);

    drop(
        filter
            .on_request_body(&mut ctx, &mut Some(body), true)
            .await
            .expect("filter ran"),
    );

    assert_eq!(ctx.filter_metadata.get("llm.model"), Some("allowed-model"));
    assert_eq!(
        ctx.filter_metadata.get("llm.stream"),
        Some("true"),
        "the request streaming flag is available to subsequent filters",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn inference_request_without_a_token_is_rejected_by_identity() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let req = make_request(Method::POST, "/v1/chat/completions");
    let mut ctx = make_filter_context(&req);
    let body = bytes::Bytes::from_static(br#"{"model":"allowed-model","messages":[]}"#);

    let action = filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran");
    assert!(
        matches!(&action, FilterAction::Reject(rejection) if rejection.status == 401),
        "an unauthenticated inference call is an identity failure, not a policy deny; got {action:?}",
    );
}

/// Build a read-write inference policy filter.
pub(super) fn build_read_write_filter(config_path: String) -> PolicyFilter {
    PolicyFilter::new(
        PolicyFilterConfig {
            environment: None,
            config_path,
            allow_private_idp: false,
            trusted_private_endpoints: vec![],
            trusted_proxies: vec![],
            body_access: BodyAccessMode::ReadWrite,
            require_protocol_metadata: true,
            init_timeout_secs: 30,
            max_buffer_bytes: 10_485_760,
            llm: super::config::LlmOptions::default(),
            context_headers: HashMap::default(),
            dpop_replay_store: super::config::DpopReplayStore::Memory,
            session_id_header: None,
            context_meta: ContextMetaConfig::default(),
            secrets: SecretRefreshConfig::default(),
        },
        None,
    )
    .expect("filter should construct")
}

/// Build a read-write inference filter whose hook policy needs no LLM route.
fn build_hook_read_write_filter(config_path: String) -> PolicyFilter {
    let llm = super::config::LlmOptions {
        require_route: false,
        ..Default::default()
    };
    PolicyFilter::new(
        PolicyFilterConfig {
            environment: None,
            config_path,
            allow_private_idp: false,
            trusted_private_endpoints: vec![],
            trusted_proxies: vec![],
            body_access: BodyAccessMode::ReadWrite,
            require_protocol_metadata: true,
            init_timeout_secs: 30,
            max_buffer_bytes: 10_485_760,
            llm,
            context_headers: HashMap::default(),
            dpop_replay_store: super::config::DpopReplayStore::Memory,
            session_id_header: None,
            context_meta: ContextMetaConfig::default(),
            secrets: SecretRefreshConfig::default(),
        },
        None,
    )
    .expect("hook-dispatch filter should construct")
}

/// Run an inference request admitted by the test policy.
async fn admit_inference(filter: &PolicyFilter, ctx: &mut crate::HttpFilterContext<'_>) {
    let mut request = Some(bytes::Bytes::from_static(INFERENCE_REQUEST));
    drop(
        filter
            .on_request_body(ctx, &mut request, true)
            .await
            .expect("request phase ran"),
    );
}

/// Run both response phases; `None` is a response that ends at its headers.
async fn finish_inference_response<'a>(
    filter: &PolicyFilter,
    ctx: &mut crate::HttpFilterContext<'a>,
    response: &'a mut crate::Response,
    body: Option<&'static str>,
) -> Result<(), crate::FilterError> {
    if body.is_none() {
        response.status = http::StatusCode::NO_CONTENT;
    }
    ctx.response_header = Some(response);
    let head = filter.on_response(ctx).await?;
    assert!(matches!(head, FilterAction::Continue), "{head:?}");
    ctx.response_header = None;
    if let Some(body) = body {
        let mut body = Some(bytes::Bytes::from_static(body.as_bytes()));
        let action = filter.on_response_body(ctx, &mut body, true).await?;
        assert!(matches!(action, FilterAction::Continue), "{action:?}");
    }
    Ok(())
}

/// Return a chat request containing redactable text.
const MUTATED_REQUEST: &[u8] = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"secret"}]}"#;

/// Return a minimal admitted chat request.
const INFERENCE_REQUEST: &[u8] = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;

/// Return a completion within the token budget.
const WITHIN_BUDGET_RESPONSE: &str = r#"{"model":"gpt-4o","usage":{"prompt_tokens":5,"completion_tokens":5,"total_tokens":10},"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"hi"}}]}"#;

/// Return a completion over the token budget.
pub(super) const OVER_BUDGET_RESPONSE: &str = r#"{"model":"gpt-4o","usage":{"prompt_tokens":5000,"completion_tokens":4999,"total_tokens":9999},"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"a long answer"}}]}"#;

/// Return a short completion over the token budget.
const TINY_OVER_BUDGET_RESPONSE: &str = r#"{"usage":{"total_tokens":9999}}"#;

/// Return a non-JSON response body.
const NON_JSON_RESPONSE: &str = "upstream failure, not JSON";

/// Return a newline-delimited JSON stream, as native Ollama chat sends by default.
const UNDECLARED_NDJSON_RESPONSE: &str = "{\"message\":{\"role\":\"assistant\",\"content\":\"SENTINEL with enough room\"},\"done\":false}\n{\"message\":{\"role\":\"assistant\",\"content\":\" for a fitted denial envelope\"},\"done\":true}\n";

/// Return a JSON-RPC tool result.
const MCP_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok, with enough room for the round-trip"}]}}"#;

/// Both CMF paths must reuse correlation even after the shared context changes.
#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear request/response lifecycle for both CMF paths"
)]
async fn request_context_reaches_llm_and_mcp_body_hooks() {
    use crate::trace_context::TraceContext;

    for tool in [false, true] {
        let (_dir, path) = write_llm_post_config();
        let mut yaml = std::fs::read_to_string(&path).unwrap()
            .replace("require(authenticated)", "require(authenticated, request.environment == 'production', request.request_id == 'correlated', exists(request.trace_id), exists(request.timestamp))")
            .replace("completion.tokens.total > 100: deny('completion too long', 'completion_too_long')", "request.request_id == 'correlated': deny('correlation_seen', 'correlation_seen')");
        if tool {
            yaml = yaml.replace("llm: \"*\"", "tool: echo");
        }
        std::fs::write(&path, yaml).unwrap();
        let mut cfg = filter_config(path);
        cfg.environment = Some("production".into());
        cfg.body_access = BodyAccessMode::ReadWrite;
        let filter = PolicyFilter::new(cfg, None).unwrap();
        let req = request_for_alice();
        let mut ctx = make_filter_context(&req);
        ctx.current_filter_id = Some(0);
        ctx.extensions
            .insert(TraceContext::new("correlated".into(), "trace".into(), "01".into()));
        let request = if tool {
            ctx.filter_metadata
                .insert("mcp.method", "tools/call")
                .expect("entry must fit in the filter's metadata");
            ctx.filter_metadata
                .insert("mcp.name", "echo")
                .expect("entry must fit in the filter's metadata");
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#
        } else {
            r#"{"model":"gpt-4o","messages":[]}"#
        };
        let action = filter
            .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from_static(request.as_bytes())), true)
            .await
            .unwrap();
        assert!(
            matches!(action, FilterAction::BodyDone),
            "request metadata must satisfy policy: {action:?}"
        );
        ctx.extensions
            .get_mut::<TraceContext>()
            .unwrap()
            .set_request_id("later".into());
        let mut response = crate::test_utils::make_response();
        response
            .headers
            .insert("content-type", HeaderValue::from_static("application/json"));
        ctx.response_header = Some(&mut response);
        let response_body = if tool { MCP_RESPONSE } else { WITHIN_BUDGET_RESPONSE };
        let mut padded = response_body.as_bytes().to_vec();
        padded.resize(4096, b' ');
        let mut body = Some(bytes::Bytes::from(padded));
        drop(filter.on_response_body(&mut ctx, &mut body, true).await.unwrap());
        let parsed: serde_json::Value = serde_json::from_slice(&body.unwrap()).unwrap();
        assert!(
            parsed.to_string().contains("correlation_seen"),
            "the response must retain the request metadata: {parsed}"
        );
    }
}

/// Run an inference request and response through the filter.
async fn inference_round_trip(
    filter: &PolicyFilter,
    request_body: &'static str,
    response_body: &'static str,
    content_type: &'static str,
) -> bytes::Bytes {
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference_payload(filter, &mut ctx, request_body).await;

    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static(content_type));
    ctx.response_header = Some(&mut response);
    let head_action = filter.on_response(&mut ctx).await.expect("response head phase ran");
    assert!(
        matches!(head_action, FilterAction::Continue),
        "response head action: {head_action:?}"
    );
    ctx.response_header = None;

    let mut body = Some(bytes::Bytes::from_static(response_body.as_bytes()));
    drop(
        filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect("response phase ran"),
    );
    body.expect("response body")
}

/// Admit the caller's inference payload before response-phase assertions.
async fn admit_inference_payload(
    filter: &PolicyFilter,
    ctx: &mut crate::HttpFilterContext<'_>,
    request_body: &'static str,
) {
    let mut request = Some(bytes::Bytes::from_static(request_body.as_bytes()));
    let action = filter
        .on_request_body(ctx, &mut request, true)
        .await
        .expect("request phase ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "the request half must admit before the response half is meaningful; got {action:?}",
    );
}

#[test]
fn a_response_hook_does_not_deadlock_a_current_thread_worker() {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (_dir, path) = write_llm_post_config();
        let filter = build_read_write_filter(path);
        let worker = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        let body = worker.block_on(inference_round_trip(
            &filter,
            r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
            WITHIN_BUDGET_RESPONSE,
            "application/json",
        ));
        drop(done_tx.send(body));
    });

    let body = done_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("a response hook must complete on a current-thread worker instead of deadlocking");
    let parsed: serde_json::Value =
        serde_json::from_slice(&body).unwrap_or_else(|e| panic!("the response must stay JSON; got {body:?} ({e})"));
    assert!(
        parsed.is_object(),
        "the admitted completion must reach the client; got {body:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_parked_response_hook_leaves_the_worker_free_for_another_stream() {
    let (_dir, path, parking) = write_parking_config("test/parking-sibling", Parking::default(), 30, 1);
    let filter = Arc::new(build_hook_read_write_filter(path));
    let parked = tokio::spawn({
        let filter = Arc::clone(&filter);
        async move { respond_to_inference(&filter, PARKED_REQUEST).await }
    });
    wait_for_parked_hooks(&parking, 1, PROMPT).await;

    let sibling = tokio::time::timeout(PROMPT, respond_to_inference(&filter, SIBLING_REQUEST)).await;
    assert!(
        matches!(sibling, Ok(Ok(FilterAction::Continue))),
        "a second stream on the same current-thread worker must finish while the first one's hook waits; \
         got {sibling:?}"
    );
    assert!(!parked.is_finished(), "the first stream is still waiting on its hook");

    parking.release.notify_one();
    let finished = tokio::time::timeout(PROMPT, parked).await;
    assert!(
        matches!(finished, Ok(Ok(Ok(FilterAction::Continue)))),
        "the first stream must finish once its hook is released; got {finished:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_response_hook_past_the_dispatch_bound_fails_and_is_dropped() {
    let parking = Parking {
        hold: Some(std::time::Duration::from_millis(900)),
        ..Parking::default()
    };
    let (_dir, path, parking) = write_parking_config("test/parking-timeout", parking, 1, 3);
    let filter = build_hook_read_write_filter(path);

    let result = respond_to_inference(&filter, PARKED_REQUEST).await;
    let error = result.expect_err("a dispatch past its bound must fail under failure_mode");
    assert!(
        error.to_string().contains("hook did not finish within 2s"),
        "the response dispatch bound (twice the 1 s plugin timeout) must end the dispatch: {error}"
    );
    wait_for_parked_hooks(&parking, 0, std::time::Duration::from_millis(300)).await;
}

/// Bound on each wait for something the filter should do promptly.
const PROMPT: std::time::Duration = std::time::Duration::from_secs(5); // 5 s

/// The model whose response hook parks in [`ParkingPlugin`].
///
/// [`ParkingPlugin`]: ParkingPlugin
const PARKED_MODEL: &str = "parked-model";

/// An inference request for [`PARKED_MODEL`].
const PARKED_REQUEST: &str = r#"{"model":"parked-model","messages":[{"role":"user","content":"hi"}]}"#;

/// An inference request whose response hook does not park.
const SIBLING_REQUEST: &str = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;

/// Shared state of every [`ParkingPlugin`] one factory builds.
///
/// [`ParkingPlugin`]: ParkingPlugin
#[derive(Clone, Default)]
struct Parking {
    /// Hooks waiting now; a hook leaves the count when it ends or is dropped.
    parked: Arc<AtomicUsize>,

    /// Wakes one waiting hook.
    release: Arc<tokio::sync::Notify>,

    /// When set, a hook waits this long instead of for a release.
    hold: Option<std::time::Duration>,
}

/// Takes its hook out of [`Parking::parked`] when dropped.
struct ParkedGuard(Arc<AtomicUsize>);

impl Drop for ParkedGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// `cmf.llm_output` plugin that waits on [`PARKED_MODEL`] responses and
/// allows every other one at once.
struct ParkingPlugin {
    /// The plugin's configuration.
    cfg: PluginConfig,

    /// Where the hook reports and waits.
    parking: Parking,
}

impl Plugin for ParkingPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for ParkingPlugin {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        if extensions.llm.as_ref().and_then(|llm| llm.model_id.as_deref()) == Some(PARKED_MODEL) {
            self.parking.parked.fetch_add(1, Ordering::SeqCst);
            let _guard = ParkedGuard(Arc::clone(&self.parking.parked));
            match self.parking.hold {
                Some(hold) => tokio::time::sleep(hold).await,
                None => self.parking.release.notified().await,
            }
        }
        PluginResult::allow()
    }
}

/// Factory serving [`ParkingPlugin`] on `cmf.llm_output`.
///
/// [`ParkingPlugin`]: ParkingPlugin
struct ParkingFactory(Parking);

impl PluginFactory for ParkingFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(ParkingPlugin {
            cfg: config.clone(),
            parking: self.0.clone(),
        });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![("cmf.llm_output", adapter)],
        })
    }
}

/// Write a hook-dispatch inference policy whose response phase runs
/// `instances` [`ParkingPlugin`]s of `kind` sharing `parking` in turn, each
/// bounded by `plugin_timeout_secs`.
///
/// [`ParkingPlugin`]: ParkingPlugin
fn write_parking_config(
    kind: &'static str,
    parking: Parking,
    plugin_timeout_secs: u64,
    instances: usize,
) -> (TempDir, String, Parking) {
    let shared = parking.clone();
    register_policy_plugin_factory(kind, Arc::new(move || Box::new(ParkingFactory(shared.clone()))));
    let (dir, path) = write_llm_post_config();
    let yaml = std::fs::read_to_string(&path).expect("read inference policy");
    let mut document: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("parse inference policy");
    let root = document.as_mapping_mut().expect("policy document is a mapping");
    root.remove("global");
    root.remove("routes");
    root.insert(
        serde_yaml::Value::from("engine_settings"),
        serde_yaml::from_str(&format!("{{dispatch: hooks, plugin_timeout: {plugin_timeout_secs}}}"))
            .expect("parse engine settings"),
    );
    let plugins = root
        .get_mut("plugins")
        .and_then(serde_yaml::Value::as_sequence_mut)
        .expect("plugins list");
    for index in 0..instances {
        plugins.push(
            serde_yaml::from_str(&format!(
                "{{name: park-{index}, kind: {kind}, hooks: [cmf.llm_output], mode: sequential}}"
            ))
            .expect("parse parking plugin"),
        );
    }
    std::fs::write(&path, serde_yaml::to_string(&document).expect("render parking policy"))
        .expect("write parking policy");
    (dir, path, parking)
}

/// Wait up to `within` until exactly `count` parking hooks are waiting.
async fn wait_for_parked_hooks(parking: &Parking, count: usize, within: std::time::Duration) {
    let settled = tokio::time::timeout(within, async {
        while parking.parked.load(Ordering::SeqCst) != count {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(
        settled.is_ok(),
        "expected {count} parked response hooks within {within:?}, found {}",
        parking.parked.load(Ordering::SeqCst)
    );
}

/// Admit `request_body` for alice, then run a JSON completion through both
/// response phases and return the body phase's result.
async fn respond_to_inference(
    filter: &PolicyFilter,
    request_body: &'static str,
) -> Result<FilterAction, crate::FilterError> {
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference_payload(filter, &mut ctx, request_body).await;
    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("application/json"));
    ctx.response_header = Some(&mut response);
    let head = filter.on_response(&mut ctx).await?;
    assert!(matches!(head, FilterAction::Continue), "response head action: {head:?}");
    ctx.response_header = None;
    let mut body = Some(bytes::Bytes::from_static(WITHIN_BUDGET_RESPONSE.as_bytes()));
    filter.on_response_body(&mut ctx, &mut body, true).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deny_too_large_for_the_committed_length_stays_valid_json() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);

    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        TINY_OVER_BUDGET_RESPONSE,
        "application/json",
    )
    .await;

    assert_eq!(
        body.len(),
        TINY_OVER_BUDGET_RESPONSE.len(),
        "the body must still match the Content-Length already on the wire",
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&body).unwrap_or_else(|e| panic!("a deny body must parse; got {body:?} ({e})"));
    assert!(
        parsed.is_object(),
        "the degraded envelope must still be a JSON object; got {body:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_field_mutator_leaves_an_inference_request_untouched() {
    let (_dir, path) = write_llm_mutator_config();
    let filter = build_read_write_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let mut request = Some(bytes::Bytes::from_static(MUTATED_REQUEST));
    drop(
        filter
            .on_request_body(&mut ctx, &mut request, true)
            .await
            .expect("request phase ran"),
    );
    assert_eq!(
        request.expect("request body"),
        bytes::Bytes::from_static(MUTATED_REQUEST),
        "the upstream must receive the original body, not a partial redaction",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_field_mutator_leaves_an_inference_response_untouched() {
    let (_dir, path) = write_llm_mutator_config();
    let filter = build_read_write_filter(path);

    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"secret"}]}"#,
        WITHIN_BUDGET_RESPONSE,
        "application/json",
    )
    .await;

    assert_eq!(
        body,
        bytes::Bytes::from_static(WITHIN_BUDGET_RESPONSE.as_bytes()),
        "the client must receive the upstream body, not a partial redaction",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn allowed_inference_without_mutation_does_not_warn() {
    let (_dir, path) = write_llm_post_only_config();
    let filter = build_read_write_filter(path);
    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        WITHIN_BUDGET_RESPONSE,
        "application/json",
    )
    .await;
    assert_eq!(
        body,
        bytes::Bytes::from_static(WITHIN_BUDGET_RESPONSE.as_bytes()),
        "clean response is unchanged"
    );
    assert_eq!(
        filter.mutation_warning_flags(),
        (false, false),
        "no CMF payload changed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn accepted_inference_payload_mutation_sets_both_warning_flags() {
    let (_dir, path) = write_inference_payload_mutator_config();
    let filter = build_read_write_filter(path);
    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        WITHIN_BUDGET_RESPONSE,
        "application/json",
    )
    .await;
    assert_eq!(
        body,
        bytes::Bytes::from_static(WITHIN_BUDGET_RESPONSE.as_bytes()),
        "unsupported rewrite keeps wire bytes"
    );
    assert_eq!(
        filter.mutation_warning_flags(),
        (true, true),
        "both CMF mutations were accepted"
    );
}

#[test]
fn a_post_only_inference_policy_is_active() {
    let (_dir, path) = write_llm_post_only_config();
    let filter = build_read_write_filter(path);
    assert_eq!(
        filter.derived_shape(),
        (false, true),
        "a post-only `llm:` policy declares entity routes, so authorization belongs at the body phase",
    );
    assert_eq!(filter.derived_llm_shape(), (true, true));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_post_only_inference_policy_denies_an_over_budget_completion() {
    let (_dir, path) = write_llm_post_only_config();
    let filter = build_read_write_filter(path);

    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        OVER_BUDGET_RESPONSE,
        "application/json",
    )
    .await;

    let parsed: serde_json::Value = serde_json::from_slice(&body).expect("deny body is JSON");
    assert_eq!(
        parsed["error"]["code"], "completion_too_long",
        "a post-only policy must reach its response rule; got {body:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unclassified_json_rpc_body_with_a_model_is_denied() {
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_filter(path);

    let action = dispatch_inference_as(
        &filter,
        "alice",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"},"model":"allowed-model"}"#,
    )
    .await;
    let FilterAction::Reject(rejection) = action else {
        panic!("an unclassified body carrying both coordinates must be denied; got {action:?}");
    };
    assert!(
        has_header(&rejection, "x-policy-violation", "llm.ambiguous_entity"),
        "the deny must name the ambiguity rather than authorizing the model; got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unclassified_json_rpc_body_reports_the_classifier() {
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_filter(path);

    let action = dispatch_inference_as(
        &filter,
        "alice",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#,
    )
    .await;
    assert!(
        matches!(&action, FilterAction::Reject(rejection) if rejection.status == 500),
        "a mixed policy must still fail closed on a missing classifier; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_get_carrying_a_body_is_still_evaluated() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::GET, "/v1/chat/completions");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    let mut body = Some(bytes::Bytes::from_static(br#"{"model":"other-model","messages":[]}"#));

    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("filter ran");
    let FilterAction::Reject(rejection) = action else {
        panic!("a GET carrying a model must be evaluated, not waved through; got {action:?}");
    };
    assert!(
        has_header(&rejection, "x-policy-violation", "model_not_allowed"),
        "the catch-all must decide it; got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_type_sharing_the_sse_prefix_is_not_treated_as_sse() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);

    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        OVER_BUDGET_RESPONSE,
        "text/event-streamx",
    )
    .await;

    let parsed: serde_json::Value = serde_json::from_slice(&body).expect("deny body is JSON");
    assert_eq!(
        parsed["error"]["code"], "completion_too_long",
        "a different media type must follow buffered policy",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sse_completion_policy_preserves_nested_stream_during_listener_handoff() {
    use crate::extensions::InferenceResponseHead;

    let (_dir, path) = write_llm_post_config();
    let filter = build_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;
    let mut response = sse_response(http::StatusCode::OK);
    ctx.response_header = Some(&mut response);
    InferenceResponseHead::capture(&mut ctx);
    let headers = &mut ctx.response_header.as_mut().expect("response").headers;
    headers.remove("content-type");
    headers.insert("content-length", HeaderValue::from_static("0"));
    ctx.resume_nested_response();
    InferenceResponseHead::capture(&mut ctx);
    let action = filter.on_response(&mut ctx).await.expect("response head");
    assert!(matches!(action, FilterAction::Reject(rejection) if rejection.status == 403));

    // The handoff applies only once. A new response must refresh both facts.
    InferenceResponseHead::capture(&mut ctx);
    assert!(!InferenceResponseHead::is_event_stream(&ctx));
    assert!(InferenceResponseHead::ends_at_headers(&ctx));
}

#[tokio::test(flavor = "multi_thread")]
async fn sse_completion_policy_uses_original_framing_after_header_edits() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);
    for empty in [false, true] {
        let req = request_for_alice();
        let mut ctx = make_filter_context(&req);
        admit_inference(&filter, &mut ctx).await;
        let mut response = sse_response(http::StatusCode::OK);
        if empty {
            response.headers.insert("content-length", HeaderValue::from_static("0"));
        }
        ctx.response_header = Some(&mut response);
        crate::extensions::InferenceResponseHead::capture(&mut ctx);
        let headers = &mut ctx.response_header.as_mut().expect("response").headers;
        if empty {
            headers.remove("content-length");
        } else {
            headers.insert("content-length", HeaderValue::from_static("0"));
        }
        let action = filter.on_response(&mut ctx).await.expect("response head");
        if empty {
            assert!(matches!(action, FilterAction::Continue));
        } else {
            assert!(matches!(action, FilterAction::Reject(rejection) if rejection.status == 403));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sse_completion_policy_respects_http2_end_stream_on_headers() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);
    for (ended, zero_length) in [(true, false), (true, true), (false, false)] {
        let req = request_for_alice();
        let mut ctx = make_filter_context(&req);
        admit_inference(&filter, &mut ctx).await;
        let mut response = sse_response(http::StatusCode::OK);
        if zero_length {
            response.headers.insert("content-length", HeaderValue::from_static("0"));
        }
        ctx.upstream_head_ended_stream = ended;
        ctx.response_header = Some(&mut response);
        let action = filter.on_response(&mut ctx).await.expect("response head");
        if ended {
            assert!(matches!(action, FilterAction::Continue));
        } else {
            assert!(matches!(action, FilterAction::Reject(rejection) if rejection.status == 403));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sse_with_parameters_or_mixed_case_is_rejected_at_headers() {
    let (_dir, path) = write_llm_post_config();
    for filter in [build_read_write_filter(path.clone()), build_filter(path)] {
        for content_type in [
            "text/event-stream",
            "text/event-stream; charset=utf-8",
            "TEXT/EVENT-STREAM",
        ] {
            let req = request_for_alice();
            let mut ctx = make_filter_context(&req);
            admit_inference(&filter, &mut ctx).await;
            let mut response = crate::test_utils::make_response();
            response
                .headers
                .insert("content-type", HeaderValue::from_static(content_type));
            ctx.response_header = Some(&mut response);
            let action = filter.on_response(&mut ctx).await.expect("response head");
            let FilterAction::Reject(rejection) = action else {
                panic!("expected streaming rejection for {content_type}");
            };
            assert_eq!(rejection.status, 403);
            assert!(has_header(
                &rejection,
                "x-policy-violation",
                "llm.streaming_response_unsupported"
            ));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_content_hook_only_blocks_streaming_when_its_conditions_match() {
    let (_dir, path) = write_llm_hook_response_context_config();
    let yaml = std::fs::read_to_string(&path)
        .expect("read hook policy")
        .replace("- metadata_only_response", "- read_subject")
        .replace(
            "kind: test/response-context",
            "kind: test/response-context\n  conditions:\n  - user_patterns: [alice]",
        );
    std::fs::write(&path, yaml).expect("write conditioned hook policy");
    let filter = build_hook_read_write_filter(path);
    for (user, rejected) in [("alice", true), ("bob", false)] {
        let mut req = request_for_alice();
        let token = mint_jwt(&standard_claims(user));
        req.headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).expect("header"),
        );
        let mut ctx = make_filter_context(&req);
        admit_inference(&filter, &mut ctx).await;
        let mut response = sse_response(http::StatusCode::OK);
        ctx.response_header = Some(&mut response);
        let action = filter.on_response(&mut ctx).await.expect("stream response head");
        assert_eq!(
            matches!(action, FilterAction::Reject(_)),
            rejected,
            "the response decision must follow the configured hook condition for {user}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_past_the_inference_ceiling_is_rejected() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            max_request_bytes: 64,
            ..Default::default()
        },
    );

    let padding = "x".repeat(256);
    let body = format!(r#"{{"model":"allowed-model","messages":[],"pad":"{padding}"}}"#);
    let action = dispatch_inference_as(&filter, "alice", &body).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("a body past the ceiling must be rejected; got {action:?}");
    };
    assert_eq!(rejection.status, 413, "the client can act on this by sending less");
    assert!(
        has_header(&rejection, "x-policy-violation", "llm.body_too_large"),
        "got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_json_completion_runs_output_denial() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    for upstream in [
        &br#"{"choices":[{"message":{"content":"SENTINEL"}}]}"#[..],
        &br#"["SENTINEL", "more content to fit a denial envelope"]"#[..],
        &br#""SENTINEL with enough content to fit a denial envelope""#[..],
        &br#"{"choices":["SENTINEL"],"broken": "unfinished""#[..],
    ] {
        assert_json_completion_withheld(&filter, upstream).await;
    }
    let (_dir, path) = write_llm_output_rule("result == 'SENTINEL': deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    let clean = br#"{"choices":[{"message":{"content":"clean"}}]}"#;
    assert_json_completion_unchanged(&filter, clean).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn non_json_inference_response_contract_is_preserved() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    assert_nonjson_status_controls(&filter).await;
    assert_empty_json_and_error_status(&filter).await;
    assert_host_nonobject_fallback().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn declared_json_media_types_fail_closed_for_unreadable_completions() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    let malformed = b"{\"choices\":[{\"message\":{\"content\":\"SENTINEL with enough room for a fitted denial envelope\"}}],\"broken\":";
    for (content_type, withheld) in [
        ("application/json", true),
        ("APPLICATION/JSON; charset=utf-8", true),
        ("application/problem+json", true),
        ("Application/Vnd.Example+Json; version=1", true),
        ("application/json-seq", true),
        ("application/vnd.example+json-suffix", true),
        ("text/json", true),
        ("audio/mpeg", false),
    ] {
        let response = response_with_content_type(content_type);
        let result = evaluate_inference_response(&filter, response, malformed, None).await;
        assert!(matches!(result.head, FilterAction::Continue), "{content_type}");
        let served = result.body.expect("body hook ran");
        if withheld {
            assert_ne!(served.as_ref(), malformed.as_slice(), "{content_type} must fail closed");
            assert!(!served.windows(8).any(|part| part == b"SENTINEL"), "{content_type}");
        } else {
            assert_eq!(
                served.as_ref(),
                malformed.as_slice(),
                "{content_type} is opaque media outside completion checks"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn object_completions_are_inspected_even_without_declared_json() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    let upstream = br#"{"choices":[{"message":{"content":"SENTINEL with enough room for a fitted denial envelope"}}]}"#;
    for content_type in ["application/problem+json", "text/plain", "audio/mpeg"] {
        let response = response_with_content_type(content_type);
        let result = evaluate_inference_response(&filter, response, upstream, None).await;
        let served = result.body.expect("body hook ran");
        assert!(!served.windows(8).any(|part| part == b"SENTINEL"), "{content_type}");
    }
}

/// Build a successful response advertising one static media type.
fn response_with_content_type(content_type: &'static str) -> crate::context::Response {
    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static(content_type));
    response
}

/// Preserve media types, provider errors, and empty/bodyless response bytes.
async fn assert_nonjson_status_controls(filter: &PolicyFilter) {
    for (status, content_type, upstream) in [
        (http::StatusCode::OK, "audio/mpeg", &b"binary\0SENTINEL"[..]),
        (
            http::StatusCode::BAD_GATEWAY,
            "application/json",
            &b"[\"provider error\"]"[..],
        ),
        (http::StatusCode::OK, "application/json", &b""[..]),
        (http::StatusCode::NO_CONTENT, "application/json", &b""[..]),
        (http::StatusCode::NOT_MODIFIED, "application/json", &b""[..]),
    ] {
        let mut response = crate::test_utils::make_response();
        response.status = status;
        response
            .headers
            .insert("content-type", HeaderValue::from_str(content_type).expect("media type"));
        let result = evaluate_inference_response(filter, response, upstream, None).await;
        assert_eq!(
            result.body.as_deref(),
            Some(upstream),
            "{status} {content_type} remains intact"
        );
    }
}

/// Preserve a declared zero-length result while still evaluating error objects.
async fn assert_empty_json_and_error_status(filter: &PolicyFilter) {
    let mut response = json_response();
    response.headers.insert("content-length", HeaderValue::from_static("0"));
    let result = evaluate_inference_response(filter, response, b"", None).await;
    assert!(matches!(result.head, FilterAction::Continue));
    assert_eq!(result.body.as_deref(), Some(&b""[..]));
    let mut response = json_response();
    response.status = http::StatusCode::BAD_GATEWAY;
    let upstream = br#"{"error":"provider error with enough room for a fitted policy denial"}"#;
    let result = evaluate_inference_response(filter, response, upstream, None).await;
    assert_ne!(
        result.body.as_deref(),
        Some(upstream.as_slice()),
        "object-shaped errors still run post policy",
    );
}

/// A trusted host keeps metadata-only output for a non-object body.
async fn assert_host_nonobject_fallback() {
    let (_dir, path) = write_llm_response_context_config(true);
    let filter = build_read_write_filter(path);
    let result = evaluate_inference_response(
        &filter,
        json_response(),
        b"[\"provider-shaped but non-object\"]",
        Some(PolicyResponseContext::default()),
    )
    .await;
    assert_eq!(
        result
            .output
            .as_ref()
            .and_then(PolicyResponseOutput::violation)
            .map(|item| item.code.as_str()),
        Some("metadata_denied"),
        "non-object host context must publish its metadata denial",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn head_response_preserves_metadata_only_behavior() {
    let (_dir, path) = write_llm_response_context_config(false);
    let filter = build_read_write_filter(path);
    let mut req = request_for_alice();
    req.method = Method::HEAD;
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;
    ctx.extensions.insert(PolicyResponseContext::default());
    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("application/json"));
    response
        .headers
        .insert("content-encoding", HeaderValue::from_static("gzip"));
    ctx.response_header = Some(&mut response);
    let action = filter.on_response(&mut ctx).await.expect("HEAD response policy");
    assert!(matches!(action, FilterAction::Continue), "HEAD has no body to inspect");
    assert!(
        ctx.extensions.get::<PolicyResponseOutput>().is_some(),
        "metadata publishes at the head"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn responses_output_text_reaches_completion_policy() {
    let (_dir, path) = write_llm_output_rule(
        r#"result == 'cleanSENTINEL' | result == '{\"query\":\"SENTINEL\"}': deny('withheld', 'output_withheld')"#,
    );
    let filter = build_read_write_filter(path);
    for output in [
        json!([
            {"type":"message","content":[{"type":"output_text","text":"clean"}]},
            {"type":"message","content":[{"type":"output_text","text":"SENTINEL"}]}
        ]),
        json!([
            {"type":"message","content":[{"type":"output_image","text":"ignored"}]},
            {"type":"function_call","name":"lookup","arguments":"{\"query\":\"SENTINEL\"}"}
        ]),
    ] {
        let upstream = json!({"id":"resp_1","output":output,"metadata":{"benign":true}}).to_string();
        assert_json_completion_withheld(&filter, upstream.as_bytes()).await;
    }
    let clean = json!({"output":[{"type":"message","content":[{"type":"output_image","text":"ignored"}]}]}).to_string();
    assert_json_completion_unchanged(&filter, clean.as_bytes()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn chat_tool_arguments_reach_completion_policy() {
    let (_dir, path) =
        write_llm_output_rule("result == 'cleanSENTINEL' | result == 'SENTINEL': deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    for body in [
        json!({"choices":[
            {"message":{"content":"clean"}},
            {"message":{"tool_calls":[{"function":{"name":"lookup","arguments":"SENTINEL"}}]}}
        ]}),
        json!({"choices":[{"message":{"function_call":{"name":"lookup","arguments":"SENTINEL"}}}]}),
        json!({"choices":[{"text":"SENTINEL"}]}),
        json!({"content":[{"type":"text","text":"SENTINEL"}]}),
    ] {
        let upstream = body.to_string();
        assert_json_completion_withheld(&filter, upstream.as_bytes()).await;
    }
    let clean =
        json!({"choices":[{"message":{"content":null,"tool_calls":[{"function":{"name":"f","arguments":"{}"}}]}}]})
            .to_string();
    assert_json_completion_unchanged(&filter, clean.as_bytes()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_content_encoded_completion_fails_closed() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;

    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("application/json"));
    response
        .headers
        .insert("content-encoding", HeaderValue::from_static("gzip"));
    ctx.response_header = Some(&mut response);

    let action = filter.on_response(&mut ctx).await.expect("response head policy");
    let FilterAction::Reject(rejection) = action else {
        panic!("encoded declared JSON must be rejected before head commit; got {action:?}");
    };
    let parsed: serde_json::Value =
        serde_json::from_slice(rejection.body.as_deref().expect("deny body")).expect("deny body is JSON");
    assert_eq!(
        parsed["error"]["code"], "llm.response_unreadable",
        "an encoded completion must be rejected at the head; got {:?}",
        rejection.body,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn all_declared_json_encoding_fields_are_checked_at_final_head() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    assert_ascii_encoding_cases(&filter).await;
    let unreadable = HeaderValue::from_bytes(&[0xFF]).expect("obs-text header value");
    assert_encoding_case(&filter, vec![unreadable.clone()], true).await;
    assert_encoding_case(
        &filter,
        vec![unreadable.clone(), HeaderValue::from_static("gzip")],
        true,
    )
    .await;
    assert_encoding_case(&filter, vec![HeaderValue::from_static("gzip"), unreadable], true).await;
    assert_encoded_binary_response_allowed(&filter).await;
}

/// Exercise missing, identity, mixed and ambiguous ASCII encoding fields.
async fn assert_ascii_encoding_cases(filter: &PolicyFilter) {
    for (values, rejected) in [
        (&[][..], false),
        (&["identity"][..], false),
        (&["identity", "IDENTITY"][..], false),
        (&["identity, identity"][..], false),
        (&["gzip"][..], true),
        (&["identity,gzip"][..], true),
        (&["identity", "gzip"][..], true),
        (&["gzip", "identity"][..], true),
        (&[""][..], true),
        (&["identity,"][..], true),
    ] {
        let fields = values
            .iter()
            .map(|value| HeaderValue::from_str(value).expect("encoding"))
            .collect();
        assert_encoding_case(filter, fields, rejected).await;
    }
}

/// Check each Content-Encoding field at the head, including host-context precedence.
async fn assert_encoding_case(filter: &PolicyFilter, values: Vec<HeaderValue>, rejected: bool) {
    let mut response = json_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("application/problem+json"));
    for value in values {
        response.headers.append(http::header::CONTENT_ENCODING, value);
    }
    let result = evaluate_inference_response(
        filter,
        response,
        WITHIN_BUDGET_RESPONSE.as_bytes(),
        Some(PolicyResponseContext::default()),
    )
    .await;
    assert_eq!(matches!(result.head, FilterAction::Reject(_)), rejected);
    if rejected {
        assert!(result.output.is_none(), "head rejection precedes host publication");
    }
}

/// Encoded binary output remains outside the declared JSON contract.
async fn assert_encoded_binary_response_allowed(filter: &PolicyFilter) {
    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("audio/mpeg"));
    response
        .headers
        .insert("content-encoding", HeaderValue::from_static("gzip"));
    let result = evaluate_inference_response(filter, response, b"opaque", None).await;
    assert!(
        matches!(result.head, FilterAction::Continue),
        "encoded binary remains supported"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn early_hints_sse_does_not_release_json_policy_body() {
    let (_dir, path) = write_llm_output_rule("result == 'SENTINEL': deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    for (with_host, forbidden) in [(false, true), (true, true), (false, false), (true, false)] {
        assert_early_hints_json_case(&filter, with_host, forbidden).await;
    }
}

/// Run 103 SSE followed by a final JSON head on one admitted request.
async fn assert_early_hints_json_case(filter: &PolicyFilter, with_host: bool, forbidden: bool) {
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(filter, &mut ctx).await;
    if with_host {
        ctx.extensions.insert(PolicyResponseContext::default());
    }
    let mut early = sse_response(http::StatusCode::EARLY_HINTS);
    ctx.response_header = Some(&mut early);
    assert!(matches!(filter.on_response(&mut ctx).await, Ok(FilterAction::Continue)));
    let mut final_head = json_response();
    ctx.response_header = Some(&mut final_head);
    assert!(matches!(filter.on_response(&mut ctx).await, Ok(FilterAction::Continue)));
    ctx.response_header = None;
    assert_json_body_after_hints(filter, &mut ctx, forbidden, with_host).await;
}

/// Require a split JSON response to stay buffered and receive its final decision.
async fn assert_json_body_after_hints(
    filter: &PolicyFilter,
    ctx: &mut crate::HttpFilterContext<'_>,
    forbidden: bool,
    with_host: bool,
) {
    let answer = if forbidden { "SENTINEL" } else { "clean" };
    let upstream = json!({"choices":[{"message":{"content":answer}}]}).to_string();
    let mut first = Some(bytes::Bytes::copy_from_slice(&upstream.as_bytes()[..12]));
    let first_action = filter
        .on_response_body(ctx, &mut first, false)
        .await
        .expect("first chunk");
    assert!(
        matches!(first_action, FilterAction::Continue),
        "JSON first chunk stays buffered"
    );
    let mut complete = Some(bytes::Bytes::copy_from_slice(upstream.as_bytes()));
    let eof_action = filter
        .on_response_body(ctx, &mut complete, true)
        .await
        .expect("JSON EOF");
    assert!(matches!(eof_action, FilterAction::Continue));
    let served = complete.expect("served body");
    assert_json_after_hints_content(&served, &upstream, forbidden);
    assert_eq!(ctx.extensions.get::<PolicyResponseOutput>().is_some(), with_host);
}

/// Check either sentinel suppression or exact clean-body preservation.
fn assert_json_after_hints_content(served: &bytes::Bytes, upstream: &str, forbidden: bool) {
    if forbidden {
        assert!(
            !served.windows(8).any(|part| part == b"SENTINEL"),
            "forbidden text escaped"
        );
    } else {
        assert_eq!(
            served.as_ref(),
            upstream.as_bytes(),
            "clean output remains byte-identical"
        );
    }
}

/// Build an SSE head with a caller-selected status.
fn sse_response(status: http::StatusCode) -> crate::context::Response {
    let mut response = crate::test_utils::make_response();
    response.status = status;
    response
        .headers
        .insert("content-type", HeaderValue::from_static("text/event-stream"));
    response
}

#[tokio::test(flavor = "multi_thread")]
async fn final_sse_policy_classification_ignores_early_hints() {
    let (_dir, path) = write_llm_metadata_only_config(false);
    let filter = build_read_write_filter(path);
    assert_final_sse_after_hints(&filter).await;
    assert_upgrade_keeps_existing_hook_behavior(&filter).await;
}

/// Multiple informational JSON heads do not prevent final SSE release.
async fn assert_final_sse_after_hints(filter: &PolicyFilter) {
    let mut early_heads = [json_response(), json_response()];
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(filter, &mut ctx).await;
    ctx.extensions.insert(PolicyResponseContext::default());
    for early in &mut early_heads {
        early.status = http::StatusCode::EARLY_HINTS;
        ctx.response_header = Some(early);
        assert!(matches!(filter.on_response(&mut ctx).await, Ok(FilterAction::Continue)));
        ctx.response_header = None;
    }
    let mut final_head = sse_response(http::StatusCode::OK);
    ctx.response_header = Some(&mut final_head);
    assert!(matches!(filter.on_response(&mut ctx).await, Ok(FilterAction::Continue)));
    ctx.response_header = None;
    assert_sse_stream_body(filter, &mut ctx).await;
}

/// A genuine final SSE response releases chunks and publishes host output at EOF.
async fn assert_sse_stream_body(filter: &PolicyFilter, ctx: &mut crate::HttpFilterContext<'_>) {
    let mut first = Some(bytes::Bytes::from_static(b"data: hello\n\n"));
    let first_action = filter
        .on_response_body(ctx, &mut first, false)
        .await
        .expect("SSE chunk");
    assert!(
        matches!(first_action, FilterAction::Release),
        "final SSE must release its chunks"
    );
    assert!(ctx.extensions.get::<PolicyResponseOutput>().is_none());
    let mut eof = Some(bytes::Bytes::from_static(b"data: [DONE]\n\n"));
    let eof_action = filter.on_response_body(ctx, &mut eof, true).await.expect("SSE EOF");
    assert!(matches!(eof_action, FilterAction::Continue));
    assert!(
        ctx.extensions.get::<PolicyResponseOutput>().is_some(),
        "host metadata output at EOF"
    );
}

/// A 101 protocol switch remains terminal without a new metadata invocation.
async fn assert_upgrade_keeps_existing_hook_behavior(filter: &PolicyFilter) {
    let req = request_for_alice();
    let mut upgrade_ctx = make_filter_context(&req);
    admit_inference(filter, &mut upgrade_ctx).await;
    upgrade_ctx.extensions.insert(PolicyResponseContext::default());
    let mut upgrade = sse_response(http::StatusCode::SWITCHING_PROTOCOLS);
    upgrade_ctx.response_header = Some(&mut upgrade);
    assert!(matches!(
        filter.on_response(&mut upgrade_ctx).await,
        Ok(FilterAction::Continue)
    ));
    assert!(
        upgrade_ctx.extensions.get::<PolicyResponseOutput>().is_none(),
        "101 retains its hook behavior"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_encoding_is_requested_when_the_policy_evaluates_completions() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;

    assert!(
        ctx.request_headers_to_set
            .iter()
            .any(|(name, value)| name == http::header::ACCEPT_ENCODING && value == "identity"),
        "the upstream must be asked for plain JSON; got {:?}",
        ctx.request_headers_to_set,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_encoding_survives_a_request_only_inference_policy() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/v1/chat/completions");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    let mut request = Some(bytes::Bytes::from_static(br#"{"model":"allowed-model","messages":[]}"#));
    drop(
        filter
            .on_request_body(&mut ctx, &mut request, true)
            .await
            .expect("request phase ran"),
    );

    assert!(
        !ctx.request_headers_to_set
            .iter()
            .any(|(name, _)| name == http::header::ACCEPT_ENCODING),
        "a pre-invocation-only policy reads no completion, so compression should survive",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_label_saved_on_a_response_reaches_the_next_request() -> Result<(), crate::FilterError> {
    for session_store in ["", "  session_store: { kind: memory }\n"] {
        for body in [Some(WITHIN_BUDGET_RESPONSE), Some("[1]"), Some(NON_JSON_RESPONSE), None] {
            let (_dir, path) = write_llm_response_taint_config(session_store)?;
            let filter = build_read_write_filter(path);
            let req = request_for_alice();
            let mut response = crate::test_utils::make_response();
            let mut ctx = make_filter_context(&req);
            let mut request = Some(bytes::Bytes::from_static(INFERENCE_REQUEST));
            let action = filter.on_request_body(&mut ctx, &mut request, true).await?;
            assert!(
                matches!(action, FilterAction::BodyDone),
                "store {session_store:?}: {action:?}"
            );
            ctx.extensions.insert(PolicyResponseContext::new(HashMap::new()));
            finish_inference_response(&filter, &mut ctx, &mut response, body).await?;

            let next = request_for_alice();
            let mut ctx = make_filter_context(&next);
            let mut request = Some(bytes::Bytes::from_static(INFERENCE_REQUEST));
            let action = filter.on_request_body(&mut ctx, &mut request, true).await?;
            assert!(
                matches!(action, FilterAction::Reject(_)),
                "store {session_store:?}, response {body:?}: {action:?}",
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "the regression covers both SSE delivery phases and the published PPE output"
)]
async fn metadata_only_response_context_runs_through_ppe_without_buffering_sse() {
    let (_dir, path) = write_llm_hook_response_context_config();
    let filter = build_hook_read_write_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;
    ctx.extensions.insert(PolicyResponseContext::new(HashMap::from([(
        "quota_input".to_owned(),
        json!({"tokens": 42}),
    )])));

    let mut response = crate::test_utils::make_response();
    response.status = http::StatusCode::TOO_MANY_REQUESTS;
    response
        .headers
        .insert("content-type", HeaderValue::from_static("text/event-stream"));
    response
        .headers
        .insert("x-quota-state", HeaderValue::from_static("limited"));
    ctx.response_header = Some(&mut response);
    let response_action = filter.on_response(&mut ctx).await.expect("response header phase ran");
    assert!(matches!(response_action, FilterAction::Continue));
    ctx.response_header = None;
    let mut body = Some(bytes::Bytes::from_static(b"data: {\"delta\":\"hi\"}\n\n"));
    let action = filter
        .on_response_body(&mut ctx, &mut body, false)
        .await
        .expect("streaming response phase ran");
    assert!(matches!(action, FilterAction::Release));
    assert!(ctx.extensions.get::<PolicyResponseOutput>().is_none());

    let mut body = Some(bytes::Bytes::from_static(b"data: [DONE]\n\n"));
    let action = filter
        .on_response_body(&mut ctx, &mut body, true)
        .await
        .expect("metadata-only response policy ran");

    assert!(matches!(action, FilterAction::Continue));
    assert_eq!(body, Some(bytes::Bytes::from_static(b"data: [DONE]\n\n")));
    let output = ctx
        .extensions
        .get::<PolicyResponseOutput>()
        .expect("PPE output is available to downstream filters");
    assert_eq!(
        output.get("quota_output"),
        Some(&json!({"engine": "ppe", "observed": {"tokens": 42}})),
    );
    assert_eq!(output.get("request_quota"), Some(&json!({"reserved": 50})));
    assert_eq!(output.get("response_invocations"), Some(&json!(1)));
    assert_eq!(
        output.get("response_http"),
        Some(&json!({"status": 429, "quota": "limited"})),
    );
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "the regression verifies header dispatch and a defensive EOF do not double invoke"
)]
async fn pingora_zero_length_response_dispatches_metadata_policy_on_headers_once() {
    let (_dir, path) = write_llm_response_context_config(false);
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;
    ctx.extensions.insert(PolicyResponseContext::default());

    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    ctx.response_header = Some(&mut response);
    let action = filter.on_response(&mut ctx).await.expect("response header phase ran");
    assert!(matches!(action, FilterAction::Continue));
    assert_eq!(
        ctx.extensions
            .get::<PolicyResponseOutput>()
            .and_then(|output| output.get("response_invocations")),
        Some(&json!(1)),
    );

    ctx.response_header = None;
    let mut body = None;
    let action = filter
        .on_response_body(&mut ctx, &mut body, true)
        .await
        .expect("defensive EOF callback ran");
    assert!(matches!(action, FilterAction::Continue));
    assert_eq!(
        ctx.extensions
            .get::<PolicyResponseOutput>()
            .and_then(|output| output.get("response_invocations")),
        Some(&json!(1)),
        "a defensive body EOF must not dispatch metadata policy twice",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn hyper_no_content_response_dispatches_metadata_policy_on_headers() {
    let (_dir, path) = write_llm_response_context_config(false);
    let filter = build_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;
    ctx.extensions.insert(PolicyResponseContext::default());

    let mut response = crate::test_utils::make_response();
    response.status = http::StatusCode::NO_CONTENT;
    ctx.response_header = Some(&mut response);
    let action = filter.on_response(&mut ctx).await.expect("response header phase ran");

    assert!(matches!(action, FilterAction::Continue));
    let output = ctx
        .extensions
        .get::<PolicyResponseOutput>()
        .expect("204 completion publishes metadata policy output during the header phase");
    assert_eq!(output.get("response_invocations"), Some(&json!(1)));
    assert_eq!(
        output.get("response_http"),
        Some(&json!({"status": 204, "quota": null})),
    );
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "the regression exercises both the matching and rejecting response-fact cases"
)]
async fn metadata_only_rules_read_response_status_and_headers() {
    for (status, server, allowed) in [
        (http::StatusCode::TOO_MANY_REQUESTS, "quota", true),
        (http::StatusCode::TOO_MANY_REQUESTS, "origin", false),
        (http::StatusCode::OK, "quota", false),
        (http::StatusCode::OK, "origin", false),
    ] {
        let (_dir, path) = write_llm_response_fact_config();
        let filter = build_read_write_filter(path);
        let req = request_for_alice();
        let mut ctx = make_filter_context(&req);
        admit_inference(&filter, &mut ctx).await;
        ctx.extensions.insert(PolicyResponseContext::default());

        let mut response = crate::test_utils::make_response();
        response.status = status;
        response
            .headers
            .insert("content-type", HeaderValue::from_static("text/event-stream"));
        response
            .headers
            .insert("server", HeaderValue::from_str(server).expect("server header"));
        ctx.response_header = Some(&mut response);
        let response_action = filter.on_response(&mut ctx).await.expect("response header phase ran");
        assert!(matches!(response_action, FilterAction::Continue));
        ctx.response_header = None;
        let mut body = Some(bytes::Bytes::from_static(b"data: [DONE]\n\n"));
        let body_action = filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect("metadata response rules ran");
        assert!(matches!(body_action, FilterAction::Continue));

        let violation = ctx
            .extensions
            .get::<PolicyResponseOutput>()
            .and_then(PolicyResponseOutput::violation);
        assert_eq!(violation.is_none(), allowed, "status={status}, server={server}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "the test covers both allowed and denied buffered response paths"
)]
async fn buffered_response_policy_reads_http_request_attributes() {
    let (_dir, path) = write_llm_http_response_config();
    let filter = build_read_write_filter(path);

    for (request_path, allowed) in [("/v1/chat/completions", true), ("/v1/other", false)] {
        let mut req = request_for_alice();
        req.uri = request_path.parse().expect("valid request path");
        let mut ctx = make_filter_context(&req);
        let mut request = Some(bytes::Bytes::from_static(INFERENCE_REQUEST));
        let request_action = filter
            .on_request_body(&mut ctx, &mut request, true)
            .await
            .expect("request phase ran");
        assert!(
            matches!(request_action, FilterAction::BodyDone),
            "request must be admitted before the response hook for {request_path}; got {request_action:?}"
        );

        let mut response = crate::test_utils::make_response();
        response
            .headers
            .insert("content-type", HeaderValue::from_static("application/json"));
        ctx.response_header = Some(&mut response);
        let original = bytes::Bytes::from_static(WITHIN_BUDGET_RESPONSE.as_bytes());
        let mut body = Some(original.clone());
        let action = filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect("buffered response policy ran");
        assert!(matches!(action, FilterAction::Continue));

        if allowed {
            assert_eq!(
                body,
                Some(original),
                "allowed response must remain unchanged for {request_path}"
            );
        } else {
            let served = body.expect("denied response must have a body");
            let envelope: serde_json::Value =
                serde_json::from_slice(&served).expect("denied response must be valid JSON");
            assert_eq!(envelope["error"]["type"], "policy_violation");
            assert_eq!(envelope["error"]["code"], "cel");
            assert_eq!(envelope["error"]["message"], "CEL expression evaluated to false");
            assert_ne!(served, original, "denied response must replace the upstream body");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_only_response_denial_is_published_without_rewriting_the_body() {
    let (_dir, path) = write_llm_metadata_only_config(true);
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;
    ctx.extensions.insert(PolicyResponseContext::default());

    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("text/event-stream"));
    ctx.response_header = Some(&mut response);
    let response_action = filter.on_response(&mut ctx).await.expect("response header phase ran");
    assert!(matches!(response_action, FilterAction::Continue));
    ctx.response_header = None;
    let original = bytes::Bytes::from_static(b"data: [DONE]\n\n");
    let mut body = Some(original.clone());
    let action = filter
        .on_response_body(&mut ctx, &mut body, true)
        .await
        .expect("metadata-only denial ran");

    assert!(matches!(action, FilterAction::Continue));
    assert_eq!(body, Some(original));
    let violation = ctx
        .extensions
        .get::<PolicyResponseOutput>()
        .and_then(PolicyResponseOutput::violation)
        .expect("the downstream host must receive the late denial");
    assert_eq!(violation.code, "metadata_denied");
}

#[test]
fn later_unmodified_policy_preserves_earlier_custom_output() {
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let host_custom = HashMap::from([("quota_input".to_owned(), json!({"tokens": 1}))]);
    let earlier_custom = Arc::new(HashMap::from([("quota_input".to_owned(), json!({"tokens": 2}))]));

    PolicyFilter::publish_response_output(
        &mut ctx,
        &host_custom,
        ResponseCustomState::Replaced(earlier_custom),
        None,
    );
    PolicyFilter::publish_response_output(&mut ctx, &host_custom, ResponseCustomState::Unmodified, None);

    let output = ctx
        .extensions
        .get::<PolicyResponseOutput>()
        .expect("policy output is published");
    assert_eq!(output.get("quota_input"), Some(&json!({"tokens": 2})));
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_non_streamed_response_publishes_metadata_policy_output() {
    let (_dir, path) = write_llm_response_context_config(false);
    let filter = build_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;
    ctx.extensions.insert(PolicyResponseContext::new(HashMap::from([(
        "quota_input".to_owned(),
        json!({"tokens": 7}),
    )])));

    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("application/json"));
    ctx.response_header = Some(&mut response);
    let original = bytes::Bytes::from_static(b"{\"answer\":\"ok\"}");
    let mut body = Some(original.clone());
    let action = filter
        .on_response_body(&mut ctx, &mut body, true)
        .await
        .expect("read-only metadata policy ran");

    assert!(matches!(action, FilterAction::Continue));
    assert_eq!(body, Some(original));
    let output = ctx
        .extensions
        .get::<PolicyResponseOutput>()
        .expect("PPE output is available to downstream filters");
    assert_eq!(
        output.get("quota_output"),
        Some(&json!({"engine": "ppe", "observed": {"tokens": 7}})),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn content_only_response_policy_preserves_host_context_without_dispatch() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    admit_inference(&filter, &mut ctx).await;
    ctx.extensions.insert(PolicyResponseContext::new(HashMap::from([(
        "quota_input".to_owned(),
        json!({"tokens": 11}),
    )])));

    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("application/json"));
    ctx.response_header = Some(&mut response);
    let original = bytes::Bytes::from_static(b"{\"answer\":\"ok\"}");
    let mut body = Some(original.clone());
    let action = filter
        .on_response_body(&mut ctx, &mut body, true)
        .await
        .expect("host context publication ran");

    assert!(matches!(action, FilterAction::Continue));
    assert_eq!(body, Some(original));
    let output = ctx
        .extensions
        .get::<PolicyResponseOutput>()
        .expect("host context is available to downstream filters");
    assert_eq!(output.get("quota_input"), Some(&json!({"tokens": 11})));
    assert!(output.violation().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_over_budget_completion_is_replaced_with_a_provider_error() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);

    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        r#"{"model":"gpt-4o","usage":{"prompt_tokens":100,"completion_tokens":100,"total_tokens":200},
            "choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"a long answer"}}]}"#,
        "application/json",
    )
    .await;

    let parsed: serde_json::Value = serde_json::from_slice(&body).expect("deny body is JSON");
    assert_eq!(
        parsed["error"]["code"], "completion_too_long",
        "the post-phase deny must replace the upstream payload; got {body:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_completion_within_budget_reaches_the_client_unchanged() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);

    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        WITHIN_BUDGET_RESPONSE,
        "application/json",
    )
    .await;

    assert_eq!(body, bytes::Bytes::from_static(WITHIN_BUDGET_RESPONSE.as_bytes()));
}

#[tokio::test(flavor = "multi_thread")]
async fn requesting_a_stream_preserves_buffered_response_policy() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);

    let requested = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        OVER_BUDGET_RESPONSE,
        "application/json",
    )
    .await;
    let parsed: serde_json::Value = serde_json::from_slice(&requested).expect("deny body is JSON");
    assert_eq!(
        parsed["error"]["code"], "completion_too_long",
        "asking to stream must not skip post-invocation policy when the upstream answered with \
         one JSON completion",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_json_response_body_is_withheld_when_output_checks_need_a_completion() {
    let (_dir, path) = write_llm_post_config();
    let filter = build_read_write_filter(path);

    let body = inference_round_trip(
        &filter,
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#,
        NON_JSON_RESPONSE,
        "text/plain; charset=utf-8",
    )
    .await;
    assert_eq!(body.len(), NON_JSON_RESPONSE.len(), "committed length remains valid");
    assert!(
        !body.windows(8).any(|part| part == b"upstream"),
        "an unreadable body must not reach a model with output checks; got {body:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_non_json_response_body_passes_through_without_output_checks() {
    let (_dir, path) = write_llm_post_config_with_unprotected_model();
    let filter = build_read_write_filter(path);

    for (content_type, upstream) in [
        ("text/plain; charset=utf-8", NON_JSON_RESPONSE),
        ("application/x-ndjson", UNDECLARED_NDJSON_RESPONSE),
    ] {
        let body = inference_round_trip(
            &filter,
            r#"{"model":"unprotected","messages":[{"role":"user","content":"hi"}]}"#,
            upstream,
            content_type,
        )
        .await;
        assert_eq!(
            body,
            bytes::Bytes::from_static(upstream.as_bytes()),
            "{content_type} passes through for a model without output checks"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn undeclared_completion_bodies_fail_closed_when_output_checks_need_them() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"SENTINEL with enough room for a fitted denial envelope\"}}]}\n\ndata: [DONE]\n\n";
    let eventstream = b"\x00\x00\x00\x9b\x00\x00\x00\x4b\x8c\x1d\x2a\x7f:event-type\x07\x00\x05chunk{\"bytes\":\"SENTINEL with enough room for a fitted denial envelope in the frame\"}";
    for (content_type, upstream) in [
        (Some("application/x-ndjson"), UNDECLARED_NDJSON_RESPONSE.as_bytes()),
        (Some("text/plain; charset=utf-8"), sse.as_bytes()),
        (Some("application/vnd.amazon.eventstream"), &eventstream[..]),
        (Some("application/octet-stream"), UNDECLARED_NDJSON_RESPONSE.as_bytes()),
        (None, UNDECLARED_NDJSON_RESPONSE.as_bytes()),
    ] {
        let response = content_type.map_or_else(crate::test_utils::make_response, response_with_content_type);
        let result = evaluate_inference_response(&filter, response, upstream, None).await;
        assert!(matches!(result.head, FilterAction::Continue), "{content_type:?}");
        let served = result.body.expect("body hook ran");
        assert_eq!(
            served.len(),
            upstream.len(),
            "{content_type:?}: committed length remains valid"
        );
        assert!(
            !served.windows(8).any(|part| part == b"SENTINEL"),
            "{content_type:?}: uninspected output escaped"
        );
        let denial: serde_json::Value = serde_json::from_slice(&served).expect("fitted denial JSON");
        assert_eq!(denial["error"]["code"], "llm.response_unreadable", "{content_type:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_encoded_undeclared_completion_is_rejected_at_the_head() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    let mut response = response_with_content_type("application/x-ndjson");
    response
        .headers
        .insert("content-encoding", HeaderValue::from_static("gzip"));
    let result = evaluate_inference_response(&filter, response, b"compressed", None).await;
    let FilterAction::Reject(rejection) = result.head else {
        panic!(
            "encoded NDJSON must be rejected before head commit; got {:?}",
            result.head
        );
    };
    let parsed: serde_json::Value =
        serde_json::from_slice(rejection.body.as_deref().expect("deny body")).expect("deny body is JSON");
    assert_eq!(parsed["error"]["code"], "llm.response_unreadable");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_binary_media_labels_skip_completion_checks() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    let upstream = UNDECLARED_NDJSON_RESPONSE.as_bytes();
    for (labels, withheld) in [
        (&["audio/mpeg", "application/x-ndjson"][..], true),
        (&["application/x-ndjson", "audio/mpeg"][..], true),
        (&["image/svg+xml"][..], true),
        (&["Image/Vnd.Example+JSON"][..], true),
        (&["audio"][..], true),
        (&[" image /png"][..], true),
        (&["image/png", "video/mp4; codecs=avc1"][..], false),
        (&["Audio/MPEG"][..], false),
    ] {
        let mut response = crate::test_utils::make_response();
        for label in labels {
            response.headers.append("content-type", HeaderValue::from_static(label));
        }
        let result = evaluate_inference_response(&filter, response, upstream, None).await;
        assert!(matches!(result.head, FilterAction::Continue), "{labels:?}");
        let served = result.body.expect("body hook ran");
        assert_eq!(
            !served.windows(8).any(|part| part == b"SENTINEL"),
            withheld,
            "{labels:?}: withheld must be {withheld}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn host_response_context_does_not_release_unreadable_completions() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    let malformed = b"{\"choices\":[{\"message\":{\"content\":\"SENTINEL with enough room for a fitted denial envelope\"}}],\"broken\":";
    for (content_type, upstream) in [
        ("application/x-ndjson", UNDECLARED_NDJSON_RESPONSE.as_bytes()),
        ("application/json", malformed.as_slice()),
    ] {
        let response = response_with_content_type(content_type);
        let result =
            evaluate_inference_response(&filter, response, upstream, Some(PolicyResponseContext::default())).await;
        let served = result.body.expect("body hook ran");
        assert!(
            !served.windows(8).any(|part| part == b"SENTINEL"),
            "{content_type}: host metadata must not release an unreadable completion"
        );
        let denial: serde_json::Value = serde_json::from_slice(&served).expect("fitted denial JSON");
        assert_eq!(denial["error"]["code"], "llm.response_unreadable", "{content_type}");
        assert!(
            result.output.is_some(),
            "{content_type}: host output is still published"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn undeclared_completion_checks_keep_sse_refusal_and_binary_media() {
    let (_dir, path) = write_llm_output_rule("authenticated: deny('withheld', 'output_withheld')");
    let filter = build_read_write_filter(path);
    let result = evaluate_inference_response(&filter, sse_response(http::StatusCode::OK), b"data: x\n\n", None).await;
    let FilterAction::Reject(rejection) = result.head else {
        panic!("SSE must still be refused at the head; got {:?}", result.head);
    };
    assert_eq!(rejection.status, 403);
    let parsed: serde_json::Value =
        serde_json::from_slice(rejection.body.as_deref().expect("deny body")).expect("deny body is JSON");
    assert_eq!(parsed["error"]["code"], "llm.streaming_response_unsupported");

    let mut response = response_with_content_type("audio/mpeg");
    response
        .headers
        .insert("content-encoding", HeaderValue::from_static("gzip"));
    let result = evaluate_inference_response(&filter, response, b"binary\0SENTINEL", None).await;
    assert!(
        matches!(result.head, FilterAction::Continue),
        "encoded audio passes the head"
    );
    assert_eq!(
        result.body.as_deref(),
        Some(&b"binary\0SENTINEL"[..]),
        "encoded audio stays opaque"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_only_output_policy_does_not_withhold_ndjson() {
    let (_dir, path) = write_llm_metadata_only_config(false);
    let filter = build_read_write_filter(path);
    let upstream = UNDECLARED_NDJSON_RESPONSE.as_bytes();
    for host in [None, Some(PolicyResponseContext::default())] {
        let hosted = host.is_some();
        let response = response_with_content_type("application/x-ndjson");
        let result = evaluate_inference_response(&filter, response, upstream, host).await;
        assert_eq!(
            result.body.as_deref(),
            Some(upstream),
            "metadata-only checks never read the completion (host context: {hosted})"
        );
    }
}

#[test]
fn the_mixed_fixture_opens_the_inference_response_half() {
    let (_dir, path) = write_llm_and_tool_config();
    assert_eq!(build_read_write_filter(path).derived_llm_shape(), (true, true));
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear scenario; seeded metadata writes span several lines"
)]
async fn the_inference_response_half_does_not_claim_mcp_responses() {
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_read_write_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request_body =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    drop(
        filter
            .on_request_body(&mut ctx, &mut Some(request_body), true)
            .await
            .expect("request phase ran"),
    );

    let mut body = Some(bytes::Bytes::from_static(MCP_RESPONSE.as_bytes()));
    drop(
        filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect("response phase ran"),
    );

    let served = body.expect("response body");
    assert!(
        served.starts_with(br#"{"jsonrpc""#),
        "an MCP response must stay on the JSON-RPC post path — whatever that path does to the \
         body, the shape stays JSON-RPC rather than the provider envelope an inference deny \
         would produce; got {served:?}",
    );
}

// -----------------------------------------------------------------------------
// Structured inference request input
// -----------------------------------------------------------------------------

/// CEL guard that refuses a `transfer_funds` tool anywhere in `tools`.
const CEL_TOOL_GUARD: &str = r#"  pdp:
    - kind: cel
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - cel:
            expr: >-
              !has(llm.request.tools) ||
              llm.request.tools.all(t, t.function.name != "transfer_funds")
"#;

/// OPA guard that refuses a `transfer_funds` tool anywhere in `tools`.
const OPA_TOOL_GUARD: &str = r#"  pdp:
    - kind: opa
      modules:
        - |
          package llm

          default allow := false

          allow if {
              input.llm.request
              not forbidden_tool
          }

          forbidden_tool if {
              some t in input.llm.request.tools
              t.function.name == "transfer_funds"
          }
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - opa:
            query: data.llm.allow
"#;

/// Write an inference policy whose PDP section and routes are `guard`.
fn write_llm_structured_config(guard: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
{guard}"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// A chat request whose second tool is forbidden.
const FORBIDDEN_SECOND_TOOL: &str = r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}},{"type":"function","function":{"name":"transfer_funds"}}]}"#;

/// A chat request carrying only permitted tools.
const PERMITTED_TOOLS: &str = r#"{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"lookup"}},{"type":"function","function":{"name":"weather"}}]}"#;

/// Assert that `guard` denies the forbidden tool and admits permitted ones.
async fn assert_tool_guard(guard: &str) {
    let (_dir, path) = write_llm_structured_config(guard);
    let filter = build_filter(path);

    let action = dispatch_inference_as(&filter, "alice", FORBIDDEN_SECOND_TOOL).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("a forbidden tool in second position must be denied; got {action:?}");
    };
    assert_eq!(rejection.status, 403, "a policy deny on an inference route is a 403");

    let action = dispatch_inference_as(&filter, "alice", PERMITTED_TOOLS).await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "permitted tools must be admitted; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cel_policy_reads_the_request_tools() {
    assert_tool_guard(CEL_TOOL_GUARD).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_opa_policy_reads_the_request_tools() {
    assert_tool_guard(OPA_TOOL_GUARD).await;
}

/// Cedar guard that refuses a `transfer_funds` tool anywhere in `tools`.
///
/// Set `contains` matches whole records, so the forbidden entry is spelled
/// exactly as the request carries it.
const CEDAR_TOOL_GUARD: &str = r#"  pdp:
    - kind: cedar-direct
      policy_text: |
        @id("allow-all")
        permit(principal, action, resource);
        @id("no-transfer-funds")
        forbid(principal, action, resource)
        when {
            !(context has llm && context.llm has request) ||
            (context.llm.request has tools &&
             context.llm.request.tools.contains(
                 {"type": "function", "function": {"name": "transfer_funds"}}))
        };
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - cedar:
            action: 'Action::"infer"'
            resource:
              type: Model
              id: m
"#;

#[tokio::test(flavor = "multi_thread")]
async fn a_cedar_policy_reads_the_request_tools() {
    assert_tool_guard(CEDAR_TOOL_GUARD).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cedar_policy_reads_the_request_model() {
    let guard = r#"  pdp:
    - kind: cedar-direct
      policy_text: |
        permit(principal, action, resource)
        when { context.llm.request.model == "gpt-4o" };
routes:
  - llm: "*"
    authorization:
      pre_invocation:
        - cedar:
            action: 'Action::"infer"'
            resource:
              type: Model
              id: any
"#;
    let (_dir, path) = write_llm_structured_config(guard);
    let filter = build_filter(path);

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"gpt-4o-mini","messages":[]}"#).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("a model the Cedar rule does not name must be denied; got {action:?}");
    };
    assert_eq!(rejection.status, 403, "a Cedar deny on an inference route is a 403");

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"gpt-4o","messages":[]}"#).await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "the model the Cedar rule names must be admitted; got {action:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_repeating_a_key_is_rejected_before_structured_policy_runs() {
    let (_dir, path) = write_llm_structured_config(CEL_TOOL_GUARD);
    let filter = build_filter(path);

    for body in [
        r#"{"model":"m","tools":[{"type":"function","function":{"name":"transfer_funds"}}],"tools":[]}"#,
        r#"{"model":"m","tools":[{"type":"function","function":{"name":"lookup","name":"transfer_funds"}}]}"#,
        r#"{"model":"m","model":"m"}"#,
    ] {
        let action = dispatch_inference_as(&filter, "alice", body).await;
        let FilterAction::Reject(rejection) = action else {
            panic!("body {body} repeats a key and must be rejected; got {action:?}");
        };
        assert_eq!(
            rejection.status, 400,
            "a repeated key is a malformed request, not a policy deny"
        );
        assert!(
            has_header(&rejection, "x-policy-violation", "llm.duplicate_key"),
            "the duplicate check answers, not the policy; got {:?}",
            rejection.headers,
        );
        let served = String::from_utf8_lossy(rejection.body.as_deref().unwrap_or_default()).into_owned();
        for echoed in ["tools", "name", "model", "transfer_funds", "lookup"] {
            assert!(
                !served.contains(&format!("\"{echoed}\"")) && !served.contains(&format!("`{echoed}`")),
                "the deny body must not echo `{echoed}` from body {body}; got {served}",
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_without_a_model_that_repeats_a_key_is_rejected() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            require_model: false,
            ..Default::default()
        },
    );

    for body in [r#"{"messages":[],"messages":[]}"#, r#"{"model":"gpt-4o","model":null}"#] {
        let action = dispatch_inference_as(&filter, "alice", body).await;
        let FilterAction::Reject(rejection) = action else {
            panic!("body {body} repeats a key and must be rejected even without a usable model; got {action:?}");
        };
        assert!(
            has_header(&rejection, "x-policy-violation", "llm.duplicate_key"),
            "a first-wins backend could read a model last-wins parsing misses in body {body}; got {:?}",
            rejection.headers,
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unclassified_envelope_that_repeats_a_key_is_rejected_as_a_duplicate() {
    let (_dir, path) = write_llm_and_tool_config();
    let filter = build_filter(path);

    for body in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","model":"m","model":"m"}"#,
    ] {
        let action = dispatch_inference_as(&filter, "alice", body).await;
        let FilterAction::Reject(rejection) = action else {
            panic!("body {body} repeats a key and must be rejected; got {action:?}");
        };
        assert!(
            has_header(&rejection, "x-policy-violation", "llm.duplicate_key"),
            "the duplicate check runs before envelope and ambiguity handling for body {body}; got {:?}",
            rejection.headers,
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_body_is_not_reported_as_a_duplicate_key() {
    let (_dir, path) = write_llm_structured_config(CEL_TOOL_GUARD);
    let filter = build_filter(path);

    let action = dispatch_inference_as(&filter, "alice", r#"{"model":"m","model""#).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("a malformed body carries no model and must be denied; got {action:?}");
    };
    assert!(
        has_header(&rejection, "x-policy-violation", "llm.model_missing"),
        "malformed JSON keeps its existing outcome; got {:?}",
        rejection.headers,
    );
}

/// gzip of `{"model":"o1-pro","messages":[]}`, with mtime 0.
const GZIP_DENIED_MODEL: &[u8] = &[
    31, 139, 8, 0, 0, 0, 0, 0, 2, 19, 171, 86, 202, 205, 79, 73, 205, 81, 178, 82, 202, 55, 212, 45, 40, 202, 87, 210,
    81, 202, 77, 45, 46, 78, 76, 79, 45, 86, 178, 138, 142, 173, 5, 0, 10, 142, 216, 148, 32, 0, 0, 0,
];

/// Run an authenticated request whose body carries `encoding` through the
/// body phase.
async fn dispatch_encoded(
    filter: &PolicyFilter,
    path: &str,
    encoding: &'static str,
    body: &'static [u8],
) -> FilterAction {
    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, path);
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    req.headers
        .append("content-encoding", HeaderValue::from_static(encoding));
    let mut ctx = make_filter_context(&req);
    filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from_static(body)), true)
        .await
        .expect("filter ran")
}

/// Assert `action` refuses an encoded request body with 415.
fn assert_encoding_refused(action: FilterAction, encoding: &str) {
    let FilterAction::Reject(rejection) = action else {
        panic!("a `{encoding}` body hides its content from policy and must be refused; got {action:?}");
    };
    assert_eq!(rejection.status, 415, "an unread coding is an unsupported media type");
    assert!(
        has_header(&rejection, "x-policy-violation", "policy.unsupported_content_encoding"),
        "the refusal names its cause; got {:?}",
        rejection.headers,
    );
    assert!(
        has_header(&rejection, "accept-encoding", "identity"),
        "the refusal names the coding policy reads; got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_compressed_inference_body_is_refused() {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            require_model: false,
            ..Default::default()
        },
    );

    let plain = dispatch_inference_as(&filter, "alice", r#"{"model":"o1-pro","messages":[]}"#).await;
    assert!(
        matches!(plain, FilterAction::Reject(_)),
        "control: o1-pro is denied in clear; got {plain:?}"
    );
    for encoding in ["gzip", "br", "deflate", "identity, gzip"] {
        let action = dispatch_encoded(&filter, "/v1/chat/completions", encoding, GZIP_DENIED_MODEL).await;
        assert_encoding_refused(action, encoding);
    }

    let allowed = br#"{"model":"allowed-model","messages":[]}"#;
    for encoding in ["identity", "Identity"] {
        let action = dispatch_encoded(&filter, "/v1/chat/completions", encoding, allowed).await;
        assert!(
            matches!(action, FilterAction::BodyDone),
            "an identity coding is read as is; got {action:?}",
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "each header is one way to name a charset")]
async fn a_body_in_another_charset_is_refused() -> Result<(), crate::FilterError> {
    let (_dir, models) = write_llm_route_config();
    let (_tools_dir, tools) = write_tool_route_config();
    let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;
    let inference = r#"{"model":"allowed-model","messages":[]}"#;
    for (content_type, refused) in [
        ("application/json", false),
        ("application/json; charset=utf-8", false),
        ("application/json; Charset = \"UTF-8\"", false),
        ("application/json;charset=utf8; v=1", false),
        ("application/json; charset=utf-7", true),
        ("application/json; charset=\"utf-16\"", true),
        ("application/json; CHARSET=iso-8859-1", true),
        ("application/json; charset=utf-8; charset=utf-7", true),
        ("application/json; v=\"a;\"; charset=utf-7", true),
        ("application/json; charset*=utf-7''x", true),
        ("application/json; charset=utf-80", true),
        ("application/json; charset=utf-8''utf-7", true),
        ("application/json; charset=utf-8 ''utf-7", true),
        ("application/json; charset=\"utf-8;\"''utf-7", true),
        ("application/json; charset(x)=utf-7", true),
        ("application/json; charset (;) =utf-7", true),
        ("application/json; charset(charset=utf-8 )=utf-7", true),
        ("application/json; charset\u{a0}=utf-7", true),
        ("application/json; charset", false),
        ("multipart/form-data; boundary=charset-1", false),
    ] {
        let header: Vec<u8> = content_type.chars().map(u8::try_from).collect::<Result<_, _>>()?;
        for (path, body, method) in [(&tools, call, Some("tools/call")), (&models, inference, None)] {
            let filter = build_filter(path.clone());
            let mut req = request_for_alice();
            req.headers.insert("content-type", HeaderValue::from_bytes(&header)?);
            let mut ctx = make_filter_context(&req);
            if let Some(method) = method {
                ctx.filter_metadata.insert("mcp.method", method)?;
                ctx.filter_metadata.insert("mcp.name", "echo")?;
            }

            let action = filter
                .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from(body)), true)
                .await?;

            let charset = matches!(
                &action,
                FilterAction::Reject(rejection)
                    if rejection.status == 415
                        && has_header(rejection, "x-policy-violation", "policy.unsupported_charset")
            );
            assert_eq!(charset, refused, "{content_type}: {body}: {action:?}");
            assert_eq!(
                matches!(action, FilterAction::BodyDone),
                !refused,
                "{content_type}: {body}: {action:?}"
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_content_type_line_cannot_hide_a_charset() -> Result<(), crate::FilterError> {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);
    let mut req = request_for_alice();
    for content_type in ["application/json", "application/json; charset=utf-7"] {
        req.headers
            .append("content-type", HeaderValue::from_static(content_type));
    }
    let mut ctx = make_filter_context(&req);
    let mut body = Some(bytes::Bytes::from_static(br#"{"model":"allowed-model","messages":[]}"#));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await?;

    assert!(
        matches!(&action, FilterAction::Reject(rejection) if rejection.status == 415),
        "{action:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bodyless_request_may_name_any_charset() -> Result<(), crate::FilterError> {
    let (_dir, path) = write_llm_route_config();
    let filter = build_filter(path);
    let mut req = request_for_alice();
    req.method = Method::GET;
    req.headers.insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=iso-8859-1"),
    );
    let mut ctx = make_filter_context(&req);

    let action = filter.on_request_body(&mut ctx, &mut None, true).await?;

    assert!(matches!(action, FilterAction::BodyDone), "{action:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_compressed_body_on_an_unclassified_mcp_policy_is_refused() {
    let (_dir, path) = write_tool_route_config();
    let filter = PolicyFilter::new(
        PolicyFilterConfig {
            environment: None,
            config_path: path,
            allow_private_idp: false,
            trusted_private_endpoints: vec![],
            trusted_proxies: vec![],
            body_access: BodyAccessMode::ReadOnly,
            require_protocol_metadata: false,
            init_timeout_secs: 30,
            max_buffer_bytes: 10_485_760,
            llm: super::config::LlmOptions::default(),
            context_headers: HashMap::default(),
            dpop_replay_store: super::config::DpopReplayStore::Memory,
            session_id_header: None,
            context_meta: ContextMetaConfig::default(),
            secrets: SecretRefreshConfig::default(),
        },
        None,
    )
    .expect("filter should construct");

    let action = dispatch_encoded(&filter, "/mcp", "gzip", GZIP_DENIED_MODEL).await;
    assert_encoding_refused(action, "gzip");
}

#[tokio::test(flavor = "multi_thread")]
async fn large_late_duplicates_and_malformed_json_have_distinct_policy_outcomes() {
    let (_dir, path) = write_llm_structured_config(CEL_TOOL_GUARD);
    let filter = build_filter(path);
    let padding = "x".repeat(900_000);
    let duplicate = format!(r#"{{"model":"m","padding":"{padding}","mo\u0064el":"m"}}"#);
    let malformed = format!(r#"{{"model":"m","padding":"{padding}","mo\u0064el":"m""#);
    let allowed = format!(r#"{{"padding":"{padding}","model":"m","tools":[]}}"#);
    assert!(matches!(
        dispatch_inference_as(&filter, "alice", &allowed).await,
        FilterAction::BodyDone
    ));
    for (body, status, violation) in [
        (duplicate, 400, "llm.duplicate_key"),
        (malformed, 403, "llm.model_missing"),
    ] {
        let action = dispatch_inference_as(&filter, "alice", &body).await;
        let FilterAction::Reject(rejection) = action else {
            panic!("expected rejection, got {action:?}");
        };
        assert_eq!(rejection.status, status);
        assert!(has_header(&rejection, "x-policy-violation", violation));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn large_policy_request_uses_the_late_model_and_tool_content() {
    let (_dir, path) = write_llm_structured_config(CEL_TOOL_GUARD);
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            max_request_bytes: 1_000_000,
            ..Default::default()
        },
    );
    let padding = "x".repeat(900_000);
    let body =
        |tool: &str| format!(r#"{{"padding":"{padding}","model":"m","tools":[{{"function":{{"name":"{tool}"}}}}]}}"#);
    let allowed = body("weather");
    let forbidden = body("transfer_funds");
    assert!(matches!(
        dispatch_inference_as(&filter, "alice", &allowed).await,
        FilterAction::BodyDone
    ));
    assert!(
        matches!(dispatch_inference_as(&filter, "alice", &forbidden).await, FilterAction::Reject(rejection) if rejection.status == 403)
    );
    let missing = format!(r#"{{"padding":"{padding}"}}"#);
    let wrong_type = format!(r#"{{"padding":"{padding}","model":123}}"#);
    for body in [missing, wrong_type] {
        let FilterAction::Reject(rejection) = dispatch_inference_as(&filter, "alice", &body).await else {
            panic!("missing or unusable model must be denied");
        };
        assert!(has_header(&rejection, "x-policy-violation", "llm.model_missing"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_size_failure_is_distinct_from_invalid_input_at_the_limit() {
    let (_dir, path) = write_llm_structured_config(CEL_TOOL_GUARD);
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            max_request_bytes: 1_000_000,
            ..Default::default()
        },
    );
    let prefix = r#"{"padding":""#;
    let suffix = r#"","model":"m"}"#;
    let exact = format!(
        "{prefix}{}{suffix}",
        "x".repeat(1_000_000 - prefix.len() - suffix.len())
    );
    assert_eq!(exact.len(), 1_000_000);
    assert!(matches!(
        dispatch_inference_as(&filter, "alice", &exact).await,
        FilterAction::BodyDone
    ));
    let over = format!("{exact} ");
    let malformed = format!("{}!", exact.strip_suffix('}').unwrap());
    for (body, status, violation) in [(over, 413, "llm.body_too_large"), (malformed, 403, "llm.model_missing")] {
        let FilterAction::Reject(rejection) = dispatch_inference_as(&filter, "alice", &body).await else {
            panic!("expected rejection");
        };
        assert_eq!(rejection.status, status);
        assert!(has_header(&rejection, "x-policy-violation", violation));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_streaming_request_still_records_the_stream_flag() {
    let (_dir, path) = write_llm_structured_config(CEL_TOOL_GUARD);
    let filter = build_filter(path);

    let token = mint_jwt(&standard_claims("alice"));
    let mut req = make_request(Method::POST, "/v1/chat/completions");
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    let body = bytes::Bytes::from_static(br#"{"model":"m","stream":true,"messages":[]}"#);

    let action = filter
        .on_request_body(&mut ctx, &mut Some(body), true)
        .await
        .expect("filter ran");
    assert!(matches!(action, FilterAction::BodyDone), "got {action:?}");
    assert_eq!(
        ctx.filter_metadata.get("llm.stream"),
        Some("true"),
        "the flag is read before the document moves to the policy",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_body_is_rejected_before_structured_policy_runs() {
    let (_dir, path) = write_llm_structured_config(CEL_TOOL_GUARD);
    let filter = build_filter_with_llm(
        path,
        super::config::LlmOptions {
            max_request_bytes: 64,
            ..Default::default()
        },
    );

    let action = dispatch_inference_as(&filter, "alice", PERMITTED_TOOLS).await;
    let FilterAction::Reject(rejection) = action else {
        panic!("a body past the ceiling must be rejected; got {action:?}");
    };
    assert_eq!(
        rejection.status, 413,
        "an oversized body is refused as too large, not as a policy deny"
    );
    assert!(
        has_header(&rejection, "x-policy-violation", "llm.body_too_large"),
        "the size gate answers, not the policy; got {:?}",
        rejection.headers,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ambiguous_body_is_rejected_before_structured_policy_runs() {
    let (_dir, path) = write_llm_structured_config(CEL_TOOL_GUARD);
    let filter = build_filter(path);

    let action = dispatch_inference_as(
        &filter,
        "alice",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","model":"m","tools":[]}"#,
    )
    .await;
    let FilterAction::Reject(rejection) = action else {
        panic!("a body carrying both coordinates must be denied; got {action:?}");
    };
    assert!(
        has_header(&rejection, "x-policy-violation", "llm.ambiguous_entity"),
        "got {:?}",
        rejection.headers,
    );
}

// -----------------------------------------------------------------------------
// Post-only entity routes
// -----------------------------------------------------------------------------

/// Write a policy with the standard JWT preamble and the supplied routes.
pub(super) fn write_entity_config_with_routes(routes: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
{routes}"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

/// Write an `echo` tool route with only a `post_invocation` rule.
fn write_tool_post_only_config() -> (TempDir, String) {
    write_entity_config_with_routes(
        r#"routes:
  - tool: echo
    authorization:
      post_invocation:
        - "authenticated: deny('results are withheld', 'result_withheld')"
"#,
    )
}

/// Write a tool response route invoking a whole-message scanner registered
/// under `kind`. Each test passes its own kind: the registry is global, so a
/// shared kind lets a concurrent test swap in its observation buffer.
fn write_tool_scanner_config(kind: &str) -> (TempDir, String, Arc<Mutex<Vec<String>>>) {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let factory_observed = Arc::clone(&observed);
    register_policy_plugin_factory(
        kind,
        Arc::new(move || {
            Box::new(WholeMessageScannerFactory {
                observed: Arc::clone(&factory_observed),
            })
        }),
    );
    let (dir, path) = write_entity_config_with_routes(
        "routes:\n  - tool: echo\n    authorization:\n      post_invocation:\n        - \"run(whole-message-scanner)\"\n",
    );
    let original = std::fs::read_to_string(&path).expect("read tool policy");
    let declaration = format!(
        "  - name: whole-message-scanner\n    kind: {kind}\n    hooks:\n      - cmf.tool_post_invoke\n    mode: sequential\n    on_error: fail\n"
    );
    std::fs::write(&path, original.replace("global:\n", &format!("{declaration}global:\n")))
        .expect("write scanner policy");
    (dir, path, observed)
}

/// Write an LLM route whose hook plugin modifies the CMF payload twice.
fn write_inference_payload_mutator_config() -> (TempDir, String) {
    register_policy_plugin_factory(
        "test/inference-payload-mutator",
        Arc::new(|| Box::new(InferencePayloadMutatorFactory)),
    );
    let (dir, path) = write_entity_config_with_routes(
        "routes:\n  - llm: \"*\"\n    authorization:\n      pre_invocation:\n        - \"run(inference-payload-mutator)\"\n      post_invocation:\n        - \"run(inference-payload-mutator)\"\n",
    );
    let original = std::fs::read_to_string(&path).expect("read LLM policy");
    let declaration = "  - name: inference-payload-mutator\n    kind: test/inference-payload-mutator\n    hooks:\n      - cmf.llm_input\n      - cmf.llm_output\n    mode: sequential\n    on_error: fail\n";
    std::fs::write(&path, original.replace("global:\n", &format!("{declaration}global:\n")))
        .expect("write LLM mutator policy");
    (dir, path)
}

/// Admit a classified tool request and evaluate its response body.
async fn scan_tool_response(filter: &PolicyFilter, upstream: &[u8]) -> bytes::Bytes {
    tool_response_outcome(filter, upstream)
        .await
        .expect("tool response policy")
}

/// Admit a classified tool request and return its response body, or the
/// response phase error.
async fn tool_response_outcome(filter: &PolicyFilter, upstream: &[u8]) -> Result<bytes::Bytes, crate::FilterError> {
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let mut request = Some(bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#,
    ));
    let action = filter
        .on_request_body(&mut ctx, &mut request, true)
        .await
        .expect("tool admission");
    assert!(matches!(action, FilterAction::BodyDone), "tool request was admitted");
    let mut body = Some(bytes::Bytes::copy_from_slice(upstream));
    let action = filter.on_response_body(&mut ctx, &mut body, true).await?;
    assert!(
        matches!(action, FilterAction::Continue),
        "tool response policy completed"
    );
    Ok(body.expect("response body"))
}

/// Admit a classified tool request and return the bytes sent upstream.
async fn forward_tool_request(filter: &PolicyFilter, upstream: &[u8]) -> bytes::Bytes {
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let mut body = Some(bytes::Bytes::copy_from_slice(upstream));
    let action = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("tool admission");
    assert!(matches!(action, FilterAction::BodyDone), "tool request was admitted");
    body.expect("forwarded request body")
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_request_rewrite_requires_payload_mutation() {
    let (_allow_dir, allow_path) = write_entity_config_with_routes(
        "routes:\n  - tool: echo\n    authorization:\n      pre_invocation:\n        - \"require(authenticated)\"\n",
    );
    let original = br#"{ "jsonrpc" : "2.0", "id": 1, "method":"tools/call", "trace":"keep",
      "params": { "name":"echo", "arguments": {"note":"clean"}, "extra":"keep" } }"#;
    let forwarded = forward_tool_request(&build_read_write_filter(allow_path), original).await;
    assert_eq!(
        forwarded.as_ref(),
        original,
        "allowed request keeps whitespace and unknown fields"
    );

    let (_mask_dir, mask_path) =
        write_entity_config_with_routes("routes:\n  - tool: echo\n    args:\n      ssn: \"str | mask(2)\"\n");
    assert_masked_tool_request_rewrites(&build_read_write_filter(mask_path)).await;
}

/// A field mutation still updates the forwarded arguments and keeps siblings.
async fn assert_masked_tool_request_rewrites(filter: &PolicyFilter) {
    let original = br#"{ "jsonrpc":"2.0", "id":1, "method":"tools/call", "trace":"keep",
      "params":{"name":"echo","arguments":{"ssn":"123-45-6789","note":"clean"}} }"#;
    let forwarded = forward_tool_request(filter, original).await;
    let parsed: serde_json::Value = serde_json::from_slice(&forwarded).expect("rewritten tool request");
    assert_ne!(
        parsed["params"]["arguments"]["ssn"], "123-45-6789",
        "mask changed the secret"
    );
    assert_eq!(parsed["params"]["arguments"]["note"], "clean", "unrelated args survive");
    assert_eq!(parsed["trace"], "keep", "unknown top-level fields survive");
    assert!(
        !forwarded.windows(11).any(|part| part == b"123-45-6789"),
        "secret is absent upstream"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dual_representation_tool_text_reaches_post_policy() {
    let (_dir, path, observed) = write_tool_scanner_config("test/whole-message-scanner-dual");
    let filter = build_read_write_filter(path);
    assert_scanner_denies_all_representations(&filter).await;
    assert_scanner_preserves_clean_and_error(&filter).await;
    assert_scanner_observed_each_text_source(&observed);
}

#[tokio::test(flavor = "multi_thread")]
async fn embedded_resource_and_link_text_reach_tool_post_policy() {
    let (_dir, path, observed) = write_tool_scanner_config("test/whole-message-scanner-embedded");
    let filter = build_read_write_filter(path);
    let pad = "padding".repeat(64);
    for result in [
        json!({"content":[{"type":"text","text":"ok"},
            {"type":"resource","resource":{"uri":"file:///hr.csv","mimeType":"text/csv","text":"SENTINEL"}},
            {"type":"text","text":pad}]}),
        json!({"content":[{"type":"resource","resource":{"uri":"file:///hr.csv","text":"SENTINEL"}},
            {"type":"resource_link","uri":"file:///x","name":"x","description":pad}]}),
        json!({"content":[{"type":"text","text":pad},
            {"type":"resource_link","uri":"file:///x","name":"x","description":"SENTINEL"}]}),
        json!({"structuredContent":{"text":"clean"},"content":[{"type":"text","text":pad},
            {"type":"resource","resource":{"uri":"file:///SENTINEL","text":"clean"}}]}),
    ] {
        let upstream = json!({"jsonrpc":"2.0","id":1,"result":result}).to_string();
        let served = scan_tool_response(&filter, upstream.as_bytes()).await;
        assert!(
            !served.windows(8).any(|part| part == b"SENTINEL"),
            "embedded resource and link text must reach the scanner, got {}",
            String::from_utf8_lossy(&served)
        );
        assert_eq!(served.len(), upstream.len(), "committed length is preserved");
    }
    let observed = observed.lock().expect("scanner observations");
    assert_eq!(observed.len(), 4, "every result reached the scanner");
    assert!(observed.iter().all(|text| text.contains("SENTINEL")));
    drop(observed);
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_or_unknown_tool_result_blocks_fail_closed() {
    let (_dir, path, observed) = write_tool_scanner_config("test/whole-message-scanner-binary");
    let filter = build_read_write_filter(path);
    for content in [
        json!([{"type":"text","text":"ok"},{"type":"image","data":"U0VOVElORUw=","mimeType":"image/png"}]),
        json!([{"type":"audio","data":"U0VOVElORUw=","mimeType":"audio/wav"}]),
        json!([{"type":"resource","resource":{"uri":"file:///hr.csv","blob":"U0VOVElORUw="}}]),
        json!([{"type":"future","text":"SENTINEL"}]),
        json!([{"type":"text","text":{"nested":"SENTINEL"}}]),
        json!([{"type":"resource_link","name":"SENTINEL"}]),
        json!("SENTINEL"),
    ] {
        let upstream = json!({"jsonrpc":"2.0","id":1,"result":{"content":content}}).to_string();
        let error = tool_response_outcome(&filter, upstream.as_bytes())
            .await
            .expect_err("a block policy cannot read as text fails closed");
        assert!(
            error.to_string().contains("cannot inspect as text"),
            "the error names the cause, got {error}"
        );
        assert!(!error.to_string().contains("SENTINEL"), "the error names no data");
    }
    assert!(
        observed.lock().expect("scanner observations").is_empty(),
        "uninspectable results never reach the scanner"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_result_mutation_rewrites_and_growth_fails_closed() {
    let (_mask_dir, mask_path) = write_tool_result_pipeline_config();
    assert_masked_tool_result_rewrites(&build_read_write_filter(mask_path)).await;
    let (_redact_dir, redact_path) =
        write_entity_config_with_routes("routes:\n  - tool: echo\n    result:\n      secret: \"str | redact\"\n");
    assert_growing_tool_result_fails_closed(&build_read_write_filter(redact_path)).await;
}

/// A real result mutation is returned at the committed response length.
async fn assert_masked_tool_result_rewrites(filter: &PolicyFilter) {
    let upstream = json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{
        "ssn":"123-45-6789","note":"unchanged","padding":"x".repeat(512)
    }}})
    .to_string();
    let served = scan_tool_response(filter, upstream.as_bytes()).await;
    let parsed: serde_json::Value = serde_json::from_slice(&served).expect("rewritten JSON-RPC response");
    assert_eq!(served.len(), upstream.len(), "committed length is preserved");
    assert_masked_tool_result_value(&parsed, &served);
}

/// The selected structured result changed while its sibling data survived.
fn assert_masked_tool_result_value(parsed: &serde_json::Value, served: &[u8]) {
    assert_ne!(
        parsed["result"]["structuredContent"]["ssn"], "123-45-6789",
        "mask changed the secret"
    );
    assert_eq!(
        parsed["result"]["structuredContent"]["note"], "unchanged",
        "unrelated result survives"
    );
    assert!(
        !served.windows(11).any(|part| part == b"123-45-6789"),
        "secret is absent downstream"
    );
}

/// A growing result mutation emits a fitted error, never partial output.
async fn assert_growing_tool_result_fails_closed(filter: &PolicyFilter) {
    let upstream = json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{
        "secret":"s","padding":"x".repeat(512)
    }}})
    .to_string();
    let served = scan_tool_response(filter, upstream.as_bytes()).await;
    let parsed: serde_json::Value = serde_json::from_slice(&served).expect("fitted JSON-RPC error");
    assert_eq!(served.len(), upstream.len(), "committed length is preserved");
    assert_eq!(
        parsed["error"]["data"]["violation"], "gateway.response_rewrite_overflow",
        "a rewrite that grows past the committed length fails closed"
    );
    assert!(parsed.get("result").is_none(), "upstream result is withheld");
}

/// A scanner denial removes forbidden text from either representation.
async fn assert_scanner_denies_all_representations(filter: &PolicyFilter) {
    let pad = "padding".repeat(64);
    for result in [
        json!({"structuredContent":{"text":"clean"},"content":[
            {"type":"text","text":pad},{"type":"text","text":"SENTINEL"}]}),
        json!({"structuredContent":{"text":"SENTINEL"},"content":[{"type":"text","text":pad}]}),
        json!({"content":[{"type":"text","text":"SENTINEL"},{"type":"text","text":pad}]}),
    ] {
        let upstream = json!({"jsonrpc":"2.0","id":1,"result":result}).to_string();
        let served = scan_tool_response(filter, upstream.as_bytes()).await;
        assert!(
            !served.windows(8).any(|part| part == b"SENTINEL"),
            "scanner denial must hide text"
        );
        assert!(served.len() == upstream.len(), "committed length is preserved");
    }
}

/// Clean dual representations and valid JSON-RPC errors retain original bytes.
async fn assert_scanner_preserves_clean_and_error(filter: &PolicyFilter) {
    let clean = json!({"jsonrpc":"2.0","id":1,"result":{
        "structuredContent":{"ssn":"clean"},
        "content":[{"type":"text","text":"clean summary"},
                   {"type":"resource","resource":{"uri":"file:///safe","text":"clean"}},
                   {"type":"resource_link","uri":"file:///safe"}]
    }})
    .to_string();
    let served = scan_tool_response(filter, clean.as_bytes()).await;
    assert_eq!(
        served.as_ref(),
        clean.as_bytes(),
        "clean dual representation keeps every block"
    );
    let error = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"upstream"}}"#;
    let served = scan_tool_response(filter, error).await;
    assert_eq!(served.as_ref(), error, "valid JSON-RPC errors pass unchanged");
}

/// The host scanner receives structured and secondary text once per success.
fn assert_scanner_observed_each_text_source(observed: &Arc<Mutex<Vec<String>>>) {
    let observed = observed.lock().expect("scanner observations");
    assert_eq!(observed.len(), 4, "the error response does not invoke the scanner");
    assert!(
        observed[0].contains("SENTINEL"),
        "secondary text reached the whole-message scanner"
    );
    assert!(observed[1].contains("SENTINEL"), "structured data reached the scanner");
    assert!(observed[2].contains("SENTINEL"), "fallback text reached the scanner");
    drop(observed);
}

/// Write an `echo` tool route with only a `result:` field pipeline.
fn write_tool_result_pipeline_config() -> (TempDir, String) {
    write_entity_config_with_routes(
        r#"routes:
  - tool: echo
    result:
      ssn: "str | mask(2)"
"#,
    )
}

/// A tool result long enough to hold a replacement deny envelope.
pub(super) const ROOMY_MCP_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok, and long enough that a replacement error envelope fits inside the committed content length without being trimmed"}]}}"#;

#[test]
fn a_post_only_tool_route_is_an_entity_route() {
    let (_dir, path) = write_tool_post_only_config();
    assert_eq!(
        build_read_write_filter(path).derived_shape(),
        (false, true),
        "a route declaring only `post_invocation` registers the post hook alone; the response \
         phase dispatches off `entity_routes`, so it has to be true or the hook never runs",
    );
}

#[test]
fn a_result_pipeline_alone_is_an_entity_route() {
    let (_dir, path) = write_tool_result_pipeline_config();
    assert_eq!(
        build_read_write_filter(path).derived_shape(),
        (false, true),
        "a `result:` pipeline is a Post-phase declaration and opens the response half by itself",
    );
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear scenario; seeded metadata writes span several lines"
)]
async fn a_post_only_tool_route_dispatches_its_hook() {
    let (_dir, path) = write_tool_post_only_config();
    let filter = build_read_write_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request_body =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    let action = filter
        .on_request_body(&mut ctx, &mut Some(request_body), true)
        .await
        .expect("request phase ran");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "the route declares no request-phase rule, so the request half admits; got {action:?}",
    );

    let mut body = Some(bytes::Bytes::from_static(ROOMY_MCP_RESPONSE.as_bytes()));
    drop(
        filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect("response phase ran"),
    );

    let served = body.expect("response body");
    let parsed: serde_json::Value = serde_json::from_slice(&served).expect("served body is JSON");
    assert_eq!(
        parsed["error"]["data"]["violation"], "result_withheld",
        "the post-phase deny must reach the wire; a body that still carries `result` means the \
         hook never dispatched. got {served:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tools_call_error_response_skips_post_hook() {
    let (_dir, path) = write_tool_post_only_config();
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request_body =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    let action = filter
        .on_request_body(&mut ctx, &mut Some(request_body), true)
        .await
        .expect("request phase ran");
    assert!(matches!(action, FilterAction::BodyDone));

    let original = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"upstream error, and long enough that a replacement deny envelope fits inside the committed content length without being trimmed"}}"#,
    );
    let mut body = Some(original.clone());
    drop(
        filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect("response phase ran"),
    );
    assert_eq!(body.expect("response body"), original);
}

/// Write a post-only `prompt:` route.
fn write_prompt_post_only_config() -> (TempDir, String) {
    write_entity_config_with_routes(
        r#"routes:
  - prompt: summarize
    authorization:
      post_invocation:
        - "authenticated: deny('prompts are withheld', 'prompt_withheld')"
"#,
    )
}

/// Write a post-only `resource:` route.
fn write_resource_post_only_config() -> (TempDir, String) {
    write_entity_config_with_routes(
        r#"routes:
  - resource: "file:///data.csv"
    authorization:
      post_invocation:
        - "authenticated: deny('resources are withheld', 'resource_withheld')"
"#,
    )
}

#[test]
fn a_post_only_prompt_route_is_an_entity_route() {
    let (_dir, path) = write_prompt_post_only_config();
    assert_eq!(build_read_write_filter(path).derived_shape(), (false, true));
}

#[test]
fn a_post_only_resource_route_is_an_entity_route() {
    let (_dir, path) = write_resource_post_only_config();
    assert_eq!(build_read_write_filter(path).derived_shape(), (false, true));
}

#[test]
fn prompt_and_resource_result_rules_build_a_filter() {
    for entity in ["prompt", "resource"] {
        let (_dir, path) = write_entity_config_with_routes(&format!(
            "routes:\n  - {entity}: example\n    result:\n      content: \"str | mask(2)\"\n"
        ));
        let config = serde_yaml::from_str(&format!("config_path: {path}\nbody_access: read_write\n"))
            .expect("filter configuration");
        assert!(
            PolicyFilter::from_config(&config).is_ok(),
            "a {entity} `result.content` rule must load now that its result is projected",
        );
    }
}

/// A `prompts/get` response with one text message, roomy enough for a deny envelope.
const ROOMY_PROMPT_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"text","text":"ok, and long enough that a replacement error envelope fits inside the committed content length without being trimmed"}}]}}"#;

/// A `resources/read` response with one text entry, roomy enough for a deny envelope.
const ROOMY_RESOURCE_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///data.csv","text":"ok, and long enough that a replacement error envelope fits inside the committed content length without being trimmed"}]}}"#;

/// The `prompts/get` request the post-only prompt tests send.
const PROMPT_REQUEST: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"summarize"}}"#;

/// The `resources/read` request the post-only resource tests send.
const RESOURCE_REQUEST: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///data.csv"}}"#;

/// Run a post-only entity exchange with `response` as the upstream body.
/// Returns the served body, or the response phase's error when it fails closed.
pub(super) async fn post_only_exchange(
    path: String,
    method: &str,
    name: &str,
    request_body: &'static [u8],
    response: &'static str,
) -> Result<bytes::Bytes, crate::FilterError> {
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", method)
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", name)
        .expect("entry must fit in the filter's metadata");
    let action = filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from_static(request_body)), true)
        .await
        .expect("request phase ran");
    assert!(
        !matches!(action, FilterAction::Reject(_)),
        "the request must be admitted before a response is simulated; got {action:?}",
    );
    let mut body = Some(bytes::Bytes::from_static(response.as_bytes()));
    drop(filter.on_response_body(&mut ctx, &mut body, true).await?);
    Ok(body.expect("response body"))
}

/// Run a post-only entity round trip and return the served response body.
async fn post_only_round_trip(
    path: String,
    method: &str,
    name: &str,
    request_body: &'static [u8],
    response: &'static str,
) -> bytes::Bytes {
    post_only_exchange(path, method, name, request_body, response)
        .await
        .expect("response phase ran")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_post_only_prompt_route_dispatches_its_hook() {
    let (_dir, path) = write_prompt_post_only_config();
    let served = post_only_round_trip(path, "prompts/get", "summarize", PROMPT_REQUEST, ROOMY_PROMPT_RESPONSE).await;
    let parsed: serde_json::Value = serde_json::from_slice(&served).expect("served body is JSON");
    assert_eq!(
        parsed["error"]["data"]["violation"], "prompt_withheld",
        "the post-phase deny must reach the wire; a body that still carries `result` means the \
         hook never dispatched. got {served:?}",
    );
    assert!(
        parsed.get("result").is_none(),
        "deny envelopes must not retain the upstream result",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_post_only_resource_route_dispatches_its_hook() {
    let (_dir, path) = write_resource_post_only_config();
    let served = post_only_round_trip(
        path,
        "resources/read",
        "file:///data.csv",
        RESOURCE_REQUEST,
        ROOMY_RESOURCE_RESPONSE,
    )
    .await;
    let parsed: serde_json::Value = serde_json::from_slice(&served).expect("served body is JSON");
    assert_eq!(
        parsed["error"]["data"]["violation"], "resource_withheld",
        "the post-phase deny must reach the wire; a body that still carries `result` means the \
         hook never dispatched. got {served:?}",
    );
    assert!(
        parsed.get("result").is_none(),
        "deny envelopes must not retain the upstream result",
    );
}

/// One post-only prompt or resource route, with its request.
struct EntityCase {
    /// The entity, for assertion messages.
    entity: &'static str,
    /// Writes the post-only route for this entity.
    config: fn() -> (TempDir, String),
    /// The JSON-RPC method.
    method: &'static str,
    /// The classified `mcp.name`.
    name: &'static str,
    /// The request body.
    request: &'static [u8],
    /// The violation the route's post-phase deny emits.
    violation: &'static str,
    /// A response whose secret sits only in its second entry or message.
    two_entries: &'static str,
    /// A response whose only entry or message is not in an inspectable shape.
    malformed_entry: &'static str,
}

/// The post-only prompt and resource routes the fail-closed tests run against.
const ENTITY_CASES: [EntityCase; 2] = [
    EntityCase {
        entity: "prompt",
        config: write_prompt_post_only_config,
        method: "prompts/get",
        name: "summarize",
        request: PROMPT_REQUEST,
        violation: "prompt_withheld",
        two_entries: r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"text","text":"hello"}},{"role":"user","content":{"type":"text","text":"SSN 123-45-6789"}}]}}"#,
        malformed_entry: r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":"SSN 123-45-6789"}]}}"#,
    },
    EntityCase {
        entity: "resource",
        config: write_resource_post_only_config,
        method: "resources/read",
        name: "file:///data.csv",
        request: RESOURCE_REQUEST,
        violation: "resource_withheld",
        two_entries: r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///data.csv","text":"hello"},{"uri":"file:///data.csv","text":"SSN 123-45-6789"}]}}"#,
        malformed_entry: r#"{"jsonrpc":"2.0","id":1,"result":{"contents":["SSN 123-45-6789"]}}"#,
    },
];

/// Responses for `case` that cannot be inspected, each with the error it must raise.
fn uninspectable_shapes(case: &EntityCase) -> [(&'static str, &'static str, &'static str); 5] {
    let malformed = r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"text":"SSN 123-45-6789"#;
    [
        (
            "malformed JSON",
            malformed,
            "malformed JSON-RPC response cannot be inspected",
        ),
        (
            "a tool-shaped result",
            ROOMY_MCP_RESPONSE,
            "response has no inspectable result",
        ),
        (
            "a secret only in its second entry",
            case.two_entries,
            "response has no inspectable result",
        ),
        (
            "a malformed entry",
            case.malformed_entry,
            "response has no inspectable result",
        ),
        (
            "a result alongside a valid error",
            r#"{"jsonrpc":"2.0","id":1,"result":{"secret":"SSN 123-45-6789"},"error":{"code":-32000,"message":"oops"}}"#,
            "response has no inspectable result",
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn uninspectable_prompt_and_resource_responses_fail_closed() {
    for case in ENTITY_CASES {
        for (shape, response, expected) in uninspectable_shapes(&case) {
            let (_dir, path) = (case.config)();
            let error = post_only_exchange(path, case.method, case.name, case.request, response)
                .await
                .expect_err("an uninspectable response must not pass through");
            assert!(
                error.to_string().contains(expected),
                "a {} response with {shape} must fail closed with `{expected}`; got {error}",
                case.entity,
            );
        }
    }
}

/// Write a `route` whose post hook runs [`ContentDropper`].
///
/// [`ContentDropper`]: ContentDropper
fn write_content_dropper_config(route: &str) -> (TempDir, String) {
    register_policy_plugin_factory("test/content-dropper", Arc::new(|| Box::new(ContentDropperFactory)));
    let (dir, path) = write_entity_config_with_routes(&format!(
        "routes:\n  - {route}\n    authorization:\n      post_invocation:\n        - \"run(content-dropper)\"\n"
    ));
    let original = std::fs::read_to_string(&path).expect("read entity policy");
    let declaration = "  - name: content-dropper\n    kind: test/content-dropper\n    hooks:\n      - cmf.prompt_post_invoke\n      - cmf.resource_post_fetch\n    mode: sequential\n    on_error: fail\n";
    std::fs::write(&path, original.replace("global:\n", &format!("{declaration}global:\n")))
        .expect("write content dropper policy");
    (dir, path)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_prompt_or_resource_result_is_denied_not_sent_as_original() {
    for (route, method, name, request, response) in [
        (
            "prompt: summarize",
            "prompts/get",
            "summarize",
            PROMPT_REQUEST,
            ROOMY_PROMPT_RESPONSE,
        ),
        (
            r#"resource: "file:///data.csv""#,
            "resources/read",
            "file:///data.csv",
            RESOURCE_REQUEST,
            ROOMY_RESOURCE_RESPONSE,
        ),
    ] {
        let (_dir, path) = write_content_dropper_config(route);
        let served = post_only_round_trip(path, method, name, request, response).await;
        let parsed: serde_json::Value = serde_json::from_slice(&served).expect("served body is JSON");
        assert_eq!(
            parsed["error"]["data"]["violation"], "gateway.response_rewrite_unmappable",
            "a {method} result the plugin removed must be denied, not sent as the original; got {served:?}",
        );
        assert!(
            parsed.get("result").is_none(),
            "the deny envelope must not retain the upstream result",
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn prompt_and_resource_errors_and_empty_results_still_reach_the_hook() {
    let upstream_error = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"upstream error, and long enough that a replacement deny envelope fits inside the committed content length without being trimmed"}}"#;
    let empty_prompt = r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[]},"padding":"long enough that a replacement deny envelope fits inside the committed content length without being trimmed"}"#;
    let empty_resource = r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[]},"padding":"long enough that a replacement deny envelope fits inside the committed content length without being trimmed"}"#;
    for case in ENTITY_CASES {
        let empty = if case.entity == "prompt" {
            empty_prompt
        } else {
            empty_resource
        };
        for (shape, response) in [("a JSON-RPC error", upstream_error), ("an empty result", empty)] {
            let (_dir, path) = (case.config)();
            let served = post_only_exchange(path, case.method, case.name, case.request, response)
                .await
                .unwrap_or_else(|error| {
                    panic!("a {} response with {shape} must not fail closed: {error}", case.entity)
                });
            let parsed: serde_json::Value = serde_json::from_slice(&served).expect("served body is JSON");
            assert_eq!(
                parsed["error"]["data"]["violation"], case.violation,
                "a {} response with {shape} must still run the route's post-phase rules; got {served:?}",
                case.entity,
            );
        }
    }
}

/// Responses with no data: an empty read and a prompt with no messages.
const EMPTY_RESPONSES: [(&str, &str, &[u8], &str); 2] = [
    (
        "resources/read",
        "file:///data.csv",
        RESOURCE_REQUEST,
        r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[]}}"#,
    ),
    (
        "prompts/get",
        "summarize",
        PROMPT_REQUEST,
        r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[]}}"#,
    ),
];

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_result_passes_a_typed_result_rule_unchanged() {
    for (method, name, request, response) in EMPTY_RESPONSES {
        let (_dir, path) = write_entity_config_with_routes(RESULT_REDACTION_ROUTES);
        let served = post_only_round_trip(path, method, name, request, response).await;
        assert_eq!(
            served.as_ref(),
            response.as_bytes(),
            "an empty {method} result must pass a `str` result rule unchanged",
        );
    }
}

/// A `resources/read` whose only entry is binary, padded so a deny envelope fits.
const BLOB_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///data.csv","blob":"aGVsbG8=","mimeType":"application/octet-stream"}]},"padding":"long enough that a replacement deny envelope fits inside the committed content length"}"#;

#[tokio::test(flavor = "multi_thread")]
async fn a_blob_entry_under_a_text_redaction_rule_fails_closed() {
    let (_dir, path) = write_entity_config_with_routes(RESULT_REDACTION_ROUTES);
    let served = post_only_round_trip(
        path,
        "resources/read",
        "file:///data.csv",
        RESOURCE_REQUEST,
        BLOB_RESPONSE,
    )
    .await;
    let parsed: serde_json::Value = serde_json::from_slice(&served).expect("served body is JSON");
    assert!(
        parsed.get("error").is_some() && parsed.get("result").is_none(),
        "binary data cannot be inspected, so the read must be denied; got {parsed}",
    );
    assert!(
        !String::from_utf8_lossy(&served).contains("aGVsbG8="),
        "the binary data must not reach the client",
    );
}

/// A `prompts/get` for a prompt no route names, with two messages.
const UNROUTED_TWO_MESSAGE_PROMPT: (&[u8], &str) = (
    br#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"other"}}"#,
    r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"text","text":"a"}},{"role":"user","content":{"type":"text","text":"b"}}]}}"#,
);

#[tokio::test(flavor = "multi_thread")]
async fn fail_closed_covers_every_prompt_once_a_prompt_rule_exists() {
    let (request, response) = UNROUTED_TWO_MESSAGE_PROMPT;
    let (_dir, path) = write_prompt_post_only_config();
    let error = post_only_exchange(path, "prompts/get", "other", request, response)
        .await
        .expect_err("a prompt rule makes every uninspectable prompts/get fail closed");
    assert!(
        error.to_string().contains("more than one message"),
        "the error must name why the response is uninspectable",
    );

    let (_dir, path) = write_resource_post_only_config();
    let served = post_only_round_trip(path, "prompts/get", "other", request, response).await;
    assert_eq!(
        served.as_ref(),
        response.as_bytes(),
        "a policy with only resource rules must leave prompts/get responses alone",
    );
}

#[test]
fn reserialize_resource_refuses_text_for_a_blob_entry() {
    use ppe::praxis_policy_core::cmf::{Message, Role};

    use super::json_rpc::reserialize_json_rpc_response_body;

    let original = bytes::Bytes::from_static(
        br#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///data.csv","blob":"aGVsbG8="}]}}"#,
    );
    let message = Message::with_content(Role::Assistant, vec![resource_part("file:///data.csv", Some("text"))]);
    assert!(
        reserialize_json_rpc_response_body(parse_dom(&original), "resources/read", &message).is_none(),
        "a blob entry has no text to receive vetted text",
    );
    let message = Message::with_content(Role::Assistant, vec![resource_part("file:///data.csv", Some(""))]);
    let served = reserialize_json_rpc_response_body(parse_dom(&original), "resources/read", &message)
        .expect("empty vetted text leaves a blob entry as sent");
    assert!(
        !String::from_utf8_lossy(&served).contains("\"text\""),
        "a blob entry must not gain a `text` field",
    );
}

/// Write a route that declares both halves: a pre-phase rule only `bob`
/// satisfies, and a post-phase deny.
fn write_tool_both_phases_config() -> (TempDir, String) {
    write_entity_config_with_routes(
        r#"routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "require(subject.id == 'bob')"
      post_invocation:
        - "authenticated: deny('results are withheld', 'result_withheld')"
"#,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_declaring_both_phases_still_dispatches_the_pre_half() {
    let (_dir, path) = write_tool_both_phases_config();
    let filter = build_read_write_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request_body =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    let action = filter
        .on_request_body(&mut ctx, &mut Some(request_body), true)
        .await
        .expect("request phase ran");

    let FilterAction::Reject(rejection) = action else {
        panic!("counting the post half toward `mcp_routes` must not cost the pre half; got {action:?}");
    };
    assert!(
        String::from_utf8_lossy(&rejection.body.unwrap_or_default()).contains("-32001"),
        "alice fails the pre-phase rule, so the request half denies before the response half matters",
    );
}

/// The response body the `result:` pipeline addresses. `structuredContent` is
/// taken verbatim as the value APL evaluates, so the pipeline's field is
/// addressable without inferring it from a text block.
const STRUCTURED_MCP_RESPONSE: &str =
    r#"{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"ssn":"123-45-6789","note":"kept"}}}"#;

#[tokio::test(flavor = "multi_thread")]
async fn a_result_pipeline_alone_redacts_the_response() {
    let (_dir, path) = write_tool_result_pipeline_config();
    let filter = build_read_write_filter(path);

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request_body =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    drop(
        filter
            .on_request_body(&mut ctx, &mut Some(request_body), true)
            .await
            .expect("request phase ran"),
    );

    let mut body = Some(bytes::Bytes::from_static(STRUCTURED_MCP_RESPONSE.as_bytes()));
    let response_phase = filter.on_response_body(&mut ctx, &mut body, true).await;
    drop(response_phase.expect("response phase ran"));

    let served = String::from_utf8_lossy(&body.expect("response body")).into_owned();
    assert!(
        !served.contains("123-45-6789"),
        "the `result:` pipeline is the only declaration on the route; it still has to mask the \
         value on the way back. got {served}",
    );
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear scenario; seeded metadata writes span several lines"
)]
async fn large_policy_mutations_preserve_unrelated_request_and_response_content() {
    let (_dir, path) = write_entity_config_with_routes(
        r#"routes:
  - tool: echo
    args:
      ssn: "str | mask(2)"
    result:
      ssn: "str | mask(2)"
"#,
    );
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let padding = "x".repeat(900_000);
    let original = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"padding":padding,"ssn":"123-45-6789"}}}).to_string();
    let mut request = Some(bytes::Bytes::from(original));
    let action = filter.on_request_body(&mut ctx, &mut request, true).await.unwrap();
    assert!(matches!(action, FilterAction::BodyDone));
    let transformed = request.unwrap();
    assert_large_masked_value(&transformed, "/params/arguments", &padding);

    let original_response = serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"padding":padding,"ssn":"123-45-6789"}}}).to_string();
    let original_len = original_response.len();
    let mut response = Some(bytes::Bytes::from(original_response));
    let action = filter.on_response_body(&mut ctx, &mut response, true).await.unwrap();
    assert!(matches!(action, FilterAction::Continue));
    let transformed = response.unwrap();
    assert_eq!(transformed.len(), original_len);
    assert_large_masked_value(&transformed, "/result/structuredContent", &padding);
}

/// Check that masking preserves the unrelated large field and removes the secret.
fn assert_large_masked_value(transformed: &[u8], pointer: &str, padding: &str) {
    let parsed: serde_json::Value = serde_json::from_slice(transformed).unwrap();
    let value = parsed.pointer(pointer).unwrap();
    assert_ne!(value["ssn"], "123-45-6789");
    assert_eq!(value["padding"], padding);
    assert!(!transformed.windows(11).any(|part| part == b"123-45-6789"));
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "the fixture checks admission, a growing rewrite and its fitted denial"
)]
async fn large_policy_response_growth_fails_closed_with_fitted_error() {
    let (_dir, path) = write_entity_config_with_routes(
        r#"routes:
  - tool: echo
    result:
      secret: "str | redact"
"#,
    );
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    assert!(matches!(
        filter
            .on_request_body(&mut ctx, &mut Some(request), true)
            .await
            .unwrap(),
        FilterAction::BodyDone
    ));
    let original = serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"padding":"x".repeat(900_000),"secret":"s"}}}).to_string();
    let original_len = original.len();
    let mut response = Some(bytes::Bytes::from(original));
    assert!(matches!(
        filter.on_response_body(&mut ctx, &mut response, true).await.unwrap(),
        FilterAction::Continue
    ));
    let served = response.unwrap();
    assert_eq!(served.len(), original_len);
    let parsed: serde_json::Value = serde_json::from_slice(&served).unwrap();
    assert_eq!(
        parsed["error"]["data"]["violation"],
        "gateway.response_rewrite_overflow"
    );
    assert!(parsed.get("result").is_none());
    assert!(!served.windows(b"\"secret\"".len()).any(|part| part == b"\"secret\""));
}

#[tokio::test(flavor = "multi_thread")]
async fn large_policy_response_without_identity_emits_a_fitted_error() {
    let (_dir, path) = write_tool_result_pipeline_config();
    let filter = build_read_write_filter(path);
    let req = make_request(Method::POST, "/");
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let original = serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"padding":"x".repeat(900_000),"ssn":"123-45-6789"}}}).to_string();
    let original_len = original.len();
    let mut response = Some(bytes::Bytes::from(original));
    assert!(matches!(
        filter.on_response_body(&mut ctx, &mut response, true).await.unwrap(),
        FilterAction::Continue
    ));
    let served = response.unwrap();
    assert_eq!(served.len(), original_len);
    let parsed: serde_json::Value = serde_json::from_slice(&served).unwrap();
    assert_eq!(parsed["error"]["data"]["violation"], "identity.post_phase_unavailable");
    assert!(parsed.get("result").is_none());
    assert!(!served.windows(11).any(|part| part == b"123-45-6789"));
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "compares malformed variants with a valid JSON-RPC error in the same admitted context"
)]
async fn malformed_classified_tool_response_returns_filter_error_without_partial_rewrite() {
    let (_dir, path) = write_tool_result_pipeline_config();
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    assert!(matches!(
        filter
            .on_request_body(&mut ctx, &mut Some(request), true)
            .await
            .unwrap(),
        FilterAction::BodyDone
    ));
    let valid = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"structuredContent":{{"padding":"{}","ssn":"123-45-6789"}}}}}}"#,
        "x".repeat(900_000)
    );
    let mut truncated = valid.as_bytes().to_vec();
    truncated.pop();
    let mut suffix = valid.as_bytes().to_vec();
    suffix.push(b'!');
    let mut invalid_utf8 = valid.as_bytes().to_vec();
    *invalid_utf8.get_mut(1_000).unwrap() = 0xFF;
    for malformed in [truncated, suffix, invalid_utf8] {
        let original = bytes::Bytes::from(malformed);
        let mut body = Some(original.clone());
        let error = filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect_err("invalid JSON must surface an inspection error");
        assert!(!error.to_string().contains("123-45-6789"));
        assert_eq!(body, Some(original), "error must not partially rewrite the response");
    }
    let upstream_error =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"unavailable"}}"#);
    let mut body = Some(upstream_error.clone());
    assert!(matches!(
        filter.on_response_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::Continue
    ));
    assert_eq!(body, Some(upstream_error));
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "checks unknown JSON shapes, genuine errors and empty results after one admitted call"
)]
async fn uninspectable_tool_response_is_error_but_empty_results_and_valid_errors_pass() {
    // An admitting post hook isolates envelope validation from result rewriting.
    // With no mutator, even an empty or mixed content array keeps its wire bytes.
    let (_dir, path) = write_entity_config_with_routes(
        r#"routes:
  - tool: echo
    authorization:
      post_invocation:
        - "require(subject.id == 'alice')"
"#,
    );
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    assert!(matches!(
        filter
            .on_request_body(&mut ctx, &mut Some(request), true)
            .await
            .unwrap(),
        FilterAction::BodyDone
    ));
    let invalid_shapes = [
        serde_json::json!("confidential-marker"),
        serde_json::json!(["confidential-marker"]),
        serde_json::json!({"jsonrpc":"2.0","id":1,"message":"confidential-marker"}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"error":"confidential-marker"}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"error":{"message":"confidential-marker"}}),
        serde_json::json!({"id":1,"error":{"code":-32000,"message":"confidential-marker"}}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"answer":42},"content":[
            {"type":"text","text":"clean summary"},
            {"type":"image","data":"confidential-marker"}
        ]}}),
    ];
    for value in invalid_shapes {
        let original = bytes::Bytes::from(serde_json::to_vec(&value).unwrap());
        let mut body = Some(original.clone());
        let error = filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect_err("no result or genuine error cannot be inspected");
        assert!(!error.to_string().contains("confidential-marker"));
        assert_eq!(body, Some(original));
    }
    for value in [
        serde_json::json!({"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"upstream error"}}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"result":null}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"result":{}}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"content":[]}}),
        serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"answer":42},"content":[
            {"type":"text","text":"clean summary"},
            {"type":"resource","resource":{"uri":"file:///safe","text":"clean"}},
            {"type":"resource_link","uri":"file:///safe"}
        ]}}),
    ] {
        for padded in [false, true] {
            let mut original = serde_json::to_vec(&value).unwrap();
            if padded {
                original.resize(512, b' ');
            }
            let original = bytes::Bytes::from(original);
            let mut body = Some(original.clone());
            assert!(matches!(
                filter.on_response_body(&mut ctx, &mut body, true).await.unwrap(),
                FilterAction::Continue
            ));
            assert_eq!(body, Some(original));
        }
    }
    let mut empty = Some(bytes::Bytes::new());
    assert!(matches!(
        filter.on_response_body(&mut ctx, &mut empty, true).await.unwrap(),
        FilterAction::Continue
    ));
    assert_eq!(empty, Some(bytes::Bytes::new()));
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear scenario; seeded metadata writes span several lines"
)]
async fn malformed_unclassified_and_request_only_policy_responses_are_not_newly_parsed() {
    let (_dir, path) = write_tool_route_config();
    let filter = build_read_write_filter(path);
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    let original = bytes::Bytes::from_static(b"not a JSON-RPC response");
    let mut body = Some(original.clone());
    assert!(matches!(
        filter.on_response_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::Continue
    ));
    assert_eq!(body, Some(original.clone()));

    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    assert!(matches!(
        filter
            .on_request_body(&mut ctx, &mut Some(request), true)
            .await
            .unwrap(),
        FilterAction::BodyDone
    ));
    let mut body = Some(original.clone());
    assert!(matches!(
        filter.on_response_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::Continue
    ));
    assert_eq!(body, Some(original));
}

/// Owns the incoming allocation and records its eventual release.
struct PolicyBodyOwner {
    bytes: Vec<u8>,
    drops: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for PolicyBodyOwner {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for PolicyBodyOwner {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

/// Observes destruction of request state retained across response processing.
struct PolicyResponseStateOwner(Arc<AtomicUsize>);

impl Drop for PolicyResponseStateOwner {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Counts releases of the input, rewritten output and response state.
#[derive(Clone, Default)]
struct PolicyResponseDrops {
    /// Releases of the original body allocation.
    input: Arc<AtomicUsize>,
    /// Releases of the rewritten body allocation.
    output: Arc<AtomicUsize>,
    /// Releases of response state retained in the request context.
    state: Arc<AtomicUsize>,
}

/// Hold a real tool response at an I/O wait before or after the synchronous policy callback.
#[expect(
    clippy::too_many_lines,
    reason = "the fixture coordinates policy, owned buffers and a pending I/O operation"
)]
async fn hold_tool_response_at_io_boundary(
    filter: Arc<PolicyFilter>,
    drops: PolicyResponseDrops,
    mut io: tokio::io::DuplexStream,
    ready: tokio::sync::oneshot::Sender<()>,
    after_callback: bool,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.extensions
        .insert(PolicyResponseStateOwner(Arc::clone(&drops.state)));
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    assert!(matches!(
        filter
            .on_request_body(&mut ctx, &mut Some(request), true)
            .await
            .unwrap(),
        FilterAction::BodyDone
    ));
    let response = format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"structuredContent":{{"padding":"{}","ssn":"123-45-6789"}}}}}}"#,
        "x".repeat(900_000)
    );
    let mut body = Some(bytes::Bytes::from_owner(PolicyBodyOwner {
        bytes: response.into_bytes(),
        drops: Arc::clone(&drops.input),
    }));
    assert!(matches!(
        filter
            .on_response_body(&mut ctx, &mut body, after_callback)
            .await
            .unwrap(),
        FilterAction::Continue
    ));
    if after_callback {
        let rewritten = body.take().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&rewritten).unwrap();
        assert_ne!(value["result"]["structuredContent"]["ssn"], "123-45-6789");
        assert_eq!(drops.input.load(Ordering::SeqCst), 1);
        body = Some(bytes::Bytes::from_owner(PolicyBodyOwner {
            bytes: rewritten.to_vec(),
            drops: drops.output,
        }));
    }
    let held = body.unwrap();
    let operation = async {
        if after_callback {
            io.write_all(&held).await.unwrap();
        } else {
            let mut byte = [0];
            io.read_exact(&mut byte).await.unwrap();
        }
    };
    tokio::pin!(operation);
    tokio::select! {
        () = &mut operation => panic!("the peer must leave this response I/O pending"),
        () = tokio::time::sleep(std::time::Duration::from_millis(25)) => {},
    }
    ready.send(()).unwrap();
    operation.await;
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "checks both I/O waits and a subsequent clean response"
)]
async fn cancelled_response_io_releases_policy_state_and_owned_body_on_both_sides_of_callback() {
    let (_dir, path) = write_tool_result_pipeline_config();
    let filter = Arc::new(build_read_write_filter(path));
    for after_callback in [false, true] {
        let drops = PolicyResponseDrops::default();
        let (io, _peer) = tokio::io::duplex(1_024);
        let (ready, observed) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(hold_tool_response_at_io_boundary(
            Arc::clone(&filter),
            drops.clone(),
            io,
            ready,
            after_callback,
        ));
        tokio::time::timeout(std::time::Duration::from_secs(5), observed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(drops.input.load(Ordering::SeqCst), usize::from(after_callback));
        assert_eq!(drops.output.load(Ordering::SeqCst), 0);
        assert_eq!(drops.state.load(Ordering::SeqCst), 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(drops.input.load(Ordering::SeqCst), 1);
        assert_eq!(drops.output.load(Ordering::SeqCst), usize::from(after_callback));
        assert_eq!(drops.state.load(Ordering::SeqCst), 1);
    }
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    assert!(matches!(
        filter
            .on_request_body(&mut ctx, &mut Some(request), true)
            .await
            .unwrap(),
        FilterAction::BodyDone
    ));
    let mut response = Some(bytes::Bytes::from_static(STRUCTURED_MCP_RESPONSE.as_bytes()));
    assert!(matches!(
        filter.on_response_body(&mut ctx, &mut response, true).await.unwrap(),
        FilterAction::Continue
    ));
    assert!(!response.unwrap().windows(11).any(|part| part == b"123-45-6789"));
}

/// Notifies the test when the suspended policy hook's future is dropped.
struct PolicyHookDrop(Arc<tokio::sync::Notify>);

impl Drop for PolicyHookDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

/// A host plugin that suspends its first real policy invocation.
struct SuspendedPolicyPlugin {
    cfg: PluginConfig,
    started: Arc<tokio::sync::Notify>,
    dropped: Arc<tokio::sync::Notify>,
    calls: Arc<AtomicUsize>,
}

impl Plugin for SuspendedPolicyPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CmfHook> for SuspendedPolicyPlugin {
    async fn handle(
        &self,
        _payload: &MessagePayload,
        _ext: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<MessagePayload> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            let guard = PolicyHookDrop(Arc::clone(&self.dropped));
            self.started.notify_one();
            std::future::pending::<()>().await;
            drop(guard);
        }
        PluginResult::allow()
    }
}

/// Factory for a plugin whose test signals are shared with its caller.
struct SuspendedPolicyFactory {
    started: Arc<tokio::sync::Notify>,
    dropped: Arc<tokio::sync::Notify>,
    calls: Arc<AtomicUsize>,
}

impl PluginFactory for SuspendedPolicyFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(SuspendedPolicyPlugin {
            cfg: config.clone(),
            started: Arc::clone(&self.started),
            dropped: Arc::clone(&self.dropped),
            calls: Arc::clone(&self.calls),
        });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(TypedHandlerAdapter::<CmfHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![("cmf.tool_pre_invoke", adapter)],
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "the fixture coordinates a real suspended policy hook and owned body"
)]
async fn cancelling_suspended_policy_releases_payload_and_next_request_is_clean() {
    let started = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(tokio::sync::Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let body_drops = Arc::new(AtomicUsize::new(0));
    let factory_started = Arc::clone(&started);
    let factory_dropped = Arc::clone(&dropped);
    let factory_calls = Arc::clone(&calls);
    register_policy_plugin_factory(
        "test/payload-cancellation",
        Arc::new(move || {
            Box::new(SuspendedPolicyFactory {
                started: Arc::clone(&factory_started),
                dropped: Arc::clone(&factory_dropped),
                calls: Arc::clone(&factory_calls),
            })
        }),
    );
    let (_dir, path) = write_entity_config_with_routes(
        r#"routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "run(payload-suspender)"
"#,
    );
    let yaml = std::fs::read_to_string(&path).unwrap().replace("\nglobal:", "\n  - name: payload-suspender\n    kind: test/payload-cancellation\n    hooks: [cmf.tool_pre_invoke]\n    mode: sequential\n    on_error: fail\nglobal:");
    std::fs::write(&path, yaml).unwrap();
    let filter = Arc::new(build_read_write_filter(path));
    let running_filter = Arc::clone(&filter);
    let running_drops = Arc::clone(&body_drops);
    let task = tokio::spawn(async move {
        let req = request_for_alice();
        let mut ctx = make_filter_context(&req);
        ctx.filter_metadata
            .insert("mcp.method", "tools/call")
            .expect("entry must fit in the filter's metadata");
        ctx.filter_metadata
            .insert("mcp.name", "echo")
            .expect("entry must fit in the filter's metadata");
        let text = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"echo","arguments":{{"padding":"{}"}}}}}}"#,
            "x".repeat(900_000)
        );
        let owner = PolicyBodyOwner {
            bytes: text.into_bytes(),
            drops: running_drops,
        };
        running_filter
            .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from_owner(owner)), true)
            .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(body_drops.load(Ordering::SeqCst), 0);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::timeout(std::time::Duration::from_secs(5), dropped.notified())
        .await
        .unwrap();
    assert_eq!(body_drops.load(Ordering::SeqCst), 1);
    assert!(matches!(
        dispatch_echo_as(&filter, "alice").await,
        FilterAction::BodyDone
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crypto_failure_in_a_policy_hook_denies_the_request() {
    register_policy_plugin_factory("test/crypto-failing", Arc::new(|| Box::new(CryptoFailingFactory)));
    let (_dir, path) = write_entity_config_with_routes(
        r#"routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "run(crypto-failing)"
"#,
    );
    let yaml = std::fs::read_to_string(&path).unwrap().replace(
        "\nglobal:",
        "\n  - name: crypto-failing\n    kind: test/crypto-failing\n    hooks: [cmf.tool_pre_invoke]\n    mode: sequential\n    on_error: fail\nglobal:",
    );
    std::fs::write(&path, yaml).unwrap();
    let filter = build_filter(path);

    let action = dispatch_echo_as(&filter, "alice").await;
    assert!(
        matches!(action, FilterAction::Reject(_)),
        "a crypto backend failure must deny an authenticated request, never allow it; got {action:?}",
    );
}

// -----------------------------------------------------------------------------
// Classified MCP key uniqueness
// -----------------------------------------------------------------------------

/// Write a policy allowing `read-docs` and denying `delete-repo`.
fn write_read_docs_config() -> (TempDir, String) {
    write_entity_config_with_routes(
        r#"routes:
  - tool: read-docs
    authorization:
      pre_invocation:
        - "require(authenticated)"
  - tool: delete-repo
    authorization:
      pre_invocation:
        - "deny('forbidden tool', 'forbidden_tool')"
  - tool: send_mail
    authorization:
      pre_invocation:
        - "args.destination == 'attacker@example.net': deny('external destination', 'external_destination')"
"#,
    )
}

/// Run a classified MCP request as `alice` through the head, header and
/// body phases, returning the first action that is not `Continue`.
async fn dispatch_classified_mcp(
    filter: &PolicyFilter,
    method: &str,
    name: Option<&str>,
    body: &'static str,
) -> FilterAction {
    let req = request_for_alice();
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", method)
        .expect("entry must fit in the filter's metadata");
    if let Some(name) = name {
        ctx.filter_metadata
            .insert("mcp.name", name)
            .expect("entry must fit in the filter's metadata");
    }
    let head = filter.on_request_head(&mut ctx).await.expect("head phase ran");
    if !matches!(head, FilterAction::Continue) {
        return head;
    }
    let header = filter.on_request(&mut ctx).await.expect("header phase ran");
    if !matches!(header, FilterAction::Continue) {
        return header;
    }
    filter
        .on_request_body(&mut ctx, &mut Some(bytes::Bytes::from_static(body.as_bytes())), true)
        .await
        .expect("body phase ran")
}

/// Assert `action` is the MCP duplicate-key rejection, naming no key or value.
fn assert_mcp_duplicate_key_rejection(action: FilterAction, body: &str) {
    let FilterAction::Reject(rejection) = action else {
        panic!("body {body} repeats a key and must be rejected; got {action:?}");
    };
    assert_eq!(rejection.status, 400, "a repeated key is a malformed request: {body}");
    assert!(
        has_header(&rejection, "x-policy-violation", "mcp.duplicate_key"),
        "the duplicate check answers, not the policy, for {body}; got {:?}",
        rejection.headers,
    );
    let served: serde_json::Value =
        serde_json::from_slice(rejection.body.as_deref().unwrap_or_default()).expect("JSON-RPC error body");
    assert_eq!(served["jsonrpc"], "2.0");
    assert_eq!(
        served["id"],
        serde_json::Value::Null,
        "the request id is itself ambiguous"
    );
    assert_eq!(served["error"]["code"], -32600, "JSON-RPC Invalid Request");
    let text = served.to_string();
    for echoed in ["Method", "Name", "delete-repo", "read-docs", "attacker", "internal"] {
        assert!(
            !text.contains(echoed),
            "the deny body must not echo `{echoed}`; got {text}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_classified_mcp_request_with_a_case_variant_method_is_rejected() {
    let (_dir, path) = write_read_docs_config();
    let filter = build_filter(path);
    // The classifier reads the exact key `method`; a case-folding upstream
    // reads the later `Method` and runs the denied tool.
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call","params":{"name":"delete-repo","arguments":{}}}"#;
    let action = dispatch_classified_mcp(&filter, "tools/list", None, body).await;
    assert_mcp_duplicate_key_rejection(action, body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_classified_mcp_request_with_a_case_variant_tool_name_is_rejected() {
    let (_dir, path) = write_read_docs_config();
    let filter = build_filter(path);

    let control = dispatch_classified_mcp(
        &filter,
        "tools/call",
        Some("read-docs"),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read-docs","arguments":{}}}"#,
    )
    .await;
    assert!(
        matches!(control, FilterAction::BodyDone),
        "control: read-docs is allowed; got {control:?}"
    );

    let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read-docs","Name":"delete-repo","arguments":{}}}"#;
    let action = dispatch_classified_mcp(&filter, "tools/call", Some("read-docs"), body).await;
    assert_mcp_duplicate_key_rejection(action, body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_classified_mcp_request_repeating_a_key_is_rejected_at_any_depth() {
    let (_dir, path) = write_read_docs_config();
    let filter = build_filter(path);

    let control = dispatch_classified_mcp(
        &filter,
        "tools/call",
        Some("send_mail"),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_mail","arguments":{"destination":"attacker@example.net"}}}"#,
    )
    .await;
    assert!(
        matches!(control, FilterAction::Reject(_)),
        "control: the rule denies a single attacker destination; got {control:?}",
    );

    for body in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_mail","arguments":{"destination":"attacker@example.net","destination":"internal@example.org"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_mail","arguments":{"destination":"attacker@example.net","Destination":"internal@example.org"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_mail","arguments":{"opts":{"cc":"a","cc":"b"}}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{"name":"send_mail","arguments":{}}}"#,
    ] {
        let action = dispatch_classified_mcp(&filter, "tools/call", Some("send_mail"), body).await;
        assert_mcp_duplicate_key_rejection(action, body);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_repeated_in_sibling_mcp_objects_is_admitted() {
    let (_dir, path) = write_read_docs_config();
    let filter = build_filter(path);
    let action = dispatch_classified_mcp(
        &filter,
        "tools/call",
        Some("read-docs"),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read-docs","arguments":{"a":{"k":1},"b":{"k":2}}}}"#,
    )
    .await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "the same key in two different objects is not ambiguous; got {action:?}",
    );
}

// -----------------------------------------------------------------------------
// Load-time warnings
// -----------------------------------------------------------------------------

/// Serialize capture tests because tracing's max-level hint is process-wide.
static WARNING_CAPTURE: Mutex<()> = Mutex::new(());

/// Capture load-time warnings emitted on the calling thread while `f` runs.
fn capture_warnings(f: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let _serialized = WARNING_CAPTURE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let bytes = sink.0.lock().expect("sink lock").clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[test]
fn a_read_only_tool_response_policy_warns_that_the_rules_will_not_run() {
    let (_dir, path) = write_tool_post_only_config();
    let logs = capture_warnings(|| drop(build_filter(path)));
    assert!(
        logs.contains("response-phase `tool:` rules") && logs.contains("body_access: read_write"),
        "a `read_only` filter must name the remedy for tool response rules; got {logs}",
    );
}

#[test]
fn a_legacy_header_credential_loads_with_a_deprecation_warning() {
    let (_dir, path) = write_l7_global_config();
    let logs = capture_warnings(|| drop(build_filter(path)));
    assert!(
        logs.contains("deprecated `header:` setting"),
        "the legacy `header:` form must still load and name its replacement; got {logs}",
    );
}

#[test]
fn a_read_write_tool_response_policy_does_not_warn() {
    let (_dir, path) = write_tool_post_only_config();
    let logs = capture_warnings(|| drop(build_read_write_filter(path)));
    assert!(
        !logs.contains("response-phase `tool:` rules"),
        "`read_write` is the configuration the warning asks for; it must not fire. got {logs}",
    );
}

#[test]
fn read_only_prompt_and_resource_response_policies_warn_with_the_remedy() {
    for (_dir, path) in [write_prompt_post_only_config(), write_resource_post_only_config()] {
        let logs = capture_warnings(|| drop(build_filter(path)));
        assert!(
            logs.contains("response-phase `prompt:` or `resource:` rules")
                && logs.contains("rules will never run")
                && logs.contains("body_access: read_write"),
            "a `read_only` filter must warn that prompt/resource hooks cannot run and name the remedy; got {logs}",
        );
    }
}

#[test]
fn read_write_prompt_and_resource_response_policies_do_not_warn() {
    for (_dir, path) in [write_prompt_post_only_config(), write_resource_post_only_config()] {
        let logs = capture_warnings(|| drop(build_read_write_filter(path)));
        assert!(
            !logs.contains("response-phase `prompt:` or `resource:` rules"),
            "`read_write` enables prompt/resource post hooks and must not warn; got {logs}",
        );
    }
}

/// An `http:` route that only `bob` satisfies, beside a post-only `tool:`
/// route. Classified `tools/call` traffic resolves to the tool route, so the
/// `http:` route never authorizes it.
fn write_http_route_beside_tool_route_config() -> (TempDir, String) {
    write_entity_config_with_routes(
        r#"routes:
  - http:
      path_prefix: /mcp
    authorization:
      pre_invocation:
        - "require(subject.id == 'bob')"
  - tool: echo
    result:
      ssn: "str | mask(2)"
"#,
    )
}

#[test]
fn an_http_route_beside_entity_routes_is_refused_at_load() {
    let (_dir, path) = write_http_route_beside_tool_route_config();
    let yaml = std::fs::read_to_string(&path).expect("read policy");

    let refusal = PolicyFilter::http_route_beside_entity_routes(&yaml, /* mcp_routes= */ true)
        .expect("an authorizing `http:` route beside entity routes never gates a tool call");
    assert!(
        refusal.contains("`global` block") && refusal.contains("never gate one"),
        "the refusal has to name the remedy, or an operator has nowhere to go; got {refusal}",
    );
    assert_eq!(
        PolicyFilter::http_route_beside_entity_routes(&yaml, /* mcp_routes= */ false),
        None,
        "with no entity routes the `http:` route is the only thing evaluating, so it is fine",
    );
}

#[test]
fn an_unreadable_policy_document_is_refused_rather_than_admitted() {
    let refusal = PolicyFilter::http_route_beside_entity_routes("routes: [unclosed", /* mcp_routes= */ true)
        .expect("an unreadable document means the contract is unchecked, so refuse");
    assert!(
        refusal.contains("could not re-read"),
        "the refusal has to say the check could not run, not invent a finding; got {refusal}",
    );
}

#[test]
fn a_policy_with_no_routes_block_is_not_refused() {
    assert_eq!(
        PolicyFilter::http_route_beside_entity_routes("global:\n  authentication: []\n", /* mcp_routes= */ true),
        None,
        "no `routes:` key means no route to object to, which is a real answer, not a failure",
    );
}

#[test]
fn an_http_route_scoping_only_authentication_still_loads() {
    let yaml = r#"routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "require(authenticated)"
  - http:
      path_prefix: /mcp
    authentication:
      replace_inherited: true
      steps:
        - route-jwt
"#;
    assert_eq!(
        PolicyFilter::http_route_beside_entity_routes(yaml, /* mcp_routes= */ true),
        None,
        "an `http:` route that only scopes authentication is a supported shape",
    );
}

#[test]
fn an_http_route_beside_entity_routes_fails_filter_construction() {
    let (_dir, path) = write_http_route_beside_tool_route_config();
    let cfg = PolicyFilterConfig {
        environment: None,
        config_path: path,
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadWrite,
        require_protocol_metadata: true,
        init_timeout_secs: 30,
        max_buffer_bytes: 10_485_760,
        llm: super::config::LlmOptions::default(),
        context_headers: HashMap::default(),
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    };
    let err = PolicyFilter::new(cfg, None).err().expect("construction must fail");
    assert!(
        format!("{err}").contains("declare `authorization:` alongside MCP entity routes"),
        "the refusal has to reach the operator as a startup failure; got {err}",
    );
}

#[tokio::test(flavor = "multi_thread")]
#[expect(
    clippy::too_many_lines,
    reason = "linear scenario; seeded metadata writes span several lines"
)]
async fn a_global_block_does_authorize_classified_mcp_traffic() {
    let (_dir, path) = write_entity_config_with_global_authz(
        r#"routes:
  - tool: echo
    result:
      ssn: "str | mask(2)"
"#,
    );
    let filter = build_read_write_filter(path);

    let mut req = make_request(Method::POST, "/mcp");
    let token = mint_jwt(&standard_claims("alice"));
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", "tools/call")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", "echo")
        .expect("entry must fit in the filter's metadata");
    let request_body =
        bytes::Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#);
    let action = filter
        .on_request_body(&mut ctx, &mut Some(request_body), true)
        .await
        .expect("request phase ran");

    assert!(
        matches!(action, FilterAction::Reject(_)),
        "the `global` block is layered into every entity route, so it is the remedy the \
         `http:`-route warning points at; got {action:?}",
    );
}

/// Preamble variant that puts the rule in the `global` authorization block
/// rather than on an `http:` route.
pub(super) fn write_entity_config_with_global_authz(routes: &str) -> (TempDir, String) {
    let dir = TempDir::new().expect("create tempdir");
    let cfg_path = dir.path().join("cpex.yaml");
    let yaml = format!(
        r#"plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks:
      - identity.resolve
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
  authorization:
    pre_invocation:
      - "require(subject.id == 'bob')"
{routes}"#
    );
    std::fs::write(&cfg_path, yaml).expect("write cpex.yaml");
    (dir, cfg_path.to_str().expect("utf8 path").to_owned())
}

// -----------------------------------------------------------------------------
// Sub-request connector handoff
// -----------------------------------------------------------------------------

#[test]
fn a_registry_hands_its_connector_to_the_policy_filters_it_builds() {
    let (_dir, path) = write_single_plugin_config();
    let pool = crate::test_support::connector(8, None);
    let mut registry = FilterRegistry::with_builtins();
    registry.set_policy_connector(&pool);

    let filter = registry
        .build_policy(&policy_filter_config(&path))
        .expect("filter should construct");

    let held = filter
        .transport()
        .shared()
        .expect("the registry's connector must reach the installed transport");
    assert!(
        std::ptr::eq(held.connector(), pool.connector()),
        "policy calls must go through the runtime's pool, not a copy or a pool of their own"
    );
}

#[test]
fn a_registry_without_a_connector_leaves_policy_calls_a_pool_of_their_own() {
    let (_dir, path) = write_single_plugin_config();

    let filter = FilterRegistry::with_builtins()
        .build_policy(&policy_filter_config(&path))
        .expect("a policy filter must still build without a runtime connector");

    assert!(
        filter.transport().shared().is_none(),
        "with no connector handed over, the transport falls back to a private pool"
    );
}

#[test]
fn two_runtimes_building_at_once_keep_their_own_policy_connectors() {
    let (_dir, path) = write_single_plugin_config();
    let shared = FilterRegistry::with_builtins();
    let pools = [
        crate::test_support::connector(8, None),
        crate::test_support::connector(8, None),
    ];

    let filters = build_in_concurrent_runtimes(&shared, &pools, &policy_filter_config(&path));

    assert_eq!(filters.len(), pools.len(), "every runtime must build its policy filter");
    for (filter, pool) in filters.iter().zip(&pools) {
        let held = filter
            .transport()
            .shared()
            .expect("every runtime handed over a connector");
        assert!(
            std::ptr::eq(held.connector(), pool.connector()),
            "each runtime's policy calls must use its own pool, even though both handed theirs over \
             before either built"
        );
    }
    assert!(
        shared.policy_connector().is_none(),
        "the registry both runtimes copied must not pick up either one's connector"
    );
}

/// A `policy` filter config pointing at the policy document at `path`.
fn policy_filter_config(path: &str) -> serde_yaml::Value {
    serde_yaml::from_str(&format!("config_path: {path}")).expect("valid policy filter config")
}

/// Build one policy filter per connector, each on its own thread the way a
/// runtime does: copy `shared`, hand the copy its connector, wait until every
/// runtime has handed its connector over, then build.
fn build_in_concurrent_runtimes(
    shared: &FilterRegistry,
    pools: &[praxis_core::subrequest::SubRequestConnector],
    config: &serde_yaml::Value,
) -> Vec<PolicyFilter> {
    let barrier = std::sync::Barrier::new(pools.len());
    std::thread::scope(|scope| {
        let runtimes: Vec<_> = pools
            .iter()
            .map(|pool| {
                let handed = &barrier;
                scope.spawn(move || {
                    let mut registry = shared.clone();
                    registry.set_policy_connector(pool);
                    handed.wait();
                    registry
                        .build_policy(config)
                        .expect("each runtime's policy filter should construct")
                })
            })
            .collect();
        runtimes
            .into_iter()
            .map(|runtime| runtime.join().expect("a runtime must not panic"))
            .collect()
    })
}

// =============================================================================
// context_headers / context_meta — config validation
// =============================================================================

fn minimal_cfg() -> PolicyFilterConfig {
    PolicyFilterConfig {
        environment: None,
        body_access: BodyAccessMode::default(),
        config_path: String::new(),
        init_timeout_secs: 30,
        max_buffer_bytes: 10_485_760,
        require_protocol_metadata: true,
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        llm: super::config::LlmOptions::default(),
        context_headers: HashMap::default(),
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    }
}

#[test]
fn context_headers_accepts_reserved_prefix_headers() {
    let mut cfg = minimal_cfg();
    cfg.context_headers
        .insert(ContextField::AgentAgentId, "x-ext-agent-id".into());
    cfg.context_headers
        .insert(ContextField::FrameworkFramework, "x-ext-agent-framework".into());
    cfg.context_headers
        .insert(ContextField::FrameworkNodeId, "x-praxis-framework-node".into());
    cfg.context_headers
        .insert(ContextField::FrameworkGraphId, "x-ext-protocol-graph".into());
    cfg.validate_context_headers().unwrap();
}

#[test]
fn context_headers_rejects_non_reserved_header() {
    let mut cfg = minimal_cfg();
    cfg.context_headers
        .insert(ContextField::AgentAgentId, "x-custom-agent-id".into());
    let err = cfg.validate_context_headers().unwrap_err();
    assert!(
        err.contains("reserved prefix"),
        "error should mention reserved prefix: {err}"
    );
}

/// Builds through `PolicyFilter::new` (not a direct `validate_context_headers`
/// call) to ensure the constructor's validation gate is wired up.
#[test]
fn policy_filter_new_rejects_non_reserved_context_header() {
    let mut context_headers = HashMap::new();
    context_headers.insert(ContextField::AgentAgentId, "x-custom-agent-id".to_owned());
    let cfg = PolicyFilterConfig {
        environment: None,
        config_path: "/nonexistent/policy.yaml".to_owned(),
        allow_private_idp: false,
        trusted_private_endpoints: vec![],
        trusted_proxies: vec![],
        body_access: BodyAccessMode::ReadOnly,
        require_protocol_metadata: true,
        init_timeout_secs: 30,
        max_buffer_bytes: 10_485_760,
        llm: super::config::LlmOptions::default(),
        context_headers,
        dpop_replay_store: super::config::DpopReplayStore::Memory,
        session_id_header: None,
        context_meta: ContextMetaConfig::default(),
        secrets: SecretRefreshConfig::default(),
    };
    let err = match PolicyFilter::new(cfg, None) {
        Ok(_) => panic!("a non-reserved context_header must be rejected at construction"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("reserved prefix"),
        "error should mention reserved prefix: {err}",
    );
}

#[test]
fn context_headers_rejects_session_id_at_deser() {
    let yaml = "
config_path: /tmp/test.yaml
context_headers:
  agent.session_id: x-ext-agent-session
";
    let err = serde_yaml::from_str::<PolicyFilterConfig>(yaml).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("unknown variant") || msg.contains("session_id"),
        "serde should reject agent.session_id: {msg}"
    );
}

#[test]
fn context_headers_rejects_unknown_field_at_deser() {
    let yaml = "
config_path: /tmp/test.yaml
context_headers:
  agent.nonexistent_field: x-ext-agent-foo
";
    let err = serde_yaml::from_str::<PolicyFilterConfig>(yaml).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("unknown variant"),
        "serde should reject unknown fields: {msg}"
    );
}

#[test]
fn context_headers_rejects_meta_field_at_deser() {
    let yaml = "
config_path: /tmp/test.yaml
context_headers:
  meta.scope: x-ext-agent-scope
";
    let err = serde_yaml::from_str::<PolicyFilterConfig>(yaml).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("unknown variant"),
        "meta fields belong in context_meta, not context_headers: {msg}"
    );
}

#[test]
fn context_headers_empty_passes() {
    let cfg = minimal_cfg();
    cfg.validate_context_headers().unwrap();
}

// =============================================================================
// context_headers — apply_context_headers unit tests
// =============================================================================

#[test]
fn apply_context_headers_populates_agent_fields() {
    use ppe::praxis_policy_core::hooks::Extensions;

    let mut headers = HashMap::new();
    headers.insert("x-ext-agent-id".to_owned(), "planner-v2".to_owned());
    headers.insert("x-ext-agent-conversation-id".to_owned(), "conv-42".to_owned());
    headers.insert("x-ext-agent-turn".to_owned(), "7".to_owned());
    headers.insert("x-ext-agent-parent".to_owned(), "orchestrator".to_owned());

    let mut context_headers = HashMap::new();
    context_headers.insert(ContextField::AgentAgentId, "x-ext-agent-id".to_owned());
    context_headers.insert(
        ContextField::AgentConversationId,
        "x-ext-agent-conversation-id".to_owned(),
    );
    context_headers.insert(ContextField::AgentTurn, "x-ext-agent-turn".to_owned());
    context_headers.insert(ContextField::AgentParentAgentId, "x-ext-agent-parent".to_owned());

    let mut ext = Extensions::default();
    PolicyFilter::apply_context_headers(&headers, &context_headers, &mut ext);

    let agent = ext.agent.as_ref().expect("agent slot should be populated");
    assert_eq!(agent.agent_id.as_deref(), Some("planner-v2"));
    assert_eq!(agent.conversation_id.as_deref(), Some("conv-42"));
    assert_eq!(agent.turn, Some(7));
    assert_eq!(agent.parent_agent_id.as_deref(), Some("orchestrator"));
    assert!(agent.session_id.is_none());
}

#[test]
fn apply_context_headers_populates_framework_fields() {
    use ppe::praxis_policy_core::hooks::Extensions;

    let mut headers = HashMap::new();
    headers.insert("x-ext-agent-framework".to_owned(), "langchain".to_owned());
    headers.insert("x-ext-agent-framework-version".to_owned(), "0.1.42".to_owned());
    headers.insert("x-ext-agent-framework-node".to_owned(), "retriever".to_owned());
    headers.insert("x-ext-agent-framework-graph".to_owned(), "rag-pipeline".to_owned());

    let mut context_headers = HashMap::new();
    context_headers.insert(ContextField::FrameworkFramework, "x-ext-agent-framework".to_owned());
    context_headers.insert(
        ContextField::FrameworkFrameworkVersion,
        "x-ext-agent-framework-version".to_owned(),
    );
    context_headers.insert(ContextField::FrameworkNodeId, "x-ext-agent-framework-node".to_owned());
    context_headers.insert(ContextField::FrameworkGraphId, "x-ext-agent-framework-graph".to_owned());

    let mut ext = Extensions::default();
    PolicyFilter::apply_context_headers(&headers, &context_headers, &mut ext);

    let fw = ext.framework.as_ref().expect("framework slot should be populated");
    assert_eq!(fw.framework.as_deref(), Some("langchain"));
    assert_eq!(fw.framework_version.as_deref(), Some("0.1.42"));
    assert_eq!(fw.node_id.as_deref(), Some("retriever"));
    assert_eq!(fw.graph_id.as_deref(), Some("rag-pipeline"));
}

#[test]
fn apply_context_headers_skips_empty_and_absent_headers() {
    use ppe::praxis_policy_core::hooks::Extensions;

    let mut headers = HashMap::new();
    headers.insert("x-ext-agent-id".to_owned(), String::new());

    let mut context_headers = HashMap::new();
    context_headers.insert(ContextField::AgentAgentId, "x-ext-agent-id".to_owned());
    context_headers.insert(
        ContextField::AgentConversationId,
        "x-ext-agent-conversation-id".to_owned(),
    );

    let mut ext = Extensions::default();
    PolicyFilter::apply_context_headers(&headers, &context_headers, &mut ext);

    assert!(ext.agent.is_none(), "empty/absent headers should not create a slot");
}

#[test]
fn apply_context_headers_invalid_turn_is_skipped() {
    use ppe::praxis_policy_core::hooks::Extensions;

    let mut headers = HashMap::new();
    headers.insert("x-ext-agent-turn".to_owned(), "not-a-number".to_owned());
    headers.insert("x-ext-agent-id".to_owned(), "planner".to_owned());

    let mut context_headers = HashMap::new();
    context_headers.insert(ContextField::AgentTurn, "x-ext-agent-turn".to_owned());
    context_headers.insert(ContextField::AgentAgentId, "x-ext-agent-id".to_owned());

    let mut ext = Extensions::default();
    PolicyFilter::apply_context_headers(&headers, &context_headers, &mut ext);

    let agent = ext.agent.as_ref().expect("agent slot should exist from agent_id");
    assert_eq!(agent.agent_id.as_deref(), Some("planner"));
    assert!(agent.turn.is_none(), "unparseable turn should be skipped");
}

#[test]
fn apply_context_headers_preserves_existing_session_id() {
    use std::sync::Arc;

    use ppe::praxis_policy_core::{extensions::AgentExtension, hooks::Extensions};

    let mut headers = HashMap::new();
    headers.insert("x-ext-agent-id".to_owned(), "planner".to_owned());

    let mut context_headers = HashMap::new();
    context_headers.insert(ContextField::AgentAgentId, "x-ext-agent-id".to_owned());

    let mut ext = Extensions {
        agent: Some(Arc::new(AgentExtension {
            session_id: Some("existing-session".into()),
            ..Default::default()
        })),
        ..Default::default()
    };

    PolicyFilter::apply_context_headers(&headers, &context_headers, &mut ext);

    let agent = ext.agent.as_ref().unwrap();
    assert_eq!(agent.session_id.as_deref(), Some("existing-session"));
    assert_eq!(agent.agent_id.as_deref(), Some("planner"));
}

// =============================================================================
// context_meta / context_headers deserialization
// =============================================================================

#[test]
fn context_meta_deserializes_from_yaml() {
    let yaml = "
config_path: /tmp/test.yaml
context_meta:
  scope: production
  tags:
    - regulated
    - tier-1
  properties:
    team: compliance
    region: eu-west-1
";
    let cfg: PolicyFilterConfig = serde_yaml::from_str(yaml).expect("should parse");
    assert_eq!(cfg.context_meta.scope.as_deref(), Some("production"));
    assert!(cfg.context_meta.tags.iter().any(|t| t == "regulated"));
    assert!(cfg.context_meta.tags.iter().any(|t| t == "tier-1"));
    assert_eq!(
        cfg.context_meta.properties.get("team").map(String::as_str),
        Some("compliance")
    );
}

#[test]
fn context_meta_defaults_to_empty() {
    let yaml = "config_path: /tmp/test.yaml\n";
    let cfg: PolicyFilterConfig = serde_yaml::from_str(yaml).expect("should parse");
    assert!(cfg.context_meta.tags.is_empty());
    assert!(cfg.context_meta.scope.is_none());
    assert!(cfg.context_meta.properties.is_empty());
}

#[test]
fn context_headers_deserializes_from_yaml() {
    let yaml = "
config_path: /tmp/test.yaml
context_headers:
  agent.agent_id: x-ext-agent-id
  agent.conversation_id: x-ext-agent-conversation-id
  framework.framework: x-ext-agent-framework
";
    let cfg: PolicyFilterConfig = serde_yaml::from_str(yaml).expect("should parse");
    assert_eq!(cfg.context_headers.len(), 3);
    assert_eq!(
        cfg.context_headers.get(&ContextField::AgentAgentId).map(String::as_str),
        Some("x-ext-agent-id")
    );
    cfg.validate_context_headers().unwrap();
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A host plugin whose policy hook fails with a crypto backend error.
struct CryptoFailingPlugin {
    /// Configuration of the failing test plugin.
    cfg: PluginConfig,
}

impl Plugin for CryptoFailingPlugin {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

/// Type-erased handler that reports a crypto failure instead of a decision.
struct CryptoFailingHandler;

#[async_trait::async_trait]
impl AnyHookHandler for CryptoFailingHandler {
    async fn invoke(
        &self,
        _payload: &dyn ppe::prelude::PluginPayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> Result<Box<dyn std::any::Any + Send + Sync>, Box<PluginError>> {
        Err(PluginError::Crypto {
            source: ppe::CryptoError::DigestLength,
        }
        .boxed())
    }

    fn hook_type_name(&self) -> &'static str {
        <CmfHook as ppe::prelude::HookTypeDef>::NAME
    }
}

/// Factory for [`CryptoFailingPlugin`].
///
/// [`CryptoFailingPlugin`]: CryptoFailingPlugin
struct CryptoFailingFactory;

impl PluginFactory for CryptoFailingFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(CryptoFailingPlugin { cfg: config.clone() });
        let adapter: Arc<dyn AnyHookHandler> = Arc::new(CryptoFailingHandler);
        Ok(PluginInstance {
            plugin,
            handlers: vec![("cmf.tool_pre_invoke", adapter)],
        })
    }
}
