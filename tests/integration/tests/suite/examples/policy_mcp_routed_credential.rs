// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional tests for the MCP routed credential example.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use praxis_core::config::Config;
use praxis_filter::{
    BodyAccess, BodyMode, BodyRequirement, CredentialReference, CredentialRequirement, CredentialStrategy,
    FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter, HttpFilterContext, RouteDecision,
    RouteDecisionPublisher,
};
use praxis_test_utils::{
    BackendGuard, RequestLog, example_config_path, free_port, http_send, parse_body, parse_status, patch_yaml,
    start_full_proxy_with_registry, start_recording_backend,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The policy the example points at.
const FIXTURE: &str = include_str!("../../../fixtures/mcp-routed-credential-policy.yaml");

/// Shared secret of the fixture's identity provider.
const FIXTURE_SECRET: &str = "REPLACE-WITH-A-PROPERLY-RANDOM-SHARED-SECRET-DO-NOT-COMMIT";

/// The key the server's Secret holds.
const SERVER_KEY: &str = "sk-tools";

/// An MCP policy that binds no credential: the fixture without its table.
const PLAIN_POLICY: &str = "
plugins:
  - name: jwt-user
    kind: identity/jwt
    hooks: [identity.resolve]
    mode: sequential
    on_error: fail
    config:
      header: Authorization
      trusted_issuers:
        - issuer: \"https://idp.example.com\"
          audiences: [\"praxis-policy-example\"]
          algorithms: [\"HS256\"]
          decoding_key: { kind: secret, secret: \"REPLACE-WITH-A-PROPERLY-RANDOM-SHARED-SECRET-DO-NOT-COMMIT\" }
          leeway_seconds: 60
      claim_mapper: standard
global:
  authentication: [jwt-user]
  authorization:
    pre_invocation:
      - \"require(authenticated)\"
routes:
  - tool: search
    authorization:
      pre_invocation:
        - \"require(role.analyst)\"
";

/// A client's answer to a server request.
const CLIENT_RESULT: &str = r#"{"jsonrpc":"2.0","id":"s-1","result":{"action":"accept"}}"#;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_session_and_an_allowed_tool_call_get_the_servers_key() {
    let gateway = Gateway::start();
    let token = mint_token(&["analyst"]);

    for body in [
        envelope(Some(1), "initialize", &serde_json::json!({})),
        envelope(None, "notifications/initialized", &serde_json::json!({})),
        envelope(Some(2), "tools/list", &serde_json::json!({})),
        envelope(
            Some(3),
            "tools/call",
            &serde_json::json!({ "name": "search", "arguments": {} }),
        ),
    ] {
        let raw = gateway.send(Some(&token), &body);

        assert_eq!(parse_status(&raw), 200, "{body} must be forwarded: {raw}");
        assert_eq!(parse_body(&raw), "ok", "{body}");
    }
    let bearer = vec![("authorization".to_owned(), format!("Bearer {SERVER_KEY}"))];
    assert_eq!(
        gateway.credentials(),
        vec![bearer; 4],
        "only the server's key, never the caller's"
    );
}

#[test]
fn a_tool_call_the_route_denies_never_reaches_the_server() {
    let gateway = Gateway::start();

    for (roles, tool) in [(&[][..], "search"), (&["analyst"][..], "delete_everything")] {
        let body = envelope(
            Some(7),
            "tools/call",
            &serde_json::json!({ "name": tool, "arguments": {} }),
        );

        let raw = gateway.send(Some(&mint_token(roles)), &body);

        assert!(
            parse_body(&raw).contains("\"error\""),
            "{tool} as {roles:?} must be refused: {raw}"
        );
    }
    assert_eq!(gateway.credentials(), Vec::<Vec<_>>::new());
}

#[test]
fn the_server_stream_and_the_session_end_get_the_servers_key() {
    let token = mint_token(&[]);

    for required in [false, true] {
        let gateway = Gateway::start_with_head_authentication(required);

        for method in ["GET", "DELETE"] {
            let raw = gateway.bodyless(method, Some(&token));

            assert_eq!(
                parse_status(&raw),
                200,
                "{method} must be forwarded (required head authentication: {required}): {raw}"
            );
        }
        let raw = gateway.send(Some(&token), CLIENT_RESULT);
        assert_eq!(parse_status(&raw), 200, "a client result must be forwarded: {raw}");
        let bearer = vec![("authorization".to_owned(), format!("Bearer {SERVER_KEY}"))];
        assert_eq!(gateway.credentials(), vec![bearer; 3]);
    }
}

#[test]
fn a_policy_without_credentials_admits_messages_that_name_no_method() {
    let gateway = Gateway::plain();
    let token = mint_token(&[]);

    let stream = gateway.bodyless("GET", Some(&token));
    let end = gateway.bodyless("DELETE", Some(&token));
    let answer = gateway.send(Some(&token), CLIENT_RESULT);
    let anonymous = gateway.bodyless("GET", None);

    for (what, raw) in [("GET", &stream), ("DELETE", &end), ("result", &answer)] {
        assert_eq!(parse_status(raw), 200, "{what} must be forwarded: {raw}");
    }
    assert_eq!(parse_status(&anonymous), 401, "{anonymous}");
    let caller = vec![("authorization".to_owned(), format!("Bearer {token}"))];
    assert_eq!(
        gateway.credentials(),
        vec![caller; 3],
        "nothing binds, so the caller's token stays"
    );
}

#[test]
fn an_unauthenticated_session_never_reaches_the_server() {
    let gateway = Gateway::start();

    let initialize = gateway.send(None, &envelope(Some(1), "initialize", &serde_json::json!({})));
    let stream = gateway.bodyless("GET", None);

    assert_eq!(parse_status(&initialize), 401, "{initialize}");
    assert_eq!(parse_status(&stream), 401, "{stream}");
    assert_eq!(gateway.credentials(), Vec::<Vec<_>>::new());
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The example running in front of one recording MCP server.
struct Gateway {
    /// The server and what it received.
    backend: (BackendGuard, RequestLog),

    /// The running proxy.
    proxy: praxis_test_utils::ProxyGuard,

    /// Keeps the mounted key on disk.
    _secrets: tempfile::TempDir,
}

impl Gateway {
    /// Start the example as written.
    fn start() -> Self {
        Self::start_with_head_authentication(false)
    }

    /// Start the example, optionally requiring authentication before the request body.
    fn start_with_head_authentication(required: bool) -> Self {
        let secrets = tempfile::tempdir().expect("temporary directory");
        std::fs::create_dir(secrets.path().join("tools-server")).expect("create the Secret's directory");
        std::fs::write(secrets.path().join("tools-server").join("token"), SERVER_KEY).expect("write the key");
        let policy_path = secrets.path().join("policy.yaml");
        let mount = secrets.path().display().to_string();
        std::fs::write(&policy_path, FIXTURE.replace("/run/secrets/grid", &mount)).expect("write the policy");

        let backend = start_recording_backend(|_request| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
        });
        let path = example_config_path("security/policy-mcp-routed-credential.yaml");
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
        let with_policy = raw.replace(
            "/etc/praxis/mcp-routed-credential-policy.yaml",
            &policy_path.display().to_string(),
        );
        let with_policy = if required {
            let (before, after) = with_policy
                .split_once("      - filter: policy\n")
                .expect("the example must have a policy filter");
            format!("{before}      - filter: policy\n        authenticate_at_head: required\n{after}")
        } else {
            with_policy
        };
        let yaml = patch_yaml(
            &with_policy,
            free_port(),
            &[("127.0.0.1:3000", backend.0.port())].into(),
        );
        let config = Config::from_yaml(&yaml).expect("the example must parse");
        let proxy = start_full_proxy_with_registry(&config, &registry());
        Self {
            backend,
            proxy,
            _secrets: secrets,
        }
    }

    /// Start a chain whose policy binds no credential and buffers no body.
    fn plain() -> Self {
        let secrets = tempfile::tempdir().expect("temporary directory");
        let policy_path = secrets.path().join("policy.yaml");
        std::fs::write(&policy_path, PLAIN_POLICY).expect("write the policy");
        let backend = start_recording_backend(|_request| {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
        });
        let yaml = format!(
            r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: mcp
      - filter: policy
        config_path: {policy}
      - filter: router
        routes: [{{ path_prefix: "/", cluster: tools }}]
      - filter: load_balancer
        clusters: [{{ name: tools, endpoints: ["127.0.0.1:{server}"] }}]
insecure_options:
  allow_private_endpoints: true
"#,
            proxy = free_port(),
            policy = policy_path.display(),
            server = backend.0.port(),
        );
        let config = Config::from_yaml(&yaml).expect("the chain must parse");
        let proxy = start_full_proxy_with_registry(&config, &registry());
        Self {
            backend,
            proxy,
            _secrets: secrets,
        }
    }

    /// Post one JSON-RPC message to `/mcp`, with `token` as the caller's bearer.
    fn send(&self, token: Option<&str>, body: &str) -> String {
        let authorization = token.map_or_else(String::new, |token| format!("Authorization: Bearer {token}\r\n"));
        http_send(
            self.proxy.addr(),
            &format!(
                "POST /mcp HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 {authorization}\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\
                 \r\n\
                 {body}",
                body.len(),
            ),
        )
    }

    /// Send a bodyless `method` to `/mcp` in an existing session.
    fn bodyless(&self, method: &str, token: Option<&str>) -> String {
        let authorization = token.map_or_else(String::new, |token| format!("Authorization: Bearer {token}\r\n"));
        http_send(
            self.proxy.addr(),
            &format!(
                "{method} /mcp HTTP/1.1\r\n\
                 Host: localhost\r\n\
                 {authorization}\
                 Mcp-Session-Id: session-1\r\n\
                 Connection: close\r\n\
                 \r\n"
            ),
        )
    }

    /// The credential headers of every request the server received.
    fn credentials(&self) -> Vec<Vec<(String, String)>> {
        let requests = self.backend.1.lock().expect("request log");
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
}

/// A JSON-RPC message; a notification when `id` is `None`.
fn envelope(id: Option<u64>, method: &str, params: &serde_json::Value) -> String {
    let mut message = serde_json::Map::new();
    message.insert("jsonrpc".to_owned(), "2.0".into());
    message.insert("method".to_owned(), method.into());
    message.insert("params".to_owned(), params.clone());
    if let Some(id) = id {
        message.insert("id".to_owned(), id.into());
    }
    serde_json::Value::Object(message).to_string()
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

/// The built-ins plus stand-ins for `mcp` and `mcp_server_router`.
fn registry() -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register("mcp", FilterFactory::Http(Arc::new(|_| Ok(Box::new(McpTagger)))))
        .expect("a unique name");
    let router = FilterFactory::Http(Arc::new(|config| {
        let cluster = config
            .get("cluster")
            .and_then(serde_yaml::Value::as_str)
            .ok_or("a cluster")?
            .to_owned();
        let credential = config.get("credential").ok_or("a credential")?;
        let field = |name: &str| {
            credential
                .get(name)
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("credential.{name}"))
        };
        let reference = CredentialReference::kubernetes_secret(&field("name")?, &field("namespace")?, &field("key")?)?;
        Ok(Box::new(ServerRouter {
            cluster,
            reference,
            publisher: RouteDecisionPublisher::new(),
        }))
    }));
    registry.register("mcp_server_router", router).expect("a unique name");
    registry
}

/// Stands in for the AI extension's classifier: tags `mcp.method`, and
/// `mcp.name` for a method that names a tool.
struct McpTagger;

#[async_trait::async_trait]
impl HttpFilter for McpTagger {
    fn name(&self) -> &'static str {
        "mcp"
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer {
            max_bytes: Some(65_536), // 64 KiB
        }
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }
        let Some(body) = body.as_deref().filter(|body| !body.is_empty()) else {
            return Ok(FilterAction::BodyDone);
        };
        let message: serde_json::Value = serde_json::from_slice(body)?;
        if let Some(method) = message.get("method").and_then(serde_json::Value::as_str) {
            ctx.filter_metadata.insert("mcp.method", method)?;
        }
        if let Some(name) = message.pointer("/params/name").and_then(serde_json::Value::as_str) {
            ctx.filter_metadata.insert("mcp.name", name)?;
        }
        Ok(FilterAction::BodyDone)
    }
}

/// Sends every request to one MCP server that needs a bearer key.
struct ServerRouter {
    /// The server's cluster.
    cluster: String,

    /// The Secret its key comes from.
    reference: CredentialReference,

    /// Publishes the choice.
    publisher: RouteDecisionPublisher,
}

#[async_trait::async_trait]
impl HttpFilter for ServerRouter {
    fn name(&self) -> &'static str {
        "mcp_server_router"
    }

    fn route_decision_publisher(&self) -> Option<&RouteDecisionPublisher> {
        Some(&self.publisher)
    }

    fn selected_clusters(&self) -> Vec<String> {
        vec![self.cluster.clone()]
    }

    fn selects_cluster(&self) -> bool {
        true
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let credential = CredentialRequirement::required(self.reference.clone(), CredentialStrategy::Bearer);
        let decision = RouteDecision::new("mcp_server_router", &self.cluster, "server", credential)?;
        self.publisher.publish(ctx, decision)?;
        Ok(FilterAction::Continue)
    }
}
