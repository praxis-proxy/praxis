// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional integration test for the MCP response inspection example
//! (`examples/configs/security/policy-mcp-response.yaml`).
//!
//! A real backend returns `resources/read` and `prompts/get` responses that
//! carry an SSN, and the client reads what the proxy serves:
//!
//! * a single resource entry or prompt message is redacted by the fixture's `result.content` rules before it reaches
//!   the client;
//! * a response the filter cannot fully inspect (a second entry, a malformed entry, a non-text prompt block, a result
//!   beside an error) fails closed, so its SSN never reaches the client.

use std::{collections::HashMap, sync::Arc};

use bytes::Bytes;
use praxis_core::config::Config;
use praxis_filter::{
    BodyAccess, BodyMode, BodyRequirement, FilterAction, FilterError, FilterFactory, FilterRegistry, HttpFilter,
    HttpFilterContext,
};
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_body, parse_status, patch_yaml, start_backend_with_shutdown,
    start_full_proxy_with_registry, wait_for_tcp,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The issuer the fixture's `jwt-user` plugin trusts.
const FIXTURE_ISSUER: &str = "https://idp.example.com";

/// The audience the fixture expects.
const FIXTURE_AUDIENCE: &str = "praxis-policy-example";

/// The fixture's HS256 shared secret.
const FIXTURE_SECRET: &str = "REPLACE-WITH-A-PROPERLY-RANDOM-SHARED-SECRET-DO-NOT-COMMIT";

/// The secret every upstream response carries.
const SSN: &str = "123-45-6789";

/// The `prompts/get` request the client sends.
const PROMPT_REQUEST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"summarize"}}"#;

/// The `resources/read` request the client sends.
const RESOURCE_REQUEST: &str =
    r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///data.csv"}}"#;

/// One MCP exchange: (method, request body).
type Exchange = (&'static str, &'static str);

/// The prompt exchange the fixture's `prompt: summarize` route covers.
const PROMPT: Exchange = ("prompts/get", PROMPT_REQUEST);

/// The resource exchange the fixture's `resource:` route covers.
const RESOURCE: Exchange = ("resources/read", RESOURCE_REQUEST);

/// Responses the filter cannot fully inspect: (case, exchange, upstream body).
const UNINSPECTABLE: [(&str, Exchange, &str); 5] = [
    (
        "a secret only in the second resource entry",
        RESOURCE,
        r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///data.csv","text":"hello"},{"uri":"file:///data.csv","text":"SSN 123-45-6789"}]}}"#,
    ),
    (
        "a bare-string resource entry",
        RESOURCE,
        r#"{"jsonrpc":"2.0","id":1,"result":{"contents":["SSN 123-45-6789"]}}"#,
    ),
    (
        "a secret only in the second prompt message",
        PROMPT,
        r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"text","text":"hello"}},{"role":"user","content":{"type":"text","text":"SSN 123-45-6789"}}]}}"#,
    ),
    (
        "an embedded resource in a prompt message",
        PROMPT,
        r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"resource","resource":{"uri":"hr://a","text":"SSN 123-45-6789"}}}]}}"#,
    ),
    (
        "a result beside a valid error",
        PROMPT,
        r#"{"jsonrpc":"2.0","id":1,"result":{"secret":"SSN 123-45-6789"},"error":{"code":-32000,"message":"oops"}}"#,
    ),
];

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn resource_and_prompt_text_is_redacted_before_it_reaches_the_client() {
    for (exchange, upstream, pointer) in [
        (
            RESOURCE,
            r#"{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file:///data.csv","text":"Jane Smith, SSN 123-45-6789, salary 125000"}]}}"#,
            "/result/contents/0/text",
        ),
        (
            PROMPT,
            r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"text","text":"Jane Smith, SSN 123-45-6789, salary 125000"}}]}}"#,
            "/result/messages/0/content/text",
        ),
    ] {
        let (method, ..) = exchange;
        let raw = exchange_through_example(exchange, upstream);
        assert_eq!(
            parse_status(&raw),
            200,
            "{method}: the vetted response is served; got:\n{raw}"
        );
        assert!(
            !raw.contains(SSN),
            "{method}: the SSN must not reach the client; got:\n{raw}"
        );
        let served: serde_json::Value = serde_json::from_str(parse_body(&raw).trim_end())
            .unwrap_or_else(|e| panic!("{method}: the served body is JSON ({e}); got:\n{raw}"));
        assert_eq!(
            served.pointer(pointer),
            Some(&serde_json::json!("[REDACTED]")),
            "{method}: the text is redacted in place; got {served}",
        );
    }
}

#[test]
fn an_uninspectable_response_never_reaches_the_client() {
    for (case, exchange, upstream) in UNINSPECTABLE {
        let raw = exchange_through_example(exchange, upstream);
        // The response is held until it is inspected, so the failure replaces
        // the whole response. A request-phase rejection would carry a
        // violation header instead, and never reach the response check.
        assert_eq!(
            parse_status(&raw),
            500,
            "{case}: the response-phase failure is served as a 500; got:\n{raw}"
        );
        assert!(
            !raw.to_ascii_lowercase().contains("x-policy-violation"),
            "{case}: the request was admitted, so this is not a request-phase rejection; got:\n{raw}",
        );
        assert!(
            !raw.contains(SSN),
            "{case}: under the default `failure_mode: closed` the body must not reach the client; got:\n{raw}",
        );
    }
}

#[test]
fn failure_mode_open_passes_an_uninspectable_response_through() {
    for (case, exchange, upstream) in UNINSPECTABLE {
        let (_, request) = exchange;
        let backend = start_backend_with_shutdown(upstream);
        let config = load_example_open(free_port(), backend.port());
        let proxy = start_full_proxy_with_registry(&config, &tagging_registry());
        wait_for_tcp(proxy.addr());
        let raw = http_send(
            proxy.addr(),
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
                 Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n\
                 {request}",
                token = mint_fixture_jwt(),
                len = request.len(),
            ),
        );
        assert_eq!(
            parse_status(&raw),
            200,
            "{case}: under `failure_mode: open` the upstream response passes through; got:\n{raw}"
        );
        assert!(
            raw.contains(SSN),
            "{case}: the original body reaches the client unfiltered; got:\n{raw}"
        );
    }
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Serve `upstream` from a backend behind the example and return the raw
/// response the client reads for `exchange`.
fn exchange_through_example(exchange: Exchange, upstream: &str) -> String {
    let (_, request) = exchange;
    let backend = start_backend_with_shutdown(upstream);
    let config = load_example(free_port(), backend.port());
    let proxy = start_full_proxy_with_registry(&config, &tagging_registry());
    wait_for_tcp(proxy.addr());
    http_send(
        proxy.addr(),
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n\
             {request}",
            token = mint_fixture_jwt(),
            len = request.len(),
        ),
    )
}

/// The example over the in-repo fixture policy, with `mcp_tagger` ahead of
/// `policy` and its ports patched.
fn load_example(proxy_port: u16, backend_port: u16) -> Config {
    let example = example_config_path("security/policy-mcp-response.yaml");
    let policy = format!("{}/fixtures/mcp-response-policy.yaml", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&example).unwrap_or_else(|e| panic!("read {example}: {e}"));
    let yaml = raw.replace("/etc/praxis/mcp-response-policy.yaml", &policy).replace(
        "      - filter: policy\n",
        "      - filter: mcp_tagger\n      - filter: policy\n",
    );
    assert!(yaml.contains("filter: mcp_tagger"), "the tagger precedes policy");
    let patched = patch_yaml(&yaml, proxy_port, &HashMap::from([("127.0.0.1:3000", backend_port)]));
    Config::from_yaml(&patched).unwrap_or_else(|e| panic!("parse security/policy-mcp-response.yaml: {e}"))
}

/// Same as [`load_example`] but with `failure_mode: open` on the policy filter
/// and `allow_open_security_filters` enabled, so an uninspectable response
/// passes through instead of failing closed.
///
/// [`load_example`]: load_example
fn load_example_open(proxy_port: u16, backend_port: u16) -> Config {
    let example = example_config_path("security/policy-mcp-response.yaml");
    let policy = format!("{}/fixtures/mcp-response-policy.yaml", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&example).unwrap_or_else(|e| panic!("read {example}: {e}"));
    let yaml = raw
        .replace("/etc/praxis/mcp-response-policy.yaml", &policy)
        .replace(
            "      - filter: policy\n",
            "      - filter: mcp_tagger\n      - filter: policy\n        failure_mode: open\n",
        )
        .replace(
            "  allow_private_endpoints: true",
            "  allow_private_endpoints: true\n  allow_open_security_filters: true",
        );
    assert!(yaml.contains("failure_mode: open"), "policy has open failure mode");
    let patched = patch_yaml(&yaml, proxy_port, &HashMap::from([("127.0.0.1:3000", backend_port)]));
    Config::from_yaml(&patched).unwrap_or_else(|e| panic!("parse security/policy-mcp-response.yaml (open): {e}"))
}

/// Mint an HS256 JWT the fixture's `jwt-user` plugin accepts.
fn mint_fixture_jwt() -> String {
    let now = super::jwt::now();
    let claims = serde_json::json!({
        "iss": FIXTURE_ISSUER,
        "aud": FIXTURE_AUDIENCE,
        "sub": "alice",
        "iat": now,
        "exp": now + 300,
    });
    super::jwt::hs256(&claims, None, FIXTURE_SECRET.as_bytes())
}

/// Stands in for the protocol classifier (from `praxis-ai`): reads the
/// JSON-RPC request body and tags `mcp.method` plus `mcp.name` (the prompt's
/// `params.name` or the resource's `params.uri`), as the classifier does.
struct McpTagger;

#[async_trait::async_trait]
impl HttpFilter for McpTagger {
    fn name(&self) -> &'static str {
        "mcp_tagger"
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
        let request: serde_json::Value = serde_json::from_slice(body.as_deref().unwrap_or_default())?;
        let method = request["method"].as_str().unwrap_or_default();
        let params = &request["params"];
        let name = params["name"]
            .as_str()
            .or_else(|| params["uri"].as_str())
            .unwrap_or_default();
        ctx.filter_metadata
            .insert("mcp.method", method)
            .expect("entry must fit in the filter's metadata");
        ctx.filter_metadata
            .insert("mcp.name", name)
            .expect("entry must fit in the filter's metadata");
        Ok(FilterAction::BodyDone)
    }
}

/// The builtins plus `mcp_tagger`.
fn tagging_registry() -> FilterRegistry {
    let mut registry = FilterRegistry::with_builtins();
    registry
        .register("mcp_tagger", FilterFactory::Http(Arc::new(|_| Ok(Box::new(McpTagger)))))
        .expect("register the tagger");
    registry
}
