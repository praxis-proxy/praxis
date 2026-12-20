// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A tool, prompt or model no route names still runs `global` and
//! `global.defaults.<entity>`, on its request and on its response.

use http::{HeaderValue, Method};

use super::{
    config::{BodyAccessMode, LlmOptions, PolicyFilterConfig},
    filter::PolicyFilter,
    rate_limit_tests::{context, filter_config, recorded_policy, request},
    tests::{
        OVER_BUDGET_RESPONSE, ROOMY_MCP_RESPONSE, build_read_write_filter, json_response, mint_jwt, post_only_exchange,
        standard_claims, write_entity_config_with_global_authz, write_entity_config_with_routes,
    },
};
use crate::{
    FilterAction,
    filter::HttpFilter as _,
    test_utils::{make_filter_context, make_request},
};

// -----------------------------------------------------------------------------
// Request phase
// -----------------------------------------------------------------------------

/// Drive the head, header and body phases; return the first non-`Continue`
/// action, or the body action.
async fn drive(filter: &PolicyFilter, ctx: &mut crate::HttpFilterContext<'_>, body: &'static [u8]) -> FilterAction {
    let head = filter.on_request_head(ctx).await.expect("head ran");
    if !matches!(head, FilterAction::Continue) {
        return head;
    }
    let header = filter.on_request(ctx).await.expect("header phase ran");
    if !matches!(header, FilterAction::Continue) {
        return header;
    }
    filter
        .on_request_body(ctx, &mut Some(bytes::Bytes::from_static(body)), true)
        .await
        .expect("body phase ran")
}

/// Alice calls `method` on `name`; `global` admits only bob.
async fn alice_calls(filter: &PolicyFilter, method: &str, name: &str, body: &'static [u8]) -> FilterAction {
    let mut req = make_request(Method::POST, "/mcp");
    let token = mint_jwt(&standard_claims("alice"));
    req.headers.insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    let mut ctx = make_filter_context(&req);
    ctx.filter_metadata
        .insert("mcp.method", method)
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert("mcp.name", name)
        .expect("entry must fit in the filter's metadata");
    drive(filter, &mut ctx, body).await
}

const OTHER_TOOL: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"other"}}"#;
const OTHER_PROMPT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"other"}}"#;

#[tokio::test(flavor = "multi_thread")]
async fn a_global_only_policy_denies_any_tool() {
    let (_dir, path) = write_entity_config_with_global_authz("");
    let filter = build_read_write_filter(path);
    let action = alice_calls(&filter, "tools/call", "other", OTHER_TOOL).await;
    assert!(matches!(action, FilterAction::Reject(_)), "got {action:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn routing_one_tool_keeps_global_on_the_others() {
    let (_dir, path) = write_entity_config_with_global_authz("routes:\n  - tool: echo\n");
    let filter = build_read_write_filter(path);
    for (method, body) in [("tools/call", OTHER_TOOL), ("prompts/get", OTHER_PROMPT)] {
        let action = alice_calls(&filter, method, "other", body).await;
        assert!(
            matches!(action, FilterAction::Reject(_)),
            "an unrouted {method} must still run `global`; got {action:?}",
        );
    }
}

// -----------------------------------------------------------------------------
// Response phase
// -----------------------------------------------------------------------------

/// A response rule for every tool, beside a single `prompt:` route.
const TOOL_DEFAULT_POST_BESIDE_PROMPT: &str = r#"  defaults:
    tool:
      authorization:
        post_invocation:
          - "authenticated: deny('results are withheld', 'result_withheld')"
routes:
  - prompt: greet
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#;

/// An admitting response rule for every tool and resource, beside a single
/// `prompt:` route.
const TOOL_RESOURCE_DEFAULTS_BESIDE_PROMPT: &str = r#"  defaults:
    tool:
      authorization:
        post_invocation:
          - "require(authenticated)"
    resource:
      authorization:
        post_invocation:
          - "require(authenticated)"
routes:
  - prompt: greet
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#;

/// An admitting response rule for every prompt, beside a single `tool:` route.
const PROMPT_DEFAULT_BESIDE_TOOL: &str = r#"  defaults:
    prompt:
      authorization:
        post_invocation:
          - "require(authenticated)"
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - "require(authenticated)"
"#;

const ROUTED_PROMPT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"greet"}}"#;
const OTHER_RESOURCE: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///other.csv"}}"#;

/// A prompt result long enough to hold a replacement deny envelope.
const ROOMY_PROMPT_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"messages":[{"role":"user","content":{"type":"text","text":"hello, and long enough that a replacement error envelope fits inside the committed content length"}}]}}"#;

/// A JSON-RPC response with neither a result nor a valid error.
const NO_RESULT_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"message":"confidential-marker"}"#;

/// A truncated JSON-RPC response.
const MALFORMED_RESPONSE: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"text":"confidential-marker"#;

#[tokio::test(flavor = "multi_thread")]
async fn an_unrouted_tool_response_runs_the_tool_default() {
    let (_dir, path) = write_entity_config_with_routes(TOOL_DEFAULT_POST_BESIDE_PROMPT);
    let served = post_only_exchange(path, "tools/call", "other", OTHER_TOOL, ROOMY_MCP_RESPONSE)
        .await
        .expect("response phase ran");
    let parsed: serde_json::Value = serde_json::from_slice(&served).expect("served body is JSON");
    assert_eq!(
        parsed
            .pointer("/error/data/violation")
            .and_then(serde_json::Value::as_str),
        Some("result_withheld"),
        "an unrouted tool's response must run `global.defaults.tool`; got {served:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_default_leaves_a_routed_prompt_response_alone() {
    let (_dir, path) = write_entity_config_with_routes(TOOL_DEFAULT_POST_BESIDE_PROMPT);
    let served = post_only_exchange(path, "prompts/get", "greet", ROUTED_PROMPT, ROOMY_PROMPT_RESPONSE)
        .await
        .expect("response phase ran");
    assert_eq!(served, ROOMY_PROMPT_RESPONSE.as_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_uninspectable_unrouted_response_fails_closed() {
    let cases = [
        (TOOL_RESOURCE_DEFAULTS_BESIDE_PROMPT, "tools/call", "other", OTHER_TOOL),
        (
            TOOL_RESOURCE_DEFAULTS_BESIDE_PROMPT,
            "resources/read",
            "file:///other.csv",
            OTHER_RESOURCE,
        ),
        (PROMPT_DEFAULT_BESIDE_TOOL, "prompts/get", "other", OTHER_PROMPT),
    ];
    for (policy, method, name, request) in cases {
        for (shape, response) in [
            ("no result", NO_RESULT_RESPONSE),
            ("malformed JSON", MALFORMED_RESPONSE),
        ] {
            let (_dir, path) = write_entity_config_with_routes(policy);
            let outcome = post_only_exchange(path, method, name, request, response).await;
            assert!(
                outcome.is_err(),
                "an unrouted {method} response with {shape} must fail closed under its entity default; got \
                 {outcome:?}",
            );
        }
    }
}

#[test]
fn catchall_response_rules_alone_keep_the_http_shape() {
    let (_dir, path) = write_entity_config_with_routes(
        "  authorization:\n    post_invocation:\n      - \"deny('withheld', 'withheld')\"\n  defaults:\n    tool:\n      \
         authorization:\n        post_invocation:\n          - \"deny('withheld', 'withheld')\"\n",
    );
    let filter = build_read_write_filter(path);
    assert!(
        !filter.derived_shape().1,
        "catch-all response rules alone must not switch the filter to entity routes",
    );
    assert_eq!(filter.derived_llm_shape(), (false, false));
}

/// A model limiter and a response rule for every model, with no `llm:` route.
const LLM_DEFAULT_POST_WITHOUT_ROUTES: &str = "plugins:
  - name: who
    kind: {kind}
    hooks: [identity.resolve]
    capabilities: [read_headers]
  - name: llm-limit
    kind: {kind}
    hooks: [ratelimit.llm_input]
    capabilities: [read_subject]
global:
  authentication: [who]
  rate_limits: [llm-limit]
  defaults:
    llm:
      authorization:
        post_invocation:
          - \"completion.tokens.total > 100: deny('completion too long', 'completion_too_long')\"
";

/// A read-write filter over `path` that admits a model no `llm:` route selects.
fn unlisted_model_filter(path: String) -> PolicyFilter {
    PolicyFilter::new(
        PolicyFilterConfig {
            body_access: BodyAccessMode::ReadWrite,
            llm: LlmOptions {
                require_route: false,
                ..LlmOptions::default()
            },
            ..filter_config(path)
        },
        None,
    )
    .expect("filter should construct")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unrouted_model_response_runs_the_llm_default() {
    let (_dir, path, _calls) = recorded_policy("test/unrouted-model-recorder", LLM_DEFAULT_POST_WITHOUT_ROUTES);
    let filter = unlisted_model_filter(path);
    assert_eq!(filter.derived_llm_shape(), (true, true));

    let req = request(Some("alice"));
    let mut ctx = context(&req, 1);
    let inference = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;
    let action = drive(&filter, &mut ctx, inference).await;
    assert!(
        matches!(action, FilterAction::BodyDone),
        "request admitted; got {action:?}"
    );
    let mut response = json_response();
    ctx.response_header = Some(&mut response);
    let head = filter.on_response(&mut ctx).await.expect("response head ran");
    assert!(matches!(head, FilterAction::Continue), "response head; got {head:?}");
    ctx.response_header = None;
    let mut body = Some(bytes::Bytes::from_static(OVER_BUDGET_RESPONSE.as_bytes()));
    drop(
        filter
            .on_response_body(&mut ctx, &mut body, true)
            .await
            .expect("response body ran"),
    );
    let served = body.expect("response body");
    assert!(
        served.windows(13).all(|part| part != b"a long answer"),
        "an unrouted model's response must run `global.defaults.llm`; got {served:?}",
    );
}
