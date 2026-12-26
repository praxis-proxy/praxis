// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! A tool, prompt or model no route names still runs `global` and
//! `global.defaults.<entity>`, on its request and on its response.

use http::{HeaderValue, Method};

use super::{
    config::{BodyAccessMode, LlmOptions, PolicyFilterConfig},
    context::{PolicyResponseContext, PolicyResponseOutput},
    filter::PolicyFilter,
    rate_limit_tests::{
        context, filter_config, plugins as plugins_that_ran, recorded_policy, rejection, report_filter, request,
    },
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
    calls_as(filter, "alice", method, name, body).await
}

/// `subject` calls `method` on `name`.
async fn calls_as(filter: &PolicyFilter, subject: &str, method: &str, name: &str, body: &'static [u8]) -> FilterAction {
    let mut req = make_request(Method::POST, "/mcp");
    let token = mint_jwt(&standard_claims(subject));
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

/// A rule for every tool that admits only bob; nothing routes a tool.
const TOOL_DEFAULT_ADMITS_BOB: &str = "  defaults:
    tool:
      authorization:
        pre_invocation:
          - \"require(subject.id == 'bob')\"
";

/// One `llm:` route, and no MCP route.
const ONLY_AN_LLM_ROUTE: &str = "routes:
  - llm: gpt-4o
    authorization:
      pre_invocation:
        - \"require(authenticated)\"
";

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_default_governs_tools_without_a_tool_route() {
    for routes in ["", ONLY_AN_LLM_ROUTE] {
        let (_dir, path) = write_entity_config_with_routes(&format!("{TOOL_DEFAULT_ADMITS_BOB}{routes}"));
        let filter = build_read_write_filter(path);
        assert!(
            filter.derived_shape().1,
            "`global.defaults.tool` must turn on tool evaluation (routes: {routes:?})",
        );
        let action = alice_calls(&filter, "tools/call", "other", OTHER_TOOL).await;
        assert!(
            matches!(action, FilterAction::Reject(_)),
            "an unrouted tool must run `global.defaults.tool` (routes: {routes:?}); got {action:?}",
        );
        let action = calls_as(&filter, "bob", "tools/call", "other", OTHER_TOOL).await;
        assert!(
            matches!(action, FilterAction::BodyDone),
            "the default admits bob (routes: {routes:?}); got {action:?}",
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
fn global_response_rules_alone_keep_the_http_shape() {
    let (_dir, path) = write_entity_config_with_routes(
        "  authorization:\n    post_invocation:\n      - \"deny('withheld', 'withheld')\"\n",
    );
    let filter = build_read_write_filter(path);
    assert!(
        !filter.derived_shape().1,
        "`global` response rules alone must not switch the filter to entity routes",
    );
    assert_eq!(filter.derived_llm_shape(), (false, false));
}

#[test]
fn an_entity_default_alone_takes_the_entity_shape() {
    let (_dir, path) = write_entity_config_with_routes(
        "  defaults:\n    tool:\n      authorization:\n        post_invocation:\n          - \"deny('withheld', \
         'withheld')\"\n",
    );
    let filter = build_read_write_filter(path);
    assert!(
        filter.derived_shape().1,
        "`global.defaults.tool` runs nowhere else, so it must switch the filter to entity routes",
    );
    assert_eq!(filter.derived_llm_shape(), (false, false), "no model rule");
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

/// The action at the head of an event stream answering `model`.
async fn stream_head_for(filter: &PolicyFilter, model: &str) -> Result<FilterAction, crate::FilterError> {
    let req = request(Some("alice"));
    let mut ctx = context(&req, 1);
    let mut inference = Some(bytes::Bytes::from(format!(r#"{{"model":"{model}","messages":[]}}"#)));
    let admitted = filter.on_request_body(&mut ctx, &mut inference, true).await?;
    assert!(matches!(admitted, FilterAction::BodyDone), "{model}: {admitted:?}");
    let mut response = crate::test_utils::make_response();
    response
        .headers
        .insert("content-type", HeaderValue::from_static("text/event-stream"));
    ctx.response_header = Some(&mut response);
    filter.on_response(&mut ctx).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unrouted_model_stream_is_held_to_the_llm_default() -> Result<(), crate::FilterError> {
    let listed = "routes:\n  - llm: listed\n    authorization: { pre_invocation: [allow] }\n";
    for routes in ["", listed] {
        let policy = format!("{LLM_DEFAULT_POST_WITHOUT_ROUTES}{routes}");
        let (_dir, path, _calls) = recorded_policy("test/unrouted-stream-recorder", &policy);
        for body_access in [BodyAccessMode::ReadWrite, BodyAccessMode::ReadOnly] {
            let filter = PolicyFilter::new(
                PolicyFilterConfig {
                    body_access,
                    llm: LlmOptions {
                        require_route: false,
                        ..LlmOptions::default()
                    },
                    ..filter_config(path.clone())
                },
                None,
            )?;

            let head = stream_head_for(&filter, "gpt-4o").await?;

            assert!(
                matches!(&head, FilterAction::Reject(rejection) if rejection.status == 403),
                "a stream cannot be checked, so it must be refused ({body_access:?}, routes: {routes:?}); got {head:?}",
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unrouted_model_streams_when_no_rule_reads_its_answer() -> Result<(), crate::FilterError> {
    let policy = LLM_DEFAULT_BESIDE_TOOL
        .replace(
            "pre_invocation:\n          - \"deny",
            "post_invocation:\n          - \"deny",
        )
        .replace(
            "deny('models are closed', 'models_closed')",
            "require(http.status == 200)",
        );
    let (_dir, path, _calls) = recorded_policy("test/unrouted-open-stream-recorder", &policy);

    let head = stream_head_for(&unlisted_model_filter(path), "gpt-4o").await?;

    assert!(matches!(head, FilterAction::Continue), "{head:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one policy per level a limit can sit at")]
async fn a_rate_limit_at_any_level_loads_beside_a_rule_without_a_body() -> Result<(), crate::FilterError> {
    let limits = "rate_limits: [llm-limit]";
    let rule = "authorization: { post_invocation: [\"require(http.status == 200)\"] }";
    let levels = [
        ("global", format!("  {limits}\n  defaults: {{ llm: {{ {rule} }} }}\n")),
        ("default", format!("  defaults: {{ llm: {{ {limits}, {rule} }} }}\n")),
        (
            "group",
            format!("groups:\n  g: {{ {limits}, {rule} }}\nroutes:\n  - {{ llm: gpt-4o, groups: g }}\n"),
        ),
        ("route", format!("routes:\n  - {{ llm: gpt-4o, {limits}, {rule} }}\n")),
    ];
    let (plugins, _) = LLM_DEFAULT_POST_WITHOUT_ROUTES
        .split_once("  rate_limits:")
        .ok_or("the fixture declares a limit")?;
    // This limiter could also run without a body, but no step runs it there.
    let capable = plugins
        .replace("[ratelimit.llm_input]", "[ratelimit.llm_input, cmf.llm_output]")
        .replace("[read_subject]", "[read_subject, metadata_only_response]");
    let policies = levels
        .iter()
        .flat_map(|(level, policy)| [plugins, capable.as_str()].map(|plugins| (level, format!("{plugins}{policy}"))));
    for (level, policy) in policies {
        let (_dir, path, calls) = recorded_policy("test/limit-without-body-recorder", &policy);

        let filter = PolicyFilter::new(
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
        .map_err(|error| format!("{level}: {error}"))?;

        assert!(
            filter.response_context_engine().is_some(),
            "{level}: the rule runs without a body"
        );
        let head = stream_head_for(&filter, "gpt-4o").await?;
        assert!(matches!(head, FilterAction::Continue), "{level}: {head:?}");
        let ran = plugins_that_ran(&calls);
        assert_eq!(
            ran.iter().filter(|plugin| *plugin == "llm-limit").count(),
            1,
            "{level}: the limiter runs once"
        );
    }
    Ok(())
}

/// A rule that closes every model, beside a single `tool:` route.
const LLM_DEFAULT_BESIDE_TOOL: &str = "plugins:
  - name: who
    kind: {kind}
    hooks: [identity.resolve]
    capabilities: [read_headers]
global:
  authentication: [who]
  defaults:
    llm:
      authorization:
        pre_invocation:
          - \"deny('models are closed', 'models_closed')\"
routes:
  - tool: echo
    authorization:
      pre_invocation:
        - \"require(authenticated)\"
";

#[tokio::test(flavor = "multi_thread")]
async fn an_llm_default_governs_models_beside_only_mcp_routes() {
    let (_dir, path, _calls) = recorded_policy("test/llm-default-beside-tool", LLM_DEFAULT_BESIDE_TOOL);
    let filter = unlisted_model_filter(path);
    assert_eq!(
        filter.derived_llm_shape(),
        (true, false),
        "`global.defaults.llm` must turn on inference evaluation"
    );

    let req = request(Some("alice"));
    let mut ctx = context(&req, 1);
    let inference = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;
    let action = drive(&filter, &mut ctx, inference).await;
    let body = rejection(action).body.unwrap_or_default();
    assert!(
        body.windows(13).any(|part| part == b"models_closed"),
        "the default's own denial; got {body:?}",
    );
}

/// A policy with the caller resolver, a checker with `hooks` and `extra` keys
/// that finds the caller revoked before a model's output is released, and `layers`.
fn revocation_policy(hooks: &str, extra: &str, layers: &str) -> String {
    format!(
        "plugins:
  - name: who
    kind: {{kind}}
    hooks: [identity.resolve]
    capabilities: [read_headers]
  - name: checker
    kind: {{kind}}
    hooks: [{hooks}]
    on_error: fail
    config: {{ revoked_at: llm BeforeRelease }}
{extra}global:
  authentication: [who]
{layers}"
    )
}

/// The output the host receives for a bodyless response to `gpt-4o`.
async fn bodyless_output(filter: &PolicyFilter) -> Result<PolicyResponseOutput, crate::FilterError> {
    let req = request(Some("alice"));
    let mut ctx = context(&req, 1);
    let mut inference = Some(bytes::Bytes::from_static(br#"{"model":"gpt-4o","messages":[]}"#));
    let admitted = filter.on_request_body(&mut ctx, &mut inference, true).await?;
    assert!(matches!(admitted, FilterAction::BodyDone), "{admitted:?}");
    ctx.extensions.insert(PolicyResponseContext::default());
    let mut response = crate::test_utils::make_response();
    response.status = http::StatusCode::NO_CONTENT;
    ctx.response_header = Some(&mut response);
    let released = filter.on_response(&mut ctx).await?;
    assert!(matches!(released, FilterAction::Continue), "{released:?}");
    let output = ctx.extensions.get::<PolicyResponseOutput>().cloned();
    Ok(output.ok_or("the host receives no output")?)
}

#[tokio::test(flavor = "multi_thread")]
#[expect(clippy::too_many_lines, reason = "one policy per level a check can sit at")]
async fn a_revocation_check_at_any_level_runs_beside_a_rule_without_a_body() -> Result<(), crate::FilterError> {
    let rule = "authorization: { post_invocation: [\"require(http.status == 204)\"] }";
    let capable = "    capabilities: [metadata_only_response]\n";
    let plugins = [
        ("identity.resolve, revocation.check", ""),
        ("revocation.check, cmf.llm_output", ""),
        ("revocation.check, cmf.llm_output", capable),
    ];
    for check in [
        "revocation: [checker]",
        "revocation: { steps: [{ name: checker }], replace_inherited: true }",
    ] {
        let levels = [
            format!("  {check}\n  defaults: {{ llm: {{ {rule} }} }}\n"),
            format!("  defaults: {{ llm: {{ {check}, {rule} }} }}\n"),
            format!("groups:\n  g: {{ {check}, {rule} }}\nroutes:\n  - {{ llm: gpt-4o, groups: g }}\n"),
            format!("routes:\n  - {{ llm: gpt-4o, {check}, {rule} }}\n"),
        ];
        for (layers, (hooks, extra)) in levels.iter().flat_map(|level| plugins.map(|plugin| (level, plugin))) {
            let policy = revocation_policy(hooks, extra, layers);
            let (_dir, path, calls) = recorded_policy("test/check-without-body-recorder", &policy);
            let config = PolicyFilterConfig {
                body_access: BodyAccessMode::ReadWrite,
                llm: LlmOptions {
                    require_route: false,
                    ..LlmOptions::default()
                },
                ..filter_config(path)
            };
            let filter = PolicyFilter::new(config, None).map_err(|error| format!("{policy}{error}"))?;

            let output = bodyless_output(&filter)
                .await
                .map_err(|error| format!("{policy}{error}"))?;

            assert_eq!(
                output.violation().map(|violation| violation.code.as_str()),
                Some("auth.revoked"),
                "{policy}"
            );
            let released = calls
                .lock()
                .map_err(|error| error.to_string())?
                .iter()
                .filter(|(_, entity, check_point)| entity == "llm" && check_point == "BeforeRelease")
                .count();
            assert_eq!(released, 1, "{policy}");
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_checker_that_reads_output_does_not_run_on_a_missing_body() -> Result<(), crate::FilterError> {
    let layers = "routes:
  - llm: gpt-4o
    revocation: [checker]
    authorization: { post_invocation: [\"require(http.status == 204)\", \"run(checker)\"] }
";
    let policy = revocation_policy("revocation.check, cmf.llm_output", "", layers)
        .replace("revoked_at: llm BeforeRelease", "deny: read_output");
    let (_dir, path, _calls) = recorded_policy("test/output-checker-recorder", &policy);
    let filter = report_filter(path);

    let output = bodyless_output(&filter)
        .await
        .map_err(|error| format!("{policy}{error}"))?;

    assert!(output.violation().is_none(), "{:?}", output.violation());
    Ok(())
}

#[test]
fn a_revocation_check_alone_needs_no_second_engine() {
    let layers = "  revocation: [checker]\nroutes:\n  - { llm: gpt-4o }\n";
    let policy = revocation_policy("revocation.check", "", layers);
    let (_dir, path, _calls) = recorded_policy("test/check-alone-recorder", &policy);

    assert!(report_filter(path).response_context_engine().is_none());
}
