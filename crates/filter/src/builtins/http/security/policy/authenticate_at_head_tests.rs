// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Required head authentication with broker-resolved MCP calls.

use bytes::Bytes;
use http::{HeaderValue, Method};
use tempfile::TempDir;

use super::{config::AuthenticateAtHead, feature_tests::filter_config, filter::PolicyFilter};
use crate::{
    FilterAction, HttpFilterContext, Request,
    extensions::{AuthenticatedIdentity, AuthorizedMcpTool, PreparedMcpTool},
    filter::HttpFilter as _,
    test_utils::{make_filter_context, make_request},
};

const RULE: &str = concat!(
    "  pdp:\n",
    "    - kind: cel\n",
    "  authorization:\n",
    "    pre_invocation:\n",
    "      - cel:\n",
    "          expr: >-\n",
    "            subject.id == 'alice' && custom.mcp.method == 'tools/call' &&\n",
    "            mcp.tool.name == 'lookup' && mcp.tool.server_id == 'weather' &&\n",
    "            args.units == 'metric'\n",
);
const HTTP_ALLOW_ALICE_RULE: &str = concat!(
    "  pdp:\n",
    "    - kind: cel\n",
    "  authorization:\n",
    "    pre_invocation:\n",
    "      - cel:\n",
    "          expr: subject.id == 'alice'\n",
);
const BODY: Bytes = Bytes::from_static(
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather_lookup","arguments":{"units":"metric"}}}"#,
);

#[expect(
    clippy::too_many_lines,
    reason = "the shared auth fixture writes both key and policy files"
)]
fn policy_dir(rule: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys.yaml");
    std::fs::write(
        &keys,
        "keys:\n  - hash: sha256:3bf23421e8a26de93d2517fbd2c368a0962fe571018575f35e2dcaec3ccdaa94\n    user: alice\n  - hash: sha256:930d7b2ea3a8003dbb96d1e59173b35865091f55256e6261042232a610f1eb95\n    user: bob\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("policy.yaml"),
        format!(
            concat!(
                "plugins:\n",
                "  - name: demo-keys\n",
                "    kind: identity/api-key\n",
                "    hooks: [identity.resolve]\n",
                "    on_error: fail\n",
                "    config:\n",
                "      credential: {{kind: header, name: Authorization}}\n",
                "      prefix: 'Bearer '\n",
                "      provider: {{kind: file, path: '{}', index: sha256}}\n",
                "      record_map:\n",
                "        subject: {{id: user}}\n",
                "global:\n",
                "  authentication: [demo-keys]\n",
                "{}"
            ),
            keys.display(),
            rule,
        ),
    )
    .unwrap();
    dir
}

fn build(dir: &TempDir) -> PolicyFilter {
    let mut config = filter_config(dir.path().join("policy.yaml").display().to_string());
    config.authenticate_at_head = AuthenticateAtHead::Required;
    PolicyFilter::new(config, None).unwrap()
}

fn call() -> Request {
    let mut request = make_request(Method::POST, "/mcp");
    request.headers.insert(
        "authorization",
        HeaderValue::from_str(&["Bearer ", "mcp-demo-alice"].concat()).unwrap(),
    );
    request
        .headers
        .insert("x-mcp-server-id", HeaderValue::from_static("calendar"));
    request
}

fn context(request: &Request) -> HttpFilterContext<'_> {
    let mut ctx = make_filter_context(request);
    ctx.current_filter_id = Some(0);
    ctx
}
fn bodyless_call() -> Request {
    let mut request = make_request(Method::GET, "/mcp");
    request
        .headers
        .insert("authorization", HeaderValue::from_static("Bearer mcp-demo-bob"));
    request
}


fn resolve(ctx: &mut HttpFilterContext<'_>, server_id: &str) -> PreparedMcpTool {
    ctx.filter_metadata.insert("mcp.method", "tools/call").unwrap();
    ctx.filter_metadata.insert("mcp.name", "weather_lookup").unwrap();
    let prepared = PreparedMcpTool {
        name: "lookup".into(),
        server_id: server_id.into(),
    };
    ctx.extensions.insert(prepared.clone());
    prepared
}

#[tokio::test(flavor = "multi_thread")]
async fn global_cel_checks_resolved_target_and_reuses_head_identity() {
    let dir = policy_dir(RULE);
    let filter = build(&dir);
    let request = call();
    let stripped = make_request(Method::POST, "/mcp");
    let mut ctx = context(&request);
    assert!(matches!(
        filter.on_request_head(&mut ctx).await.unwrap(),
        FilterAction::Continue
    ));
    assert!(ctx.extensions.get::<AuthenticatedIdentity>().is_some());

    // The tool and its arguments are unavailable at the head. Conversely,
    // the original credential need not remain present during authorization.
    ctx.request = &stripped;
    let prepared = resolve(&mut ctx, "weather");
    let action = filter.on_request_body(&mut ctx, &mut Some(BODY), true).await.unwrap();
    assert!(matches!(action, FilterAction::BodyDone), "{action:?}");
    assert!(ctx.extensions.get::<AuthorizedMcpTool>().unwrap().matches(&prepared));
}

#[tokio::test(flavor = "multi_thread")]
async fn global_cel_denial_does_not_authorize_a_different_resolved_server() {
    let dir = policy_dir(RULE);
    let filter = build(&dir);
    let mut request = call();
    request
        .headers
        .insert("x-mcp-server-id", HeaderValue::from_static("weather"));
    let mut ctx = context(&request);
    assert!(matches!(
        filter.on_request_head(&mut ctx).await.unwrap(),
        FilterAction::Continue
    ));
    resolve(&mut ctx, "calendar");
    let action = filter.on_request_body(&mut ctx, &mut Some(BODY), true).await.unwrap();
    assert!(matches!(action, FilterAction::Reject(_)), "{action:?}");
    assert!(ctx.extensions.get::<AuthorizedMcpTool>().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn no_applicable_rule_still_authorizes_the_resolved_tool() {
    let dir = policy_dir("");
    let filter = build(&dir);
    let request = call();
    let mut ctx = context(&request);
    assert!(matches!(
        filter.on_request_head(&mut ctx).await.unwrap(),
        FilterAction::Continue
    ));
    let partial = filter
        .on_request_body(&mut ctx, &mut Some(Bytes::from_static(b"{")), false)
        .await
        .unwrap();
    assert!(matches!(partial, FilterAction::Continue), "{partial:?}");
    let prepared = resolve(&mut ctx, "weather");
    let action = filter.on_request_body(&mut ctx, &mut Some(BODY), true).await.unwrap();
    assert!(matches!(action, FilterAction::BodyDone), "{action:?}");
    assert!(ctx.extensions.get::<AuthorizedMcpTool>().unwrap().matches(&prepared));
}

#[tokio::test(flavor = "multi_thread")]
async fn required_head_authentication_records_bytes_before_a_final_empty_chunk() {
    let dir = policy_dir(HTTP_ALLOW_ALICE_RULE);
    let filter = build(&dir);
    let request = call();
    let mut ctx = context(&request);
    assert!(matches!(
        filter.on_request_head(&mut ctx).await.unwrap(),
        FilterAction::Continue
    ));

    let mut partial = Some(Bytes::from_static(b"{"));
    assert!(matches!(
        filter.on_request_body(&mut ctx, &mut partial, false).await.unwrap(),
        FilterAction::Continue
    ));
    let mut final_chunk = None;
    let action = filter.on_request_body(&mut ctx, &mut final_chunk, true).await.unwrap();
    assert!(
        matches!(
            &action,
            FilterAction::Reject(rejection) if rejection.status == 500
        ),
        "{action:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn required_head_authentication_keeps_http_authorization_for_bodyless_sessions() {
    let dir = policy_dir(HTTP_ALLOW_ALICE_RULE);
    let filter = build(&dir);
    let request = bodyless_call();
    let mut ctx = context(&request);
    assert!(matches!(
        filter.on_request_head(&mut ctx).await.unwrap(),
        FilterAction::Continue
    ));
    let mut body = None;
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(
        matches!(
            &action,
            FilterAction::Reject(rejection) if rejection.status == 403
        ),
        "{action:?}"
    );
}

#[test]
fn required_head_authentication_rejects_route_specific_authentication() {
    let dir = policy_dir(&format!(
        "{RULE}routes:\n  - tool: weather_lookup\n    authentication: [demo-keys]\n"
    ));
    let mut config = filter_config(dir.path().join("policy.yaml").display().to_string());
    config.authenticate_at_head = AuthenticateAtHead::Required;
    let error = PolicyFilter::new(config, None).err().unwrap().to_string();
    assert!(
        error.contains("authenticate_at_head: required"),
        "required head authentication must reject route-specific authentication",
    );
}
