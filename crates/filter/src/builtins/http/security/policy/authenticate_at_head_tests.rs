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

const RULE: &str = r#"  pdp:
    - kind: cel
  authorization:
    pre_invocation:
      - cel:
          expr: >-
            subject.id == 'alice' && custom.mcp.method == 'tools/call' &&
            mcp.tool.name == 'lookup' && mcp.tool.server_id == 'weather' &&
            args.units == 'metric'
"#;
const BODY: Bytes = Bytes::from_static(
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather_lookup","arguments":{"units":"metric"}}}"#,
);

fn policy_dir(rule: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys.yaml");
    std::fs::write(
        &keys,
        "keys:\n  - hash: sha256:3bf23421e8a26de93d2517fbd2c368a0962fe571018575f35e2dcaec3ccdaa94\n    user: alice\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("policy.yaml"),
        format!(
            r#"plugins:
  - name: demo-keys
    kind: identity/api-key
    hooks: [identity.resolve]
    on_error: fail
    config:
      credential: {{kind: header, name: Authorization}}
      prefix: 'Bearer '
      provider: {{kind: file, path: '{}', index: sha256}}
      record_map:
        subject: {{id: user}}
global:
  authentication: [demo-keys]
{rule}"#,
            keys.display(),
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

#[test]
fn required_head_authentication_rejects_route_specific_authentication() {
    let dir = policy_dir(&format!(
        "{RULE}routes:\n  - tool: weather_lookup\n    authentication: [demo-keys]\n"
    ));
    let mut config = filter_config(dir.path().join("policy.yaml").display().to_string());
    config.authenticate_at_head = AuthenticateAtHead::Required;
    let error = PolicyFilter::new(config, None).err().unwrap().to_string();
    assert!(error.contains("authenticate_at_head: required"), "{error}");
}
