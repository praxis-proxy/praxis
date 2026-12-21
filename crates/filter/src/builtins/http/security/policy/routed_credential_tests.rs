// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for binding a routed provider credential after policy evaluation.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method};
use ppe::{
    praxis_policy_core::{
        credential_plan::{CredentialBindHook, CredentialBindRequest, HOOK_CREDENTIAL_BIND},
        delegation::{DelegationPayload, HOOK_TOKEN_DELEGATE, TokenDelegateHook},
        error::PluginViolation,
    },
    prelude::{
        AnyHookHandler, Extensions, HookHandler, Plugin, PluginConfig, PluginContext, PluginError, PluginFactory,
        PluginInstance, PluginResult, TypedHandlerAdapter,
    },
};
use tempfile::TempDir;

use super::{
    filter::PolicyFilter,
    rate_limit_tests::{HOST_LIMITERS, filter_config, plugins, recorded_policy, request},
    register_policy_plugin_factory,
};
use crate::{
    AuthenticatedIdentity, BodyMode, CredentialReference, CredentialRequirement, CredentialStrategy, FilterAction,
    Rejection, RouteDecision, RouteDecisionPublisher, TrustedHeaderMutation,
    filter::{HttpFilter as _, HttpFilterContext},
    test_utils::{make_filter_context, make_request, make_response},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// The table every policy below shares, without any opt-in.
const TABLE: &str = "secrets:
  providers:
    mounts: { kind: file, base_dir: {dir} }
  values:
    openai_secret: { provider: mounts, ref: openai-provider/token }
    anthropic_secret: { provider: mounts, ref: anthropic-provider/api-key }
global:
  assertions:
    request:
      credential:
        mapping:
          - ref: { kubernetes_secret: { name: openai-provider, namespace: grid, key: token } }
            secret: openai_secret
            clusters: [openai]
            present: bearer
          - ref: { kubernetes_secret: { name: anthropic-provider, namespace: grid, key: api-key } }
            secret: anthropic_secret
            clusters: [anthropic]
            present: { api_key: x-goog-api-key }
";

/// An inference catch-all that may bind only the `OpenAI` credential.
const LLM_ROUTE: &str =
    "routes:\n  - llm: \"*\"\n    assertions: { request: { credential: { allow: [openai_secret] } } }\n";

/// A plain HTTP route that may bind only the `OpenAI` credential.
const HTTP_ROUTE: &str =
    "routes:\n  - http: { path_prefix: / }\n    assertions: { request: { credential: { allow: [openai_secret] } } }\n";

/// A tool route that may bind only the `OpenAI` credential.
const TOOL_ROUTE: &str =
    "routes:\n  - tool: echo\n    assertions: { request: { credential: { allow: [openai_secret] } } }\n";

/// MCP methods that name no entity, with their request ids.
const SESSION_METHODS: [(&str, Option<u64>); 3] = [
    ("initialize", Some(1)),
    ("tools/list", Some(2)),
    ("notifications/initialized", None),
];

/// A tool route that does not opt in to a credential.
const PLAIN_TOOL_ROUTE: &str = "routes:\n  - tool: echo\n    authorization: { pre_invocation: [allow] }\n";

/// One chat completion.
const COMPLETION: &str = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;

// -----------------------------------------------------------------------------
// Binding
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn each_chosen_provider_gets_only_its_own_credential() {
    let policy = policy(
        "routes:\n  - llm: \"*\"\n    assertions: { request: { credential: { allow: [openai_secret, anthropic_secret] } } }\n",
    );
    for (decision, header, value) in [
        (openai("openai"), "authorization", "Bearer sk-openai"),
        (anthropic("anthropic"), "x-goog-api-key", "sk-anthropic"),
    ] {
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);
        evaluate(&policy, &mut ctx, COMPLETION).await;
        publish(&mut ctx, decision);

        let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

        assert!(matches!(action, FilterAction::Continue), "{header}: {action:?}");
        assert_eq!(
            credentials_sent(&ctx),
            [(header.to_owned(), value.to_owned())],
            "{header}"
        );
    }
}

#[test]
fn each_bind_counts_once_with_only_declared_labels() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    metrics::with_local_recorder(&recorder, || runtime.block_on(record_bind_outcomes()));

    let output = recorder.handle().render();
    let mut samples: Vec<_> = output
        .lines()
        .filter(|line| line.starts_with("praxis_policy_credential_binds_total{"))
        .collect();
    samples.sort_unstable();
    let expected = [
        bind_sample("<unknown>", "<none>", "not_required"),
        bind_sample("anthropic", "<none>", "credential.reference_not_allowed"),
        bind_sample("openai", "<none>", "credential.cluster_mismatch"),
        bind_sample("openai", "<none>", "credential.route_not_enabled"),
        bind_sample("openai", "<none>", "not_required"),
        bind_sample("openai", "openai_secret", "bound"),
        bind_sample("openai", "openai_secret", "credential.bind_denied"),
    ];
    assert!(
        samples.iter().copied().eq(expected.iter().map(String::as_str)),
        "metric samples must match the expected label sets and counts exactly"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn evaluating_a_body_leaves_the_callers_credentials_for_earlier_filters() {
    for (route, body) in [
        (
            "routes:\n  - llm: \"*\"\n    assertions: { request: { credential: { allow: [openai_secret] } } }\n",
            COMPLETION,
        ),
        (HTTP_ROUTE, "payload"),
    ] {
        let policy = policy(route);
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);

        evaluate(&policy, &mut ctx, body).await;

        // The pre-read runs before the header phase of every filter, so an
        // earlier `basic_auth` has not read the caller's credentials yet.
        assert_eq!(credentials_sent(&ctx).len(), 3, "{route}");

        publish(&mut ctx, openai("openai"));
        let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");
        assert!(matches!(action, FilterAction::Continue), "{action:?}");
        assert_eq!(credentials_sent(&ctx), [bearer()], "{route}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http_route_binds_in_the_phase_that_evaluates_it() {
    let policy = policy(HTTP_ROUTE);
    let req = caller_request(Method::GET);
    let mut ctx = context(&req);
    publish(&mut ctx, openai("openai"));

    let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert_eq!(credentials_sent(&ctx), [bearer()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http_route_evaluated_before_routing_binds_after_it() {
    let policy = policy(HTTP_ROUTE);
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    evaluate(&policy, &mut ctx, "payload").await;
    publish(&mut ctx, openai("openai"));

    let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert_eq!(credentials_sent(&ctx), [bearer()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_bound_value_is_marked_sensitive() {
    let policy = policy(HTTP_ROUTE);
    let req = caller_request(Method::GET);
    let mut ctx = context(&req);
    publish(&mut ctx, openai("openai"));

    let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");
    assert!(matches!(action, FilterAction::Continue), "{action:?}");

    let (_, value) = ctx.request_headers_to_set.last().expect("the credential must be set");
    assert!(value.is_sensitive(), "a debug rendering must not show the credential");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_keyless_candidate_gets_no_credential_at_all() {
    let policy = policy(
        "routes:\n  - llm: \"*\"\n    assertions: { request: { credential: { allow: [openai_secret], allow_uncredentialed: true } } }\n",
    );
    for (decision, sent) in [(keyless("vllm"), vec![]), (openai("openai"), vec![bearer()])] {
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);
        evaluate(&policy, &mut ctx, COMPLETION).await;
        publish(&mut ctx, decision);

        let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

        assert!(matches!(action, FilterAction::Continue), "{action:?}");
        assert_eq!(credentials_sent(&ctx), sent);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_written_from_a_body_does_not_change_the_credential() {
    let policy = policy(LLM_ROUTE);
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    ctx.filter_metadata
        .insert("intelligent_route.credential.name", "anthropic-provider")
        .expect("the entry must fit");
    evaluate(&policy, &mut ctx, COMPLETION).await;
    publish(&mut ctx, openai("openai"));

    let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");
    assert!(matches!(action, FilterAction::Continue), "{action:?}");

    assert_eq!(credentials_sent(&ctx), [bearer()], "only the typed decision counts");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_earlier_headers_filter_cannot_change_the_bound_credential() {
    let policy = policy(HTTP_ROUTE);
    let name = || HeaderName::from_static("authorization");
    for mutation in [
        TrustedHeaderMutation::Remove(name()),
        TrustedHeaderMutation::Set(name(), HeaderValue::from_static("Bearer static")),
        TrustedHeaderMutation::Add(name(), "Bearer static".to_owned()),
        TrustedHeaderMutation::Set(HeaderName::from_static("x-api-key"), HeaderValue::from_static("static")),
    ] {
        let req = caller_request(Method::GET);
        let mut ctx = context(&req);
        ctx.request_header_mutations.push(mutation.clone());
        publish(&mut ctx, openai("openai"));

        let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

        assert!(matches!(action, FilterAction::Continue), "{action:?}");
        assert_eq!(credentials_sent(&ctx), [bearer()], "{mutation:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_header_or_cookie_a_caller_key_was_read_from_is_removed() {
    for (source, header, value) in [
        (
            "{ kind: header, name: X-Gateway-Key }",
            "x-gateway-key",
            "sk-test-alice",
        ),
        ("{ kind: cookie, name: key }", "cookie", "key=sk-test-alice"),
    ] {
        let dir = secrets_dir();
        let path = write(&dir, "policy.yaml", &api_key_policy(&dir, source));
        let filter = PolicyFilter::new(filter_config(path), None).expect("the policy must load");
        let mut req = make_request(Method::GET, "/v1/models");
        req.headers
            .insert(HeaderName::from_static(header), HeaderValue::from_static(value));
        let mut ctx = context(&req);
        publish(&mut ctx, openai("openai"));

        let action = filter.on_request(&mut ctx).await.expect("bind must not error");

        assert!(matches!(action, FilterAction::Continue), "{source}: {action:?}");
        assert_eq!(credentials_sent(&ctx), [bearer()], "{source}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_query_credential_beside_a_routed_one_is_refused_at_construction() {
    let dir = secrets_dir();
    let yaml = api_key_policy(&dir, "{ kind: query_param, name: api_key }");
    let path = write(&dir, "policy.yaml", &yaml);
    let error = PolicyFilter::new(filter_config(path), None)
        .err()
        .expect("the caller's key would stay in the upstream URL")
        .to_string();
    assert!(
        error.contains("'api-keys'") && error.contains("routed provider credentials"),
        "the refusal must name the plugin and the reason"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_without_authentication_keeps_an_earlier_identity() {
    let policy = policy(HTTP_ROUTE);
    let req = caller_request(Method::GET);
    let mut ctx = context(&req);
    let alice = AuthenticatedIdentity::new("alice".to_owned(), [], [], []).expect("a valid identity");
    ctx.extensions.insert(alice);
    publish(&mut ctx, openai("openai"));

    let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert_eq!(
        ctx.extensions
            .get::<AuthenticatedIdentity>()
            .map(AuthenticatedIdentity::subject_id),
        Some("alice")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_echoes_the_credential_loses_it() {
    let policy = policy(HTTP_ROUTE);
    let req = caller_request(Method::GET);
    let mut ctx = context(&req);
    publish(&mut ctx, openai("openai"));
    let bound = policy.filter.on_request(&mut ctx).await.expect("bind must not error");
    assert!(matches!(bound, FilterAction::Continue), "{bound:?}");
    let mut upstream = make_response();
    upstream
        .headers
        .insert("authorization", HeaderValue::from_static("Bearer sk-openai"));
    upstream.headers.insert("server", HeaderValue::from_static("upstream"));
    ctx.response_header = Some(&mut upstream);

    let action = policy
        .filter
        .on_response(&mut ctx)
        .await
        .expect("the response must pass");

    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert!(ctx.response_headers_modified, "the host must rewrite the headers");
    assert!(!upstream.headers.contains_key("authorization"));
    assert!(upstream.headers.contains_key("server"), "only the credential goes");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_hook_runs_after_the_bind() {
    let response = "    assertions:\n      request: { credential: { allow: [openai_secret] } }\n      response: { strip: [server] }\n";
    let policy = policy(&format!("routes:\n  - http: {{ path_prefix: / }}\n{response}"));
    let req = caller_request(Method::GET);
    let mut ctx = context(&req);
    publish(&mut ctx, openai("openai"));
    let bound = policy.filter.on_request(&mut ctx).await.expect("bind must not error");
    assert!(matches!(bound, FilterAction::Continue), "{bound:?}");
    let mut upstream = make_response();
    upstream.headers.insert("server", HeaderValue::from_static("upstream"));
    ctx.response_header = Some(&mut upstream);

    let action = policy
        .filter
        .on_response(&mut ctx)
        .await
        .expect("the context table must survive");

    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert!(!upstream.headers.contains_key("server"), "the response rule must run");
}

// -----------------------------------------------------------------------------
// Denials
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn each_refusal_has_its_code_and_status() {
    let policy = policy(LLM_ROUTE);
    for (decision, code, status) in [
        (None, "credential.decision_missing", 503),
        (Some(keyless("vllm")), "credential.decision_missing", 503),
        (Some(openai("anthropic")), "credential.destination_not_allowed", 503),
        (Some(anthropic("anthropic")), "credential.reference_not_allowed", 403),
        (Some(undeclared()), "credential.reference_undeclared", 503),
    ] {
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);
        evaluate(&policy, &mut ctx, COMPLETION).await;
        if let Some(decision) = decision {
            publish(&mut ctx, decision);
        }

        let rejection = refused(&policy, &mut ctx).await;

        assert_refusal(&rejection, code, status);
        let body = parsed_body(&rejection);
        let error = body.get("error").expect("an inference denial has an error object");
        assert_eq!(error.get("code"), Some(&serde_json::json!(code)));
        assert_eq!(
            error.get("type"),
            Some(&serde_json::json!("policy_violation")),
            "{code}: a final denial must not read as pending"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http_refusal_is_plain_text_with_its_status() {
    let policy = policy(HTTP_ROUTE);
    for (decision, code, status) in [
        (openai("anthropic"), "credential.destination_not_allowed", 503),
        (anthropic("anthropic"), "credential.reference_not_allowed", 403),
    ] {
        let req = caller_request(Method::GET);
        let mut ctx = context(&req);
        publish(&mut ctx, decision);

        let rejection = refused(&policy, &mut ctx).await;

        assert_refusal(&rejection, code, status);
        assert!(body_text(&rejection).starts_with(code), "{}", body_text(&rejection));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_json_rpc_refusal_echoes_the_request_id() {
    let policy = policy(TOOL_ROUTE);
    for id in [serde_json::json!("call-7"), serde_json::json!(42)] {
        for (decision, code) in [
            (openai("anthropic"), "credential.destination_not_allowed"),
            (anthropic("anthropic"), "credential.reference_not_allowed"),
        ] {
            let req = caller_request(Method::POST);
            let mut ctx = context(&req);
            call_tool(&policy, &mut ctx, &id, "echo").await;
            publish(&mut ctx, decision);

            let rejection = refused(&policy, &mut ctx).await;

            assert_refusal(&rejection, code, 200);
            let body = parsed_body(&rejection);
            assert_eq!(body.get("id"), Some(&id), "{code}");
            assert_eq!(body.pointer("/error/data/violation"), Some(&serde_json::json!(code)));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_call_binds_before_it_is_forwarded() {
    let policy = policy(TOOL_ROUTE);
    assert!(
        matches!(policy.filter.request_body_mode(), BodyMode::StreamBuffer { .. }),
        "the decision must exist before the header phase binds"
    );
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    call_tool(&policy, &mut ctx, &serde_json::json!(1), "echo").await;
    publish(&mut ctx, openai("openai"));

    let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert_eq!(credentials_sent(&ctx), [bearer()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_session_method_binds_under_an_http_route() {
    let policy = session_policy(TOOL_ROUTE);
    for (method, id) in SESSION_METHODS {
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);
        let id = id.map(serde_json::Value::from);
        call_session_method(&policy, &mut ctx, method, id.as_ref()).await;
        publish(&mut ctx, openai("openai"));

        let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

        assert!(matches!(action, FilterAction::Continue), "{method}: {action:?}");
        assert_eq!(credentials_sent(&ctx), [bearer()], "{method}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_session_method_needs_an_http_route_that_opts_in() {
    let policy = policy(TOOL_ROUTE);
    let id = serde_json::json!("init-1");
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    call_session_method(&policy, &mut ctx, "initialize", Some(&id)).await;
    publish(&mut ctx, openai("openai"));

    let rejection = refused(&policy, &mut ctx).await;

    assert_refusal(&rejection, "credential.route_not_enabled", 200);
    let body = parsed_body(&rejection);
    assert_eq!(body.get("id"), Some(&id));
    assert_eq!(credentials_sent(&ctx), [], "every caller credential goes");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_session_method_refused_at_bind_gets_a_json_rpc_error() {
    let policy = session_policy(TOOL_ROUTE);
    let id = serde_json::json!(9);
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    call_session_method(&policy, &mut ctx, "tools/list", Some(&id)).await;
    publish(&mut ctx, anthropic("anthropic"));

    let rejection = refused(&policy, &mut ctx).await;

    assert_refusal(&rejection, "credential.reference_not_allowed", 200);
    let body = parsed_body(&rejection);
    assert_eq!(body.get("id"), Some(&id));
    assert_no_provider_key(&ctx);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_session_method_to_a_keyless_upstream_gets_no_key() {
    let policy = session_policy(TOOL_ROUTE);
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    call_session_method(&policy, &mut ctx, "initialize", Some(&serde_json::json!(1))).await;
    publish(&mut ctx, keyless("vllm"));

    let rejection = refused(&policy, &mut ctx).await;

    assert_refusal(&rejection, "credential.decision_missing", 200);
    assert_no_provider_key(&ctx);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_message_without_a_method_binds_under_an_http_route() {
    let policy = session_policy(TOOL_ROUTE);
    for (method, body) in session_messages() {
        let req = caller_request(method.clone());
        let mut ctx = context(&req);
        let action = judge(&policy, &mut ctx, body.clone()).await;
        assert!(
            matches!(action, FilterAction::BodyDone),
            "{method} {body:?}: {action:?}"
        );
        publish(&mut ctx, openai("openai"));

        let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

        assert!(
            matches!(action, FilterAction::Continue),
            "{method} {body:?}: {action:?}"
        );
        assert_eq!(credentials_sent(&ctx), [bearer()], "{method} {body:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_message_without_a_method_needs_no_opt_in() {
    let policy = policy(PLAIN_TOOL_ROUTE);
    for (method, body) in session_messages() {
        let req = caller_request(method.clone());
        let mut ctx = context(&req);

        let action = judge(&policy, &mut ctx, body.clone()).await;

        assert!(
            matches!(action, FilterAction::BodyDone),
            "{method} {body:?}: {action:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delete_whose_body_came_in_an_earlier_chunk_is_not_bodyless() {
    let policy = policy(PLAIN_TOOL_ROUTE);
    let req = caller_request(Method::DELETE);
    let mut ctx = context(&req);
    let mut chunk = Some(Bytes::from_static(b"{\"jsonrpc\":\"2.0\""));
    let first = policy
        .filter
        .on_request_body(&mut ctx, &mut chunk, false)
        .await
        .expect("policy must decide");
    assert!(matches!(first, FilterAction::Continue), "{first:?}");

    let action = judge(&policy, &mut ctx, None).await;

    assert!(matches!(action, FilterAction::Reject(_)), "{action:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unclassified_message_that_could_call_a_tool_is_refused() {
    let opted_in = session_policy(TOOL_ROUTE);
    let not_opted_in = policy(PLAIN_TOOL_ROUTE);
    for (method, body) in unclassified_messages() {
        for policy in [&opted_in, &not_opted_in] {
            let req = caller_request(method.clone());
            let mut ctx = context(&req);

            let action = judge(policy, &mut ctx, body.map(|body| Bytes::from_static(body.as_bytes()))).await;

            assert!(
                matches!(action, FilterAction::Reject(_)),
                "{method} {body:?}: {action:?}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_completion_dressed_as_a_response_goes_to_its_inference_route() {
    let routes = format!("{PLAIN_TOOL_ROUTE}  - llm: \"*\"\n    authorization: {{ pre_invocation: [deny] }}\n");
    let policy = policy(&routes);
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    let body = r#"{"jsonrpc":"2.0","id":1,"result":{},"model":"gpt-4o","messages":[]}"#;

    let action = judge(&policy, &mut ctx, Some(Bytes::from_static(body.as_bytes()))).await;

    assert!(matches!(action, FilterAction::Reject(_)), "{action:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_decision_for_another_cluster_binds_nothing() {
    let policy = policy(LLM_ROUTE);
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    evaluate(&policy, &mut ctx, COMPLETION).await;
    publish(&mut ctx, openai("openai"));
    ctx.cluster = Some(Arc::from("anthropic"));

    let rejection = refused(&policy, &mut ctx).await;

    assert_refusal(&rejection, "credential.cluster_mismatch", 503);
    assert_no_provider_key(&ctx);
}

#[cfg(feature = "upstream-binding")]
#[tokio::test(flavor = "multi_thread")]
async fn a_logical_binding_to_another_cluster_binds_nothing() {
    let policy = policy(LLM_ROUTE);
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    evaluate(&policy, &mut ctx, COMPLETION).await;
    let publisher = RouteDecisionPublisher::new();
    publisher.enable_upstream_binding(Arc::default());
    publisher
        .publish(&mut ctx, openai("openai"))
        .expect("one publication per request");
    ctx.extensions.insert(crate::extensions::BoundUpstream::new(
        Arc::from("anthropic"),
        None,
        None,
    ));

    let rejection = refused(&policy, &mut ctx).await;

    assert_refusal(&rejection, "credential.cluster_mismatch", 503);
    assert_no_provider_key(&ctx);
}

#[cfg(feature = "upstream-binding")]
#[tokio::test(flavor = "multi_thread")]
async fn a_fallback_step_binds_its_own_provider_under_an_inherited_binding() {
    let policy = policy(LLM_ROUTE);
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    evaluate(&policy, &mut ctx, COMPLETION).await;
    ctx.publish_bound_upstream(Arc::from("primary"), None, None)
        .expect("the parent binds");
    ctx.freeze_bound_upstream();
    publish(&mut ctx, openai("openai"));

    let action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");

    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert_eq!(credentials_sent(&ctx), [bearer()]);
}

// -----------------------------------------------------------------------------
// Routes that do not opt in
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_required_credential_needs_a_route_that_opts_in() {
    let opted_elsewhere = format!("{LLM_ROUTE}  - llm: \"gpt-*\"\n");
    for routes in [opted_elsewhere.as_str(), "routes:\n  - llm: \"*\"\n"] {
        let policy = policy(routes);
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);
        evaluate(&policy, &mut ctx, COMPLETION).await;
        publish(&mut ctx, openai("openai"));

        let rejection = refused(&policy, &mut ctx).await;

        assert_refusal(&rejection, "credential.route_not_enabled", 503);
        assert_eq!(credentials_sent(&ctx), [], "{routes}: every caller credential goes");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_route_without_an_opt_in_keeps_the_callers_headers() {
    let policy = policy(&format!("{LLM_ROUTE}  - llm: \"gpt-*\"\n"));
    for decision in [None, Some(keyless("vllm"))] {
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);
        evaluate(&policy, &mut ctx, COMPLETION).await;
        if let Some(decision) = decision {
            publish(&mut ctx, decision);
        }

        let action = policy.filter.on_request(&mut ctx).await.expect("no bind");

        assert!(matches!(action, FilterAction::Continue), "{action:?}");
        assert_eq!(
            credentials_sent(&ctx),
            [
                ("authorization".to_owned(), "Bearer caller".to_owned()),
                ("x-api-key".to_owned(), "caller-key".to_owned()),
                ("x-goog-api-key".to_owned(), "caller-goog".to_owned()),
            ]
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_denial_leaves_nothing_to_bind() {
    let policy = policy(
        "routes:\n  - llm: \"*\"\n    authorization: { pre_invocation: [deny] }\n    assertions: { request: { credential: { allow: [openai_secret] } } }\n",
    );
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    let mut body = Some(Bytes::from_static(COMPLETION.as_bytes()));
    let action = policy
        .filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect("policy must decide");
    assert!(matches!(action, FilterAction::Reject(_)), "{action:?}");
    publish(&mut ctx, openai("openai"));

    let rejection = refused(&policy, &mut ctx).await;

    assert_refusal(&rejection, "credential.route_not_enabled", 503);
    assert_eq!(credentials_sent(&ctx), []);
}

// -----------------------------------------------------------------------------
// Construction
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn only_a_policy_with_a_credential_block_binds() {
    assert!(policy(LLM_ROUTE).filter.binds_route_credential(), "a route opts in");
    assert!(
        policy("").filter.binds_route_credential(),
        "a table alone must still refuse"
    );
    let dir = TempDir::new().expect("temporary directory");
    let path = write(&dir, "policy.yaml", "global: {}\n");
    let plain = PolicyFilter::new(filter_config(path), None).expect("the policy must load");
    assert!(!plain.binds_route_credential(), "no credential block");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_credential_may_not_use_a_reserved_header() {
    for header in ["x-praxis-key", "X-Mcp-Key", "x-ext-agent-key"] {
        let dir = secrets_dir();
        let yaml = TABLE
            .replace("{dir}", &dir.path().display().to_string())
            .replace("x-goog-api-key", header);
        let path = write(&dir, "policy.yaml", &yaml);

        let error = PolicyFilter::new(filter_config(path), None)
            .err()
            .unwrap_or_else(|| panic!("{header} must be refused"));

        assert!(error.to_string().contains(header), "the refusal must name {header}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_head_mode_admits_once_without_a_head_phase() {
    let limiters = HOST_LIMITERS.replace("{deny}", "{}");
    let route = "routes:\n  - llm: \"*\"\n    authorization: { pre_invocation: [allow] }\n";
    let own_identity = "    authentication: { replace_inherited: true, steps: [who] }\n";
    let gated = format!("{limiters}{route}");
    let deferred = format!("{limiters}{route}{own_identity}");
    for (kind, yaml) in [("test/step-gate", gated), ("test/step-defer", deferred)] {
        let (_dir, path, calls) = recorded_policy(kind, &yaml);
        let filter = PolicyFilter::new(filter_config(path), None).expect("the policy must load");
        assert!(filter.runs_request_head() && filter.repeats_request_head(), "{kind}");
        let req = request(Some("alice"));
        let mut ctx = context(&req);
        let mut body = Some(Bytes::from_static(COMPLETION.as_bytes()));

        let admitted = filter.on_request_body(&mut ctx, &mut body, true).await;
        let forwarded = filter.on_request(&mut ctx).await;

        assert!(matches!(admitted, Ok(FilterAction::BodyDone)), "{kind}: {admitted:?}");
        assert!(matches!(forwarded, Ok(FilterAction::Continue)), "{kind}: {forwarded:?}");
        assert_eq!(plugins(&calls), ["pre", "who", "post"], "{kind}: each stage runs once");
    }
}

// -----------------------------------------------------------------------------
// Bind steps
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_bind_step_sees_names_and_its_denial_hides_them() {
    let seen = register_bind_step("test/bind-deny", true);
    let policy = policy(&format!(
        "{}{LLM_ROUTE}    credential_bind: [quota]\n",
        bind_step("test/bind-deny")
    ));
    let req = caller_request(Method::POST);
    let mut ctx = context(&req);
    evaluate(&policy, &mut ctx, COMPLETION).await;
    publish(&mut ctx, openai("openai"));

    let rejection = refused(&policy, &mut ctx).await;

    assert_refusal(&rejection, "quota.exceeded", 429);
    assert_no_provider_key(&ctx);
    assert_eq!(*seen.lock().expect("calls"), ["openai_secret -> openai"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bind_step_loads_beside_metadata_only_response_rules() {
    let _seen = register_bind_step("test/bind-allow", false);
    let policy = policy(&format!(
        "{}routes:\n  - llm: \"*\"\n    assertions: {{ request: {{ credential: {{ allow: [openai_secret] }} }} }}\n    credential_bind: [quota]\n    authorization: {{ post_invocation: [\"require(authenticated)\"] }}\n",
        bind_step("test/bind-allow")
    ));
    assert!(
        policy.filter.response_context_engine().is_some(),
        "the response rule must load on its own engine"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delegator_registered_in_rust_may_write_any_header() {
    register_policy_plugin_factory("test/host-delegate", Arc::new(|| Box::new(DelegatorFactory)));
    let policy = policy(&format!(
        "plugins:\n  - {{ name: exchanger, kind: test/host-delegate }}\n{LLM_ROUTE}    authorization: {{ pre_invocation: [\"run(exchanger)\"] }}\n"
    ));

    assert!(policy.filter.may_write_request_header("x-delegated-token"));
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A loaded policy and the files it reads.
struct Policy {
    /// Holds the policy document and its secrets.
    _dir: TempDir,

    /// The filter under test.
    filter: PolicyFilter,
}

/// Build a filter over [`TABLE`] and `rest`.
fn policy(rest: &str) -> Policy {
    policy_over(TABLE, rest)
}

/// Build a filter over `table` and `rest`.
fn policy_over(table: &str, rest: &str) -> Policy {
    let dir = secrets_dir();
    let yaml = format!("{}{rest}", table.replace("{dir}", &dir.path().display().to_string()));
    let path = write(&dir, "policy.yaml", &yaml);
    let filter = PolicyFilter::new(filter_config(path), None).expect("the policy must load");
    Policy { _dir: dir, filter }
}

/// Build a filter over [`TABLE`] whose `http:` route allows the `OpenAI` credential, beside `rest`.
fn session_policy(rest: &str) -> Policy {
    policy(&format!("{rest}{}", HTTP_ROUTE.trim_start_matches("routes:\n")))
}

/// An opted-in policy that reads the caller's API key from `source`.
fn api_key_policy(dir: &TempDir, source: &str) -> String {
    let keys = write(
        dir,
        "keys.yaml",
        "keys:\n  - hash: \"sha256:4d692786b022a5d5a48381dcaf1e5e346366feb5579a1d699de2991d153b05f9\"\n    user: alice\n",
    );
    let table = TABLE.replace("{dir}", &dir.path().display().to_string());
    let authenticated = table.replace("global:\n", "global:\n  authentication: [api-keys]\n");
    format!(
        "{authenticated}plugins:
  - name: api-keys
    kind: identity/api-key
    hooks: [identity.resolve]
    on_error: fail
    capabilities: [read_headers, read_query]
    config:
      credential: {source}
      prefix: sk-test-
      provider: {{ kind: file, path: \"{keys}\", index: sha256 }}
      record_map: {{ subject: {{ id: user }} }}
{HTTP_ROUTE}"
    )
}

/// A directory holding both providers' keys.
fn secrets_dir() -> TempDir {
    let dir = TempDir::new().expect("temporary directory");
    write(&dir, "openai-provider/token", "sk-openai");
    write(&dir, "anthropic-provider/api-key", "sk-anthropic");
    dir
}

/// Write `contents` at `name` under `dir` and return the path.
fn write(dir: &TempDir, name: &str, contents: &str) -> String {
    let path = dir.path().join(name);
    let parent = path.parent().expect("a file has a parent");
    std::fs::create_dir_all(parent).expect("create the parent directory");
    std::fs::write(&path, contents).expect("write the file");
    path.display().to_string()
}

/// A request that carries one caller credential in every governed header.
fn caller_request(method: Method) -> crate::Request {
    let mut req = make_request(method, "/v1/chat/completions");
    for (name, value) in [
        ("authorization", "Bearer caller"),
        ("x-api-key", "caller-key"),
        ("x-goog-api-key", "caller-goog"),
    ] {
        req.headers
            .insert(HeaderName::from_static(name), HeaderValue::from_static(value));
    }
    req
}

/// A context whose state belongs to one policy instance.
fn context(req: &crate::Request) -> HttpFilterContext<'_> {
    let mut ctx = make_filter_context(req);
    ctx.current_filter_id = Some(0);
    ctx
}

/// A route without a credential plan counts only published decisions.
async fn record_no_plan_outcomes() {
    let no_plan = policy(&format!("{LLM_ROUTE}  - llm: \"gpt-*\"\n"));
    for decision in [Some(openai("openai")), Some(keyless("openai")), None] {
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);
        evaluate(&no_plan, &mut ctx, COMPLETION).await;
        if let Some(decision) = decision {
            let publisher = RouteDecisionPublisher::new();
            publisher.configure_credential_metric_clusters(vec!["openai".to_owned()]);
            publisher.publish(&mut ctx, decision).expect("one route decision");
        }
        let _action = no_plan.filter.on_request(&mut ctx).await.expect("bind must not error");
        assert_eq!(ctx.bound_credential_name(), None);
    }
}

/// Exercise completed binds, a plugin denial and a host refusal.
async fn record_bind_outcomes() {
    record_no_plan_outcomes().await;
    let _seen = register_bind_step("test/bind-deny-metric", true);
    let custom_deny = format!(
        "{}{LLM_ROUTE}    credential_bind: [quota]\n",
        bind_step("test/bind-deny-metric")
    );
    let optional = "routes:\n  - llm: \"*\"\n    assertions: { request: { credential: { allow: [openai_secret], allow_uncredentialed: true } } }\n";
    for (route, decision, selected, alias) in [
        (LLM_ROUTE, openai("openai"), None, Some("openai_secret")),
        (LLM_ROUTE, openai("openai"), Some("synthetic-caller-text"), None),
        (LLM_ROUTE, anthropic("anthropic"), None, None),
        (custom_deny.as_str(), openai("openai"), None, None),
        (optional, keyless("synthetic-caller-text"), None, None),
    ] {
        let policy = policy(route);
        let req = caller_request(Method::POST);
        let mut ctx = context(&req);
        evaluate(&policy, &mut ctx, COMPLETION).await;
        let publisher = RouteDecisionPublisher::new();
        publisher.configure_credential_metric_clusters(vec!["openai".to_owned(), "anthropic".to_owned()]);
        publisher.publish(&mut ctx, decision).expect("one route decision");
        if let Some(selected) = selected {
            ctx.cluster = Some(Arc::from(selected));
        }
        let _action = policy.filter.on_request(&mut ctx).await.expect("bind must not error");
        assert_eq!(ctx.bound_credential_name(), alias);
    }
}

/// One complete counter sample with a fixed count.
fn bind_sample(cluster: &str, secret: &str, outcome: &str) -> String {
    format!(r#"praxis_policy_credential_binds_total{{cluster="{cluster}",secret="{secret}",outcome="{outcome}"}} 1"#)
}

/// Evaluate the policy on a buffered body, as the pre-read does.
async fn evaluate(policy: &Policy, ctx: &mut HttpFilterContext<'_>, body: &str) {
    let mut body = Some(Bytes::copy_from_slice(body.as_bytes()));
    let action = policy
        .filter
        .on_request_body(ctx, &mut body, true)
        .await
        .expect("policy must decide");
    assert!(
        matches!(action, FilterAction::BodyDone),
        "policy must allow: {action:?}"
    );
}

/// Evaluate one classified `tools/call`.
async fn call_tool(policy: &Policy, ctx: &mut HttpFilterContext<'_>, id: &serde_json::Value, tool: &str) {
    for (key, value) in [("mcp.method", "tools/call"), ("mcp.name", tool)] {
        ctx.filter_metadata.insert(key, value).expect("the entry must fit");
    }
    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": tool, "arguments": {} },
    });
    evaluate(policy, ctx, &call.to_string()).await;
}

/// MCP messages that name no method: the server's stream, the end of a
/// session, and a client's result and error for a server request.
fn session_messages() -> Vec<(Method, Option<Bytes>)> {
    vec![
        (Method::GET, None),
        (Method::DELETE, None),
        (Method::DELETE, Some(Bytes::new())),
        (
            Method::POST,
            Some(Bytes::from_static(
                br#"{"jsonrpc":"2.0","id":"s-1","result":{"content":[]}}"#,
            )),
        ),
        (
            Method::POST,
            Some(Bytes::from_static(
                br#"{"jsonrpc":"2.0","id":4,"error":{"code":-1,"message":"no"}}"#,
            )),
        ),
    ]
}

/// Messages with no classified method that a tool call could hide in.
fn unclassified_messages() -> Vec<(Method, Option<&'static str>)> {
    vec![
        (Method::DELETE, Some("{}")),
        (
            Method::POST,
            Some(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#),
        ),
        (
            Method::POST,
            Some(r#"{"jsonrpc":"2.0","id":1,"result":{},"method":"tools/call"}"#),
        ),
        (Method::POST, Some(r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{}}"#)),
        (Method::POST, Some(r#"{"jsonrpc":"2.0","id":null,"result":{}}"#)),
        (Method::POST, Some(r#"{"jsonrpc":"2.0","id":1,"id":2,"result":{}}"#)),
        (Method::POST, Some(r#"[{"jsonrpc":"2.0","id":1,"result":{}}]"#)),
        (Method::POST, Some(r#"{"jsonrpc":"1.0","id":1,"result":{}}"#)),
        (
            Method::POST,
            Some(r#"{"jsonrpc":"2.0","id":1,"result":{},"Method":"tools/call"}"#),
        ),
        (
            Method::POST,
            Some(r#"{"jsonrpc":"2.0","id":1,"result":{},"params":{"name":"echo"}}"#),
        ),
        (
            Method::POST,
            Some(r#"{"jsonrpc":"2.0","id":1,"result":{},"model":"gpt-4o","messages":[]}"#),
        ),
        (Method::PUT, Some(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#)),
    ]
}

/// Run the policy's body phase on a classifier-less request carrying `body`.
async fn judge(policy: &Policy, ctx: &mut HttpFilterContext<'_>, body: Option<Bytes>) -> FilterAction {
    let mut body = body;
    policy
        .filter
        .on_request_body(ctx, &mut body, true)
        .await
        .expect("policy must decide")
}

/// Evaluate one classified MCP method that names no entity.
async fn call_session_method(
    policy: &Policy,
    ctx: &mut HttpFilterContext<'_>,
    method: &str,
    id: Option<&serde_json::Value>,
) {
    ctx.filter_metadata
        .insert("mcp.method", method)
        .expect("the entry must fit");
    let mut envelope = serde_json::Map::new();
    envelope.insert("jsonrpc".to_owned(), "2.0".into());
    envelope.insert("method".to_owned(), method.into());
    envelope.insert("params".to_owned(), serde_json::json!({}));
    if let Some(id) = id {
        envelope.insert("id".to_owned(), id.clone());
    }
    let envelope = serde_json::Value::Object(envelope);
    evaluate(policy, ctx, &envelope.to_string()).await;
}

/// The rejection `on_request` must return.
async fn refused(policy: &Policy, ctx: &mut HttpFilterContext<'_>) -> Rejection {
    match policy.filter.on_request(ctx).await.expect("a denial is not an error") {
        FilterAction::Reject(rejection) => rejection,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// Publish `decision` as a router ahead of the policy would.
fn publish(ctx: &mut HttpFilterContext<'_>, decision: RouteDecision) {
    RouteDecisionPublisher::new()
        .publish(ctx, decision)
        .expect("one publication per request");
}

/// A decision for `cluster` that needs the `OpenAI` credential.
fn openai(cluster: &str) -> RouteDecision {
    keyed(cluster, ("openai-provider", "token"), CredentialStrategy::Bearer)
}

/// A decision for `cluster` that needs the `Anthropic` credential.
fn anthropic(cluster: &str) -> RouteDecision {
    keyed(cluster, ("anthropic-provider", "api-key"), CredentialStrategy::ApiKey)
}

/// A decision that names a Secret no mapping row declares.
fn undeclared() -> RouteDecision {
    keyed("openai", ("other-provider", "token"), CredentialStrategy::Bearer)
}

/// A decision for `cluster` that needs the Secret `(name, key)`.
fn keyed(cluster: &str, (name, key): (&str, &str), strategy: CredentialStrategy) -> RouteDecision {
    let reference = CredentialReference::kubernetes_secret(name, "grid", key).expect("a valid reference");
    let credential = CredentialRequirement::required(reference, strategy);
    RouteDecision::new("test_router", cluster, "candidate", credential).expect("a valid decision")
}

/// A decision for `cluster` that needs no credential.
fn keyless(cluster: &str) -> RouteDecision {
    RouteDecision::new("test_router", cluster, "candidate", CredentialRequirement::NotRequired)
        .expect("a valid decision")
}

/// The header the `OpenAI` credential is sent in.
fn bearer() -> (String, String) {
    ("authorization".to_owned(), "Bearer sk-openai".to_owned())
}

/// Every governed header the upstream would receive, sorted by name.
fn credentials_sent(ctx: &HttpFilterContext<'_>) -> Vec<(String, String)> {
    let mut headers = ctx.request.headers.clone();
    for name in &ctx.request_headers_to_remove {
        headers.remove(name);
    }
    for (name, value) in &ctx.request_headers_to_set {
        headers.insert(name.clone(), value.clone());
    }
    // The header-phase log is applied after the grouped queues, then the adds.
    for mutation in &ctx.request_header_mutations {
        mutation.apply_to(&mut headers);
    }
    for (name, value) in &ctx.extra_request_headers {
        TrustedHeaderMutation::Add(name.parse().expect("a header name"), value.clone()).apply_to(&mut headers);
    }
    [
        "authorization",
        "cookie",
        "x-api-key",
        "x-gateway-key",
        "x-goog-api-key",
    ]
    .into_iter()
    .flat_map(|name| headers.get_all(name).iter().map(move |value| (name, value)))
    .map(|(name, value)| (name.to_owned(), value.to_str().expect("visible ASCII").to_owned()))
    .collect()
}

/// Assert no provider credential was queued.
fn assert_no_provider_key(ctx: &HttpFilterContext<'_>) {
    let sent = credentials_sent(ctx);
    assert!(
        sent.iter().all(|(_, value)| !value.contains("sk-")),
        "no provider credential may be set: {sent:?}"
    );
}

/// Assert a denial's code and status, and that it names no credential.
fn assert_refusal(rejection: &Rejection, code: &str, status: u16) {
    assert_eq!(rejection.status, status, "{code}");
    let header = rejection
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("x-policy-violation"))
        .map(|(_, value)| value.as_str());
    assert_eq!(header, Some(code));
    let body = body_text(rejection);
    for private in [
        "provider/",
        "openai-provider",
        "anthropic-provider",
        "other-provider",
        "_secret",
        "grid",
        "sk-",
    ] {
        assert!(!body.contains(private), "{code} reveals {private}: {body}");
    }
}

/// A rejection's body as text.
fn body_text(rejection: &Rejection) -> String {
    String::from_utf8_lossy(rejection.body.as_deref().unwrap_or_default()).into_owned()
}

/// A rejection's body as JSON.
fn parsed_body(rejection: &Rejection) -> serde_json::Value {
    serde_json::from_str(&body_text(rejection)).expect("a JSON body")
}

/// The plugin block that declares the `quota` bind step under `kind`.
fn bind_step(kind: &str) -> String {
    format!(
        "plugins:\n  - {{ name: quota, kind: {kind}, hooks: [credential.bind], mode: concurrent, on_error: fail }}\n"
    )
}

/// Register a bind step under `kind`, returning what its calls see.
fn register_bind_step(kind: &'static str, deny: bool) -> Arc<Mutex<Vec<String>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::clone(&seen);
    register_policy_plugin_factory(
        kind,
        Arc::new(move || {
            Box::new(QuotaFactory {
                calls: Arc::clone(&calls),
                deny,
            })
        }),
    );
    seen
}

/// Builds [`Quota`] steps that share one record.
struct QuotaFactory {
    /// Shared call record.
    calls: Arc<Mutex<Vec<String>>>,

    /// Whether the steps deny.
    deny: bool,
}

impl PluginFactory for QuotaFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(Quota {
            calls: Arc::clone(&self.calls),
            cfg: config.clone(),
            deny: self.deny,
        });
        let handler: Arc<dyn AnyHookHandler> =
            Arc::new(TypedHandlerAdapter::<CredentialBindHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![(HOOK_CREDENTIAL_BIND, handler)],
        })
    }
}

/// A bind step that records each question.
struct Quota {
    /// Shared call record.
    calls: Arc<Mutex<Vec<String>>>,

    /// Plugin config.
    cfg: PluginConfig,

    /// Whether to deny.
    deny: bool,
}

impl Plugin for Quota {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<CredentialBindHook> for Quota {
    async fn handle(
        &self,
        payload: &CredentialBindRequest,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<CredentialBindRequest> {
        let call = format!("{} -> {}", payload.secret(), payload.destination());
        self.calls.lock().expect("calls").push(call);
        if !self.deny {
            return PluginResult::allow();
        }
        let details = [("http.status".to_owned(), serde_json::json!(429))].into();
        PluginResult::deny(PluginViolation::new("quota.exceeded", "openai_secret is used up").with_details(details))
    }
}

/// Builds a [`Delegator`] that registers its hook in Rust, with no `hooks:`.
struct DelegatorFactory;

impl PluginFactory for DelegatorFactory {
    fn create(&self, config: &PluginConfig) -> Result<PluginInstance, Box<PluginError>> {
        let plugin = Arc::new(Delegator { cfg: config.clone() });
        let handler: Arc<dyn AnyHookHandler> =
            Arc::new(TypedHandlerAdapter::<TokenDelegateHook, _>::new(Arc::clone(&plugin)));
        Ok(PluginInstance {
            plugin,
            handlers: vec![(HOOK_TOKEN_DELEGATE, handler)],
        })
    }
}

/// A delegator that mints nothing.
struct Delegator {
    /// Plugin config.
    cfg: PluginConfig,
}

impl Plugin for Delegator {
    fn config(&self) -> &PluginConfig {
        &self.cfg
    }
}

impl HookHandler<TokenDelegateHook> for Delegator {
    async fn handle(
        &self,
        _payload: &DelegationPayload,
        _extensions: &Extensions,
        _ctx: &mut PluginContext,
    ) -> PluginResult<DelegationPayload> {
        PluginResult::allow()
    }
}
