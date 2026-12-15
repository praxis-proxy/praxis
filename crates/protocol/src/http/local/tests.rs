// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Instrumented contract tests use the production coordinator and real hooks.

#![expect(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::significant_drop_tightening,
    reason = "contract test setup and assertions"
)]

#[path = "../../../examples/local_http/context.rs"]
mod context;
#[path = "../../../examples/local_http/handler.rs"]
mod example_handler;
mod support;

use praxis_filter::local_http::*;
use support::*;

use super::*;

#[tokio::test]
async fn unmatched_requests_use_ordinary_proxy_processing() {
    for (method, path) in [
        (http::Method::POST, "/other?path=/files"),
        (http::Method::POST, "/filestore"),
        (http::Method::GET, "/files"),
        (http::Method::HEAD, "/files/child"),
    ] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.routes.first_mut().unwrap().methods = LocalMethods::Explicit(vec![http::Method::POST]);
        let pipeline = pipeline(vec![owner, Fixture::routing(state.clone())]);
        let request = praxis_filter::Request {
            method,
            uri: path.parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        assert!(LocalExchange::claim(&pipeline, &mut ctx).is_none());
        ctx.rewritten_path = Some("/files".into());
        assert!(matches!(
            pipeline.execute_http_request_head(&mut ctx).await.unwrap(),
            praxis_filter::FilterAction::Continue
        ));
        assert!(matches!(
            pipeline.execute_http_request(&mut ctx).await.unwrap(),
            praxis_filter::FilterAction::Continue
        ));
        assert!(matches!(
            pipeline.execute_http_response(&mut ctx).await.unwrap(),
            praxis_filter::FilterAction::Continue
        ));
        assert_eq!(
            state.events(),
            [
                "head:owner",
                "head:routing",
                "request:owner",
                "request:routing",
                "response:routing",
                "response:owner",
            ]
        );
        let observed = state.inner.lock().unwrap();
        assert_eq!(observed.upstream_connections, 1);
        assert_eq!(observed.forwarded_bytes, 4);
    }
}

#[tokio::test]
async fn matching_or_claimed_requests_cannot_enter_ordinary_proxy_processing() {
    let state = State::default();
    let local = pipeline(vec![Fixture::owner(state.clone()), Fixture::routing(state.clone())]);
    let proxy = pipeline(vec![Fixture::routing(state.clone())]);
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files/child?ignored=1".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    for claimed in [false, true] {
        let mut ctx = context::context(&request, &local);
        let pipeline = if claimed {
            drop(LocalExchange::claim(&local, &mut ctx).unwrap());
            &proxy
        } else {
            &local
        };
        ctx.rewritten_path = Some("/other".into());
        assert!(matches!(pipeline.execute_http_request_head(&mut ctx).await.unwrap(),
                praxis_filter::FilterAction::Reject(rejection) if rejection.status == 500));
        assert!(matches!(pipeline.execute_http_request(&mut ctx).await.unwrap(),
                praxis_filter::FilterAction::Reject(rejection) if rejection.status == 500));
        assert!(
            state.events().is_empty(),
            "local ownership must prevent all proxy hooks"
        );
    }
}

/// A catch-all local route matches URI paths, including absolute-form paths.
#[tokio::test]
async fn root_local_route_leaves_non_path_targets_to_ordinary_processing() {
    let mut owner = Fixture::owner(State::default());
    owner.routes.first_mut().unwrap().path = LocalPath::SegmentPrefix("/".into());
    let pipeline = pipeline(vec![owner]);
    for (method, target, matches_path) in [
        (http::Method::OPTIONS, "*", false),
        (http::Method::CONNECT, "example.test:443", false),
        (http::Method::OPTIONS, "/", true),
        (http::Method::GET, "http://example.test/files", true),
    ] {
        let request = praxis_filter::Request {
            method,
            uri: target.parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        let action = pipeline.execute_http_request_head(&mut ctx).await.unwrap();
        assert_eq!(matches!(action, praxis_filter::FilterAction::Continue), !matches_path);
        assert_eq!(
            LocalExchange::claim(&pipeline, &mut ctx).is_some(),
            matches_path,
            "{target}"
        );
    }
}

#[tokio::test]
async fn claim_policies_and_response_chunks_have_ordered_pairing() {
    let state = State::default();
    let owner = Fixture::owner(state.clone());
    let pipeline = pipeline(vec![
        Fixture::policy("before", state.clone()),
        owner,
        Fixture::routing(state.clone()),
        Fixture::policy("after", state.clone()),
    ]);
    let result = run(
        &pipeline,
        &state,
        Input::bytes(8),
        "/files?ignored=1",
        http::Method::POST,
    )
    .await;
    assert_eq!(result.status, 200);
    assert_eq!(
        state.events(),
        vec![
            "head:before",
            "head:owner",
            "head:after",
            "request:before",
            "request:owner",
            "request:after",
            "factory",
            "handler",
            "accept",
            "read",
            "read",
            "response:after",
            "response:owner",
            "response:before",
            "source",
            "chunk:after",
            "chunk:owner",
            "chunk:before",
            "headers",
            "write",
            "source",
            "chunk:after",
            "chunk:owner",
            "chunk:before",
            "finish",
            "finalize",
            "complete"
        ]
    );
    assert_complete(&state, 1);
    assert_eq!(result.request_bytes, 8);
    assert_eq!(result.response_bytes, 4);
}

#[tokio::test]
async fn response_body_conditions_use_the_same_headers_for_chunks_and_eof() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.response_bytes = 65_537;
    owner
        .response_headers
        .insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("65537"));
    let mut policy = Fixture::policy("conditional", state.clone());
    policy.behavior = Behavior::ExpandBody;
    let registry = registry(vec![owner, policy]);
    let mut entries = serde_yaml::from_str::<Vec<praxis_filter::FilterEntry>>(
        "
- filter: owner
- filter: conditional
  response_conditions:
    - when:
        headers_present: [content-length]
",
    )
    .unwrap();
    let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;

    assert_eq!(result.outcome, LocalOutcome::Completed);
    assert_eq!(
        result.response_bytes, 16,
        "the policy expands both chunks to eight bytes"
    );
    assert_eq!(
        state
            .events()
            .iter()
            .filter(|event| *event == "chunk:conditional")
            .count(),
        3,
        "the policy runs for both chunks and EOF"
    );
    let inner = state.inner.lock().unwrap();
    let (_, headers) = inner.head.as_ref().unwrap();
    assert!(!headers.contains_key(http::header::CONTENT_LENGTH));
}

#[tokio::test]
async fn streamed_source_and_paired_policies_exchange_extensions_through_completion() {
    for (kind, method, behavior, expected) in [
        (
            HandlerKind::Consume,
            http::Method::POST,
            Behavior::Pass,
            vec!["source", "head", "pull", "chunk", "pull", "eof"],
        ),
        (
            HandlerKind::Consume,
            http::Method::HEAD,
            Behavior::Pass,
            vec!["source", "head", "suppress"],
        ),
        (
            HandlerKind::SourceErrorBefore,
            http::Method::POST,
            Behavior::Pass,
            vec!["source", "head", "pull", "cancel"],
        ),
        (
            HandlerKind::SourceErrorAfter,
            http::Method::POST,
            Behavior::Pass,
            vec!["source", "head", "pull", "chunk", "pull", "cancel"],
        ),
        (
            HandlerKind::Consume,
            http::Method::POST,
            Behavior::RejectResponse,
            vec!["source", "head", "cancel", "eof"],
        ),
    ] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        owner.source_extensions = true;
        let mut replacement = Fixture::policy("replacement", state.clone());
        replacement.behavior = behavior;
        let mut policy = Fixture::policy("extensions", state.clone());
        policy.behavior = Behavior::Extensions;
        let pipeline = pipeline(vec![owner, replacement, policy]);
        run(&pipeline, &state, Input::bytes(1), "/files", method).await;
        assert_eq!(state.inner.lock().unwrap().completion_extensions, expected, "{kind:?}");
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn source_owned_extensions_keep_reentrant_local_claims_fail_closed() {
    for behavior in [Behavior::ReclaimResponse, Behavior::ReclaimBody] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.source_extensions = true;
        let mut policy = Fixture::policy("reentrant", state.clone());
        policy.behavior = behavior;
        let pipeline = pipeline(vec![owner, policy]);
        state.inner.lock().unwrap().pipeline = Some(Arc::downgrade(&pipeline));
        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
        assert_eq!(result.status, 500, "{behavior:?}");
        assert_eq!(
            state.inner.lock().unwrap().completion_extensions,
            if matches!(behavior, Behavior::ReclaimBody) {
                vec!["source", "pull", "reclaim", "cancel"]
            } else {
                vec!["source", "reclaim", "cancel"]
            }
        );
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn cancelled_response_hooks_return_extension_updates_to_the_source() {
    for (behavior, waiting, expected, committed) in [
        (
            Behavior::WaitResponse,
            "response:waiting",
            &["source", "head", "cancel"][..],
            false,
        ),
        (
            Behavior::WaitResponseBody { end_of_stream: false },
            "body:waiting",
            &["source", "head", "pull", "chunk", "cancel"],
            false,
        ),
        (
            Behavior::WaitResponseBody { end_of_stream: true },
            "body:waiting",
            &["source", "head", "pull", "chunk", "pull", "eof", "cancel"],
            true,
        ),
    ] {
        Box::pin(assert_cancelled_response_hook(behavior, waiting, expected, committed)).await;
    }
}

async fn assert_cancelled_response_hook(behavior: Behavior, waiting: &str, expected: &[&str], committed: bool) {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.source_extensions = true;
    let mut policy = Fixture::policy("waiting", state.clone());
    policy.behavior = behavior;
    let pipeline = pipeline(vec![owner, policy]);
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    ctx.response_header = Some(&mut head);
    praxis_filter::mark_access_record_emitted(&mut ctx);
    let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
    let cancellation = exchange.cancellation();
    let mut transport = Transport {
        state: state.clone(),
        input: Input::bytes(1),
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        tokio::join!(exchange.run(&mut ctx, &mut transport), async {
            while !state.events().iter().any(|event| event == waiting) {
                tokio::task::yield_now().await;
            }
            cancellation.cancel();
        })
    })
    .await
    .unwrap();
    assert_eq!(result.outcome, LocalOutcome::Cancelled, "{behavior:?}");
    assert_eq!(result.committed, committed, "{behavior:?}");
    assert_eq!(
        state.inner.lock().unwrap().completion_extensions,
        expected,
        "{behavior:?}"
    );
    assert!(ctx.extensions.get::<LocalHttpActive>().is_some());
    assert!(praxis_filter::access_record_already_emitted(&ctx));
    assert_eq!(ctx.current_filter_id, None);
    assert_complete(&state, 1);
}

#[tokio::test]
async fn later_denial_never_constructs_handler_or_accepts_body() {
    for behavior in [
        Behavior::RejectRequest,
        Behavior::ErrorRequest,
        Behavior::TerminalRequest,
        Behavior::RejectHead,
    ] {
        let state = State::default();
        let mut later = Fixture::policy("later", state.clone());
        later.behavior = behavior;
        let pipeline = pipeline(vec![Fixture::owner(state.clone()), later]);
        let result = run(&pipeline, &state, Input::bytes(8), "/files", http::Method::POST).await;
        assert_eq!(
            result.status,
            if matches!(behavior, Behavior::RejectRequest | Behavior::RejectHead) {
                403
            } else {
                500
            }
        );
        assert!(
            !state
                .events()
                .iter()
                .any(|event| event == "factory" || event == "handler" || event == "accept" || event == "read")
        );
        assert_complete(&state, 0);
    }
}

#[tokio::test]
async fn handler_and_factory_errors_are_local_and_response_filtered() {
    for kind in [HandlerKind::Error, HandlerKind::FactoryError] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        let pipeline = pipeline(vec![
            Fixture::policy("before", state.clone()),
            owner,
            Fixture::policy("after", state.clone()),
        ]);
        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
        assert_eq!(result.status, 500);
        assert!(state.events().contains(&"response:after".into()));
        assert_complete(&state, usize::from(kind != HandlerKind::FactoryError));
    }
}

#[tokio::test]
async fn local_failures_log_error_route_and_outcome() {
    use tracing::instrument::WithSubscriber as _;

    for (kind, error, level, status) in [
        (HandlerKind::FactoryError, "factory failed", "ERROR", 500),
        (HandlerKind::Error, "handler failed", "WARN", 500),
        (HandlerKind::SwallowRead, "request read failed", "WARN", 500),
        (HandlerKind::SourceErrorBefore, "source failed", "WARN", 500),
        (HandlerKind::SourceErrorAfter, "source failed", "WARN", 200),
        (HandlerKind::Consume, "disconnected", "WARN", 200),
    ] {
        let state = State::default();
        if kind == HandlerKind::SwallowRead {
            state.inner.lock().unwrap().fail_read = true;
        }
        if kind == HandlerKind::Consume {
            state.inner.lock().unwrap().write_mode = WriteMode::Disconnected;
        }
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        let pipeline = pipeline(vec![owner]);
        let output = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.reopen().unwrap())
            .finish();

        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST)
            .with_subscriber(subscriber)
            .await;

        assert_eq!(result.status, status, "{kind:?}");
        assert_eq!(result.outcome, LocalOutcome::Failed, "{kind:?}");
        if status == 500 {
            assert!(
                !state.events().contains(&"write".into()),
                "{kind:?} wrote an error body"
            );
        }
        let logs = std::fs::read_to_string(output.path()).unwrap();
        assert!(
            logs.lines().any(|line| {
                let event: serde_json::Value = serde_json::from_str(line).unwrap();
                event.get("level").and_then(serde_json::Value::as_str) == Some(level)
                    && event.pointer("/fields/error").and_then(serde_json::Value::as_str) == Some(error)
                    && event.pointer("/fields/route_id").and_then(serde_json::Value::as_str) == Some("files")
                    && event.pointer("/fields/outcome").and_then(serde_json::Value::as_str) == Some("Failed")
            }),
            "{kind:?} logged {logs}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn response_rejection_replaces_without_restarting_or_losing_earlier_headers() {
    let state = State::default();
    state.inner.lock().unwrap().block_source_cancel = true;
    let mut later = Fixture::policy("later", state.clone());
    later.behavior = Behavior::RejectResponse;
    let pipeline = pipeline(vec![
        Fixture::policy("before", state.clone()),
        Fixture::owner(state.clone()),
        later,
    ]);
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST),
    )
    .await
    .unwrap();
    assert_eq!(started.elapsed(), std::time::Duration::from_secs(1));
    assert_eq!(result.status, 451);
    assert_eq!(result.outcome, LocalOutcome::PolicyDenied);
    assert_eq!(
        state.events().iter().filter(|event| *event == "response:later").count(),
        1
    );
    let inner = state.inner.lock().unwrap();
    assert_eq!(inner.source_cancels, 1);
    assert_eq!(inner.source_cancel_completions, 0);
    assert_eq!(inner.finalizations, [LocalOutcome::PolicyDenied]);
    drop(inner);
    assert_complete(&state, 1);
}

#[tokio::test]
async fn response_add_replays_only_policy_cookies_on_replacement() {
    for (kind, denied, status) in [
        (HandlerKind::Consume, false, 200),
        (HandlerKind::Consume, true, 451),
        (HandlerKind::SourceErrorBefore, false, 500),
    ] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        for value in ["session=handler", "policy=value"] {
            owner
                .response_headers
                .append(http::header::SET_COOKIE, http::HeaderValue::from_static(value));
        }
        let mut denial = Fixture::policy("denial", state.clone());
        denial.behavior = Behavior::RejectResponse;
        denial
            .rejection_headers
            .insert(http::header::SET_COOKIE, http::HeaderValue::from_static("denial=value"));
        let registry = registry(vec![owner, denial]);
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
            "
- filter: owner
- filter: headers
  response_add:
    - name: Set-Cookie
      value: policy=value
    - name: Set-Cookie
      value: policy=value
",
        )
        .unwrap();
        if denied {
            entries.insert(0, serde_yaml::from_str("filter: denial").unwrap());
        }
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
        assert_eq!(result.status, status);
        let observed = state.inner.lock().unwrap();
        let (_, headers) = observed.head.as_ref().unwrap();
        let cookies = headers.get_all(http::header::SET_COOKIE).iter().collect::<Vec<_>>();
        let mut expected = match status {
            200 => vec!["session=handler", "policy=value"],
            451 => vec!["denial=value"],
            _ => vec![],
        };
        expected.extend(["policy=value", "policy=value"]);
        assert_eq!(cookies, expected, "only appended policy values survive replacement");
        drop(observed);
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn external_policy_header_effects_survive_denial_and_precommit_replacements() {
    for kind in [HandlerKind::Consume, HandlerKind::SourceErrorBefore] {
        let state = State::default();
        let mut policy = Fixture::policy("security", state.clone());
        policy.behavior = Behavior::RecordResponseHeaders;
        policy
            .response_headers
            .insert(http::header::X_FRAME_OPTIONS, http::HeaderValue::from_static("DENY"));
        for value in ["one", "two"] {
            policy
                .response_headers
                .append("x-policy", http::HeaderValue::from_static(value));
        }
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        owner.response_headers = policy.response_headers.clone();
        owner.source_extensions = true;
        owner
            .response_headers
            .insert("x-service-secret", http::HeaderValue::from_static("private"));
        let mut fixtures = vec![owner, policy];
        if kind == HandlerKind::Consume {
            let mut denial = Fixture::policy("denial", state.clone());
            denial.behavior = Behavior::RejectResponse;
            for (name, value) in [
                ("x-frame-options", "SAMEORIGIN"),
                ("set-cookie", "denial=value"),
                ("x-policy", "denial"),
            ] {
                denial.rejection_headers.insert(
                    http::header::HeaderName::from_static(name),
                    http::HeaderValue::from_static(value),
                );
            }
            fixtures.insert(0, denial);
        }
        let pipeline = pipeline(fixtures);
        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
        assert_eq!(result.status, if kind == HandlerKind::Consume { 451 } else { 500 });
        let observed = state.inner.lock().unwrap();
        let (_, headers) = observed.head.as_ref().unwrap();
        assert_eq!(headers.get(http::header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert!(!headers.contains_key(http::header::SET_COOKIE));
        assert!(!headers.contains_key("x-service-secret"));
        assert_eq!(
            headers.get_all("x-policy").iter().collect::<Vec<_>>(),
            ["one", "two"],
            "all values of an explicitly written field must survive together"
        );
        drop(observed);
        assert_eq!(
            state
                .events()
                .iter()
                .filter(|event| *event == "response:security")
                .count(),
            1,
            "replacement must not rerun the policy"
        );
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn generated_512_mib_stream_is_bounded_and_ignores_global_buffer_ceilings() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.handler = HandlerKind::ObserveRequestChunks;
    owner.response_bytes = 536_870_912;
    let mut pipeline = build(vec![owner]);
    pipeline
        .apply_body_limits(Some(10_485_760), Some(10_485_760), false)
        .unwrap();
    assert_eq!(pipeline.request_body_ceiling(), Some(10_485_760));
    assert_eq!(praxis_core::config::ABSOLUTE_MAX_BODY_BYTES, 67_108_864);
    let pipeline = Arc::new(pipeline);
    let result = run(
        &pipeline,
        &state,
        Input::generated(536_870_912),
        "/files",
        http::Method::POST,
    )
    .await;
    assert_eq!(result.outcome, LocalOutcome::Completed);
    assert_eq!(result.request_bytes, 536_870_912);
    assert_eq!(result.response_bytes, 536_870_912);
    let inner = state.inner.lock().unwrap();
    assert_eq!(inner.max_chunk, 65_536);
    assert_eq!(inner.completions, 1);
    let body_events = inner
        .events
        .iter()
        .map(String::as_str)
        .filter(|event| *event == "read" || *event == "request-chunk")
        .collect::<Vec<_>>();
    assert_eq!(body_events.first(), Some(&"read"));
    assert_eq!(body_events.last(), Some(&"read"));
    assert!(
        body_events
            .windows(2)
            .all(|pair| { pair == ["read", "request-chunk"] || pair == ["request-chunk", "read"] }),
        "the handler must receive each chunk before the transport reads the next"
    );
}

#[tokio::test]
async fn request_limit_rejects_unread_tail_above_transport_chunk_boundary() {
    for (input, status, outcome, eof) in [
        (65_536, 200, LocalOutcome::Completed, true),
        (65_537, 413, LocalOutcome::LimitExceeded, false),
    ] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = HandlerKind::ObserveRequestChunks;
        owner.routes.first_mut().unwrap().request_limit = 65_536;
        let pipeline = pipeline(vec![owner]);
        let result = run(&pipeline, &state, Input::bytes(input), "/files", http::Method::POST).await;
        assert_eq!(result.status, status, "request size: {input}");
        assert_eq!(result.outcome, outcome);
        assert_eq!(result.request_bytes, 65_536);
        assert_eq!(result.request_eof, eof);
        assert_eq!(
            state.events().iter().filter(|event| *event == "request-chunk").count(),
            1,
            "the oversized tail must not reach the handler"
        );
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn exact_limit_and_plus_one_are_enforced_before_handoff_and_after_filtering() {
    for input in [8, 9] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.routes.get_mut(0).unwrap().request_limit = 8;
        let pipeline = pipeline(vec![owner]);
        let result = run(&pipeline, &state, Input::bytes(input), "/files", http::Method::POST).await;
        assert_eq!(result.status, if input == 8 { 200 } else { 413 });
        assert_complete(&state, 1);
    }
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.routes.get_mut(0).unwrap().response_limit = 4;
    let mut expand = Fixture::policy("expand", state.clone());
    expand.behavior = Behavior::ExpandBody;
    let pipeline = pipeline(vec![owner, expand]);
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.status, 500);
    assert_eq!(result.outcome, LocalOutcome::LimitExceeded);
    assert_eq!(result.response_bytes, 0);
}

#[test]
fn counter_overflow_is_a_sticky_limit_violation() {
    let mut counter = LocalByteCounter::new(u64::MAX);
    counter.add(u64::MAX).unwrap();
    assert!(counter.add(1).is_err());
    assert_eq!(counter.total(), u64::MAX);
}

#[tokio::test(start_paused = true)]
async fn source_failure_before_and_after_commit_has_no_second_head() {
    for kind in [HandlerKind::SourceErrorBefore, HandlerKind::SourceErrorAfter] {
        let state = State::default();
        state.inner.lock().unwrap().block_source_cancel = true;
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        let pipeline = pipeline(vec![owner]);
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST),
        )
        .await
        .unwrap();
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(1), "{kind:?}");
        assert_eq!(result.outcome, LocalOutcome::Failed);
        assert_eq!(
            result.status,
            if kind == HandlerKind::SourceErrorBefore {
                500
            } else {
                200
            }
        );
        assert_eq!(state.events().iter().filter(|event| *event == "headers").count(), 1);
        assert_eq!(
            state.events().contains(&"abort".into()),
            kind == HandlerKind::SourceErrorAfter
        );
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.source_cancels, 1);
        assert_eq!(inner.source_cancel_completions, 0);
        assert_eq!(inner.finalizations, [LocalOutcome::Failed]);
        drop(inner);
        assert_complete(&state, 1);
    }
}

/// An empty payload passes through body hooks without producing a transport write.
#[tokio::test]
async fn empty_response_chunk_preserves_later_data_and_eof() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.handler = HandlerKind::EmptyChunkFirst;
    owner.behavior = Behavior::Extensions;
    owner.source_extensions = true;
    let pipeline = pipeline(vec![owner]);
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;

    assert_eq!(result.outcome, LocalOutcome::Completed);
    assert_eq!(result.response_bytes, 4);
    let events = state.events();
    assert_eq!(events.iter().filter(|event| *event == "write").count(), 1);
    assert!(events.contains(&"finish".into()));
    assert_eq!(
        state.inner.lock().unwrap().completion_extensions,
        ["source", "head", "pull", "chunk", "pull", "chunk", "pull", "eof"]
    );
    assert_complete(&state, 1);
}

/// Faults before response preparation and during commitment complete once.
#[tokio::test]
async fn transport_failures_finish_once_without_replacing_committed_headers() {
    for fault in [
        TransportFailure::AcceptBody,
        TransportFailure::WriteHead,
        TransportFailure::Finish,
    ] {
        let state = State::default();
        state.inner.lock().unwrap().transport_failure = Some(fault);
        let pipeline = pipeline(vec![Fixture::owner(state.clone())]);
        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;

        let request_failed = fault == TransportFailure::AcceptBody;
        let status = if request_failed { 500 } else { 200 };
        assert_eq!(result.status, status, "{fault:?}");
        assert_eq!(result.outcome, LocalOutcome::Failed, "{fault:?}");
        assert!(result.committed, "{fault:?}");
        assert_eq!(result.request_eof, !request_failed, "{fault:?}");
        assert_eq!(
            result.response_bytes,
            if fault == TransportFailure::Finish { 4 } else { 0 }
        );
        let expected_io: &[&str] = match fault {
            TransportFailure::AcceptBody => &["accept", "headers", "finish", "finalize", "complete"],
            TransportFailure::WriteHead => &["accept", "read", "read", "headers", "abort", "finalize", "complete"],
            TransportFailure::Finish => &[
                "accept", "read", "read", "headers", "write", "finish", "abort", "finalize", "complete",
            ],
        };
        let events = state.events();
        let io: Vec<_> = events
            .iter()
            .map(String::as_str)
            .filter(|event| {
                matches!(
                    *event,
                    "accept" | "read" | "headers" | "write" | "finish" | "abort" | "finalize" | "complete"
                )
            })
            .collect();
        assert_eq!(io, expected_io, "{fault:?}");
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.head.as_ref().unwrap().0, status, "{fault:?}");
        assert_eq!(inner.reusable, request_failed.then_some(false), "{fault:?}");
        assert_eq!(
            inner.source_cancel_completions,
            usize::from(!request_failed),
            "{fault:?}"
        );
        assert_eq!(inner.finalizations, [LocalOutcome::Failed], "{fault:?}");
        drop(inner);
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn cancelled_header_write_remains_committed_for_normal_and_fallback_responses() {
    for (kind, status) in [(HandlerKind::Consume, 200), (HandlerKind::SourceErrorBefore, 500)] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        let pipeline = pipeline(vec![owner]);
        let request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        state.inner.lock().unwrap().cancel_on_head_write = Some(exchange.cancellation());
        let mut transport = Transport {
            state: state.clone(),
            input: Input::bytes(1),
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            exchange.run(&mut ctx, &mut transport),
        )
        .await
        .unwrap();

        assert_eq!(result.outcome, LocalOutcome::Cancelled, "{kind:?}");
        assert_eq!(result.status, status, "{kind:?}");
        assert!(result.committed, "a started write may have partially succeeded");
        assert_eq!(result.response_bytes, 0, "{kind:?}");
        assert!(
            state
                .events()
                .ends_with(&["headers".into(), "abort".into(), "finalize".into(), "complete".into()]),
            "{kind:?}"
        );
        assert_complete(&state, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_transport_abort_allows_managed_completion() {
    use std::time::Duration;

    let state = State::default();
    {
        let mut observed = state.inner.lock().unwrap();
        observed.write_mode = WriteMode::Disconnected;
        observed.abort_delay = Some(Duration::from_secs(10));
    }
    let mut owner = Fixture::owner(state.clone());
    owner.source_extensions = true;
    let pipeline = pipeline(vec![owner]);

    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST),
    )
    .await
    .unwrap();

    assert_eq!(started.elapsed(), Duration::from_secs(1));
    assert_eq!(result.outcome, LocalOutcome::Failed);
    assert!(result.committed);
    assert_eq!(result.response_bytes, 0);
    assert!(
        state
            .events()
            .ends_with(&["write".into(), "abort".into(), "finalize".into(), "complete".into()])
    );
    let observed = state.inner.lock().unwrap();
    assert_eq!(observed.source_cancel_completions, 1);
    assert_eq!(observed.completion_extensions, ["source", "pull", "cancel"]);
    assert_eq!(observed.finalizations, [LocalOutcome::Failed]);
    drop(observed);
    assert_complete(&state, 1);
}

#[tokio::test]
async fn precommit_failure_retains_only_applied_policy_headers() {
    for kind in [HandlerKind::SourceErrorBefore, HandlerKind::Consume] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        owner.routes.first_mut().unwrap().response_limit = 1;
        for (name, value) in [
            ("content-encoding", "gzip"),
            ("content-type", "application/gzip"),
            ("content-length", "4"),
            ("transfer-encoding", "chunked"),
            ("etag", "source"),
            ("set-cookie", "source=value"),
            ("x-frame-options", "DENY"),
            ("access-control-allow-origin", "https://client.example"),
        ] {
            owner.response_headers.insert(
                http::header::HeaderName::from_static(name),
                http::HeaderValue::from_static(value),
            );
        }
        let registry = registry(vec![owner]);
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
            r#"
- filter: owner
- filter: cors
  allow_origins: ["https://client.example"]
- filter: headers
  response_set:
    - name: X-Frame-Options
      value: DENY
  response_remove: [Set-Cookie]
"#,
        )
        .unwrap();
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        let mut request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        request
            .headers
            .insert("origin", http::HeaderValue::from_static("https://client.example"));
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let result = LocalExchange::claim(&pipeline, &mut ctx)
            .unwrap()
            .run(
                &mut ctx,
                &mut Transport {
                    state: state.clone(),
                    input: Input::bytes(1),
                },
            )
            .await;
        assert_eq!(result.status, 500);
        assert_eq!(result.response_bytes, 0);
        assert_eq!(
            result.outcome,
            if kind == HandlerKind::Consume {
                LocalOutcome::LimitExceeded
            } else {
                LocalOutcome::Failed
            }
        );
        let inner = state.inner.lock().unwrap();
        let (status, headers) = inner.head.as_ref().unwrap();
        assert_eq!(*status, 500);
        assert_eq!(
            headers.get("x-frame-options").unwrap(),
            "DENY",
            "explicit unchanged policy writes survive"
        );
        assert_eq!(
            headers.get("access-control-allow-origin").unwrap(),
            "https://client.example"
        );
        for name in [
            "content-encoding",
            "content-type",
            "content-length",
            "transfer-encoding",
            "etag",
            "set-cookie",
        ] {
            assert!(!headers.contains_key(name), "discarded response header: {name}");
        }
        assert_eq!(inner.source_cancels, 1);
        assert_eq!(ctx.response_header.as_deref().unwrap().headers, *headers);
        drop(inner);
        assert_eq!(
            state.events().iter().filter(|event| *event == "response:owner").count(),
            1,
            "error replacement must not rerun response hooks"
        );
        assert!(!state.events().contains(&"write".into()));
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn early_response_requires_http1_close_or_http2_stream_termination() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.handler = HandlerKind::Early;
    let pipeline = pipeline(vec![owner]);
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert!(!result.request_eof);
    assert!(!state.events().contains(&"accept".into()));
    assert_eq!(state.inner.lock().unwrap().reusable, Some(false));
    assert_complete(&state, 1);
}

#[tokio::test]
async fn suppression_does_not_pull_a_response_source() {
    let state = State::default();
    let pipeline = pipeline(vec![Fixture::owner(state.clone())]);
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::HEAD).await;
    assert_eq!(result.outcome, LocalOutcome::Suppressed);
    assert!(!state.events().contains(&"source".into()));
    assert_eq!(state.inner.lock().unwrap().suppressed, 1);
    assert_complete(&state, 1);
}

/// [RFC 9110 Section 15.3.6] forbids content in a 205 response.
///
/// [RFC 9110 Section 15.3.6]: https://datatracker.ietf.org/doc/html/rfc9110#section-15.3.6
#[tokio::test]
async fn rfc9110_15_3_6_reset_content_suppresses_buffered_and_streamed_bodies() {
    for kind in [HandlerKind::Buffered, HandlerKind::Consume] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        owner.response_status = 205;
        owner.routes.first_mut().unwrap().response_limit = 1;
        owner
            .response_headers
            .insert(http::header::CONTENT_LENGTH, "4".parse().unwrap());
        owner
            .response_headers
            .insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        let pipeline = pipeline(vec![owner]);
        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
        assert_eq!(result.status, 205, "{kind:?}");
        assert_eq!(result.outcome, LocalOutcome::Suppressed, "{kind:?}");
        assert!(result.committed);
        assert_eq!(result.response_bytes, 0);
        let events = state.events();
        assert!(
            !events
                .iter()
                .any(|event| event == "source" || event == "write" || event.starts_with("chunk:"))
        );
        assert!(events.contains(&"response:owner".into()));
        assert!(events.contains(&"finish".into()));
        let inner = state.inner.lock().unwrap();
        let (status, headers) = inner.head.as_ref().unwrap();
        assert_eq!(*status, 205);
        assert_eq!(headers.get("x-owner").unwrap(), "yes");
        assert!(!headers.contains_key(http::header::CONTENT_LENGTH));
        assert!(!headers.contains_key(http::header::TRANSFER_ENCODING));
        assert_eq!(inner.suppressed, usize::from(kind == HandlerKind::Consume));
        assert_eq!(inner.source_cancels, 0);
        assert_eq!(inner.finalizations, [LocalOutcome::Suppressed]);
        assert_eq!(inner.reusable, Some(true));
        drop(inner);
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn cancellation_interrupts_blocked_response_suppression() {
    for (method, status) in [
        (http::Method::HEAD, 200),
        (http::Method::GET, 204),
        (http::Method::GET, 205),
        (http::Method::GET, 304),
    ] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = HandlerKind::SuppressWait;
        owner.response_status = status;
        let pipeline = pipeline(vec![owner]);
        let request = praxis_filter::Request {
            method,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        let cancellation = exchange.cancellation();
        let cancel = async {
            while state.inner.lock().unwrap().suppressed == 0 {
                tokio::task::yield_now().await;
            }
            cancellation.cancel();
        };
        let mut transport = Transport {
            state: state.clone(),
            input: Input::bytes(1),
        };
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            tokio::join!(exchange.run(&mut ctx, &mut transport), cancel)
        })
        .await
        .unwrap();
        assert_eq!(result.outcome, LocalOutcome::Cancelled);
        assert!(!result.committed);
        assert_eq!(result.response_bytes, 0);
        assert!(!state.events().contains(&"source".into()));
        assert!(state.events().contains(&"abort".into()));
        assert!(praxis_filter::access_record_already_emitted(&ctx));
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.suppressed, 1);
        assert_eq!(inner.source_cancels, 1);
        assert_eq!(inner.finalizations, [LocalOutcome::Cancelled]);
        drop(inner);
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn cancellation_before_approval_skips_response_body_hooks() {
    let state = State::default();
    let pipeline = pipeline(vec![
        Fixture::policy("before", state.clone()),
        Fixture::owner(state.clone()),
    ]);
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    ctx.response_header = Some(&mut head);
    let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
    exchange.cancellation().cancel();
    let result = exchange
        .run(
            &mut ctx,
            &mut Transport {
                state: state.clone(),
                input: Input::bytes(1),
            },
        )
        .await;

    assert_eq!(result.outcome, LocalOutcome::Cancelled);
    assert!(!state.events().iter().any(|event| event.starts_with("chunk:")));
}

#[test]
fn mandatory_build_validation_rejects_all_unsafe_compositions() {
    let state = State::default();
    let owner = Fixture::owner(state.clone());
    let mut variants = Vec::new();
    let mut fail = owner.clone();
    fail.routes.get_mut(0).unwrap().body = LocalBodyOwnership::Unspecified;
    variants.push((fail, "body must be exclusive"));
    let mut fail = owner.clone();
    fail.routes.get_mut(0).unwrap().request_limit = 0;
    variants.push((fail, "request_limit must be positive"));
    let mut fail = owner.clone();
    fail.routes.get_mut(0).unwrap().response_limit = 0;
    variants.push((fail, "response_limit must be positive"));
    let mut fail = owner.clone();
    fail.routes.get_mut(0).unwrap().methods = LocalMethods::Explicit(vec![]);
    variants.push((fail, "methods must contain at least one method"));
    let mut fail = owner.clone();
    fail.routes.get_mut(0).unwrap().id.clear();
    variants.push((fail, "id must not be empty"));
    for path in ["/files?query", "files", "/files#fragment"] {
        let mut fail = owner.clone();
        fail.routes.get_mut(0).unwrap().path = LocalPath::Exact(path.into());
        variants.push((fail, "path must be an absolute URI path without a query or fragment"));
    }
    let mut fail = owner.clone();
    fail.compatibility = LocalCompatibility::Unsupported;
    variants.push((
        fail,
        "explicit local policy or upstream-routing-only compatibility required",
    ));
    let request_body_error = "request-body consumers are incompatible with exclusive local ownership";
    let mut fail = owner.clone();
    fail.request_access = praxis_filter::BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional);
    variants.push((fail, request_body_error));
    let mut fail = owner.clone();
    fail.selected_access = praxis_filter::BodyAccess::ReadWrite(praxis_filter::BodyRequirement::Optional);
    variants.push((fail, request_body_error));
    let mut fail = owner.clone();
    fail.request_mode = praxis_filter::BodyMode::StreamBuffer { max_bytes: Some(1024) };
    variants.push((fail, request_body_error));
    let mut fail = owner.clone();
    fail.response_mode = praxis_filter::BodyMode::StreamBuffer { max_bytes: Some(1024) };
    variants.push((fail, "full-response buffering is incompatible"));
    for (fixture, reason) in variants {
        assert_local_validation_error(&mut entries(&["owner"]), &registry(vec![fixture]), reason);
    }
    for (yaml, reason) in [
        (
            "filter: owner\nfailure_mode: open",
            "route owners require failure_mode: closed",
        ),
        (
            "filter: owner\nconditions:\n- when:\n    selected_upstream:\n      application_protocol: test",
            "local policies cannot depend on upstream conditions",
        ),
        (
            "filter: owner\nconditions:\n- unless:\n    bound_upstream:\n      application_protocol: test",
            "local policies cannot depend on upstream conditions",
        ),
    ] {
        let mut entries = vec![serde_yaml::from_str(yaml).unwrap()];
        assert_local_validation_error(&mut entries, &registry(vec![owner.clone()]), reason);
    }
    assert_local_validation_error(
        &mut entries(&["owner", "tcp_access_log"]),
        &registry(vec![owner.clone()]),
        "local HTTP filter 'tcp_access_log': incompatible non-HTTP filter",
    );
    let mut conditional = Fixture::policy("conditional", state);
    conditional.request_access = praxis_filter::BodyAccess::ReadOnly(praxis_filter::BodyRequirement::Optional);
    let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
        "- filter: owner\n- filter: conditional\n  conditions:\n  - when:\n      path: /unrelated",
    )
    .unwrap();
    assert_local_validation_error(&mut entries, &registry(vec![owner, conditional]), request_body_error);
}

/// Duplicate IDs conflict even when the routes cover disjoint paths.
#[test]
fn duplicate_local_route_ids_on_disjoint_paths_are_rejected() {
    let mut owner = Fixture::owner(State::default());
    let mut other = owner.routes.first().unwrap().clone();
    other.path = LocalPath::Exact("/other".into());
    owner.routes.push(other);
    assert_local_validation_error(
        &mut entries(&["owner"]),
        &registry(vec![owner]),
        "local routes 'files' and 'files' conflict: IDs and method/path scopes must be disjoint",
    );
}

/// Require the specific local validation rule to reject a fixture.
fn assert_local_validation_error(
    entries: &mut [praxis_filter::FilterEntry],
    registry: &praxis_filter::FilterRegistry,
    reason: &str,
) {
    let error = FilterPipeline::build(entries, registry).err().unwrap();
    assert!(error.to_string().contains(reason), "expected {reason:?}, got {error}");
}

#[test]
fn exact_prefix_and_method_overlap_has_no_precedence() {
    for (left, right, overlaps) in [
        (
            LocalPath::Exact("/files".into()),
            LocalPath::Exact("/files".into()),
            true,
        ),
        (
            LocalPath::Exact("/files/id".into()),
            LocalPath::SegmentPrefix("/files".into()),
            true,
        ),
        (
            LocalPath::SegmentPrefix("/files/".into()),
            LocalPath::SegmentPrefix("/files/id".into()),
            true,
        ),
        (
            LocalPath::SegmentPrefix("/".into()),
            LocalPath::SegmentPrefix("/files".into()),
            true,
        ),
        (
            LocalPath::SegmentPrefix("/files".into()),
            LocalPath::Exact("/filestore".into()),
            false,
        ),
    ] {
        let state = State::default();
        let mut owner = Fixture::owner(state);
        owner.routes.get_mut(0).unwrap().path = left;
        let mut other = owner.routes.first().unwrap().clone();
        other.id = "other".into();
        other.path = right;
        owner.routes.push(other);
        let result = FilterPipeline::build(&mut entries(&["owner"]), &registry(vec![owner]));
        assert_eq!(result.is_err(), overlaps);
    }
    let mut owner = Fixture::owner(State::default());
    owner.routes.get_mut(0).unwrap().methods = LocalMethods::Explicit(vec![http::Method::POST]);
    let mut other = owner.routes.first().unwrap().clone();
    other.id = "get".into();
    other.methods = LocalMethods::Explicit(vec![http::Method::GET]);
    owner.routes.push(other);
    FilterPipeline::build(&mut entries(&["owner"]), &registry(vec![owner])).unwrap();
}

#[tokio::test]
async fn declared_length_rejection_sends_no_interim_or_service_work() {
    for (length, behavior, status, outcome) in [
        ("invalid", Behavior::Pass, 400, LocalOutcome::Failed),
        ("+1", Behavior::Pass, 400, LocalOutcome::Failed),
        ("536870913", Behavior::Pass, 413, LocalOutcome::LimitExceeded),
        ("18446744073709551616", Behavior::Pass, 413, LocalOutcome::LimitExceeded),
        ("invalid", Behavior::RejectRequest, 403, LocalOutcome::PolicyDenied),
    ] {
        let state = State::default();
        let mut policy = Fixture::policy("admission", state.clone());
        policy.behavior = behavior;
        let pipeline = pipeline(vec![Fixture::owner(state.clone()), policy]);
        let mut request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        request
            .headers
            .insert("content-length", http::HeaderValue::from_static(length));
        request
            .headers
            .insert("expect", http::HeaderValue::from_static("100-continue"));
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        let result = exchange
            .run(
                &mut ctx,
                &mut Transport {
                    state: state.clone(),
                    input: Input::bytes(1),
                },
            )
            .await;
        assert_eq!(result.status, status, "{length:?} with {behavior:?}");
        assert_eq!(result.outcome, outcome);
        assert_eq!(result.response_bytes, 0);
        assert!(
            !state
                .events()
                .iter()
                .any(|event| matches!(event.as_str(), "factory" | "accept" | "read"))
        );
        assert_complete(&state, 0);
    }
}

#[tokio::test]
async fn dropped_first_body_pull_resumes_interim_acceptance_without_duplicate() {
    const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    for bytes_sent_before_drop in [b"HTTP/1.1 100 ".len(), CONTINUE.len()] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = HandlerKind::DropPendingFirstPull;
        let pipeline = pipeline(vec![owner]);
        let mut request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        request
            .headers
            .insert("expect", http::HeaderValue::from_static("100-continue"));
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        let mut transport = ResumableAcceptanceTransport::new(
            Transport {
                state: state.clone(),
                input: Input::bytes(1),
            },
            bytes_sent_before_drop,
        );

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            exchange.run(&mut ctx, &mut transport),
        )
        .await
        .unwrap();

        assert_eq!(result.outcome, LocalOutcome::Completed);
        assert_eq!(result.status, 200);
        assert_eq!(result.request_bytes, 1);
        assert!(result.request_eof);
        assert_eq!(transport.accept_calls, 2, "the dropped pull must retry acceptance");
        assert_eq!(transport.wire, CONTINUE, "the interim response must appear once");
        let events = state.events();
        let acceptance_events: Vec<_> = events
            .iter()
            .filter(|event| {
                matches!(
                    event.as_str(),
                    "accept-start" | "dropped-body-pull" | "accept-resume" | "read"
                )
            })
            .map(String::as_str)
            .collect();
        let expected = if bytes_sent_before_drop == CONTINUE.len() {
            vec!["accept-start", "dropped-body-pull", "read", "read"]
        } else {
            vec!["accept-start", "dropped-body-pull", "accept-resume", "read", "read"]
        };
        assert_eq!(acceptance_events, expected);
        assert_complete(&state, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn disconnect_and_external_cancellation_finalize_once() {
    for disconnect in [false, true] {
        let state = State::default();
        let pipeline = pipeline(vec![Fixture::owner(state.clone())]);
        let request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        if disconnect {
            let mut inner = state.inner.lock().unwrap();
            inner.write_mode = WriteMode::Disconnected;
            inner.block_source_cancel = true;
        } else {
            state.inner.lock().unwrap().cancel_on_write = Some(exchange.cancellation());
        }
        let mut transport = Transport {
            state: state.clone(),
            input: Input::bytes(1),
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            exchange.run(&mut ctx, &mut transport),
        )
        .await
        .unwrap();
        assert_eq!(
            result.outcome,
            if disconnect {
                LocalOutcome::Failed
            } else {
                LocalOutcome::Cancelled
            }
        );
        assert!(result.committed);
        assert!(state.events().contains(&"abort".into()));
        assert!(praxis_filter::access_record_already_emitted(&ctx));
        let inner = state.inner.lock().unwrap();
        assert_eq!(inner.source_cancels, 1);
        assert_eq!(inner.source_cancel_completions, usize::from(!disconnect));
        assert_eq!(inner.finalizations, [result.outcome]);
        drop(inner);
        assert_complete(&state, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn handler_finalization_finishes_or_expires_before_managed_completion() {
    use std::time::Duration;

    for (delay, elapsed, expected) in [
        (
            Duration::from_millis(500),
            Duration::from_millis(500),
            vec!["finish", "finalize", "finalize-finished", "complete"],
        ),
        (
            Duration::from_secs(10),
            Duration::from_secs(1),
            vec!["finish", "finalize", "complete"],
        ),
    ] {
        let state = State::default();
        state.inner.lock().unwrap().finalizer_delay = Some(delay);
        let pipeline = pipeline(vec![Fixture::owner(state.clone())]);
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST),
        )
        .await
        .unwrap();
        assert_eq!(started.elapsed(), elapsed);
        assert_eq!(result.outcome, LocalOutcome::Completed);
        assert_eq!(result.status, 200);
        let events = state.events();
        let observed: Vec<_> = events
            .iter()
            .map(String::as_str)
            .filter(|event| matches!(*event, "finish" | "finalize" | "finalize-finished" | "complete"))
            .collect();
        assert_eq!(observed, expected);
        assert_eq!(state.inner.lock().unwrap().finalizations, [result.outcome]);
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn handler_reads_owners_isolated_request_filter_state() {
    let state = State::default();
    let mut fixtures = vec![
        Fixture::policy("before", state.clone()),
        Fixture::owner(state.clone()),
        Fixture::policy("after", state.clone()),
    ];
    for fixture in &mut fixtures {
        fixture.stateful = true;
    }
    let pipeline = pipeline(fixtures);
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.status, 200, "handler must find its owner's request-hook state");
    assert_eq!(state.events().iter().filter(|event| *event == "state:owner").count(), 1);
    assert_complete(&state, 1);
}

#[tokio::test]
async fn handler_identity_restores_after_success_error_cancellation_and_drop() {
    for kind in [HandlerKind::Consume, HandlerKind::Error, HandlerKind::Wait] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        owner.stateful = true;
        let pipeline = pipeline(vec![Fixture::policy("before", state.clone()), owner]);
        let request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        let mut exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        assert!(exchange.claim.approve(&mut ctx).await.is_none());
        exchange.handler = Some(exchange.claim.create_handler().unwrap());
        ctx.current_filter_id = Some(99);
        let mut transport = Transport {
            state: state.clone(),
            input: Input::bytes(1),
        };
        let mut completion = LocalCompletion::pending();
        let signal = exchange.cancellation();
        let cancel = async {
            tokio::task::yield_now().await;
            if kind == HandlerKind::Wait {
                signal.cancel();
            }
        };
        let (response, ()) = tokio::join!(
            exchange.execute_handler(&mut ctx, &mut transport, &mut completion),
            cancel
        );
        assert_eq!(
            ctx.current_filter_id,
            Some(99),
            "managed exit must restore identity: {kind:?}"
        );
        assert_eq!(
            response.head().status.as_u16(),
            if kind == HandlerKind::Consume { 200 } else { 500 }
        );
        assert!(state.events().contains(&"state:owner".into()));

        if kind == HandlerKind::Wait {
            let mut fresh = context::context(&request, &pipeline);
            assert!(exchange.claim.approve(&mut fresh).await.is_none());
            fresh.current_filter_id = Some(98);
            let drop_signal = LocalCancellation::default();
            let mut body = request::RequestStream::new(&mut transport, exchange.route(), &drop_signal);
            let mut handler = exchange.claim.create_handler().unwrap();
            let mut execution = Box::pin(exchange.claim.execute_handler(
                handler.as_mut(),
                &mut fresh,
                &mut body,
                &drop_signal,
            ));
            assert!(matches!(futures::poll!(execution.as_mut()), std::task::Poll::Pending));
            drop(execution);
            assert_eq!(
                fresh.current_filter_id,
                Some(98),
                "dropping pending execution must restore identity"
            );
        }
    }
}

#[tokio::test]
async fn cancellation_interrupts_blocked_handler_and_drop_only_signals() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.handler = HandlerKind::Wait;
    let pipeline = pipeline(vec![owner]);
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    ctx.response_header = Some(&mut head);
    let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
    let signal = exchange.cancellation();
    let cancel = async {
        tokio::task::yield_now().await;
        signal.cancel();
    };
    let mut transport = Transport {
        state: state.clone(),
        input: Input::bytes(1),
    };
    let (result, ()) = tokio::join!(exchange.run(&mut ctx, &mut transport), cancel);
    assert_eq!(result.outcome, LocalOutcome::Cancelled);
    assert_complete(&state, 1);
    let mut fresh = context::context(&request, &pipeline);
    let exchange = LocalExchange::claim(&pipeline, &mut fresh).unwrap();
    let signal = exchange.cancellation();
    drop(exchange);
    assert!(signal.is_cancelled());
    signal.cancel();
    signal.cancel();
    signal.cancelled().await;
    assert_eq!(
        state.inner.lock().unwrap().finalizations.len(),
        1,
        "Drop cannot await finalization"
    );
}

#[tokio::test]
async fn dropping_pending_run_restores_the_adapter_response_slot() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.handler = HandlerKind::Wait;
    let pipeline = pipeline(vec![owner]);
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut head = Response {
        status: http::StatusCode::ACCEPTED,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    ctx.response_header = Some(&mut head);
    let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
    let signal = exchange.cancellation();
    let mut transport = Transport {
        state: state.clone(),
        input: Input::bytes(1),
    };
    let mut running = Box::pin(exchange.run(&mut ctx, &mut transport));
    assert!(matches!(futures::poll!(running.as_mut()), std::task::Poll::Pending));
    assert!(state.events().iter().any(|event| event == "handler"));
    drop(running);

    let restored = ctx.response_header.as_deref_mut().unwrap();
    assert_eq!(restored.status, http::StatusCode::ACCEPTED);
    restored.status = http::StatusCode::CREATED;
    assert_eq!(head.status, http::StatusCode::CREATED);
    assert!(signal.is_cancelled());
    assert_eq!(state.inner.lock().unwrap().completions, 0);
}

#[tokio::test]
async fn swallowed_request_fault_still_fails_closed_and_dropped_chunks_are_not_eof() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.handler = HandlerKind::SwallowRead;
    state.inner.lock().unwrap().fail_read = true;
    let pipeline = pipeline(vec![owner]);
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.status, 500);
    assert_eq!(state.inner.lock().unwrap().source_cancel_completions, 1);
    assert_complete(&state, 1);
    let state = State::default();
    let mut dropper = Fixture::policy("dropper", state.clone());
    dropper.behavior = Behavior::DropBody;
    let mut owner = Fixture::owner(state.clone());
    owner.response_bytes = 131_072;
    let pipeline = support::pipeline(vec![owner, dropper]);
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.response_bytes, 0);
    assert_eq!(
        state.events().iter().filter(|event| *event == "source").count(),
        3,
        "dropped chunks must not terminate delivery"
    );
}

#[tokio::test(start_paused = true)]
async fn discarded_response_cleanup_is_bounded_and_recovers_extensions() {
    use std::time::Duration;

    for limit_fault in [false, true] {
        for (block_cleanup, external_cancel, cleanup_duration) in [
            (false, false, Duration::ZERO),
            (true, false, Duration::from_secs(1)),
            (true, true, Duration::ZERO),
        ] {
            let state = State::default();
            let mut owner = Fixture::owner(state.clone());
            owner.handler = HandlerKind::SwallowRead;
            owner.source_extensions = true;
            owner.behavior = Behavior::Extensions;
            owner.routes.first_mut().unwrap().request_limit = 1;
            {
                let mut inner = state.inner.lock().unwrap();
                inner.fail_read = !limit_fault;
                inner.block_source_cancel = block_cleanup;
            }
            let pipeline = pipeline(vec![owner]);
            let request = praxis_filter::Request {
                method: http::Method::POST,
                uri: "/files".parse().unwrap(),
                headers: http::HeaderMap::new(),
            };
            let mut head = Response {
                status: http::StatusCode::OK,
                headers: http::HeaderMap::new(),
            };
            let mut ctx = context::context(&request, &pipeline);
            ctx.response_header = Some(&mut head);
            let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
            let signal = exchange.cancellation();
            let mut transport = Transport {
                state: state.clone(),
                input: Input::bytes(2),
            };
            let cancel = async {
                if external_cancel {
                    state.source_cancel_started.notified().await;
                    assert_eq!(state.inner.lock().unwrap().source_cancels, 1);
                    signal.cancel();
                }
            };
            let started = tokio::time::Instant::now();
            let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(exchange.run(&mut ctx, &mut transport), cancel)
            })
            .await
            .unwrap();
            let status = if limit_fault { 413 } else { 500 };
            assert_eq!(result.status, status);
            assert_eq!(
                result.outcome,
                if external_cancel {
                    LocalOutcome::Cancelled
                } else if limit_fault {
                    LocalOutcome::LimitExceeded
                } else {
                    LocalOutcome::Failed
                }
            );
            assert_eq!(started.elapsed(), cleanup_duration);
            let recovered = &ctx.extensions.get::<ExtensionState>().unwrap().0;
            assert!(recovered.starts_with(&["source", "cancel"]), "{recovered:?}");
            assert_eq!(recovered.contains(&"head"), !external_cancel);
            let inner = state.inner.lock().unwrap();
            assert_eq!(&inner.completion_extensions, recovered);
            assert_eq!(inner.source_cancels, 1);
            assert_eq!(inner.source_cancel_completions, usize::from(!block_cleanup));
            assert_eq!(
                inner.head.as_ref().map(|(status, _)| *status),
                (!external_cancel).then_some(status)
            );
            drop(inner);
            assert!(praxis_filter::access_record_already_emitted(&ctx));
            assert!(!state.events().contains(&"source".into()));
            assert_complete(&state, 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn discarded_response_cleanup_is_attempted_after_cancellation() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.handler = HandlerKind::Early;
    owner.source_extensions = true;
    state.inner.lock().unwrap().block_source_cancel = true;
    let pipeline = pipeline(vec![owner]);
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    let mut exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
    exchange.handler = Some(exchange.claim.create_handler().unwrap());
    let signal = exchange.cancellation();
    let mut transport = Transport {
        state: state.clone(),
        input: Input::bytes(1),
    };
    let response = exchange
        .execute_handler(&mut ctx, &mut transport, &mut LocalCompletion::pending())
        .await;
    signal.cancel();
    let started = tokio::time::Instant::now();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        LocalExchange::discard_response(response, &signal, &mut ctx.extensions),
    )
    .await
    .unwrap();
    assert_eq!(started.elapsed(), std::time::Duration::ZERO);
    assert_eq!(state.inner.lock().unwrap().source_cancels, 1);
    assert_eq!(state.inner.lock().unwrap().source_cancel_completions, 0);
    assert_eq!(ctx.extensions.get::<ExtensionState>().unwrap().0, ["source", "cancel"]);
}

#[tokio::test(start_paused = true)]
async fn invalid_streamed_status_cleanup_is_bounded_and_recovers_extensions() {
    for status in [199, 600] {
        for disconnect in [false, true] {
            let state = State::default();
            let mut owner = Fixture::owner(state.clone());
            owner.response_status = status;
            owner.source_extensions = true;
            owner.behavior = Behavior::Extensions;
            state.inner.lock().unwrap().block_source_cancel = true;
            let pipeline = pipeline(vec![owner]);
            let request = praxis_filter::Request {
                method: http::Method::POST,
                uri: "/files".parse().unwrap(),
                headers: http::HeaderMap::new(),
            };
            let mut head = Response {
                status: http::StatusCode::OK,
                headers: http::HeaderMap::new(),
            };
            let mut ctx = context::context(&request, &pipeline);
            ctx.response_header = Some(&mut head);
            let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
            let cancellation = exchange.cancellation();
            let mut transport = Transport {
                state: state.clone(),
                input: Input::bytes(1),
            };
            let cancel = async {
                if disconnect {
                    state.source_cancel_started.notified().await;
                    assert_eq!(state.inner.lock().unwrap().source_cancels, 1);
                    cancellation.cancel();
                }
            };
            let started = tokio::time::Instant::now();
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(exchange.run(&mut ctx, &mut transport), cancel)
            })
            .await
            .unwrap();
            assert_eq!(result.status, 500, "invalid status {status}");
            assert_eq!(
                result.outcome,
                if disconnect {
                    LocalOutcome::Cancelled
                } else {
                    LocalOutcome::Failed
                }
            );
            assert_eq!(result.committed, !disconnect);
            assert_eq!(result.response_bytes, 0);
            assert_eq!(
                started.elapsed(),
                if disconnect {
                    std::time::Duration::ZERO
                } else {
                    std::time::Duration::from_secs(1)
                }
            );
            let recovered = &ctx.extensions.get::<ExtensionState>().unwrap().0;
            assert!(recovered.starts_with(&["source", "cancel"]));
            assert!(!recovered.contains(&"stale"));
            assert_eq!(recovered.contains(&"head"), !disconnect);
            let inner = state.inner.lock().unwrap();
            assert_eq!(inner.completion_extensions, *recovered);
            assert_eq!(inner.source_cancels, 1);
            assert_eq!(inner.source_cancel_completions, 0);
            assert_eq!(
                inner.head.as_ref().map(|(status, _)| *status),
                (!disconnect).then_some(500)
            );
            drop(inner);
            assert!(!state.events().contains(&"source".into()));
            assert!(!state.events().contains(&"write".into()));
            assert_complete(&state, 1);
        }
    }
}

#[tokio::test]
async fn invalid_status_from_response_policy_discards_the_stream() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.source_extensions = true;
    owner.behavior = Behavior::Extensions;
    owner
        .response_headers
        .insert("x-service-secret", http::HeaderValue::from_static("private"));
    let mut policy = Fixture::policy("invalid-status", state.clone());
    policy.behavior = Behavior::InvalidResponseStatus;
    let pipeline = pipeline(vec![owner, policy]);

    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;

    assert_eq!(result.status, 500);
    assert_eq!(result.outcome, LocalOutcome::Failed);
    assert_eq!(result.response_bytes, 0);
    let observed = state.inner.lock().unwrap();
    let (status, headers) = observed.head.as_ref().unwrap();
    assert_eq!(*status, 500);
    assert_eq!(headers.get("x-invalid-status").unwrap(), "yes");
    assert_eq!(headers.get("x-owner").unwrap(), "yes");
    assert!(!headers.contains_key("x-service-secret"));
    assert_eq!(observed.source_cancel_completions, 1);
    assert_eq!(observed.completion_extensions, ["source", "head", "cancel"]);
    assert_eq!(observed.finalizations, [LocalOutcome::Failed]);
    drop(observed);
    let events = state.events();
    assert_eq!(
        events.iter().filter(|event| event.starts_with("response:")).count(),
        2,
        "each response header policy must run once"
    );
    assert!(
        !events
            .iter()
            .any(|event| event == "source" || event == "write" || event.starts_with("chunk:"))
    );
    assert_complete(&state, 1);
}

#[tokio::test]
async fn repeated_claims_deliver_and_complete_only_one_exchange() {
    for second_first in [false, true] {
        let state = State::default();
        let pipeline = pipeline(vec![Fixture::owner(state.clone())]);
        let request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let first = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        let second = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        let (winner, duplicate) = if second_first { (second, first) } else { (first, second) };
        let delivered = State::default();
        let ignored = State::default();
        let result = winner
            .run(
                &mut ctx,
                &mut Transport {
                    state: delivered.clone(),
                    input: Input::bytes(1),
                },
            )
            .await;
        let duplicate = duplicate
            .run(
                &mut ctx,
                &mut Transport {
                    state: ignored.clone(),
                    input: Input::bytes(1),
                },
            )
            .await;
        assert_eq!(result.status, 500);
        assert!(result.committed);
        assert_eq!(delivered.events(), ["headers", "finish", "complete"]);
        assert_eq!(delivered.inner.lock().unwrap().completions, 1);
        assert!(!duplicate.committed, "the duplicate must not attempt another response");
        assert_eq!(duplicate.outcome, LocalOutcome::Failed);
        assert_eq!(duplicate.request_bytes, 0);
        assert_eq!(duplicate.response_bytes, 0);
        assert!(
            ignored.events().is_empty(),
            "the duplicate must not touch its transport"
        );
        assert!(
            state.events().is_empty(),
            "conflicted claims must not run hooks or handlers"
        );
    }
}

#[tokio::test]
async fn claims_after_completion_cannot_deliver_or_complete_again() {
    let state = State::default();
    let pipeline = pipeline(vec![Fixture::owner(state.clone())]);
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    ctx.response_header = Some(&mut head);
    let result = LocalExchange::claim(&pipeline, &mut ctx)
        .unwrap()
        .run(
            &mut ctx,
            &mut Transport {
                state: state.clone(),
                input: Input::bytes(1),
            },
        )
        .await;
    assert_eq!(result.status, 200);
    assert_complete(&state, 1);
    let completed_events = state.events();
    let ignored = State::default();
    let duplicate = LocalExchange::claim(&pipeline, &mut ctx)
        .unwrap()
        .run(
            &mut ctx,
            &mut Transport {
                state: ignored.clone(),
                input: Input::bytes(1),
            },
        )
        .await;
    assert_eq!(duplicate.outcome, LocalOutcome::Failed);
    assert!(!duplicate.committed);
    assert!(ignored.events().is_empty());
    assert_eq!(
        state.events(),
        completed_events,
        "completed hooks and handlers must not run again"
    );
    assert_complete(&state, 1);
}

#[tokio::test]
async fn claims_pin_generation_and_repeated_claims_poison_both_owners() {
    let old = State::default();
    let new = State::default();
    let original = pipeline(vec![Fixture::owner(old.clone())]);
    let swap = arc_swap::ArcSwap::from(Arc::clone(&original));
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &original);
    ctx.response_header = Some(&mut head);
    let exchange = LocalExchange::claim(&swap.load_full(), &mut ctx).unwrap();
    swap.store(pipeline(vec![Fixture::owner(new.clone())]));
    ctx.rewritten_path = Some("/elsewhere".into());
    let result = exchange
        .run(
            &mut ctx,
            &mut Transport {
                state: old.clone(),
                input: Input::bytes(1),
            },
        )
        .await;
    assert_eq!(result.status, 200);
    assert!(new.events().is_empty());
    assert_complete(&old, 1);
    let mut ctx = context::context(&request, &original);
    ctx.response_header = Some(&mut head);
    let first = LocalExchange::claim(&original, &mut ctx).unwrap();
    let second = LocalExchange::claim(&swap.load_full(), &mut ctx).unwrap();
    drop(second);
    let result = first
        .run(
            &mut ctx,
            &mut Transport {
                state: old.clone(),
                input: Input::bytes(1),
            },
        )
        .await;
    assert_eq!(result.status, 500);
    assert_eq!(old.events().iter().filter(|event| *event == "handler").count(), 1);
}

#[tokio::test]
async fn compiled_minimal_example_runs_through_the_contract() {
    let mut registry = praxis_filter::FilterRegistry::with_builtins();
    registry
        .register(
            "upload_count",
            praxis_filter::FilterFactory::Http(Arc::new(|_| Ok(Box::new(example_handler::UploadCount::default())))),
        )
        .unwrap();
    let pipeline = Arc::new(FilterPipeline::build(&mut entries(&["upload_count"]), &registry).unwrap());
    let state = State::default();
    let result = run(&pipeline, &state, Input::bytes(9), "/count", http::Method::POST).await;
    assert_eq!(result.status, 200);
    assert_eq!(result.response_bytes, 1);
    assert_eq!(result.request_bytes, 9);
    assert_complete(&state, 0);
    assert!(
        require_supported_adapter(&pipeline).is_err(),
        "neither live adapter may install local routes"
    );
    require_supported_adapter(&FilterPipeline::build(&mut [], &registry).unwrap()).unwrap();
}

#[test]
fn local_route_swap_preserves_live_pipeline() {
    let registry = praxis_filter::FilterRegistry::with_builtins();
    let original = Arc::new(FilterPipeline::build(&mut [], &registry).unwrap());
    let replacement = pipeline(vec![Fixture::owner(State::default())]);
    let live = crate::ListenerPipelines::with_protocols(
        std::collections::HashMap::from([("web".into(), Arc::clone(&original))]),
        std::collections::HashMap::from([("web".into(), praxis_core::config::ProtocolKind::Http)]),
    );

    live.swap("web", replacement);
    assert!(Arc::ptr_eq(&live.get("web").unwrap().load_full(), &original));
}

/// A configured HTTP listener for direct adapter registration tests.
#[cfg(any(feature = "pingora", feature = "hyper"))]
fn local_adapter_config() -> praxis_core::config::Config {
    praxis_core::config::Config::from_yaml(
        r#"
listeners:
  - name: web
    address: "127.0.0.1:0"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: owner
"#,
    )
    .unwrap()
}

/// An embedder cannot install a local-route pipeline through the raw Pingora server.
#[cfg(feature = "pingora")]
#[test]
fn pingora_adapter_gate_rejects_local_routes() {
    use crate::http::{HttpHandlerOptions, load_http_handler_with_options};

    let config = local_adapter_config();
    let pipeline = pipeline(vec![Fixture::owner(State::default())]);
    let mut server = pingora_core::server::Server::new(None).unwrap();
    let result = load_http_handler_with_options(
        &mut server,
        config.listeners.first().unwrap(),
        Arc::new(arc_swap::ArcSwap::from(pipeline)),
        &mut Vec::new(),
        praxis_core::server::LifecycleHandle::new(),
        &HttpHandlerOptions::default(),
    );
    assert!(
        matches!(&result, Err(praxis_core::ProxyError::Config(message)) if message.contains("local HTTP serving is unsupported by this adapter")),
        "{result:?}"
    );
}

/// An embedder cannot register a local-route pipeline on the Hyper runtime.
#[cfg(feature = "hyper")]
#[test]
fn hyper_adapter_gate_rejects_local_routes() {
    let config = local_adapter_config();
    let pipeline = pipeline(vec![Fixture::owner(State::default())]);
    let pipelines = crate::ListenerPipelines::new(std::collections::HashMap::from([("web".into(), pipeline)]));
    let mut runtime = praxis_core::server::HyperRuntime::new(&config);
    let result = crate::http::HyperHttp::register_on(&mut runtime, &config, &pipelines);
    assert!(
        matches!(&result, Err(praxis_core::ProxyError::Config(message)) if message.contains("local HTTP serving is unsupported by this adapter")),
        "{result:?}"
    );
}

#[tokio::test]
async fn cors_and_configured_security_headers_cover_success_denial_and_handler_error() {
    for (behavior, handler, status, outcome) in [
        (Behavior::Pass, HandlerKind::Consume, 200, LocalOutcome::Completed),
        (
            Behavior::RejectRequest,
            HandlerKind::Consume,
            403,
            LocalOutcome::PolicyDenied,
        ),
        (
            Behavior::ErrorRequest,
            HandlerKind::Consume,
            500,
            LocalOutcome::PolicyDenied,
        ),
        (Behavior::Pass, HandlerKind::Error, 500, LocalOutcome::Failed),
    ] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = handler;
        let mut later = Fixture::policy("later", state.clone());
        later.behavior = behavior;
        let registry = registry(vec![owner, later]);
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
            r#"
- filter: cors
  allow_origins: ["https://client.example"]
- filter: headers
  response_set:
    - name: X-Content-Type-Options
      value: nosniff
- filter: owner
- filter: later
"#,
        )
        .unwrap();
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        let mut request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        request
            .headers
            .insert("origin", http::HeaderValue::from_static("https://client.example"));
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
        let result = exchange
            .run(
                &mut ctx,
                &mut Transport {
                    state: state.clone(),
                    input: Input::bytes(1),
                },
            )
            .await;
        assert_eq!(result.status, status);
        assert_eq!(result.outcome, outcome);
        assert_eq!(
            state.events().contains(&"handler".into()),
            matches!(behavior, Behavior::Pass)
        );
        let inner = state.inner.lock().unwrap();
        let (_, headers) = inner.head.as_ref().unwrap();
        assert_eq!(
            headers.get("access-control-allow-origin").unwrap(),
            "https://client.example"
        );
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    }
}

#[tokio::test]
async fn allowed_options_preflight_keeps_permissions_through_local_exchange() {
    let state = State::default();
    let mut admitter = Fixture::policy("admitter", state.clone());
    admitter.head_admission = Some(429);
    let registry = registry(vec![admitter, Fixture::owner(state.clone())]);
    let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
        r#"
- filter: cors
  allow_origins: ["https://client.example"]
  allow_methods: [POST]
  allow_headers: [x-custom]
  allow_credentials: true
  max_age: 600
  allow_private_network: true
- filter: admitter
- filter: owner
"#,
    )
    .unwrap();
    let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
    let mut request = praxis_filter::Request {
        method: http::Method::OPTIONS,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    request
        .headers
        .insert("origin", http::HeaderValue::from_static("https://client.example"));
    request
        .headers
        .insert("access-control-request-method", http::HeaderValue::from_static("POST"));
    request.headers.insert(
        "access-control-request-headers",
        http::HeaderValue::from_static("x-custom"),
    );
    request.headers.insert(
        "access-control-request-private-network",
        http::HeaderValue::from_static("true"),
    );
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    ctx.response_header = Some(&mut head);
    let result = LocalExchange::claim(&pipeline, &mut ctx)
        .unwrap()
        .run(
            &mut ctx,
            &mut Transport {
                state: state.clone(),
                input: Input::bytes(0),
            },
        )
        .await;

    assert_eq!(result.status, 204);
    assert_eq!(result.outcome, LocalOutcome::PolicyDenied);
    assert!(!state.events().iter().any(|event| event.contains("admitter")));
    let inner = state.inner.lock().unwrap();
    let (status, headers) = inner.head.as_ref().unwrap();
    assert_eq!(*status, 204);
    assert_eq!(
        headers.get("access-control-allow-origin").unwrap(),
        "https://client.example"
    );
    assert_eq!(headers.get("access-control-allow-methods").unwrap(), "POST");
    assert_eq!(headers.get("access-control-allow-headers").unwrap(), "x-custom");
    assert_eq!(headers.get("access-control-allow-credentials").unwrap(), "true");
    assert_eq!(headers.get("access-control-max-age").unwrap(), "600");
    assert_eq!(headers.get("access-control-allow-private-network").unwrap(), "true");
    drop(inner);
    assert_complete(&state, 0);
}

#[tokio::test]
async fn denied_options_preflight_does_not_preserve_permissions_through_local_exchange() {
    for (method, second_header) in [("POST", "x-disallowed"), ("DELETE", "x-custom")] {
        let state = State::default();
        let registry = registry(vec![Fixture::owner(state.clone())]);
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
            r#"
- filter: cors
  allow_origins: ["https://client.example"]
  allow_methods: [POST]
  allow_headers: [x-custom]
  allow_credentials: true
  max_age: 600
- filter: owner
"#,
        )
        .unwrap();
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        let mut request = praxis_filter::Request {
            method: http::Method::OPTIONS,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::from_iter([
                (
                    http::header::ORIGIN,
                    http::HeaderValue::from_static("https://client.example"),
                ),
                (
                    http::header::ACCESS_CONTROL_REQUEST_METHOD,
                    http::HeaderValue::from_static(method),
                ),
            ]),
        };
        for value in ["x-custom", second_header] {
            request.headers.append(
                http::header::ACCESS_CONTROL_REQUEST_HEADERS,
                http::HeaderValue::from_static(value),
            );
        }
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let result = LocalExchange::claim(&pipeline, &mut ctx)
            .unwrap()
            .run(
                &mut ctx,
                &mut Transport {
                    state: state.clone(),
                    input: Input::bytes(0),
                },
            )
            .await;
        assert_eq!(result.status, 204, "omit-mode denial should return 204");
        let observed = state.inner.lock().unwrap();
        let (_, headers) = observed.head.as_ref().unwrap();
        for name in [
            "access-control-allow-methods",
            "access-control-allow-headers",
            "access-control-max-age",
            "access-control-allow-private-network",
        ] {
            assert!(!headers.contains_key(name), "denied preflight retained {name}");
        }
        drop(observed);
        assert_complete(&state, 0);
    }
}

#[tokio::test]
async fn allowed_options_preflight_merges_vary_fields_through_response_replacement() {
    for private_network in [false, true] {
        let state = State::default();
        let mut replacement = Fixture::policy("replacement", state.clone());
        replacement.behavior = Behavior::RejectResponse;
        for value in ["Accept-Encoding", "Accept-Language"] {
            replacement
                .rejection_headers
                .append(http::header::VARY, http::HeaderValue::from_static(value));
        }
        let registry = registry(vec![replacement, Fixture::owner(state.clone())]);
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(&format!(
            r#"
- filter: replacement
- filter: cors
  allow_origins: ["https://client.example"]
  allow_methods: [POST]
  allow_headers: [x-custom]
  allow_private_network: {private_network}
- filter: owner
"#,
        ))
        .unwrap();
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        let request = praxis_filter::Request {
            method: http::Method::OPTIONS,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::from_iter([
                (
                    http::header::ORIGIN,
                    http::HeaderValue::from_static("https://client.example"),
                ),
                (
                    http::header::ACCESS_CONTROL_REQUEST_METHOD,
                    http::HeaderValue::from_static("POST"),
                ),
            ]),
        };
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let result = LocalExchange::claim(&pipeline, &mut ctx)
            .unwrap()
            .run(
                &mut ctx,
                &mut Transport {
                    state: state.clone(),
                    input: Input::bytes(0),
                },
            )
            .await;
        assert_eq!(
            result.status, 451,
            "the earlier response policy must replace the preflight"
        );
        let observed = state.inner.lock().unwrap();
        let (_, headers) = observed.head.as_ref().unwrap();
        let generated = if private_network {
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers, Access-Control-Request-Private-Network"
        } else {
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
        };
        assert_eq!(
            headers.get_all(http::header::VARY).iter().collect::<Vec<_>>(),
            ["Accept-Encoding", "Accept-Language", generated],
            "generated preflight Vary fields must merge with every replacement Vary value"
        );
        assert_eq!(headers.get("access-control-allow-methods").unwrap(), "POST");
        drop(observed);
        assert_complete(&state, 0);
    }
}

#[tokio::test]
async fn access_logging_preserves_request_eligibility_after_header_removal() {
    for (condition, expected) in [("when", 1), ("unless", 0)] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("access.jsonl");
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.source_extensions = true;
        let registry = registry(vec![owner]);
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(&format!(
            "
- filter: access_log
  sink:
    type: file
    path: '{}'
- filter: headers
  request_remove: [x-log]
- filter: owner
",
            path.display()
        ))
        .unwrap();
        entries.first_mut().unwrap().conditions =
            serde_yaml::from_str(&format!("- {condition}:\n    headers_present: [x-log]")).unwrap();
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        let request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::from_iter([(
                http::header::HeaderName::from_static("x-log"),
                http::HeaderValue::from_static("yes"),
            )]),
        };
        let mut head = Response {
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
        };
        let mut ctx = context::context(&request, &pipeline);
        ctx.response_header = Some(&mut head);
        let result = LocalExchange::claim(&pipeline, &mut ctx)
            .unwrap()
            .run(
                &mut ctx,
                &mut Transport {
                    state: state.clone(),
                    input: Input::bytes(1),
                },
            )
            .await;
        assert_eq!(result.status, 200);
        assert!(
            ctx.request_header_mutations.iter().any(
                |mutation| matches!(mutation, praxis_filter::TrustedHeaderMutation::Remove(name) if name == "x-log")
            )
        );
        assert!(praxis_filter::access_record_already_emitted(&ctx));
        pipeline.complete_local_http(&mut ctx, result.status);
        let mut records = Vec::<serde_json::Value>::new();
        for _attempt in 0..20 {
            records = std::fs::read_to_string(&path)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            if expected != 0 && !records.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            records.len(),
            expected,
            "request eligibility must survive header removal: {condition}"
        );
        if let Some(record) = records.first() {
            assert_eq!(record.get("status").unwrap(), "200");
            assert_eq!(record.get("request_body_bytes").unwrap(), "1");
            assert_eq!(record.get("response_body_bytes").unwrap(), "4");
        }
        assert_complete(&state, 1);
    }
}

#[tokio::test]
async fn access_logging_honors_final_response_conditions() {
    for (condition, status) in [("when", 201), ("unless", 200)] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("access.jsonl");
        let mut sink_owner = None;
        for response_status in [200, 201] {
            let state = State::default();
            let mut owner = Fixture::owner(state.clone());
            owner.response_status = response_status;
            let registry = registry(vec![owner]);
            let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(&format!(
                "- filter: access_log\n  fields: [status]\n  sink:\n    type: file\n    path: '{}'\n- filter: owner",
                path.display()
            ))
            .unwrap();
            entries.first_mut().unwrap().response_conditions =
                serde_yaml::from_str(&format!("- {condition}:\n    status: [{status}]")).unwrap();
            let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
            let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
            assert_eq!(result.status, response_status);
            assert_complete(&state, 1);
            sink_owner = Some(pipeline);
        }
        let records = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let records: Vec<serde_json::Value> = std::fs::read_to_string(&path)
                    .unwrap_or_default()
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                if records
                    .iter()
                    .any(|record| record.get("status") == Some(&serde_json::json!("201")))
                {
                    break records;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            records
                .iter()
                .map(|record| record.get("status").unwrap().as_str().unwrap())
                .collect::<Vec<_>>(),
            ["201"],
            "the matching record drains preceding sink writes before checking the excluded status: {condition}"
        );
        drop(sink_owner);
    }
}

#[tokio::test]
async fn access_logging_handles_pre_approval_cancellation_with_existing_gates() {
    for (scope, emit, denied, expected) in [
        ("/files", "[5xx]", false, 1),
        ("/other", "[5xx]", false, 0),
        ("/files", "[2xx]", false, 0),
        ("/files", "[4xx]", true, 0),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("access.jsonl");
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        if denied {
            owner.behavior = Behavior::RejectHead;
        }
        let registry = registry(vec![owner]);
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(&format!(
            "- filter: owner\n- filter: access_log\n  fields: [status]\n  sample_rate: 0.5\n  conditions:\n    status_classes: {emit}\n  sink:\n    type: file\n    path: '{}'",
            path.display()
        ))
        .unwrap();
        entries.get_mut(1).unwrap().conditions =
            serde_yaml::from_str(&format!("- when:\n    path_prefix: {scope}")).unwrap();
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        let request = praxis_filter::Request {
            method: http::Method::POST,
            uri: "/files".parse().unwrap(),
            headers: http::HeaderMap::new(),
        };
        for _attempt in 0..2 {
            let mut head = Response {
                status: http::StatusCode::OK,
                headers: http::HeaderMap::new(),
            };
            let mut ctx = context::context(&request, &pipeline);
            ctx.response_header = Some(&mut head);
            let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
            if !denied {
                exchange.cancellation().cancel();
            }
            let result = exchange
                .run(
                    &mut ctx,
                    &mut Transport {
                        state: state.clone(),
                        input: Input::bytes(1),
                    },
                )
                .await;
            assert_eq!(
                result.outcome,
                if denied {
                    LocalOutcome::PolicyDenied
                } else {
                    LocalOutcome::Cancelled
                }
            );
            assert_eq!(ctx.executed_filter_indices.contains(&true), denied);
            assert!(praxis_filter::access_record_already_emitted(&ctx));
            pipeline.complete_local_http(&mut ctx, result.status);
        }
        assert_eq!(state.inner.lock().unwrap().completions, 2);
        assert!(state.inner.lock().unwrap().finalizations.is_empty());
        assert!(!state.events().contains(&"handler".into()));
        let marker_state = State::default();
        let mut marker_owner = Fixture::owner(marker_state.clone());
        marker_owner.response_status = 201;
        let marker_registry = support::registry(vec![marker_owner]);
        let mut marker_entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(&format!(
            "- filter: access_log\n  fields: [status]\n  sink:\n    type: file\n    path: '{}'\n- filter: owner",
            path.display()
        ))
        .unwrap();
        let marker_pipeline = Arc::new(FilterPipeline::build(&mut marker_entries, &marker_registry).unwrap());
        run(
            &marker_pipeline,
            &marker_state,
            Input::bytes(1),
            "/files",
            http::Method::POST,
        )
        .await;
        let records = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let records: Vec<serde_json::Value> = std::fs::read_to_string(&path)
                    .unwrap_or_default()
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                if records
                    .iter()
                    .any(|record| record.get("status") == Some(&serde_json::json!("201")))
                {
                    break records;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            records.len(),
            expected + 1,
            "request/emit scope: {scope}/{emit}, denial: {denied}"
        );
        if expected != 0 {
            assert_eq!(records.first().unwrap().get("status").unwrap(), "500");
        }
    }
}

#[tokio::test]
async fn access_logging_is_once_and_honors_scope_and_emit_conditions() {
    for (scope, emit, expected) in [("/files", "[2xx]", 1), ("/files", "[4xx]", 0), ("/other", "[2xx]", 0)] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("access.jsonl");
        let state = State::default();
        let registry = registry(vec![Fixture::owner(state.clone())]);
        let yaml = format!(
            "- filter: access_log\n  conditions:\n    status_classes: {emit}\n  sink:\n    type: file\n    path: '{}'\n- filter: owner",
            path.display()
        );
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
        entries.first_mut().unwrap().conditions =
            serde_yaml::from_str(&format!("- when:\n    path_prefix: {scope}")).unwrap();
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
        let marker_state = State::default();
        let mut marker_owner = Fixture::owner(marker_state.clone());
        marker_owner.response_status = 201;
        let marker_registry = support::registry(vec![marker_owner]);
        let mut marker_entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(&format!(
            "- filter: access_log\n  fields: [status]\n  sink:\n    type: file\n    path: '{}'\n- filter: owner",
            path.display()
        ))
        .unwrap();
        let marker_pipeline = Arc::new(FilterPipeline::build(&mut marker_entries, &marker_registry).unwrap());
        run(
            &marker_pipeline,
            &marker_state,
            Input::bytes(1),
            "/files",
            http::Method::POST,
        )
        .await;
        let records = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let records: Vec<serde_json::Value> = std::fs::read_to_string(&path)
                    .unwrap_or_default()
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                if records
                    .iter()
                    .any(|record| record.get("status") == Some(&serde_json::json!("201")))
                {
                    break records;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            records.len(),
            expected + 1,
            "the marker drains preceding sink writes before checking local logging eligibility: {scope}/{emit}"
        );
        assert_eq!(
            records
                .iter()
                .filter(|record| record.get("status") == Some(&serde_json::json!("200")))
                .count(),
            expected,
            "local completion must emit exactly the configured number of target records"
        );
        assert_eq!(records.last().unwrap().get("status").unwrap(), "201");
        assert_complete(&state, 1);
        assert_complete(&marker_state, 1);
        drop(pipeline);
    }
}

#[test]
fn branch_chains_are_rejected_even_with_every_validation_override() {
    let state = State::default();
    let registry = registry(vec![Fixture::owner(state), Fixture::policy("nested", State::default())]);
    let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
        "
- filter: owner
  branch_chains:
    - name: nested
      chains: [child]
",
    )
    .unwrap();
    let child = support::entries(&["nested"]);
    let chains = std::collections::HashMap::from([("child", child.as_slice())]);
    let insecure = praxis_core::config::InsecureOptions {
        skip_pipeline_validation: true,
        skip_pipeline_checks: praxis_core::config::SkipPipelineChecks::all(),
        ..Default::default()
    };
    assert!(FilterPipeline::build(&mut entries.clone(), &registry).is_err());
    assert!(FilterPipeline::build_with_chains(&mut entries, &registry, &chains, &insecure, &[]).is_err());
}

/// Remove `Connection` and nominated fields per [RFC 9110 Section 7.6.1].
///
/// [RFC 9110 Section 7.6.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.1
#[tokio::test]
async fn handler_connection_nominations_cannot_remove_response_policy_headers() {
    for kind in [HandlerKind::Buffered, HandlerKind::Consume] {
        let state = State::default();
        let mut owner = Fixture::owner(state.clone());
        owner.handler = kind;
        for (name, value) in [
            ("connection", "x-frame-options, x-handler-only"),
            ("keep-alive", "timeout=5"),
            ("x-frame-options", "SAMEORIGIN"),
            ("x-handler-only", "private"),
            ("x-praxis-handler-private", "reserved"),
            ("x-end-to-end", "retained"),
        ] {
            owner.response_headers.insert(
                http::header::HeaderName::from_static(name),
                http::HeaderValue::from_static(value),
            );
        }
        let registry = registry(vec![owner]);
        let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
            "
- filter: owner
- filter: headers
  response_set:
    - name: X-Frame-Options
      value: DENY
- filter: headers
  response_conditions:
    - unless:
        headers_present: [Connection]
    - unless:
        headers_present: [Keep-Alive]
    - unless:
        headers_present: [X-Handler-Only]
  response_set:
    - name: X-Sanitized-Before-Policy
      value: 'yes'
",
        )
        .unwrap();
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
        assert_eq!(result.outcome, LocalOutcome::Completed, "{kind:?}");
        let inner = state.inner.lock().unwrap();
        let (status, headers) = inner.head.as_ref().unwrap();
        assert_eq!(*status, 200);
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY", "{kind:?}");
        assert_eq!(
            headers.get("x-sanitized-before-policy").unwrap(),
            "yes",
            "response conditions must see sanitized handler headers"
        );
        assert_eq!(headers.get("x-end-to-end").unwrap(), "retained");
        for name in ["connection", "keep-alive", "x-handler-only"] {
            assert!(!headers.contains_key(name), "hop-by-hop header leaked: {name}");
        }
        assert!(!headers.contains_key("x-praxis-handler-private"), "{kind:?}");
        drop(inner);
        assert_complete(&state, 1);
    }
}

/// Remove `Connection` and nominated fields per [RFC 9110 Section 7.6.1].
///
/// [RFC 9110 Section 7.6.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.1
#[tokio::test]
async fn response_policy_hop_by_hop_fields_are_stripped_at_commitment() {
    let state = State::default();
    let mut policy = Fixture::policy("response_policy", state.clone());
    policy.behavior = Behavior::RecordResponseHeaders;
    for (name, value) in [
        ("connection", "x-policy-hop"),
        ("x-policy-hop", "private"),
        ("x-praxis-private", "reserved"),
        ("x-frame-options", "DENY"),
    ] {
        policy.response_headers.insert(
            http::header::HeaderName::from_static(name),
            http::HeaderValue::from_static(value),
        );
    }
    let pipeline = pipeline(vec![Fixture::owner(state.clone()), policy]);
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.outcome, LocalOutcome::Completed);
    let inner = state.inner.lock().unwrap();
    let (_, headers) = inner.head.as_ref().unwrap();
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    for name in ["connection", "x-policy-hop", "x-praxis-private"] {
        assert!(!headers.contains_key(name), "policy header leaked: {name}");
    }
    drop(inner);
    assert_complete(&state, 1);
}

/// Remove `Connection` and nominated fields per [RFC 9110 Section 7.6.1].
///
/// [RFC 9110 Section 7.6.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.1
#[tokio::test]
async fn replacement_connection_nominations_cannot_erase_prior_policy_headers() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.behavior = Behavior::RejectResponse;
    owner
        .response_headers
        .insert("x-frame-options", http::HeaderValue::from_static("DENY"));
    owner.response_headers.insert(
        "access-control-allow-origin",
        http::HeaderValue::from_static("https://client.example"),
    );
    owner
        .response_headers
        .insert("x-service-secret", http::HeaderValue::from_static("private"));
    for (name, value) in [
        (
            "connection",
            "x-frame-options, access-control-allow-origin, x-replacement-only",
        ),
        ("keep-alive", "timeout=5"),
        ("x-replacement-only", "private"),
        ("x-end-to-end", "retained"),
    ] {
        owner.rejection_headers.insert(
            http::header::HeaderName::from_static(name),
            http::HeaderValue::from_static(value),
        );
    }
    let registry = registry(vec![owner]);
    let mut entries: Vec<praxis_filter::FilterEntry> = serde_yaml::from_str(
        r#"
- filter: owner
- filter: cors
  allow_origins: ["https://client.example"]
- filter: headers
  response_set:
    - name: X-Frame-Options
      value: DENY
"#,
    )
    .unwrap();
    let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
    let mut request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    request
        .headers
        .insert("origin", http::HeaderValue::from_static("https://client.example"));
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    ctx.response_header = Some(&mut head);
    LocalExchange::claim(&pipeline, &mut ctx)
        .unwrap()
        .run(
            &mut ctx,
            &mut Transport {
                state: state.clone(),
                input: Input::bytes(1),
            },
        )
        .await;
    let inner = state.inner.lock().unwrap();
    let (status, headers) = inner.head.as_ref().unwrap();
    assert_eq!(*status, 451);
    assert_eq!(
        headers.get("access-control-allow-origin").unwrap(),
        "https://client.example"
    );
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(headers.get("x-end-to-end").unwrap(), "retained");
    for name in ["connection", "keep-alive", "x-replacement-only"] {
        assert!(!headers.contains_key(name), "hop-by-hop header leaked: {name}");
    }
    assert!(!headers.contains_key("x-service-secret"));
    drop(inner);
    assert_complete(&state, 1);
}

#[tokio::test]
async fn downstream_backpressure_prevents_a_second_source_pull() {
    let state = State::default();
    state.inner.lock().unwrap().write_mode = WriteMode::Blocked;
    let mut owner = Fixture::owner(state.clone());
    owner.response_bytes = 131_072;
    let pipeline = pipeline(vec![owner]);
    let request = praxis_filter::Request {
        method: http::Method::POST,
        uri: "/files".parse().unwrap(),
        headers: http::HeaderMap::new(),
    };
    let mut head = Response {
        status: http::StatusCode::OK,
        headers: http::HeaderMap::new(),
    };
    let mut ctx = context::context(&request, &pipeline);
    ctx.response_header = Some(&mut head);
    let exchange = LocalExchange::claim(&pipeline, &mut ctx).unwrap();
    let cancellation = exchange.cancellation();
    let observe = async {
        while !state.events().contains(&"write".into()) {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            state.events().iter().filter(|event| *event == "source").count(),
            1,
            "no speculative response pull during a blocked write"
        );
        cancellation.cancel();
    };
    let mut transport = Transport {
        state: state.clone(),
        input: Input::bytes(1),
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(exchange.run(&mut ctx, &mut transport), observe)
    })
    .await
    .unwrap();
    assert_eq!(result.outcome, LocalOutcome::Cancelled);
    assert_complete(&state, 1);
}

#[tokio::test]
async fn unexpected_body_terminal_fails_after_commit_even_for_open_policies() {
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.response_bytes = 131_072;
    let mut policy = Fixture::policy("terminal_policy", state.clone());
    policy.behavior = Behavior::TerminalBody;
    let registry = registry(vec![owner, policy]);
    let mut entries = entries(&["owner", "terminal_policy"]);
    entries.get_mut(1).unwrap().failure_mode = praxis_filter::FailureMode::Open;
    let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.status, 200);
    assert_eq!(result.outcome, LocalOutcome::Failed);
    assert_eq!(result.response_bytes, 65_536);
    assert!(state.events().contains(&"abort".into()));
    assert_complete(&state, 1);
}

#[tokio::test(start_paused = true)]
async fn discarded_policy_streams_are_cancelled_with_a_deadline() {
    use std::time::Duration;

    for behavior in [
        Behavior::ReclaimStreamRequest,
        Behavior::StreamTerminalBody { reclaim: false },
        Behavior::StreamTerminalBody { reclaim: true },
    ] {
        let state = State::default();
        let stream = State::default();
        let mut policy = Fixture::policy("stream_policy", stream.clone());
        policy.behavior = behavior;
        let registry = registry(vec![Fixture::owner(state.clone()), policy]);
        let mut entries = entries(&["owner", "stream_policy"]);
        entries.get_mut(1).unwrap().failure_mode = praxis_filter::FailureMode::Open;
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        {
            let mut observed = stream.inner.lock().unwrap();
            observed.block_source_cancel = true;
            observed.pipeline = Some(Arc::downgrade(&pipeline));
        }
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST),
        )
        .await
        .unwrap();
        assert_eq!(result.status, 500, "{behavior:?}");
        assert_eq!(result.response_bytes, 0, "{behavior:?}");
        assert_eq!(started.elapsed(), Duration::from_secs(1), "{behavior:?}");
        assert_eq!(stream.inner.lock().unwrap().source_cancels, 1, "{behavior:?}");
        assert!(!stream.events().contains(&"source".into()), "{behavior:?}");
        assert_complete(&state, usize::from(!matches!(behavior, Behavior::ReclaimStreamRequest)));
    }
}

#[tokio::test]
async fn header_policies_see_facts_promoted_by_earlier_head_hooks() {
    let state = State::default();
    let mut promoter = Fixture::policy("promoter", state.clone());
    promoter.behavior = Behavior::PromoteHead;
    let mut deny = Fixture::policy("deny", state.clone());
    deny.behavior = Behavior::RejectRequest;
    let registry = registry(vec![promoter, Fixture::owner(state.clone()), deny]);
    let mut entries = entries(&["promoter", "owner", "deny"]);
    entries.get_mut(2).unwrap().conditions =
        serde_yaml::from_str("- when:\n    headers:\n      x-praxis-approved: yes").unwrap();
    let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.status, 403);
    assert!(!state.events().contains(&"handler".into()));
    assert_complete(&state, 0);
}

#[tokio::test]
async fn reentrant_claims_from_policies_and_handlers_fail_closed() {
    for behavior in [
        Behavior::ReclaimRequest,
        Behavior::ReclaimResponse,
        Behavior::ReclaimBody,
    ] {
        let state = State::default();
        let mut later = Fixture::policy("later", state.clone());
        later.behavior = behavior;
        let registry = registry(vec![Fixture::owner(state.clone()), later]);
        let mut entries = entries(&["owner", "later"]);
        entries.get_mut(1).unwrap().failure_mode = praxis_core::config::FailureMode::Open;
        let pipeline = Arc::new(FilterPipeline::build(&mut entries, &registry).unwrap());
        state.inner.lock().unwrap().pipeline = Some(Arc::downgrade(&pipeline));
        let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
        assert_eq!(result.status, 500, "{behavior:?}");
        let handler_count = usize::from(!matches!(behavior, Behavior::ReclaimRequest));
        assert_complete(&state, handler_count);
        assert_eq!(
            state.events().iter().filter(|event| *event == "handler").count(),
            handler_count
        );
    }
    let state = State::default();
    let mut owner = Fixture::owner(state.clone());
    owner.handler = HandlerKind::Reclaim;
    let pipeline = pipeline(vec![owner]);
    state.inner.lock().unwrap().pipeline = Some(Arc::downgrade(&pipeline));
    let result = run(&pipeline, &state, Input::bytes(1), "/files", http::Method::POST).await;
    assert_eq!(result.status, 500);
    assert_complete(&state, 1);
}
