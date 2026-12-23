// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The `ratelimit.llm_output` report at the response head: when it is armed,
//! which head-time paths send it, and that a failing report never changes the
//! response.

use bytes::Bytes;
use http::{HeaderValue, StatusCode};

use super::{
    config::{BodyAccessMode, PolicyFilterConfig},
    context::PolicyResponseContext,
    filter::PolicyFilter,
    rate_limit_tests::{
        Calls, LLM_INPUT_LIMITER, LLM_TOKEN_LIMITER, context, filter_config, plugins, recorded_policy, rejection,
        report_filter as filter, request,
    },
    request_state::{OutputReport, state, state_mut},
};
use crate::{
    BodyMode, FilterAction, FilterError,
    filter::{HttpFilter as _, HttpFilterContext},
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_bodyless_2xx_reports_at_the_head_without_tokens() {
    let (_dir, path, calls) = recorded_policy("test/or-bodyless", &token_policy("{}"));
    let outcome = respond(&filter(path), &[Head::json(204)], |_| {}).await;
    assert!(
        matches!(outcome.action, Ok(FilterAction::Continue)),
        "{:?}",
        outcome.action
    );
    assert_eq!(
        reports(&calls),
        ["tokens=none status=204"],
        "a response that ends at its head has no body to read usage from, so the report carries no tokens"
    );
    assert_eq!(outcome.report, OutputReport::Sent);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zero_length_2xx_also_ends_at_the_head() {
    let (_dir, path, calls) = recorded_policy("test/or-zero-length", &token_policy("{}"));
    let head = Head::json(200).with("content-length", "0");
    let _outcome = respond(&filter(path), &[head], |_| {}).await;
    assert_eq!(reports(&calls), ["tokens=none status=200"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_2xx_with_a_body_is_armed_and_waits_for_the_body() {
    let (_dir, path, calls) = recorded_policy("test/or-armed", &token_policy("{}"));
    let outcome = respond(&filter(path), &[Head::json(200)], |_| {}).await;
    assert_eq!(
        outcome.report,
        OutputReport::Due,
        "the body, which carries the usage, has not arrived"
    );
    assert!(reports(&calls).is_empty(), "nothing is sent before the body: {calls:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_final_head_after_an_informational_one_is_what_arms_the_report() {
    let (_dir, path, calls) = recorded_policy("test/or-informational", &token_policy("{}"));
    let heads = [Head::json(103), Head::json(200).with("content-length", "0")];
    let _outcome = respond(&filter(path), &heads, |_| {}).await;
    assert_eq!(
        reports(&calls),
        ["tokens=none status=200"],
        "the 103 is not final so it arms nothing; the final head reports once"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_informational_head_alone_owes_no_report() {
    let (_dir, path, calls) = recorded_policy("test/or-informational-only", &token_policy("{}"));
    let outcome = respond(&filter(path), &[Head::json(103)], |_| {}).await;
    assert_eq!(outcome.report, OutputReport::NotDue);
    assert!(reports(&calls).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_http_response_deny_reports_before_the_rejection_is_returned() {
    let policy = hook_policy(&[("resp-hook", "http.response", "{deny: authz.denied}")]);
    let (_dir, path, calls) = recorded_policy("test/or-http-deny", &policy);
    let outcome = respond(&read_write(filter_config(path)), &[Head::json(200)], |_| {}).await;
    let _rejected = rejection(outcome.action.expect("a deny is a rejection, not an error"));
    let names = plugins(&calls);
    let hook = names.iter().position(|name| name == "resp-hook");
    let report = names.iter().position(|name| name == "token-limit.report");
    assert!(
        hook.is_some() && report.is_some() && hook < report,
        "the response hook ran, and the report followed it before on_response returned; saw {names:?}"
    );
    assert_eq!(
        reports(&calls),
        ["tokens=none status=200"],
        "the rejection body is not usage, so the report carries none, but it keeps the upstream status"
    );
    assert_eq!(outcome.report, OutputReport::Sent);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_encoding_rejection_reports_before_it_is_returned() {
    let policy = hook_policy(&[("llm-out", "cmf.llm_output", "{}")]);
    let (_dir, path, calls) = recorded_policy("test/or-encoded", &policy);
    let filter = read_write(filter_config(path));
    let head = Head::json(200).with("content-encoding", "gzip");
    let outcome = respond(&filter, &[head], |_| {}).await;
    let _rejected = rejection(outcome.action.expect("an unreadable response is a rejection"));
    assert_eq!(
        reports(&calls),
        ["tokens=none status=200"],
        "the model ran even though the response cannot be read, so the report is owed"
    );
    assert!(
        !plugins(&calls).contains(&"llm-out".to_owned()),
        "response policy never saw the unreadable body"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_is_not_a_plain_2xx_from_the_upstream_owes_no_report() {
    let cases = [
        ("non-2xx", Head::json(500)),
        ("rate limited", Head::json(429)),
        (
            "event stream",
            Head::json(200).with("content-type", "text/event-stream"),
        ),
        ("answered locally", Head::json(204).local()),
    ];
    for (label, head) in cases {
        let (_dir, path, calls) = recorded_policy("test/or-not-due", &token_policy("{}"));
        let outcome = respond(&filter(path), &[head], |_| {}).await;
        assert_eq!(outcome.report, OutputReport::NotDue, "{label}");
        assert!(reports(&calls).is_empty(), "{label}: {calls:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denied_llm_input_owes_no_report_even_if_a_head_arrives() {
    let deny = "{deny: ratelimit.exceeded}";
    let (_dir, path, calls) = recorded_policy("test/or-input-denied", &token_policy(deny));
    let outcome = respond(&filter(path), &[Head::json(204)], |_| {}).await;
    assert_eq!(
        outcome.report,
        OutputReport::NotDue,
        "a denied request never reached the model"
    );
    assert!(reports(&calls).is_empty(), "{calls:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_without_the_report_hook_arms_nothing() {
    let (_dir, path, calls) = recorded_policy("test/or-no-hook", &LLM_INPUT_LIMITER.replace("{deny}", "{}"));
    let outcome = respond(&filter(path), &[Head::json(204)], |_| {}).await;
    assert_eq!(outcome.report, OutputReport::NotDue);
    assert!(reports(&calls).is_empty(), "{calls:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejection_without_a_report_hook_takes_no_response_snapshot() {
    let policy = hook_policy(&[("resp-hook", "http.response", "{deny: authz.denied}")]).replace(
        "hooks: [ratelimit.llm_input, ratelimit.llm_output]",
        "hooks: [ratelimit.llm_input]",
    );
    let (_dir, path, calls) = recorded_policy("test/or-no-hook-rejection", &policy);
    let outcome = respond(&read_write(filter_config(path)), &[Head::json(200)], |_| {}).await;
    let _rejected = rejection(outcome.action.expect("a deny is a rejection, not an error"));
    assert!(reports(&calls).is_empty(), "{calls:?}");
    assert!(
        !outcome.response_snapshotted,
        "with no report to send, the rejection path must not copy the response head into state"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_table_skips_the_report_instead_of_starting_a_fresh_one() {
    let (_dir, path, calls) = recorded_policy("test/or-lost-table", &token_policy("{}"));
    let outcome = respond(&filter(path), &[Head::json(204)], |ctx| {
        state_mut(ctx).take_table().expect("the check left a table");
    })
    .await;
    assert!(
        reports(&calls).is_empty(),
        "a report on a fresh table would find no limiter context: {calls:?}"
    );
    assert_eq!(
        outcome.report,
        OutputReport::Sent,
        "the report was claimed, then dropped"
    );
    assert!(
        matches!(outcome.action, Ok(FilterAction::Continue)),
        "the response is unchanged"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_that_denies_is_logged_and_never_enforced() {
    let (_dir, path, calls) = recorded_policy(
        "test/or-report-denied",
        &token_policy("{deny_report: ratelimit.exceeded}"),
    );
    let outcome = respond(&filter(path), &[Head::json(204)], |_| {}).await;
    assert_eq!(reports(&calls).len(), 1, "the report ran and denied");
    assert!(
        matches!(outcome.action, Ok(FilterAction::Continue)),
        "a deny from the report must not touch the response: {:?}",
        outcome.action
    );
    assert!(outcome.table_intact, "later hooks keep their context table");
}

// -----------------------------------------------------------------------------
// End of stream
// -----------------------------------------------------------------------------

/// A completion that reports 60 tokens.
const WITH_USAGE: &str =
    r#"{"model":"m1","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":50,"total_tokens":60}}"#;

#[tokio::test(flavor = "multi_thread")]
async fn a_buffered_body_reports_the_usage_it_carries() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-usage", &token_policy("{}"));
    let outcome = respond_with_body(&filter(path), Head::json(200), Tail::buffered(WITH_USAGE)).await;
    assert!(
        matches!(outcome.action, Ok(FilterAction::Continue)),
        "{:?}",
        outcome.action
    );
    assert_eq!(reports(&calls), ["tokens=60 status=200"]);
    assert_eq!(outcome.report, OutputReport::Sent);
    assert_eq!(
        outcome.body.as_deref(),
        Some(WITH_USAGE.as_bytes()),
        "the report never changes the body"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_without_readable_usage_reports_no_tokens() {
    let cases = [
        ("no usage", r#"{"model":"m1","choices":[]}"#),
        ("not JSON", "upstream says hello"),
        ("not an object", "[1,2,3]"),
        ("empty", ""),
    ];
    for (label, body) in cases {
        let (_dir, path, calls) = recorded_policy("test/or-eos-no-usage", &token_policy("{}"));
        let _outcome = respond_with_body(&filter(path), Head::json(200), Tail::buffered(body)).await;
        assert_eq!(
            reports(&calls),
            ["tokens=none status=200"],
            "{label}: the limiter is told there is no usage so it can apply its own charge"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_end_of_stream_with_no_body_reports_no_tokens() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-absent", &token_policy("{}"));
    let _outcome = respond_with_body(&filter(path), Head::json(200), Tail::absent()).await;
    assert_eq!(reports(&calls), ["tokens=none status=200"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zero_usage_is_reported_as_zero_not_as_missing() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-zero", &token_policy("{}"));
    let body = r#"{"model":"m1","usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}"#;
    let _outcome = respond_with_body(&filter(path), Head::json(200), Tail::buffered(body)).await;
    assert_eq!(reports(&calls), ["tokens=0 status=200"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_released_buffer_is_a_fragment_that_is_never_parsed() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-fragment", &token_policy("{}"));
    let outcome = respond_with_body(&filter(path), Head::json(200), Tail::fragment(WITH_USAGE)).await;
    assert_eq!(
        reports(&calls),
        ["tokens=none status=200"],
        "after a release the body is only the last chunk, so its usage would be a guess"
    );
    assert_eq!(outcome.report, OutputReport::Sent);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_report_falls_back_to_the_whole_body_under_a_neighbors_stream_buffer() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-read-only-neighbor-buffer", &token_policy("{}"));
    let policy = PolicyFilter::new(filter_config(path), None).unwrap();
    let mut response = Head::json(200).response();
    let mut req = request(Some("alice"));
    req.uri = "/v1/chat/completions".parse().unwrap();
    let mut ctx = context(&req, 1);
    admit_with_success_head(&policy, &mut ctx, &mut response).await;

    ctx.response_body_mode = BodyMode::StreamBuffer { max_bytes: None };
    let (first, _rest) = WITH_USAGE.split_at(WITH_USAGE.find("\"usage\"").unwrap());
    let mut chunk = Some(Bytes::from_static(first.as_bytes()));
    let action = policy.on_response_body(&mut ctx, &mut chunk, false).await.unwrap();
    assert!(matches!(action, FilterAction::Continue), "{action:?}");

    let mut chunk = Some(Bytes::from_static(WITH_USAGE.as_bytes()));
    let action = policy.on_response_body(&mut ctx, &mut chunk, true).await.unwrap();
    assert!(matches!(action, FilterAction::Continue), "{action:?}");

    assert_eq!(
        reports(&calls),
        ["tokens=60 status=200"],
        "a neighbor forcing StreamBuffer for the whole response hands the full document to the \
         end-of-stream call after the scan already saw its first half, and the report must \
         survive that without corrupting or double-counting"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_scan_reassembles_usage_split_across_stream_chunks() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-read-only-split", &token_policy("{}"));
    let policy = PolicyFilter::new(filter_config(path), None).unwrap();
    let mut response = Head::json(200).response();
    let mut req = request(Some("alice"));
    req.uri = "/v1/chat/completions".parse().unwrap();
    let mut ctx = context(&req, 1);
    admit_with_success_head(&policy, &mut ctx, &mut response).await;

    let inside_usage_key = WITH_USAGE.find("\"usage\"").unwrap() + 3;
    let inside_total_value = WITH_USAGE.find("60}").unwrap() + 1;
    let (head, rest) = WITH_USAGE.split_at(inside_usage_key);
    let (middle, tail) = rest.split_at(inside_total_value - inside_usage_key);
    for piece in [head, middle, tail] {
        let mut chunk = Some(Bytes::from_static(piece.as_bytes()));
        let action = policy.on_response_body(&mut ctx, &mut chunk, false).await.unwrap();
        assert!(matches!(action, FilterAction::Continue), "{action:?}");
        assert_eq!(
            chunk.as_deref(),
            Some(piece.as_bytes()),
            "the scan is an observer: a streamed chunk passes through untouched"
        );
    }

    let mut end = Some(Bytes::new());
    let action = policy.on_response_body(&mut ctx, &mut end, true).await.unwrap();
    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert_eq!(
        reports(&calls),
        ["tokens=60 status=200"],
        "the scan reassembled `usage` from chunks that cut inside its key name and \
         inside the total_tokens value, as a streaming socket would"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_usage_that_is_not_json_reports_no_tokens() {
    let cases = [
        ("not JSON", r#"{"model":"m1","choices":[],"usage":nope}"#),
        ("a number", r#"{"model":"m1","choices":[],"usage":5}"#),
        ("null", r#"{"model":"m1","choices":[],"usage":null}"#),
        ("an empty object", r#"{"model":"m1","choices":[],"usage":{}}"#),
    ];
    for (label, body) in cases {
        let (_dir, path, calls) = recorded_policy("test/or-eos-read-only-unusable", &token_policy("{}"));
        let policy = PolicyFilter::new(filter_config(path), None).unwrap();
        let mut response = Head::json(200).response();
        let mut req = request(Some("alice"));
        req.uri = "/v1/chat/completions".parse().unwrap();
        let mut ctx = context(&req, 1);
        admit_with_success_head(&policy, &mut ctx, &mut response).await;

        let mut chunk = Some(Bytes::from_static(body.as_bytes()));
        let action = policy.on_response_body(&mut ctx, &mut chunk, false).await.unwrap();
        assert!(matches!(action, FilterAction::Continue), "{action:?}");
        let mut end = Some(Bytes::new());
        let action = policy.on_response_body(&mut ctx, &mut end, true).await.unwrap();
        assert!(matches!(action, FilterAction::Continue), "{action:?}");
        assert_eq!(
            reports(&calls),
            ["tokens=none status=200"],
            "{label}: a captured `usage` that holds no token counts is reported as absent, \
             so the limiter applies its own charge"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_report_keeps_scanning_after_a_neighbor_releases_mid_stream() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-read-only-release", &token_policy("{}"));
    let policy = PolicyFilter::new(filter_config(path), None).unwrap();
    let mut response = Head::json(200).response();
    let mut req = request(Some("alice"));
    req.uri = "/v1/chat/completions".parse().unwrap();
    let mut ctx = context(&req, 1);
    admit_with_success_head(&policy, &mut ctx, &mut response).await;

    ctx.response_body_mode = BodyMode::StreamBuffer { max_bytes: None };
    let inside_usage_key = WITH_USAGE.find("\"usage\"").unwrap() + 3;
    let (held, streamed) = WITH_USAGE.split_at(inside_usage_key);
    let mut chunk = Some(Bytes::from_static(held.as_bytes()));
    let action = policy.on_response_body(&mut ctx, &mut chunk, false).await.unwrap();
    assert!(matches!(action, FilterAction::Continue), "{action:?}");

    ctx.response_body_mode = BodyMode::Stream;
    let mut chunk = Some(Bytes::from_static(streamed.as_bytes()));
    let action = policy.on_response_body(&mut ctx, &mut chunk, false).await.unwrap();
    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    let mut end = Some(Bytes::new());
    let action = policy.on_response_body(&mut ctx, &mut end, true).await.unwrap();
    assert!(matches!(action, FilterAction::Continue), "{action:?}");
    assert_eq!(
        reports(&calls),
        ["tokens=60 status=200"],
        "the Release that ended the neighbor's buffering left the scan holding every chunk \
         it saw across the mode change, and the end-of-stream report resolved the split usage"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_that_owes_no_report_sends_none_at_end_of_stream() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-not-due", &token_policy("{}"));
    let outcome = respond_with_body(&filter(path), Head::json(500), Tail::buffered(WITH_USAGE)).await;
    assert!(reports(&calls).is_empty(), "a 500 is not a completion: {calls:?}");
    assert_eq!(outcome.report, OutputReport::NotDue);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_only_policy_passes_an_event_stream_through_as_it_arrives() {
    let (_dir, path, calls) = recorded_policy("test/or-sse-release", &token_policy("{}"));
    let policy = filter(path);
    let mut response = Head::json(200).with("content-type", "text/event-stream").response();
    let mut req = request(Some("alice"));
    req.uri = "/v1/chat/completions".parse().unwrap();
    let mut ctx = context(&req, 1);
    admit(&policy, &mut ctx).await;
    ctx.upstream_reached = true;
    ctx.response_header = Some(&mut response);
    let _head = policy.on_response(&mut ctx).await.unwrap();
    let mut chunk = Some(Bytes::from_static(b"data: {}\n\n"));
    let action = policy.on_response_body(&mut ctx, &mut chunk, false).await.unwrap();
    assert!(
        matches!(action, FilterAction::Release),
        "an event stream is never charged, so buffering it only delays the client: {action:?}"
    );
    assert!(reports(&calls).is_empty(), "{calls:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_report_runs_before_cmf_llm_output() {
    let policy = hook_policy(&[("llm-out", "cmf.llm_output", "{}")]);
    let (_dir, path, calls) = recorded_policy("test/or-eos-order", &policy);
    let _outcome = respond_with_body(
        &read_write(filter_config(path)),
        Head::json(200),
        Tail::buffered(WITH_USAGE),
    )
    .await;
    let names = plugins(&calls);
    let report = names.iter().position(|name| name == "token-limit.report");
    let response_policy = names.iter().position(|name| name == "llm-out");
    assert!(
        report.is_some() && response_policy.is_some() && report < response_policy,
        "the report goes first, so a response-policy deny cannot lose it; saw {names:?}"
    );
    assert_eq!(reports(&calls), ["tokens=60 status=200"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cmf_llm_output_deny_still_reports_the_tokens_spent() {
    let policy = hook_policy(&[("llm-out", "cmf.llm_output", "{deny: content.blocked}")]);
    let (_dir, path, calls) = recorded_policy("test/or-eos-deny", &policy);
    let outcome = respond_with_body(
        &read_write(filter_config(path)),
        Head::json(200),
        Tail::buffered(WITH_USAGE),
    )
    .await;
    assert!(
        outcome.body.as_deref() != Some(WITH_USAGE.as_bytes()),
        "the deny replaced the body, so the response policy ran"
    );
    assert_eq!(
        reports(&calls),
        ["tokens=60 status=200"],
        "the model spent them whether or not the client sees the answer"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_report_sees_the_local_state_llm_input_left_in_the_table() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-local-state", &token_policy("{stash: from-llm-input}"));
    let _outcome = respond_with_body(&filter(path), Head::json(200), Tail::buffered(WITH_USAGE)).await;
    let seen: Vec<String> = calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, ..)| name == "token-limit.report-local")
        .map(|(.., value)| value.clone())
        .collect();
    assert_eq!(
        seen,
        ["from-llm-input"],
        "the report runs on the request's table, so the limiter can settle what it checked"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn two_policy_instances_each_report_to_their_own_engine_once() {
    let (_dir_a, path_a, calls_a) = recorded_policy("test/or-eos-twin-a", &token_policy("{}"));
    let (_dir_b, path_b, calls_b) = recorded_policy("test/or-eos-twin-b", &token_policy("{}"));
    let filters = [filter(path_a), filter(path_b)];
    let mut response = Head::json(200).response();
    let mut req = request(Some("alice"));
    req.uri = "/v1/chat/completions".parse().unwrap();
    let mut ctx = context(&req, 1);
    for (id, filter) in filters.iter().enumerate() {
        ctx.current_filter_id = Some(id);
        admit(filter, &mut ctx).await;
    }
    ctx.response_header = Some(&mut response);
    ctx.upstream_reached = true;
    for (id, filter) in filters.iter().enumerate() {
        ctx.current_filter_id = Some(id);
        let _head = filter.on_response(&mut ctx).await.unwrap();
        let tail = Tail::buffered(WITH_USAGE);
        let _end = end_body(filter, &mut ctx, tail, &mut None).await.unwrap();
    }
    assert_eq!(reports(&calls_a), ["tokens=60 status=200"], "the first instance");
    assert_eq!(reports(&calls_b), ["tokens=60 status=200"], "the second instance");
}

/// The order in which the limiter's report and the response policy ran, when
/// the host supplied a response context so response policy sees metadata only.
async fn metadata_only_order(kind: &'static str, head: Head, tail: Option<Tail>) -> Vec<String> {
    // Only a plugin that declares this capability survives into the engine that
    // sees metadata and no content.
    let policy = hook_policy(&[("llm-out", "cmf.llm_output", "{}")]).replace(
        "hooks: [cmf.llm_output]\n",
        "hooks: [cmf.llm_output]\n    capabilities: [metadata_only_response]\n",
    );
    let (_dir, path, calls) = recorded_policy(kind, &policy);
    let supply = |ctx: &mut HttpFilterContext<'_>| {
        ctx.extensions
            .insert(PolicyResponseContext::new(std::collections::HashMap::new()));
    };
    let filter = read_write(filter_config(path));
    let _outcome = respond_with(&filter, &[head], tail, supply).await;
    plugins(&calls)
        .into_iter()
        .filter(|name| name == "token-limit.report" || name == "llm-out")
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_report_precedes_metadata_only_response_policy_at_end_of_stream() {
    let tail = Tail::buffered("upstream says hello");
    let order = metadata_only_order("test/or-eos-metadata", Head::json(200), Some(tail)).await;
    assert_eq!(order, ["token-limit.report", "llm-out"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_report_precedes_metadata_only_response_policy_at_the_head() {
    let order = metadata_only_order("test/or-head-metadata", Head::json(204), None).await;
    assert_eq!(order, ["token-limit.report", "llm-out"]);
}

/// Three plugins on the report hook that each hold 900 ms, under an engine
/// timeout of 1 s: every handler finishes in time, but together they pass the
/// dispatch bound (twice the engine timeout), so the dispatch fails.
fn slow_report_policy() -> String {
    let slow = "{hold_ms: 900}";
    hook_policy(&[
        ("slow-0", "ratelimit.llm_output", slow),
        ("slow-1", "ratelimit.llm_output", slow),
        ("slow-2", "ratelimit.llm_output", slow),
        ("llm-out", "cmf.llm_output", "{}"),
    ])
    .replace("dispatch: hooks", "dispatch: hooks\n  plugin_timeout: 1")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_past_the_dispatch_bound_leaves_cmf_llm_output_its_table() {
    let (_dir, path, calls) = recorded_policy("test/or-eos-timeout", &slow_report_policy());
    let outcome = respond_with_body(
        &read_write(filter_config(path)),
        Head::json(200),
        Tail::buffered(WITH_USAGE),
    )
    .await;
    assert!(
        matches!(outcome.action, Ok(FilterAction::Continue)),
        "a failed report never fails the response: {:?}",
        outcome.action
    );
    assert_eq!(outcome.report, OutputReport::Sent, "the report was claimed, then lost");
    assert!(
        plugins(&calls).contains(&"llm-out".to_owned()),
        "response policy still ran after the report failed: {:?}",
        plugins(&calls)
    );
    assert!(outcome.table_intact, "the table the failed dispatch took is back");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The token limiter policy, with `limiter_config` as the limiter's config.
fn token_policy(limiter_config: &str) -> String {
    LLM_TOKEN_LIMITER.replace("{deny}", limiter_config)
}

/// The token limiter policy dispatched by hook, with one more plugin of the
/// recorder kind per `(name, hook, config)` in `extra`.
///
/// Steps are what name a plugin under the default dispatch, and a response-side
/// plugin has none, so these policies run every declared hook instead.
fn hook_policy(extra: &[(&str, &str, &str)]) -> String {
    let plugins = LLM_TOKEN_LIMITER
        .split("global:")
        .next()
        .unwrap()
        .replace("{deny}", "{}");
    let extra: String = extra
        .iter()
        .map(|(name, hook, config)| {
            format!("  - name: {name}\n    kind: {{kind}}\n    hooks: [{hook}]\n    config: {config}\n")
        })
        .collect();
    format!("engine_settings:\n  dispatch: hooks\n{plugins}{extra}")
}

/// A filter over `config` that buffers and may rewrite response bodies, for a
/// policy with no `llm:` routes.
fn read_write(config: PolicyFilterConfig) -> PolicyFilter {
    PolicyFilter::new(
        PolicyFilterConfig {
            body_access: BodyAccessMode::ReadWrite,
            ..without_routes(config)
        },
        None,
    )
    .unwrap()
}

/// `config` admitting a model that no route names.
fn without_routes(config: PolicyFilterConfig) -> PolicyFilterConfig {
    PolicyFilterConfig {
        llm: super::config::LlmOptions {
            require_route: false,
            ..Default::default()
        },
        ..config
    }
}

/// The `tokens=... status=...` summary of each report the limiter received.
fn reports(calls: &Calls) -> Vec<String> {
    calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, ..)| name == "token-limit.report")
        .map(|(.., summary)| summary.clone())
        .collect()
}

/// A response head from the upstream.
struct Head {
    /// The status line's code.
    status: u16,
    /// Header names and values, replacing any default of the same name.
    headers: Vec<(&'static str, &'static str)>,
    /// Whether the upstream produced it, as opposed to a filter answering locally.
    upstream_reached: bool,
}

impl Head {
    /// A JSON head with a body of unknown usage.
    fn json(status: u16) -> Self {
        Self {
            status,
            headers: vec![("content-type", "application/json"), ("content-length", "42")],
            upstream_reached: true,
        }
    }

    /// This head with header `name` set to `value`.
    fn with(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.retain(|(existing, _)| *existing != name);
        self.headers.push((name, value));
        self
    }

    /// The response the filter sees for this head.
    fn response(&self) -> crate::context::Response {
        let mut response = crate::test_utils::make_response();
        response.status = StatusCode::from_u16(self.status).unwrap();
        for (name, value) in &self.headers {
            response.headers.insert(*name, HeaderValue::from_static(value));
        }
        response
    }

    /// This head as a filter's own answer, not the upstream's.
    fn local(mut self) -> Self {
        self.upstream_reached = false;
        self
    }
}

/// What the response phase left behind.
struct Outcome {
    /// The last head's verdict.
    action: Result<FilterAction, FilterError>,
    /// Where the report stands.
    report: OutputReport,
    /// Whether the request's context table can still be used.
    table_intact: bool,
    /// Whether the response head was copied into the request state.
    response_snapshotted: bool,
    /// The body after the response phase, when one was delivered.
    body: Option<Bytes>,
}

/// The end of a response body, delivered after the heads.
struct Tail {
    /// The bytes the filter sees at end of stream, or `None` for no body at all.
    body: Option<&'static str>,
    /// The body mode in force at that point: `StreamBuffer` when the filter
    /// holds the whole body, `Stream` once a release made it a fragment.
    mode: BodyMode,
}

impl Tail {
    /// A complete buffered body.
    fn buffered(body: &'static str) -> Self {
        Self {
            body: Some(body),
            mode: BodyMode::StreamBuffer { max_bytes: None },
        }
    }

    /// A buffered response whose end of stream carries no body at all.
    fn absent() -> Self {
        Self {
            body: None,
            mode: BodyMode::StreamBuffer { max_bytes: None },
        }
    }

    /// The last chunk of a response whose buffer was released earlier.
    fn fragment(body: &'static str) -> Self {
        Self {
            body: Some(body),
            mode: BodyMode::Stream,
        }
    }
}

/// Admit an inference request for model `m1`, run `prepare` on its context,
/// then deliver each of `heads` to the response phase in turn.
async fn respond(filter: &PolicyFilter, heads: &[Head], prepare: impl FnOnce(&mut HttpFilterContext<'_>)) -> Outcome {
    respond_with(filter, heads, None, prepare).await
}

/// [`respond`], then end the body with `tail`.
async fn respond_with_body(filter: &PolicyFilter, head: Head, tail: Tail) -> Outcome {
    respond_with(filter, &[head], Some(tail), |_| {}).await
}

/// Admit an inference request for model `m1` through `filter`'s request phase.
async fn admit(filter: &PolicyFilter, ctx: &mut HttpFilterContext<'_>) {
    let gate = filter.on_request(ctx).await.unwrap();
    assert!(matches!(gate, FilterAction::Continue), "gate: {gate:?}");
    let mut body = Some(Bytes::from_static(br#"{"model":"m1","messages":[]}"#));
    let _verdict = filter.on_request_body(ctx, &mut body, true).await.unwrap();
}

/// [`admit`], then deliver a 2xx head the upstream produced, leaving a report
/// owed and armed, with the scan beside it under `read_only`.
async fn admit_with_success_head<'a>(
    policy: &PolicyFilter,
    ctx: &mut HttpFilterContext<'a>,
    response: &'a mut crate::context::Response,
) {
    admit(policy, ctx).await;
    ctx.upstream_reached = true;
    ctx.response_header = Some(response);
    let _head = policy.on_response(ctx).await.unwrap();
}

/// Deliver `tail` as the end of the response body, leaving what the filter did
/// to it in `body`.
async fn end_body(
    filter: &PolicyFilter,
    ctx: &mut HttpFilterContext<'_>,
    tail: Tail,
    body: &mut Option<Bytes>,
) -> Result<FilterAction, FilterError> {
    *body = tail.body.map(|text| Bytes::from_static(text.as_bytes()));
    ctx.response_body_mode = tail.mode;
    ctx.response_body_bytes = body.as_ref().map_or(0, |bytes| u64::try_from(bytes.len()).unwrap());
    filter.on_response_body(ctx, body, true).await
}

/// The shared flow behind [`respond`] and [`respond_with_body`].
async fn respond_with(
    filter: &PolicyFilter,
    heads: &[Head],
    tail: Option<Tail>,
    prepare: impl FnOnce(&mut HttpFilterContext<'_>),
) -> Outcome {
    // Built first: the context borrows every response for as long as it lives.
    let mut responses: Vec<_> = heads.iter().map(Head::response).collect();
    let mut req = request(Some("alice"));
    req.uri = "/v1/chat/completions".parse().unwrap();
    let mut ctx = context(&req, 1);
    admit(filter, &mut ctx).await;
    prepare(&mut ctx);
    let mut action = Ok(FilterAction::Continue);
    for (head, response) in heads.iter().zip(responses.iter_mut()) {
        ctx.upstream_reached = head.upstream_reached;
        ctx.response_header = Some(response);
        action = filter.on_response(&mut ctx).await;
    }
    let mut body = None;
    if let Some(tail) = tail {
        action = end_body(filter, &mut ctx, tail, &mut body).await;
    }
    Outcome {
        action,
        report: state(&ctx).map_or_else(OutputReport::default, |state| state.limits.llm_output),
        table_intact: state(&ctx).is_some_and(|state| state.clone_table().is_ok()),
        response_snapshotted: state(&ctx).is_some_and(|state| state.response_status.is_some()),
        body,
    }
}
