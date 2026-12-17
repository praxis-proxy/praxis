// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The `ratelimit.llm_output` report at the response head: when it is armed,
//! which head-time paths send it, and that a failing report never changes the
//! response.

use bytes::Bytes;
use http::{HeaderValue, StatusCode};

use super::{
    config::{BodyAccessMode, PolicyFilterConfig},
    filter::PolicyFilter,
    rate_limit_tests::{
        Calls, LLM_INPUT_LIMITER, LLM_TOKEN_LIMITER, context, filter, filter_config, plugins, recorded_policy,
        rejection, request,
    },
    request_state::{OutputReport, state, state_mut},
};
use crate::{
    FilterAction, FilterError,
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
    let outcome = respond(&read_only_without_routes(path), &[Head::json(200)], |_| {}).await;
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
    let outcome = respond(&read_only_without_routes(path), &[Head::json(200)], |_| {}).await;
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

/// A read-only filter over `path`, for a policy with no `llm:` routes.
fn read_only_without_routes(path: String) -> PolicyFilter {
    PolicyFilter::new(without_routes(filter_config(path)), None).unwrap()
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
}

/// Admit an inference request for model `m1`, run `prepare` on its context,
/// then deliver each of `heads` to the response phase in turn.
async fn respond(filter: &PolicyFilter, heads: &[Head], prepare: impl FnOnce(&mut HttpFilterContext<'_>)) -> Outcome {
    // Built first: the context borrows every response for as long as it lives.
    let mut responses: Vec<_> = heads.iter().map(Head::response).collect();
    let mut req = request(Some("alice"));
    req.uri = "/v1/chat/completions".parse().unwrap();
    let mut ctx = context(&req, 1);
    let gate = filter.on_request(&mut ctx).await.unwrap();
    assert!(matches!(gate, FilterAction::Continue), "gate: {gate:?}");
    let mut body = Some(Bytes::from_static(br#"{"model":"m1","messages":[]}"#));
    let _verdict = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    prepare(&mut ctx);
    let mut action = Ok(FilterAction::Continue);
    for (head, response) in heads.iter().zip(responses.iter_mut()) {
        ctx.upstream_reached = head.upstream_reached;
        ctx.response_header = Some(response);
        action = filter.on_response(&mut ctx).await;
    }
    Outcome {
        action,
        report: state(&ctx).map_or_else(OutputReport::default, |state| state.limits.llm_output),
        table_intact: state(&ctx).is_some_and(|state| state.clone_table().is_ok()),
        response_snapshotted: state(&ctx).is_some_and(|state| state.response_status.is_some()),
    }
}
