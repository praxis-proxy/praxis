// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional integration test for the Policy inference token rate limiting
//! example (`examples/configs/security/policy-llm-token-rate-limit.yaml`).
//!
//! Drives `ratelimit.llm_input` and `ratelimit.llm_output` through a real proxy.
//! The budget is 100 tokens per model. A backend reporting 60 tokens per call
//! spends it in two requests, so the third is 429. A backend reporting no usage,
//! or zero, is charged the fixture's `missing_usage_charge` of 100, so the
//! second request is 429. A counting backend proves a denied request never
//! reaches it. The example's own `body_access: read_write` is covered first;
//! the `_under_read_only` variants repeat the same scenarios with the
//! example's `body_access` overridden, proving the incremental scan resolves
//! the same usage over a real, arbitrarily chunked socket.

use std::{collections::HashMap, sync::atomic::Ordering};

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_status, patch_yaml, start_proxy, start_request_counting_backend,
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// A completion that reports 60 tokens.
const SIXTY_TOKENS: &str =
    r#"{"model":"gpt-4o","usage":{"prompt_tokens":10,"completion_tokens":50,"total_tokens":60}}"#;

/// A completion that reports no usage at all.
const NO_USAGE: &str = r#"{"model":"gpt-4o","choices":[]}"#;

/// A completion that reports zero tokens.
const ZERO_USAGE: &str = r#"{"model":"gpt-4o","usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}"#;

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn policy_llm_token_rate_limit_settles_the_budget_on_reported_tokens() {
    let (backend, hits) = start_request_counting_backend(SIXTY_TOKENS);
    let proxy = start_proxy(&load_example(free_port(), backend.port()));

    for attempt in 1..=2 {
        let raw = send(proxy.addr(), "gpt-4o");
        assert_eq!(parse_status(&raw), 200, "attempt {attempt} is under the budget: {raw}");
    }

    let before_deny = hits.load(Ordering::SeqCst);
    let denied = send(proxy.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&denied),
        429,
        "two responses of 60 tokens spent the 100 token budget: {denied}"
    );
    assert_eq!(header(&denied, "X-Policy-Violation"), Some("ratelimit.exceeded"));
    let retry: u64 = header(&denied, "Retry-After")
        .and_then(|value| value.parse().ok())
        .expect("a positive Retry-After");
    assert!(retry >= 1);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before_deny,
        "the denied request never reached the backend; the harness readiness probe is a \
         non-inference request that does reach it, so the count before the deny is the baseline"
    );

    let other = send(proxy.addr(), "gpt-4o-mini");
    assert_eq!(parse_status(&other), 200, "another model has its own budget: {other}");
}

#[test]
fn policy_llm_token_rate_limit_settles_the_budget_on_reported_tokens_under_read_only() {
    let (backend, hits) = start_request_counting_backend(SIXTY_TOKENS);
    let proxy = start_proxy(&load_example_with_body_access(free_port(), backend.port(), "read_only"));

    for attempt in 1..=2 {
        let raw = send(proxy.addr(), "gpt-4o");
        assert_eq!(parse_status(&raw), 200, "attempt {attempt} is under the budget: {raw}");
    }

    let before_deny = hits.load(Ordering::SeqCst);
    let denied = send(proxy.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&denied),
        429,
        "read_only resolves the same usage as read_write by scanning the response as it streams: {denied}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before_deny,
        "the denied request never reached the backend"
    );
}

#[test]
fn policy_llm_token_rate_limit_charges_the_fallback_when_the_response_has_no_usage() {
    assert_fallback_charged(NO_USAGE, "read_write");
}

#[test]
fn policy_llm_token_rate_limit_charges_the_fallback_when_the_response_reports_zero_tokens() {
    assert_fallback_charged(ZERO_USAGE, "read_write");
}

#[test]
fn policy_llm_token_rate_limit_charges_the_fallback_under_read_only_when_the_response_has_no_usage() {
    assert_fallback_charged(NO_USAGE, "read_only");
}

#[test]
fn policy_llm_token_rate_limit_charges_the_fallback_under_read_only_when_the_response_reports_zero_tokens() {
    assert_fallback_charged(ZERO_USAGE, "read_only");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// With a backend answering `body`, one request is charged the fixture's
/// `missing_usage_charge` (the whole budget), so the next is 429.
fn assert_fallback_charged(body: &str, body_access: &str) {
    let (backend, _hits) = start_request_counting_backend(body);
    let proxy = start_proxy(&load_example_with_body_access(free_port(), backend.port(), body_access));

    let first = send(proxy.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&first),
        200,
        "the first request is under the budget: {first}"
    );
    let second = send(proxy.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&second),
        429,
        "a response without usable usage is charged missing_usage_charge: {second}"
    );
}

/// Load the example with its policy pointed at the fixture and
/// `body_access: read_write`, as the example ships.
fn load_example(proxy_port: u16, backend_port: u16) -> Config {
    load_example_with_body_access(proxy_port, backend_port, "read_write")
}

/// Load the example with its policy pointed at the fixture, and the
/// example's `body_access: read_write` overridden to `body_access`.
fn load_example_with_body_access(proxy_port: u16, backend_port: u16, body_access: &str) -> Config {
    let example_path = example_config_path("security/policy-llm-token-rate-limit.yaml");
    let policy_path = format!(
        "{}/fixtures/llm-token-rate-limit-policy.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&example_path).unwrap_or_else(|e| panic!("read {example_path}: {e}"));
    let with_policy = raw
        .replace("/etc/praxis/llm-token-rate-limit-policy.yaml", &policy_path)
        .replace("body_access: read_write", &format!("body_access: {body_access}"));
    let patched = patch_yaml(
        &with_policy,
        proxy_port,
        &HashMap::from([("127.0.0.1:3000", backend_port)]),
    );
    Config::from_yaml(&patched).unwrap_or_else(|e| panic!("parse security/policy-llm-token-rate-limit.yaml: {e}"))
}

/// Send a Chat Completions request for `model`.
fn send(addr: &str, model: &str) -> String {
    let body = format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"hi"}}]}}"#);
    http_send(
        addr,
        &format!(
            "POST /v1/chat/completions HTTP/1.1\r\n\
             Host: localhost\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {body}",
            body.len(),
        ),
    )
}

/// The value of response header `name`, if present.
fn header<'r>(raw: &'r str, name: &str) -> Option<&'r str> {
    raw.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}
