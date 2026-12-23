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
//! the same usage over a real socket whose separately-flushed chunks cut
//! inside the `usage` field.
//!
//! Two further scenarios pin the `read_only` contract: a `json_body` neighbor
//! that buffers and rewrites the response still redacts every chunk while the
//! report settles the tokens from the rewritten body, and a response that
//! owes no report (a non-2xx) is delivered byte for byte and chunk for chunk
//! as through a policy without the `ratelimit.llm_output` hook. A neighbor
//! that removes `usage` instead leaves the report on `missing_usage_charge`,
//! proving the report reads the neighbor's rewritten body, not the bytes the
//! backend sent.

use std::{collections::HashMap, sync::atomic::Ordering};

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_body, parse_status, patch_yaml, start_chunked_response_backend,
    start_proxy, start_request_counting_backend,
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

/// A completion that also carries a field a `json_body` neighbor redacts.
const REDACTED_NEIGHBOR_TOKENS: &str =
    r#"{"model":"gpt-4o","internal":"drop-me","usage":{"prompt_tokens":10,"completion_tokens":50,"total_tokens":60}}"#;

/// An upstream error body: a response that owes no report.
const UPSTREAM_ERROR: &str = r#"{"error":"upstream exploded","detail":"boom"}"#;

/// The `body_access` line the example ships, which every variant overrides.
const BODY_ACCESS: &str = "body_access: read_write";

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
    let (backend, hits) = start_chunked_response_backend("HTTP/1.1 200 OK", SIXTY_TOKENS, &[21, 85]);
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
        "read_only resolves the same usage as read_write by scanning the response as it streams, \
         reassembling `usage` from chunks whose boundaries cut inside it: {denied}"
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

#[test]
fn policy_llm_token_rate_limit_redacts_every_chunk_beside_json_body_and_still_reports() {
    let (backend, _hits) = start_chunked_response_backend("HTTP/1.1 200 OK", REDACTED_NEIGHBOR_TOKENS, &[22, 42, 106]);
    let proxy = start_proxy(&load_example_with_removing_neighbor(
        free_port(),
        backend.port(),
        &["/internal"],
    ));

    for attempt in 1..=2 {
        let raw = send(proxy.addr(), "gpt-4o");
        assert_eq!(parse_status(&raw), 200, "attempt {attempt} is under the budget: {raw}");
        assert!(
            !raw.contains("drop-me"),
            "no chunk of the response carries the field the neighbor removes: {raw}"
        );
        let redacted: serde_json::Value = serde_json::from_str(&parse_body(&raw))
            .unwrap_or_else(|e| panic!("the redacted response is still valid JSON: {raw}: {e}"));
        assert!(redacted.get("internal").is_none(), "json_body removed /internal: {raw}");
        assert_eq!(
            redacted["usage"]["total_tokens"], 60,
            "the usage the report scans survives the neighbor's rewrite: {raw}"
        );
    }

    let denied = send(proxy.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&denied),
        429,
        "the report settled the tokens from the neighbor's rewritten body: {denied}"
    );
}

#[test]
fn policy_llm_token_rate_limit_charges_the_fallback_when_a_neighbor_removes_usage() {
    let (backend, _hits) = start_chunked_response_backend("HTTP/1.1 200 OK", SIXTY_TOKENS, &[21, 85]);
    let proxy = start_proxy(&load_example_with_removing_neighbor(
        free_port(),
        backend.port(),
        &["/usage"],
    ));

    let first = send(proxy.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&first),
        200,
        "the first request is under the budget: {first}"
    );
    let rewritten: serde_json::Value = serde_json::from_str(&parse_body(&first))
        .unwrap_or_else(|e| panic!("the response is still valid JSON: {first}: {e}"));
    assert!(rewritten.get("usage").is_none(), "the neighbor removed /usage: {first}");

    let second = send(proxy.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&second),
        429,
        "the report read the neighbor's rewritten body and charged missing_usage_charge, not \
         the 60 tokens the original body carried: {second}"
    );
}

#[test]
fn policy_llm_token_rate_limit_delivers_a_response_owing_no_report_byte_for_byte() {
    let (backend, _hits) = start_chunked_response_backend("HTTP/1.1 500 Internal Server Error", UPSTREAM_ERROR, &[20]);
    let baseline = start_proxy(&load_example_with_fixture(
        free_port(),
        backend.port(),
        "llm-rate-limit-policy.yaml",
        "read_only",
    ));
    let treatment = start_proxy(&load_example_with_body_access(free_port(), backend.port(), "read_only"));

    let expected = send(baseline.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&expected),
        500,
        "the baseline pipeline passes the upstream error through: {expected}"
    );
    let actual = send(treatment.addr(), "gpt-4o");
    assert_eq!(
        parse_status(&actual),
        500,
        "the non-2xx response is passed through rather than reported on: {actual}"
    );
    assert_eq!(
        without_date(&actual),
        without_date(&expected),
        "a response that owes no report is delivered byte for byte and chunk for chunk, \
         with only the proxy-generated Date masked, as through a policy without the report hook"
    );
}

/// The response with the proxy-generated `Date` value masked, so two captures
/// taken across a second boundary still compare byte for byte.
fn without_date(raw: &str) -> String {
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        return raw.to_owned();
    };
    let head = head
        .lines()
        .map(|line| {
            let is_date = line
                .split_once(':')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("date"));
            if is_date { "Date: <masked>" } else { line }
        })
        .collect::<Vec<_>>()
        .join("\r\n");
    format!("{head}\r\n\r\n{body}")
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// With a backend answering `body`, one request is charged the fixture's
/// `missing_usage_charge` (the whole budget), so the next is 429.
fn assert_fallback_charged(body: &str, body_access: &str) {
    let (backend, _hits) = start_chunked_response_backend("HTTP/1.1 200 OK", body, &[21, 85]);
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

/// Load the example with its policy pointed at `fixture`, and the example's
/// `body_access: read_write` overridden to `body_access`.
fn load_example_with_fixture(proxy_port: u16, backend_port: u16, fixture: &str, body_access: &str) -> Config {
    config_from_example_yaml(&example_yaml_with(fixture, body_access), proxy_port, backend_port)
}

/// Load the example with its policy pointed at the fixture, and the
/// example's `body_access: read_write` overridden to `body_access`.
fn load_example_with_body_access(proxy_port: u16, backend_port: u16, body_access: &str) -> Config {
    load_example_with_fixture(
        proxy_port,
        backend_port,
        "llm-token-rate-limit-policy.yaml",
        body_access,
    )
}

/// Load the example under `read_only` with a `json_body` neighbor listed after
/// `policy`, so it buffers the response and removes `pointers` before the
/// report reads the rewritten body.
fn load_example_with_removing_neighbor(proxy_port: u16, backend_port: u16, pointers: &[&str]) -> Config {
    let removals = pointers
        .iter()
        .map(|pointer| format!("          - {pointer}\n"))
        .collect::<String>();
    let neighbor = format!("      - filter: json_body\n        response_remove:\n{removals}\n      - filter: router");
    let yaml =
        example_yaml_with("llm-token-rate-limit-policy.yaml", "read_only").replace("      - filter: router", &neighbor);
    config_from_example_yaml(&yaml, proxy_port, backend_port)
}

/// The example's YAML with its policy path pointed at `fixture` and its
/// `body_access` set to `body_access`.
fn example_yaml_with(fixture: &str, body_access: &str) -> String {
    let example_path = example_config_path("security/policy-llm-token-rate-limit.yaml");
    let policy_path = format!("{}/fixtures/{fixture}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&example_path).unwrap_or_else(|e| panic!("read {example_path}: {e}"));
    let with_policy = raw.replace("/etc/praxis/llm-token-rate-limit-policy.yaml", &policy_path);
    assert_eq!(
        with_policy.matches(BODY_ACCESS).count(),
        1,
        "the example must carry exactly one `{BODY_ACCESS}` line to override; if it moved or \
         changed, the `read_only` variants would silently run under `read_write`"
    );
    with_policy.replace(BODY_ACCESS, &format!("body_access: {body_access}"))
}

/// Parse the example's YAML with its listener and backend addresses patched.
fn config_from_example_yaml(yaml: &str, proxy_port: u16, backend_port: u16) -> Config {
    let patched = patch_yaml(yaml, proxy_port, &HashMap::from([("127.0.0.1:3000", backend_port)]));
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
