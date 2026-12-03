// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional integration test for the Policy inference rate limiting example
//! (`examples/configs/security/policy-llm-rate-limit.yaml`).
//!
//! Drives `ratelimit.llm_input` through a real proxy: two requests for one
//! model spend the limit, the third is 429 with `Retry-After`, and a request
//! for another model keeps its own counter. A counting backend proves that no
//! denied request reaches it.

use std::{collections::HashMap, sync::atomic::Ordering};

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_status, patch_yaml, start_proxy, start_request_counting_backend,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn policy_llm_rate_limit_enforces_the_model_limit_end_to_end() {
    let (backend, hits) = start_request_counting_backend(r#"{"ok":true}"#);
    let config = load_example(free_port(), backend.port());
    let proxy = start_proxy(&config);

    for attempt in 1..=2 {
        let raw = send(proxy.addr(), "gpt-4o");
        assert_eq!(parse_status(&raw), 200, "attempt {attempt} is under the limit: {raw}");
    }

    // The harness readiness probe is a non-inference request and reaches the
    // backend, so compare against the count before the denied request.
    let before_deny = hits.load(Ordering::SeqCst);
    let denied = send(proxy.addr(), "gpt-4o");
    assert_eq!(parse_status(&denied), 429, "the third gpt-4o request is over: {denied}");
    assert_eq!(header(&denied, "X-Policy-Violation"), Some("ratelimit.exceeded"));
    let retry: u64 = header(&denied, "Retry-After")
        .and_then(|value| value.parse().ok())
        .expect("a positive Retry-After");
    assert!(retry >= 1);
    assert!(
        !denied.contains("per-model"),
        "the limiter namespace never reaches the client"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before_deny,
        "the denied request never reached the backend"
    );

    let other = send(proxy.addr(), "gpt-4o-mini");
    assert_eq!(
        parse_status(&other),
        200,
        "another model keeps its own counter: {other}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        before_deny.saturating_add(1),
        "the admitted request reached the backend"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Load the example with its policy pointed at the fixture.
fn load_example(proxy_port: u16, backend_port: u16) -> Config {
    let example_path = example_config_path("security/policy-llm-rate-limit.yaml");
    let policy_path = format!("{}/fixtures/llm-rate-limit-policy.yaml", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&example_path).unwrap_or_else(|e| panic!("read {example_path}: {e}"));
    let with_policy = raw.replace("/etc/praxis/llm-rate-limit-policy.yaml", &policy_path);
    let patched = patch_yaml(
        &with_policy,
        proxy_port,
        &HashMap::from([("127.0.0.1:3000", backend_port)]),
    );
    Config::from_yaml(&patched).unwrap_or_else(|e| panic!("parse security/policy-llm-rate-limit.yaml: {e}"))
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
