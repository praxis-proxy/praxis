// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Exercises the session header policy example
//! (`examples/configs/security/policy-session-header.yaml`) through a running
//! proxy.
//!
//! The fixture (`fixtures/session-header-policy.yaml`) labels the session on a
//! `record-marker` call and denies `check-marker` once the session carries the
//! label, so a denial shows which requests share a session.

use std::collections::HashMap;

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_body, parse_header, parse_status, patch_yaml,
    start_backend_with_shutdown, start_full_proxy_with_registry, wait_for_tcp,
};

use super::policy_mcp_response::tagging_registry;

/// The fixture backend response for requests that pass policy.
const BACKEND_RESPONSE: &str = r#"{"jsonrpc":"2.0","result":{"fixture":"upstream"}}"#;
const FIXTURE_ISSUER: &str = "https://idp.example.com";
const FIXTURE_AUDIENCE: &str = "praxis-policy-example";
const FIXTURE_SECRET: &str = "REPLACE-WITH-A-PROPERLY-RANDOM-SHARED-SECRET-DO-NOT-COMMIT";

/// A `headers` filter before policy that writes the session header.
const SESSION_WRITER: &str = "      - filter: headers
        request_set:
          - name: x-session-id
            value: \"conversation-fixed\"
";

/// The same subject and header value share a session; another value, no
/// header, or another subject each start clean.
#[test]
fn the_session_header_selects_one_session_per_subject_and_value() {
    let backend = start_backend_with_shutdown(BACKEND_RESPONSE);
    let config = load_example(free_port(), backend.port(), "");
    let proxy = start_full_proxy_with_registry(&config, &tagging_registry());
    wait_for_tcp(proxy.addr());
    let alice = mint_jwt("alice", None);
    let bob = mint_jwt("bob", None);

    record(proxy.addr(), &alice, Some("conversation-one"));
    assert_marked(
        proxy.addr(),
        &alice,
        Some("conversation-one"),
        "the same subject and value",
    );

    for (case, token, session) in [
        ("another value", &alice, Some("conversation-two")),
        ("no header", &alice, None),
        ("another subject with the same value", &bob, Some("conversation-one")),
    ] {
        assert_clean(proxy.addr(), token, session, case);
    }
}

/// A verified `session_id` claim keeps its session whatever the header says.
#[test]
fn a_verified_session_claim_outranks_the_session_header() {
    let backend = start_backend_with_shutdown(BACKEND_RESPONSE);
    let config = load_example(free_port(), backend.port(), "");
    let proxy = start_full_proxy_with_registry(&config, &tagging_registry());
    wait_for_tcp(proxy.addr());
    let token = mint_jwt("alice", Some("login-one"));

    record(proxy.addr(), &token, Some("conversation-one"));
    for (case, session) in [("another header value", Some("conversation-two")), ("no header", None)] {
        assert_marked(proxy.addr(), &token, session, case);
    }
}

/// With entity routes, policy reads the header before any filter's
/// `on_request`, so a `headers` filter's write does not choose the session.
#[test]
fn a_headers_filter_before_policy_does_not_choose_the_session() {
    let backend = start_backend_with_shutdown(BACKEND_RESPONSE);
    let config = load_example(free_port(), backend.port(), SESSION_WRITER);
    let proxy = start_full_proxy_with_registry(&config, &tagging_registry());
    wait_for_tcp(proxy.addr());
    let alice = mint_jwt("alice", None);

    record(proxy.addr(), &alice, Some("conversation-one"));
    assert_marked(proxy.addr(), &alice, Some("conversation-one"), "the client's value");
    assert_clean(
        proxy.addr(),
        &alice,
        Some("conversation-two"),
        "another client value, though the headers filter writes one value",
    );
}

/// Read the example with its local policy fixture, a test classifier, and
/// `before_policy` filters placed ahead of policy.
fn load_example(proxy_port: u16, backend_port: u16, before_policy: &str) -> Config {
    let example = example_config_path("security/policy-session-header.yaml");
    let raw = std::fs::read_to_string(&example).expect("read example");
    let policy = format!("{}/fixtures/session-header-policy.yaml", env!("CARGO_MANIFEST_DIR"));
    let with_policy = raw.replace("/etc/praxis/session-header-policy.yaml", &policy);
    let yaml = with_policy.replacen(
        "      - filter: policy\n",
        &format!("      - filter: mcp_tagger\n{before_policy}      - filter: policy\n"),
        1,
    );
    assert_ne!(yaml, with_policy, "the example has a policy filter");
    let patched = patch_yaml(&yaml, proxy_port, &HashMap::from([("127.0.0.1:3000", backend_port)]));
    Config::from_yaml(&patched).expect("parse the session header example")
}

/// Mint a fixture token for `subject`, with a `session_id` claim when given.
fn mint_jwt(subject: &str, session_id: Option<&str>) -> String {
    let now = super::jwt::now();
    let mut claims = serde_json::json!({
        "iss": FIXTURE_ISSUER,
        "aud": FIXTURE_AUDIENCE,
        "sub": subject,
        "iat": now,
        "exp": now + 300,
    });
    if let Some(session_id) = session_id {
        claims["session_id"] = serde_json::json!(session_id);
    }
    super::jwt::hs256(&claims, None, FIXTURE_SECRET.as_bytes())
}

/// Label the session that `token` and `session` select.
fn record(addr: &str, token: &str, session: Option<&str>) {
    let raw = call_tool(addr, token, "record-marker", session);
    assert_eq!(parse_status(&raw), 200, "record-marker status");
    assert_eq!(
        parse_header(&raw, "x-policy-violation"),
        None,
        "record-marker must pass"
    );
    assert_eq!(
        parse_body(&raw).trim_end(),
        BACKEND_RESPONSE,
        "record-marker must reach the backend"
    );
}

/// Assert that the selected session carries the label.
fn assert_marked(addr: &str, token: &str, session: Option<&str>, case: &str) {
    let raw = call_tool(addr, token, "check-marker", session);
    assert_eq!(parse_status(&raw), 200, "{case}: check-marker status");
    assert_eq!(
        parse_header(&raw, "x-policy-violation").as_deref(),
        Some("session_marked"),
        "{case} must share the labeled session"
    );
}

/// Assert that the selected session does not carry the label.
fn assert_clean(addr: &str, token: &str, session: Option<&str>, case: &str) {
    let raw = call_tool(addr, token, "check-marker", session);
    assert_eq!(parse_status(&raw), 200, "{case}: check-marker status");
    assert_eq!(
        parse_header(&raw, "x-policy-violation"),
        None,
        "{case} must be a separate session"
    );
    assert_eq!(
        parse_body(&raw).trim_end(),
        BACKEND_RESPONSE,
        "{case} must reach the backend"
    );
}

/// Send a classified `tools/call` with an optional session header.
fn call_tool(addr: &str, token: &str, tool: &str, session: Option<&str>) -> String {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}"}}}}"#);
    let session = session.map_or_else(String::new, |value| format!("X-Session-Id: {value}\r\n"));
    http_send(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n{session}\
             Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n\
             {body}",
            len = body.len(),
        ),
    )
}
