// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Exercises the MCP request attributes example through a running proxy.

use std::collections::HashMap;

use praxis_core::config::Config;
use praxis_test_utils::{
    example_config_path, free_port, http_send, parse_body, parse_header, parse_status, patch_yaml,
    start_backend_with_shutdown, start_full_proxy_with_registry, wait_for_tcp,
};

use super::policy_mcp_response::{mint_fixture_jwt, tagging_registry};

/// The fixture backend response for requests that pass policy.
const BACKEND_RESPONSE: &str = r#"{"jsonrpc":"2.0","result":{"fixture":"upstream"}}"#;

#[test]
fn mcp_request_attributes_drive_apl_predicates() {
    let backend = start_backend_with_shutdown(BACKEND_RESPONSE);
    let config = load_example(free_port(), backend.port());
    let proxy = start_full_proxy_with_registry(&config, &tagging_registry());
    wait_for_tcp(proxy.addr());
    let token = mint_fixture_jwt();

    for (case, body) in [
        (
            "tool",
            r#"{"jsonrpc":"2.0","id":"tool-request","method":"tools/call","params":{"name":"echo"}}"#,
        ),
        (
            "prompt",
            r#"{"jsonrpc":"2.0","id":"prompt-request","method":"prompts/get","params":{"name":"summarize"}}"#,
        ),
        (
            "resource",
            r#"{"jsonrpc":"2.0","id":42,"method":"resources/read","params":{"uri":"file:///report.csv"}}"#,
        ),
        (
            "tool without ID",
            r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo","arguments":{"no_message_id":true}}}"#,
        ),
        ("initialize", r#"{"jsonrpc":"2.0","id":3,"method":"initialize"}"#),
        ("tools/list", r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#),
    ] {
        let raw = send(proxy.addr(), &token, body);
        assert_eq!(parse_status(&raw), 200, "{case}");
        assert_eq!(
            parse_body(&raw).trim_end(),
            BACKEND_RESPONSE,
            "{case} must reach the backend"
        );
    }

    for (case, body) in [
        (
            "prompt with a mismatched ID",
            r#"{"jsonrpc":"2.0","id":"other","method":"prompts/get","params":{"name":"summarize"}}"#,
        ),
        (
            "resource with a mismatched ID",
            r#"{"jsonrpc":"2.0","id":43,"method":"resources/read","params":{"uri":"file:///report.csv"}}"#,
        ),
    ] {
        let raw = send(proxy.addr(), &token, body);
        assert_eq!(parse_status(&raw), 200, "{case}");
        assert!(
            parse_header(&raw, "x-policy-violation").is_some(),
            "{case} must be denied"
        );
    }

    let raw = send(
        proxy.addr(),
        &token,
        r#"{"jsonrpc":"2.0","id":"blocked","method":"tools/call","params":{"name":"echo"}}"#,
    );
    assert_eq!(parse_status(&raw), 200);
    assert_eq!(
        parse_header(&raw, "x-policy-violation").as_deref(),
        Some("blocked_request_id"),
    );
    let reply: serde_json::Value = serde_json::from_str(&parse_body(&raw)).expect("JSON-RPC denial");
    assert_eq!(reply.get("id").and_then(serde_json::Value::as_str), Some("blocked"));
}

/// Read the example with its local policy fixture and a test classifier.
fn load_example(proxy_port: u16, backend_port: u16) -> Config {
    let example = example_config_path("security/policy-mcp-request.yaml");
    let raw = std::fs::read_to_string(&example).expect("read example");
    let policy = format!("{}/fixtures/mcp-request-policy.yaml", env!("CARGO_MANIFEST_DIR"));
    let yaml = raw.replace("/etc/praxis/mcp-request-policy.yaml", &policy).replace(
        "      - filter: policy\n",
        "      - filter: mcp_tagger\n      - filter: policy\n",
    );
    let patched = patch_yaml(&yaml, proxy_port, &HashMap::from([("127.0.0.1:3000", backend_port)]));
    Config::from_yaml(&patched).expect("parse MCP request example")
}

/// Send a classified JSON-RPC request over HTTP.
fn send(addr: &str, token: &str, body: &str) -> String {
    http_send(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n\
             {body}",
            len = body.len(),
        ),
    )
}
