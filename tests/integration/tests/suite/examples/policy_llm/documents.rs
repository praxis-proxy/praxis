// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Functional coverage of document and search result text in inference input.

use praxis_test_utils::{free_port, parse_body, parse_status, start_echo_backend, start_proxy};

#[test]
fn the_inference_route_checks_nested_document_and_search_result_text() {
    let backend = start_echo_backend();
    let directory = tempfile::TempDir::new().expect("policy directory");
    let path = directory.path().join("policy.yaml");
    std::fs::write(
        &path,
        r#"
routes:
  - llm: claude
    authorization:
      pre_invocation:
        - "args == 'Look up the guide.Guide: Context: Proof. Index: Catalog: Entries.': deny('fixture text denied', 'fixture_text')"
"#,
    )
    .expect("write policy");
    let config = super::load_example_with(
        free_port(),
        super::backend_map(backend.port()),
        path.to_str().expect("UTF-8 fixture path"),
    );
    let proxy = start_proxy(&config);

    let allowed = request("Notes. ");
    let reply = super::post_completion(proxy.addr(), None, &allowed);
    assert_eq!(parse_status(&reply), 200, "clean fixture must reach upstream");
    assert_eq!(parse_body(&reply), allowed, "upstream must receive the original JSON");

    let reply = super::post_completion(proxy.addr(), None, &request("Proof. "));
    assert_eq!(parse_status(&reply), 403, "rule must see the full ordered text");
    assert!(
        parse_body(&reply).contains("fixture_text"),
        "fixture rule must be the denial source"
    );
}

/// An Anthropic Messages body whose tool result carries both document and search text.
fn request(text: &str) -> String {
    serde_json::json!({
        "model": "claude",
        "max_tokens": 128,
        "messages": [
            {"role": "user", "content": "Look up the guide."},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": [
                {"type": "document", "title": "Guide: ", "context": "Context: ",
                 "source": {"type": "content", "content": [{"type": "text", "text": text}]}},
                {"type": "search_result", "title": "Index: ", "source": "Catalog: ",
                 "content": [{"type": "text", "text": "Entries."}]}
            ]}]}
        ]
    })
    .to_string()
}
