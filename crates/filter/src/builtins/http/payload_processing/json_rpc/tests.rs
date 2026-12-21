// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for the JSON-RPC filter.

use bytes::Bytes;

use super::{
    super::OnInvalidBehavior,
    JsonRpcFilter,
    config::{BatchPolicy, DEFAULT_MAX_BATCH_SIZE, JsonRpcHeaders, MAX_BATCH_SIZE},
    envelope::{JsonRpcEnvelope, JsonRpcIdKind, JsonRpcKind, parse_json_rpc_envelope, parse_json_rpc_value},
};
use crate::{FilterAction, HttpFilter as _};

// -----------------------------------------------------------------------------
// Config Tests
// -----------------------------------------------------------------------------

#[test]
fn parse_minimal_config() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("{}").unwrap();
    let filter = JsonRpcFilter::from_config(&yaml).unwrap();
    assert_eq!(
        filter.name(),
        "json_rpc",
        "minimal config should produce json_rpc filter"
    );
}

#[test]
fn parse_full_config() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
        max_body_bytes: 2097152
        batch_policy: first
        on_invalid: reject
        headers:
          method: X-Method
          id: X-Id
          kind: X-Kind
        "#,
    )
    .unwrap();
    let filter = JsonRpcFilter::from_config(&yaml).unwrap();
    assert_eq!(filter.name(), "json_rpc", "full config should produce json_rpc filter");
}

#[test]
fn declares_the_headers_it_promotes_into() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("headers: { method: Authorization }").unwrap();
    let filter = JsonRpcFilter::from_config(&yaml).unwrap();
    assert!(filter.may_write_request_header("authorization"));
    assert!(!filter.may_write_request_header("x-api-key"));
}

#[test]
fn reject_zero_max_body_bytes() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("max_body_bytes: 0").unwrap();
    let err = JsonRpcFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("must be greater than 0"),
        "error should mention max_body_bytes constraint"
    );
}

#[test]
fn rejects_max_body_bytes_above_ceiling() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(&format!("max_body_bytes: {}", usize::MAX)).unwrap();
    let err = JsonRpcFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("exceeds maximum"),
        "error should mention exceeds maximum"
    );
}

#[test]
fn reject_empty_header_names() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
        headers:
          method: ""
        "#,
    )
    .unwrap();
    let err = JsonRpcFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("must not be empty"),
        "error should mention empty header name"
    );
}

#[test]
fn reject_invalid_header_names() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
        headers:
          method: "bad header"
        "#,
    )
    .unwrap();
    let err = JsonRpcFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("not a valid HTTP header name"),
        "error should mention invalid header name"
    );
}

#[test]
fn parse_config_with_max_batch_size() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
        batch_policy: first
        max_batch_size: 50
        "#,
    )
    .unwrap();
    let filter = JsonRpcFilter::from_config(&yaml).unwrap();
    assert_eq!(
        filter.name(),
        "json_rpc",
        "config with explicit max_batch_size should parse"
    );
}

#[test]
fn reject_zero_max_batch_size() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("max_batch_size: 0").unwrap();
    let err = JsonRpcFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("must be greater than 0"),
        "error should mention max_batch_size constraint"
    );
}

#[test]
fn reject_max_batch_size_above_ceiling() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(&format!("max_batch_size: {}", MAX_BATCH_SIZE + 1)).unwrap();
    let err = JsonRpcFilter::from_config(&yaml)
        .err()
        .expect("above-ceiling max_batch_size should fail");
    assert!(
        err.to_string().contains("exceeds maximum"),
        "error should mention the max_batch_size ceiling, got: {err}"
    );
}

#[test]
fn accept_max_batch_size_at_ceiling() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(&format!("max_batch_size: {MAX_BATCH_SIZE}")).unwrap();
    JsonRpcFilter::from_config(&yaml).expect("max_batch_size exactly at the ceiling should be accepted");
}

#[test]
fn default_headers_config_parses() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("{}").unwrap();
    let filter = JsonRpcFilter::from_config(&yaml).unwrap();
    assert_eq!(filter.name(), "json_rpc", "default headers config should parse");
}

// -----------------------------------------------------------------------------
// Envelope Parser Tests
// -----------------------------------------------------------------------------

#[test]
fn parses_request_with_string_id() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","method":"service/invoke","id":"req-123"}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(envelope.kind, JsonRpcKind::Request, "kind should be request");
    assert_eq!(
        envelope.method,
        Some("service/invoke".to_owned()),
        "method should be service/invoke"
    );
    assert_eq!(envelope.id, Some("req-123".to_owned()), "id should be req-123");
    assert_eq!(envelope.id_kind, JsonRpcIdKind::String, "id_kind should be string");
    assert_eq!(envelope.batch_len, None, "batch_len should be None");
}

#[test]
fn parses_request_with_integer_id() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","method":"ProcessRequest","id":42}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(envelope.kind, JsonRpcKind::Request, "kind should be request");
    assert_eq!(
        envelope.method,
        Some("ProcessRequest".to_owned()),
        "method should be ProcessRequest"
    );
    assert_eq!(envelope.id, Some("42".to_owned()), "id should be 42");
    assert_eq!(envelope.id_kind, JsonRpcIdKind::Integer, "id_kind should be integer");
}

#[test]
fn parses_request_with_float_id() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","method":"test","id":3.14}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(envelope.kind, JsonRpcKind::Request, "kind should be request");
    assert_eq!(
        envelope.id_kind,
        JsonRpcIdKind::Number,
        "float id should be Number kind"
    );
}

#[test]
fn parses_request_with_null_id() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","method":"test","id":null}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(envelope.kind, JsonRpcKind::Request, "kind should be request");
    assert_eq!(
        envelope.id,
        Some("null".to_owned()),
        "null id should be stored as string"
    );
    assert_eq!(envelope.id_kind, JsonRpcIdKind::Null, "id_kind should be Null");
}

#[test]
fn parses_notification() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","method":"notifications/catalog/updated"}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(envelope.kind, JsonRpcKind::Notification, "kind should be notification");
    assert_eq!(
        envelope.method,
        Some("notifications/catalog/updated".to_owned()),
        "method should be extracted"
    );
    assert_eq!(envelope.id, None, "notification should have no id");
    assert_eq!(envelope.id_kind, JsonRpcIdKind::Missing, "id_kind should be Missing");
}

#[test]
fn parses_response_with_result() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","id":"req-123","result":{"tools":[]}}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(envelope.kind, JsonRpcKind::Response, "kind should be response");
    assert_eq!(envelope.method, None, "response should have no method");
    assert_eq!(envelope.id, Some("req-123".to_owned()), "id should be req-123");
    assert_eq!(envelope.id_kind, JsonRpcIdKind::String, "id_kind should be String");
}

#[test]
fn parses_response_with_error() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(envelope.kind, JsonRpcKind::Response, "kind should be response");
    assert_eq!(envelope.method, None, "error response should have no method");
    assert_eq!(envelope.id, Some("1".to_owned()), "id should be 1");
}

#[test]
fn rejects_missing_jsonrpc_field() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = br#"{"method":"test","id":1}"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("missing 'jsonrpc'"),
        "error should mention missing jsonrpc"
    );
}

#[test]
fn continues_on_missing_jsonrpc_when_configured() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"method":"test","id":1}"#;
    let result = parse_json_rpc_envelope(json, &config).unwrap();
    assert!(
        result.is_none(),
        "missing jsonrpc should return None when on_invalid: continue"
    );
}

#[test]
fn rejects_wrong_jsonrpc_version() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = br#"{"jsonrpc":"1.0","method":"test","id":1}"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("wrong jsonrpc version"),
        "error should mention wrong version"
    );
}

#[test]
fn rejects_missing_method_for_request() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = br#"{"jsonrpc":"2.0","id":1}"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("missing 'method'"),
        "error should mention missing method"
    );
}

#[test]
fn rejects_non_string_method() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = br#"{"jsonrpc":"2.0","method":123,"id":1}"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("must be a string"),
        "error should mention string requirement"
    );
}

#[test]
fn rejects_boolean_id() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = br#"{"jsonrpc":"2.0","method":"test","id":true}"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("must be string, number, or null"),
        "error should mention valid id types"
    );
}

#[test]
fn rejects_object_id() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = br#"{"jsonrpc":"2.0","method":"test","id":{"key":"value"}}"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("must be string, number, or null"),
        "error should mention valid id types"
    );
}

#[test]
fn rejects_array_id() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = br#"{"jsonrpc":"2.0","method":"test","id":[1,2,3]}"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("must be string, number, or null"),
        "error should mention valid id types"
    );
}

#[test]
fn handles_params_object() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","method":"test","params":{"arg1":"val1"},"id":1}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();
    assert_eq!(
        envelope.method,
        Some("test".to_owned()),
        "method should be extracted with params object"
    );
}

#[test]
fn handles_params_array() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","method":"test","params":["arg1","arg2"],"id":1}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();
    assert_eq!(
        envelope.method,
        Some("test".to_owned()),
        "method should be extracted with params array"
    );
}

#[test]
fn handles_reserved_rpc_method() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#"{"jsonrpc":"2.0","method":"rpc.discovery","id":1}"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();
    assert_eq!(
        envelope.method,
        Some("rpc.discovery".to_owned()),
        "reserved rpc. method should be accepted"
    );
}

#[test]
fn batch_reject_policy_rejects_array() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = br#"[{"jsonrpc":"2.0","method":"test1","id":1},{"jsonrpc":"2.0","method":"test2","id":2}]"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("not supported"),
        "error should mention batch not supported"
    );
}

#[test]
fn batch_first_policy_uses_first_item() {
    let config = make_config(BatchPolicy::First, OnInvalidBehavior::Continue);
    let json = br#"[{"jsonrpc":"2.0","method":"first","id":1},{"jsonrpc":"2.0","method":"second","id":2}]"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(envelope.kind, JsonRpcKind::Batch, "kind should be batch");
    assert_eq!(
        envelope.method,
        Some("first".to_owned()),
        "should use first item method"
    );
    assert_eq!(envelope.id, Some("1".to_owned()), "should use first item id");
    assert_eq!(envelope.batch_len, Some(2), "batch_len should be 2");
}

#[test]
fn batch_first_policy_skips_invalid_items() {
    let config = make_config(BatchPolicy::First, OnInvalidBehavior::Continue);
    let json = br#"[{"not":"jsonrpc"},{"jsonrpc":"2.0","method":"valid","id":2}]"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();

    assert_eq!(
        envelope.method,
        Some("valid".to_owned()),
        "should skip invalid and use valid item"
    );
    assert_eq!(envelope.batch_len, Some(2), "batch_len should be 2");
}

#[test]
fn empty_batch_array_fails() {
    let config = make_config(BatchPolicy::First, OnInvalidBehavior::Continue);
    let json = br#"[]"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(err.to_string().contains("empty"), "error should mention empty batch");
}

#[test]
fn invalid_json_fails() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let json = b"not json at all";
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("invalid JSON"),
        "error should mention invalid JSON"
    );
}

#[test]
fn non_object_json_continues_when_configured() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let json = br#""just a string""#;
    let result = parse_json_rpc_envelope(json, &config).unwrap();
    assert!(result.is_none(), "non-object JSON should return None when continuing");
}

#[test]
fn batch_within_max_size_allowed() {
    let config = make_config_with_batch_limit(5);
    let json = br#"[
        {"jsonrpc":"2.0","method":"a","id":1},
        {"jsonrpc":"2.0","method":"b","id":2}
    ]"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();
    assert_eq!(envelope.kind, JsonRpcKind::Batch, "kind should be batch");
    assert_eq!(envelope.batch_len, Some(2), "batch_len should be 2");
}

#[test]
fn batch_at_exact_max_size_allowed() {
    let config = make_config_with_batch_limit(2);
    let json = br#"[
        {"jsonrpc":"2.0","method":"a","id":1},
        {"jsonrpc":"2.0","method":"b","id":2}
    ]"#;
    let envelope = parse_json_rpc_envelope(json, &config).unwrap().unwrap();
    assert_eq!(envelope.batch_len, Some(2), "batch at exact limit should pass");
}

#[test]
fn batch_exceeding_max_size_rejected() {
    let config = make_config_with_batch_limit(1);
    let json = br#"[
        {"jsonrpc":"2.0","method":"a","id":1},
        {"jsonrpc":"2.0","method":"b","id":2}
    ]"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    assert!(
        err.to_string().contains("exceeds maximum"),
        "error should mention exceeds maximum: got '{err}'"
    );
}

#[test]
fn oversized_batch_reports_exact_count_without_retaining_items() {
    let config = make_config_with_batch_limit(1);
    let body = scalar_batch_body(OVERSIZED_BATCH_ITEMS);

    let err = parse_json_rpc_envelope(body.as_bytes(), &config).expect_err("oversized batch must be rejected");
    assert!(
        matches!(
            err,
            super::envelope::JsonRpcParseError::BatchTooLarge(actual, max)
                if actual == OVERSIZED_BATCH_ITEMS && max == 1
        ),
        "oversized batch must report the exact element count and limit: got {err:?}"
    );

    let (items, len) = capture_batch(&body, &config);
    assert_eq!(len, OVERSIZED_BATCH_ITEMS, "the true element count must be preserved");
    assert_eq!(
        items, config.max_batch_size,
        "captured items must stay bounded by max_batch_size, not by the element count"
    );
}

#[test]
fn batch_capture_is_bounded_at_every_limit() {
    for max_batch_size in [1, 2, 4, 5, 6, 10] {
        let config = make_config_with_batch_limit(max_batch_size);
        let (items, len) = capture_batch(&scalar_batch_body(5), &config);
        assert_eq!(
            len, 5,
            "the true element count must be preserved (limit {max_batch_size})"
        );
        assert_eq!(
            items,
            std::cmp::min(5, max_batch_size),
            "captures must be min(elements, max_batch_size) (limit {max_batch_size})"
        );
    }
}

#[test]
fn reject_policy_retains_no_batch_captures() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);
    let (items, len) = capture_batch(&scalar_batch_body(OVERSIZED_BATCH_ITEMS), &config);

    assert_eq!(len, OVERSIZED_BATCH_ITEMS, "the true element count must be preserved");
    assert_eq!(
        items, 0,
        "the reject policy reads no captures, so none may be retained (max_batch_size was {})",
        config.max_batch_size
    );
}

#[test]
fn reject_policy_still_rejects_batches_without_captures() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject);

    let err = parse_json_rpc_envelope(br#"[{"jsonrpc":"2.0","method":"a","id":1}]"#, &config)
        .expect_err("a batch must be rejected under the reject policy");
    assert!(
        matches!(err, super::envelope::JsonRpcParseError::UnsupportedBatch),
        "a non-empty batch must still be UnsupportedBatch: got {err:?}"
    );

    let err = parse_json_rpc_envelope(b"[]", &config).expect_err("an empty batch must be rejected");
    assert!(
        matches!(err, super::envelope::JsonRpcParseError::EmptyBatch),
        "an empty batch must still be EmptyBatch: got {err:?}"
    );
}

#[test]
fn batch_at_exact_max_size_keeps_its_last_item() {
    const LIMIT: usize = 8;
    let config = make_config_with_batch_limit(LIMIT);

    let mut body = String::from("[");
    for _ in 0..LIMIT - 1 {
        body.push_str(r#"{"not":"jsonrpc"},"#);
    }
    body.push_str(r#"{"jsonrpc":"2.0","method":"last","id":9}]"#);

    let envelope = parse_json_rpc_envelope(body.as_bytes(), &config)
        .expect("a batch at exactly the limit must be accepted")
        .expect("the trailing valid message must be found");

    assert_eq!(
        envelope.method,
        Some("last".to_owned()),
        "the item at index max_batch_size - 1 must still be captured"
    );
    assert_eq!(envelope.id, Some("9".to_owned()), "the last item's id must be promoted");
    assert_eq!(envelope.kind, JsonRpcKind::Batch, "kind should be batch");
    assert_eq!(envelope.batch_len, Some(LIMIT), "batch_len must be the true count");
}

#[test]
fn oversized_batch_of_objects_is_rejected_by_count() {
    let config = make_config_with_batch_limit(2);
    let item = r#"{"jsonrpc":"2.0","method":"m","id":1,"params":{"a":[1,2,{"b":3}]}}"#;
    let body = format!("[{}]", vec![item; 50].join(","));

    let err = parse_json_rpc_envelope(body.as_bytes(), &config).expect_err("oversized batch must be rejected");
    assert!(
        matches!(
            err,
            super::envelope::JsonRpcParseError::BatchTooLarge(actual, max) if actual == 50 && max == 2
        ),
        "nested batch items must be counted exactly and not retained: got {err:?}"
    );

    let (items, len) = capture_batch(&body, &config);
    assert_eq!(len, 50, "every nested item must be counted");
    assert_eq!(items, 2, "only max_batch_size nested items may be retained");
}

#[test]
fn oversized_batch_with_trailing_content_is_still_invalid_json() {
    let config = make_config_with_batch_limit(1);
    let body = format!("{} trailing", scalar_batch_body(64));

    let err = parse_json_rpc_envelope(body.as_bytes(), &config).expect_err("trailing content must be rejected");
    assert!(
        matches!(err, super::envelope::JsonRpcParseError::InvalidJson(_)),
        "trailing content after an over-sized batch must still be invalid JSON: got {err:?}"
    );
}

#[test]
fn batch_too_large_error_includes_counts() {
    let config = make_config_with_batch_limit(1);
    let json = br#"[
        {"jsonrpc":"2.0","method":"a","id":1},
        {"jsonrpc":"2.0","method":"b","id":2},
        {"jsonrpc":"2.0","method":"c","id":3}
    ]"#;
    let err = parse_json_rpc_envelope(json, &config).expect_err("should fail");
    let msg = err.to_string();
    assert!(msg.contains("3"), "error should include actual batch size: got '{msg}'");
    assert!(msg.contains("1"), "error should include max batch size: got '{msg}'");
}

// -----------------------------------------------------------------------------
// Byte and pre-parsed entry point contracts
// -----------------------------------------------------------------------------

fn assert_envelope_from_both(body: &str, config: &super::config::JsonRpcConfig, expected: Option<&JsonRpcEnvelope>) {
    let value: serde_json::Value = serde_json::from_str(body).expect("fixture must be valid JSON");
    assert_eq!(
        parse_json_rpc_envelope(body.as_bytes(), config)
            .expect("bytes should parse")
            .as_ref(),
        expected,
        "byte entry point: {body}"
    );
    assert_eq!(
        parse_json_rpc_value(&value, config)
            .expect("Value should parse")
            .as_ref(),
        expected,
        "Value entry point: {body}"
    );
}

fn assert_error_from_both(body: &str, config: &super::config::JsonRpcConfig, expected: &str) {
    let value: serde_json::Value = serde_json::from_str(body).expect("fixture must be valid JSON");
    assert_eq!(
        parse_json_rpc_envelope(body.as_bytes(), config)
            .expect_err("bytes should fail")
            .to_string(),
        expected,
        "byte entry point: {body}"
    );
    assert_eq!(
        parse_json_rpc_value(&value, config)
            .expect_err("Value should fail")
            .to_string(),
        expected,
        "Value entry point: {body}"
    );
}

#[test]
fn envelope_entry_points_classify_notification() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let expected = JsonRpcEnvelope {
        batch_len: None,
        id: None,
        id_kind: JsonRpcIdKind::Missing,
        kind: JsonRpcKind::Notification,
        method: Some("status".to_owned()),
    };
    assert_envelope_from_both(r#"{"jsonrpc":"2.0","method":"status"}"#, &config, Some(&expected));
}

#[test]
fn envelope_entry_points_classify_response_ids() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for (body, expected) in [
        (
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-1}}"#,
            JsonRpcEnvelope {
                batch_len: None,
                id: Some("null".to_owned()),
                id_kind: JsonRpcIdKind::Null,
                kind: JsonRpcKind::Response,
                method: None,
            },
        ),
        (
            r#"{"jsonrpc":"2.0","id":2.5,"result":false,"method":"ignored"}"#,
            JsonRpcEnvelope {
                batch_len: None,
                id: Some("2.5".to_owned()),
                id_kind: JsonRpcIdKind::Number,
                kind: JsonRpcKind::Response,
                method: None,
            },
        ),
    ] {
        assert_envelope_from_both(body, &config, Some(&expected));
    }
}

#[test]
fn envelope_entry_points_select_first_valid_batch_message() {
    let config = make_config_with_batch_limit(4);
    let body = r#"[false,{"jsonrpc":"1.0","method":"old"},{"jsonrpc":"2.0","id":"chosen","method":"run"},{"jsonrpc":"2.0","method":"later"}]"#;
    assert_envelope_from_both(
        body,
        &config,
        Some(&JsonRpcEnvelope {
            batch_len: Some(4),
            id: Some("chosen".to_owned()),
            id_kind: JsonRpcIdKind::String,
            kind: JsonRpcKind::Batch,
            method: Some("run".to_owned()),
        }),
    );
}

#[test]
fn batch_first_skips_numeric_values_and_preserves_negative_request_ids() {
    let config = make_config_with_batch_limit(3);
    let body = r#"[-1,2.5,{"jsonrpc":"2.0","method":"read","id":-7}]"#;
    assert_envelope_from_both(
        body,
        &config,
        Some(&JsonRpcEnvelope {
            batch_len: Some(3),
            id: Some("-7".to_owned()),
            id_kind: JsonRpcIdKind::Integer,
            kind: JsonRpcKind::Batch,
            method: Some("read".to_owned()),
        }),
    );
}

#[test]
fn envelope_entry_points_enforce_batch_limits_before_selection() {
    let config = make_config_with_batch_limit(2);
    let body = r#"[{"jsonrpc":"2.0","method":"first","id":1},false,null]"#;
    assert_error_from_both(body, &config, "batch size 3 exceeds maximum of 2");

    let at_limit = r#"[false,{"jsonrpc":"2.0","method":"last","id":9}]"#;
    assert_envelope_from_both(
        at_limit,
        &config,
        Some(&JsonRpcEnvelope {
            batch_len: Some(2),
            id: Some("9".to_owned()),
            id_kind: JsonRpcIdKind::Integer,
            kind: JsonRpcKind::Batch,
            method: Some("last".to_owned()),
        }),
    );
}

#[test]
fn envelope_entry_points_reject_unsupported_and_empty_batches() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    assert_error_from_both("[]", &config, "batch array is empty");
    assert_error_from_both(
        r#"[{"jsonrpc":"2.0","method":"run","id":1}]"#,
        &config,
        "batch requests not supported by current policy",
    );
}

#[test]
fn envelope_entry_points_handle_batches_without_valid_messages() {
    let body = r#"[false,{"jsonrpc":"1.0","method":"old"},{"method":"missing version"}]"#;
    let continue_config = make_config_with_batch_limit(3);
    assert_envelope_from_both(body, &continue_config, None);

    let reject_config = make_config(BatchPolicy::First, OnInvalidBehavior::Reject);
    assert_error_from_both(body, &reject_config, "missing 'jsonrpc' field");
}

#[test]
fn envelope_entry_points_report_invalid_rpc_errors() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for (body, error) in [
        (
            r#"{"jsonrpc":"1.0","method":"old"}"#,
            "wrong jsonrpc version: '1.0', expected '2.0'",
        ),
        (
            r#"{"jsonrpc":"2.0","id":1}"#,
            "missing 'method' field for request/notification",
        ),
        (r#"{"jsonrpc":"2.0","method":3.5}"#, "'method' must be a string"),
        (r#"{"jsonrpc":"2.0","method":-1}"#, "'method' must be a string"),
        (
            r#"{"jsonrpc":"2.0","method":"run","id":true}"#,
            "'id' must be string, number, or null",
        ),
    ] {
        assert_error_from_both(body, &config, error);
    }
}

#[test]
fn envelope_entry_points_apply_non_rpc_policy() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for body in [
        "null",
        "42",
        "-1",
        "true",
        r#""plain text""#,
        r#"{"method":"plain"}"#,
        r#"{"jsonrpc":2}"#,
        r#"{"jsonrpc":-1}"#,
        r#"{"jsonrpc":2.0}"#,
        r#"{"jsonrpc":null}"#,
    ] {
        assert_envelope_from_both(body, &config, None);
    }

    let error_config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Error);
    assert_error_from_both("42", &error_config, "missing 'jsonrpc' field");
    assert_error_from_both(r#"{"method":"plain"}"#, &error_config, "missing 'jsonrpc' field");
}

#[test]
fn envelope_bytes_reject_malformed_json_before_non_rpc_policy() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for body in [
        r#"{"jsonrpc":"2.0","method":"run"} trailing"#,
        r#"{"jsonrpc":"2.0","method":"run""#,
    ] {
        let error = parse_json_rpc_envelope(body.as_bytes(), &config).expect_err("malformed JSON must fail");
        assert!(
            matches!(error, super::envelope::JsonRpcParseError::InvalidJson(_)),
            "malformed JSON must be an InvalidJson error: {body}"
        );
    }
}

// -----------------------------------------------------------------------------
// Filter Behavior Tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn extracts_method_from_request() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let json = br#"{"jsonrpc":"2.0","method":"service/invoke","id":"req-123"}"#;
    let mut body = Some(Bytes::from_static(json));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(
        matches!(action, FilterAction::Release),
        "should release on valid JSON-RPC"
    );
    assert_eq!(ctx.extra_request_headers.len(), 3, "should promote 3 headers");
    assert_promoted_header(&ctx, "X-Json-Rpc-Method", "service/invoke");
    assert_promoted_header(&ctx, "X-Json-Rpc-Id", "req-123");
    assert_promoted_header(&ctx, "X-Json-Rpc-Kind", "request");
    let results = ctx.filter_results.get("json_rpc").unwrap();
    assert_eq!(results.get("method"), Some("service/invoke"), "method result");
    assert_eq!(results.get("id"), Some("req-123"), "id result");
    assert_eq!(results.get("kind"), Some("request"), "kind result");
    assert_eq!(results.get("id_kind"), Some("string"), "id_kind result");
}

#[tokio::test]
async fn promotes_once_across_chunk_and_eos() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let json = br#"{"jsonrpc":"2.0","method":"service/invoke","id":"req-123"}"#;

    let mut partial = Some(Bytes::from_static(json));
    let a1 = filter.on_request_body(&mut ctx, &mut partial, false).await.unwrap();
    assert!(matches!(a1, FilterAction::Continue), "pre-EOS should continue");
    assert!(ctx.extra_request_headers.is_empty(), "no promotion before EOS");

    let mut full = Some(Bytes::from_static(json));
    let a2 = filter.on_request_body(&mut ctx, &mut full, true).await.unwrap();
    assert!(matches!(a2, FilterAction::Release), "EOS should release");
    assert_eq!(ctx.extra_request_headers.len(), 3, "exactly 3 headers, no duplicates");
}

#[tokio::test]
async fn extracts_notification() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let json = br#"{"jsonrpc":"2.0","method":"notifications/catalog/updated"}"#;
    let mut body = Some(Bytes::from_static(json));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(matches!(action, FilterAction::Release), "notification should release");
    assert_promoted_header(&ctx, "X-Json-Rpc-Method", "notifications/catalog/updated");
    assert_promoted_header(&ctx, "X-Json-Rpc-Kind", "notification");
    assert_no_promoted_header(&ctx, "X-Json-Rpc-Id");
    let results = ctx.filter_results.get("json_rpc").unwrap();
    assert_eq!(
        results.get("kind"),
        Some("notification"),
        "kind result should be notification"
    );
    assert_eq!(
        results.get("id_kind"),
        Some("missing"),
        "id_kind result should be missing"
    );
}

#[tokio::test]
async fn continues_on_incomplete_json() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let partial = br#"{"jsonrpc":"2.0","method":"test""#;
    let mut body = Some(Bytes::from_static(partial));

    let action = filter.on_request_body(&mut ctx, &mut body, false).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "incomplete JSON should continue"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no headers should be promoted for incomplete JSON"
    );
}

#[tokio::test]
async fn continues_on_non_json_body_by_default() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let mut body = Some(Bytes::from_static(b"not json"));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "non-JSON should continue by default"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no headers should be promoted for non-JSON"
    );
}

#[tokio::test]
async fn rejects_invalid_json_when_configured() {
    let filter = make_reject_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let mut body = Some(Bytes::from_static(b"not json"));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(matches!(action, FilterAction::Reject(r) if r.status == 400));
}

#[tokio::test]
async fn errors_invalid_json_when_configured() {
    let filter = make_error_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let mut body = Some(Bytes::from_static(b"not json"));

    let err = filter
        .on_request_body(&mut ctx, &mut body, true)
        .await
        .expect_err("on_invalid: error should return FilterError");

    assert!(err.to_string().contains("invalid JSON"));
}

#[tokio::test]
async fn batch_rejection_overrides_default_on_invalid_continue() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"[{"jsonrpc":"2.0","method":"test1","id":1},{"jsonrpc":"2.0","method":"test2","id":2}]"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(matches!(action, FilterAction::Reject(r) if r.status == 400));
}

#[tokio::test]
async fn on_request_is_noop() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.unwrap();

    assert!(matches!(action, FilterAction::Continue), "on_request should continue");
}

#[tokio::test]
async fn returns_continue_on_none_body() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut body: Option<Bytes> = None;

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(matches!(action, FilterAction::Continue), "None body should continue");
}

#[tokio::test]
async fn skips_header_with_control_chars() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = b"{\"jsonrpc\":\"2.0\",\"method\":\"bad\\nmethod\",\"id\":1}";
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Release),
        "should release even with control chars"
    );

    let headers: std::collections::HashMap<_, _> =
        ctx.extra_request_headers.iter().map(|(k, v)| (k.as_ref(), v)).collect();
    assert!(
        !headers.contains_key("X-Json-Rpc-Method"),
        "control char method should not be promoted to header"
    );
    assert!(
        headers.contains_key("X-Json-Rpc-Kind"),
        "kind header should still be promoted"
    );
}

#[tokio::test]
async fn allows_tab_character() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = b"{\"jsonrpc\":\"2.0\",\"method\":\"with\\ttab\",\"id\":1}";
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Release),
        "tab character should be allowed"
    );

    let headers: std::collections::HashMap<_, _> =
        ctx.extra_request_headers.iter().map(|(k, v)| (k.as_ref(), v)).collect();
    assert_eq!(
        headers.get("X-Json-Rpc-Method").map(|s| s.as_str()),
        Some("with\ttab"),
        "tab in method should be promoted"
    );
}

#[tokio::test]
async fn rejects_batch_exceeding_max_size_through_filter() {
    let filter = JsonRpcFilter {
        config: make_config_with_batch_limit(1),
        max_body_bytes: 1_048_576,
    };
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let json = br#"[{"jsonrpc":"2.0","method":"a","id":1},{"jsonrpc":"2.0","method":"b","id":2}]"#;
    let mut body = Some(Bytes::from_static(json));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(
        matches!(action, FilterAction::Reject(r) if r.status == 400),
        "batch exceeding max_batch_size should be rejected with 400"
    );
}

#[tokio::test]
async fn batch_too_large_rejects_regardless_of_on_invalid() {
    let filter = JsonRpcFilter {
        config: super::config::JsonRpcConfig {
            batch_policy: BatchPolicy::First,
            headers: JsonRpcHeaders::default(),
            max_batch_size: 1,
            max_body_bytes: 1_048_576,
            on_invalid: OnInvalidBehavior::Continue,
        },
        max_body_bytes: 1_048_576,
    };
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let json = br#"[{"jsonrpc":"2.0","method":"a","id":1},{"jsonrpc":"2.0","method":"b","id":2}]"#;
    let mut body = Some(Bytes::from_static(json));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(
        matches!(action, FilterAction::Reject(r) if r.status == 400),
        "batch_too_large must reject with 400 even when on_invalid is continue"
    );
}

#[test]
fn body_access_is_read_only() {
    let filter = make_filter();
    assert_eq!(
        filter.request_body_access(),
        crate::body::BodyAccess::ReadOnly(crate::BodyRequirement::Required),
        "JSON-RPC filter should use ReadOnly body access"
    );
}

#[test]
fn body_mode_is_stream_buffer() {
    use super::config::DEFAULT_MAX_BODY_BYTES;

    let filter = make_filter();
    assert_eq!(
        filter.request_body_mode(),
        crate::body::BodyMode::StreamBuffer {
            max_bytes: Some(DEFAULT_MAX_BODY_BYTES)
        },
        "JSON-RPC filter should use StreamBuffer with default max bytes"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Element count for the oversized-batch regression bodies: far above
/// any plausible `max_batch_size`, small enough to stay a fast unit test.
const OVERSIZED_BATCH_ITEMS: usize = 100_000;

/// A batch body of `count` scalar elements: `[0,0,...,0]`.
fn scalar_batch_body(count: usize) -> String {
    let mut body = String::with_capacity(count * 2 + 2); // "0," per item, plus brackets
    body.push('[');
    for i in 0..count {
        if i > 0 {
            body.push(',');
        }
        body.push('0');
    }
    body.push(']');
    body
}

/// Capture `body` as a batch under `config` and report
/// `(retained captures, true element count)`.
///
/// Goes through [`capture_top`], the same entry point
/// [`parse_json_rpc_envelope`] uses, so these assertions cover how the
/// configuration is turned into the retention bound and not just the
/// visitor that applies it.
///
/// [`capture_top`]: super::raw_envelope::capture_top
fn capture_batch(body: &str, config: &super::config::JsonRpcConfig) -> (usize, usize) {
    let top = super::raw_envelope::capture_top(body.as_bytes(), config).expect("batch body must deserialize");
    match top {
        super::raw_envelope::RawTop::Batch { items, len } => (items.len(), len),
        other => panic!("expected a batch capture, got {other:?}"),
    }
}

fn make_config(batch_policy: BatchPolicy, on_invalid: OnInvalidBehavior) -> super::config::JsonRpcConfig {
    super::config::JsonRpcConfig {
        batch_policy,
        headers: JsonRpcHeaders::default(),
        max_batch_size: DEFAULT_MAX_BATCH_SIZE,
        max_body_bytes: 1_048_576,
        on_invalid,
    }
}

fn make_config_with_batch_limit(max_batch_size: usize) -> super::config::JsonRpcConfig {
    super::config::JsonRpcConfig {
        batch_policy: BatchPolicy::First,
        headers: JsonRpcHeaders::default(),
        max_batch_size,
        max_body_bytes: 1_048_576,
        on_invalid: OnInvalidBehavior::Continue,
    }
}

fn make_filter() -> JsonRpcFilter {
    JsonRpcFilter {
        config: make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue),
        max_body_bytes: 1_048_576,
    }
}

fn make_reject_filter() -> JsonRpcFilter {
    JsonRpcFilter {
        config: make_config(BatchPolicy::Reject, OnInvalidBehavior::Reject),
        max_body_bytes: 1_048_576,
    }
}

fn make_error_filter() -> JsonRpcFilter {
    JsonRpcFilter {
        config: make_config(BatchPolicy::Reject, OnInvalidBehavior::Error),
        max_body_bytes: 1_048_576,
    }
}

/// Assert that a specific promoted header has the expected value.
fn assert_promoted_header(ctx: &crate::filter::HttpFilterContext<'_>, name: &str, expected: &str) {
    let headers: std::collections::HashMap<_, _> = ctx
        .extra_request_headers
        .iter()
        .map(|(k, v)| (k.as_ref(), v.as_str()))
        .collect();
    assert_eq!(
        headers.get(name).copied(),
        Some(expected),
        "promoted header '{name}' should be '{expected}'"
    );
}

/// Assert that a promoted header is absent.
fn assert_no_promoted_header(ctx: &crate::filter::HttpFilterContext<'_>, name: &str) {
    let headers: std::collections::HashMap<_, _> = ctx
        .extra_request_headers
        .iter()
        .map(|(k, v)| (k.as_ref(), v.as_str()))
        .collect();
    assert!(!headers.contains_key(name), "promoted header '{name}' should be absent");
}

// -----------------------------------------------------------------------------
// Nesting-depth bound: streaming envelope parity with the old DOM parser
// -----------------------------------------------------------------------------

/// A JSON-RPC request whose `params` is an array nested `depth` levels deep.
fn deep_params_body(depth: usize) -> Vec<u8> {
    let mut s = String::from(r#"{"jsonrpc":"2.0","method":"m","id":1,"params":"#);
    s.push_str(&"[".repeat(depth));
    s.push_str(&"]".repeat(depth));
    s.push('}');
    s.into_bytes()
}

#[test]
fn shallow_nested_params_accepted() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let body = deep_params_body(8);
    let envelope = parse_json_rpc_envelope(&body, &config)
        .expect("shallow nesting must parse")
        .expect("must be a JSON-RPC message");
    assert_eq!(envelope.method.as_deref(), Some("m"), "method must still be captured");
}

#[test]
fn deep_nested_params_rejected() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let body = deep_params_body(300);
    let err = parse_json_rpc_envelope(&body, &config).expect_err("deep nesting must be rejected");
    assert!(
        matches!(err, super::envelope::JsonRpcParseError::InvalidJson(_)),
        "over-deep nesting should surface as InvalidJson: {err:?}"
    );
}

#[test]
fn deep_nested_params_streaming_matches_dom() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let body = deep_params_body(300);
    let dom_rejects = serde_json::from_slice::<serde_json::Value>(&body).is_err();
    let streaming_rejects = parse_json_rpc_envelope(&body, &config).is_err();
    assert!(dom_rejects, "the DOM parser must reject 300-deep nesting");
    assert!(
        streaming_rejects,
        "the streaming parser must reject the same body the DOM parser rejects"
    );
}

#[test]
fn deep_nested_id_rejected() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let mut s = String::from(r#"{"jsonrpc":"2.0","method":"m","id":"#);
    s.push_str(&"[".repeat(300));
    s.push_str(&"]".repeat(300));
    s.push('}');
    let err = parse_json_rpc_envelope(s.as_bytes(), &config).expect_err("deep id must be rejected");
    assert!(
        matches!(err, super::envelope::JsonRpcParseError::InvalidJson(_)),
        "deep id nesting should surface as InvalidJson: {err:?}"
    );
}

#[test]
fn deep_nested_object_params_rejected() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let mut s = String::from(r#"{"jsonrpc":"2.0","method":"m","id":1,"params":"#);
    s.push_str(&r#"{"a":"#.repeat(300));
    s.push('1');
    s.push_str(&"}".repeat(300));
    s.push('}');
    assert!(
        parse_json_rpc_envelope(s.as_bytes(), &config).is_err(),
        "deeply nested object params must be rejected"
    );
}

#[test]
fn ignored_params_scalars_and_containers_are_accepted() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for params in [
        "true",
        "42",
        "-7",
        "1.5",
        r#""s""#,
        "null",
        r#"{"a":1,"b":[2,3]}"#,
        "[1,2,3]",
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","method":"m","id":1,"params":{params}}}"#);
        let env = parse_json_rpc_envelope(body.as_bytes(), &config)
            .unwrap_or_else(|e| panic!("params {params} should parse: {e:?}"))
            .expect("a JSON-RPC message");
        assert_eq!(
            env.method.as_deref(),
            Some("m"),
            "method must still be captured with params={params}"
        );
    }
}

#[test]
fn id_variants_are_classified() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for (id, kind) in [
        (r#""abc""#, JsonRpcIdKind::String),
        ("7", JsonRpcIdKind::Integer),
        ("-7", JsonRpcIdKind::Integer),
        ("18446744073709551615", JsonRpcIdKind::Integer),
        ("1.5", JsonRpcIdKind::Number),
        ("null", JsonRpcIdKind::Null),
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","method":"m","id":{id}}}"#);
        let env = parse_json_rpc_envelope(body.as_bytes(), &config)
            .unwrap()
            .expect("a JSON-RPC message");
        assert_eq!(env.id_kind, kind, "id {id} classification");
    }
}

#[test]
fn container_and_bool_ids_are_invalid() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for id in [r#"{"a":1}"#, "[1,2]", "true"] {
        let body = format!(r#"{{"jsonrpc":"2.0","method":"m","id":{id}}}"#);
        let err = parse_json_rpc_envelope(body.as_bytes(), &config).unwrap_err();
        assert!(
            matches!(err, super::envelope::JsonRpcParseError::InvalidId),
            "id {id} must be InvalidId, got {err:?}"
        );
    }
}

#[test]
fn non_string_version_is_treated_as_missing() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for v in ["2", "true", r#"{"x":1}"#, "[1]"] {
        let body = format!(r#"{{"jsonrpc":{v},"method":"m","id":1}}"#);
        let out = parse_json_rpc_envelope(body.as_bytes(), &config).unwrap();
        assert!(out.is_none(), "a non-string jsonrpc={v} is not a JSON-RPC message");
    }
}

#[test]
fn non_string_method_variants_are_invalid() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for m in ["1", "true", r#"{"x":1}"#, "[1]", "null"] {
        let body = format!(r#"{{"jsonrpc":"2.0","method":{m},"id":1}}"#);
        let err = parse_json_rpc_envelope(body.as_bytes(), &config).unwrap_err();
        assert!(
            matches!(err, super::envelope::JsonRpcParseError::InvalidMethod),
            "method {m} must be InvalidMethod, got {err:?}"
        );
    }
}

#[test]
fn batch_first_skips_non_object_items() {
    let config = make_config(BatchPolicy::First, OnInvalidBehavior::Continue);
    let body = br#"[1, "x", [1,2], {"jsonrpc":"2.0","method":"picked","id":1}]"#;
    let env = parse_json_rpc_envelope(body, &config)
        .unwrap()
        .expect("the first valid object");
    assert_eq!(env.method.as_deref(), Some("picked"), "first valid batch object wins");
    assert_eq!(env.kind, JsonRpcKind::Batch, "kind should be batch");
}

#[test]
fn escaped_strings_hit_owned_visit_string_arms() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    let body = br#"{"jsonrpc":"2.0","method":"a\nb","id":"x\ty"}"#;
    let env = parse_json_rpc_envelope(body, &config)
        .unwrap()
        .expect("escaped-string envelope must parse");
    assert_eq!(env.method.as_deref(), Some("a\nb"), "escaped method captured");
    assert_eq!(env.id.as_deref(), Some("x\ty"), "escaped id captured");
    assert_eq!(env.id_kind, JsonRpcIdKind::String, "escaped id is a string id");
}

#[test]
fn root_scalars_are_not_json_rpc() {
    let config = make_config(BatchPolicy::Reject, OnInvalidBehavior::Continue);
    for root in [r#""s""#, "42", "1.5", "true", "null"] {
        let out = parse_json_rpc_envelope(root.as_bytes(), &config).unwrap();
        assert!(out.is_none(), "root scalar {root} is not JSON-RPC");
    }
}

// -----------------------------------------------------------------------------
// Header Forgery Prevention Tests (#1057)
// -----------------------------------------------------------------------------

#[tokio::test]
async fn strips_forged_headers_on_valid_json_rpc() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let json = br#"{"jsonrpc":"2.0","method":"service/invoke","id":"req-123"}"#;
    let mut body = Some(Bytes::from_static(json));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(matches!(action, FilterAction::Release));

    let remove_names: Vec<&str> = ctx
        .request_headers_to_remove
        .iter()
        .map(http::HeaderName::as_str)
        .collect();
    assert!(
        remove_names.contains(&"x-json-rpc-method"),
        "X-Json-Rpc-Method should be in the remove list: {remove_names:?}"
    );
    assert!(
        remove_names.contains(&"x-json-rpc-id"),
        "X-Json-Rpc-Id should be in the remove list: {remove_names:?}"
    );
    assert!(
        remove_names.contains(&"x-json-rpc-kind"),
        "X-Json-Rpc-Kind should be in the remove list: {remove_names:?}"
    );

    assert_promoted_header(&ctx, "X-Json-Rpc-Method", "service/invoke");
    assert_promoted_header(&ctx, "X-Json-Rpc-Id", "req-123");
    assert_promoted_header(&ctx, "X-Json-Rpc-Kind", "request");
}

#[tokio::test]
async fn strips_forged_headers_on_non_json_rpc_body() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut body = Some(Bytes::from_static(b"not json at all"));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "non-JSON body should continue"
    );

    let remove_names: Vec<&str> = ctx
        .request_headers_to_remove
        .iter()
        .map(http::HeaderName::as_str)
        .collect();
    assert!(
        remove_names.contains(&"x-json-rpc-method"),
        "non-JSON-RPC request must still strip X-Json-Rpc-Method: {remove_names:?}"
    );
    assert!(
        remove_names.contains(&"x-json-rpc-id"),
        "non-JSON-RPC request must still strip X-Json-Rpc-Id: {remove_names:?}"
    );
    assert!(
        remove_names.contains(&"x-json-rpc-kind"),
        "non-JSON-RPC request must still strip X-Json-Rpc-Kind: {remove_names:?}"
    );

    assert!(
        ctx.extra_request_headers.is_empty(),
        "non-JSON body should not promote any headers"
    );
}

#[tokio::test]
async fn strips_forged_headers_on_none_body() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut body: Option<Bytes> = None;
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(matches!(action, FilterAction::Continue));

    let remove_names: Vec<&str> = ctx
        .request_headers_to_remove
        .iter()
        .map(http::HeaderName::as_str)
        .collect();
    assert!(
        remove_names.contains(&"x-json-rpc-method"),
        "None body must still strip configured headers: {remove_names:?}"
    );
}

#[tokio::test]
async fn strips_forged_headers_with_custom_header_names() {
    let filter = JsonRpcFilter {
        config: super::config::JsonRpcConfig {
            batch_policy: BatchPolicy::Reject,
            headers: JsonRpcHeaders {
                id: Some("X-Custom-Id".to_owned()),
                kind: Some("X-Custom-Kind".to_owned()),
                method: Some("X-Custom-Method".to_owned()),
            },
            max_batch_size: DEFAULT_MAX_BATCH_SIZE,
            max_body_bytes: 1_048_576,
            on_invalid: OnInvalidBehavior::Continue,
        },
        max_body_bytes: 1_048_576,
    };
    let req = crate::test_utils::make_request(http::Method::POST, "/test");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut body = Some(Bytes::from_static(b"not json"));
    let _action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    let remove_names: Vec<&str> = ctx
        .request_headers_to_remove
        .iter()
        .map(http::HeaderName::as_str)
        .collect();
    for expected in ["x-custom-method", "x-custom-id", "x-custom-kind"] {
        assert!(
            remove_names.contains(&expected),
            "custom header {expected} should be stripped: {remove_names:?}"
        );
    }
}

#[tokio::test]
async fn no_strip_before_end_of_stream() {
    let filter = make_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let json = br#"{"jsonrpc":"2.0","method":"service/invoke","id":"req-123"}"#;
    let mut partial = Some(Bytes::from_static(json));
    let _action = filter.on_request_body(&mut ctx, &mut partial, false).await.unwrap();

    assert!(
        ctx.request_headers_to_remove.is_empty(),
        "pre-EOS should not modify the remove list"
    );
}

#[tokio::test]
async fn large_late_method_and_batches_follow_configured_policy() {
    let padding = "x".repeat(1_048_576);
    let message = format!(r#"{{"jsonrpc":"2.0","params":{{"text":"{padding}"}},"method":"late/call","id":7}}"#);
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut body = Some(Bytes::from(message.clone()));
    assert!(matches!(
        make_filter().on_request_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::Release
    ));
    assert_promoted_header(&ctx, "X-Json-Rpc-Method", "late/call");
    assert_promoted_header(&ctx, "X-Json-Rpc-Id", "7");
    assert_eq!(ctx.filter_results.get("json_rpc").unwrap().get("kind"), Some("request"));
    assert_eq!(body.as_ref().unwrap().as_ref(), message.as_bytes());
    check_large_batch_policies(&req, &message).await;
}

/// Check first-item, empty, oversized and default batch policies on the same large message.
async fn check_large_batch_policies(req: &crate::Request, message: &str) {
    let yaml: serde_yaml::Value = serde_yaml::from_str("batch_policy: first\nmax_batch_size: 2").unwrap();
    let first_filter = JsonRpcFilter::from_config(&yaml).unwrap();
    let batch = format!(r#"[{message},{{"jsonrpc":"2.0","method":"other"}}]"#);
    let mut ctx = crate::test_utils::make_filter_context(req);
    let mut body = Some(Bytes::from(batch));
    assert!(matches!(
        first_filter.on_request_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::Release
    ));
    assert_promoted_header(&ctx, "X-Json-Rpc-Method", "late/call");
    assert_promoted_header(&ctx, "X-Json-Rpc-Kind", "batch");
    assert_eq!(ctx.filter_results.get("json_rpc").unwrap().get("batch_len"), Some("2"));

    for invalid in ["[]".to_owned(), format!(r#"[{message},{message},{message}]"#)] {
        let mut ctx = crate::test_utils::make_filter_context(req);
        let mut body = Some(Bytes::from(invalid));
        assert!(
            matches!(first_filter.on_request_body(&mut ctx, &mut body, true).await.unwrap(), FilterAction::Reject(r) if r.status == 400)
        );
        assert!(ctx.extra_request_headers.is_empty());
        assert!(!ctx.filter_results.contains_key("json_rpc"));
        assert_eq!(ctx.request_headers_to_remove.len(), 3);
    }
    let mut ctx = crate::test_utils::make_filter_context(req);
    let mut body = Some(Bytes::from(format!(r#"[{message}]"#)));
    assert!(
        matches!(make_filter().on_request_body(&mut ctx, &mut body, true).await.unwrap(), FilterAction::Reject(r) if r.status == 400)
    );
}

/// Invalid envelopes put each fault after a large, valid parameter value.
fn large_invalid_rpc_bodies(padding: &str) -> [String; 3] {
    [
        format!(r#"{{"jsonrpc":"2.0","params":"{padding}","method":42}}"#),
        format!(r#"{{"jsonrpc":"2.0","params":"{padding}","id":1}}"#),
        format!(r#"{{"jsonrpc":"2.0","params":"{padding}","method":"call"}}garbage"#),
    ]
}

/// Check the configured invalid-envelope policy without weakening its outcome.
fn assert_invalid_rpc_action(mode: &str, action: Result<FilterAction, crate::FilterError>) {
    match mode {
        "continue" => assert!(matches!(action, Ok(FilterAction::Continue))),
        "reject" => assert!(matches!(action, Ok(FilterAction::Reject(r)) if r.status == 400)),
        "error" => {
            action.expect_err("registered filter must return FilterError");
        },
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn large_invalid_envelopes_obey_modes_and_strip_classifier_headers() {
    let padding = "x".repeat(1_048_576);
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    let invalid_bodies = large_invalid_rpc_bodies(&padding);
    for mode in ["continue", "reject", "error"] {
        let yaml: serde_yaml::Value = serde_yaml::from_str(&format!("on_invalid: {mode}")).unwrap();
        let filter = JsonRpcFilter::from_config(&yaml).unwrap();
        for input in &invalid_bodies {
            let mut ctx = crate::test_utils::make_filter_context(&req);
            let original = Bytes::copy_from_slice(input.as_bytes());
            let mut body = Some(original.clone());
            let action = filter.on_request_body(&mut ctx, &mut body, true).await;
            assert_invalid_rpc_action(mode, action);
            assert_eq!(body.as_ref(), Some(&original));
            assert!(ctx.extra_request_headers.is_empty());
            assert!(!ctx.filter_results.contains_key("json_rpc"));
            assert_eq!(
                ctx.request_headers_to_remove.len(),
                3,
                "classifier names must be stripped even on failure"
            );
        }
    }
}


#[tokio::test]
async fn invalid_utf8_in_ignored_json_rpc_params_obeys_policy() {
    let filter = make_reject_filter();
    let req = crate::test_utils::make_request(http::Method::POST, "/rpc");
    for input in [
        b"{\"jsonrpc\":\"2.0\",\"method\":\"call\",\"params\":\"\xff\"}".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"call\",\"params\":{\"\xff\":1}}".as_slice(),
    ] {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        let original = Bytes::copy_from_slice(input);
        serde_json::from_slice::<serde_json::Value>(&original).expect_err("reference must reject invalid UTF-8");
        let mut body = Some(original.clone());
        let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
        assert!(
            matches!(action, FilterAction::Reject(r) if r.status == 400),
            "input {input:?}"
        );
        assert_eq!(body.as_ref(), Some(&original));
        assert!(ctx.extra_request_headers.is_empty());
        assert!(!ctx.filter_results.contains_key("json_rpc"));
        assert_eq!(ctx.request_headers_to_remove.len(), 3);
    }

    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut body = Some(Bytes::from(
        "{\"jsonrpc\":\"2.0\",\"method\":\"call\",\"params\":\"café\"}",
    ));
    assert!(matches!(
        filter.on_request_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::Release
    ));
    assert_promoted_header(&ctx, "X-Json-Rpc-Method", "call");
}
