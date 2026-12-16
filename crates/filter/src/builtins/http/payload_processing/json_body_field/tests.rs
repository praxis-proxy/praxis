// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Tests for the JSON body field filter.

use bytes::Bytes;

use super::JsonBodyFieldFilter;
use crate::{FilterAction, builtins::http::value_safety::contains_control_chars, filter::HttpFilter as _};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn parse_single_field_config() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
        field: model
        header: X-Model
        "#,
    )
    .unwrap();
    let filter = JsonBodyFieldFilter::from_config(&yaml).unwrap();
    assert_eq!(filter.name(), "json_body_field", "single-field config should parse");
}

#[test]
fn parse_multi_field_config() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
        fields:
          - field: model
            header: X-Model
          - field: user_id
            header: X-User-Id
        "#,
    )
    .unwrap();
    let filter = JsonBodyFieldFilter::from_config(&yaml).unwrap();
    assert_eq!(filter.name(), "json_body_field", "multi-field config should parse");
}

#[test]
fn declares_the_headers_it_promotes_into() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("fields: [{ field: key, header: Authorization }]").unwrap();
    let filter = JsonBodyFieldFilter::from_config(&yaml).unwrap();
    assert!(filter.may_write_request_header("authorization"));
    assert!(!filter.may_write_request_header("x-api-key"));
}

#[test]
fn reject_both_syntaxes() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
        field: model
        header: X-Model
        fields:
          - field: user_id
            header: X-User-Id
        "#,
    )
    .unwrap();
    let err = JsonBodyFieldFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("not both"),
        "should reject mixed syntax, got: {err}"
    );
}

#[test]
fn reject_empty_fields_list() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("fields: []").unwrap();
    let err = JsonBodyFieldFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("must not be empty"),
        "should reject empty fields list, got: {err}"
    );
}

#[test]
fn reject_empty_field_in_list() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
        fields:
          - field: ""
            header: X-Model
        "#,
    )
    .unwrap();
    let err = JsonBodyFieldFilter::from_config(&yaml).err().expect("should fail");
    assert!(err.to_string().contains("'field' must not be empty"), "got: {err}");
}

#[test]
fn reject_empty_field() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("field: ''\nheader: X-Model").unwrap();
    let err = JsonBodyFieldFilter::from_config(&yaml).err().expect("should fail");
    assert!(err.to_string().contains("'field' must not be empty"), "got: {err}");
}

#[test]
fn reject_empty_header() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("field: model\nheader: ''").unwrap();
    let err = JsonBodyFieldFilter::from_config(&yaml).err().expect("should fail");
    assert!(err.to_string().contains("'header' must not be empty"), "got: {err}");
}

#[test]
fn reject_invalid_header_name() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("field: model\nheader: 'bad header'").unwrap();
    let err = JsonBodyFieldFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("not a valid HTTP header name"),
        "a header name that can never be emitted must be rejected at config time: {err}"
    );
}

#[test]
fn reject_missing_both() {
    let yaml: serde_yaml::Value = serde_yaml::from_str("{}").unwrap();
    let err = JsonBodyFieldFilter::from_config(&yaml).err().expect("should fail");
    assert!(
        err.to_string().contains("'field' is required"),
        "should require field, got: {err}"
    );
}

#[tokio::test]
async fn extracts_field_from_complete_json() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":"model-alpha-1","prompt":"hi"}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "should return BodyDone after extracting field"
    );
}

#[tokio::test]
async fn complete_json_in_non_final_chunk_defers_promotion() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let mut body = Some(Bytes::from_static(br#"{"model":"cheap"}"#));
    let action = filter.on_request_body(&mut ctx, &mut body, false).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "a complete-but-non-final chunk must not promote"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "promotion must be deferred to end-of-stream"
    );
}

#[tokio::test]
async fn extracts_multiple_fields_in_single_parse() {
    let filter = make_multi_filter(&[("model", "X-Model"), ("user_id", "X-User-Id")]);
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":"model-alpha-1","user_id":"u-42","prompt":"hi"}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "should return BodyDone after extracting fields"
    );
    assert_eq!(ctx.extra_request_headers.len(), 2, "should add two headers");
    let (n0, v0) = &ctx.extra_request_headers[0];
    assert_eq!(n0, "X-Model", "first mapping should extract model name");
    assert_eq!(v0, "model-alpha-1", "first mapping should extract model value");
    let (n1, v1) = &ctx.extra_request_headers[1];
    assert_eq!(n1, "X-User-Id", "second mapping should extract user_id name");
    assert_eq!(v1, "u-42", "second mapping should extract user_id value");
}

#[tokio::test]
async fn partial_multi_field_match_still_body_done() {
    let filter = make_multi_filter(&[("model", "X-Model"), ("user_id", "X-User-Id")]);
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":"model-alpha-1","prompt":"hi"}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "should return BodyDone when at least one field matches"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add only matched header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Model", "only model name should be extracted");
    assert_eq!(value, "model-alpha-1", "only model value should be extracted");
}

#[tokio::test]
async fn no_multi_field_match_continues() {
    let filter = make_multi_filter(&[("model", "X-Model"), ("user_id", "X-User-Id")]);
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"prompt":"hi","temperature":0.7}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "should continue when no fields match"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no headers should be added when no fields match"
    );
}

#[tokio::test]
async fn returns_continue_on_incomplete_json() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let partial = br#"{"model":"model-alp"#;
    let mut body = Some(Bytes::from_static(partial));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "truncated mid-value must Continue: field not yet complete"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "truncated mid-value must not promote a header"
    );
}

#[tokio::test]
async fn incomplete_json_does_not_promote() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":"model-alpha-1","pro"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "an incomplete JSON body must not promote; wait for the complete body"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no header may be promoted from an unvalidated JSON prefix"
    );
}

#[tokio::test]
async fn promotes_with_large_trailing_unmapped_value() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let mut json = br#"{"model":"gpt-4","messages":"#.to_vec();
    json.push(b'[');
    for i in 0..1_000 {
        if i > 0 {
            json.push(b',');
        }
        json.extend_from_slice(br#"{"role":"user","content":"x"}"#);
    }
    json.extend_from_slice(br#"]}"#);
    let mut body = Some(Bytes::from(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "mapped field before large trailing value should return BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should promote exactly one header");
    assert_eq!(ctx.extra_request_headers[0].1, "gpt-4", "model value should match");
}

#[tokio::test]
async fn trailing_content_after_json_does_not_promote() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":"premium"} garbage"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "trailing content after the JSON must not promote"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no header from a body with trailing junk"
    );
}

#[tokio::test]
async fn trailing_whitespace_after_json_still_promotes() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = b"{\"model\":\"premium\"}\n  \t\r\n";
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "trailing whitespace after the JSON document must still promote"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should promote exactly one header");
    assert_eq!(ctx.extra_request_headers[0].1, "premium", "model value should match");
}

#[tokio::test]
async fn last_wins_on_duplicate_keys() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":"a","model":"b"}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "a complete body with a mapped field should BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should promote exactly one header");
    assert_eq!(
        ctx.extra_request_headers[0].1, "b",
        "last-wins: the last duplicate value must be promoted, matching the backend"
    );
}

#[tokio::test]
async fn multi_field_promotes_from_complete_body() {
    let filter = make_multi_filter(&[("model", "X-Model"), ("user_id", "X-User-Id")]);
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":"m1","user_id":"u1","messages":[]}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "a complete body with all mapped fields should BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 2, "both headers should be promoted");
    assert_eq!(ctx.extra_request_headers[0].0, "X-Model", "first mapping order");
    assert_eq!(ctx.extra_request_headers[0].1, "m1", "model value");
    assert_eq!(ctx.extra_request_headers[1].0, "X-User-Id", "second mapping order");
    assert_eq!(ctx.extra_request_headers[1].1, "u1", "user_id value");
}

#[tokio::test]
async fn incomplete_multi_field_body_does_not_promote() {
    let filter = make_multi_filter(&[("model", "X-Model"), ("user_id", "X-User-Id")]);
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":"m1","user_id":"u1","messages":"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "an incomplete body must not promote even when the mapped fields appear complete"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no header from an incomplete body"
    );
}

#[tokio::test]
async fn returns_continue_when_field_missing() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"prompt":"hello","temperature":0.7}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "missing field should continue"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no headers should be added when field missing"
    );
}

#[tokio::test]
async fn promotes_to_configured_header() {
    let filter = make_filter("user_id", "X-User-Id");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"user_id":"abc-123","data":"payload"}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "should return BodyDone after promoting field"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-User-Id", "promoted header name should match");
    assert_eq!(value, "abc-123", "promoted header value should match field value");
}

#[tokio::test]
async fn on_request_is_noop() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let action = filter.on_request(&mut ctx).await.unwrap();

    assert!(matches!(action, FilterAction::Continue), "on_request should be a no-op");
}

#[tokio::test]
async fn returns_continue_on_none_body() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut body: Option<Bytes> = None;

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(matches!(action, FilterAction::Continue), "None body should continue");
}

#[tokio::test]
async fn numeric_field_promoted_as_string() {
    let filter = make_filter("count", "X-Count");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"count":42}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "numeric field should return BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Count", "header name should match");
    assert_eq!(value, "42", "numeric value should be stringified");
}

#[test]
fn body_access_is_read_only() {
    let filter = make_filter("f", "H");
    assert_eq!(
        filter.request_body_access(),
        crate::body::BodyAccess::ReadOnly(crate::BodyRequirement::Required),
        "body access should be read-only"
    );
}

#[test]
fn body_mode_is_stream_buffer_with_default_limit() {
    let filter = make_filter("f", "H");
    assert_eq!(
        filter.request_body_mode(),
        crate::body::BodyMode::StreamBuffer {
            max_bytes: Some(crate::body::DEFAULT_JSON_BODY_MAX_BYTES)
        },
        "body mode should be StreamBuffer with 10 MiB default limit"
    );
}

#[tokio::test]
async fn rejects_value_exceeding_max_dynamic_length() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let oversized = "a".repeat(super::super::MAX_DYNAMIC_VALUE_LEN + 1);
    let json = format!(r#"{{"model":"{oversized}","prompt":"hi"}}"#);
    let mut body = Some(Bytes::from(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "should continue when value exceeds MAX_DYNAMIC_VALUE_LEN"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "header should not be promoted for value exceeding MAX_DYNAMIC_VALUE_LEN"
    );
}

#[tokio::test]
async fn rejects_value_with_newline() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = b"{\"model\":\"bad\\nvalue\",\"prompt\":\"hi\"}";
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "should continue when value contains control chars"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "header should not be injected for value with newline"
    );
}

#[tokio::test]
async fn rejects_value_with_carriage_return() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = b"{\"model\":\"bad\\rvalue\",\"prompt\":\"hi\"}";
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "should continue when value contains carriage return"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "header should not be injected for value with CR"
    );
}

#[tokio::test]
async fn rejects_value_with_null_byte() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = b"{\"model\":\"bad\\u0000value\",\"prompt\":\"hi\"}";
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "should continue when value contains null byte"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "header should not be injected for value with null byte"
    );
}

#[tokio::test]
async fn allows_value_with_tab() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = b"{\"model\":\"with\\ttab\",\"prompt\":\"hi\"}";
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "tab character should be allowed in header values"
    );
    assert_eq!(
        ctx.extra_request_headers.len(),
        1,
        "header should be injected for value with tab"
    );
}

#[tokio::test]
async fn multi_field_skips_only_control_char_values() {
    let filter = make_multi_filter(&[("model", "X-Model"), ("user_id", "X-User-Id")]);
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = b"{\"model\":\"bad\\nvalue\",\"user_id\":\"u-42\"}";
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "should return BodyDone when at least one clean field found"
    );
    assert_eq!(
        ctx.extra_request_headers.len(),
        1,
        "only clean field should be promoted"
    );
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-User-Id", "clean field should be promoted");
    assert_eq!(value, "u-42", "clean value should be promoted");
}

#[test]
fn contains_control_chars_rejects_unit_separator() {
    assert!(
        contains_control_chars("\x1F"),
        "0x1F (unit separator) should be rejected"
    );
}

#[test]
fn contains_control_chars_allows_space() {
    assert!(!contains_control_chars(" "), "0x20 (space) should be allowed");
}

#[test]
fn contains_control_chars_allows_printable_ascii() {
    assert!(
        !contains_control_chars("hello world!"),
        "printable ASCII should be allowed"
    );
}

#[test]
fn contains_control_chars_rejects_esc() {
    assert!(contains_control_chars("\x1B"), "ESC (0x1B) should be rejected");
}

#[test]
fn contains_control_chars_rejects_del() {
    assert!(contains_control_chars("\x7F"), "DEL (0x7F) should be rejected");
}

#[test]
fn contains_control_chars_allows_tab() {
    assert!(!contains_control_chars("\t"), "horizontal tab should be allowed");
}

#[tokio::test]
async fn boolean_field_promoted_as_string() {
    let filter = make_filter("flag", "X-Flag");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"flag":true}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "boolean field should return BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Flag", "header name should match");
    assert_eq!(value, "true", "boolean value should be stringified");
}

#[tokio::test]
async fn nested_object_field_promoted_as_json() {
    let filter = make_filter("metadata", "X-Metadata");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"metadata":{"key":"val"}}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "nested object field should return BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Metadata", "header name should match");
    assert!(
        value.contains("key") && value.contains("val"),
        "nested object should be serialized as JSON string: {value}"
    );
}

#[tokio::test]
async fn empty_json_body_continues() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "empty JSON object should continue"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no headers should be added for empty JSON"
    );
}

#[tokio::test]
async fn non_json_body_continues() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let mut body = Some(Bytes::from_static(b"not json at all"));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "non-JSON body should continue"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no headers should be added for non-JSON body"
    );
}

#[tokio::test]
async fn array_root_json_continues() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"[1,2,3]"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "array root JSON should continue since fields cannot be extracted"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no headers should be added for array root JSON"
    );
}

#[tokio::test]
async fn scalar_root_json_continues() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#""hello""#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "scalar root JSON should continue since fields cannot be extracted"
    );
    assert!(
        ctx.extra_request_headers.is_empty(),
        "no headers should be added for scalar root JSON"
    );
}

#[tokio::test]
async fn null_field_value_promoted_as_string() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":null}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "null field value should return BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Model", "header name should match");
    assert_eq!(value, "null", "null value should be stringified as 'null'");
}

#[tokio::test]
async fn deeply_nested_with_null_continues() {
    let filter = make_filter("metadata", "X-Metadata");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"metadata":{"inner":null}}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "nested object with null inner should return BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Metadata", "header name should match");
    assert!(
        value.contains("inner") && value.contains("null"),
        "nested object with null should be serialized as JSON string: {value}"
    );
}

#[tokio::test]
async fn field_name_with_dot() {
    let filter = make_filter("my.model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"my.model":"model-gamma-3"}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "dotted field name should be extractable"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Model", "header name should match");
    assert_eq!(value, "model-gamma-3", "dotted field value should match");
}

#[tokio::test]
async fn field_name_with_unicode() {
    let filter = make_filter("mod\u{00e9}le", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = "{\"mod\u{00e9}le\":\"model-a\"}";
    let mut body = Some(Bytes::from(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "unicode field name should be extractable"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Model", "header name should match");
    assert_eq!(value, "model-a", "unicode field value should match");
}

#[tokio::test]
async fn empty_string_field_value_promoted() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/api");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let json = br#"{"model":""}"#;
    let mut body = Some(Bytes::from_static(json));

    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "empty string field should return BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "should add exactly one header");
    let (name, value) = &ctx.extra_request_headers[0];
    assert_eq!(name, "X-Model", "header name should match");
    assert_eq!(value, "", "empty string value should be promoted as empty header");
}

#[tokio::test]
async fn repeated_body_hooks_do_not_duplicate_promoted_headers() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.current_filter_id = Some(0);

    let full = br#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#;
    let mut body = Some(Bytes::from_static(full));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(
        matches!(action, FilterAction::BodyDone),
        "a complete body with the mapped field should BodyDone"
    );
    assert_eq!(ctx.extra_request_headers.len(), 1, "first promotion adds one header");

    let mut body = Some(Bytes::from_static(full));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(
        matches!(action, FilterAction::BodyDone),
        "re-entry after promotion should stay BodyDone"
    );
    assert_eq!(
        ctx.extra_request_headers.len(),
        1,
        "second body hook after promotion must not re-Add a duplicate header"
    );
    assert_eq!(ctx.extra_request_headers[0].1, "gpt-4", "promoted value unchanged");
}

#[tokio::test]
async fn promotes_even_when_target_header_already_in_extras() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/v1/chat");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.current_filter_id = Some(0);
    ctx.extra_request_headers
        .push((std::borrow::Cow::Borrowed("X-Model"), "client-spoof".to_owned()));

    let json = br#"{"model":"from-body"}"#;
    let mut body = Some(Bytes::from_static(json));
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();

    assert!(
        matches!(action, FilterAction::BodyDone),
        "pre-existing extras or same-named client header must not suppress first JSON promotion"
    );
    assert_eq!(ctx.extra_request_headers.len(), 2, "should append body promotion");
    assert_eq!(
        ctx.extra_request_headers[0].1, "client-spoof",
        "pre-existing value retained"
    );
    assert_eq!(
        ctx.extra_request_headers[1].1, "from-body",
        "body value must be promoted even when target header already in extras"
    );
}


/// Generate large scalar, object and array values ignored by the selector.
fn large_ignored_values() -> [String; 3] {
    [
        format!("\"{}\"", "x".repeat(2_097_152)),
        format!(
            "{{{}}}",
            (0..10_000)
                .map(|i| format!("\"k{i}\":{i}"))
                .collect::<Vec<_>>()
                .join(",")
        ),
        format!("[{}]", vec!["1234567890"; 20_000].join(",")),
    ]
}

#[tokio::test]
async fn distant_selectors_survive_large_ignored_values_and_duplicates() {
    let filter = make_multi_filter(&[("model", "X-Model"), ("tenant", "X-Tenant")]);
    let req = crate::test_utils::make_request(http::Method::POST, "/");
    for filler in large_ignored_values() {
        let input = format!(
            r#"{{"model":"early","ignored":{filler},"nested":{{"model":"decoy"}},"\u006dodel":"late","tenant":"acme"}}"#
        );
        let reference: serde_json::Value = serde_json::from_str(&input).unwrap();
        let mut ctx = crate::test_utils::make_filter_context(&req);
        let original = Bytes::from(input);
        let mut body = Some(original.clone());
        let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
        assert!(matches!(action, FilterAction::BodyDone));
        assert_eq!(
            body.as_ref(),
            Some(&original),
            "read-only extraction must preserve all bytes"
        );
        assert_eq!(
            reference["model"], "late",
            "serde_json backend uses the last equivalent key"
        );
        assert_eq!(ctx.extra_request_headers.len(), 2);
        assert_eq!(ctx.extra_request_headers[0].1, reference["model"].as_str().unwrap());
        assert_eq!(ctx.extra_request_headers[1].1, "acme");
    }
}

#[tokio::test]
async fn late_invalid_json_never_commits_partial_headers() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/");
    let padding = "x".repeat(1_048_576);
    let prefix = format!(r#"{{"model":"protected","padding":"{padding}"}}"#);
    let cases = [
        format!("{prefix}{{}}"),
        format!("{prefix}garbage"),
        format!(r#"{{"model":"protected","padding":"{padding}""#),
        format!(r#"{{"model":"protected","padding":"{padding}",}}"#),
    ];
    for input in cases {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.extra_request_headers
            .push(("X-Trusted".into(), "preserved".to_owned()));
        let original = Bytes::from(input);
        let mut body = Some(original.clone());
        let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
        assert!(matches!(action, FilterAction::Continue));
        assert_eq!(body.as_ref(), Some(&original));
        assert_eq!(ctx.extra_request_headers.len(), 1, "no partial routing promotion");
        assert_eq!(ctx.extra_request_headers[0].1, "preserved");
    }
}

/// Header-boundary, escaping, control-byte and non-scalar cases.
fn header_bound_cases() -> [(String, bool); 12] {
    [
        ("x".repeat(255), true),
        ("x".repeat(256), true),
        ("x".repeat(257), false),
        ("é".repeat(128), true),
        ("é".repeat(129), false),
        ("\\u0078".repeat(256), true),
        ("\\u0078".repeat(257), false),
        ("bad\\rvalue".to_owned(), false),
        ("bad\\nvalue".to_owned(), false),
        ("bad\\u0000value".to_owned(), false),
        ("bad\\u007fvalue".to_owned(), false),
        (format!("{{\"huge\":\"{}\"}}", "x".repeat(1_048_576)), false),
    ]
}

#[tokio::test]
async fn decoded_header_bounds_and_unsafe_values_leave_safe_siblings() {
    let filter = make_multi_filter(&[("model", "X-Model"), ("tenant", "X-Tenant")]);
    let req = crate::test_utils::make_request(http::Method::POST, "/");
    for (value, safe) in header_bound_cases() {
        let token = if value.starts_with('{') {
            value.clone()
        } else {
            format!("\"{value}\"")
        };
        let input = format!(r#"{{"model":{token},"tenant":"safe"}}"#);
        let mut ctx = crate::test_utils::make_filter_context(&req);
        let mut body = Some(Bytes::from(input));
        let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
        assert!(matches!(action, FilterAction::BodyDone));
        assert_eq!(
            ctx.extra_request_headers.len(),
            if safe { 2 } else { 1 },
            "value {value:?}"
        );
        assert_eq!(ctx.extra_request_headers.last().unwrap().1, "safe");
        if safe {
            assert!(ctx.extra_request_headers[0].1.len() <= 256);
        }
    }
}

#[tokio::test]
async fn complete_prefix_promotes_only_after_valid_final_document() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/");
    for (suffix, valid) in [(" \n\t", true), ("{}", false), ("junk", false)] {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.current_filter_id = Some(0);
        let mut prefix = Some(Bytes::from_static(br#"{"model":"safe"}"#));
        assert!(matches!(
            filter.on_request_body(&mut ctx, &mut prefix, false).await.unwrap(),
            FilterAction::Continue
        ));
        assert!(ctx.extra_request_headers.is_empty());
        let mut complete = Some(Bytes::from(format!("{{\"model\":\"safe\"}}{suffix}")));
        let action = filter.on_request_body(&mut ctx, &mut complete, true).await.unwrap();
        assert_eq!(ctx.extra_request_headers.len(), usize::from(valid), "suffix {suffix:?}");
        assert_eq!(matches!(action, FilterAction::BodyDone), valid);
        if valid {
            let repeated = filter.on_request_body(&mut ctx, &mut complete, true).await.unwrap();
            assert!(matches!(repeated, FilterAction::BodyDone));
            assert_eq!(
                ctx.extra_request_headers.len(),
                1,
                "re-entry must not duplicate promotion"
            );
        }
    }
}

#[tokio::test]
async fn invalid_utf8_in_ignored_json_value_cannot_promote() {
    let filter = make_filter("model", "X-Model");
    let req = crate::test_utils::make_request(http::Method::POST, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.extra_request_headers.push(("X-Trusted".into(), "keep".to_owned()));
    let original = Bytes::from_static(b"{\"model\":\"blue\",\"unused\":\"\xff\"}");
    serde_json::from_slice::<serde_json::Value>(&original).expect_err("reference must reject invalid UTF-8");
    let mut body = Some(original.clone());
    let action = filter.on_request_body(&mut ctx, &mut body, true).await.unwrap();
    assert!(matches!(action, FilterAction::Continue));
    assert_eq!(body.as_ref(), Some(&original));
    assert_eq!(ctx.extra_request_headers.len(), 1);
    assert_eq!(ctx.extra_request_headers[0].1, "keep");

    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut body = Some(Bytes::from("{\"model\":\"blue\",\"unused\":\"café\"}"));
    assert!(matches!(
        filter.on_request_body(&mut ctx, &mut body, true).await.unwrap(),
        FilterAction::BodyDone
    ));
    assert_eq!(ctx.extra_request_headers[0].1, "blue");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Build a single-mapping filter for testing.
fn make_filter(field: &str, header: &str) -> JsonBodyFieldFilter {
    JsonBodyFieldFilter {
        max_body_bytes: crate::body::DEFAULT_JSON_BODY_MAX_BYTES,
        mappings: vec![(field.to_owned(), header.to_owned())],
        needed: std::iter::once(field.to_owned()).collect(),
    }
}

/// Build a multi-mapping filter for testing.
fn make_multi_filter(mappings: &[(&str, &str)]) -> JsonBodyFieldFilter {
    JsonBodyFieldFilter {
        max_body_bytes: crate::body::DEFAULT_JSON_BODY_MAX_BYTES,
        mappings: mappings
            .iter()
            .map(|(f, h)| ((*f).to_owned(), (*h).to_owned()))
            .collect(),
        needed: mappings.iter().map(|(f, _)| (*f).to_owned()).collect(),
    }
}
