// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Field extraction logic and header-value validation.
//!
//! Preserve the last occurrence of each mapped field, including escaped
//! spellings. Only publish headers after validating the entire document.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

use tracing::{debug, trace, warn};

use super::super::MAX_DYNAMIC_VALUE_LEN;
use crate::{
    builtins::http::value_safety::contains_control_chars,
    json_ops::{JsonError, visit_object},
};

// -----------------------------------------------------------------------------
// Field Extraction
// -----------------------------------------------------------------------------

/// Promote safe mapped fields in configuration order, returning whether any were emitted.
pub(super) fn extract_fields(
    mappings: &[(String, String)],
    needed: &HashSet<String>,
    bytes: &[u8],
    headers: &mut Vec<(Cow<'static, str>, String)>,
) -> bool {
    if mappings.is_empty() {
        return false;
    }
    // Skipped values can contain strings that are never decoded.
    let Ok(body) = std::str::from_utf8(bytes) else {
        debug!(body_len = bytes.len(), "JSON body is not valid UTF-8; not promoting");
        return false;
    };

    let Ok(mut found) = collect_fields(mappings, needed, body) else {
        debug!(body_len = bytes.len(), "JSON field extraction failed");
        return false;
    };

    let before = headers.len();
    for (field, header) in mappings {
        if let Some(text) = found.for_header(field)
            && is_safe_header_value(&text, field, header)
        {
            trace!(%field, %header, value_len = text.len(), "promoting JSON field to header");
            headers.push((Cow::Owned(header.clone()), text.into_owned()));
        }
    }
    headers.len() != before
}

/// Last values of the configured fields in a validated body.
enum Fields<'config, 'body> {
    /// The sole mapping has at most one result.
    Single(Option<Cow<'body, str>>),
    /// Multiple mappings may send the same field to different headers.
    Multiple(HashMap<&'config str, Cow<'body, str>>),
}

impl Fields<'_, '_> {
    /// Take the sole mapping's text or borrow a value that later mappings may need.
    fn for_header(&mut self, field: &str) -> Option<Cow<'_, str>> {
        match self {
            Self::Single(value) => value.take(),
            Self::Multiple(values) => values.get(field).map(|text| Cow::Borrowed(text.as_ref())),
        }
    }
}

/// Decode every mapped occurrence so an invalid string cannot be hidden by a later duplicate.
fn collect_fields<'config, 'body>(
    mappings: &[(String, String)],
    needed: &'config HashSet<String>,
    body: &'body str,
) -> Result<Fields<'config, 'body>, JsonError> {
    if let [(field, _)] = mappings {
        let mut value = None;
        visit_object(body, |key, raw| {
            if header_text(key)? == field.as_str() {
                value = Some(header_text(raw)?);
            }
            Ok(())
        })?;
        return Ok(Fields::Single(value));
    }

    let mut values = HashMap::with_capacity(needed.len());
    visit_object(body, |key, raw| {
        if let Some(field) = needed.get(header_text(key)?.as_ref()) {
            values.insert(field.as_str(), header_text(raw)?);
        }
        Ok(())
    })?;
    Ok(Fields::Multiple(values))
}

/// Decode a JSON string token and preserve all other tokens verbatim.
fn header_text(raw: &str) -> Result<Cow<'_, str>, JsonError> {
    let Some(quoted) = raw.strip_prefix('"') else {
        return Ok(Cow::Borrowed(raw));
    };
    let text = quoted.strip_suffix('"').ok_or(JsonError::InvalidJson)?;
    if text.contains('\\') {
        return serde_json::from_str(raw)
            .map(Cow::Owned)
            .map_err(|_error| JsonError::InvalidJson);
    }
    Ok(Cow::Borrowed(text))
}

/// Reject values that are too long or contain control characters.
fn is_safe_header_value(text: &str, field: &str, header: &str) -> bool {
    if text.len() > MAX_DYNAMIC_VALUE_LEN {
        warn!(
            field = %field, header = %header,
            len = text.len(), max = MAX_DYNAMIC_VALUE_LEN,
            "skipping header promotion: value exceeds maximum length"
        );
        return false;
    }
    if contains_control_chars(text) {
        warn!(
            field = %field, header = %header,
            "skipping header promotion: value contains control characters"
        );
        return false;
    }
    true
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use proptest::{prop_assert_eq, proptest};

    use super::*;

    #[test]
    fn empty_mappings_extract_nothing() {
        let mut headers = Vec::new();
        assert!(
            !extract_fields(&[], &HashSet::new(), b"{\"a\":1}", &mut headers),
            "no mappings means nothing to promote"
        );
        assert!(headers.is_empty(), "no headers should be emitted");
    }

    #[test]
    fn invalid_json_extracts_nothing() {
        let (found, headers) = extract_one("{not json");
        assert!(!found, "malformed JSON must not promote fields");
        assert!(headers.is_empty(), "no headers should be emitted");
    }

    #[test]
    fn non_object_roots_extract_nothing() {
        for body in ["true", "false", "-3", "17", "2.5", "\"text\"", "null", "[1,2,3]"] {
            let (found, headers) = extract_one(body);
            assert!(!found, "root {body} must not promote fields");
            assert!(headers.is_empty(), "no headers for root {body}");
        }
    }

    #[test]
    fn nested_array_roots_are_skipped() {
        let (found, _) = extract_one("[{\"field\":\"x\"},[1,[2]]]");
        assert!(!found, "fields inside array roots must not be promoted");
    }

    #[test]
    fn string_value_is_unescaped() {
        let (found, headers) = extract_one("{\"field\":\"a\\nb\\u0041\"}");
        assert!(!found, "unescaped control characters must be rejected");
        assert!(headers.is_empty(), "control characters must never reach headers");
    }

    #[test]
    fn escaped_string_value_promotes_unescaped_text() {
        let (found, headers) = extract_one("{\"field\":\"caf\\u00e9\"}");
        assert!(found, "escaped values must promote");
        assert_eq!(
            headers.first().map(|(_, v)| v.as_str()),
            Some("café"),
            "the unescaped text must be promoted"
        );
    }

    #[test]
    fn overlong_value_is_skipped() {
        let long = "x".repeat(MAX_DYNAMIC_VALUE_LEN + 1);
        let (found, headers) = extract_one(&format!("{{\"field\":\"{long}\"}}"));
        assert!(!found, "values beyond the length ceiling must be skipped");
        assert!(headers.is_empty(), "no headers should be emitted for overlong values");
    }

    #[test]
    fn object_value_uses_raw_json_text() {
        let (found, headers) = extract_one("{\"field\":{\"a\":1}}");
        assert!(found, "object values promote their raw JSON");
        assert_eq!(
            headers.first().map(|(_, v)| v.as_str()),
            Some("{\"a\":1}"),
            "raw object text must be preserved"
        );
    }

    #[test]
    fn truncated_body_after_needed_field_still_fails_cleanly() {
        let (found, headers) = extract_one("{\"other\":1,\"fie");
        assert!(!found, "truncated JSON must not promote fields");
        assert!(headers.is_empty(), "no headers should be emitted");
    }

    #[test]
    fn unescaped_tokens_borrow_the_body() -> Result<(), JsonError> {
        for (raw, expected) in [
            (r#""plain""#, "plain"),
            ("-0.000E+42", "-0.000E+42"),
            ("[ 1, 2 ]", "[ 1, 2 ]"),
        ] {
            assert!(matches!(header_text(raw)?, Cow::Borrowed(text) if text == expected));
        }
        assert_eq!(header_text(r#""a\u0062""#)?, "ab");
        Ok(())
    }

    #[test]
    fn malformed_members_discard_every_pending_header() {
        for body in [
            r#"{"field":"\ud800","field":"safe"}"#,
            r#"{"field":"safe","\ud800":1}"#,
            r#"{"field":"safe","other":{"x":0,}}"#,
            r#"{"field":"safe","other":[1,]}"#,
            r#"{"field":"safe","other":"\n\t\q"}"#,
            r#"{"field":"safe","other":01}"#,
            r#"{"field":"safe","other":1e-}"#,
            r#"{"field":"safe" "other":1}"#,
            r#"{"field":"safe","other" 1}"#,
            "\u{feff}{\"field\":\"safe\"}",
        ] {
            let (found, headers) = extract_one(body);
            assert!(!found && headers.is_empty(), "bad document promoted a field: {body}");
        }
    }

    #[test]
    fn deep_ignored_values_must_end_cleanly_before_promotion() {
        let open = "[".repeat(512);
        let close = "]".repeat(512);
        let input = format!(r#"{{"field":"first","nested":{open}0{close},"field":"last"}}"#);
        let (found, headers) = extract_one(&input);
        assert!(found, "ignored arrays may be deeper than the rewrite limit");
        assert_eq!(headers.first().map(|(_, value)| value.as_str()), Some("last"));

        let invalid = format!(r#"{{"field":"first","nested":{open}0,{close}}}"#);
        let (found, headers) = extract_one(&invalid);
        assert!(
            !found && headers.is_empty(),
            "a malformed deep array must prevent promotion"
        );
    }

    #[test]
    fn repeated_mappings_preserve_order_and_raw_json() {
        let mappings = [
            ("field".to_owned(), "X-First".to_owned()),
            ("scalar".to_owned(), "X-Number".to_owned()),
            ("field".to_owned(), "X-Last".to_owned()),
        ];
        let needed = mappings.iter().map(|(field, _)| field.clone()).collect();
        let body = br#" { "scalar": -0.000E+42, "field":0, "f\u0069eld" : [ 1, 2 ] } "#;
        let mut headers = Vec::new();
        assert!(extract_fields(&mappings, &needed, body, &mut headers));
        assert_eq!(
            headers,
            [
                (Cow::Borrowed("X-First"), "[ 1, 2 ]".to_owned()),
                (Cow::Borrowed("X-Number"), "-0.000E+42".to_owned()),
                (Cow::Borrowed("X-Last"), "[ 1, 2 ]".to_owned()),
            ]
        );
    }

    proptest! {
        #[test]
        fn last_equivalent_key_promotes_exactly_the_safe_decoded_text(
            value in "(?s).{0,320}", ignored in "(?s).{0,100}"
        ) {
            let encoded = serde_json::to_string(&value)?;
            let nested = serde_json::json!([{"field": ignored}]);
            let body = format!(r#"{{"field":"first","nested":{nested},"fi\u0065ld":{encoded}}}"#);
            let (found, headers) = extract_one(&body);
            let safe = value.len() <= MAX_DYNAMIC_VALUE_LEN && http::HeaderValue::from_bytes(value.as_bytes()).is_ok();
            prop_assert_eq!(found, safe, "the final value determines promotion");
            prop_assert_eq!(headers.len(), usize::from(safe), "at most one header per mapping");
            prop_assert_eq!(
                headers.first().map(|(_, text)| text.as_str()), safe.then_some(value.as_str()),
                "promotion must preserve decoded text"
            );
        }
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// Promoted headers collected by [`extract_one`].
    type PromotedHeaders = Vec<(Cow<'static, str>, String)>;

    /// Run extraction of `field` -> `x-field` over `body`.
    fn extract_one(body: &str) -> (bool, PromotedHeaders) {
        let mappings = vec![("field".to_owned(), "x-field".to_owned())];
        let mut headers = Vec::new();
        let needed: HashSet<String> = mappings.iter().map(|(f, _)| f.clone()).collect();
        let found = extract_fields(&mappings, &needed, body.as_bytes(), &mut headers);
        (found, headers)
    }
}
