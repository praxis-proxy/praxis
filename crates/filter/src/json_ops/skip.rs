// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Fast JSON structural skipping (SIMD string scan, recursive container walk).

use bytes::Bytes;
use serde::de::IgnoredAny;

use super::{
    error::{JsonError, MAX_JSON_DEPTH},
    simd_scan::find_json_string_delim,
};

// -----------------------------------------------------------------------------
// JSON string encoding
// -----------------------------------------------------------------------------

/// Encode `s` as a JSON string token (quotes + escapes).
pub(super) fn encode_json_string(s: &str) -> Bytes {
    let mut out = Vec::with_capacity(s.len() + 2);
    out.push(b'"');
    for b in s.bytes() {
        match b {
            b'"' => out.extend_from_slice(br#"\""#),
            b'\\' => out.extend_from_slice(br"\\"),
            b'\n' => out.extend_from_slice(br"\n"),
            b'\r' => out.extend_from_slice(br"\r"),
            b'\t' => out.extend_from_slice(br"\t"),
            0x00..=0x1F => {
                out.push(b'\\');
                out.push(b'u');
                out.push(b'0');
                out.push(b'0');
                out.push(hex(b >> 4));
                out.push(hex(b & 0x0F));
            },
            _ => out.push(b),
        }
    }
    out.push(b'"');
    Bytes::from(out)
}

/// Map 0..=15 to a lowercase hex ASCII digit.
fn hex(digit: u8) -> u8 {
    match digit {
        0..=9 => digit + b'0',
        10..=15 => digit - 10 + b'a',
        _ => b'0',
    }
}

// -----------------------------------------------------------------------------
// Scanner primitives
// -----------------------------------------------------------------------------

/// Skip a UTF-8 BOM if present. Returns the start index of the JSON payload.
pub(super) fn skip_bom(input: &[u8]) -> usize {
    match input {
        [0xEF, 0xBB, 0xBF, ..] => 3,
        _ => 0,
    }
}

/// Advance past JSON insignificant whitespace (space, tab, LF, CR).
pub(super) fn skip_ws(input: &[u8], pos: &mut usize) {
    if let Some(remaining) = input.get(*pos..) {
        *pos = input.len().saturating_sub(trim_ws(remaining).len());
    }
}

/// Strip only the four whitespace bytes permitted between JSON tokens.
fn trim_ws(mut input: &[u8]) -> &[u8] {
    while let [b' ' | b'\t' | b'\n' | b'\r', rest @ ..] = input {
        input = rest;
    }
    input
}

/// Next byte at `i`, or invalid JSON if past the end.
pub(super) fn next_byte(input: &[u8], i: usize) -> Result<u8, JsonError> {
    input.get(i).copied().ok_or(JsonError::InvalidJson)
}

/// Consume `expected` at `i`, or fail if the next byte differs.
pub(super) fn expect_byte(input: &[u8], i: &mut usize, expected: u8) -> Result<(), JsonError> {
    let b = next_byte(input, *i)?;
    if b != expected {
        return Err(JsonError::InvalidJson);
    }
    *i += 1;
    Ok(())
}

// -----------------------------------------------------------------------------
// String skip / parse
// -----------------------------------------------------------------------------

/// Skip a quoted key and report whether the caller needs to unescape it.
pub(super) fn skip_string_with_meta(input: &[u8], pos: &mut usize) -> Result<bool, JsonError> {
    expect_byte(input, pos, b'"')?;
    let content = input.get(*pos..).ok_or(JsonError::InvalidJson)?;
    let delimiter = string_delimiter(content).ok_or(JsonError::InvalidJson)?;
    let rest = after_delimiter(delimiter).ok_or(JsonError::InvalidJson)?;
    *pos = input.len().saturating_sub(rest.len());
    // Validation ruled out control bytes, so a quote as the first delimiter means the key had no escapes.
    Ok(delimiter.first() == Some(&b'\\'))
}

/// Return the suffix starting at the next quote, backslash or control byte.
fn string_delimiter(content: &[u8]) -> Option<&[u8]> {
    content.get(find_json_string_delim(content)?..)
}

/// Consume the string from its first delimiter, validating each escape.
/// A control byte, invalid escape or missing closing quote fails the scan.
#[inline]
fn after_delimiter(mut delimiter: &[u8]) -> Option<&[u8]> {
    loop {
        let content = match delimiter {
            [b'"', rest @ ..] => return Some(rest),
            [b'\\', b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't', rest @ ..] => rest,
            [b'\\', b'u', digits @ ..] => {
                let (hex, rest) = digits.split_at_checked(4)?;
                if !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                rest
            },
            _ => return None,
        };
        delimiter = string_delimiter(content)?;
    }
}

/// Return the suffix after a string whose opening quote was already consumed.
fn after_string(content: &[u8]) -> Option<&[u8]> {
    after_delimiter(string_delimiter(content)?)
}

// -----------------------------------------------------------------------------
// Value skip
// -----------------------------------------------------------------------------

/// Validate an untouched or removed value without decoding its contents.
/// Carry the unconsumed slice through the subtree and update the rewriter's
/// absolute byte offset once, leaving trailing whitespace for the caller.
pub(super) fn skip_value(input: &[u8], pos: &mut usize, depth: u32) -> Result<(), JsonError> {
    let remaining = input.get(*pos..).ok_or(JsonError::InvalidJson)?;
    let rest = after_value(trim_ws(remaining), depth)?;
    *pos = input.len().saturating_sub(rest.len());
    Ok(())
}

/// Consume one value starting at its first non-whitespace byte.
// Inlining dispatch into the container loops avoids a per-element call on dense numeric arrays.
#[inline(always)]
fn after_value(input: &[u8], depth: u32) -> Result<&[u8], JsonError> {
    match input {
        [b'{', rest @ ..] => return after_object(rest, depth),
        [b'[', rest @ ..] => return after_array(rest, depth),
        [b'"', rest @ ..] => after_string(rest),
        [b't', b'r', b'u', b'e', rest @ ..]
        | [b'f', b'a', b'l', b's', b'e', rest @ ..]
        | [b'n', b'u', b'l', b'l', rest @ ..] => Some(rest),
        [b'-' | b'0'..=b'9', ..] => after_number(input),
        _ => None,
    }
    .ok_or(JsonError::InvalidJson)
}

/// Visit each raw key and value of a single top-level JSON object in wire order.
///
/// Keys include their quotes. Only commit the results after success, since later
/// members or trailing content can invalidate the entire object.
pub(crate) fn visit_object<'body, Visit>(body: &'body str, mut visit: Visit) -> Result<(), JsonError>
where
    Visit: FnMut(&'body str, &'body str) -> Result<(), JsonError>,
{
    let bytes = body.as_bytes();
    let members = trim_ws(bytes).strip_prefix(b"{").ok_or(JsonError::InvalidJson)?;
    let rest = walk_members(members, |key, after_key, value| {
        let offset = |tail: &[u8]| body.len().saturating_sub(tail.len());
        let key = body.get(offset(key)..offset(after_key)).ok_or(JsonError::InvalidJson)?;
        let start = offset(value);
        let rest = match after_value(value, 1) {
            Err(JsonError::Depth) => bytes
                .get(deep_value_end(body, start)?..)
                .ok_or(JsonError::InvalidJson)?,
            result => result?,
        };
        visit(key, body.get(start..offset(rest)).ok_or(JsonError::InvalidJson)?)?;
        Ok(rest)
    })?;
    if !trim_ws(rest).is_empty() {
        return Err(JsonError::InvalidJson);
    }
    Ok(())
}

/// Keep the extractor's support for values deeper than the rewrite limit.
/// Serde's ignored-value parser tracks nesting iteratively.
fn deep_value_end(body: &str, start: usize) -> Result<usize, JsonError> {
    let tail = body.get(start..).ok_or(JsonError::InvalidJson)?;
    let mut values = serde_json::Deserializer::from_str(tail).into_iter::<IgnoredAny>();
    values
        .next()
        .ok_or(JsonError::InvalidJson)?
        .map_err(|_error| JsonError::InvalidJson)?;
    Ok(start.saturating_add(values.byte_offset()))
}

/// Consume an object after its opening brace. Only the first key is optional.
fn after_object(input: &[u8], depth: u32) -> Result<&[u8], JsonError> {
    let depth = bump_depth(depth)?;
    walk_members(input, |_, _, value| after_value(value, depth))
}

/// Pass the suffixes at the opening quote, after the key and at the value
/// to the consumer, which returns the suffix after the value.
fn walk_members<'a, Consume>(input: &'a [u8], mut consume: Consume) -> Result<&'a [u8], JsonError>
where
    Consume: FnMut(&'a [u8], &'a [u8], &'a [u8]) -> Result<&'a [u8], JsonError>,
{
    let mut members = trim_ws(input);
    if let [b'}', rest @ ..] = members {
        return Ok(rest);
    }
    loop {
        let key = members.strip_prefix(b"\"").ok_or(JsonError::InvalidJson)?;
        let after_key = after_string(key).ok_or(JsonError::InvalidJson)?;
        let colon = trim_ws(after_key);
        let value = colon.strip_prefix(b":").ok_or(JsonError::InvalidJson)?;
        let rest = consume(members, after_key, trim_ws(value))?;
        members = match trim_ws(rest) {
            [b'}', rest @ ..] => return Ok(rest),
            [b',', rest @ ..] => trim_ws(rest),
            _ => return Err(JsonError::InvalidJson),
        };
    }
}

/// Consume an array after its opening bracket. A comma always requires a value.
fn after_array(input: &[u8], depth: u32) -> Result<&[u8], JsonError> {
    let depth = bump_depth(depth)?;
    let mut elements = trim_ws(input);
    if let [b']', rest @ ..] = elements {
        return Ok(rest);
    }
    loop {
        let rest = after_value(elements, depth)?;
        elements = match trim_ws(rest) {
            [b']', rest @ ..] => return Ok(rest),
            [b',', rest @ ..] => trim_ws(rest),
            _ => return Err(JsonError::InvalidJson),
        };
    }
}

/// Increment nesting; fail if [`MAX_JSON_DEPTH`] would be exceeded.
pub(super) fn bump_depth(depth: u32) -> Result<u32, JsonError> {
    let next = depth.saturating_add(1);
    if next > MAX_JSON_DEPTH {
        return Err(JsonError::Depth);
    }
    Ok(next)
}

/// Consume one or more digits, as required after a decimal point or exponent.
fn after_digits(input: &[u8]) -> Option<&[u8]> {
    let [b'0'..=b'9', rest @ ..] = input else {
        return None;
    };
    let mut digits = rest;
    while let [b'0'..=b'9', rest @ ..] = digits {
        digits = rest;
    }
    Some(digits)
}

/// Consume a number without parsing its magnitude or normalizing its spelling.
#[inline]
fn after_number(input: &[u8]) -> Option<&[u8]> {
    let integer = input.strip_prefix(b"-").unwrap_or(input);
    let mut rest = match integer {
        [b'0', rest @ ..] => rest,
        _ => after_digits(integer)?,
    };
    if let [b'.', fraction @ ..] = rest {
        rest = after_digits(fraction)?;
    }
    if let [b'e' | b'E', exponent @ ..] = rest {
        rest = after_digits(match exponent {
            [b'+' | b'-', digits @ ..] => digits,
            _ => exponent,
        })?;
    }
    Some(rest)
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::format_push_string,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[test]
    fn skip_string_long_no_escapes() {
        let payload = format!("\"{}\"", "a".repeat(10_000));
        let input = payload.as_bytes();
        let mut i = 0;
        assert!(!skip_string_with_meta(input, &mut i).unwrap());
        assert_eq!(i, input.len());
    }

    #[test]
    fn skip_string_with_escape() {
        let input = br#""a\"b""#;
        let mut i = 0;
        assert!(skip_string_with_meta(input, &mut i).unwrap());
        assert_eq!(i, input.len());
    }

    #[test]
    fn visit_object_preserves_raw_tokens_and_duplicate_keys() -> Result<(), JsonError> {
        let mut pairs = Vec::new();
        visit_object(r#" { "key" : "\t\n\u00ff", "key": {"nested":[]} } "#, |key, value| {
            pairs.push((key, value));
            Ok(())
        })?;
        assert_eq!(
            pairs,
            [(r#""key""#, r#""\t\n\u00ff""#), (r#""key""#, r#"{"nested":[]}"#)]
        );
        Ok(())
    }

    #[test]
    fn skip_large_array() {
        let mut body = String::from("[");
        for n in 0..1000 {
            if n > 0 {
                body.push(',');
            }
            body.push_str(&format!(r#"{{"k":{n},"v":"x"}}"#));
        }
        body.push(']');
        let input = body.as_bytes();
        let mut i = 0;
        skip_value(input, &mut i, 0).unwrap();
        assert_eq!(i, input.len());
    }

    #[test]
    fn encode_json_string_escapes() {
        let encoded = encode_json_string("te\"nt\n");
        assert_eq!(encoded.as_ref(), br#""te\"nt\n""#);
    }

    // -----------------------------------------------------------------
    // Regression: invalid escapes and raw control chars (RFC 8259 §7)
    // -----------------------------------------------------------------

    #[test]
    fn reject_invalid_escape_backslash_q() {
        let input = br#""\q""#;
        let mut i = 0;
        assert_eq!(
            skip_string_with_meta(input, &mut i),
            Err(JsonError::InvalidJson),
            "\\q is not a valid JSON escape"
        );
    }

    #[test]
    fn reject_raw_control_char_in_string() {
        let input = b"\"hello\x01world\"";
        let mut i = 0;
        assert_eq!(
            skip_string_with_meta(input, &mut i),
            Err(JsonError::InvalidJson),
            "raw control character must be rejected"
        );
    }

    #[test]
    fn reject_raw_null_in_string() {
        let input = b"\"hello\x00world\"";
        let mut i = 0;
        assert_eq!(
            skip_string_with_meta(input, &mut i),
            Err(JsonError::InvalidJson),
            "raw null byte must be rejected"
        );
    }

    #[test]
    fn accept_valid_escape_sequences() {
        for esc in [r#"\""#, r"\\", r"\/", r"\b", r"\f", r"\n", r"\r", r"\t", r"\u0041"] {
            let input = format!("\"{esc}\"");
            let mut i = 0;
            assert!(
                skip_string_with_meta(input.as_bytes(), &mut i).is_ok(),
                "valid escape {esc} should be accepted"
            );
        }
    }
}
