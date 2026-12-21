// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Via header injection per [RFC 9110 Section 7.6.3].
//!
//! A proxy SHOULD append a `Via` header to forwarded requests
//! and responses indicating the received protocol version and
//! proxy pseudonym. A request whose `Via` already names this proxy
//! repeatedly is treated as a forwarding loop.
//!
//! [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3

use http::Version;
#[cfg(feature = "pingora")]
use tracing::debug;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Pseudonym this proxy records as `received-by` in every Via entry it appends.
const PSEUDONYM: &[u8] = b"praxis";

/// Entries naming this proxy at which an inbound `Via` counts as a loop.
///
/// Two distinct Praxis hops in a legitimate chain share the pseudonym, so
/// two entries are still forwarded.
const LOOP_THRESHOLD: usize = 3;

// -----------------------------------------------------------------------------
// Via Header Utilities
// -----------------------------------------------------------------------------

/// Build a Via header value for the given protocol version.
///
/// Returns a static string like `"1.1 praxis"` or `"2.0 praxis"`.
/// The pseudonym is hardcoded per [RFC 9110 Section 7.6.3].
///
/// [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3
fn via_value(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9 praxis",
        Version::HTTP_10 => "1.0 praxis",
        Version::HTTP_11 => "1.1 praxis",
        Version::HTTP_2 => "2 praxis",
        Version::HTTP_3 => "3 praxis",
        _ => {
            tracing::warn!(?version, "unknown HTTP version in Via header, defaulting to 1.1");
            "1.1 praxis"
        },
    }
}

/// Pre-validated [`http::HeaderValue`] for [`via_value`]'s entry.
fn via_header_value(entry: &'static str) -> http::HeaderValue {
    const V09: http::HeaderValue = http::HeaderValue::from_static("0.9 praxis");
    const V10: http::HeaderValue = http::HeaderValue::from_static("1.0 praxis");
    const V11: http::HeaderValue = http::HeaderValue::from_static("1.1 praxis");
    const V2: http::HeaderValue = http::HeaderValue::from_static("2 praxis");
    const V3: http::HeaderValue = http::HeaderValue::from_static("3 praxis");
    match entry {
        "0.9 praxis" => V09,
        "1.0 praxis" => V10,
        "2 praxis" => V2,
        "3 praxis" => V3,
        _ => V11,
    }
}

/// Combine existing `Via` field-lines with this proxy's `entry`.
///
/// [RFC 9110 Section 7.6.3] treats multiple `Via` field-lines as a
/// single comma-separated list, so every prior entry is preserved.
/// Returns `None` when there is no valid chain to keep (absent, empty,
/// or any non-UTF-8 line), signalling the caller to write the
/// pre-validated static value outright rather than emit a malformed
/// header.
///
/// [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3
fn combined_via(headers: &http::HeaderMap, entry: &str) -> Option<String> {
    let mut existing: Vec<&str> = Vec::new();
    for value in headers.get_all("via") {
        // A non-UTF-8 line means the chain cannot be rebuilt safely.
        let text = value.to_str().ok()?;
        if !text.is_empty() {
            existing.push(text);
        }
    }
    (!existing.is_empty()).then(|| format!("{}, {entry}", existing.join(", ")))
}

/// Whether the request's `Via` list names this proxy [`LOOP_THRESHOLD`] or
/// more times, as when an upstream points back at its own listener.
///
/// Each entry is `received-protocol RWS received-by [ RWS comment ]` per
/// [RFC 9110 Section 7.6.3]; it counts when `received-by` is this proxy's
/// pseudonym, compared case-insensitively, whatever its protocol version.
///
/// [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3
pub(in crate::http) fn is_via_loop(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::VIA)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|entry| {
            entry
                .split(u8::is_ascii_whitespace)
                .filter(|token| !token.is_empty())
                .nth(1)
        })
        .filter(|received_by| received_by.eq_ignore_ascii_case(PSEUDONYM))
        .count()
        >= LOOP_THRESHOLD
}

/// Append this proxy's Via entry to an `http` header map.
#[cfg(any(feature = "hedged-requests", feature = "hyper"))]
pub(in crate::http) fn append_map_via(headers: &mut http::HeaderMap, version: Version) {
    let entry = via_value(version);
    if let Some(combined) = combined_via(headers, entry)
        && let Ok(value) = http::HeaderValue::from_str(&combined)
    {
        headers.insert(http::header::VIA, value);
        return;
    }
    headers.insert(http::header::VIA, via_header_value(entry));
}

/// Append a Via entry to a Pingora request header.
///
/// All existing valid UTF-8 `Via` field-lines are preserved and this
/// proxy's entry is appended comma-separated (RFC 9110 treats multiple
/// `Via` field-lines as one list). If any existing line is non-UTF-8,
/// the header is replaced outright to avoid a malformed value.
#[cfg(feature = "pingora")]
pub(crate) fn append_request_via(req: &mut pingora_http::RequestHeader, upstream_version: Version) {
    let entry = via_value(upstream_version);
    if let Some(combined) = combined_via(&req.headers, entry) {
        debug!(via = %combined, "appending to existing request Via");
        let _insert = req.insert_header("via", combined);
    } else {
        debug!(via = %entry, "adding request Via header");
        let _insert = req.insert_header("via", via_header_value(entry));
    }
}

/// Append a Via entry to a Pingora response header.
///
/// Per [RFC 9110 Section 7.6.3] the `received-protocol` on a response `Via`
/// records the protocol version over which this proxy received the response,
/// i.e. the upstream leg (not the downstream client's version). Callers must
/// pass the upstream response version accordingly.
///
/// All existing valid UTF-8 `Via` field-lines are preserved and this
/// proxy's entry is appended comma-separated (RFC 9110 treats multiple
/// `Via` field-lines as one list). If any existing line is non-UTF-8,
/// the header is replaced outright to avoid a malformed value.
///
/// [RFC 9110 Section 7.6.3]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.3
#[cfg(feature = "pingora")]
pub(crate) fn append_response_via(resp: &mut pingora_http::ResponseHeader, upstream_version: Version) {
    let entry = via_value(upstream_version);
    if let Some(combined) = combined_via(&resp.headers, entry) {
        debug!(via = %combined, "appending to existing response Via");
        let _insert = resp.insert_header("via", combined);
    } else {
        debug!(via = %entry, "adding response Via header");
        let _insert = resp.insert_header("via", via_header_value(entry));
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[cfg(feature = "pingora")]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::field_reassign_with_default,
    reason = "tests"
)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn via_value_http11() {
        assert_eq!(
            via_value(Version::HTTP_11),
            "1.1 praxis",
            "Via value for HTTP/1.1 should be '1.1 praxis'"
        );
    }

    #[test]
    fn via_value_http2() {
        assert_eq!(
            via_value(Version::HTTP_2),
            "2 praxis",
            "Via value for HTTP/2 should be '2 praxis'"
        );
    }

    #[test]
    fn via_loop_counts_own_entries_across_field_lines() {
        let mut headers = http::HeaderMap::new();
        headers.append("via", HeaderValue::from_static(via_value(Version::HTTP_11)));
        headers.append("via", HeaderValue::from_static("1.0 edge, 2 praxis"));
        assert!(!is_via_loop(&headers), "two own entries are below the threshold");

        headers.append("via", HeaderValue::from_static(via_value(Version::HTTP_2)));
        assert!(is_via_loop(&headers), "three own entries are a loop");
        headers.append("via", HeaderValue::from_static(via_value(Version::HTTP_11)));
        assert!(is_via_loop(&headers), "four own entries are still a loop");
    }

    #[test]
    fn via_loop_matches_received_by_with_ows_case_and_comment() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "via",
            HeaderValue::from_static("1.1 PRAXIS,1.1\tpraxis (edge) ,  HTTP/1.1  Praxis"),
        );
        assert!(
            is_via_loop(&headers),
            "received-by matches case-insensitively around OWS and comments"
        );
    }

    #[test]
    fn via_loop_ignores_other_received_by() {
        let entries = "1.1 praxis-edge, 1.1 notpraxis, praxis 1.1, 1.1 (praxis)";
        let mut headers = http::HeaderMap::new();
        headers.insert("via", HeaderValue::from_str(&[entries; 3].join(", ")).unwrap());
        assert!(
            !is_via_loop(&headers),
            "only an exact received-by of this proxy's pseudonym counts"
        );
    }

    #[test]
    fn append_request_via_new_header() {
        let mut req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        append_request_via(&mut req, Version::HTTP_11);
        assert_eq!(
            req.headers.get("via").unwrap(),
            "1.1 praxis",
            "new Via header should be set on request"
        );
    }

    #[test]
    fn append_request_via_existing_header() {
        let mut req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        let _insert = req.insert_header("via", "1.0 downstream-proxy");
        append_request_via(&mut req, Version::HTTP_11);
        assert_eq!(
            req.headers.get("via").unwrap(),
            "1.0 downstream-proxy, 1.1 praxis",
            "Via should be appended to existing value"
        );
    }

    #[test]
    fn append_response_via_new_header() {
        let mut resp = pingora_http::ResponseHeader::build(200, None).unwrap();
        append_response_via(&mut resp, Version::HTTP_11);
        assert_eq!(
            resp.headers.get("via").unwrap(),
            "1.1 praxis",
            "new Via header should be set on response"
        );
    }

    #[test]
    fn append_response_via_existing_header() {
        let mut resp = pingora_http::ResponseHeader::build(200, None).unwrap();
        let _insert = resp.insert_header("via", "1.1 upstream-proxy");
        append_response_via(&mut resp, Version::HTTP_11);
        assert_eq!(
            resp.headers.get("via").unwrap(),
            "1.1 upstream-proxy, 1.1 praxis",
            "Via should be appended to existing response value"
        );
    }

    #[test]
    fn append_request_via_replaces_non_utf8() {
        let mut req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        let _insert = req.insert_header("via", HeaderValue::from_bytes(&[0x80, 0xFF]).unwrap());
        append_request_via(&mut req, Version::HTTP_11);
        assert_eq!(
            req.headers.get("via").unwrap(),
            "1.1 praxis",
            "non-UTF8 Via should be replaced, not appended to"
        );
    }

    #[test]
    fn append_response_via_replaces_non_utf8() {
        let mut resp = pingora_http::ResponseHeader::build(200, None).unwrap();
        let _insert = resp.insert_header("via", HeaderValue::from_bytes(&[0x80, 0xFF]).unwrap());
        append_response_via(&mut resp, Version::HTTP_11);
        assert_eq!(
            resp.headers.get("via").unwrap(),
            "1.1 praxis",
            "non-UTF8 Via should be replaced, not appended to"
        );
    }

    #[test]
    fn append_request_via_h2() {
        let mut req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        append_request_via(&mut req, Version::HTTP_2);
        assert_eq!(
            req.headers.get("via").unwrap(),
            "2 praxis",
            "HTTP/2 request Via should use '2' token"
        );
    }

    #[test]
    fn append_response_via_h2() {
        let mut resp = pingora_http::ResponseHeader::build(200, None).unwrap();
        append_response_via(&mut resp, Version::HTTP_2);
        assert_eq!(
            resp.headers.get("via").unwrap(),
            "2 praxis",
            "HTTP/2 response Via should use '2' token"
        );
    }

    #[test]
    fn append_request_via_combines_multiple_field_lines() {
        let mut req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("via", "1.0 a").unwrap();
        req.append_header("via", "1.1 b").unwrap();
        append_request_via(&mut req, Version::HTTP_11);
        assert_eq!(
            req.headers.get("via").unwrap(),
            "1.0 a, 1.1 b, 1.1 praxis",
            "all existing request Via field-lines must be preserved"
        );
    }

    #[test]
    fn append_response_via_combines_multiple_field_lines() {
        let mut resp = pingora_http::ResponseHeader::build(200, None).unwrap();
        resp.append_header("via", "1.1 a").unwrap();
        resp.append_header("via", "2 b").unwrap();
        append_response_via(&mut resp, Version::HTTP_11);
        assert_eq!(
            resp.headers.get("via").unwrap(),
            "1.1 a, 2 b, 1.1 praxis",
            "all existing response Via field-lines must be preserved"
        );
    }

    #[test]
    fn append_request_via_replaces_when_any_line_non_utf8() {
        let mut req = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        req.append_header("via", "1.0 a").unwrap();
        req.append_header("via", HeaderValue::from_bytes(&[0x80, 0xFF]).unwrap())
            .unwrap();
        append_request_via(&mut req, Version::HTTP_11);
        assert_eq!(
            req.headers.get("via").unwrap(),
            "1.1 praxis",
            "a non-UTF-8 field-line forces outright replacement"
        );
    }

    #[test]
    fn append_response_via_replaces_when_any_line_non_utf8() {
        let mut resp = pingora_http::ResponseHeader::build(200, None).unwrap();
        resp.append_header("via", "1.0 a").unwrap();
        resp.append_header("via", HeaderValue::from_bytes(&[0x80, 0xFF]).unwrap())
            .unwrap();
        append_response_via(&mut resp, Version::HTTP_11);
        assert_eq!(
            resp.headers.get("via").unwrap(),
            "1.1 praxis",
            "a non-UTF-8 response field-line forces outright replacement"
        );
    }
}
