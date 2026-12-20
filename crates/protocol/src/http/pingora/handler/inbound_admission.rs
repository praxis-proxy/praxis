// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Pre-pipeline inbound HTTP admission per [RFC 9110] and [RFC 9112].
//!
//! Rejects or canonicalizes malformed requests before filter execution:
//! transfer codings, `Host`, path traversal, header normalization,
//! reserved internal header names, and the fields a client's
//! `Connection` header nominates.
//!
//! [RFC 9110]: https://datatracker.ietf.org/doc/html/rfc9110
//! [RFC 9112]: https://datatracker.ietf.org/doc/html/rfc9112

#[cfg(feature = "pingora")]
use pingora_proxy::Session;
use praxis_core::reserved_headers::{HOP_BY_HOP_HEADERS, connection_tokens, is_connection_token_protected};
use praxis_filter::Rejection;
use tracing::{debug, warn};

use super::path_traversal::has_dot_dot_traversal;

/// Headers that MUST NOT appear with conflicting duplicate values.
const SINGLE_VALUE_HEADERS: &[http::header::HeaderName] = &[http::header::CONTENT_LENGTH, http::header::CONTENT_TYPE];

/// Headers where obs-fold is a security risk and must be rejected.
const OBS_FOLD_REJECT_HEADERS: &[http::header::HeaderName] = &[http::header::HOST, http::header::CONTENT_LENGTH];

/// Mutable request surface used for admission (Pingora session or plain [`HeaderMap`]).
///
/// [`HeaderMap`]: http::HeaderMap
pub(in crate::http) trait AdmissionRequest {
    /// Downstream HTTP version.
    fn version(&self) -> http::Version;

    /// Request path (no dot-segment resolution).
    fn path(&self) -> &str;

    /// Request headers (read-only view).
    fn headers(&self) -> &http::HeaderMap;

    /// Replace all values of a header with a single field value.
    fn set_header(&mut self, name: http::header::HeaderName, value: http::HeaderValue);

    /// Remove every value of a header.
    fn remove_header(&mut self, name: &http::header::HeaderName);
}

/// Admission over a Pingora [`Session`] (production path).
#[cfg(feature = "pingora")]
struct SessionAdmission<'a> {
    /// Downstream session whose request header is admitted.
    session: &'a mut Session,
}

#[cfg(feature = "pingora")]
impl AdmissionRequest for SessionAdmission<'_> {
    fn version(&self) -> http::Version {
        self.session.req_header().version
    }

    fn path(&self) -> &str {
        self.session.req_header().uri.path()
    }

    fn headers(&self) -> &http::HeaderMap {
        &self.session.req_header().headers
    }

    fn set_header(&mut self, name: http::header::HeaderName, value: http::HeaderValue) {
        let _remove = self.session.req_header_mut().remove_header(name.as_str());
        let _insert = self.session.req_header_mut().insert_header(name, value);
    }

    fn remove_header(&mut self, name: &http::header::HeaderName) {
        let _removed = self.session.req_header_mut().remove_header(name);
    }
}

/// Run admission on a Pingora session before the request-phase pipeline.
#[cfg(feature = "pingora")]
pub(in crate::http) fn admit_inbound_session(session: &mut Session) -> Option<Rejection> {
    admit_inbound(&mut SessionAdmission { session })
}

/// Admit an inbound request, or return the first rejection.
///
/// `None` means the request may enter the filter pipeline (headers may have
/// been mutated in place).
pub(in crate::http) fn admit_inbound(request: &mut impl AdmissionRequest) -> Option<Rejection> {
    reject_unsupported_transfer_coding(request.headers())
        .or_else(|| validate_host_header(request))
        .or_else(|| reject_dot_dot_path(request.path()))
        .or_else(|| normalize_request_headers(request))
        .or_else(|| reject_reserved_client_headers(request.headers()))
        .or_else(|| consume_connection_nominations(request))
}

// -----------------------------------------------------------------------------
// Transfer-Encoding
// -----------------------------------------------------------------------------

/// Reject requests whose `Transfer-Encoding` names any coding other than `chunked`.
fn reject_unsupported_transfer_coding(headers: &http::HeaderMap) -> Option<Rejection> {
    if !has_unsupported_transfer_coding(headers) {
        return None;
    }

    debug!("rejecting request with unsupported transfer coding");
    Some(Rejection::status(501))
}

/// Whether any `Transfer-Encoding` value names a coding other than `chunked`.
fn has_unsupported_transfer_coding(headers: &http::HeaderMap) -> bool {
    headers.get_all(http::header::TRANSFER_ENCODING).iter().any(|value| {
        value
            .as_bytes()
            .split(|byte| *byte == b',')
            .map(<[u8]>::trim_ascii)
            .filter(|token| !token.is_empty())
            .any(|token| !token.eq_ignore_ascii_case(b"chunked"))
    })
}

// -----------------------------------------------------------------------------
// Host
// -----------------------------------------------------------------------------

/// Validate and canonicalize the `Host` header.
fn validate_host_header(request: &mut impl AdmissionRequest) -> Option<Rejection> {
    let version = request.version();
    let hosts = request.headers().get_all(http::header::HOST);
    apply_host_check(request, check_host_values(version, &hosts))
}

/// Apply a [`HostCheck`] outcome.
fn apply_host_check(request: &mut impl AdmissionRequest, check: HostCheck) -> Option<Rejection> {
    match check {
        HostCheck::Valid => None,
        HostCheck::Reject(rejection) => Some(rejection),
        HostCheck::Canonicalize(canonical) => {
            debug!("canonicalizing duplicate identical Host headers");
            request.set_header(http::header::HOST, canonical);
            None
        },
    }
}

/// Result of pure host header validation.
enum HostCheck {
    /// Single valid host header present (or absent on HTTP/1.0).
    Valid,
    /// Duplicate identical hosts; caller should collapse to one.
    Canonicalize(http::HeaderValue),
    /// Reject with the given status.
    Reject(Rejection),
}

/// Pure validation of `Host` header values.
fn check_host_values(version: http::Version, hosts: &http::header::GetAll<'_, http::HeaderValue>) -> HostCheck {
    let mut iter = hosts.iter();

    let Some(first) = iter.next() else {
        if version == http::Version::HTTP_11 {
            debug!("rejecting HTTP/1.1 request with missing Host header");
            return HostCheck::Reject(Rejection::status(400));
        }
        return HostCheck::Valid;
    };

    if first.as_bytes().iter().all(u8::is_ascii_whitespace) {
        debug!("rejecting request with empty or whitespace-only Host header");
        return HostCheck::Reject(Rejection::status(400));
    }

    if !is_valid_host_grammar(first) {
        debug!("rejecting request with malformed Host header");
        return HostCheck::Reject(Rejection::status(400));
    }

    let Some(second) = iter.next() else {
        return HostCheck::Valid;
    };

    if second.as_bytes() != first.as_bytes() {
        debug!("rejecting request with conflicting Host headers");
        return HostCheck::Reject(Rejection::status(400));
    }

    for value in iter {
        if value.as_bytes() != first.as_bytes() {
            debug!("rejecting request with conflicting Host headers");
            return HostCheck::Reject(Rejection::status(400));
        }
    }

    HostCheck::Canonicalize(first.clone())
}

/// Whether a `Host` value matches `uri-host [ ":" port ]` per [RFC 9110 Section 7.2].
fn is_valid_host_grammar(value: &http::HeaderValue) -> bool {
    let Ok(authority) = http::uri::Authority::try_from(value.as_bytes()) else {
        return false;
    };
    let text = authority.as_str();
    if text.contains('@') {
        return false;
    }

    let port = if text.starts_with('[') {
        let Some((_, rest)) = text.split_once(']') else {
            return false;
        };
        if rest.is_empty() {
            return true;
        }
        let Some(port) = rest.strip_prefix(':') else {
            return false;
        };
        port
    } else if text.contains(['[', ']']) {
        return false;
    } else {
        let Some((_, port)) = text.split_once(':') else {
            return true;
        };
        port
    };

    port.is_empty() || (port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok())
}

// -----------------------------------------------------------------------------
// Path
// -----------------------------------------------------------------------------

/// Reject request paths containing `..` traversal segments.
fn reject_dot_dot_path(path: &str) -> Option<Rejection> {
    has_dot_dot_traversal(path).then(|| {
        debug!("rejecting request path with dot-dot segment");
        Rejection::status(400)
    })
}

// -----------------------------------------------------------------------------
// Header normalization
// -----------------------------------------------------------------------------

/// Normalize request headers before the filter pipeline.
fn normalize_request_headers(request: &mut impl AdmissionRequest) -> Option<Rejection> {
    if let Some(r) = reject_conflicting_single_value_headers(request) {
        return Some(r);
    }
    if let Some(r) = reject_dual_content_length_transfer_encoding(request.headers()) {
        return Some(r);
    }
    handle_obs_fold(request)
}

/// Collapse identical duplicate single-value headers or reject conflicting values.
fn reject_conflicting_single_value_headers(request: &mut impl AdmissionRequest) -> Option<Rejection> {
    for header_name in SINGLE_VALUE_HEADERS {
        let mut values = request.headers().get_all(header_name).iter();
        let Some(first) = values.next() else {
            continue;
        };
        let first_bytes = first.as_bytes();
        let mut saw_duplicate = false;
        for value in values {
            saw_duplicate = true;
            if value.as_bytes() != first_bytes {
                debug!(header = %header_name, "rejecting request with conflicting duplicate header");
                return Some(Rejection::status(400));
            }
        }
        if !saw_duplicate {
            continue;
        }

        debug!(header = %header_name, "canonicalizing duplicate identical header");
        request.set_header(header_name.clone(), first.clone());
    }

    None
}

/// Reject requests that carry both `Content-Length` and `Transfer-Encoding`.
fn reject_dual_content_length_transfer_encoding(headers: &http::HeaderMap) -> Option<Rejection> {
    if headers.contains_key(http::header::CONTENT_LENGTH) && headers.contains_key(http::header::TRANSFER_ENCODING) {
        debug!("rejecting request with both Content-Length and Transfer-Encoding");
        return Some(Rejection::status(400));
    }
    None
}

/// Returns `true` if the byte sequence contains obs-fold (`\r\n` followed by SP/HTAB).
fn contains_obs_fold(value: &[u8]) -> bool {
    value.windows(3).any(|w| matches!(w, [b'\r', b'\n', b' ' | b'\t']))
}

/// Replace obs-fold sequences with a single SP.
fn unfold_obs_fold(value: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        let is_obs_fold = value.get(i) == Some(&b'\r')
            && value.get(i + 1) == Some(&b'\n')
            && matches!(value.get(i + 2), Some(b' ' | b'\t'));

        if is_obs_fold {
            result.push(b' ');
            i += 3;
            while matches!(value.get(i), Some(b' ' | b'\t')) {
                i += 1;
            }
        } else {
            if let Some(&b) = value.get(i) {
                result.push(b);
            }
            i += 1;
        }
    }
    result
}

/// Reject or unfold obsolete line folding in HTTP/1.x request headers.
fn handle_obs_fold(request: &mut impl AdmissionRequest) -> Option<Rejection> {
    if !matches!(
        request.version(),
        http::Version::HTTP_09 | http::Version::HTTP_10 | http::Version::HTTP_11
    ) {
        return None;
    }

    for name in OBS_FOLD_REJECT_HEADERS {
        if let Some(value) = request.headers().get(name)
            && contains_obs_fold(value.as_bytes())
        {
            debug!(header = %name, "rejecting request with obs-fold in security-sensitive header");
            return Some(Rejection::status(400));
        }
    }

    let headers_snapshot: Vec<(http::header::HeaderName, http::header::HeaderValue)> = request
        .headers()
        .iter()
        .filter(|(name, value)| !OBS_FOLD_REJECT_HEADERS.contains(name) && contains_obs_fold(value.as_bytes()))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();

    for (name, value) in headers_snapshot {
        let unfolded = unfold_obs_fold(value.as_bytes());
        if let Ok(new_value) = http::header::HeaderValue::from_bytes(&unfolded) {
            debug!(header = %name, "replacing obs-fold with single SP");
            request.set_header(name, new_value);
        }
    }

    None
}

// -----------------------------------------------------------------------------
// Reserved headers
// -----------------------------------------------------------------------------

/// Reject client-supplied reserved internal headers before filter execution.
fn reject_reserved_client_headers(headers: &http::HeaderMap) -> Option<Rejection> {
    let reserved_count = headers
        .keys()
        .filter(|name| praxis_core::reserved_headers::is_reserved(name.as_str()))
        .count();

    if reserved_count == 0 {
        return None;
    }

    warn!(
        count = reserved_count,
        "rejecting request with client-supplied reserved internal headers"
    );
    Some(Rejection::status(400))
}

// -----------------------------------------------------------------------------
// Connection nominations
// -----------------------------------------------------------------------------

/// Remove the fields the client's `Connection` header nominates, and those
/// nominations, before any filter runs ([RFC 9110 Section 7.6.1]).
///
/// The upstream hop strips nominated fields again, after filters. Consuming
/// them here keeps that late strip from removing a header a filter set, such
/// as an injected `Authorization` or an asserted identity header. Standard
/// hop-by-hop names and `close` stay in `Connection` for keep-alive and
/// upgrade handling. Protected names ([`is_connection_token_protected`]) are
/// never removed, as on the upstream hop.
///
/// [RFC 9110 Section 7.6.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.1
fn consume_connection_nominations(request: &mut impl AdmissionRequest) -> Option<Rejection> {
    let (options, nominated) = connection_nominations(request.headers())?;
    debug!(count = nominated.len(), "removing Connection-nominated request headers");
    for name in &nominated {
        request.remove_header(name);
    }
    let Some(options) = options else {
        request.remove_header(&http::header::CONNECTION);
        return None;
    };
    let Ok(value) = http::HeaderValue::from_str(&options) else {
        return Some(Rejection::status(400));
    };
    request.set_header(http::header::CONNECTION, value);
    None
}

/// The `Connection` options to keep (joined, `None` when there are none)
/// and the nominated fields to remove, or `None` when `Connection` names
/// nothing but options.
fn connection_nominations(headers: &http::HeaderMap) -> Option<(Option<String>, Vec<http::header::HeaderName>)> {
    let mut options = Vec::new();
    let mut nominated = Vec::new();
    let mut consumed = false;
    for token in headers
        .get_all(http::header::CONNECTION)
        .iter()
        .flat_map(connection_tokens)
    {
        if is_connection_option(token) {
            options.push(token);
            continue;
        }
        consumed = true;
        if !is_connection_token_protected(token)
            && let Ok(name) = http::header::HeaderName::from_bytes(token.as_bytes())
        {
            nominated.push(name);
        }
    }
    consumed.then(|| ((!options.is_empty()).then(|| options.join(", ")), nominated))
}

/// Whether a `Connection` token is kept for the proxy's own handling: a
/// standard hop-by-hop name (`keep-alive`, `upgrade`, `te`, ...) or `close`.
fn is_connection_option(token: &str) -> bool {
    token.eq_ignore_ascii_case("close") || HOP_BY_HOP_HEADERS.iter().any(|name| token.eq_ignore_ascii_case(name))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;

    /// Admission over a [`HeaderMap`] for unit tests.
    ///
    /// [`HeaderMap`]: http::HeaderMap
    struct HeaderMapAdmission<'a> {
        /// Downstream HTTP version.
        version: http::Version,

        /// Request path under test.
        path: &'a str,

        /// Request headers to validate and canonicalize.
        headers: &'a mut http::HeaderMap,
    }

    impl AdmissionRequest for HeaderMapAdmission<'_> {
        fn version(&self) -> http::Version {
            self.version
        }

        fn path(&self) -> &str {
            self.path
        }

        fn headers(&self) -> &http::HeaderMap {
            self.headers
        }

        fn set_header(&mut self, name: http::header::HeaderName, value: http::HeaderValue) {
            self.headers.remove(&name);
            self.headers.insert(name, value);
        }

        fn remove_header(&mut self, name: &http::header::HeaderName) {
            self.headers.remove(name);
        }
    }

    fn admit(version: http::Version, path: &str, headers: &mut http::HeaderMap) -> Option<Rejection> {
        admit_inbound(&mut HeaderMapAdmission { version, path, headers })
    }

    fn te_headers(values: &[&'static str]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for value in values {
            headers.append(http::header::TRANSFER_ENCODING, http::HeaderValue::from_static(value));
        }
        headers
    }

    #[cfg(feature = "pingora")]
    async fn session_for(raw: &str) -> Session {
        use tokio::io::AsyncWriteExt as _;

        let (mut client, server) = tokio::io::duplex(1_048_576);
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut session = Session::new_h1(Box::new(server));
        let read = session.read_request().await.unwrap();
        assert!(read, "the session must parse the request header");
        session
    }

    #[cfg(feature = "pingora")]
    fn admit_session(session: &mut Session) -> Option<Rejection> {
        admit_inbound_session(session)
    }

    // -------------------------------------------------------------------------
    // Transfer-Encoding
    // -------------------------------------------------------------------------

    #[test]
    fn transfer_coding_chunked_is_supported() {
        assert!(
            !has_unsupported_transfer_coding(&te_headers(&["chunked"])),
            "plain chunked must be accepted"
        );
    }

    #[test]
    fn transfer_coding_chunked_is_case_insensitive() {
        assert!(
            !has_unsupported_transfer_coding(&te_headers(&["Chunked"])),
            "transfer coding names are case-insensitive"
        );
    }

    #[test]
    fn transfer_coding_compound_value_is_unsupported() {
        assert!(
            has_unsupported_transfer_coding(&te_headers(&["gzip, chunked"])),
            "gzip in a compound value must be rejected"
        );
    }

    #[test]
    fn transfer_coding_split_across_fields_is_unsupported() {
        assert!(
            has_unsupported_transfer_coding(&te_headers(&["gzip", "chunked"])),
            "gzip in a separate field line must be rejected"
        );
    }

    #[test]
    fn transfer_coding_repeated_chunked_is_supported() {
        assert!(
            !has_unsupported_transfer_coding(&te_headers(&["chunked, chunked"])),
            "repeated chunked is left to Pingora framing checks"
        );
    }

    #[test]
    fn transfer_coding_absent_is_supported() {
        assert!(
            !has_unsupported_transfer_coding(&http::HeaderMap::new()),
            "no Transfer-Encoding must be accepted"
        );
    }

    // -------------------------------------------------------------------------
    // Host header validation
    // -------------------------------------------------------------------------

    fn single_host_check(value: &'static str) -> HostCheck {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, http::HeaderValue::from_static(value));
        check_host_values(http::Version::HTTP_11, &headers.get_all(http::header::HOST))
    }

    #[test]
    fn missing_host_http11_rejected() {
        let headers = http::HeaderMap::new();
        let result = check_host_values(http::Version::HTTP_11, &headers.get_all(http::header::HOST));
        assert!(
            matches!(result, HostCheck::Reject(_)),
            "HTTP/1.1 without Host must be rejected"
        );
    }

    #[test]
    fn missing_host_http10_allowed() {
        let headers = http::HeaderMap::new();
        let result = check_host_values(http::Version::HTTP_10, &headers.get_all(http::header::HOST));
        assert!(
            matches!(result, HostCheck::Valid),
            "HTTP/1.0 without Host should be allowed"
        );
    }

    #[test]
    fn missing_host_http2_allowed() {
        let headers = http::HeaderMap::new();
        let result = check_host_values(http::Version::HTTP_2, &headers.get_all(http::header::HOST));
        assert!(
            matches!(result, HostCheck::Valid),
            "HTTP/2 without Host should be allowed"
        );
    }

    #[test]
    fn single_valid_host_accepted() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "example.com".parse().unwrap());
        let result = check_host_values(http::Version::HTTP_11, &headers.get_all(http::header::HOST));
        assert!(
            matches!(result, HostCheck::Valid),
            "single valid Host should be accepted"
        );
    }

    #[test]
    fn whitespace_only_host_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "   ".parse().unwrap());
        let result = check_host_values(http::Version::HTTP_11, &headers.get_all(http::header::HOST));
        assert!(
            matches!(result, HostCheck::Reject(_)),
            "whitespace-only Host must be rejected"
        );
    }

    #[test]
    fn empty_host_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "".parse().unwrap());
        let result = check_host_values(http::Version::HTTP_11, &headers.get_all(http::header::HOST));
        assert!(matches!(result, HostCheck::Reject(_)), "empty Host must be rejected");
    }

    #[test]
    fn conflicting_duplicate_hosts_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::HOST, "a.example.com".parse().unwrap());
        headers.append(http::header::HOST, "b.example.com".parse().unwrap());
        let result = check_host_values(http::Version::HTTP_11, &headers.get_all(http::header::HOST));
        assert!(
            matches!(result, HostCheck::Reject(_)),
            "conflicting Host headers must be rejected"
        );
    }

    #[test]
    fn three_hosts_third_conflicts_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::HOST, "same.com".parse().unwrap());
        headers.append(http::header::HOST, "same.com".parse().unwrap());
        headers.append(http::header::HOST, "different.com".parse().unwrap());
        let result = check_host_values(http::Version::HTTP_11, &headers.get_all(http::header::HOST));
        assert!(
            matches!(result, HostCheck::Reject(_)),
            "third conflicting Host must be rejected"
        );
    }

    #[test]
    fn identical_duplicate_hosts_canonicalized() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::HOST, "example.com".parse().unwrap());
        headers.append(http::header::HOST, "example.com".parse().unwrap());
        let result = check_host_values(http::Version::HTTP_11, &headers.get_all(http::header::HOST));
        assert!(
            matches!(&result, HostCheck::Canonicalize(v) if v.as_bytes() == b"example.com"),
            "identical duplicate Hosts should be canonicalized"
        );
    }

    #[test]
    fn malformed_host_grammar_rejected() {
        for value in ["a b", "h/p", "h:abc", "h:99999", "h:+80", "user@h", "[::1]x", "a[::1]"] {
            assert!(
                matches!(single_host_check(value), HostCheck::Reject(_)),
                "malformed Host {value:?} must be rejected"
            );
        }
    }

    #[test]
    fn well_formed_host_grammar_accepted() {
        for value in [
            "example.com",
            "example.com.",
            "example.com:443",
            "example.com:",
            "[::1]",
            "[::1]:8080",
            "localhost",
        ] {
            assert!(
                matches!(single_host_check(value), HostCheck::Valid),
                "well-formed Host {value:?} must be accepted"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Request path validation
    // -------------------------------------------------------------------------

    #[test]
    fn dot_dot_path_rejected() {
        assert!(
            reject_dot_dot_path("/a/../b").is_some_and(|r| r.status == 400),
            "dot-dot segment should be rejected with 400"
        );
    }

    #[test]
    fn encoded_dot_dot_path_rejected() {
        assert!(
            reject_dot_dot_path("/a/%2e%2e/b").is_some_and(|r| r.status == 400),
            "percent-encoded dot-dot segment should be rejected with 400"
        );
    }

    #[test]
    fn route_escape_path_rejected() {
        assert!(
            reject_dot_dot_path("/public/../admin").is_some(),
            "path escaping a prefix route should be rejected"
        );
    }

    #[test]
    fn plain_and_double_slash_paths_accepted() {
        assert!(
            reject_dot_dot_path("/a/b..c/d").is_none(),
            "dots inside a segment are allowed"
        );
        assert!(
            reject_dot_dot_path("//etc/passwd").is_none(),
            "double slash is left to routing"
        );
        assert!(reject_dot_dot_path("/a/./b").is_none(), "single-dot segment is allowed");
    }

    // -------------------------------------------------------------------------
    // Admission (end-to-end on HeaderMap)
    // -------------------------------------------------------------------------

    #[test]
    fn missing_host_http11_rejected_via_admit() {
        let mut headers = http::HeaderMap::new();
        assert!(matches!(
            admit(http::Version::HTTP_11, "/", &mut headers),
            Some(r) if r.status == 400
        ));
    }

    #[test]
    fn identical_duplicate_hosts_canonicalized_then_conflicting_cl_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::HOST, "example.com".parse().unwrap());
        headers.append(http::header::HOST, "example.com".parse().unwrap());
        headers.append(http::header::CONTENT_LENGTH, "5".parse().unwrap());
        headers.append(http::header::CONTENT_LENGTH, "6".parse().unwrap());

        let rejection = admit(http::Version::HTTP_11, "/", &mut headers);
        assert!(
            rejection.is_some_and(|r| r.status == 400),
            "conflicting Content-Length must reject after Host canonicalization"
        );
        assert_eq!(
            headers.get_all(http::header::HOST).iter().count(),
            1,
            "duplicate Host must be collapsed before normalization runs"
        );
    }

    #[test]
    fn conflicting_duplicate_content_type_is_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "x".parse().unwrap());
        headers.append(http::header::CONTENT_TYPE, "text/plain".parse().unwrap());
        headers.append(http::header::CONTENT_TYPE, "application/json".parse().unwrap());

        assert!(
            admit(http::Version::HTTP_11, "/", &mut headers).is_some_and(|r| r.status == 400),
            "conflicting Content-Type duplicates must reject"
        );
    }

    #[test]
    fn reserved_client_header_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "x".parse().unwrap());
        headers.insert("x-praxis-test", "1".parse().unwrap());

        assert!(
            admit(http::Version::HTTP_11, "/", &mut headers).is_some_and(|r| r.status == 400),
            "client reserved header must reject"
        );
    }

    // -------------------------------------------------------------------------
    // obs-fold (RFC 9112 Section 5.2)
    // -------------------------------------------------------------------------

    #[test]
    fn contains_obs_fold_detects_crlf_sp() {
        assert!(
            contains_obs_fold(b"value\r\n continuation"),
            "CRLF followed by SP is obs-fold"
        );
    }

    #[test]
    fn contains_obs_fold_detects_crlf_htab() {
        assert!(
            contains_obs_fold(b"value\r\n\tcontinuation"),
            "CRLF followed by HTAB is obs-fold"
        );
    }

    #[test]
    fn contains_obs_fold_ignores_bare_crlf() {
        assert!(
            !contains_obs_fold(b"value\r\nno-fold"),
            "CRLF without following whitespace is not obs-fold"
        );
    }

    #[test]
    fn contains_obs_fold_false_for_normal_value() {
        assert!(
            !contains_obs_fold(b"plain header value"),
            "normal value has no obs-fold"
        );
    }

    #[test]
    fn contains_obs_fold_false_for_empty() {
        assert!(!contains_obs_fold(b""), "empty value has no obs-fold");
    }

    #[test]
    fn contains_obs_fold_false_for_trailing_crlf() {
        assert!(
            !contains_obs_fold(b"value\r\n"),
            "trailing CRLF without whitespace is not obs-fold"
        );
    }

    #[test]
    fn unfold_replaces_crlf_sp_with_single_sp() {
        let input = b"value\r\n continuation";
        let result = unfold_obs_fold(input);
        assert_eq!(result, b"value continuation", "obs-fold should become single SP");
    }

    #[test]
    fn unfold_replaces_crlf_htab_with_single_sp() {
        let input = b"value\r\n\tcontinuation";
        let result = unfold_obs_fold(input);
        assert_eq!(result, b"value continuation", "CRLF+HTAB should become single SP");
    }

    #[test]
    fn unfold_collapses_multiple_whitespace_after_fold() {
        let input = b"value\r\n   continuation";
        let result = unfold_obs_fold(input);
        assert_eq!(
            result, b"value continuation",
            "obs-fold with extra whitespace should collapse to single SP"
        );
    }

    #[test]
    fn unfold_handles_multiple_folds() {
        let input = b"a\r\n b\r\n c";
        let result = unfold_obs_fold(input);
        assert_eq!(result, b"a b c", "multiple obs-folds should each become single SP");
    }

    #[test]
    fn unfold_preserves_normal_value() {
        let input = b"plain value";
        let result = unfold_obs_fold(input);
        assert_eq!(result, b"plain value", "value without obs-fold should be unchanged");
    }

    #[test]
    fn unfold_preserves_empty() {
        let result = unfold_obs_fold(b"");
        assert!(result.is_empty(), "empty input should produce empty output");
    }

    #[test]
    fn contains_obs_fold_single_crlf_sp() {
        assert!(
            contains_obs_fold(b"\r\n value"),
            "CRLF+SP at the very start of the value is obs-fold"
        );
    }

    #[test]
    fn contains_obs_fold_multiple_folds() {
        assert!(
            contains_obs_fold(b"a\r\n b\r\n c"),
            "value with multiple obs-fold sequences should be detected"
        );
    }

    #[test]
    fn contains_obs_fold_only_cr_no_lf() {
        assert!(
            !contains_obs_fold(b"value\r continuation"),
            "bare CR followed by space is not obs-fold"
        );
    }

    #[test]
    fn contains_obs_fold_only_lf_sp() {
        assert!(
            !contains_obs_fold(b"value\n continuation"),
            "bare LF followed by space is not obs-fold"
        );
    }

    #[test]
    fn unfold_at_start_of_value() {
        let result = unfold_obs_fold(b"\r\n continuation");
        assert_eq!(
            result, b" continuation",
            "obs-fold at the very start should become single SP"
        );
    }

    #[test]
    fn unfold_consecutive_folds() {
        let result = unfold_obs_fold(b"a\r\n \r\n b");
        assert_eq!(
            result, b"a  b",
            "two back-to-back obs-folds should each become single SP"
        );
    }

    #[test]
    fn unfold_mixed_whitespace_after_fold() {
        let result = unfold_obs_fold(b"val\r\n\t  rest");
        assert_eq!(
            result, b"val rest",
            "CRLF followed by tab then spaces should collapse to single SP"
        );
    }

    #[test]
    fn unfold_preserves_internal_crlf_without_continuation() {
        let result = unfold_obs_fold(b"before\r\nafter");
        assert_eq!(
            result, b"before\r\nafter",
            "bare CRLF without following whitespace should be kept as-is"
        );
    }

    #[test]
    fn unfold_single_byte_values() {
        assert_eq!(unfold_obs_fold(b"x"), b"x", "single byte input unchanged");
        assert_eq!(unfold_obs_fold(b"ab"), b"ab", "two byte input unchanged");
    }

    #[test]
    fn identical_duplicate_content_type_is_canonicalized() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "x".parse().unwrap());
        headers.append(http::header::CONTENT_TYPE, "text/plain".parse().unwrap());
        headers.append(http::header::CONTENT_TYPE, "text/plain".parse().unwrap());

        let rejection = admit(http::Version::HTTP_11, "/", &mut headers);
        assert!(rejection.is_none(), "identical duplicates must not reject");
        let count = headers.get_all(http::header::CONTENT_TYPE).iter().count();
        assert_eq!(count, 1, "identical duplicates must collapse to one value");
    }

    #[test]
    fn content_length_alone_passes_normalization() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "x".parse().unwrap());
        headers.insert(http::header::CONTENT_LENGTH, "5".parse().unwrap());

        let rejection = admit(http::Version::HTTP_11, "/", &mut headers);
        assert!(rejection.is_none(), "Content-Length alone must pass");
    }

    #[test]
    fn clean_requests_pass_normalization() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "x".parse().unwrap());
        headers.insert(http::header::CONTENT_TYPE, "text/plain".parse().unwrap());

        let rejection = admit(http::Version::HTTP_11, "/", &mut headers);
        assert!(rejection.is_none(), "well-formed requests must pass");
    }

    #[test]
    fn dual_content_length_and_transfer_encoding_is_rejected() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "x".parse().unwrap());
        headers.insert(http::header::CONTENT_LENGTH, "5".parse().unwrap());
        headers.insert(http::header::TRANSFER_ENCODING, "chunked".parse().unwrap());

        assert!(
            admit(http::Version::HTTP_11, "/", &mut headers).is_some_and(|r| r.status == 400),
            "CL and TE together must reject"
        );
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn conflicting_third_host_value_rejected() {
        let mut session = session_for("GET / HTTP/1.1\r\nHost: one.example\r\n\r\n").await;
        session.req_header_mut().append_header("host", "one.example").unwrap();
        session.req_header_mut().append_header("host", "two.example").unwrap();

        let rejection = admit_session(&mut session);
        assert!(
            rejection.is_some_and(|r| r.status == 400),
            "a conflicting third Host value must reject with 400"
        );
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_unsupported_transfer_coding_before_host() {
        let mut session = session_for("GET / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n").await;

        assert_eq!(
            admit_session(&mut session).map(|r| r.status),
            Some(501),
            "unsupported transfer coding must reject before missing Host is checked"
        );
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_host_canonicalized_before_conflicting_content_length() {
        let mut session = session_for("GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n").await;
        let req = session.req_header_mut();
        let _duplicate_host = req.append_header("host".to_owned(), "example.com".to_owned());
        let _conflicting_cl = req.append_header("content-length".to_owned(), "6".to_owned());

        assert_eq!(
            admit_session(&mut session).map(|r| r.status),
            Some(400),
            "conflicting Content-Length must reject after Host canonicalization"
        );
        assert_eq!(
            session.req_header().headers.get_all(http::header::HOST).iter().count(),
            1,
            "duplicate Host must be collapsed on the session path"
        );
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_reserved_headers_checked_last() {
        let mut session =
            session_for("GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\nx-praxis-test: 1\r\n\r\n")
                .await;

        assert_eq!(
            admit_session(&mut session).map(|r| r.status),
            Some(501),
            "transfer coding must win over reserved header when both are present"
        );

        let mut session = session_for("GET / HTTP/1.1\r\nHost: x\r\nx-praxis-test: 1\r\n\r\n").await;

        assert_eq!(
            admit_session(&mut session).map(|r| r.status),
            Some(400),
            "reserved header rejects only after earlier checks pass"
        );
    }

    // -------------------------------------------------------------------------
    // Connection nominations
    // -------------------------------------------------------------------------

    fn admit_headers(pairs: &[(&'static str, &'static str)]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, http::HeaderValue::from_static("x"));
        for (name, value) in pairs {
            headers.append(*name, http::HeaderValue::from_static(value));
        }
        assert!(
            admit(http::Version::HTTP_11, "/", &mut headers).is_none(),
            "{pairs:?} must be admitted"
        );
        headers
    }

    #[test]
    fn connection_nominated_fields_are_removed() {
        let headers = admit_headers(&[
            ("connection", "Authorization, keep-alive"),
            ("connection", "X-Auth-User-Id, x-absent"),
            ("authorization", "Bearer client"),
            ("x-auth-user-id", "mallory"),
            ("x-keep", "1"),
        ]);

        assert!(!headers.contains_key("authorization"), "nominated field removed");
        assert!(!headers.contains_key("x-auth-user-id"), "nominated field removed");
        assert_eq!(headers["x-keep"], "1", "other fields are kept");
        assert_eq!(
            headers.get_all("connection").iter().collect::<Vec<_>>(),
            ["keep-alive"],
            "nominations are consumed, so a field set later is not removed"
        );
    }

    #[test]
    fn connection_with_only_field_nominations_is_removed() {
        let headers = admit_headers(&[("connection", "authorization"), ("authorization", "Bearer client")]);

        assert!(!headers.contains_key("authorization"), "nominated field removed");
        assert!(!headers.contains_key("connection"), "an empty Connection is dropped");
    }

    #[test]
    fn connection_options_and_protected_fields_are_kept() {
        let headers = admit_headers(&[
            ("connection", "Upgrade, close, x-forwarded-for, content-length"),
            ("upgrade", "websocket"),
            ("x-forwarded-for", "192.0.2.1"),
            ("content-length", "0"),
        ]);

        assert_eq!(
            headers["upgrade"], "websocket",
            "upgrade is handled on the upstream hop"
        );
        assert_eq!(headers["x-forwarded-for"], "192.0.2.1", "protected field kept");
        assert_eq!(headers["content-length"], "0", "protected field kept");
        assert_eq!(headers["connection"], "Upgrade, close", "options stay as sent");
    }

    #[test]
    fn connection_without_field_nominations_is_untouched() {
        let headers = admit_headers(&[("connection", "Keep-Alive"), ("connection", "close")]);

        assert_eq!(
            headers.get_all("connection").iter().collect::<Vec<_>>(),
            ["Keep-Alive", "close"],
            "no rewrite when nothing is nominated"
        );
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_connection_nominations_are_consumed() {
        let mut session = session_for(
            "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, Authorization\r\n\
             Authorization: Bearer client\r\nX-Keep: 1\r\n\r\n",
        )
        .await;

        assert!(
            admit_session(&mut session).is_none(),
            "a nominating request is admitted"
        );
        let header = session.req_header();
        assert!(header.headers.get("authorization").is_none(), "nominated field removed");
        assert_eq!(header.headers["x-keep"], "1", "other fields are kept");
        assert_eq!(header.headers["connection"], "keep-alive", "only the option stays");
    }
}
