// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Pre-pipeline inbound HTTP admission per [RFC 9110] and [RFC 9112].
//!
//! Rejects or canonicalizes malformed requests before filter execution:
//! transfer codings, `Host`, path traversal, header normalization,
//! reserved internal header names, and the canonical request path.
//!
//! [RFC 9110]: https://datatracker.ietf.org/doc/html/rfc9110
//! [RFC 9112]: https://datatracker.ietf.org/doc/html/rfc9112

use std::borrow::Cow;

#[cfg(feature = "pingora")]
use pingora_proxy::Session;
use praxis_core::{
    config::{PathHandling, PathNormalization},
    path::canonicalize_path,
};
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

    /// The path the request target names, without its query.
    fn target_path(&self) -> TargetPath<'_>;

    /// Replace the target's path with `canonical`, keeping its scheme,
    /// authority and query; `false` when the target cannot carry it.
    fn set_target_path(&mut self, canonical: &str) -> bool;
}

/// The path a request target names, for canonicalization.
pub(in crate::http) enum TargetPath<'a> {
    /// The target names no path: `*`, a CONNECT authority, or an empty or
    /// query-only target. Left untouched.
    None,

    /// The path is not valid UTF-8, which only Pingora admits.
    #[cfg_attr(
        not(feature = "pingora"),
        expect(dead_code, reason = "hyper admits only valid UTF-8 targets")
    )]
    NotUtf8,

    /// The path, without the query.
    Path(&'a str),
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

    fn target_path(&self) -> TargetPath<'_> {
        let header = self.session.req_header();
        // An authority on the URI is the HTTP/2 shape, which has no raw target.
        if header.uri.authority().is_some() {
            return uri_target_path(&header.uri);
        }
        if header.method == http::Method::CONNECT {
            return TargetPath::None;
        }
        raw_target_path(header.raw_path()).map_or(TargetPath::None, |path| {
            std::str::from_utf8(path).map_or(TargetPath::NotUtf8, TargetPath::Path)
        })
    }

    fn set_target_path(&mut self, canonical: &str) -> bool {
        let header = self.session.req_header_mut();
        if header.uri.authority().is_some() {
            let Some(uri) = uri_with_path(&header.uri, canonical) else {
                return false;
            };
            header.set_uri(uri);
            return true;
        }
        // HTTP/1.1 keeps the target as received in its raw bytes; `set_uri`
        // would drop them, so rewrite those and let Pingora re-derive the URI.
        rebuilt_raw_target(header.raw_path(), canonical).is_some_and(|target| header.set_raw_path(&target).is_ok())
    }
}

/// Run admission on a Pingora session before the request-phase pipeline,
/// applying the listener's request-path `handling`.
#[cfg(feature = "pingora")]
pub(in crate::http) fn admit_inbound_session(session: &mut Session, handling: PathHandling) -> Option<Rejection> {
    admit_inbound(&mut SessionAdmission { session }, handling)
}

/// Admit an inbound request, or return the first rejection.
///
/// `None` means the request may enter the filter pipeline (headers and the
/// path may have been rewritten in place). The path is canonicalized last,
/// so a request refused for any other reason logs its path as received.
pub(in crate::http) fn admit_inbound(request: &mut impl AdmissionRequest, handling: PathHandling) -> Option<Rejection> {
    reject_unsupported_transfer_coding(request.headers())
        .or_else(|| validate_host_header(request))
        .or_else(|| reject_dot_dot_path(request.path()))
        .or_else(|| normalize_request_headers(request))
        .or_else(|| reject_reserved_client_headers(request.headers()))
        .or_else(|| canonicalize_request_path(request, handling))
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

/// Rewrite the request path into its canonical form, or refuse a path that
/// has none. A `none` listener and a target without a path are untouched.
fn canonicalize_request_path(request: &mut impl AdmissionRequest, handling: PathHandling) -> Option<Rejection> {
    if handling.normalization == PathNormalization::None {
        return None;
    }
    let canonical = match request.target_path() {
        TargetPath::None => return None,
        TargetPath::NotUtf8 => return Some(refuse_path("request path is not valid UTF-8")),
        TargetPath::Path(path) => match canonicalize_path(path, handling.escaped_slashes) {
            Ok(Cow::Borrowed(_)) => return None,
            Ok(Cow::Owned(canonical)) => canonical,
            Err(err) => {
                debug!(error = %err, "rejecting request path with no canonical form");
                return Some(Rejection::status(400));
            },
        },
    };
    if !request.set_target_path(&canonical) {
        return Some(refuse_path("request target cannot carry the canonical path"));
    }
    debug!("rewrote request path into its canonical form");
    None
}

/// Log why a request path is refused and build the `400`.
fn refuse_path(reason: &'static str) -> Rejection {
    debug!(reason, "rejecting request path");
    Rejection::status(400)
}

/// The path of a URI that names one (it starts with `/`).
pub(in crate::http) fn uri_target_path(uri: &http::Uri) -> TargetPath<'_> {
    let path = uri.path();
    if path.starts_with('/') {
        TargetPath::Path(path)
    } else {
        TargetPath::None
    }
}

/// `uri` with its path replaced by `canonical`, keeping scheme, authority
/// and query.
pub(in crate::http) fn uri_with_path(uri: &http::Uri, canonical: &str) -> Option<http::Uri> {
    let target = uri
        .query()
        .map_or_else(|| canonical.to_owned(), |query| format!("{canonical}?{query}"));
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(http::uri::PathAndQuery::try_from(target).ok()?);
    http::Uri::from_parts(parts).ok()
}

/// The path bytes of an origin-form or absolute-form raw request target,
/// without the query; `None` for any other form or an absolute target with
/// no path.
#[cfg(feature = "pingora")]
fn raw_target_path(raw: &[u8]) -> Option<&[u8]> {
    let path_and_query = raw_path_and_query(raw)?;
    path_and_query
        .split(|&byte| byte == b'?')
        .next()
        .filter(|path| path.starts_with(b"/"))
}

/// The raw target with its path replaced by `canonical`, keeping the
/// scheme and authority bytes exactly as Pingora split them, and the query.
#[cfg(feature = "pingora")]
fn rebuilt_raw_target(raw: &[u8], canonical: &str) -> Option<Vec<u8>> {
    let path_and_query = raw_path_and_query(raw)?;
    let query = path_and_query
        .iter()
        .position(|&byte| byte == b'?')
        .and_then(|at| path_and_query.get(at..))
        .unwrap_or_default();
    let prefix = raw.get(..raw.len().checked_sub(path_and_query.len())?)?;
    Some([prefix, canonical.as_bytes(), query].concat())
}

/// The path and query of an origin-form or absolute-form raw target, split
/// with Pingora's own classifier.
#[cfg(feature = "pingora")]
fn raw_path_and_query(raw: &[u8]) -> Option<&[u8]> {
    use pingora_http::authority::{RawTargetAuthority, raw_target_authority};
    if raw.starts_with(b"/") {
        return Some(raw);
    }
    match raw_target_authority(raw) {
        RawTargetAuthority::Absolute { path_and_query, .. } => Some(path_and_query),
        RawTargetAuthority::None | RawTargetAuthority::AmbiguousAuthority => None,
    }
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
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use praxis_core::config::EscapedSlashes;

    use super::*;

    /// Admission over a [`HeaderMap`] for unit tests.
    ///
    /// [`HeaderMap`]: http::HeaderMap
    struct HeaderMapAdmission<'a> {
        /// Downstream HTTP version.
        version: http::Version,

        /// Request path under test, rewritten in place by canonicalization.
        path: String,

        /// Request headers to validate and canonicalize.
        headers: &'a mut http::HeaderMap,

        /// How many times admission rewrote the path.
        rewrites: usize,
    }

    impl AdmissionRequest for HeaderMapAdmission<'_> {
        fn version(&self) -> http::Version {
            self.version
        }

        fn path(&self) -> &str {
            &self.path
        }

        fn headers(&self) -> &http::HeaderMap {
            self.headers
        }

        fn set_header(&mut self, name: http::header::HeaderName, value: http::HeaderValue) {
            self.headers.remove(&name);
            self.headers.insert(name, value);
        }

        fn target_path(&self) -> TargetPath<'_> {
            if self.path.starts_with('/') {
                TargetPath::Path(self.path.split('?').next().unwrap_or_default())
            } else {
                TargetPath::None
            }
        }

        fn set_target_path(&mut self, canonical: &str) -> bool {
            let query = self
                .path
                .find('?')
                .and_then(|at| self.path.get(at..))
                .unwrap_or_default()
                .to_owned();
            self.path = format!("{canonical}{query}");
            self.rewrites += 1;
            true
        }
    }

    fn admit(version: http::Version, path: &str, headers: &mut http::HeaderMap) -> Option<Rejection> {
        let mut request = HeaderMapAdmission {
            version,
            path: path.to_owned(),
            headers,
            rewrites: 0,
        };
        admit_inbound(&mut request, PathHandling::default())
    }

    /// Admit an HTTP/1.1 `path` under `handling`, returning the status of
    /// any rejection, the path the request leaves admission with, and how
    /// many times admission rewrote it.
    fn admit_with(handling: PathHandling, path: &str) -> (Option<u16>, String, usize) {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, http::HeaderValue::from_static("a.example"));
        let mut request = HeaderMapAdmission {
            version: http::Version::HTTP_11,
            path: path.to_owned(),
            headers: &mut headers,
            rewrites: 0,
        };
        let rejection = admit_inbound(&mut request, handling);
        (rejection.map(|r| r.status), request.path, request.rewrites)
    }

    /// Admit `path` under the default (canonical, reject) handling.
    fn admit_default(path: &str) -> (Option<u16>, String) {
        let (status, path, _) = admit_with(PathHandling::default(), path);
        (status, path)
    }

    /// Handling with `normalization` and `escaped_slashes` set.
    fn handling(normalization: PathNormalization, escaped_slashes: EscapedSlashes) -> PathHandling {
        PathHandling {
            normalization,
            escaped_slashes,
        }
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
        admit_inbound_session(session, PathHandling::default())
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
    fn double_slash_and_dot_segments_are_merged_not_refused() {
        assert!(
            reject_dot_dot_path("/a/b..c/d").is_none(),
            "dots inside a segment are allowed"
        );
        assert!(
            reject_dot_dot_path("//etc/passwd").is_none(),
            "the dot-dot check leaves a double slash to canonicalization"
        );
        assert_eq!(admit_default("//etc/passwd"), (None, "/etc/passwd".to_owned()));
        assert_eq!(admit_default("/a/./b"), (None, "/a/b".to_owned()));
    }

    // -------------------------------------------------------------------------
    // Canonical request path
    // -------------------------------------------------------------------------

    #[test]
    fn harmless_spellings_are_rewritten_into_the_canonical_path() {
        for (received, canonical) in [
            ("//admin", "/admin"),
            ("/./admin", "/admin"),
            ("/%61dmin", "/admin"),
            ("/%2Eadmin", "/.admin"),
            ("/a/%2E/b", "/a/b"),
            ("/x/.", "/x/"),
            ("/caf%c3%a9", "/caf%C3%A9"),
            ("/a%3ab", "/a%3Ab"),
            ("/a/%252e/b", "/a/%252e/b"),
        ] {
            assert_eq!(
                admit_default(received),
                (None, canonical.to_owned()),
                "{received} is admitted as {canonical}"
            );
        }
    }

    #[test]
    fn query_is_kept_byte_for_byte() {
        assert_eq!(admit_default("/a//b?x=%2f//"), (None, "/a/b?x=%2f//".to_owned()));
        assert_eq!(admit_default("/a//b?"), (None, "/a/b?".to_owned()));
    }

    #[test]
    fn canonical_path_is_not_rewritten() {
        let (status, path, rewrites) = admit_with(PathHandling::default(), "/a/b?q=1");
        assert_eq!((status, path.as_str(), rewrites), (None, "/a/b?q=1", 0));
    }

    #[test]
    fn targets_without_a_path_are_untouched() {
        for target in ["*", "", "?q"] {
            let (status, path, rewrites) = admit_with(PathHandling::default(), target);
            assert_eq!((status, path.as_str(), rewrites), (None, target, 0), "{target:?}");
        }
    }

    #[test]
    fn escaped_slash_is_refused_by_default() {
        for path in ["/step2/admin%2f", "/a%2Fb", "/a%5cb", "/a%5Cb"] {
            assert_eq!(admit_default(path).0, Some(400), "{path} is refused");
        }
    }

    #[test]
    fn keep_forwards_escaped_slash_with_uppercase_hex() {
        let keep = handling(PathNormalization::Canonical, EscapedSlashes::Keep);
        let (status, path, _) = admit_with(keep, "/api/v4/projects/group%2fproject//x");
        assert_eq!((status, path.as_str()), (None, "/api/v4/projects/group%2Fproject/x"));
        assert_eq!(
            admit_with(keep, "/public/..%2Fadmin").0,
            Some(400),
            "a dot piece is refused"
        );
    }

    #[test]
    fn paths_with_no_canonical_form_are_refused() {
        for path in ["/a\\b", "/a%zz", "/a%4", "/a%"] {
            assert_eq!(admit_default(path).0, Some(400), "{path} is refused");
        }
    }

    #[test]
    fn dot_dot_refusal_wins_over_escaped_slash() {
        assert!(
            reject_dot_dot_path("/a/%2e%2e/b%2f").is_some(),
            "the dot-dot check, which runs first, refuses it"
        );
        assert_eq!(admit_default("/a/%2e%2e/b%2f").0, Some(400));
    }

    #[test]
    fn none_forwards_every_spelling_but_dot_dot() {
        let none = handling(PathNormalization::None, EscapedSlashes::Reject);
        for path in ["//admin", "/%61dmin", "/step2/admin%2f", "/a\\b"] {
            let (status, admitted, rewrites) = admit_with(none, path);
            assert_eq!(
                (status, admitted.as_str(), rewrites),
                (None, path, 0),
                "{path} is untouched"
            );
        }
        assert_eq!(admit_with(none, "/a/../b").0, Some(400), "dot-dot is still refused");
    }

    #[test]
    fn earlier_refusal_leaves_the_path_as_received() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, http::HeaderValue::from_static("a.example"));
        headers.insert("x-praxis-internal", http::HeaderValue::from_static("1"));
        let mut request = HeaderMapAdmission {
            version: http::Version::HTTP_11,
            path: "//admin".to_owned(),
            headers: &mut headers,
            rewrites: 0,
        };
        assert!(admit_inbound(&mut request, PathHandling::default()).is_some());
        assert_eq!(
            request.path, "//admin",
            "the refused request keeps its path for the log"
        );
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_origin_form_raw_target_and_uri_agree() {
        let mut session = session_for("GET //a/./b?x=%2f// HTTP/1.1\r\nHost: h\r\n\r\n").await;
        assert!(admit_session(&mut session).is_none());
        let header = session.req_header();
        assert_eq!(header.raw_path(), b"/a/b?x=%2f//");
        assert_eq!(header.uri.path(), "/a/b");
        assert_eq!(header.uri.query(), Some("x=%2f//"));
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_absolute_form_keeps_scheme_and_authority_bytes() {
        let mut session = session_for("GET http://H.Example:80//a/b?q HTTP/1.1\r\nHost: H.Example:80\r\n\r\n").await;
        assert!(admit_session(&mut session).is_none());
        let header = session.req_header();
        assert_eq!(header.raw_path(), b"http://H.Example:80/a/b?q");
        assert_eq!(header.uri.path(), "/a/b");
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_non_utf8_path_is_refused_only_when_canonical() {
        // The HTTP/1.1 parser refuses such a target itself; a raw target set
        // afterwards is how one reaches admission.
        async fn non_utf8_session() -> Session {
            let mut session = session_for("GET / HTTP/1.1\r\nHost: h\r\n\r\n").await;
            session.req_header_mut().set_raw_path(b"/caf\xe9").unwrap();
            assert!(!session.req_header().raw_path_is_utf8());
            session
        }
        let mut session = non_utf8_session().await;
        assert_eq!(admit_session(&mut session).map(|r| r.status), Some(400));
        let mut session = non_utf8_session().await;
        let none = handling(PathNormalization::None, EscapedSlashes::Reject);
        assert!(admit_inbound_session(&mut session, none).is_none());
        assert_eq!(session.req_header().raw_path(), b"/caf\xe9");
    }

    #[cfg(feature = "pingora")]
    #[tokio::test]
    async fn session_connect_and_asterisk_targets_are_untouched() {
        for raw in [
            "CONNECT h.example:443 HTTP/1.1\r\nHost: h.example:443\r\n\r\n",
            "OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n",
        ] {
            let mut session = session_for(raw).await;
            let before = session.req_header().raw_path().to_vec();
            assert!(admit_session(&mut session).is_none(), "{raw:?} is admitted");
            assert_eq!(
                session.req_header().raw_path(),
                before.as_slice(),
                "{raw:?} is untouched"
            );
        }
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
}
