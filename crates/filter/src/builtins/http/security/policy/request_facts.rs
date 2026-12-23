// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Captured downstream request facts for Policy hook input.

use std::{collections::HashMap, net::IpAddr, sync::Arc};

use http::HeaderMap;
use ppe::praxis_policy_core::extensions::{
    ClientAddress, HttpExtension, RequestExtension, http::SecretHeaderProvenance,
};
use praxis_core::connectivity::CidrRange;

use crate::{Request, client_address::resolve_client_address, filter::HttpFilterContext};

// -----------------------------------------------------------------------------
// RequestFacts
// -----------------------------------------------------------------------------

/// Request facts as this filter first receives the downstream request.
///
/// Later hooks retain these facts even after credentials are stripped or
/// the request is rewritten. Headers and queries may contain credentials.
// Deliberately omit Debug: captured headers and queries may contain credentials.
#[derive(Clone)]
pub(super) struct RequestFacts {
    /// Request IDs and timestamp from the first policy callback.
    request: Option<Arc<RequestExtension>>,
    /// Request method.
    method: String,
    /// Request path, without the query.
    path: String,
    /// Raw query without the leading `?`; `Some("")` for a bare `?`.
    query: Option<String>,
    /// Validated host, lowercased, without a port.
    host: Option<String>,
    /// `https` when the downstream connection is TLS, else `http`.
    scheme: &'static str,
    /// Effective client address: the TCP peer, or a hop a trusted proxy
    /// reported.
    client_address: Option<IpAddr>,
    /// Lowercased request headers, duplicate field lines comma-joined.
    headers: HashMap<String, String>,
}

impl RequestFacts {
    /// Capture the facts of `ctx`'s request.
    ///
    /// The scheme comes from the connection, never `X-Forwarded-Proto`; the
    /// client address is resolved against `trusted_proxies`.
    pub(super) fn capture(ctx: &HttpFilterContext<'_>, trusted_proxies: &[CidrRange]) -> Self {
        Self::of(ctx, ctx.request, trusted_proxies)
    }

    /// Capture request facts including trusted mutations from earlier head filters.
    pub(super) fn capture_head(ctx: &HttpFilterContext<'_>, trusted_proxies: &[CidrRange]) -> Self {
        let request = Request {
            method: ctx.request.method.clone(),
            uri: ctx.request.uri.clone(),
            headers: head_headers(ctx),
        };
        Self::of(ctx, &request, trusted_proxies)
    }

    /// The facts of `request` on `ctx`'s connection.
    fn of(ctx: &HttpFilterContext<'_>, request: &Request, trusted_proxies: &[CidrRange]) -> Self {
        Self {
            request: super::request_state::state(ctx)
                .and_then(|state| state.head_request.get())
                .cloned()
                .unwrap_or_else(|| super::request_context::get_request_context(ctx)),
            method: request.method.as_str().to_owned(),
            path: request.uri.path().to_owned(),
            query: request.uri.query().map(str::to_owned),
            host: authority(request),
            scheme: if ctx.downstream_tls { "https" } else { "http" },
            client_address: resolve_client_address(&request.headers, ctx.client_addr, trusted_proxies)
                .map(|address| address.ip),
            headers: snapshot_headers(&request.headers),
        }
    }

    /// The captured headers.
    pub(super) fn headers(&self) -> HashMap<String, String> {
        self.headers.clone()
    }

    /// The captured headers, with the reserved-prefix headers of `current`
    /// laid over them.
    ///
    /// Clients cannot send reserved headers, so any in `current` was set by a
    /// trusted Praxis filter after the capture; every other header keeps its
    /// captured value.
    pub(super) fn headers_with_reserved(&self, current: &HeaderMap) -> HashMap<String, String> {
        let mut headers = self.headers.clone();
        headers.extend(
            snapshot_headers(current)
                .into_iter()
                .filter(|(name, _)| praxis_core::reserved_headers::is_reserved(name)),
        );
        headers
    }
}

// -----------------------------------------------------------------------------
// RequestView
// -----------------------------------------------------------------------------

/// What one hook invocation sees of the request: the captured facts, the
/// captured headers with trusted `context_headers` overlays, and the engine's
/// provenance for secret assertion headers.
pub(super) struct RequestView {
    /// The request as first seen.
    facts: Arc<RequestFacts>,
    /// Captured headers plus trusted overlays.
    headers: HashMap<String, String>,
    /// Redaction markers for secret headers a request assertion applied.
    secret_headers: SecretHeaderProvenance,
    /// The resolved `session_id_header` value, when one was configured.
    asserted_session: Option<String>,
}

impl RequestView {
    /// A view over `facts` with `headers` and `secret_headers`.
    pub(super) fn new(
        facts: Arc<RequestFacts>,
        headers: HashMap<String, String>,
        secret_headers: SecretHeaderProvenance,
    ) -> Self {
        Self {
            facts,
            headers,
            secret_headers,
            asserted_session: None,
        }
    }

    /// This view with the resolved `session_id_header` value.
    pub(super) fn with_asserted_session(mut self, asserted_session: Option<String>) -> Self {
        self.asserted_session = asserted_session;
        self
    }

    /// The resolved `session_id_header` value, for `agent.asserted_session_id`.
    pub(super) fn asserted_session(&self) -> Option<&str> {
        self.asserted_session.as_deref()
    }

    /// The client address in the normalized form `http.client_address`
    /// carries: an IPv6 address becomes its /64.
    pub(super) fn client_address(&self) -> Option<String> {
        let address = self.facts.client_address?;
        ClientAddress::parse(&address.to_string()).as_str().map(str::to_owned)
    }

    /// The headers identity resolution and `context_headers` read.
    pub(super) fn headers(&self) -> &HashMap<String, String> {
        &self.headers
    }

    /// Return the saved request metadata with this policy filter's environment label.
    pub(super) fn get_request_context_with_environment(
        &self,
        environment: Option<&str>,
    ) -> Option<Arc<RequestExtension>> {
        super::request_context::with_environment(self.facts.request.as_ref(), environment)
    }

    /// Policy HTTP input with the captured request line, query, bare host,
    /// scheme, effective client address, headers and secret provenance.
    pub(super) fn http_extension(&self) -> HttpExtension {
        let facts = &self.facts;
        let mut http = HttpExtension {
            method: Some(facts.method.clone()),
            path: Some(facts.path.clone()),
            query: facts.query.clone(),
            host: facts.host.clone(),
            scheme: Some(facts.scheme.to_owned()),
            request_headers: self.headers.clone(),
            secret_headers: self.secret_headers.clone(),
            ..Default::default()
        };
        if let Some(address) = facts.client_address {
            http.set_client_address(&address.to_string());
        }
        http
    }
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

/// Request headers including this pass's queued trusted mutations.
fn head_headers(ctx: &HttpFilterContext<'_>) -> HeaderMap {
    let mut headers = ctx.request.headers.clone();
    for mutation in ctx.pass_header_mutations() {
        mutation.apply_to(&mut headers);
    }
    headers
}

/// The bare request host, ASCII-lowercased and without a port: the URI's
/// (HTTP/2 `:authority`, or an absolute-form target admission matched against
/// `Host`), else the `Host` header admission validated. Never a forwarding
/// header.
fn authority(request: &Request) -> Option<String> {
    request
        .uri
        .authority()
        .cloned()
        .or_else(|| {
            request
                .headers
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<http::uri::Authority>().ok())
        })
        .map(|authority| authority.host().to_ascii_lowercase())
}

/// Lowercased header map with duplicate field lines comma-joined (RFC 9110
/// section 5.3), so a spoofed extra line cannot outrank the proxy's value.
///
/// Every field line counts, as the upstream receives it. A value is read as
/// UTF-8, and a byte sequence that is not UTF-8 becomes U+FFFD, so a header
/// policy cannot read exactly is still present to it.
pub(super) fn snapshot_headers(headers: &HeaderMap) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (name, value) in headers {
        let text = String::from_utf8_lossy(value.as_bytes());
        map.entry(name.as_str().to_ascii_lowercase())
            .and_modify(|acc| {
                acc.push_str(", ");
                acc.push_str(&text);
            })
            .or_insert_with(|| text.into_owned());
    }
    map
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use std::sync::Arc;

    use http::Method;

    use super::{RequestFacts, RequestView, SecretHeaderProvenance};
    use crate::test_utils::{make_filter_context, make_request};

    #[test]
    fn an_absent_query_and_a_bare_question_mark_stay_distinct() {
        assert_eq!(extension_for("/a", false, &[]).query, None, "no `?` means no query");
        assert_eq!(
            extension_for("/a?", false, &[]).query.as_deref(),
            Some(""),
            "a bare `?` is an empty query"
        );
        let http = extension_for("/a?x=1&x=2", false, &[]);
        assert_eq!(http.query.as_deref(), Some("x=1&x=2"), "the query is raw");
        assert_eq!(http.path.as_deref(), Some("/a"), "the path carries no query");
    }

    #[test]
    fn the_scheme_comes_from_the_connection_not_forwarding_headers() {
        assert_eq!(extension_for("/", true, &[]).scheme.as_deref(), Some("https"));
        let spoofed = extension_for("/", false, &[("x-forwarded-proto", "https")]);
        assert_eq!(
            spoofed.scheme.as_deref(),
            Some("http"),
            "X-Forwarded-Proto must not upgrade a plaintext request"
        );
    }

    #[test]
    fn the_host_is_bare_and_lowercased_and_the_peer_is_the_client_address() {
        let http = extension_for("http://API.example.test:8443/a", false, &[]);
        assert_eq!(http.host.as_deref(), Some("api.example.test"), "no port in http.host");
        assert_eq!(http.client_address(), Some("203.0.113.7"));
        let from_host = extension_for("/a", false, &[("host", "Example.COM:8443")]);
        assert_eq!(
            from_host.host.as_deref(),
            Some("example.com"),
            "a Host header loses its port and case"
        );
    }

    #[test]
    fn later_requests_change_only_reserved_headers() {
        let req = make_request(Method::GET, "/a?k=v");
        let mut original = req.clone();
        original
            .headers
            .insert("authorization", "Bearer original".parse().expect("header value"));
        let facts = RequestFacts::capture(&make_filter_context(&original), &[]);

        let mut later = req;
        later
            .headers
            .insert("x-praxis-tenant", "acme".parse().expect("header value"));
        let headers = facts.headers_with_reserved(&later.headers);
        assert_eq!(
            headers.get("authorization").map(String::as_str),
            Some("Bearer original"),
            "a stripped credential is still the one the client sent"
        );
        assert_eq!(
            headers.get("x-praxis-tenant").map(String::as_str),
            Some("acme"),
            "a header a trusted filter set later is visible"
        );
    }

    #[test]
    fn header_values_that_are_not_visible_ascii_stay_visible() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-impersonate",
            http::HeaderValue::from_bytes(b"\xffadmin").expect("obs-text value"),
        );
        headers.append("x-tenant", http::HeaderValue::from_static("a"));
        headers.append(
            "x-tenant",
            http::HeaderValue::from_bytes(b"\x80b").expect("obs-text value"),
        );
        headers.insert(
            "x-name",
            http::HeaderValue::from_bytes("José".as_bytes()).expect("UTF-8 value"),
        );
        let snapshot = super::snapshot_headers(&headers);
        assert_eq!(
            snapshot.get("x-impersonate").map(String::as_str),
            Some("\u{fffd}admin"),
            "an undecodable value is present, its bad bytes replaced"
        );
        assert_eq!(
            snapshot.get("x-tenant").map(String::as_str),
            Some("a, \u{fffd}b"),
            "every field line counts, readable or not"
        );
        assert_eq!(
            snapshot.get("x-name").map(String::as_str),
            Some("José"),
            "a UTF-8 value reads as the text the upstream receives"
        );
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    /// The extension a hook would receive for `uri`, with the connection's
    /// TLS state set to `tls`.
    fn extension_for(
        uri: &str,
        tls: bool,
        headers: &[(&'static str, &str)],
    ) -> ppe::praxis_policy_core::extensions::HttpExtension {
        let mut req = make_request(Method::GET, uri);
        for (name, value) in headers {
            req.headers.insert(*name, value.parse().expect("header value"));
        }
        let mut ctx = make_filter_context(&req);
        ctx.downstream_tls = tls;
        ctx.client_addr = Some("203.0.113.7".parse().expect("address"));
        let facts = Arc::new(RequestFacts::capture(&ctx, &[]));
        let headers = facts.headers_with_reserved(&ctx.request.headers);
        RequestView::new(facts, headers, SecretHeaderProvenance::default()).http_extension()
    }
}
