// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Conversions between Pingora types and Praxis transport-agnostic types.
//!
//! This module bridges Pingora's request/response lifecycle to Praxis's
//! transport-agnostic filter pipeline. The conversion functions run on every
//! request and are marked inline to minimize overhead at this boundary.
//!
//! The rejection path handles both plain HTTP responses and gRPC trailers-only
//! error mapping, dispatching based on whether the pipeline armed gRPC mode for
//! a given request.

#[cfg(feature = "pingora")]
use pingora_core::{
    modules::http::compression::ResponseCompression, protocols::http::compression::ResponseCompressionCtx,
};
#[cfg(feature = "pingora")]
use pingora_proxy::Session;
#[cfg(feature = "pingora")]
use praxis_core::next_hop_headers::is_forbidden_client_response_header;
use praxis_filter::Rejection;
#[cfg(feature = "pingora")]
use praxis_filter::{Request, RequestExtensions, Response};
#[cfg(feature = "pingora")]
use tracing::debug;

// -----------------------------------------------------------------------------
// Pingora - Request / Response Conversion
// -----------------------------------------------------------------------------

/// Build a transport-agnostic [`Request`] from a Pingora session.
///
/// ```ignore
/// // Requires a `pingora_proxy::Session` which cannot be constructed
/// // outside of a Pingora request lifecycle.
/// use praxis_protocol::http::pingora::convert::request_header_from_session;
///
/// let req = request_header_from_session(&mut session);
/// assert!(!req.method.is_safe());
/// ```
///
/// [`Request`]: praxis_filter::Request
// Hot path: called per-request, cross-crate boundary.
#[cfg(feature = "pingora")]
#[inline]
pub(crate) fn request_header_from_session(session: &mut Session) -> Request {
    let req = session.req_header_mut();
    let method = req.method.clone();
    let uri = req.uri.clone();
    let headers = req.headers.clone();

    Request { method, uri, headers }
}

/// Build a transport-agnostic [`Response`] by copying a Pingora response's
/// status and headers.
///
/// Clones the [`HeaderMap`]: the pinned Pingora fork has no `DerefMut` on
/// `ResponseHeader`, so the map can no longer be moved out in place, and the
/// original must stay intact regardless so its status stays readable for the
/// retry and commit checks that run before write-back.
///
/// ```ignore
/// // Requires `pingora_http::ResponseHeader` from Pingora internals.
/// use praxis_protocol::http::pingora::convert::response_header_from_pingora;
///
/// let upstream = pingora_http::ResponseHeader::build(200, None).unwrap();
/// let resp = response_header_from_pingora(&upstream);
/// assert_eq!(resp.status.as_u16(), 200);
/// ```
///
/// [`Response`]: praxis_filter::Response
/// [`HeaderMap`]: http::HeaderMap
// Hot path: called per-request, cross-crate boundary.
#[cfg(feature = "pingora")]
#[inline]
pub(crate) fn response_header_from_pingora(upstream: &pingora_http::ResponseHeader) -> Response {
    Response {
        status: upstream.status,
        headers: upstream.headers.clone(),
    }
}

// -----------------------------------------------------------------------------
// Pingora - Rejection
// -----------------------------------------------------------------------------

/// Send a rejection, rendering it in gRPC's shape when the pipeline
/// armed one for this request.
///
/// Follows a three-path dispatch:
/// 1. If the rejection carries a `grpc-status` header (gRPC filter built it), send it as a gRPC rejection with framing
///    but no status remapping.
/// 2. If a `GrpcErrorMapping` is armed and the status is an error (>= 400), map the HTTP status to a gRPC code and send
///    trailers-only.
/// 3. Otherwise, send as a plain HTTP response.
///
/// Only error statuses become gRPC statuses: a successful short-circuit
/// (a CORS preflight `204`, a `static_response` `200`) is a real HTTP
/// response the client asked for, not a proxy error.
///
/// A forward-proxy `CONNECT` always takes path 3, and never with a 2xx (see
/// `connect::connect_refusal`): it is never a gRPC call, and to CONNECT any
/// 2xx, gRPC's included, says the tunnel is open. Deciding here, as the
/// answer is sent, covers every phase that can refuse a CONNECT.
#[cfg(feature = "pingora")]
pub(crate) async fn send_rejection_for(
    session: &mut Session,
    rejection: Rejection,
    ctx: &mut crate::http::pingora::context::PingoraRequestCtx,
) {
    ctx.rejection_cleanup_pending = true;
    if ctx
        .lifecycle
        .as_ref()
        .is_some_and(|lifecycle| lifecycle.phase() == praxis_core::server::LifecyclePhase::Draining)
    {
        session.set_keepalive(None);
    }
    #[cfg(feature = "forward-proxy")]
    if session.req_header().method == http::Method::CONNECT {
        let rejection = super::handler::connect::connect_refusal(ctx, rejection);
        return Box::pin(send_rejection_with_pace(session, rejection, Some(&mut ctx.extensions))).await;
    }
    // Path 1: gRPC filter already set grpc-status, just frame it.
    if rejection
        .headers
        .iter()
        .any(|(name, _value)| name.eq_ignore_ascii_case("grpc-status"))
    {
        crate::http::pingora::grpc_trailers::send_grpc_rejection(session, &rejection).await;
        return;
    }

    // Path 2: GrpcErrorMapping armed and status is an error, map to gRPC.
    let mapping = ctx.extensions.get::<praxis_filter::GrpcErrorMapping>();
    if let Some(mapping) = mapping.filter(|_mapping| rejection.status >= 400) {
        let message = grpc_error_message(&rejection);
        crate::http::pingora::grpc_trailers::send_trailers_only(session, mapping, rejection.status, message).await;
        return;
    }
    // Path 3: plain HTTP rejection.
    Box::pin(send_rejection_with_pace(session, rejection, Some(&mut ctx.extensions))).await;
}

/// The text to carry as `grpc-message` for a rejection.
///
/// Prefers the rejection's own body when present: filters set it to name the
/// rule that fired (for example "rate limit exceeded"), giving clients a more
/// specific diagnostic than the HTTP status's canonical reason phrase.
/// A finalized error envelope is a complete HTTP error document, not a short
/// diagnostic, so its body is skipped.
/// Falls back through: body text → status reason phrase → "proxy error".
pub(in crate::http) fn grpc_error_message(rejection: &Rejection) -> &str {
    rejection
        .body
        .as_deref()
        .filter(|_| !rejection.finalized_error_envelope)
        .and_then(|body| str::from_utf8(body).ok())
        .filter(|text| !text.is_empty())
        .or_else(|| {
            http::StatusCode::from_u16(rejection.status)
                .ok()
                .and_then(|status| status.canonical_reason())
        })
        .unwrap_or("proxy error")
}

/// Send a rejection response to the client, including any headers and body from the [`Rejection`].
///
/// Disables downstream keep-alive by default so the connection closes after
/// a short-circuit response. Complete responses may explicitly preserve it.
///
/// ```ignore
/// // Requires an active `pingora_proxy::Session` from a live request.
/// use praxis_protocol::http::pingora::convert::send_rejection;
///
/// let rejection = praxis_filter::Rejection::status(403);
/// send_rejection(&mut session, rejection).await;
/// ```
///
/// [`Rejection`]: praxis_filter::Rejection
#[cfg(all(test, feature = "pingora"))]
pub(crate) async fn send_rejection(session: &mut Session, rejection: Rejection) {
    send_rejection_with_pace(session, rejection, None).await;
}

/// Write a rejection with any download budgets already attached by filters.
#[cfg(feature = "pingora")]
async fn send_rejection_with_pace(
    session: &mut Session,
    rejection: Rejection,
    mut extensions: Option<&mut RequestExtensions>,
) {
    debug!(status = rejection.status, "sending rejection response");
    if !rejection.preserve_keepalive {
        session.set_keepalive(None);
    }
    let (header, has_body) = prepare_paced_rejection(session, &rejection, extensions.as_deref_mut());
    // The raw error writer closes the connection, so keep reusable responses
    // on the normal path even when the envelope is finalized.
    if !rejection.preserve_keepalive
        && rejection.finalized_error_envelope
        && let Some(body) = &rejection.body
    {
        if !extensions
            .as_deref()
            .is_some_and(praxis_filter::download_grants_pending)
        {
            return send_error_response(session, header, body.clone()).await;
        }
        // The raw writer cannot wait for grants between chunks.
        if let Some(module) = session.downstream_modules_ctx.get_mut::<ResponseCompression>() {
            **module = ResponseCompressionCtx::new(0, false, false);
        }
    }
    Box::pin(write_paced_rejection(
        session,
        header,
        rejection.body,
        has_body,
        extensions,
    ))
    .await;
}

/// Deliver a rejection and settle its reserved bandwidth.
#[cfg(feature = "pingora")]
async fn write_paced_rejection(
    session: &mut Session,
    header: pingora_http::ResponseHeader,
    body: Option<bytes::Bytes>,
    has_body: bool,
    mut extensions: Option<&mut RequestExtensions>,
) {
    if let Err(error) = session.write_response_header(Box::new(header), !has_body).await {
        debug!(%error, "failed to write rejection response header");
        if let Some(extensions) = extensions {
            praxis_filter::cancel_download_pace(extensions);
        }
        return;
    }
    let wrote = write_rejection_body(session, body, has_body, extensions.as_deref_mut()).await;
    if let Some(extensions) = extensions {
        praxis_filter::settle_download_write(extensions, wrote);
    }
}

/// Frame a rejection and reserve its body against the request's download budgets.
#[cfg(feature = "pingora")]
fn prepare_paced_rejection(
    session: &Session,
    rejection: &Rejection,
    extensions: Option<&mut RequestExtensions>,
) -> (pingora_http::ResponseHeader, bool) {
    let mut header = build_rejection_header(rejection);
    let has_body = rejection.body.is_some() && session.req_header().method != http::Method::HEAD;
    if let Some(body) = &rejection.body {
        let _insert = header.insert_header("content-length", body.len().to_string());
        if has_body && let Some(extensions) = extensions {
            praxis_filter::reserve_generated_download(extensions, u64::try_from(body.len()).unwrap_or(u64::MAX));
            super::handler::bandwidth::frame_paced_head(
                &mut header,
                extensions,
                super::handler::bandwidth::downstream_version(session),
            );
        }
    }
    (header, has_body)
}

/// Write the rejection body, reporting whether the downstream accepted it.
#[cfg(feature = "pingora")]
async fn write_rejection_body(
    session: &mut Session,
    body: Option<bytes::Bytes>,
    has_body: bool,
    extensions: Option<&mut RequestExtensions>,
) -> bool {
    if has_body
        && let Some(body) = body
        && let Err(error) = super::handler::bandwidth::write_download(session, extensions, Some(body), true).await
    {
        debug!(%error, "failed to write rejection response body");
        return false;
    }
    true
}

/// Write the error response directly to the downstream session.
///
/// The raw downstream writer intentionally bypasses response modules. Synthetic
/// proxy errors must not be transformed by filters such as compression after
/// their content length and provider envelope have been finalized.
#[cfg(feature = "pingora")]
pub(super) async fn send_error_response(
    session: &mut Session,
    header: pingora_http::ResponseHeader,
    body: bytes::Bytes,
) {
    let response_body = if session.req_header().method == http::Method::HEAD {
        bytes::Bytes::new()
    } else {
        body
    };
    // Keep Pingora's write future out of the calling request filters' stack frames.
    if let Err(e) = Box::pin(session.as_downstream_mut().write_error_response(header, response_body)).await {
        debug!(error = %e, "failed to write error response");
    }
}

/// Build a Pingora [`ResponseHeader`] from a [`Rejection`], falling back
/// to 500 if the status code is not a final status.
///
/// The 500 fallback handles rejections with out-of-range status codes
/// (for example, manually constructed `Rejection` with an invalid value)
/// and informational `1xx` codes, which per [RFC 9110 Section 15.2] cannot
/// complete a response. This ensures the proxy always sends a valid final
/// HTTP response even if a filter produced a malformed rejection.
///
/// [RFC 9110 Section 15.2]: https://datatracker.ietf.org/doc/html/rfc9110#section-15.2
/// [`ResponseHeader`]: pingora_http::ResponseHeader
/// [`Rejection`]: praxis_filter::Rejection
#[cfg(feature = "pingora")]
fn build_rejection_header(rejection: &Rejection) -> pingora_http::ResponseHeader {
    let header_count = Some(
        rejection
            .headers
            .len()
            .saturating_add(rejection.header_map.as_ref().map_or(0, |headers| headers.len())),
    );
    let status = if (200..=599).contains(&rejection.status) {
        rejection.status
    } else {
        tracing::error!(status = rejection.status, "non-final rejection status; using 500");
        500
    };
    let mut header = match pingora_http::ResponseHeader::build(status, header_count) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!(status = rejection.status, error = %e, "invalid rejection status; using 500");
            #[expect(clippy::expect_used, reason = "500 is a valid status code")]
            pingora_http::ResponseHeader::build(500, header_count).expect("500 is a valid status code")
        },
    };
    append_rejection_headers(&mut header, rejection);
    header
}

/// Append a rejection's filter-supplied headers, dropping reserved and
/// hop-by-hop ones.
///
/// Reserved internal (x-praxis-* / x-ext-*) headers never reach the client:
/// the upstream-response and terminal-response paths both strip them, and a
/// rejection built from filter-supplied headers must hold the same invariant.
/// Response hop-by-hop headers ([RFC 9110 Section 7.6.1]) are dropped too:
/// framing and connection management belong to the proxy, so a filter-set
/// `transfer-encoding` or `connection` cannot contradict the
/// `content-length` and keep-alive state Praxis applies itself.
///
/// [RFC 9110 Section 7.6.1]: https://datatracker.ietf.org/doc/html/rfc9110#section-7.6.1
#[cfg(feature = "pingora")]
fn append_rejection_headers(header: &mut pingora_http::ResponseHeader, rejection: &Rejection) {
    for (name, value) in &rejection.headers {
        if is_forbidden_client_response_header(name) {
            debug!(header = %name, "dropping reserved or hop-by-hop header from rejection response");
            continue;
        }
        let _append = header.append_header(name.clone(), value.clone());
    }
    if let Some(headers) = &rejection.header_map {
        for (name, value) in headers.iter() {
            if is_forbidden_client_response_header(name.as_str()) {
                debug!(header = %name, "dropping reserved or hop-by-hop header from rejection response");
                continue;
            }
            let _append = header.append_header(name.clone(), value.clone());
        }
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
    clippy::too_many_lines,
    reason = "tests"
)]
mod tests {
    use http::StatusCode;

    use super::*;

    #[tokio::test]
    async fn rejection_delivery_preserves_head_metadata_without_payload() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        for method in ["HEAD", "GET"] {
            let (mut client, server) = tokio::io::duplex(1024);
            let request = format!("{method} / HTTP/1.1\r\nHost: localhost\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut session = Session::new_h1(Box::new(server));
            assert!(session.read_request().await.unwrap(), "the request must parse");
            send_rejection(&mut session, Rejection::status(413).with_body("too big")).await;
            drop(session);
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            drop(client);
            assert!(
                response.starts_with("HTTP/1.1 413"),
                "the rejection status must be retained"
            );
            assert!(
                response.to_ascii_lowercase().contains("content-length: 7\r\n"),
                "HEAD must retain the GET representation length"
            );
            let (_, body) = response.split_once("\r\n\r\n").unwrap();
            assert_eq!(
                body,
                if method == "HEAD" { "" } else { "too big" },
                "only HEAD must suppress rejection payload bytes"
            );
        }
    }

    #[tokio::test]
    async fn finalized_error_flag_selects_writer_independently_of_cache_control() {
        use pingora_core::modules::http::{HttpModules, compression::ResponseCompressionBuilder};
        use tokio::io::AsyncWriteExt as _;

        let mut modules = HttpModules::new();
        modules.add_module(ResponseCompressionBuilder::enable(6));
        for (cache_control, finalized, encoding, method) in [
            (Some("no-transform"), false, Some("gzip"), "GET"),
            (None, true, None, "GET"),
            (None, true, None, "HEAD"),
        ] {
            let mut rejection = Rejection::status(403)
                .with_body("This rejection has a compressible response body.")
                .with_header("content-type", "text/plain");
            rejection.finalized_error_envelope = finalized;
            if let Some(cache_control) = cache_control {
                rejection = rejection.with_header("cache-control", cache_control);
            }

            let (mut client, server) = tokio::io::duplex(1024);
            client
                .write_all(
                    format!("{method} / HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut session = Session::new_h1_with_modules(Box::new(server), &modules);
            assert!(session.read_request().await.unwrap(), "the request must parse");
            let mut request_header = session.req_header().clone();
            session
                .downstream_modules_ctx
                .request_header_filter(&mut request_header)
                .await
                .unwrap();
            send_rejection(&mut session, rejection).await;

            let headers = &session.response_written().unwrap().headers;
            let actual = headers
                .get(http::header::CONTENT_ENCODING)
                .map(|value| value.to_str().unwrap());
            assert_eq!(
                actual, encoding,
                "only an explicitly finalized rejection bypasses compression"
            );
        }
    }

    #[test]
    fn response_header_preserves_status() {
        let upstream = pingora_http::ResponseHeader::build(200, None).unwrap();
        let resp = response_header_from_pingora(&upstream);
        assert_eq!(resp.status, StatusCode::OK, "status should be 200 OK");
    }

    #[test]
    fn response_header_preserves_headers() {
        let mut upstream = pingora_http::ResponseHeader::build(200, Some(2)).unwrap();
        let _insert1 = upstream.insert_header("x-custom", "value");
        let _insert2 = upstream.insert_header("content-type", "text/plain");

        let resp = response_header_from_pingora(&upstream);
        assert_eq!(
            resp.headers.get("x-custom").unwrap(),
            "value",
            "x-custom header should be preserved"
        );
        assert_eq!(
            resp.headers.get("content-type").unwrap(),
            "text/plain",
            "content-type header should be preserved"
        );
    }

    #[test]
    fn response_header_copies_headers_from_upstream() {
        let mut upstream = pingora_http::ResponseHeader::build(200, Some(1)).unwrap();
        let _insert = upstream.insert_header("x-test", "taken");

        let resp = response_header_from_pingora(&upstream);
        assert_eq!(
            resp.headers.get("x-test").unwrap(),
            "taken",
            "header should be in response"
        );
        assert!(
            !upstream.headers.is_empty(),
            "upstream headers stay intact after the copy"
        );
    }

    #[test]
    fn response_header_empty_headers() {
        let upstream = pingora_http::ResponseHeader::build(404, None).unwrap();
        let resp = response_header_from_pingora(&upstream);
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "status should be 404 Not Found");
        assert!(
            resp.headers.is_empty(),
            "headers should be empty when upstream has none"
        );
    }

    #[test]
    fn rejection_header_strips_reserved_internal_headers() {
        let mut header_map = http::HeaderMap::new();
        header_map.insert("x-ext-protocol-task", http::HeaderValue::from_static("meta"));
        header_map.insert("x-request-id", http::HeaderValue::from_static("abc-123"));
        let mut rejection = Rejection::status(403)
            .with_header("x-praxis-route", "internal-cluster")
            .with_header("content-type", "text/plain");
        rejection.header_map = Some(Box::new(header_map));

        let header = build_rejection_header(&rejection);
        assert!(
            header.headers.get("x-praxis-route").is_none(),
            "reserved x-praxis-* header must never reach the client via a rejection"
        );
        assert!(
            header.headers.get("x-ext-protocol-task").is_none(),
            "reserved x-ext-* header must never reach the client via a rejection header_map"
        );
        assert_eq!(
            header.headers.get("content-type").map(http::HeaderValue::as_bytes),
            Some(b"text/plain".as_slice()),
            "non-reserved rejection headers must be preserved"
        );
        assert_eq!(
            header.headers.get("x-request-id").map(http::HeaderValue::as_bytes),
            Some(b"abc-123".as_slice()),
            "non-reserved header_map entries must be preserved"
        );
    }

    #[test]
    fn rejection_header_strips_mixed_case_reserved_from_string_list() {
        let rejection = Rejection::status(403)
            .with_header("X-Praxis-Route", "internal-cluster")
            .with_header("X-Ext-Agent-Task", "meta")
            .with_header("X-Custom", "keep");

        let header = build_rejection_header(&rejection);
        assert!(
            header.headers.get("x-praxis-route").is_none(),
            "a mixed-case reserved x-praxis-* header must be dropped from a rejection"
        );
        assert!(
            header.headers.get("x-ext-agent-task").is_none(),
            "a mixed-case reserved x-ext-agent-* header must be dropped from a rejection"
        );
        assert_eq!(
            header.headers.get("x-custom").map(http::HeaderValue::as_bytes),
            Some(b"keep".as_slice()),
            "non-reserved rejection headers must still be preserved"
        );
    }

    #[test]
    fn rejection_header_preserves_duplicate_values() {
        let rejection = Rejection::status(200)
            .with_header("set-cookie", "first=1")
            .with_header("set-cookie", "second=2");

        let header = build_rejection_header(&rejection);
        let values: Vec<_> = header
            .headers
            .get_all("set-cookie")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();

        assert_eq!(values, ["first=1", "second=2"]);
    }

    #[test]
    fn rejection_header_preserves_opaque_values() {
        let mut rejection = Rejection::status(200);
        rejection
            .header_map
            .get_or_insert_with(Default::default)
            .append("x-opaque", http::HeaderValue::from_bytes(&[b'a', 0x80, b'z']).unwrap());

        let header = build_rejection_header(&rejection);

        assert_eq!(header.headers["x-opaque"].as_bytes(), &[b'a', 0x80, b'z']);
    }

    #[test]
    fn invalid_rejection_status_falls_back_to_500() {
        let rejection = Rejection {
            body: None,
            finalized_error_envelope: false,
            headers: Vec::new(),
            header_map: None,
            preserve_keepalive: false,
            status: 99,
        };
        let header = build_rejection_header(&rejection);
        assert_eq!(header.status.as_u16(), 500, "invalid status codes must map to 500");
    }

    #[test]
    fn rejection_header_drops_hop_by_hop_headers() {
        let rejection = Rejection::status(403)
            .with_header("Transfer-Encoding", "chunked")
            .with_header("connection", "close")
            .with_header("content-type", "text/plain");

        let header = build_rejection_header(&rejection);

        assert!(
            header.headers.get("transfer-encoding").is_none(),
            "filter-supplied transfer-encoding must not reach the client"
        );
        assert!(
            header.headers.get("connection").is_none(),
            "filter-supplied connection must not reach the client"
        );
        assert_eq!(
            header.headers.get("content-type").map(http::HeaderValue::as_bytes),
            Some(b"text/plain".as_slice()),
            "end-to-end rejection headers must be preserved"
        );
    }

    #[test]
    fn rejection_header_informational_status_becomes_500() {
        let header = build_rejection_header(&Rejection::status(101));

        assert_eq!(
            header.status.as_u16(),
            500,
            "1xx rejection status must fall back to 500"
        );
    }

    #[test]
    fn rejection_header_final_status_unchanged() {
        let header = build_rejection_header(&Rejection::status(204));

        assert_eq!(header.status.as_u16(), 204, "final rejection status must be kept");
    }
}
