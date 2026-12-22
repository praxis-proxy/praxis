// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request-phase utilities for span creation, snapshotting, and validation.
//!
//! Provides helpers for OpenTelemetry span creation, request snapshot
//! population, and route template matching.

#[cfg(feature = "otel")]
use std::sync::Arc;

#[cfg(feature = "pingora")]
use pingora_proxy::Session;
use praxis_filter::FilterPipeline;

#[cfg(feature = "pingora")]
use super::super::super::convert::request_header_from_session;
use super::super::{
    super::context::PingoraRequestCtx,
    span_util::{bounded_span_field, http_version_label},
};

/// Invite an expected upload before Praxis reads it outside Pingora's forwarding path.
/// Consume the satisfied expectation so the upstream does not repeat the interim response.
#[cfg(feature = "pingora")]
pub(super) async fn continue_before_body_read(session: &mut Session) -> pingora_core::Result<()> {
    let request = session.req_header();
    let expected = expects_continue(request.version, &request.headers)?;
    if expected && !session.downstream_session.is_body_empty() {
        // Pingora's early-response guard can disable H1 reuse during the upload.
        // An interim response must retain the existing connection policy.
        let keepalive = session.get_keepalive();
        session.write_continue_response().await?;
        session.set_keepalive(keepalive);
        // This hop satisfied the expectation; do not ask the upstream to repeat it.
        let _removed = session.req_header_mut().remove_header(&http::header::EXPECT);
    }
    Ok(())
}

/// Reject unsupported expectations before local body capture can wait for an upload.
#[cfg(feature = "pingora")]
fn expects_continue(version: http::Version, headers: &http::HeaderMap) -> pingora_core::Result<bool> {
    if version < http::Version::HTTP_11 {
        return Ok(false);
    }
    let mut found = false;
    for value in headers.get_all(http::header::EXPECT) {
        for member in value.as_bytes().split(|byte| *byte == b',') {
            let member = member.trim_ascii();
            if member.is_empty() {
                continue;
            }
            if !member.eq_ignore_ascii_case(b"100-continue") {
                return Err(pingora_core::Error::explain(
                    pingora_core::ErrorType::HTTPStatus(417),
                    "unsupported request expectation",
                )
                .into_down());
            }
            found = true;
        }
    }
    Ok(found)
}

/// Populate the request snapshot and client address for a pre-pipeline exit.
///
/// The fallback access record built during the logging phase needs a
/// request snapshot; rejections issued before the pipeline runs (Host
/// validation, header normalization, reserved-header and Max-Forwards
/// handling) would otherwise leave it unset and the record silently
/// skipped: precisely the requests operators most want logged.
#[cfg(feature = "pingora")]
pub(in crate::http) fn snapshot_for_early_exit(session: &mut Session, ctx: &mut PingoraRequestCtx) {
    if ctx.request_snapshot.is_none() {
        ctx.request_snapshot = Some(request_header_from_session(session));
    }
    if ctx.client_addr.is_none() {
        record_session_addrs(session, ctx);
    }
}

/// Record the session's client and local socket addresses; a Unix-socket
/// listener has neither.
#[cfg(feature = "pingora")]
pub(in crate::http) fn record_session_addrs(session: &Session, ctx: &mut PingoraRequestCtx) {
    ctx.record_downstream_addrs(
        session.client_addr().and_then(|addr| addr.as_inet()).copied(),
        session.server_addr().and_then(|addr| addr.as_inet()).copied(),
    );
}

/// Collapse the route label to a configured path template when one matches.
///
/// Falls back to the router's path-match pattern when no template matches,
/// so an unmatched path never widens cardinality. Returns immediately when
/// no templates are configured, which is the default.
pub(super) fn templated_route(
    pipeline: &FilterPipeline,
    ctx: &PingoraRequestCtx,
    metrics_route: Option<::metrics::SharedString>,
) -> Option<::metrics::SharedString> {
    let templates = pipeline.route_templates();
    if templates.is_empty() {
        return metrics_route;
    }
    ctx.request_snapshot
        .as_ref()
        .and_then(|request| templates.match_path(request.uri.path()))
        .map(|label| ::metrics::SharedString::from(label.to_owned()))
        .or(metrics_route)
}

/// Build the root tracing span for a request with `OTel` HTTP semantic
/// convention attributes.
///
/// Creates an [`info_span!`] named `"http_request"` with the
/// [OTel span name] initially set to `{method}`, upgraded to
/// `{method} {route}` when a route is matched. Span kind is `SERVER`.
/// Response-phase attributes (`http.response.status_code`,
/// `http.route`, `error.type`, `upstream.address`, `upstream.cluster`,
/// `otel.status_code`) are declared as [`Empty`] and recorded later
/// via [`record_response_span_attributes`].
///
/// [`info_span!`]: tracing::info_span
/// [OTel span name]: https://opentelemetry.io/docs/specs/semconv/http/http-spans/
/// [`Empty`]: tracing::field::Empty
/// [`record_response_span_attributes`]: super::super::span_util::record_response_span_attributes
#[cfg(feature = "pingora")]
pub(in crate::http) fn create_request_span(session: &Session, ctx: &PingoraRequestCtx) -> tracing::Span {
    let header = session.req_header();
    create_request_span_for(header.method.as_str(), header.uri.path(), &header.headers, ctx)
}

/// Build the root tracing span from the request's method, path and headers;
/// the backend-neutral core of `create_request_span`.
#[expect(
    clippy::too_many_lines,
    reason = "OTel semantic convention attributes require many span fields"
)]
pub(in crate::http) fn create_request_span_for(
    method: &str,
    path: &str,
    headers: &http::HeaderMap,
    ctx: &PingoraRequestCtx,
) -> tracing::Span {
    let method = bounded_span_field(method);
    let path = if path.is_empty() { "/" } else { bounded_span_field(path) };
    let protocol_version = http_version_label(ctx.client_http_version.unwrap_or(http::Version::HTTP_11));
    let host = headers.get(http::header::HOST);
    // Defer the shared parse until the span asks for a field. Disabled
    // spans need neither the authority nor the box holding its header.
    let authority = std::cell::LazyCell::new(|| {
        host.and_then(|value| http::uri::Authority::from_maybe_shared(bytes::Bytes::from_owner(value.clone())).ok())
    });
    let server_address = || {
        authority
            .as_ref()
            .map(|a| a.host().trim_matches(['[', ']']))
            .or_else(|| host.and_then(|value| value.to_str().ok()))
            .map(bounded_span_field)
    };
    let url_scheme = if ctx.downstream_tls { "https" } else { "http" };
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(bounded_span_field);

    let span = tracing::info_span!(
        "http_request",
        "otel.name" = method,
        "otel.kind" = "server",
        "otel.status_code" = tracing::field::Empty,
        "http.request.method" = method,
        "http.route" = tracing::field::Empty,
        "url.scheme" = url_scheme,
        "url.path" = path,
        "http.response.status_code" = tracing::field::Empty,
        "error.type" = tracing::field::Empty,
        "server.address" = server_address(),
        "server.port" = authority.as_ref().and_then(http::uri::Authority::port_u16),
        "client.address" = tracing::field::Empty,
        "upstream.address" = tracing::field::Empty,
        "network.protocol.version" = protocol_version,
        "user_agent.original" = user_agent,
        "upstream.cluster" = tracing::field::Empty,
        request_id = tracing::field::Empty,
    );

    if let Some(addr) = &ctx.client_addr {
        span.record("client.address", tracing::field::display(addr));
    }

    #[cfg(feature = "otel")]
    if let Some(parent) = praxis_core::trace_context::extract_remote_context(headers) {
        use tracing_opentelemetry::OpenTelemetrySpanExt as _;

        // Set the W3C parent before this span enters the filter pipeline.
        let _set_parent = span.set_parent(parent);
    }

    span
}

/// Record the root request span's exported trace ID in the filter extensions.
///
/// No-op without the `otel` feature. With the feature, the ID is recorded only
/// when the span has a valid OpenTelemetry span context, which requires a
/// configured exporter; the tracing-opentelemetry layer returns an empty
/// context (invalid span context) otherwise. Consumers such as the policy
/// filter's request metadata fall back to the filter-level [`TraceContext`]
/// trace ID when this marker is absent.
///
/// [`TraceContext`]: praxis_filter::TraceContext
pub(in crate::http) fn record_exported_trace_id(
    span: &tracing::Span,
    extensions: &mut praxis_filter::RequestExtensions,
) {
    #[cfg(feature = "otel")]
    {
        use opentelemetry::trace::TraceContextExt as _;
        use tracing_opentelemetry::OpenTelemetrySpanExt as _;

        let context = span.context();
        let span_ref = context.span();
        let span_context = span_ref.span_context();
        if span_context.is_valid() {
            extensions.insert(praxis_filter::ExportedSpanTraceId(Arc::from(format!(
                "{:032x}",
                u128::from_be_bytes(span_context.trace_id().to_bytes())
            ))));
        }
    }
    #[cfg(not(feature = "otel"))]
    {
        let _ = (span, extensions);
    }
}

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::significant_drop_tightening,
    reason = "tests"
)]
mod tests {
    use std::{cell::RefCell, collections::BTreeMap};

    use praxis_filter::FilterRegistry;

    use super::{
        super::super::span_util::{MAX_SPAN_FIELD_LEN, record_response_span_status},
        *,
    };

    // -----------------------------------------------------------------------------
    // Tests
    // -----------------------------------------------------------------------------

    #[test]
    #[cfg(feature = "pingora")]
    fn continue_expectations_support_lists_and_repeated_fields() {
        let cases: &[&[&str]] = &[
            &["100-continue"],
            &["100-CONTINUE"],
            &["100-continue, 100-CONTINUE"],
            &[" \t100-continue ,\t100-CONTINUE "],
            &["100-continue", "100-CONTINUE"],
            &[", 100-continue,, 100-CONTINUE,"],
        ];
        for values in cases {
            assert!(
                expects_continue(http::Version::HTTP_11, &expectation_headers(values)).unwrap(),
                "{values:?}"
            );
        }
    }

    #[test]
    #[cfg(feature = "pingora")]
    fn continue_expectations_reject_unsupported_members() {
        let cases: &[&[&str]] = &[
            &["extension"],
            &["100-continue, extension"],
            &["extension, 100-continue"],
            &["100-continue", "extension"],
            &["extension", "100-continue"],
            &["100-continue; parameter=value"],
            &["extension=\"a,b\",100-continue"],
        ];
        for version in [http::Version::HTTP_11, http::Version::HTTP_2] {
            for values in cases {
                let error = expects_continue(version, &expectation_headers(values)).unwrap_err();
                assert_eq!(error.etype(), &pingora_core::ErrorType::HTTPStatus(417), "{values:?}");
                assert!(matches!(error.esource(), pingora_core::ErrorSource::Downstream));
            }
        }
    }

    #[test]
    #[cfg(feature = "pingora")]
    fn continue_expectations_ignore_missing_and_empty_lists() {
        let cases: &[&[&str]] = &[&[], &[""], &[", ,"]];
        for values in cases {
            assert!(!expects_continue(http::Version::HTTP_11, &expectation_headers(values)).unwrap());
        }
    }

    #[test]
    #[cfg(feature = "pingora")]
    fn continue_expectations_require_http11_or_later() {
        let headers = expectation_headers(&["100-continue"]);
        for (version, expected) in [
            (http::Version::HTTP_09, false),
            (http::Version::HTTP_10, false),
            (http::Version::HTTP_11, true),
            (http::Version::HTTP_2, true),
        ] {
            assert_eq!(expects_continue(version, &headers).unwrap(), expected, "{version:?}");
        }
        let unsupported = expectation_headers(&["100-continue", "extension"]);
        for version in [http::Version::HTTP_09, http::Version::HTTP_10] {
            assert!(!expects_continue(version, &unsupported).unwrap());
        }
    }

    #[test]
    fn record_exported_trace_id_without_an_otel_subscriber_inserts_nothing() {
        let span = tracing::info_span!("http_request");
        let mut extensions = praxis_filter::RequestExtensions::default();
        record_exported_trace_id(&span, &mut extensions);
        assert!(
            extensions.get::<praxis_filter::ExportedSpanTraceId>().is_none(),
            "without a registered OpenTelemetry layer the span context is invalid and must not be recorded"
        );
    }

    #[test]
    fn bounded_span_field_truncates_on_char_boundary() {
        let at_limit = "a".repeat(MAX_SPAN_FIELD_LEN);
        assert_eq!(
            bounded_span_field(&at_limit),
            at_limit,
            "values at the limit are kept whole"
        );

        let over_limit = "a".repeat(MAX_SPAN_FIELD_LEN.saturating_add(1));
        assert_eq!(bounded_span_field(&over_limit).len(), MAX_SPAN_FIELD_LEN);

        let multibyte = format!("a{}", "€".repeat(MAX_SPAN_FIELD_LEN));
        assert_eq!(
            bounded_span_field(&multibyte).len(),
            2_047,
            "cut before the 3-byte char crossing the limit"
        );
    }

    #[test]
    fn request_span_bounds_client_supplied_fields() {
        let long = "a".repeat(MAX_SPAN_FIELD_LEN.saturating_add(1));
        let mut headers = http::HeaderMap::new();
        headers.insert("host", format!("{long}:8080").parse().unwrap());
        headers.insert("user-agent", long.parse().unwrap());

        let fields = request_span_fields(&format!("/{long}"), &headers);
        assert_eq!(fields.get("server.port").map(String::as_str), Some("8080"));

        for name in ["server.address", "url.path", "user_agent.original"] {
            assert_eq!(
                fields.get(name).map(String::len),
                Some(MAX_SPAN_FIELD_LEN),
                "{name} should be bounded"
            );
        }
    }

    #[test]
    fn request_span_bounds_method_even_after_matching_a_route() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(SpanFields("http_request")));
        let method = "M".repeat(MAX_SPAN_FIELD_LEN.saturating_add(1));
        let mut ctx = make_ctx();
        ctx.request_span = create_request_span_for(&method, "/", &http::HeaderMap::new(), &ctx);
        let fields = SPAN_FIELDS.with_borrow_mut(std::mem::take);
        let expected = "M".repeat(MAX_SPAN_FIELD_LEN);
        assert_eq!(fields.get("otel.name"), Some(&expected));
        assert_eq!(fields.get("http.request.method"), Some(&expected));

        ctx.metrics_route = Some("/items".into());
        record_response_span_status(None, &method, None, &ctx);
        let fields = SPAN_FIELDS.with_borrow_mut(std::mem::take);
        assert_eq!(fields.get("otel.name"), Some(&format!("{expected} /items")));
    }

    #[test]
    fn upstream_client_span_bounds_the_request_method() {
        use tracing_subscriber::layer::SubscriberExt as _;

        use crate::http::pingora::handler::connected_to_upstream::open_attempt_at;

        let subscriber = tracing_subscriber::registry().with(SpanFields("http_client_request"));
        let _guard = tracing::subscriber::set_default(subscriber);
        let expected = "M".repeat(2_048);
        let method = format!("{expected}Z");
        let mut ctx = make_ctx();
        ctx.request_span = tracing::info_span!("http_request");
        ctx.request_snapshot = Some(praxis_filter::Request {
            method: method.parse().unwrap(),
            uri: http::Uri::from_static("/"),
            headers: http::HeaderMap::new(),
        });

        open_attempt_at("upstream.test", 443, &mut ctx);

        let fields = SPAN_FIELDS.with_borrow_mut(std::mem::take);
        assert_eq!(
            fields.get("otel.name"),
            Some(&expected),
            "the attempt name uses the prefix"
        );
        assert_eq!(
            fields.get("http.request.method"),
            Some(&expected),
            "the attempt method uses the prefix"
        );
    }

    #[test]
    fn request_span_records_host_address_and_port() {
        for (host, address, port) in [
            ("example.com:8080", "example.com", Some("8080")),
            ("[::1]:8080", "::1", Some("8080")),
            ("not a host", "not a host", None),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert("host", host.parse().unwrap());

            let fields = request_span_fields("/", &headers);

            assert_eq!(
                fields.get("server.address").map(String::as_str),
                Some(address),
                "{host}"
            );
            assert_eq!(fields.get("server.port").map(String::as_str), port, "{host}");
        }
    }

    #[test]
    fn templated_route_no_templates() {
        let pipeline = empty_pipeline();
        let ctx = make_ctx();
        let input_route = Some(::metrics::SharedString::from("raw-route".to_owned()));

        let result = templated_route(&pipeline, &ctx, input_route.clone());

        assert_eq!(result, input_route, "no templates should return input unchanged");
    }

    #[test]
    fn templated_route_no_request_snapshot() {
        let pipeline = empty_pipeline();
        let ctx = make_ctx();

        let result = templated_route(&pipeline, &ctx, None);

        assert!(result.is_none(), "no snapshot should return None");
    }

    // -----------------------------------------------------------------------------
    // Test Utilities
    // -----------------------------------------------------------------------------

    thread_local! {
        /// Fields captured by [`SpanFields`] on the current thread.
        static SPAN_FIELDS: RefCell<BTreeMap<&'static str, String>> = const { RefCell::new(BTreeMap::new()) };
    }

    /// Fields recorded on a request span built from `path` and `headers`.
    fn request_span_fields(path: &str, headers: &http::HeaderMap) -> BTreeMap<&'static str, String> {
        use tracing_subscriber::layer::SubscriberExt as _;

        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(SpanFields("http_request")));
        let _span = create_request_span_for("GET", path, headers, &make_ctx());
        SPAN_FIELDS.with_borrow_mut(std::mem::take)
    }

    /// Layer that captures the fields at creation of the named span.
    struct SpanFields(&'static str);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for SpanFields {
        fn on_record(
            &self,
            _id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            SPAN_FIELDS.with_borrow_mut(|fields| values.record(&mut FieldValues(fields)));
        }

        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if attrs.metadata().name() == self.0 {
                SPAN_FIELDS.with_borrow_mut(|fields| attrs.record(&mut FieldValues(fields)));
            }
        }
    }

    /// Visitor that records each field's value as a string.
    struct FieldValues<'fields>(&'fields mut BTreeMap<&'static str, String>);

    impl tracing::field::Visit for FieldValues<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name(), value.to_owned());
        }
    }

    /// Build repeated expectation fields without joining away their boundaries.
    #[cfg(feature = "pingora")]
    fn expectation_headers(values: &[&str]) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        for value in values {
            headers.append(http::header::EXPECT, value.parse().unwrap());
        }
        headers
    }

    /// Build a pipeline without configured filters.
    fn empty_pipeline() -> FilterPipeline {
        let registry = FilterRegistry::with_builtins();
        FilterPipeline::build(&mut [], &registry).unwrap()
    }

    /// Build an empty request context.
    fn make_ctx() -> PingoraRequestCtx {
        PingoraRequestCtx::default()
    }
}
