// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Classified proxy errors and their downstream formatting.
//!
//! Backend-neutral: both the Pingora and hyper adapters classify fatal
//! proxy failures into a [`ProxyError`](crate::http::proxy_error::ProxyError)
//! and render it with [`format_error_response`](crate::http::proxy_error::format_error_response),
//! so the wire format is identical across adapters.

use http::HeaderValue;
use praxis_filter::{ErrorResponseContext, ErrorResponseFormatterHandle, FormattedErrorResponse};

// -----------------------------------------------------------------------------
// Data Types
// -----------------------------------------------------------------------------

/// Classified proxy error with HTTP status and machine-readable fields.
pub(in crate::http) struct ProxyError {
    /// Machine-readable error code (e.g. `upstream_connect_refused`).
    pub(in crate::http) code: &'static str,
    /// Human-readable error message.
    pub(in crate::http) message: &'static str,
    /// HTTP status code (e.g. 502, 504).
    pub(in crate::http) status: u16,
}

// -----------------------------------------------------------------------------
// Formatting
// -----------------------------------------------------------------------------

/// Format an error with an installed formatter or the default RFC 9457 envelope.
pub(in crate::http) fn format_error_response(
    err: &ProxyError,
    formatter: Option<&ErrorResponseFormatterHandle>,
) -> FormattedErrorResponse {
    if let Some(formatter) = formatter {
        let context = ErrorResponseContext::new(err.code, err.message, err.status);
        return formatter.format(&context);
    }

    FormattedErrorResponse::new(
        format!(
            r#"{{"type":"about:blank","title":"{}","status":{},"detail":"{}"}}"#,
            status_title(err.status),
            err.status,
            err.message,
        ),
        HeaderValue::from_static("application/problem+json"),
    )
}

/// Canonical HTTP reason phrase for RFC 9457 `about:blank` titles.
pub(in crate::http) fn status_title(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Proxy Error")
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Formatter stand-in that renders the error code and status as JSON, shared by
/// tests asserting that an installed formatter shapes a rejection.
#[cfg(test)]
pub(in crate::http) struct TestFormatter;

#[cfg(test)]
impl praxis_filter::ErrorResponseFormatter for TestFormatter {
    fn format(&self, context: &ErrorResponseContext<'_>) -> FormattedErrorResponse {
        FormattedErrorResponse::new(
            format!(r#"{{"code":"{}","status":{}}}"#, context.code, context.status),
            HeaderValue::from_static("application/vnd.praxis.test+json"),
        )
    }
}


// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use bytes::Bytes;

    use super::*;

    #[test]
    fn problem_details_body_has_rfc9457_fields() {
        let err = ProxyError {
            code: "upstream_connect_refused",
            message: "Upstream connection refused",
            status: 502,
        };
        let response = format_error_response(&err, None);
        let body = String::from_utf8(response.body.to_vec()).unwrap();
        assert_eq!(
            response.content_type,
            HeaderValue::from_static("application/problem+json")
        );
        assert!(body.contains(r#""type":"about:blank""#), "body: {body}");
        assert!(body.contains(r#""title":"Bad Gateway""#), "body: {body}");
        assert!(body.contains(r#""status":502"#), "body: {body}");
        assert!(
            body.contains(r#""detail":"Upstream connection refused""#),
            "body: {body}"
        );
    }

    #[test]
    fn custom_formatter_receives_classified_error() {
        let err = ProxyError {
            code: "upstream_connect_refused",
            message: "Upstream connection refused",
            status: 502,
        };
        let formatter = ErrorResponseFormatterHandle::new(TestFormatter);

        let response = format_error_response(&err, Some(&formatter));

        assert_eq!(
            response.body,
            Bytes::from_static(br#"{"code":"upstream_connect_refused","status":502}"#)
        );
        assert_eq!(
            response.content_type,
            HeaderValue::from_static("application/vnd.praxis.test+json")
        );
    }

    #[test]
    fn status_title_uses_canonical_reason_phrase() {
        assert_eq!(status_title(400), "Bad Request");
        assert_eq!(status_title(401), "Unauthorized");
        assert_eq!(status_title(403), "Forbidden");
        assert_eq!(status_title(413), "Payload Too Large");
        assert_eq!(status_title(429), "Too Many Requests");
        assert_eq!(status_title(500), "Internal Server Error");
        assert_eq!(status_title(502), "Bad Gateway");
        assert_eq!(status_title(503), "Service Unavailable");
        assert_eq!(status_title(504), "Gateway Timeout");
    }

    #[test]
    fn status_title_falls_back_for_nonstandard_codes() {
        assert_eq!(status_title(599), "Proxy Error");
    }
}
