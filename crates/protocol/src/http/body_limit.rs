// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Shared request-body limit diagnostics and declared-length admission.

use praxis_filter::{BodyMode, ErrorResponseFormatterHandle, FilterPipeline, FormattedErrorResponse, Rejection};

use crate::http::proxy_error::{ProxyError, format_error_response};

/// The stage that refused a request body.
#[derive(Clone, Copy, Debug)]
pub(in crate::http) enum BodyLimitPhase {
    /// A validated request header declares an oversized body.
    DeclaredLength,
    /// The listener ceiling was exceeded during streaming.
    Global,
    /// A hedged request cannot retain the body for replay.
    #[cfg(all(feature = "pingora", feature = "hedged-requests"))]
    Hedge,
    /// Request-body pre-read exceeded its inspection buffer.
    PreRead,
    /// A selected-upstream filter produced an oversized body.
    SelectedUpstream,
    /// A streaming byte counter exceeded its limit.
    SizeLimit,
    /// A runtime-selected inspection buffer overflowed.
    StreamBuffer,
}

/// Log and construct a request-body limit rejection.
///
/// `attempted` is the rejected size, including the overflowing chunk. For
/// declared-length admission it is the advertised size; no body was read.
/// An [`ErrorResponseFormatterHandle`] in `extensions` shapes the denial;
/// without one the rejection carries the default RFC 9457 Problem Details
/// body.
pub(in crate::http) fn body_limit_rejection(
    limit: usize,
    attempted: u64,
    phase: BodyLimitPhase,
    extensions: &praxis_filter::RequestExtensions,
) -> Rejection {
    let bytes_seen = if matches!(phase, BodyLimitPhase::DeclaredLength) {
        0
    } else {
        attempted
    };
    tracing::warn!(
        status = 413,
        limit,
        bytes_seen,
        attempted,
        ?phase,
        "request body exceeds configured limit"
    );
    let err = ProxyError {
        code: "request_body_too_large",
        message: "Request body too large",
        status: 413,
    };
    let FormattedErrorResponse { body, content_type } =
        format_error_response(&err, extensions.get::<ErrorResponseFormatterHandle>());
    // `header_map` keeps the formatter's value byte for byte; the String
    // headers would have to drop or replace obs-text values.
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::CONTENT_TYPE, content_type);
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-transform"),
    );
    let mut rejection = Rejection::status(413).with_body(body);
    rejection.finalized_error_envelope = true;
    rejection.header_map = Some(Box::new(headers));
    rejection
}

/// Reject a validated declared length that exceeds the effective input limit.
///
/// Chunked requests are checked as they arrive. An unbounded streaming
/// pipeline has no declared-length admission ceiling.
/// Backends validate that duplicate lengths agree, so the first
/// comma-separated value is the effective length. An
/// [`ErrorResponseFormatterHandle`] in `extensions` shapes the rejection.
pub(in crate::http) fn declared_body_rejection(
    headers: &http::HeaderMap,
    pipeline: &FilterPipeline,
    mode: BodyMode,
    extensions: &praxis_filter::RequestExtensions,
) -> Option<Rejection> {
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        return None;
    }
    let limit = input_body_limit(pipeline, mode)?;
    let length = headers
        .get(http::header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .split(',')
        .next()?
        .trim()
        .parse::<u64>()
        .ok()?;
    (length > u64::try_from(limit).unwrap_or(u64::MAX))
        .then(|| body_limit_rejection(limit, length, BodyLimitPhase::DeclaredLength, extensions))
}

/// Resolve the baseline input limit without imposing buffering on streams.
/// Future modes use the absolute ceiling until their admission policy is defined.
fn input_body_limit(pipeline: &FilterPipeline, mode: BodyMode) -> Option<usize> {
    let mode_limit = match mode {
        BodyMode::StreamBuffer { max_bytes } => Some(
            max_bytes
                .unwrap_or_else(|| pipeline.buffer_cap())
                .min(pipeline.buffer_cap()),
        ),
        BodyMode::SizeLimit { max_bytes } => Some(max_bytes),
        BodyMode::Stream => None,
        // BodyMode is non-exhaustive across crates; unknown modes stay bounded.
        _ => Some(pipeline.buffer_cap()),
    };
    match (mode_limit, pipeline.request_body_ceiling()) {
        (Some(mode), Some(global)) => Some(mode.min(global)),
        (mode, global) => mode.or(global),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_length_checks_the_exact_boundary() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = pipeline(Some(10))?;
        let mut headers = http::HeaderMap::new();
        for size in [9_u64, 10, 11] {
            for value in [
                size.to_string(),
                format!("{size}, {size}"),
                format!("\t{size} ,\t{size}, {size}\t"),
            ] {
                headers.insert(http::header::CONTENT_LENGTH, value.parse()?);
                assert_eq!(
                    declared_body_rejection(
                        &headers,
                        &pipeline,
                        pipeline.body_capabilities().request_body_mode,
                        &no_extensions()
                    )
                    .map(|rejection| rejection.status),
                    (size > 10).then_some(413),
                    "only lengths above the limit must be rejected: {value:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn declared_length_uses_the_tighter_buffer_or_listener_limit()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut headers = http::HeaderMap::new();
        for (buffer, listener) in [(10, 20), (20, 10)] {
            let pipeline = buffered_pipeline(buffer, listener)?;
            headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("11"));
            assert_eq!(
                declared_body_rejection(
                    &headers,
                    &pipeline,
                    pipeline.body_capabilities().request_body_mode,
                    &no_extensions()
                )
                .map(|rejection| rejection.status),
                Some(413)
            );

            headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("10"));
            assert!(
                declared_body_rejection(
                    &headers,
                    &pipeline,
                    pipeline.body_capabilities().request_body_mode,
                    &no_extensions()
                )
                .is_none()
            );
        }
        Ok(())
    }

    #[test]
    fn chunked_and_unbounded_streams_do_not_use_declared_length_admission()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("11"));
        assert!(declared_body_rejection(&headers, &pipeline(None)?, BodyMode::Stream, &no_extensions()).is_none());

        headers.insert(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
        assert!(declared_body_rejection(&headers, &pipeline(Some(10))?, BodyMode::Stream, &no_extensions()).is_none());
        Ok(())
    }

    #[test]
    fn excluded_buffer_does_not_limit_a_stream_below_the_listener_ceiling()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = buffered_pipeline(10, 20)?;
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("15"));
        assert!(declared_body_rejection(&headers, &pipeline, BodyMode::Stream, &no_extensions()).is_none());
        headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("21"));
        assert_eq!(
            declared_body_rejection(&headers, &pipeline, BodyMode::Stream, &no_extensions()).map(|r| r.status),
            Some(413)
        );
        Ok(())
    }

    #[test]
    fn shared_body_limit_rejections_have_a_problem_details_body() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        let rejection = body_limit_rejection(10, 11, BodyLimitPhase::Global, &praxis_filter::RequestExtensions::new());
        let body = rejection.body.as_deref().ok_or("expected a rejection body")?;
        let json: serde_json::Value = serde_json::from_slice(body)?;

        assert_eq!(rejection.status, 413);
        assert!(
            rejection.finalized_error_envelope,
            "deliver the formatted body unchanged"
        );
        assert!(!rejection.preserve_keepalive, "the oversized upload may be unread");
        assert_eq!(json.get("status").and_then(serde_json::Value::as_u64), Some(413));
        assert_eq!(
            json.get("detail").and_then(serde_json::Value::as_str),
            Some("Request body too large")
        );
        assert_eq!(
            content_type(&rejection),
            Some(&http::HeaderValue::from_static("application/problem+json"))
        );
        Ok(())
    }

    #[test]
    fn body_limit_rejection_uses_the_installed_formatter() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut extensions = praxis_filter::RequestExtensions::new();
        extensions.insert(ErrorResponseFormatterHandle::new(TagFormatter));
        let rejection = body_limit_rejection(10, 11, BodyLimitPhase::Global, &extensions);

        assert_eq!(rejection.status, 413);
        let body = rejection.body.as_deref().ok_or("expected a formatted rejection body")?;
        assert_eq!(body, b"tag:request_body_too_large");
        assert_eq!(
            content_type(&rejection),
            Some(&http::HeaderValue::from_static("application/vnd.praxis.test+json"))
        );
        Ok(())
    }

    #[test]
    fn body_limit_rejection_keeps_an_obs_text_content_type() {
        let mut extensions = praxis_filter::RequestExtensions::new();
        extensions.insert(ErrorResponseFormatterHandle::new(ObsTextFormatter));
        let rejection = body_limit_rejection(10, 11, BodyLimitPhase::Global, &extensions);

        assert_eq!(
            content_type(&rejection).map(http::HeaderValue::as_bytes),
            Some(OBS_TEXT_CONTENT_TYPE),
            "a non-ASCII formatter content type must reach the client unchanged, never as problem+json"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// A content type that is a valid header value but not visible ASCII.
    const OBS_TEXT_CONTENT_TYPE: &[u8] = b"application/vnd.caf\xe9+json";

    /// The rejection's `content-type`, from the byte-preserving headers.
    fn content_type(rejection: &Rejection) -> Option<&http::HeaderValue> {
        rejection
            .header_map
            .as_deref()
            .and_then(|headers| headers.get(http::header::CONTENT_TYPE))
    }

    /// A formatter whose content type contains obs-text.
    struct ObsTextFormatter;

    impl praxis_filter::ErrorResponseFormatter for ObsTextFormatter {
        fn format(&self, context: &praxis_filter::ErrorResponseContext<'_>) -> FormattedErrorResponse {
            let content_type = http::HeaderValue::from_bytes(OBS_TEXT_CONTENT_TYPE)
                .unwrap_or_else(|_| http::HeaderValue::from_static("invalid"));
            FormattedErrorResponse::new(format!("obs:{}", context.code), content_type)
        }
    }

    /// A formatter that echoes the error code, for asserting the installed
    /// formatter shapes body-limit rejections.
    struct TagFormatter;

    impl praxis_filter::ErrorResponseFormatter for TagFormatter {
        fn format(&self, context: &praxis_filter::ErrorResponseContext<'_>) -> FormattedErrorResponse {
            FormattedErrorResponse::new(
                format!("tag:{}", context.code),
                http::HeaderValue::from_static("application/vnd.praxis.test+json"),
            )
        }
    }

    /// Empty request extensions: no formatter installed.
    fn no_extensions() -> praxis_filter::RequestExtensions {
        praxis_filter::RequestExtensions::new()
    }

    /// Build an inspection pipeline with independent buffer and listener limits.
    fn buffered_pipeline(buffer: usize, listener: usize) -> Result<FilterPipeline, praxis_filter::FilterError> {
        let yaml = format!("filter: json_body_field\nfield: model\nheader: X-Model\nmax_body_bytes: {buffer}\n");
        let mut entries = [serde_yaml::from_str(&yaml)?];
        let mut pipeline = FilterPipeline::build(&mut entries, &praxis_filter::FilterRegistry::with_builtins())?;
        pipeline.apply_body_limits(Some(listener), None, false)?;
        Ok(pipeline)
    }

    /// Build a streaming pipeline with an optional listener ceiling.
    fn pipeline(limit: Option<usize>) -> Result<FilterPipeline, praxis_filter::FilterError> {
        let mut pipeline = FilterPipeline::build(&mut [], &praxis_filter::FilterRegistry::with_builtins())?;
        if let Some(limit) = limit {
            pipeline.apply_body_limits(Some(limit), None, false)?;
        }
        Ok(pipeline)
    }
}
