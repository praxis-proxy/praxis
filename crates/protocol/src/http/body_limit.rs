// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Shared HTTP body-limit errors and declared-length checks.

use praxis_filter::{BodyMode, FilterPipeline, Rejection};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Local response overflow before the final head commits.
pub(super) const RESPONSE_SIZE_LIMIT: (u16, &str, &str) = (
    502,
    super::metrics::ERROR_TYPE_RESPONSE_SIZE_LIMIT,
    "Response body exceeds the configured size limit",
);

/// Keep a local overflow distinct from a retryable HTTP status across Pingora hooks.
#[cfg(feature = "pingora")]
pub(super) const PINGORA_RESPONSE_SIZE_LIMIT: pingora_core::ErrorType =
    pingora_core::ErrorType::CustomCode(RESPONSE_SIZE_LIMIT.1, RESPONSE_SIZE_LIMIT.0);

// -----------------------------------------------------------------------------
// Response Body
// -----------------------------------------------------------------------------

/// Read the upstream transfer length before filters can rewrite framing.
///
/// [RFC 9112 §6.3] gives Transfer-Encoding precedence over Content-Length.
/// For an ambiguous or absent length, rely on the incremental byte count.
///
/// [RFC 9112 §6.3]: https://datatracker.ietf.org/doc/html/rfc9112#section-6.3
pub(super) fn declared_response_length(headers: &http::HeaderMap) -> Option<u64> {
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        return None;
    }
    let mut length = None;
    for field in headers.get_all(http::header::CONTENT_LENGTH) {
        for token in field.to_str().ok()?.split(',') {
            let digits = token.trim_ascii();
            if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let value = digits.parse::<u64>().ok()?;
            if length.replace(value).is_some_and(|previous| previous != value) {
                return None;
            }
        }
    }
    length
}

/// Counts captured when a terminal stream crosses the effective body limit.
#[derive(Clone, Copy, Debug)]
pub(super) struct TerminalOverflow {
    /// Raw bytes received through the first over-limit chunk.
    pub(super) actual: u64,
    /// Maximum bytes the pipeline allowed.
    pub(super) limit: usize,
}

/// Why response body processing stopped.
#[derive(Debug, thiserror::Error)]
pub(super) enum ResponseBodyError {
    /// A response hook failed or rejected delivery.
    #[error("{0}")]
    Filter(String),

    /// The local transfer or buffering limit was exceeded.
    #[error("response body exceeds configured size limit")]
    SizeLimit,
}

impl ResponseBodyError {
    /// The bounded cause recorded if the response can only be aborted.
    pub(super) fn error_type(&self) -> &'static str {
        match self {
            Self::Filter(_) => super::metrics::ERROR_TYPE_INTERNAL,
            Self::SizeLimit => super::metrics::ERROR_TYPE_RESPONSE_SIZE_LIMIT,
        }
    }

    /// Preserve the cause across the proxy error boundary.
    #[cfg(feature = "pingora")]
    pub(super) fn into_pingora(self) -> Box<pingora_core::Error> {
        match self {
            Self::Filter(reason) => pingora_core::Error::explain(pingora_core::ErrorType::InternalError, reason),
            Self::SizeLimit => pingora_core::Error::new_in(PINGORA_RESPONSE_SIZE_LIMIT),
        }
    }
}

// -----------------------------------------------------------------------------
// Request Body
// -----------------------------------------------------------------------------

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
pub(in crate::http) fn body_limit_rejection(limit: usize, attempted: u64, phase: BodyLimitPhase) -> Rejection {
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
    Rejection::status(413)
        .with_header("content-type", "application/json")
        .with_body(r#"{"error":"request body too large"}"#)
}

/// Reject a validated declared length that exceeds the effective input limit.
///
/// Chunked requests are checked as they arrive. An unbounded streaming
/// pipeline has no declared-length admission ceiling.
/// Backends validate that duplicate lengths agree, so the first
/// comma-separated value is the effective length.
pub(in crate::http) fn declared_body_rejection(
    headers: &http::HeaderMap,
    pipeline: &FilterPipeline,
    mode: BodyMode,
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
        .then(|| body_limit_rejection(limit, length, BodyLimitPhase::DeclaredLength))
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
    fn response_length_requires_consistent_decimal_counts() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut headers = http::HeaderMap::new();
        assert_eq!(declared_response_length(&headers), None);
        for invalid in ["", "+11", "11,", "11, 12", "-1", "18446744073709551616"] {
            headers.insert(http::header::CONTENT_LENGTH, invalid.parse()?);
            assert_eq!(declared_response_length(&headers), None, "{invalid:?}");
        }
        headers.insert(http::header::CONTENT_LENGTH, "11, 011".parse()?);
        headers.append(http::header::CONTENT_LENGTH, "11".parse()?);
        assert_eq!(declared_response_length(&headers), Some(11));
        headers.insert(http::header::TRANSFER_ENCODING, "chunked".parse()?);
        assert_eq!(declared_response_length(&headers), None);
        headers.remove(http::header::TRANSFER_ENCODING);
        headers.append(http::header::CONTENT_LENGTH, "12".parse()?);
        assert_eq!(declared_response_length(&headers), None);
        Ok(())
    }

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
                    declared_body_rejection(&headers, &pipeline, pipeline.body_capabilities().request_body_mode)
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
                declared_body_rejection(&headers, &pipeline, pipeline.body_capabilities().request_body_mode)
                    .map(|rejection| rejection.status),
                Some(413)
            );

            headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("10"));
            assert!(
                declared_body_rejection(&headers, &pipeline, pipeline.body_capabilities().request_body_mode).is_none()
            );
        }
        Ok(())
    }

    #[test]
    fn chunked_and_unbounded_streams_do_not_use_declared_length_admission()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("11"));
        assert!(declared_body_rejection(&headers, &pipeline(None)?, BodyMode::Stream).is_none());

        headers.insert(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
        assert!(declared_body_rejection(&headers, &pipeline(Some(10))?, BodyMode::Stream).is_none());
        Ok(())
    }

    #[test]
    fn excluded_buffer_does_not_limit_a_stream_below_the_listener_ceiling()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pipeline = buffered_pipeline(10, 20)?;
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("15"));
        assert!(declared_body_rejection(&headers, &pipeline, BodyMode::Stream).is_none());
        headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("21"));
        assert_eq!(
            declared_body_rejection(&headers, &pipeline, BodyMode::Stream).map(|r| r.status),
            Some(413)
        );
        Ok(())
    }

    #[test]
    fn shared_body_limit_rejections_have_a_json_body() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let rejection = body_limit_rejection(10, 11, BodyLimitPhase::Global);
        let body = rejection.body.as_deref().ok_or("expected a rejection body")?;
        let json: serde_json::Value = serde_json::from_slice(body)?;

        assert_eq!(rejection.status, 413);
        assert_eq!(
            json.get("error").and_then(serde_json::Value::as_str),
            Some("request body too large")
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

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
