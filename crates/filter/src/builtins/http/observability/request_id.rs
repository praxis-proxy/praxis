// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Request correlation ID filter.

use std::{borrow::Cow, sync::Arc};

use async_trait::async_trait;
use serde::Deserialize;
use tracing::debug;

use crate::{
    FilterAction, FilterError,
    factory::parse_filter_config,
    filter::{HttpFilter, HttpFilterContext},
    trace_context::{REQUEST_ID_HEADER, TraceContext},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Default header name when none is configured.
const DEFAULT_HEADER_NAME: &str = "X-Request-ID";

/// Maximum accepted length of a client-supplied request ID.
const MAX_INBOUND_ID_LEN: usize = 128; // 128 bytes

// -----------------------------------------------------------------------------
// Config
// -----------------------------------------------------------------------------

/// Configuration for the request ID propagation filter.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestIdFilterConfig {
    /// Name of the header to read, generate, and forward.
    #[serde(default = "default_header_name")]
    header_name: String,
}

/// Default header name for request ID propagation.
fn default_header_name() -> String {
    DEFAULT_HEADER_NAME.to_owned()
}

// -----------------------------------------------------------------------------
// RequestIdFilter
// -----------------------------------------------------------------------------

/// Ensures every request carries a correlation ID.
///
/// # YAML configuration
///
/// ```yaml
/// filter: request_id
/// header_name: X-Correlation-ID   # optional
/// ```
///
/// # Example
///
/// ```ignore
/// use praxis_filter::RequestIdFilter;
///
/// let yaml: serde_yaml::Value = serde_yaml::from_str("{}").unwrap();
/// let filter = RequestIdFilter::from_config(&yaml).unwrap();
/// assert_eq!(filter.name(), "request_id");
/// ```
pub struct RequestIdFilter {
    /// Header name used for reading, generating, and forwarding the ID.
    header_name: Arc<str>,
}

/// Per-request marker recording that the client supplied the ID itself.
///
/// Present only when the incoming request already carried the header.
/// Its absence means the proxy generated the ID, which must not be
/// echoed to the client.
struct ClientSuppliedId(String);

impl RequestIdFilter {
    /// Create a request ID filter from parsed YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the YAML config is malformed or
    /// `header_name` is not a valid HTTP header name.
    ///
    /// [`FilterError`]: crate::FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg: RequestIdFilterConfig = parse_filter_config("request_id", config)?;

        if http::HeaderName::from_bytes(cfg.header_name.as_bytes()).is_err() {
            return Err(format!(
                "request_id: header_name '{}' is not a valid HTTP header name",
                cfg.header_name
            )
            .into());
        }

        Ok(Box::new(Self {
            header_name: Arc::from(cfg.header_name.as_str()),
        }))
    }

    /// Resolve the request ID to echo on the response.
    ///
    /// Only a **client-supplied** ID is echoed. Returning the value the
    /// client sent is not a disclosure — they already have it — and it
    /// lets a caller correlate its own request with the response.
    ///
    /// A proxy-*generated* ID is deliberately not echoed. It is
    /// request-phase state injected for the benefit of the upstream, and
    /// the leakage suite treats it the same as `X-Forwarded-For` or an
    /// internal debug header: request-injected values must not appear on
    /// the client response
    /// (`tests/security/tests/suite/filter_leakage.rs`). A backend that
    /// wants the ID visible to clients can echo it itself, which the
    /// proxy passes through untouched.
    ///
    /// Provenance comes from [`ClientSuppliedId`] recorded during
    /// `on_request`, not from `ctx.request`. The request snapshot
    /// reflects the headers as sent upstream, injected ones included, so
    /// it cannot distinguish "the client sent this" from "we added it".
    fn resolve_response_id(&self, ctx: &HttpFilterContext<'_>) -> Option<http::header::HeaderValue> {
        let ClientSuppliedId(id) = ctx.get_filter_state::<ClientSuppliedId>()?;
        tracing::trace!(header = %self.header_name, "using client-supplied request ID for response header");
        // Build the HeaderValue directly from the borrowed id: the copy
        // into the value happens either way, while the old intermediate
        // String clone existed only to end the state borrow early.
        match http::header::HeaderValue::from_str(id) {
            Ok(value) => Some(value),
            Err(value_err) => {
                debug!(
                    header = %self.header_name,
                    value_err = ?value_err,
                    "failed to set request ID on response header"
                );
                None
            },
        }
    }

    /// Insert the request ID header into the response.
    fn insert_response_header(&self, resp: &mut crate::Response, value: http::header::HeaderValue) {
        match http::header::HeaderName::from_bytes(self.header_name.as_bytes()) {
            Ok(header_name) => {
                resp.headers.insert(header_name, value);
            },
            Err(name_err) => {
                debug!(
                    header = %self.header_name,
                    name_err = ?name_err,
                    "failed to set request ID on response header"
                );
            },
        }
    }
}

#[async_trait]
impl HttpFilter for RequestIdFilter {
    fn name(&self) -> &'static str {
        "request_id"
    }

    fn may_end_request(&self) -> bool {
        false
    }

    fn may_write_request_header(&self, name: &str) -> bool {
        self.header_name.eq_ignore_ascii_case(name)
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let client_id = inbound_header_value(ctx, &self.header_name);

        // Record provenance now, while the request headers are still
        // exactly what the client sent. By `on_response` the snapshot
        // also carries proxy-injected headers and cannot be used to tell
        // the two apart.
        if let Some(client_id) = client_id.clone() {
            ctx.insert_filter_state(ClientSuppliedId(client_id));
        }

        let id = client_id
            .or_else(|| shared_request_id(ctx, &self.header_name))
            .unwrap_or_else(|| ctx.id_generator.generate(ctx.time_source));

        debug!(request_id = %id, header = %self.header_name, "forwarding request ID");
        tracing::Span::current().record("request_id", &*id);
        adopt_request_id(ctx, &self.header_name, &id);

        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        if ctx.response_header.is_none() {
            return Ok(FilterAction::Continue);
        }

        let value = self.resolve_response_id(ctx);
        if let Some(value) = value
            && let Some(resp) = ctx.response_header.as_mut()
        {
            self.insert_response_header(resp, value);
        }

        Ok(FilterAction::Continue)
    }
}

/// Client-supplied value for `header_name`, if present and well-formed.
///
/// IDs longer than [`MAX_INBOUND_ID_LEN`] or containing characters other
/// than ASCII alphanumerics, `-`, `_`, `.` and `:` are ignored so a fresh
/// ID is generated instead.
fn inbound_header_value(ctx: &HttpFilterContext<'_>, header_name: &str) -> Option<String> {
    ctx.request
        .headers
        .get(header_name)
        .and_then(|value| value.to_str().ok())
        .filter(|id| is_valid_inbound_id(id))
        .map(str::to_owned)
}

/// Returns `true` if a client-supplied request ID is safe to propagate.
pub(crate) fn is_valid_inbound_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_INBOUND_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Reuse a request-scoped [`TraceContext`] ID when this filter uses `x-request-id`.
fn shared_request_id(ctx: &HttpFilterContext<'_>, header_name: &str) -> Option<String> {
    if !header_name.eq_ignore_ascii_case(REQUEST_ID_HEADER) {
        return None;
    }
    ctx.extensions
        .get::<TraceContext>()
        .map(|tc| tc.request_id().to_owned())
}

/// Make this filter's accepted ID the shared default `x-request-id`.
fn adopt_request_id(ctx: &mut HttpFilterContext<'_>, header_name: &str, id: &str) {
    if header_name.eq_ignore_ascii_case(REQUEST_ID_HEADER)
        && let Some(tc) = ctx.extensions.get_mut::<TraceContext>()
        && tc.request_id() != id
    {
        tc.set_request_id(id.to_owned());
    }
    ctx.extra_request_headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case(header_name));
    ctx.extra_request_headers
        .push((Cow::Owned(header_name.to_owned()), id.to_owned()));
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "tests"
)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_malformed_inbound_id() -> Result<(), Box<dyn std::error::Error>> {
        let filter = make_filter("");
        let long_id = "a".repeat(MAX_INBOUND_ID_LEN.saturating_add(1));
        for bad in ["has space", "tab\there", long_id.as_str()] {
            let mut req = crate::test_utils::make_request(http::Method::GET, "/");
            req.headers.insert(
                http::header::HeaderName::from_static("x-request-id"),
                http::header::HeaderValue::from_str(bad)?,
            );
            let mut ctx = crate::test_utils::make_filter_context(&req);
            drop(filter.on_request(&mut ctx).await.map_err(|e| e.to_string())?);
            let forwarded = ctx.extra_request_headers.first().map(|(_, v)| v.as_str());
            assert!(
                forwarded.is_some_and(|v| v != bad),
                "malformed ID {bad:?} should be replaced by a generated one"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn keeps_well_formed_inbound_id() -> Result<(), Box<dyn std::error::Error>> {
        let filter = make_filter("");
        let mut req = crate::test_utils::make_request(http::Method::GET, "/");
        req.headers.insert(
            http::header::HeaderName::from_static("x-request-id"),
            http::header::HeaderValue::from_static("a.b:c_d-1"),
        );
        let mut ctx = crate::test_utils::make_filter_context(&req);
        drop(filter.on_request(&mut ctx).await.map_err(|e| e.to_string())?);
        let forwarded = ctx.extra_request_headers.first().map(|(_, v)| v.as_str());
        assert_eq!(forwarded, Some("a.b:c_d-1"), "well-formed ID should be kept");
        Ok(())
    }

    #[tokio::test]
    async fn generates_id_when_header_missing() {
        let filter = make_filter("");
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);

        let action = filter.on_request(&mut ctx).await.unwrap();

        assert!(matches!(action, FilterAction::Continue), "on_request should continue");
        assert_eq!(ctx.extra_request_headers.len(), 1, "should inject exactly one header");
        let (name, value) = &ctx.extra_request_headers[0];
        assert_eq!(name, "X-Request-ID", "header name should be X-Request-ID");
        assert_eq!(value.len(), 32, "generated ID should be 32 hex chars");
    }

    #[tokio::test]
    async fn preserves_existing_id() {
        let filter = make_filter("");
        let mut req = crate::test_utils::make_request(http::Method::GET, "/");
        req.headers.insert(
            http::header::HeaderName::from_static("x-request-id"),
            http::header::HeaderValue::from_static("client-provided-id"),
        );
        let mut ctx = crate::test_utils::make_filter_context(&req);

        drop(filter.on_request(&mut ctx).await.unwrap());

        assert_eq!(ctx.extra_request_headers.len(), 1, "should forward one header");
        let (_, value) = &ctx.extra_request_headers[0];
        assert_eq!(
            value, "client-provided-id",
            "should preserve client-supplied request ID"
        );
    }

    #[tokio::test]
    async fn does_not_echo_generated_id_on_response() {
        let filter = make_filter("");
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.current_filter_id = Some(0);
        drop(filter.on_request(&mut ctx).await.unwrap());

        assert_eq!(
            ctx.extra_request_headers.len(),
            1,
            "an ID was injected for the upstream"
        );

        let mut resp = crate::test_utils::make_response();
        ctx.response_header = Some(&mut resp);
        drop(filter.on_response(&mut ctx).await.unwrap());

        assert!(
            !resp.headers.contains_key("x-request-id"),
            "a proxy-generated ID is request-phase state and must not reach the client; \
             see filter_leakage::request_id_not_leaked_to_client"
        );
    }

    #[tokio::test]
    async fn echoes_client_id_on_response() {
        let filter = make_filter("");
        let mut req = crate::test_utils::make_request(http::Method::GET, "/");
        req.headers.insert(
            http::header::HeaderName::from_static("x-request-id"),
            http::header::HeaderValue::from_static("from-client"),
        );
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.current_filter_id = Some(0);
        drop(filter.on_request(&mut ctx).await.unwrap());

        let mut resp = crate::test_utils::make_response();
        ctx.response_header = Some(&mut resp);
        drop(filter.on_response(&mut ctx).await.unwrap());

        assert_eq!(
            resp.headers["x-request-id"], "from-client",
            "response should echo client-supplied ID"
        );
    }

    #[tokio::test]
    async fn custom_header_name_is_used() {
        let filter = make_filter("header_name: X-Correlation-ID");
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);

        drop(filter.on_request(&mut ctx).await.unwrap());

        let (name, _) = &ctx.extra_request_headers[0];
        assert_eq!(name, "X-Correlation-ID", "should use custom header name from config");
    }

    #[tokio::test]
    async fn reuses_trace_context_request_id_without_duplicating_header() {
        let filter = make_filter("");
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.extensions.insert(TraceContext::new(
            "from-trace-context".into(),
            "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            "01".into(),
        ));
        ctx.extra_request_headers
            .push((Cow::Borrowed("x-request-id"), "from-trace-context".into()));

        drop(filter.on_request(&mut ctx).await.unwrap());

        let ids: Vec<_> = ctx
            .extra_request_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("x-request-id"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(ids, vec!["from-trace-context"]);
    }

    #[tokio::test]
    async fn custom_header_name_is_independent_of_trace_context() {
        let filter = make_filter("header_name: X-Correlation-ID");
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.extensions.insert(TraceContext::new(
            "from-trace-context".into(),
            "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            "01".into(),
        ));

        drop(filter.on_request(&mut ctx).await.unwrap());

        let (name, value) = &ctx.extra_request_headers[0];
        assert_eq!(name, "X-Correlation-ID");
        assert_ne!(value, "from-trace-context");
        assert_eq!(
            ctx.extensions.get::<TraceContext>().unwrap().request_id(),
            "from-trace-context"
        );
    }

    #[tokio::test]
    async fn client_supplied_id_overrides_preinitialized_trace_context() {
        let filter = make_filter("");
        let mut req = crate::test_utils::make_request(http::Method::GET, "/");
        req.headers.insert("x-request-id", "from-client".parse().unwrap());
        let mut ctx = seeded_trace_context(&req, "generated-before-request-id");

        drop(filter.on_request(&mut ctx).await.unwrap());
        assert_eq!(extra_ids(&ctx), vec!["from-client".to_owned()]);
        assert_eq!(
            ctx.extensions.get::<TraceContext>().unwrap().request_id(),
            "from-client"
        );

        let mut resp = crate::test_utils::make_response();
        ctx.response_header = Some(&mut resp);
        drop(filter.on_response(&mut ctx).await.unwrap());
        assert_eq!(resp.headers["x-request-id"], "from-client");
    }

    #[tokio::test]
    async fn generated_shared_id_is_not_echoed_after_preinitialized_trace_context() {
        let filter = make_filter("");
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = seeded_trace_context(&req, "generated-before-request-id");

        drop(filter.on_request(&mut ctx).await.unwrap());
        assert_eq!(
            ctx.extensions.get::<TraceContext>().unwrap().request_id(),
            "generated-before-request-id"
        );

        let mut resp = crate::test_utils::make_response();
        ctx.response_header = Some(&mut resp);
        drop(filter.on_response(&mut ctx).await.unwrap());
        assert!(!resp.headers.contains_key("x-request-id"));
    }

    /// Context with a pre-initialized [`TraceContext`] and matching extra header.
    fn seeded_trace_context<'a>(req: &'a crate::Request, request_id: &str) -> HttpFilterContext<'a> {
        let mut ctx = crate::test_utils::make_filter_context(req);
        ctx.current_filter_id = Some(0);
        ctx.extensions.insert(TraceContext::new(
            request_id.into(),
            "4bf92f3577b34da6a3ce929d0e0e4736".into(),
            "01".into(),
        ));
        ctx.extra_request_headers
            .push((Cow::Borrowed("x-request-id"), request_id.to_owned()));
        ctx
    }

    /// Pending `x-request-id` extras in insertion order.
    fn extra_ids(ctx: &HttpFilterContext<'_>) -> Vec<String> {
        ctx.extra_request_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("x-request-id"))
            .map(|(_, v)| v.clone())
            .collect()
    }

    #[test]
    fn from_config_rejects_invalid_header_name() {
        let config: serde_yaml::Value = serde_yaml::from_str("header_name: 'bad header'").unwrap();
        let err = RequestIdFilter::from_config(&config).err().expect("should fail");
        assert!(
            err.to_string().contains("not a valid HTTP header name"),
            "a header name that can never be emitted must be rejected at config time: {err}"
        );
    }

    #[test]
    fn declares_its_configured_header() {
        let config: serde_yaml::Value = serde_yaml::from_str("header_name: Authorization").unwrap();
        let filter = RequestIdFilter::from_config(&config).unwrap();
        assert!(filter.may_write_request_header("authorization"));
        assert!(!filter.may_write_request_header("x-api-key"));
    }

    #[test]
    fn from_config_empty_uses_default_header_name() {
        let config = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
        let filter = RequestIdFilter::from_config(&config).unwrap();
        assert_eq!(
            filter.name(),
            "request_id",
            "empty config should use default header name"
        );
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// Build a [`RequestIdFilter`] from a YAML config string.
    fn make_filter(yaml: &str) -> RequestIdFilter {
        let config: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let cfg: RequestIdFilterConfig = parse_filter_config("request_id", &config).unwrap();
        RequestIdFilter {
            header_name: Arc::from(cfg.header_name.as_str()),
        }
    }
}
