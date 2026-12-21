// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Extracts top-level JSON fields from the request body and promotes them to request headers.
//!
//! Unmapped values are skipped, duplicate keys are last-wins (matching
//! `serde_json` and typical backend parsers), and trailing non-whitespace
//! content after the document blocks promotion so a promoted value always
//! matches what the backend will parse.

mod config;
mod extract;

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::needless_raw_strings,
    clippy::needless_raw_string_hashes,
    reason = "tests"
)]
mod tests;

use async_trait::async_trait;
use bytes::Bytes;

use self::{
    config::{JsonBodyFieldConfig, build_mappings},
    extract::extract_fields,
};
use crate::{
    FilterAction, FilterError,
    body::{BodyAccess, BodyMode},
    factory::parse_filter_config,
    filter::{HttpFilter, HttpFilterContext},
};

/// Per-request marker: this filter instance already promoted headers.
struct Promoted;

// -----------------------------------------------------------------------------
// JsonBodyFieldFilter
// -----------------------------------------------------------------------------

/// Extracts top-level fields from a JSON request body and promotes
/// their values to request headers using [`StreamBuffer`] mode.
///
/// Unmapped values are skipped; duplicate keys are last-wins
/// (matching `serde_json` and typical backend parsers), and trailing
/// non-whitespace content after the document blocks promotion.
///
/// On successful promotion the filter returns [`FilterAction::BodyDone`] so
/// [`StreamBuffer`] pre-read does not re-run extraction on later chunks
/// (including the frozen full body at EOS).
///
/// If the field is missing or the body is not valid JSON before the needed
/// fields are collected, the filter passes through without modification.
///
/// A promoted header can gate a later body filter in the same chain via that
/// filter's `conditions.headers`, which are evaluated against the effective
/// pre-read headers (the request overlaid with promotions from earlier
/// pre-read filters). The promoter must precede the gated filter. Use a
/// reserved `x-praxis-*` name for security-relevant gates so clients cannot
/// supply the header themselves.
///
/// # Single-field YAML
///
/// ```yaml
/// filter: json_body_field
/// field: model
/// header: X-Model
/// ```
///
/// # Multi-field YAML
///
/// ```yaml
/// filter: json_body_field
/// fields:
///   - field: model
///     header: X-Model
///   - field: user_id
///     header: X-User-Id
/// ```
///
/// # Example
///
/// ```rust
/// # fn main() -> Result<(), praxis_filter::FilterError> {
/// # tokio::runtime::Builder::new_current_thread().build()?.block_on(async {
/// # use praxis_filter::{BodyMode, HttpFilterContext, Request, SubRequestResponseMode};
/// # let req = Request { method: http::Method::POST, uri: "/".parse()?, headers: http::HeaderMap::new() };
/// # let ids = praxis_core::id::IdGenerator::with_seed(0);
/// # let mut ctx = HttpFilterContext {
/// #   buffered_request_body: None, body_done_indices: vec![], branch_iterations: Default::default(),
/// #   client_addr: None, client_socket_addr: None, local_socket_addr: None, cluster: None,
/// #   current_filter_id: Some(0), downstream_tls: false, metrics_route: None, peer_identity: None,
/// #   extensions: Default::default(), executed_branch_filters: vec![], executed_filter_indices: vec![],
/// #   extra_request_headers: vec![], request_headers_to_remove: vec![], request_headers_to_set: vec![],
/// #   request_header_mutations: vec![], filter_metadata: Default::default(), prior_pre_read_mutations: vec![],
/// #   grpc_completion: None, pre_read_mutations: vec![], structured_metadata: Default::default(),
/// #   filter_results: Default::default(), filter_state: Default::default(), health_registry: None,
/// #   id_generator: &ids, kv_stores: None, session_stores: None, subrequest_client: None, job_handle: None,
/// #   subrequest_response_mode: SubRequestResponseMode::Buffered, request: &req, request_body_bytes: 0,
/// #   request_body_mode: BodyMode::Stream, request_start: std::time::Instant::now(), response_body_bytes: 0,
/// #   response_delivery_complete: None, response_body_mode: BodyMode::Stream, response_header: None,
/// #   upstream_head_ended_stream: false,
/// #   response_headers_modified: false, rewritten_path: None, selected_endpoint_index: None,
/// #   attempted_endpoints: vec![], retry_policy: None, route_retry_policy: None, hedge_policy: None,
/// #   cluster_admission: None, endpoint_lease: None, endpoint_reselector: None, pinned_endpoint_address: None,
/// #   time_source: &praxis_core::time::SystemTimeSource, upstream: None, upstream_reached: false,
/// # };
/// use bytes::Bytes;
/// use praxis_filter::{FilterAction, builtins::JsonBodyFieldFilter};
///
/// let config = serde_yaml::from_str("field: model\nheader: x-praxis-model")?;
/// let filter = JsonBodyFieldFilter::from_config(&config)?;
/// let mut invalid = Some(Bytes::from_static(br#"{"model":"first"}{}"#));
/// let action = filter.on_request_body(&mut ctx, &mut invalid, true).await?;
/// assert!(matches!(action, FilterAction::Continue));
/// assert!(ctx.extra_request_headers.is_empty());
///
/// let mut body = Some(Bytes::from_static(br#"{"model":"first","m\u006fdel":"last"}"#));
/// let action = filter.on_request_body(&mut ctx, &mut body, true).await?;
/// assert!(matches!(action, FilterAction::BodyDone));
/// assert_eq!(ctx.extra_request_headers, [(std::borrow::Cow::Borrowed("x-praxis-model"), "last".to_owned())]);
/// # Ok(())
/// # })
/// # }
/// ```
///
/// [`StreamBuffer`]: crate::BodyMode::StreamBuffer
pub struct JsonBodyFieldFilter {
    /// Maximum body size for `StreamBuffer` mode.
    max_body_bytes: usize,

    /// Field-to-header mappings: `(json_field_name, header_name)`.
    pub(crate) mappings: Vec<(String, String)>,

    /// Field names from `mappings`, pre-built for the extraction walk.
    needed: std::collections::HashSet<String>,
}

impl JsonBodyFieldFilter {
    /// Create a filter from parsed YAML config.
    ///
    /// Accepts either single-field (`field`/`header`) or multi-field
    /// (`fields` list) syntax.
    ///
    /// ```rust
    /// use praxis_filter::builtins::JsonBodyFieldFilter;
    ///
    /// let config = serde_yaml::from_str(
    ///     "fields:\n  - {field: model, header: X-Model}\n  - {field: user_id, header: X-User-Id}",
    /// )?;
    /// let filter = JsonBodyFieldFilter::from_config(&config)?;
    /// assert_eq!(filter.name(), "json_body_field");
    ///
    /// let empty = serde_yaml::from_str("fields: []")?;
    /// let error = JsonBodyFieldFilter::from_config(&empty)
    ///     .err()
    ///     .ok_or("expected an empty list error")?;
    /// assert!(error.to_string().contains("must not be empty"));
    /// # Ok::<(), praxis_filter::FilterError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the YAML config is invalid or field mappings are empty.
    ///
    /// [`FilterError`]: crate::FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg: JsonBodyFieldConfig = parse_filter_config("json_body_field", config)?;
        let max_body_bytes = cfg.max_body_bytes;
        let mappings = build_mappings(cfg)?;
        let needed = mappings.iter().map(|(field, _)| field.clone()).collect();
        Ok(Box::new(Self {
            max_body_bytes,
            mappings,
            needed,
        }))
    }
}

#[async_trait]
impl HttpFilter for JsonBodyFieldFilter {
    fn name(&self) -> &'static str {
        "json_body_field"
    }

    fn may_end_request(&self) -> bool {
        false
    }

    fn may_write_request_header(&self, name: &str) -> bool {
        self.mappings
            .iter()
            .any(|(_, header)| header.eq_ignore_ascii_case(name))
    }

    fn request_body_access(&self) -> BodyAccess {
        BodyAccess::ReadOnly(crate::BodyRequirement::Required)
    }

    fn request_body_mode(&self) -> BodyMode {
        BodyMode::StreamBuffer {
            max_bytes: Some(self.max_body_bytes),
        }
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        Ok(FilterAction::Continue)
    }

    async fn on_request_body(
        &self,
        ctx: &mut HttpFilterContext<'_>,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
    ) -> Result<FilterAction, FilterError> {
        // Only extract once the full body is available. A non-final chunk can
        // be a complete JSON object on its own; promoting from it would let a
        // field the backend never sees (overridden by trailing bytes in a
        // later chunk) drive routing. StreamBuffer delivers the complete
        // accumulated body on the end-of-stream pass, so defer to it.
        if !end_of_stream {
            return Ok(FilterAction::Continue);
        }

        // Skip re-entry after a successful promote (BodyDone also tells the
        // pipeline to stop calling us). Do not key off header names: an
        // incoming or pre-existing X-* must not block the first promotion.
        if ctx.get_filter_state::<Promoted>().is_some() {
            return Ok(FilterAction::BodyDone);
        }

        let Some(chunk) = body.as_ref() else {
            return Ok(FilterAction::Continue);
        };

        if extract_fields(&self.mappings, &self.needed, chunk, &mut ctx.extra_request_headers) {
            ctx.insert_filter_state(Promoted);
            // BodyDone skips this filter on remaining chunks; Release would
            // still re-enter at EOS and duplicate TrustedHeaderMutation::Add.
            Ok(FilterAction::BodyDone)
        } else {
            Ok(FilterAction::Continue)
        }
    }
}
