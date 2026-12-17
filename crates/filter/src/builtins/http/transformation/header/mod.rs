// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Header manipulation filter: add, set, or remove request and response headers.

mod ops;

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
use serde::Deserialize;
use tracing::trace;

use self::ops::{
    append_headers, parse_header_name_with_raw_value, parse_header_names, parse_header_pairs,
    reject_response_hop_by_hop, remove_headers, set_headers,
};
use crate::{
    FilterAction, FilterError, TrustedHeaderMutation,
    factory::parse_filter_config,
    filter::{HttpFilter, HttpFilterContext},
};

// -----------------------------------------------------------------------------
// HeaderFilterConfig
// -----------------------------------------------------------------------------

/// Configuration for the header manipulation filter.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HeaderFilterConfig {
    /// Headers to append to the upstream request.
    #[serde(default)]
    pub(crate) request_add: Vec<HeaderPair>,

    /// Header names to remove from the upstream request.
    #[serde(default)]
    pub(crate) request_remove: Vec<String>,

    /// Headers to set on the upstream request (overwrites existing values).
    #[serde(default)]
    pub(crate) request_set: Vec<HeaderPair>,

    /// Headers to append to the downstream response.
    #[serde(default)]
    pub(crate) response_add: Vec<HeaderPair>,

    /// Header names to remove from the downstream response.
    #[serde(default)]
    pub(crate) response_remove: Vec<String>,

    /// Headers to set on the downstream response (overwrites existing values).
    #[serde(default)]
    pub(crate) response_set: Vec<HeaderPair>,
}

/// A name/value pair used in header add/set/remove config.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HeaderPair {
    /// Header field name.
    pub(crate) name: String,

    /// Header field value.
    pub(crate) value: String,
}

// -----------------------------------------------------------------------------
// HeaderFilter
// -----------------------------------------------------------------------------

/// Adds, sets, or removes headers on upstream requests and downstream
/// responses.
///
/// # YAML configuration
///
/// ```yaml
/// filter: headers
/// request_add:
///   - name: X-Forwarded-By
///     value: praxis
/// request_set:
///   - name: X-Custom-Auth
///     value: bearer-token
/// request_remove:
///   - X-Internal-Only
/// response_add:
///   - name: X-Frame-Options
///     value: DENY
/// response_remove:
///   - X-Backend-Server
/// response_set:
///   - name: Server
///     value: praxis
/// ```
///
/// # Example
///
/// ```ignore
/// use praxis_filter::HeaderFilter;
///
/// let yaml: serde_yaml::Value = serde_yaml::from_str(
///     r#"
/// response_set:
///   - name: Server
///     value: praxis
/// "#,
/// )
/// .unwrap();
/// let filter = HeaderFilter::from_config(&yaml).unwrap();
/// assert_eq!(filter.name(), "headers");
/// ```
pub struct HeaderFilter {
    /// Headers to append to the upstream request.
    pub(crate) request_add: Vec<(http::header::HeaderName, String)>,

    /// Pre-parsed header names to strip from the upstream request.
    pub(crate) request_remove: Vec<http::header::HeaderName>,

    /// Pre-parsed headers to overwrite on the upstream request.
    pub(crate) request_set: Vec<(http::header::HeaderName, http::header::HeaderValue)>,

    /// Pre-parsed headers to append to the downstream response.
    pub(crate) response_add: Vec<(http::header::HeaderName, http::header::HeaderValue)>,

    /// Pre-parsed header names to strip from the downstream response.
    pub(crate) response_remove: Vec<http::header::HeaderName>,

    /// Pre-parsed headers to overwrite on the downstream response.
    pub(crate) response_set: Vec<(http::header::HeaderName, http::header::HeaderValue)>,
}

impl HeaderFilter {
    /// Create a header filter from parsed YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if the YAML config is invalid.
    ///
    /// [`FilterError`]: crate::FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg: HeaderFilterConfig = parse_filter_config("headers", config)?;

        let request_add = parse_header_name_with_raw_value(cfg.request_add, "request_add")?;
        let request_remove = parse_header_names(cfg.request_remove, "request_remove")?;
        let request_set = parse_header_pairs(cfg.request_set, "request_set")?;
        let response_add = parse_header_pairs(cfg.response_add, "response_add")?;
        reject_response_hop_by_hop(&response_add, "response_add")?;
        let response_remove = parse_header_names(cfg.response_remove, "response_remove")?;
        let response_set = parse_header_pairs(cfg.response_set, "response_set")?;
        reject_response_hop_by_hop(&response_set, "response_set")?;

        Ok(Box::new(Self {
            request_add,
            request_remove,
            request_set,
            response_add,
            response_remove,
            response_set,
        }))
    }
}

#[async_trait]
impl HttpFilter for HeaderFilter {
    #[cfg(feature = "local-http")]
    fn local_http_compatibility(&self) -> crate::local_http::LocalCompatibility {
        crate::local_http::LocalCompatibility::Policy
    }

    fn name(&self) -> &'static str {
        "headers"
    }

    fn may_end_request(&self) -> bool {
        false
    }

    fn may_write_request_header(&self, name: &str) -> bool {
        self.request_remove
            .iter()
            .chain(self.request_set.iter().map(|(header, _)| header))
            .chain(self.request_add.iter().map(|(header, _)| header))
            .any(|header| header.as_str() == name)
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        for name in &self.request_remove {
            trace!(header = %name, "removing request header");
            ctx.request_header_mutations
                .push(TrustedHeaderMutation::Remove(name.clone()));
        }

        for (name, value) in &self.request_set {
            trace!(header = %name, "setting request header");
            ctx.request_header_mutations
                .push(TrustedHeaderMutation::Set(name.clone(), value.clone()));
        }

        for (name, value) in &self.request_add {
            trace!(header = %name, "adding request header");
            ctx.request_header_mutations
                .push(TrustedHeaderMutation::Add(name.clone(), value.clone()));
        }
        Ok(FilterAction::Continue)
    }

    async fn on_response(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let Some(resp) = ctx.response_header.as_mut() else {
            return Ok(FilterAction::Continue);
        };

        if !self.response_remove.is_empty() || !self.response_add.is_empty() || !self.response_set.is_empty() {
            ctx.response_headers_modified = true;
        }

        remove_headers(&mut resp.headers, &self.response_remove);
        append_headers(&mut resp.headers, &self.response_add);
        set_headers(&mut resp.headers, &self.response_set);

        #[cfg(feature = "local-http")]
        crate::local_http::record_response_header_effects(
            &mut ctx.extensions,
            self.response_remove
                .iter()
                .cloned()
                .chain(self.response_set.iter().map(|(name, _)| name.clone())),
        );

        Ok(FilterAction::Continue)
    }
}
