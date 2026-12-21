// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Deserialized YAML configuration types for the router filter.

use std::{collections::HashMap, sync::Arc};

use praxis_core::config::{PathMatch, Route};
use serde::Deserialize;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Default header name for the resolved JSON alias value.
#[cfg(feature = "router-json-aliases")]
pub(super) const DEFAULT_JSON_ALIAS_HEADER: &str = "X-Json-Alias";

/// Default maximum body bytes to buffer for JSON alias resolution.
#[cfg(feature = "router-json-aliases")]
pub(super) const DEFAULT_JSON_ALIAS_MAX_BODY_BYTES: usize = 10_485_760; // 10 MiB

/// Hard upper bound for `json_alias_max_body_bytes`.
#[cfg(feature = "router-json-aliases")]
pub(super) const MAX_JSON_ALIAS_BODY_BYTES: usize = 67_108_864; // 64 MiB

// -----------------------------------------------------------------------------
// RouterConfig
// -----------------------------------------------------------------------------

/// Deserialization wrapper for the router's YAML config.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RouterConfig {
    /// Reserved for the experimental, unimplemented JSON alias feature.
    ///
    /// Only present under the `router-json-aliases` feature, and even then
    /// it has no effect: any route setting `json_aliases` is rejected at
    /// startup. Default builds do not accept this key.
    #[cfg(feature = "router-json-aliases")]
    #[serde(default = "default_json_alias_header")]
    pub json_alias_header: String,

    /// Reserved for the experimental, unimplemented JSON alias feature.
    ///
    /// Only present under the `router-json-aliases` feature, and even then
    /// it has no effect: any route setting `json_aliases` is rejected at
    /// startup. Default builds do not accept this key.
    #[cfg(feature = "router-json-aliases")]
    #[serde(default = "default_json_alias_max_body_bytes")]
    pub json_alias_max_body_bytes: usize,

    /// Route table entries.
    #[serde(default)]
    pub routes: Vec<RouterRouteConfig>,

    /// Enable multi-level subdomain matching for wildcard hosts.
    ///
    /// When `false` (default), `*.example.com` matches only single-level
    /// subdomains like `foo.example.com`. When `true`, it also matches
    /// multi-level subdomains like `foo.bar.example.com` (suffix match).
    ///
    /// Some control planes (e.g. Kubernetes Gateway API) require this.
    #[serde(default)]
    pub multi_level_subdomain_matching: bool,
}

/// Router-owned route config so JSON body aliasing stays out of
/// [`praxis_core::config::Route`].
///
/// Deserializes via [`RouterRouteConfigRaw`], which spells out the
/// route fields instead of flattening [`Route`]: `#[serde(flatten)]`
/// is incompatible with `deny_unknown_fields`, and would silently
/// absorb typoed route keys.
///
/// [`praxis_core::config::Route`]: praxis_core::config::Route
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "RouterRouteConfigRaw")]
pub(super) struct RouterRouteConfig {
    /// Generic path, host, header, and cluster routing fields.
    pub route: Route,

    /// Not implemented. Setting this is rejected at startup.
    ///
    /// Body-field routing is not wired into the request path. Promote
    /// the value to a header with a classifier filter and match it via
    /// the route's `headers` field instead. Only present under the
    /// experimental `router-json-aliases` feature.
    #[cfg(feature = "router-json-aliases")]
    pub json_aliases: Option<Vec<JsonAlias>>,
}

impl From<Route> for RouterRouteConfig {
    fn from(route: Route) -> Self {
        Self {
            route,
            #[cfg(feature = "router-json-aliases")]
            json_aliases: None,
        }
    }
}

/// Raw deserialization target for [`RouterRouteConfig`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouterRouteConfigRaw {
    /// Exact path to match. Exactly one of `path` or `path_prefix`
    /// must be set.
    #[serde(default)]
    path: Option<String>,

    /// Path prefix to match; the longest matching prefix wins. Exactly
    /// one of `path` or `path_prefix` must be set.
    #[serde(default)]
    path_prefix: Option<String>,

    /// Name of the cluster to route matched requests to.
    cluster: Arc<str>,

    /// Request headers to match. All specified headers must be present
    /// with matching values (AND semantics, case-sensitive). Headers that
    /// earlier filters in the pipeline set, added, or removed are matched as
    /// those filters left them.
    #[serde(default)]
    headers: Option<HashMap<String, String>>,

    /// Host to match. If set, the route only applies to this host.
    #[serde(default)]
    host: Option<String>,

    /// Not implemented. Setting this is rejected at startup. Only present
    /// under the experimental `router-json-aliases` feature.
    #[cfg(feature = "router-json-aliases")]
    #[serde(default)]
    json_aliases: Option<Vec<JsonAlias>>,

    /// Optional per-route retry policy override.
    #[serde(default)]
    retry_policy: Option<praxis_core::config::RetryPolicy>,

    /// Optional per-route hedged-request policy.
    ///
    /// When `max_attempts` is greater than 1, an idempotent request buffers
    /// its body, races it across healthy endpoints in its cluster, and returns
    /// the first 2xx, 3xx, or 4xx response, cancelling the other attempts.
    /// `max_attempts` of 1, `CONNECT`, `Upgrade`, non-idempotent methods, and
    /// `application/grpc` requests keep a single upstream attempt. Absent means
    /// one upstream attempt. Rejected at load time without the
    /// `hedged-requests` feature.
    #[serde(default)]
    hedge_policy: Option<praxis_core::config::HedgePolicy>,
}

impl TryFrom<RouterRouteConfigRaw> for RouterRouteConfig {
    type Error = String;

    fn try_from(raw: RouterRouteConfigRaw) -> Result<Self, Self::Error> {
        let route = Route {
            path_match: PathMatch::from_parts(raw.path, raw.path_prefix)?,
            cluster: raw.cluster,
            headers: raw.headers,
            host: raw.host,
            retry_policy: raw.retry_policy,
            hedge_policy: raw.hedge_policy,
        };
        route.validate_semantics()?;
        Ok(Self {
            route,
            #[cfg(feature = "router-json-aliases")]
            json_aliases: raw.json_aliases,
        })
    }
}

/// JSON field alias rule scoped to a router route.
///
/// Parsed and shape-checked, but not applied: see
/// [`reject_unimplemented_json_aliases`].
///
/// [`reject_unimplemented_json_aliases`]: super::reject_unimplemented_json_aliases
#[cfg(feature = "router-json-aliases")]
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JsonAlias {
    /// Request JSON field whose string value is compared with `pattern`.
    pub field: String,

    /// Exact or single-wildcard pattern for the configured field value.
    #[serde(rename = "match")]
    pub pattern: String,

    /// Replacement value; omitted aliases preserve the original value.
    #[serde(default)]
    pub target: Option<String>,
}

/// Serde default for [`RouterConfig::json_alias_header`].
#[cfg(feature = "router-json-aliases")]
fn default_json_alias_header() -> String {
    DEFAULT_JSON_ALIAS_HEADER.to_owned()
}

/// Serde default for [`RouterConfig::json_alias_max_body_bytes`].
#[cfg(feature = "router-json-aliases")]
fn default_json_alias_max_body_bytes() -> usize {
    DEFAULT_JSON_ALIAS_MAX_BODY_BYTES
}
