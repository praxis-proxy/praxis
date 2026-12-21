// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Path-prefix and host-header routing filter.
//!
//! The router performs runtime routing: for each request it selects an
//! upstream cluster by matching path prefix, host, and headers. This
//! decides *where* a request goes, distinct from pipelining, which
//! decides *what* processing it receives. In the classify-route-branch
//! pattern, classifier filters promote facts to internal `x-praxis-*`
//! headers and the router matches those headers, alongside path and
//! host, to choose a cluster.

mod config;
#[cfg(feature = "router-json-aliases")]
mod json_alias;
mod matching;

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cast_precision_loss,
    reason = "tests"
)]
mod tests;

use std::sync::Arc;

use async_trait::async_trait;
use http::header::HeaderName;
use praxis_core::config::{PathMatch, Route};
use tracing::{debug, info, trace, warn};

#[cfg(feature = "router-json-aliases")]
use self::config::{
    DEFAULT_JSON_ALIAS_HEADER, DEFAULT_JSON_ALIAS_MAX_BODY_BYTES, JsonAlias, MAX_JSON_ALIAS_BODY_BYTES,
};
use self::{
    config::{RouterConfig, RouterRouteConfig},
    matching::{PendingRouteHeaders, RouteHeaderSource, route_matches_request, route_path_len, update_best_match},
};
#[cfg(feature = "upstream-binding")]
use crate::pipeline::catalog::ClusterApplicationCatalog;
use crate::{
    FilterError,
    actions::{FilterAction, Rejection},
    filter::{HttpFilter, HttpFilterContext},
};

// -----------------------------------------------------------------------------
// RouterFilter
// -----------------------------------------------------------------------------

/// Routes requests to clusters based on path prefix and host header.
///
/// If a preceding filter (such as `path_rewrite` or `url_rewrite`) has
/// set [`rewritten_path`], the router matches against the rewritten
/// path. Otherwise, it uses the original request path.
///
/// Sets `ctx.cluster` for downstream filters but does not pick an
/// endpoint or forward the request. The `load_balancer` filter reads
/// `ctx.cluster` to select an endpoint.
///
/// Longest prefix wins. Routes without `host` match any host. Header
/// restrictions use AND semantics with case-sensitive matching.
///
/// Header restrictions see the request as earlier filters in the pipeline
/// left it: a header they set or added matches by its new value, and one
/// they removed no longer matches, so a classifier can promote a fact to an
/// `x-praxis-*` header and route on it. A routed header that earlier filters
/// gave two different values fails the request instead of routing on a
/// guess. `host` is always read from the request as received.
///
/// # YAML configuration
///
/// ```yaml
/// filter: router
/// routes:
///   - path_prefix: "/"
///     cluster: default
/// ```
///
/// # Example
///
/// ```
/// use praxis_filter::RouterFilter;
///
/// let yaml: serde_yaml::Value = serde_yaml::from_str(
///     r#"
/// routes:
///   - path_prefix: "/"
///     cluster: default
/// "#,
/// )
/// .unwrap();
/// let filter = RouterFilter::from_config(&yaml).unwrap();
/// assert_eq!(filter.name(), "router");
/// ```
///
/// [`rewritten_path`]: crate::HttpFilterContext::rewritten_path
#[derive(Debug)]
pub struct RouterFilter {
    /// The pipeline's cluster catalog, present only when the pipeline has a
    /// bound-upstream observer or consumer. Its presence is what makes this
    /// router publish the logical binding.
    #[cfg(feature = "upstream-binding")]
    binding_catalog: Option<Arc<ClusterApplicationCatalog>>,

    /// Distinct header names the routes' `headers` predicates match on,
    /// resolved against pending header mutations once per request.
    header_names: Vec<HeaderName>,

    /// Enable multi-level subdomain matching for wildcard hosts.
    multi_level_subdomain_matching: bool,

    /// Ordered route table with pre-computed wildcard suffixes.
    routes: Vec<ResolvedRoute>,
}

/// A route paired with its pre-lowercased wildcard suffix (if any).
#[derive(Debug)]
struct ResolvedRoute {
    /// The original route configuration.
    route: Route,

    /// Pre-computed `route` label (Exact: bare path; Prefix: `path*`).
    metrics_label: ::metrics::SharedString,
    /// For wildcard hosts (e.g. `*.example.com`), the pre-lowercased
    /// suffix with leading dot: `.example.com`. `None` for exact hosts
    /// or routes without a host constraint.
    wildcard_suffix: Option<String>,
    /// The route's retry policy, pre-wrapped in an `Arc` at build time.
    retry_policy: Option<Arc<praxis_core::config::RetryPolicy>>,

    /// The route's hedge policy, pre-wrapped so every request shares its budget.
    hedge_policy: Option<Arc<praxis_core::config::HedgePolicy>>,
}

impl RouterFilter {
    /// Create a router from a list of routes with default alias options.
    ///
    /// Path prefix matching uses segment-boundary semantics per Gateway API:
    /// `/api` matches `/api`, `/api/`, `/api/v1` but NOT `/apikeys`.
    /// Trailing slashes on prefixes are ignored (`/api` is equivalent to `/api/`).
    ///
    /// ```
    /// use praxis_core::config::{PathMatch, Route};
    /// use praxis_filter::RouterFilter;
    ///
    /// let router = RouterFilter::new(vec![
    ///     Route {
    ///         path_match: PathMatch::Prefix {
    ///             path_prefix: "/".to_owned(),
    ///         },
    ///         host: None,
    ///         headers: None,
    ///         cluster: "default".into(),
    ///         retry_policy: None,
    ///         hedge_policy: None,
    ///     },
    ///     Route {
    ///         path_match: PathMatch::Prefix {
    ///             path_prefix: "/api".to_owned(),
    ///         },
    ///         host: None,
    ///         headers: None,
    ///         cluster: "api".into(),
    ///         retry_policy: None,
    ///         hedge_policy: None,
    ///     },
    /// ])
    /// .unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if alias configuration is invalid.
    ///
    /// [`FilterError`]: crate::FilterError
    #[expect(clippy::allow_attributes, reason = "feature-conditional lint")]
    #[allow(
        clippy::unnecessary_wraps,
        reason = "returns Result when router-json-aliases feature is enabled"
    )]
    pub fn new(routes: Vec<Route>) -> Result<Self, FilterError> {
        let routes: Vec<RouterRouteConfig> = routes.into_iter().map(RouterRouteConfig::from).collect();
        #[cfg(feature = "router-json-aliases")]
        let router = Self::with_alias_options(routes, DEFAULT_JSON_ALIAS_HEADER, DEFAULT_JSON_ALIAS_MAX_BODY_BYTES)?;
        #[cfg(not(feature = "router-json-aliases"))]
        let router = Self::build(routes);
        Ok(router)
    }

    /// Build the router from route configs (no JSON-alias handling).
    fn build(routes: Vec<RouterRouteConfig>) -> Self {
        let mut routes = routes;
        sort_routes(&mut routes);

        for r in &routes {
            if r.route.retry_policy.is_some() {
                info!(
                    cluster = %r.route.cluster,
                    "route-level retry_policy overrides cluster-level policy"
                );
            }
        }

        let resolved = resolve_routes(routes);
        debug!(routes = resolved.len(), "router initialized");
        Self {
            #[cfg(feature = "upstream-binding")]
            binding_catalog: None,
            header_names: route_header_names(&resolved),
            multi_level_subdomain_matching: false,
            routes: resolved,
        }
    }

    /// Create a router with explicit alias options.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if route or alias configuration is invalid.
    #[cfg(feature = "router-json-aliases")]
    fn with_alias_options(
        routes: Vec<RouterRouteConfig>,
        json_alias_header: &str,
        json_alias_max_body_bytes: usize,
    ) -> Result<Self, FilterError> {
        validate_json_aliases(&routes)?;
        let _json_alias_header = parse_json_alias_header(json_alias_header)?;
        validate_alias_options(&routes, json_alias_max_body_bytes)?;
        reject_unimplemented_json_aliases(&routes)?;
        Ok(Self::build(routes))
    }

    /// Enable multi-level subdomain matching for wildcard hosts.
    ///
    /// By default, `*.example.com` matches only `foo.example.com`.
    /// When enabled, it also matches `foo.bar.example.com` (suffix
    /// match), as required by Gateway API.
    #[must_use]
    pub fn with_multi_level_subdomain_matching(mut self, enabled: bool) -> Self {
        self.multi_level_subdomain_matching = enabled;
        self
    }

    /// Create a router from parsed YAML config.
    ///
    /// # Errors
    ///
    /// Returns [`FilterError`] if route YAML is invalid or routes fail
    /// validation, including header keys that are not valid HTTP field
    /// names and hosts with a port or a non-leading `*`.
    ///
    /// [`FilterError`]: crate::FilterError
    pub fn from_config(config: &serde_yaml::Value) -> Result<Box<dyn HttpFilter>, FilterError> {
        let cfg: RouterConfig = crate::parse_filter_config("router", config)?;
        if cfg.routes.is_empty() {
            return Err("router: 'routes' is empty; every request would fail with 404".into());
        }
        for r in &cfg.routes {
            validate_route_match(&r.route)?;
        }
        #[cfg(feature = "router-json-aliases")]
        let router = Self::with_alias_options(cfg.routes, &cfg.json_alias_header, cfg.json_alias_max_body_bytes)?
            .with_multi_level_subdomain_matching(cfg.multi_level_subdomain_matching);
        #[cfg(not(feature = "router-json-aliases"))]
        let router = Self::build(cfg.routes).with_multi_level_subdomain_matching(cfg.multi_level_subdomain_matching);
        Ok(Box::new(router))
    }

    /// Find the best matching route for the given path, host, and headers.
    ///
    /// When multiple routes share the same prefix length, the route with
    /// more constraints (host presence + header count) wins.
    fn match_route<S: RouteHeaderSource>(
        &self,
        path: &str,
        host: Option<&str>,
        req_headers: &S,
    ) -> Option<&ResolvedRoute> {
        let mut best: Option<(matching::Specificity, &ResolvedRoute)> = None;

        let mut remaining = self.routes.iter();
        while let Some(resolved) = remaining.next() {
            if !route_matches_request(resolved, path, host, req_headers, self.multi_level_subdomain_matching) {
                continue;
            }

            // For an empty path, a length-one catch-all can precede a length-zero exact match.
            if best.is_none() && !path.is_empty() {
                remaining = same_length_suffix(remaining.as_slice(), route_path_len(&resolved.route)).iter();
            }
            best = update_best_resolved(best, resolved);
        }

        best.map(|(_, r)| r)
    }

    /// Apply a matched route to the request context: record metrics, select the
    /// cluster, own the route-level retry override, and publish the logical
    /// binding.
    ///
    /// The retry override is always reset for the matched route so a re-route
    /// cannot inherit a policy the newly matched route did not declare.
    ///
    /// Publishing resolves the cluster's application metadata through the
    /// pipeline catalog. The pipeline freezes the binding as soon as the first
    /// router publishes it, so a later router, or this one run again by a
    /// `ReEnter` loop, may only republish the same cluster; retargeting to a
    /// different cluster fails closed. Valid configurations never hit that case
    /// (validation allows one binding router and no `ReEnter` back over it), so
    /// treat it as an internal error.
    #[cfg_attr(
        not(feature = "upstream-binding"),
        expect(clippy::unused_self, reason = "only the binding catalog needs self")
    )]
    fn apply_matched_route(&self, ctx: &mut HttpFilterContext<'_>, resolved: &ResolvedRoute) -> FilterAction {
        #[cfg(feature = "upstream-binding")]
        if let Some(catalog) = &self.binding_catalog
            && let Err(frozen) = ctx.bind_upstream(Arc::clone(&resolved.route.cluster), catalog)
        {
            warn!(
                frozen = %frozen.frozen,
                attempted = %frozen.attempted,
                "router attempted to rebind a frozen logical upstream; failing closed",
            );
            return FilterAction::Reject(Rejection::status(500));
        }
        let cluster = match effective_cluster(ctx, &resolved.route.cluster) {
            Ok(cluster) => cluster,
            Err(rejection) => return FilterAction::Reject(rejection),
        };
        ctx.metrics_route = Some(resolved.metrics_label.clone());
        ctx.cluster = Some(cluster);
        ctx.route_retry_policy = resolved.retry_policy.as_ref().map(Arc::clone);
        ctx.hedge_policy = resolved.hedge_policy.as_ref().map(Arc::clone);
        FilterAction::Continue
    }
}

/// The cluster that serves a request matched to `routed`.
///
/// A branch can run the router again after a failover, with the backup's
/// address already selected. The backup keeps serving its own route. A route to
/// any other cluster is refused: later filters would act for that cluster, and
/// `credential_injection` would send its secret to the backup.
fn effective_cluster(ctx: &HttpFilterContext<'_>, routed: &Arc<str>) -> Result<Arc<str>, Rejection> {
    let failover = ctx
        .extensions
        .get::<crate::extensions::FailoverOrigin>()
        .filter(|_| ctx.upstream.is_some());
    match failover {
        None => Ok(Arc::clone(routed)),
        Some(origin) if [&origin.routed, &origin.fallback].contains(&routed) => Ok(Arc::clone(&origin.fallback)),
        Some(origin) => {
            warn!(
                fallback = %origin.fallback,
                attempted = %routed,
                "request failed over and was then routed to another cluster; refusing it",
            );
            Err(Rejection::status(503).with_body("cluster unavailable"))
        },
    }
}

/// Prefer the more-specific resolved route (same rules as [`update_best_match`]).
fn update_best_resolved<'a>(
    best: Option<(matching::Specificity, &'a ResolvedRoute)>,
    candidate: &'a ResolvedRoute,
) -> Option<(matching::Specificity, &'a ResolvedRoute)> {
    let updated = update_best_match(best.map(|(s, r)| (s, &r.route)), &candidate.route);
    match (updated, best) {
        (None, _) => None,
        (Some((spec, route)), Some((_, prev))) if std::ptr::eq(route, &prev.route) => Some((spec, prev)),
        (Some((spec, _)), _) => Some((spec, candidate)),
    }
}

/// Equal-length peers may still win on exactness or constraints. All shorter routes follow them.
fn same_length_suffix(suffix: &[ResolvedRoute], length: usize) -> &[ResolvedRoute] {
    let same_length = |next: &ResolvedRoute| route_path_len(&next.route) == length;
    if !suffix.first().is_some_and(same_length) {
        return &[];
    }
    let end = suffix.partition_point(same_length);
    suffix.split_at(end).0
}

/// Sort routes by descending effective length, with exact paths first within each length.
fn sort_routes(routes: &mut [RouterRouteConfig]) {
    routes.sort_by(|a, b| {
        let a_len = route_path_len(&a.route);
        let b_len = route_path_len(&b.route);
        b_len.cmp(&a_len).then_with(|| {
            let a_exact = u8::from(a.route.path_match.is_exact());
            let b_exact = u8::from(b.route.path_match.is_exact());
            b_exact.cmp(&a_exact)
        })
    });
}

/// Validates JSON alias configuration on all routes.
#[cfg(feature = "router-json-aliases")]
fn validate_json_aliases(routes: &[RouterRouteConfig]) -> Result<(), FilterError> {
    for route_config in routes {
        let route = &route_config.route;
        let Some(aliases) = &route_config.json_aliases else {
            continue;
        };
        if aliases.is_empty() {
            return Err(format!(
                "router: json_aliases for cluster '{}' must not be empty (omit the key instead)",
                route.cluster,
            )
            .into());
        }
        for alias in aliases {
            validate_single_alias(alias, &route.cluster)?;
        }
    }
    Ok(())
}

/// Validates a single JSON alias field, pattern, and target.
#[cfg(feature = "router-json-aliases")]
fn validate_single_alias(alias: &JsonAlias, cluster: &str) -> Result<(), FilterError> {
    if alias.field.is_empty() {
        return Err(format!("router: json alias field for cluster '{cluster}' must not be empty").into());
    }
    if alias.pattern.is_empty() {
        return Err(format!("router: json alias match pattern for cluster '{cluster}' must not be empty").into());
    }
    if alias.pattern.chars().filter(|&c| c == '*').count() > 1 {
        return Err(format!(
            "router: json alias pattern '{}' for cluster '{cluster}' must contain at most one '*'",
            alias.pattern,
        )
        .into());
    }
    if alias.target.as_ref().is_some_and(String::is_empty) {
        return Err(format!(
            "router: json alias target for pattern '{}' in cluster '{cluster}' \
             must not be empty (omit the key to preserve the original value)",
            alias.pattern,
        )
        .into());
    }
    Ok(())
}

/// Parsed unconditionally so an invalid name fails at construction, not at
/// request time when alias validation may have been skipped (no alias routes).
#[cfg(feature = "router-json-aliases")]
fn parse_json_alias_header(json_alias_header: &str) -> Result<HeaderName, FilterError> {
    HeaderName::from_bytes(json_alias_header.as_bytes()).map_err(|e| {
        format!("router: json_alias_header '{json_alias_header}' is not a valid HTTP header name: {e}").into()
    })
}

/// Rejects `json_aliases`, which the schema accepts but the request
/// path never consults.
///
/// The alias config is parsed, shape-checked, and stored, but
/// [`RouterFilter::on_request`] matches on path, host, and headers
/// only — nothing reads the aliases, and no body is buffered to
/// evaluate them against. Accepting the key would leave an operator
/// believing traffic is being split on a JSON field when every request
/// is in fact routed by path alone, which is precisely the kind of
/// silent divergence a proxy must not have.
///
/// Failing at construction turns that into a startup error. The
/// groundwork (`json_alias` matching, shape validation) is left in
/// place; wiring the feature up means deleting this check, not
/// rebuilding it.
#[cfg(feature = "router-json-aliases")]
fn reject_unimplemented_json_aliases(routes: &[RouterRouteConfig]) -> Result<(), FilterError> {
    let Some(route_config) = routes.iter().find(|r| r.json_aliases.is_some()) else {
        return Ok(());
    };
    Err(format!(
        "router: json_aliases (cluster '{}') is accepted by the config schema but is not applied \
         to routing decisions, so it would silently have no effect. Remove it. To route on a \
         request body field, use a classifier filter to promote the value to a header and match \
         that header with the route's `headers` field.",
        route_config.route.cluster,
    )
    .into())
}

/// Validates global alias options when alias routes exist.
#[cfg(feature = "router-json-aliases")]
fn validate_alias_options(routes: &[RouterRouteConfig], max_bytes: usize) -> Result<(), FilterError> {
    let has_aliases = routes.iter().any(|r| r.json_aliases.is_some());
    if !has_aliases {
        return Ok(());
    }
    if max_bytes == 0 {
        return Err("router: json_alias_max_body_bytes must be greater than 0".into());
    }
    if max_bytes > MAX_JSON_ALIAS_BODY_BYTES {
        return Err(format!(
            "router: json_alias_max_body_bytes must be <= {MAX_JSON_ALIAS_BODY_BYTES} bytes (got {max_bytes})",
        )
        .into());
    }
    Ok(())
}

/// Validate a route's host and header constraints.
///
/// Header keys must be valid HTTP field names, otherwise the route
/// could never match. Hosts are compared after the request port is
/// stripped, so a host with a port (including `[::1]:8080`) or a `*`
/// anywhere but a leading `*.` would never match.
///
/// # Errors
///
/// Returns [`FilterError`] naming the offending host or header key.
fn validate_route_match(route: &Route) -> Result<(), FilterError> {
    if let Some(host) = &route.host {
        let has_port = crate::builtins::http::traffic_management::strip_port(host) != host;
        let bad_wildcard = host.strip_prefix("*.").unwrap_or(host).contains('*');
        if has_port || bad_wildcard {
            return Err(format!(
                "router: route host '{host}' must be a hostname without a port; \
                 '*' is only allowed as a leading '*.'"
            )
            .into());
        }
    }
    for key in route.headers.iter().flat_map(std::collections::HashMap::keys) {
        HeaderName::from_bytes(key.as_bytes())
            .map_err(|e| format!("router: route header key '{key}' is not a valid header name: {e}"))?;
    }
    Ok(())
}

/// Converts raw routes into resolved routes with pre-computed labels/suffixes.
fn resolve_routes(routes: Vec<RouterRouteConfig>) -> Vec<ResolvedRoute> {
    routes
        .into_iter()
        .map(|route_config| {
            let route = route_config.route;
            let metrics_label = path_match_metrics_label(&route.path_match);
            let wildcard_suffix = route.host.as_ref().and_then(|h| h.strip_prefix("*.")).map(|suffix| {
                let lower = suffix.strip_suffix('.').unwrap_or(suffix).to_ascii_lowercase();
                format!(".{lower}")
            });
            let retry_policy = route.retry_policy.clone().map(Arc::new);
            let hedge_policy = route.hedge_policy.clone().map(Arc::new);
            ResolvedRoute {
                route,
                metrics_label,
                wildcard_suffix,
                retry_policy,
                hedge_policy,
            }
        })
        .collect()
}

/// Distinct header names any route's `headers` predicate matches on.
///
/// Config loading rejects names that do not parse ([`validate_route_match`]),
/// but [`RouterFilter::new`] does not, so such a name is left out here: it can
/// never match a real header, so it has no pending state worth resolving.
fn route_header_names(routes: &[ResolvedRoute]) -> Vec<HeaderName> {
    let mut names: Vec<HeaderName> = routes
        .iter()
        .filter_map(|resolved| resolved.route.headers.as_ref())
        .flat_map(|headers| headers.keys())
        .filter_map(|name| HeaderName::from_bytes(name.as_bytes()).ok())
        .collect();
    names.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
    names.dedup();
    names
}

/// Exact → bare path; Prefix → `path*`.
///
/// Labels are interned to `&'static str` so they can be shared across
/// requests and reloads.
fn path_match_metrics_label(path_match: &PathMatch) -> ::metrics::SharedString {
    match path_match {
        PathMatch::Exact { path } => ::metrics::SharedString::const_str(intern_route_label(path)),
        PathMatch::Prefix { path_prefix } => {
            ::metrics::SharedString::const_str(intern_route_label(&format!("{path_prefix}*")))
        },
    }
}

/// Process-global route-label intern table.
///
/// Entries deliberately leak: the set is bounded by the distinct route
/// labels ever configured, and looking up before leaking keeps reloads
/// of unchanged labels from leaking twice.
static ROUTE_LABELS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<&'static str>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

/// Intern `label`, returning a `'static` copy shared across reloads.
#[expect(clippy::expect_used, reason = "poisoned mutex is unrecoverable")]
fn intern_route_label(label: &str) -> &'static str {
    let mut labels = ROUTE_LABELS.lock().expect("route label intern lock poisoned");
    if let Some(existing) = labels.get(label) {
        return existing;
    }
    let leaked: &'static str = Box::leak(label.to_owned().into_boxed_str());
    labels.insert(leaked);
    leaked
}

#[async_trait]
impl HttpFilter for RouterFilter {
    fn name(&self) -> &'static str {
        "router"
    }

    fn selects_cluster(&self) -> bool {
        true
    }

    fn selected_clusters(&self) -> Vec<String> {
        self.routes
            .iter()
            .map(|route| route.route.cluster.to_string())
            .collect()
    }

    #[cfg(feature = "upstream-binding")]
    fn binds_upstream(&self) -> bool {
        self.binding_catalog.is_some()
    }

    #[cfg(feature = "upstream-binding")]
    fn enable_upstream_binding(&mut self, catalog: Arc<ClusterApplicationCatalog>) {
        self.binding_catalog = Some(catalog);
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        // Match on the path only, excluding any query string. A preceding
        // path_rewrite/url_rewrite stores "<path>?<query>" in rewritten_path,
        // so matching it verbatim would make exact and boundary-prefix routes
        // miss any query-bearing request (and silently divert it to a
        // catch-all). ctx.request.uri.path() already excludes the query, so
        // the no-rewrite branch is unaffected. rewritten_path itself is left
        // intact for upstream forwarding.
        let raw_path = ctx.rewritten_path.as_deref().unwrap_or_else(|| ctx.request.uri.path());
        let path = raw_path.split('?').next().unwrap_or(raw_path);
        let host = ctx
            .request
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| ctx.request.uri.authority().map(http::uri::Authority::as_str));

        let headers = PendingRouteHeaders::resolve(&self.header_names, ctx)?;

        trace!(path = %path, host = host.unwrap_or(""), "matching route");
        let Some(resolved) = self.match_route(path, host, &headers) else {
            debug!(path = %path, "no route matched");
            return Ok(FilterAction::Reject(Rejection::status(404)));
        };
        debug!(path = %path, cluster = %resolved.route.cluster, "route matched");
        Ok(self.apply_matched_route(ctx, resolved))
    }
}
