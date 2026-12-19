// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Tests for the router filter.

use std::{borrow::Cow, collections::HashMap};

use http::{HeaderMap, HeaderValue, header::HeaderName};
use praxis_core::config::{PathMatch, Route};

#[cfg(feature = "router-json-aliases")]
use super::config::{JsonAlias, RouterConfig, RouterRouteConfig};
use super::{
    ResolvedRoute, RouterFilter,
    matching::{route_matches_request, update_best_match},
};
use crate::{FilterAction, filter::HttpFilter as _};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn match_root() {
    let router = make_router(vec![prefix_route("/", "default")]);
    let route = router.match_route("/anything", None, &HeaderMap::new()).unwrap();
    assert_eq!(&*route.route.cluster, "default", "root prefix should match any path");
}

#[test]
fn longest_prefix_wins() {
    let router = make_router(vec![prefix_route("/", "default"), prefix_route("/api/", "api")]);

    let route = router.match_route("/api/users", None, &HeaderMap::new()).unwrap();
    assert_eq!(&*route.route.cluster, "api", "longer /api/ prefix should win");

    let route = router.match_route("/static/main.js", None, &HeaderMap::new()).unwrap();
    assert_eq!(
        &*route.route.cluster, "default",
        "non-api path should fall back to root"
    );
}

#[test]
fn host_filtering() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: Some("api.example.com".to_owned()),
            headers: None,
            cluster: "api".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        prefix_route("/", "default"),
    ]);

    let route = router
        .match_route("/", Some("api.example.com"), &HeaderMap::new())
        .unwrap();
    assert_eq!(
        &*route.route.cluster, "api",
        "matching host should select host-specific route"
    );

    let route = router
        .match_route("/", Some("other.example.com"), &HeaderMap::new())
        .unwrap();
    assert_eq!(
        &*route.route.cluster, "default",
        "non-matching host should fall back to default"
    );
}

#[test]
fn host_with_port() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("api.example.com".to_owned()),
        headers: None,
        cluster: "api".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let route = router
        .match_route("/", Some("api.example.com:8080"), &HeaderMap::new())
        .unwrap();
    assert_eq!(
        &*route.route.cluster, "api",
        "host with port should match after stripping port"
    );
}

#[test]
fn no_match() {
    let router = make_router(vec![prefix_route("/api/", "api")]);
    assert!(
        router.match_route("/other", None, &HeaderMap::new()).is_none(),
        "non-matching prefix should return None"
    );
}

#[test]
fn no_match_wrong_host() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("api.example.com".to_owned()),
        headers: None,
        cluster: "api".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);
    assert!(
        router.match_route("/", Some("other.com"), &HeaderMap::new()).is_none(),
        "wrong host should return no match"
    );
}

#[test]
fn from_config_parses_routes() {
    let yaml = serde_yaml::from_str::<serde_yaml::Value>(
        r#"
            routes:
              - path_prefix: "/api/"
                cluster: "api"
              - path_prefix: "/"
                cluster: "default"
            "#,
    )
    .unwrap();

    let filter = RouterFilter::from_config(&yaml).unwrap();

    assert_eq!(filter.name(), "router", "filter name should be router");
}

#[test]
fn selected_clusters_reports_route_targets() {
    let router = make_router(vec![prefix_route("/api/", "api"), prefix_route("/", "default")]);
    assert!(router.selects_cluster(), "router should declare cluster selection");
    assert_eq!(
        router.selected_clusters(),
        vec!["api".to_owned(), "default".to_owned()],
        "router should report route target clusters"
    );
}

#[test]
fn empty_route_table_still_declares_cluster_selection() {
    let router = make_router(vec![]);
    assert!(
        router.selects_cluster(),
        "router should declare cluster selection even with no routes"
    );
    assert!(
        router.selected_clusters().is_empty(),
        "empty router should report no configured target clusters"
    );
}

#[test]
fn from_config_empty_routes_rejected() {
    let yaml = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());

    let Err(err) = RouterFilter::from_config(&yaml) else {
        panic!("empty routes must be rejected");
    };

    assert!(
        err.to_string().contains("empty"),
        "an empty route table can match nothing and must be rejected, got: {err}"
    );
}

#[test]
fn from_config_rejects_invalid_header_key() -> Result<(), serde_yaml::Error> {
    let yaml: serde_yaml::Value =
        serde_yaml::from_str("routes:\n  - path_prefix: /\n    headers:\n      \"bad key\": v\n    cluster: a\n")?;
    assert!(
        RouterFilter::from_config(&yaml).is_err(),
        "header key with a space should be rejected"
    );
    Ok(())
}

#[test]
fn from_config_rejects_host_with_port() -> Result<(), serde_yaml::Error> {
    let yaml: serde_yaml::Value =
        serde_yaml::from_str("routes:\n  - path_prefix: /\n    host: \"a.com:8080\"\n    cluster: a\n")?;
    assert!(
        RouterFilter::from_config(&yaml).is_err(),
        "route host with a port can never match and should be rejected"
    );
    Ok(())
}

#[test]
fn from_config_rejects_bracketed_ipv6_host_with_port() -> Result<(), serde_yaml::Error> {
    let yaml: serde_yaml::Value =
        serde_yaml::from_str("routes:\n  - path_prefix: /\n    host: \"[::1]:8080\"\n    cluster: a\n")?;
    assert!(
        RouterFilter::from_config(&yaml).is_err(),
        "bracketed IPv6 route host with a port can never match and should be rejected"
    );
    Ok(())
}

#[test]
fn from_config_rejects_inner_wildcard_host() -> Result<(), serde_yaml::Error> {
    let yaml: serde_yaml::Value =
        serde_yaml::from_str("routes:\n  - path_prefix: /\n    host: \"a.*.com\"\n    cluster: a\n")?;
    assert!(
        RouterFilter::from_config(&yaml).is_err(),
        "non-leading wildcard host should be rejected"
    );
    Ok(())
}

#[test]
fn from_config_accepts_wildcard_and_ipv6_hosts() -> Result<(), crate::FilterError> {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        "routes:\n  - path_prefix: /\n    host: \"*.example.com\"\n    cluster: a\n  - path_prefix: /v6\n    host: \"[::1]\"\n    cluster: b\n",
    )?;
    let filter = RouterFilter::from_config(&yaml)?;
    assert_eq!(
        filter.name(),
        "router",
        "leading wildcard and IPv6 hosts should be accepted"
    );
    Ok(())
}

#[test]
fn from_config_rejects_route_retry_timeout_of_zero() {
    let yaml = serde_yaml::from_str::<serde_yaml::Value>(
        r#"
            routes:
              - path_prefix: "/api"
                cluster: "backend"
                retry_policy:
                  per_try_timeout_ms: 0
            "#,
    )
    .unwrap();

    let Err(err) = RouterFilter::from_config(&yaml) else {
        panic!("a route retry per_try_timeout_ms of 0 must be rejected at config load, like a cluster policy");
    };
    assert!(
        err.to_string().contains("per_try_timeout_ms"),
        "error should name the offending field, got: {err}"
    );
}

#[test]
fn from_config_rejects_route_retry_timeout_over_ceiling() {
    let yaml = serde_yaml::from_str::<serde_yaml::Value>(
        r#"
            routes:
              - path_prefix: "/api"
                cluster: "backend"
                retry_policy:
                  request_timeout_ms: 3600001
            "#,
    )
    .unwrap();

    let Err(err) = RouterFilter::from_config(&yaml) else {
        panic!("a route retry request_timeout_ms over the 1h ceiling must be rejected");
    };
    assert!(
        err.to_string().contains("request_timeout_ms") || err.to_string().contains("maximum"),
        "error should reference the over-ceiling timeout, got: {err}"
    );
}

#[test]
fn from_config_accepts_valid_route_retry_timeouts() {
    let yaml = serde_yaml::from_str::<serde_yaml::Value>(
        r#"
            routes:
              - path_prefix: "/api"
                cluster: "backend"
                retry_policy:
                  per_try_timeout_ms: 1000
                  request_timeout_ms: 5000
            "#,
    )
    .unwrap();
    let filter = RouterFilter::from_config(&yaml).expect("valid route retry timeouts must parse");
    assert_eq!(
        filter.name(),
        "router",
        "valid route retry timeouts should build a router"
    );
}

#[tokio::test]
async fn on_request_sets_cluster_on_match() {
    let router = make_router(vec![prefix_route("/", "default")]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let action = router.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "matched route should continue"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("default"),
        "cluster should be set to matched route"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn on_request_publishes_name_only_binding_with_empty_catalog() {
    let router = make_router(vec![prefix_route("/", "default")]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.bound_cluster(),
        Some("default"),
        "matching a route must publish the logical binding"
    );
    assert_eq!(
        ctx.bound_application_protocol(),
        None,
        "a cluster the catalog does not declare binds without a protocol"
    );
    assert_eq!(
        ctx.bound_application_provider(),
        None,
        "a cluster the catalog does not declare binds without a provider"
    );
}

#[tokio::test]
async fn router_without_pipeline_binding_opt_in_skips_logical_publication() {
    let router = RouterFilter::new(vec![prefix_route("/", "default")]).unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let action = router.on_request(&mut ctx).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "a matching route should continue the pipeline: {action:?}"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("default"),
        "the router should still select the physical cluster without the binding opt-in"
    );
    assert!(
        ctx.bound_cluster().is_none(),
        "an ordinary router pipeline must not pay for or expose logical binding"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn on_request_resolves_binding_metadata_from_catalog() {
    use std::sync::Arc;

    use crate::pipeline::catalog::{ClusterApplicationMetadata, ClusterMetadataDeclaration, build_catalog};

    let (catalog, conflicts) = build_catalog([ClusterMetadataDeclaration {
        name: Arc::from("inference"),
        metadata: ClusterApplicationMetadata::new(Some(Arc::from("openai_responses")), Some(Arc::from("openai"))),
    }]);
    assert!(conflicts.is_empty(), "a single declaration cannot conflict");
    let mut router = RouterFilter::new(vec![prefix_route("/", "inference")]).unwrap();
    router.enable_upstream_binding(Arc::new(catalog));
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.bound_cluster(),
        Some("inference"),
        "the binding names the matched cluster"
    );
    assert_eq!(
        ctx.bound_application_protocol(),
        Some("openai_responses"),
        "the binding resolves the cluster's protocol from the catalog"
    );
    assert_eq!(
        ctx.bound_application_provider(),
        Some("openai"),
        "the binding resolves the cluster's provider from the catalog"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn on_request_catalog_miss_publishes_name_only_binding() {
    use std::sync::Arc;

    use crate::pipeline::catalog::{ClusterApplicationMetadata, ClusterMetadataDeclaration, build_catalog};

    let (catalog, _) = build_catalog([ClusterMetadataDeclaration {
        name: Arc::from("declared"),
        metadata: ClusterApplicationMetadata::new(Some(Arc::from("openai_responses")), None),
    }]);
    let mut router = RouterFilter::new(vec![prefix_route("/", "not-declared")]).unwrap();
    router.enable_upstream_binding(Arc::new(catalog));
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.bound_cluster(),
        Some("not-declared"),
        "a catalog miss still binds the matched cluster name"
    );
    assert_eq!(
        ctx.bound_application_protocol(),
        None,
        "a catalog miss must not borrow another cluster's protocol"
    );
    assert_eq!(
        ctx.bound_application_provider(),
        None,
        "a catalog miss binds without a provider"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn on_request_rebind_replaces_previous_binding() {
    let router = make_router(vec![prefix_route("/", "default")]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    drop(router.on_request(&mut ctx).await.unwrap());
    assert_eq!(
        ctx.bound_cluster(),
        Some("default"),
        "the first match binds the cluster"
    );

    let rerouter = make_router(vec![prefix_route("/", "other")]);
    let action = rerouter.on_request(&mut ctx).await.unwrap();
    assert!(matches!(action, FilterAction::Continue), "a rebind continues normally");
    assert_eq!(
        ctx.bound_cluster(),
        Some("other"),
        "until the executor freezes it, a later router replaces the binding"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn frozen_same_cluster_republication_is_idempotent() {
    let router = make_router(vec![prefix_route("/", "stable")]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    assert!(
        matches!(router.on_request(&mut ctx).await.unwrap(), FilterAction::Continue),
        "the first match binds and continues"
    );
    ctx.freeze_bound_upstream();
    assert!(
        matches!(router.on_request(&mut ctx).await.unwrap(), FilterAction::Continue),
        "republishing the frozen cluster is an idempotent no-op"
    );

    assert_eq!(ctx.bound_cluster(), Some("stable"), "the frozen binding is unchanged");
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("stable"),
        "the exchange cluster still names the bound cluster"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn frozen_rebind_rejects_without_mutating_route_context() {
    let mut first = RouterFilter::from_config(
        &serde_yaml::from_str::<serde_yaml::Value>(
            r#"
routes:
  - path: "/"
    cluster: first
    retry_policy:
      per_try_timeout_ms: 101
      request_timeout_ms: 1001
"#,
        )
        .unwrap(),
    )
    .unwrap();
    let mut second = RouterFilter::from_config(
        &serde_yaml::from_str::<serde_yaml::Value>(
            r#"
routes:
  - path_prefix: "/"
    cluster: second
    retry_policy:
      per_try_timeout_ms: 202
      request_timeout_ms: 2002
"#,
        )
        .unwrap(),
    )
    .unwrap();
    first.enable_upstream_binding(std::sync::Arc::default());
    second.enable_upstream_binding(std::sync::Arc::default());
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    assert!(
        matches!(first.on_request(&mut ctx).await.unwrap(), FilterAction::Continue),
        "the first router binds and continues"
    );
    assert_eq!(
        ctx.metrics_route.as_deref(),
        Some("/"),
        "the first router labels its route"
    );
    assert_eq!(
        ctx.route_retry_policy.as_ref().unwrap().per_try_timeout_ms,
        Some(101),
        "the first router installs its route retry policy"
    );
    ctx.freeze_bound_upstream();
    let prior_route = ctx.metrics_route.clone();
    let prior_cluster = ctx.cluster.clone();
    let prior_policy = ctx.route_retry_policy.clone();

    assert!(
        matches!(
            second.on_request(&mut ctx).await.unwrap(),
            FilterAction::Reject(rejection) if rejection.status == 500
        ),
        "rebinding a different cluster after the freeze fails closed"
    );
    assert_eq!(ctx.bound_cluster(), Some("first"), "the frozen binding survives");
    assert_eq!(
        ctx.cluster, prior_cluster,
        "the failed rebind must not move the cluster"
    );
    assert_eq!(
        ctx.metrics_route, prior_route,
        "the failed rebind must not relabel the route"
    );
    assert_eq!(
        ctx.route_retry_policy, prior_policy,
        "the failed rebind must not swap the retry policy"
    );
}

#[tokio::test]
async fn on_request_clears_stale_route_retry_policy_on_reroute() {
    let with_policy = RouterFilter::from_config(
        &serde_yaml::from_str::<serde_yaml::Value>(
            r#"
                routes:
                  - path_prefix: "/"
                    cluster: "a"
                    retry_policy:
                      per_try_timeout_ms: 1000
                      request_timeout_ms: 5000
                "#,
        )
        .unwrap(),
    )
    .unwrap();
    let without_policy = make_router(vec![prefix_route("/", "b")]);

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    drop(with_policy.on_request(&mut ctx).await.unwrap());
    assert!(
        ctx.route_retry_policy.is_some(),
        "the first route's retry policy should be set"
    );

    drop(without_policy.on_request(&mut ctx).await.unwrap());
    assert!(
        ctx.route_retry_policy.is_none(),
        "re-routing to a policy-less route must clear the stale override"
    );
}

#[cfg(not(feature = "hedged-requests"))]
#[test]
fn hedge_policy_needs_the_hedged_requests_feature() {
    let config: serde_yaml::Value = serde_yaml::from_str(
        r#"
routes:
  - path_prefix: "/"
    cluster: "a"
    hedge_policy:
      initial_requests: 2
      max_attempts: 2
      budget_percent: 10
"#,
    )
    .unwrap();

    let error = RouterFilter::from_config(&config)
        .map(drop)
        .expect_err("a hedge policy is rejected without the feature");

    assert!(
        error.to_string().contains("needs the hedged-requests build feature"),
        "the error names the missing feature instead of running one attempt: {error}"
    );
}

#[cfg(feature = "hedged-requests")]
#[tokio::test]
async fn on_request_sets_and_clears_hedge_policy() {
    let with_policy = RouterFilter::from_config(
        &serde_yaml::from_str::<serde_yaml::Value>(
            r#"
                routes:
                  - path_prefix: "/"
                    cluster: "a"
                    hedge_policy:
                      initial_requests: 1
                      max_attempts: 2
                      per_try_timeout_ms: 40
                      budget_percent: 10
                "#,
        )
        .unwrap(),
    )
    .unwrap();
    let without_policy = make_router(vec![prefix_route("/", "b")]);

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    drop(with_policy.on_request(&mut ctx).await.unwrap());
    assert!(
        ctx.hedge_policy.is_some(),
        "the matched route's hedge policy should be set"
    );

    drop(without_policy.on_request(&mut ctx).await.unwrap());
    assert!(
        ctx.hedge_policy.is_none(),
        "re-routing to a route without a hedge policy must clear the stale one"
    );
}

#[tokio::test]
async fn on_request_metrics_route_distinguishes_exact_and_prefix() {
    let router = make_router(vec![
        exact_route("/api/v1", "exact-cluster"),
        prefix_route("/other", "prefix-cluster"),
    ]);

    let exact_req = crate::test_utils::make_request(http::Method::GET, "/api/v1");
    let mut exact_ctx = crate::test_utils::make_filter_context(&exact_req);
    drop(router.on_request(&mut exact_ctx).await.unwrap());
    assert_eq!(
        exact_ctx.metrics_route.as_deref(),
        Some("/api/v1"),
        "Exact route label must be the bare path"
    );

    let prefix_req = crate::test_utils::make_request(http::Method::GET, "/other/x");
    let mut prefix_ctx = crate::test_utils::make_filter_context(&prefix_req);
    drop(router.on_request(&mut prefix_ctx).await.unwrap());
    assert_eq!(
        prefix_ctx.metrics_route.as_deref(),
        Some("/other*"),
        "Prefix route label must append '*' so it differs from Exact"
    );
}

#[tokio::test]
async fn on_request_rejects_on_no_match() {
    let router = make_router(vec![prefix_route("/api/", "api")]);
    let req = crate::test_utils::make_request(http::Method::GET, "/other");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let action = router.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Reject(r) if r.status == 404),
        "unmatched route should reject with 404"
    );
    assert!(ctx.cluster.is_none(), "cluster should remain unset on no match");
    assert!(ctx.bound_cluster().is_none(), "no match must not publish a binding");
    assert!(ctx.metrics_route.is_none(), "no match must not publish a route label");
}

#[tokio::test]
async fn on_request_combined_host_and_path() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: Some("api.example.com".to_owned()),
            headers: None,
            cluster: "api".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        prefix_route("/", "default"),
    ]);

    let mut req = crate::test_utils::make_request(http::Method::GET, "/v1/users");
    req.headers.insert("host", HeaderValue::from_static("api.example.com"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    drop(router.on_request(&mut ctx).await.unwrap());
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("api"),
        "host header should select api cluster"
    );

    let req2 = crate::test_utils::make_request(http::Method::GET, "/v1/users");
    let mut ctx2 = crate::test_utils::make_filter_context(&req2);
    drop(router.on_request(&mut ctx2).await.unwrap());
    assert_eq!(
        ctx2.cluster.as_deref(),
        Some("default"),
        "missing host should select default"
    );
}

#[tokio::test]
async fn on_request_matches_header_set_by_earlier_filter() {
    let router = make_router(vec![
        header_route(&[("x-tier", "gold")], "gold"),
        prefix_route("/", "standard"),
    ]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.request_headers_to_set
        .push((HeaderName::from_static("x-tier"), HeaderValue::from_static("gold")));

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.cluster.as_deref(),
        Some("gold"),
        "a header set by an earlier filter in the phase should select its route"
    );
}

#[tokio::test]
async fn on_request_matches_header_added_by_earlier_filter() {
    let router = make_router(vec![
        header_route(&[("x-praxis-tier", "gold")], "gold"),
        prefix_route("/", "standard"),
    ]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.extra_request_headers
        .push((Cow::Borrowed("x-praxis-tier"), "gold".to_owned()));

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.cluster.as_deref(),
        Some("gold"),
        "a header promoted through extra_request_headers should select its route"
    );
}

#[tokio::test]
async fn on_request_pending_header_name_matches_case_insensitively() {
    let router = make_router(vec![
        header_route(&[("X-Tier", "gold")], "gold"),
        prefix_route("/", "standard"),
    ]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.extra_request_headers
        .push((Cow::Borrowed("x-TIER"), "gold".to_owned()));

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.cluster.as_deref(),
        Some("gold"),
        "header names should match pending mutations regardless of case"
    );
}

#[tokio::test]
async fn on_request_ignores_header_removed_by_earlier_filter() {
    let router = make_router(vec![
        header_route(&[("x-tier", "gold")], "gold"),
        prefix_route("/", "standard"),
    ]);
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers.insert("x-tier", HeaderValue::from_static("gold"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.request_headers_to_remove.push(HeaderName::from_static("x-tier"));

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.cluster.as_deref(),
        Some("standard"),
        "a client header removed by an earlier filter must not match"
    );
}

#[tokio::test]
async fn on_request_pending_forwarded_for_overrides_client_value() {
    let router = make_router(vec![
        header_route(&[("x-forwarded-for", "10.0.0.1")], "spoofed"),
        header_route(&[("x-forwarded-for", "192.0.2.10")], "trusted"),
        prefix_route("/", "default"),
    ]);
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("x-forwarded-for", HeaderValue::from_static("10.0.0.1"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.extra_request_headers
        .push((Cow::Borrowed("X-Forwarded-For"), "192.0.2.10".to_owned()));

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.cluster.as_deref(),
        Some("trusted"),
        "the value an earlier filter writes should replace the client-supplied one"
    );
}

#[tokio::test]
async fn on_request_untouched_header_keeps_multi_value_matching() {
    let router = make_router(vec![
        header_route(&[("x-tier", "gold"), ("x-model", "model-alpha-1")], "gold-alpha"),
        prefix_route("/", "standard"),
    ]);
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers.append("x-model", HeaderValue::from_static("model-alpha-2"));
    req.headers.append("x-model", HeaderValue::from_static("model-alpha-1"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.request_headers_to_set
        .push((HeaderName::from_static("x-tier"), HeaderValue::from_static("gold")));

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.cluster.as_deref(),
        Some("gold-alpha"),
        "a header no filter touched should still match any of its client values"
    );
}

#[tokio::test]
async fn on_request_rejects_ambiguous_pending_header() {
    let router = make_router(vec![
        header_route(&[("x-tier", "gold")], "gold"),
        prefix_route("/", "standard"),
    ]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.extra_request_headers
        .push((Cow::Borrowed("x-tier"), "gold".to_owned()));
    ctx.extra_request_headers
        .push((Cow::Borrowed("x-tier"), "silver".to_owned()));

    let err = router.on_request(&mut ctx).await.unwrap_err();

    assert!(
        err.to_string().contains("ambiguous"),
        "two distinct pending values for a routed header should fail the request: {err}"
    );
    assert!(ctx.cluster.is_none(), "an ambiguous header must not select a cluster");
}

#[tokio::test]
async fn on_request_ignores_ambiguity_in_headers_no_route_matches_on() {
    let router = make_router(vec![
        header_route(&[("x-tier", "gold")], "gold"),
        prefix_route("/", "standard"),
    ]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.extra_request_headers
        .push((Cow::Borrowed("x-other"), "one".to_owned()));
    ctx.extra_request_headers
        .push((Cow::Borrowed("x-other"), "two".to_owned()));

    drop(router.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.cluster.as_deref(),
        Some("standard"),
        "pending headers no route matches on should not affect routing"
    );
}

#[test]
fn route_matches_by_header() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: None,
        headers: Some(HashMap::from([("x-model".to_owned(), "model-alpha-1".to_owned())])),
        cluster: "alpha_cluster".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-model", HeaderValue::from_static("model-alpha-1"));
    let route = router.match_route("/chat", None, &hdrs).unwrap();
    assert_eq!(
        &*route.route.cluster, "alpha_cluster",
        "matching header should select header-constrained route"
    );
}

#[test]
fn route_skips_mismatched_header() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: None,
        headers: Some(HashMap::from([("x-model".to_owned(), "model-alpha-1".to_owned())])),
        cluster: "alpha_cluster".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-model", HeaderValue::from_static("model-beta-2"));
    assert!(
        router.match_route("/chat", None, &hdrs).is_none(),
        "mismatched header value should return no match"
    );
}

#[test]
fn route_with_headers_wins_over_plain() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: None,
            headers: Some(HashMap::from([("x-model".to_owned(), "model-alpha-1".to_owned())])),
            cluster: "alpha_cluster".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        prefix_route("/", "default"),
    ]);

    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-model", HeaderValue::from_static("model-alpha-1"));
    let route = router.match_route("/chat", None, &hdrs).unwrap();
    assert_eq!(
        &*route.route.cluster, "alpha_cluster",
        "header-constrained route should win over plain"
    );
}

#[test]
fn route_without_headers_used_as_fallback() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: None,
            headers: Some(HashMap::from([("x-model".to_owned(), "model-alpha-1".to_owned())])),
            cluster: "alpha_cluster".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        prefix_route("/", "default"),
    ]);

    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-model", HeaderValue::from_static("model-beta-2"));
    let route = router.match_route("/chat", None, &hdrs).unwrap();
    assert_eq!(
        &*route.route.cluster, "default",
        "non-matching header should fall back to default"
    );
}

#[tokio::test]
async fn host_falls_back_to_uri_authority() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: Some("api.example.com".to_owned()),
            headers: None,
            cluster: "api".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        prefix_route("/", "default"),
    ]);

    let req = crate::context::Request {
        method: http::Method::GET,
        uri: "http://api.example.com/v1/data".parse().unwrap(),
        headers: HeaderMap::new(),
    };
    let mut ctx = crate::test_utils::make_filter_context(&req);
    drop(router.on_request(&mut ctx).await.unwrap());
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("api"),
        "URI authority should be used when Host header is absent"
    );
}

#[test]
fn multi_value_header_matches_any() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: None,
        headers: Some(HashMap::from([("x-model".to_owned(), "model-alpha-1".to_owned())])),
        cluster: "alpha_cluster".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let mut hdrs = HeaderMap::new();
    hdrs.append("x-model", HeaderValue::from_static("model-alpha-2"));
    hdrs.append("x-model", HeaderValue::from_static("model-alpha-1"));
    let route = router.match_route("/chat", None, &hdrs).unwrap();
    assert_eq!(
        &*route.route.cluster, "alpha_cluster",
        "any matching value in multi-value header should match"
    );
}

#[test]
fn ipv6_host_with_port() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("[::1]".to_owned()),
        headers: None,
        cluster: "ipv6".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let route = router.match_route("/", Some("[::1]:8080"), &HeaderMap::new()).unwrap();
    assert_eq!(&*route.route.cluster, "ipv6", "bracketed IPv6 with port should match");
}

#[test]
fn ipv6_host_without_port() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("[::1]".to_owned()),
        headers: None,
        cluster: "ipv6".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let route = router.match_route("/", Some("[::1]"), &HeaderMap::new()).unwrap();
    assert_eq!(
        &*route.route.cluster, "ipv6",
        "bracketed IPv6 without port should match"
    );
}

#[test]
fn empty_route_table() {
    let router = make_router(vec![]);
    assert!(
        router.match_route("/anything", None, &HeaderMap::new()).is_none(),
        "empty route table should match nothing"
    );
}

#[test]
fn route_with_host_and_headers() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: Some("api.example.com".to_owned()),
            headers: Some(HashMap::from([("x-version".to_owned(), "v2".to_owned())])),
            cluster: "api-v2".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        prefix_route("/", "default"),
    ]);

    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-version", HeaderValue::from_static("v2"));
    let route = router.match_route("/", Some("api.example.com"), &hdrs).unwrap();
    assert_eq!(
        &*route.route.cluster, "api-v2",
        "route with both host and headers should match"
    );
}

#[test]
fn same_prefix_same_constraints_first_wins() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: None,
            headers: Some(HashMap::from([("x-a".to_owned(), "1".to_owned())])),
            cluster: "first".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: None,
            headers: Some(HashMap::from([("x-b".to_owned(), "2".to_owned())])),
            cluster: "second".into(),
            retry_policy: None,
            hedge_policy: None,
        },
    ]);

    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-a", HeaderValue::from_static("1"));
    hdrs.insert("x-b", HeaderValue::from_static("2"));
    let route = router.match_route("/", None, &hdrs).unwrap();
    assert_eq!(
        &*route.route.cluster, "first",
        "equal-constraint routes should prefer first match"
    );
}

#[test]
fn empty_headers_map_matches_everything() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: None,
        headers: Some(HashMap::new()),
        cluster: "vacuous".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let route = router.match_route("/test", None, &HeaderMap::new()).unwrap();
    assert_eq!(
        &*route.route.cluster, "vacuous",
        "empty headers map should match everything"
    );
}

#[tokio::test]
async fn on_request_strips_port_from_host_header() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("example.com".to_owned()),
        headers: None,
        cluster: "example".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers.insert("host", HeaderValue::from_static("example.com:9090"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let action = router.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "host with port should still match route"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("example"),
        "port should be stripped from Host header for matching"
    );
}

#[test]
fn route_matches_request_path_only_hit() {
    let route = prefix_route("/api/", "api");
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    assert!(
        route_matches_request(&resolved, "/api/users", None, &HeaderMap::new(), false),
        "path-only route should match when prefix matches"
    );
}

#[test]
fn route_matches_request_path_miss() {
    let route = prefix_route("/api/", "api");
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    assert!(
        !route_matches_request(&resolved, "/other", None, &HeaderMap::new(), false),
        "path-only route should not match when prefix differs"
    );
}

#[test]
fn route_matches_request_host_hit() {
    let route = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("example.com".to_owned()),
        headers: None,
        cluster: "ex".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    assert!(
        route_matches_request(&resolved, "/", Some("example.com"), &HeaderMap::new(), false),
        "host-constrained route should match when host is equal"
    );
}

#[test]
fn route_matches_request_host_miss() {
    let route = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("example.com".to_owned()),
        headers: None,
        cluster: "ex".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    assert!(
        !route_matches_request(&resolved, "/", Some("other.com"), &HeaderMap::new(), false),
        "host-constrained route should not match when host differs"
    );
}

#[test]
fn route_matches_request_host_miss_when_no_host() {
    let route = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("example.com".to_owned()),
        headers: None,
        cluster: "ex".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    assert!(
        !route_matches_request(&resolved, "/", None, &HeaderMap::new(), false),
        "host-constrained route should not match when no host is provided"
    );
}

#[test]
fn route_matches_request_header_hit() {
    let route = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: None,
        headers: Some(HashMap::from([("x-key".to_owned(), "val".to_owned())])),
        cluster: "h".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-key", HeaderValue::from_static("val"));
    assert!(
        route_matches_request(&resolved, "/", None, &hdrs, false),
        "header-constrained route should match when header is present"
    );
}

#[test]
fn route_matches_request_header_miss() {
    let route = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: None,
        headers: Some(HashMap::from([("x-key".to_owned(), "val".to_owned())])),
        cluster: "h".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-key", HeaderValue::from_static("wrong"));
    assert!(
        !route_matches_request(&resolved, "/", None, &hdrs, false),
        "header-constrained route should not match when header value differs"
    );
}

#[test]
fn route_matches_request_compound() {
    let route = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/api/".to_owned(),
        },
        host: Some("example.com".to_owned()),
        headers: Some(HashMap::from([("x-ver".to_owned(), "2".to_owned())])),
        cluster: "c".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-ver", HeaderValue::from_static("2"));
    assert!(
        route_matches_request(&resolved, "/api/data", Some("example.com"), &hdrs, false),
        "compound route should match when path, host, and header all match"
    );
    assert!(
        !route_matches_request(&resolved, "/api/data", Some("other.com"), &hdrs, false),
        "compound route should fail when host mismatches"
    );
    assert!(
        !route_matches_request(&resolved, "/other", Some("example.com"), &hdrs, false),
        "compound route should fail when path mismatches"
    );
}

#[test]
fn update_best_match_prefers_more_constraints_at_same_prefix() {
    let route_a = prefix_route("/", "a");
    let route_b = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("example.com".to_owned()),
        headers: None,
        cluster: "b".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let best = update_best_match(None, &route_a);
    let best = update_best_match(best, &route_b);
    assert_eq!(
        &*best.unwrap().1.cluster,
        "b",
        "route with more constraints should win at same prefix length"
    );
}

#[test]
fn update_best_match_prefers_longer_prefix() {
    let short = prefix_route("/", "short");
    let long = prefix_route("/api/", "long");
    let best = update_best_match(None, &short);
    let best = update_best_match(best, &long);
    assert_eq!(&*best.unwrap().1.cluster, "long", "route with longer prefix should win");
}

#[test]
fn update_best_match_keeps_current_when_dominated() {
    let first = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/api/".to_owned(),
        },
        host: Some("example.com".to_owned()),
        headers: None,
        cluster: "first".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let second = prefix_route("/", "second");
    let best = update_best_match(None, &first);
    let best = update_best_match(best, &second);
    assert_eq!(
        &*best.unwrap().1.cluster,
        "first",
        "dominated route should not replace current best"
    );
}

#[test]
fn empty_route_table_returns_none() {
    let router = make_router(vec![]);
    assert!(
        router
            .match_route("/any/path", Some("example.com"), &HeaderMap::new())
            .is_none(),
        "router with zero routes should return None for any request"
    );
}

#[test]
fn route_matches_request_empty_headers_constraint() {
    let route = Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: None,
        headers: Some(HashMap::new()),
        cluster: "vacuous".into(),
        retry_policy: None,
        hedge_policy: None,
    };
    let resolved = ResolvedRoute {
        route,
        metrics_label: ::metrics::SharedString::const_str("/"),
        wildcard_suffix: None,
        retry_policy: None,
        hedge_policy: None,
    };
    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-anything", HeaderValue::from_static("whatever"));
    assert!(
        route_matches_request(&resolved, "/test", None, &hdrs, false),
        "empty headers constraint map should match any request headers"
    );
    assert!(
        route_matches_request(&resolved, "/test", None, &HeaderMap::new(), false),
        "empty headers constraint map should match even with no request headers"
    );
}

#[test]
fn update_best_match_exact_beats_longer_prefix() {
    let exact = exact_route("/api", "exact");
    let long_prefix = prefix_route("/api/v1/", "long-prefix");
    let best = update_best_match(None, &long_prefix);
    let best = update_best_match(best, &exact);
    assert_eq!(
        &*best.expect("should have a best match").1.cluster,
        "exact",
        "exact path match should dominate even a longer prefix match"
    );
}

#[test]
fn prefix_without_trailing_slash_accepted() {
    let router = make_router(vec![prefix_route("/api", "api"), prefix_route("/", "default")]);
    let route = router.match_route("/api/v1", None, &HeaderMap::new()).unwrap();
    assert_eq!(
        &*route.route.cluster, "api",
        "/api/v1 should match /api prefix without trailing slash"
    );
}

#[test]
fn segment_boundary_rejects_non_segment_continuation() {
    let router = make_router(vec![prefix_route("/api", "api"), prefix_route("/", "default")]);
    let route = router.match_route("/apikeys", None, &HeaderMap::new()).unwrap();
    assert_eq!(&*route.route.cluster, "default", "/apikeys must NOT match /api prefix");
}

#[test]
fn segment_boundary_exact_path_match() {
    let router = make_router(vec![prefix_route("/api", "api"), prefix_route("/", "default")]);
    let route = router.match_route("/api", None, &HeaderMap::new()).unwrap();
    assert_eq!(&*route.route.cluster, "api", "/api should match /api prefix exactly");
}

#[test]
fn segment_boundary_trailing_slash_on_path() {
    let router = make_router(vec![prefix_route("/api", "api"), prefix_route("/", "default")]);
    let route = router.match_route("/api/", None, &HeaderMap::new()).unwrap();
    assert_eq!(&*route.route.cluster, "api", "/api/ should match /api prefix");
}

#[test]
fn prefix_with_and_without_trailing_slash_equivalent() {
    let r1 = make_router(vec![prefix_route("/api", "api"), prefix_route("/", "default")]);
    let r2 = make_router(vec![prefix_route("/api/", "api"), prefix_route("/", "default")]);

    for path in &["/api", "/api/", "/api/v1", "/apikeys"] {
        let m1 = r1.match_route(path, None, &HeaderMap::new()).unwrap();
        let m2 = r2.match_route(path, None, &HeaderMap::new()).unwrap();
        assert_eq!(
            &*m1.route.cluster, &*m2.route.cluster,
            "prefix /api and /api/ should behave identically for path {path}"
        );
    }
}

#[test]
fn wildcard_host_matches_subdomain() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("*.example.com".to_owned()),
        headers: None,
        cluster: "wildcard".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let route = router
        .match_route("/", Some("api.example.com"), &HeaderMap::new())
        .unwrap();
    assert_eq!(
        &*route.route.cluster, "wildcard",
        "*.example.com should match api.example.com"
    );
}

#[test]
fn host_with_root_dot_matches() -> Result<(), crate::FilterError> {
    let router = make_router(vec![host_route("a.example.com", "exact")]);
    let route = router
        .match_route("/", Some("a.example.com."), &HeaderMap::new())
        .ok_or("root-dot host should match")?;
    assert_eq!(
        &*route.route.cluster, "exact",
        "a.example.com. should match host a.example.com"
    );
    Ok(())
}

#[test]
fn host_with_root_dot_and_port_matches() -> Result<(), crate::FilterError> {
    let router = make_router(vec![host_route("a.example.com", "exact")]);
    let route = router
        .match_route("/", Some("a.example.com.:8080"), &HeaderMap::new())
        .ok_or("root-dot host with port should match")?;
    assert_eq!(
        &*route.route.cluster, "exact",
        "a.example.com.:8080 should match host a.example.com"
    );
    Ok(())
}

#[test]
fn root_dot_route_host_still_matches() -> Result<(), crate::FilterError> {
    let router = make_router(vec![host_route("a.example.com.", "exact")]);
    for req_host in ["a.example.com.", "a.example.com"] {
        let route = router
            .match_route("/", Some(req_host), &HeaderMap::new())
            .ok_or("root-dot route host should match")?;
        assert_eq!(
            &*route.route.cluster, "exact",
            "{req_host} should match route host a.example.com."
        );
    }
    Ok(())
}

#[test]
fn wildcard_host_with_root_dot_matches() -> Result<(), crate::FilterError> {
    let router = make_router(vec![host_route("*.example.com", "wildcard")]);
    let route = router
        .match_route("/", Some("x.example.com."), &HeaderMap::new())
        .ok_or("root-dot host should match wildcard")?;
    assert_eq!(
        &*route.route.cluster, "wildcard",
        "x.example.com. should match *.example.com"
    );
    Ok(())
}

#[test]
fn wildcard_host_does_not_match_bare_domain() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("*.example.com".to_owned()),
        headers: None,
        cluster: "wildcard".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    assert!(
        router
            .match_route("/", Some("example.com"), &HeaderMap::new())
            .is_none(),
        "*.example.com should not match bare example.com"
    );
}

#[test]
fn wildcard_host_rejects_multi_level_subdomain_by_default() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("*.example.com".to_owned()),
        headers: None,
        cluster: "wildcard".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    assert!(
        router
            .match_route("/", Some("a.b.example.com"), &HeaderMap::new())
            .is_none(),
        "*.example.com should not match multi-level subdomain by default"
    );
}

#[test]
fn wildcard_host_matches_multi_level_with_flag() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("*.example.com".to_owned()),
        headers: None,
        cluster: "wildcard".into(),
        retry_policy: None,
        hedge_policy: None,
    }])
    .with_multi_level_subdomain_matching(true);

    assert!(
        router
            .match_route("/", Some("a.b.example.com"), &HeaderMap::new())
            .is_some(),
        "*.example.com should match multi-level subdomain when flag is enabled"
    );
}

#[test]
fn wildcard_host_with_port() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("*.example.com".to_owned()),
        headers: None,
        cluster: "wildcard".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let route = router
        .match_route("/", Some("www.example.com:8080"), &HeaderMap::new())
        .unwrap();
    assert_eq!(
        &*route.route.cluster, "wildcard",
        "wildcard host should match after stripping port"
    );
}

#[test]
fn wildcard_host_case_insensitive() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("*.Example.COM".to_owned()),
        headers: None,
        cluster: "wildcard".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    let route = router
        .match_route("/", Some("API.example.com"), &HeaderMap::new())
        .unwrap();
    assert_eq!(
        &*route.route.cluster, "wildcard",
        "wildcard host matching should be case-insensitive"
    );
}

#[test]
fn wildcard_host_with_fallback() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: Some("*.example.com".to_owned()),
            headers: None,
            cluster: "wildcard".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        prefix_route("/", "default"),
    ]);

    let route = router
        .match_route("/", Some("api.example.com"), &HeaderMap::new())
        .unwrap();
    assert_eq!(
        &*route.route.cluster, "wildcard",
        "wildcard route should match api.example.com"
    );

    let route = router.match_route("/", Some("other.dev"), &HeaderMap::new()).unwrap();
    assert_eq!(
        &*route.route.cluster, "default",
        "non-matching host should fall back to default"
    );
}

#[test]
fn exact_host_wins_over_wildcard_same_constraints() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: Some("api.example.com".to_owned()),
            headers: None,
            cluster: "exact".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: Some("*.example.com".to_owned()),
            headers: None,
            cluster: "wildcard".into(),
            retry_policy: None,
            hedge_policy: None,
        },
    ]);

    let route = router
        .match_route("/", Some("api.example.com"), &HeaderMap::new())
        .unwrap();
    assert_eq!(
        &*route.route.cluster, "exact",
        "exact host match should win over wildcard (first-match semantics)"
    );
}

#[test]
fn wildcard_host_does_not_match_empty_subdomain() {
    let router = make_router(vec![Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some("*.example.com".to_owned()),
        headers: None,
        cluster: "wildcard".into(),
        retry_policy: None,
        hedge_policy: None,
    }]);

    assert!(
        router
            .match_route("/", Some(".example.com"), &HeaderMap::new())
            .is_none(),
        "*.example.com should not match .example.com (empty subdomain)"
    );
}

#[tokio::test]
async fn on_request_wildcard_host_via_host_header() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Prefix {
                path_prefix: "/".to_owned(),
            },
            host: Some("*.example.com".to_owned()),
            headers: None,
            cluster: "wildcard".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        prefix_route("/", "default"),
    ]);

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers.insert("host", HeaderValue::from_static("app.example.com"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    drop(router.on_request(&mut ctx).await.unwrap());
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("wildcard"),
        "wildcard should match via Host header"
    );
}

#[tokio::test]
async fn on_request_uses_original_path_when_rewritten_path_is_none() {
    let router = make_router(vec![prefix_route("/api/", "api"), prefix_route("/", "default")]);
    let req = crate::test_utils::make_request(http::Method::GET, "/api/users");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let action = router.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "original path match should continue"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("api"),
        "should route based on original path when rewritten_path is None"
    );
}

#[tokio::test]
async fn on_request_uses_rewritten_path_when_set() {
    let router = make_router(vec![
        prefix_route("/internal/", "internal"),
        prefix_route("/", "default"),
    ]);
    let req = crate::test_utils::make_request(http::Method::GET, "/api/v1/data");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.rewritten_path = Some("/internal/data".to_owned());
    let action = router.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "rewritten path match should continue"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("internal"),
        "should route based on rewritten_path, not original"
    );
}

#[tokio::test]
async fn on_request_rewritten_path_no_match_still_rejects() {
    let router = make_router(vec![prefix_route("/api/", "api")]);
    let req = crate::test_utils::make_request(http::Method::GET, "/api/users");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.rewritten_path = Some("/unknown/path".to_owned());
    let action = router.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Reject(r) if r.status == 404),
        "rewritten path that matches no route should reject with 404"
    );
    assert!(
        ctx.cluster.is_none(),
        "cluster should remain unset when rewritten path matches nothing"
    );
}

#[tokio::test]
async fn on_request_rewritten_path_with_query_matches_exact_route() {
    let router = make_router(vec![exact_route("/v1/users", "users"), prefix_route("/", "default")]);
    let req = crate::test_utils::make_request(http::Method::GET, "/api/v1/users?page=2");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.rewritten_path = Some("/v1/users?page=2".to_owned());
    let action = router.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "query-bearing rewritten path should still match the exact route"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("users"),
        "exact route must be selected despite the trailing query string"
    );
    assert_eq!(
        ctx.rewritten_path.as_deref(),
        Some("/v1/users?page=2"),
        "rewritten_path must be left intact for upstream forwarding"
    );
}

#[test]
fn exact_path_matches_only_exact() {
    let router = make_router(vec![exact_route("/one", "exact"), prefix_route("/", "fallback")]);
    assert_eq!(
        &*router
            .match_route("/one", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "exact",
        "/one should match exact route"
    );
    assert_eq!(
        &*router.match_route("/", None, &HeaderMap::new()).unwrap().route.cluster,
        "fallback",
        "/ should match fallback"
    );
    assert_eq!(
        &*router
            .match_route("/one/sub", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "fallback",
        "/one/sub should NOT match exact /one"
    );
    assert_eq!(
        &*router
            .match_route("/one/", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "fallback",
        "/one/ should NOT match exact /one"
    );
    assert_eq!(
        &*router
            .match_route("/ONE", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "fallback",
        "/ONE should NOT match exact /one (case-sensitive)"
    );
}

#[test]
fn exact_path_dominates_prefix() {
    let router = make_router(vec![
        exact_route("/api", "exact"),
        prefix_route("/api/", "prefix"),
        prefix_route("/", "root"),
    ]);
    assert_eq!(
        &*router
            .match_route("/api", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "exact",
        "exact /api should win over prefix /api/"
    );
    assert_eq!(
        &*router
            .match_route("/api/v1", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "prefix",
        "/api/v1 should match prefix /api/"
    );
    assert_eq!(
        &*router
            .match_route("/other", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "root",
        "/other should match root /"
    );
}

#[test]
fn exact_path_with_host_constraint() {
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Exact {
                path: "/health".to_owned(),
            },
            host: Some("api.example.com".to_owned()),
            headers: None,
            cluster: "api-health".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        exact_route("/health", "any-health"),
    ]);
    assert_eq!(
        &*router
            .match_route("/health", Some("api.example.com"), &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "api-health",
        "host-constrained exact should win"
    );
    assert_eq!(
        &*router
            .match_route("/health", Some("other.example.com"), &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "any-health",
        "unconstrained exact should match other hosts"
    );
    assert_eq!(
        &*router
            .match_route("/health", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "any-health",
        "unconstrained exact should match no host"
    );
}

#[test]
fn exact_path_with_headers() {
    let mut headers_constraint = HashMap::new();
    headers_constraint.insert("x-version".to_owned(), "v2".to_owned());
    let router = make_router(vec![
        Route {
            path_match: PathMatch::Exact {
                path: "/api".to_owned(),
            },
            host: None,
            headers: Some(headers_constraint),
            cluster: "v2".into(),
            retry_policy: None,
            hedge_policy: None,
        },
        exact_route("/api", "default"),
    ]);
    let mut req_headers = HeaderMap::new();
    req_headers.insert("x-version", "v2".parse().unwrap());
    assert_eq!(
        &*router.match_route("/api", None, &req_headers).unwrap().route.cluster,
        "v2",
        "exact with matching headers should win"
    );
    assert_eq!(
        &*router
            .match_route("/api", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "default",
        "exact without matching headers should fall back"
    );
}

#[test]
fn exact_path_no_trailing_slash_validation() {
    let router = RouterFilter::new(vec![exact_route("/one", "a"), exact_route("/two", "b")]);
    assert!(router.is_ok(), "exact paths should not require trailing slash");
}

#[test]
fn exact_path_empty_prefix_accepted() {
    let router = RouterFilter::new(vec![exact_route("/exact", "a")]);
    assert!(router.is_ok(), "exact path should be accepted");
}

#[test]
fn multiple_exact_paths() {
    let router = make_router(vec![
        exact_route("/one", "c1"),
        exact_route("/two", "c2"),
        exact_route("/three", "c3"),
    ]);
    assert_eq!(
        &*router
            .match_route("/one", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "c1"
    );
    assert_eq!(
        &*router
            .match_route("/two", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "c2"
    );
    assert_eq!(
        &*router
            .match_route("/three", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "c3"
    );
    assert!(
        router.match_route("/four", None, &HeaderMap::new()).is_none(),
        "/four should match nothing"
    );
}

#[test]
fn exact_path_no_match_returns_none() {
    let router = make_router(vec![exact_route("/only-this", "a")]);
    assert!(router.match_route("/something-else", None, &HeaderMap::new()).is_none());
    assert!(router.match_route("/only-this/sub", None, &HeaderMap::new()).is_none());
    assert!(router.match_route("/", None, &HeaderMap::new()).is_none());
}

#[test]
fn mixed_exact_and_prefix_ordering() {
    let router = make_router(vec![
        exact_route("/api/v1/users", "exact-users"),
        prefix_route("/api/v1/", "prefix-v1"),
        prefix_route("/api/", "prefix-api"),
        prefix_route("/", "root"),
    ]);
    assert_eq!(
        &*router
            .match_route("/api/v1/users", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "exact-users"
    );
    assert_eq!(
        &*router
            .match_route("/api/v1/posts", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "prefix-v1"
    );
    assert_eq!(
        &*router
            .match_route("/api/v2/other", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "prefix-api"
    );
    assert_eq!(
        &*router
            .match_route("/other", None, &HeaderMap::new())
            .unwrap()
            .route
            .cluster,
        "root"
    );
}

// -----------------------------------------------------------------------------
// JSON Alias Validation Tests
// -----------------------------------------------------------------------------

// Default build (feature off): the json_aliases keys are not part of the
// router schema at all, so a config that sets them is rejected as an unknown
// field rather than silently ignored or accepted-then-rejected.
#[cfg(not(feature = "router-json-aliases"))]
#[test]
fn json_aliases_key_is_unknown_without_feature() {
    let yaml: serde_yaml::Value = serde_yaml::from_str(
        r#"
routes:
  - path_prefix: "/"
    cluster: default
    json_aliases:
      - field: model
        match: fast
"#,
    )
    .unwrap();
    let Err(err) = RouterFilter::from_config(&yaml) else {
        panic!("json_aliases must be rejected when the router-json-aliases feature is off");
    };
    let msg = err.to_string();
    assert!(
        msg.contains("unknown field") && msg.contains("json_aliases"),
        "json_aliases must be rejected as an unknown field when the feature is off: {msg}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_validation_empty_aliases_rejected() {
    let err = RouterFilter::with_alias_options(
        vec![router_route("/", "test", Some(vec![]))],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("must not be empty"),
        "empty json_aliases should be rejected: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_validation_empty_field_rejected() {
    let err = RouterFilter::with_alias_options(
        vec![router_route(
            "/",
            "test",
            Some(vec![JsonAlias {
                field: String::new(),
                pattern: "fast".to_owned(),
                target: None,
            }]),
        )],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("field"),
        "empty field should be rejected: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_validation_empty_pattern_rejected() {
    let err = RouterFilter::with_alias_options(
        vec![router_route(
            "/",
            "test",
            Some(vec![JsonAlias {
                field: "model".to_owned(),
                pattern: String::new(),
                target: None,
            }]),
        )],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("must not be empty"),
        "empty match pattern should be rejected: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_validation_multiple_wildcards_rejected() {
    let err = RouterFilter::with_alias_options(
        vec![router_route(
            "/",
            "test",
            Some(vec![JsonAlias {
                field: "model".to_owned(),
                pattern: "a-*-b-*".to_owned(),
                target: None,
            }]),
        )],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("at most one"),
        "multiple wildcards should be rejected: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_validation_empty_target_rejected() {
    let err = RouterFilter::with_alias_options(
        vec![router_route(
            "/",
            "test",
            Some(vec![JsonAlias {
                field: "model".to_owned(),
                pattern: "fast".to_owned(),
                target: Some(String::new()),
            }]),
        )],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("must not be empty"),
        "empty target should be rejected: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_aliases_are_rejected_at_construction() {
    let err = RouterFilter::with_alias_options(
        vec![json_alias_route(
            "/",
            "test",
            vec![("tenant_id", "acme", Some("tenant-acme"))],
        )],
        "X-Tenant",
        4096,
    )
    .unwrap_err();

    assert!(
        err.to_string().contains("not applied to routing decisions"),
        "json_aliases must fail loudly rather than be stored and ignored: {err}"
    );
    assert!(
        err.to_string().contains("test"),
        "the error should name the offending cluster: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_rejection_names_the_first_offending_route() {
    let err = RouterFilter::with_alias_options(
        vec![
            router_route("/plain", "no-aliases", None),
            json_alias_route("/aliased", "has-aliases", vec![("model", "fast", None)]),
        ],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
    )
    .unwrap_err();

    assert!(
        err.to_string().contains("has-aliases"),
        "the error should name the cluster that carries aliases: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn routes_without_aliases_are_unaffected() {
    let filter = RouterFilter::with_alias_options(
        vec![router_route("/", "test", None)],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
    )
    .expect("routes without json_aliases should still build");

    assert_eq!(filter.routes.len(), 1, "route table should be built as usual");
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_from_config_parses_global_options() {
    let cfg = parse_json_alias_config();

    assert_eq!(cfg.json_alias_header, "X-AI-Model", "custom json alias header");
    assert_eq!(cfg.json_alias_max_body_bytes, 4096, "custom max body bytes");
    assert_eq!(cfg.routes.len(), 3, "should parse 3 routes");
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_from_config_parses_first_route_alias() {
    let cfg = parse_json_alias_config();
    let first = &cfg.routes[0];

    assert_eq!(&*first.route.cluster, "provider-a", "first route cluster");
    let aliases = first.json_aliases.as_ref().unwrap();
    assert_eq!(aliases.len(), 1, "first route should have one alias");
    assert_eq!(aliases[0].field, "model", "first alias field");
    assert_eq!(aliases[0].pattern, "fast", "first alias pattern");
    assert_eq!(aliases[0].target.as_deref(), Some("model-fast"), "first alias target");
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_from_config_parses_second_route_alias() {
    let cfg = parse_json_alias_config();
    let second = &cfg.routes[1];

    assert_eq!(&*second.route.cluster, "tenant", "second route cluster");
    let aliases = second.json_aliases.as_ref().unwrap();
    assert_eq!(aliases.len(), 1, "second route should have one alias");
    assert_eq!(aliases[0].field, "tenant_id", "second alias field");
    assert_eq!(aliases[0].pattern, "fast", "second alias pattern");
    assert_eq!(aliases[0].target.as_deref(), Some("tenant-fast"), "second alias target");
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_from_config_parses_fallback_without_aliases() {
    let cfg = parse_json_alias_config();
    let third = &cfg.routes[2];

    assert_eq!(&*third.route.cluster, "fallback", "third route cluster");
    assert!(third.json_aliases.is_none(), "fallback should have no aliases");
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_from_config_is_rejected() {
    let yaml = serde_yaml::from_str::<serde_yaml::Value>(json_alias_config_yaml()).unwrap();
    let Err(err) = RouterFilter::from_config(&yaml) else {
        panic!("a config carrying json_aliases must fail to build");
    };

    assert!(
        err.to_string().contains("not applied to routing decisions"),
        "unexpected error for a config carrying json_aliases: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_from_config_uses_defaults() {
    let cfg: RouterConfig = serde_yaml::from_str(
        r#"
routes:
  - path_prefix: "/"
    cluster: "default"
    json_aliases:
      - field: model
        match: fast
        target: model-fast
"#,
    )
    .unwrap();

    assert_eq!(
        cfg.json_alias_header,
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        "should use default json_alias_header"
    );
    assert_eq!(
        cfg.json_alias_max_body_bytes,
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
        "should use default max body bytes"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_validate_invalid_header_name_rejected() {
    let err = RouterFilter::with_alias_options(
        vec![json_alias_route(
            "/",
            "test",
            vec![("model", "fast", Some("model-fast"))],
        )],
        "bad header",
        super::config::DEFAULT_JSON_ALIAS_MAX_BODY_BYTES,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("not a valid HTTP header name"),
        "invalid header name should be rejected: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_validate_zero_max_bytes_rejected() {
    let err = RouterFilter::with_alias_options(
        vec![json_alias_route(
            "/",
            "test",
            vec![("model", "fast", Some("model-fast"))],
        )],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        0,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("must be greater than 0"),
        "zero max bytes should be rejected: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_validate_max_bytes_above_upper_bound_rejected() {
    let err = RouterFilter::with_alias_options(
        vec![json_alias_route(
            "/",
            "test",
            vec![("model", "fast", Some("model-fast"))],
        )],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::MAX_JSON_ALIAS_BODY_BYTES + 1,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("must be <="),
        "above upper bound should be rejected: {err}"
    );
}

#[cfg(feature = "router-json-aliases")]
#[test]
fn json_alias_max_bytes_at_upper_bound_passes_bounds_check() {
    let err = RouterFilter::with_alias_options(
        vec![json_alias_route(
            "/",
            "test",
            vec![("model", "fast", Some("model-fast"))],
        )],
        super::config::DEFAULT_JSON_ALIAS_HEADER,
        super::config::MAX_JSON_ALIAS_BODY_BYTES,
    )
    .unwrap_err();

    assert!(
        err.to_string().contains("not applied to routing decisions"),
        "upper bound should clear the size check and fail only on the feature gate: {err}"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Build a catch-all prefix route constrained to `host`.
fn host_route(host: &str, cluster: &str) -> Route {
    Route {
        path_match: PathMatch::Prefix {
            path_prefix: "/".to_owned(),
        },
        host: Some(host.to_owned()),
        headers: None,
        cluster: cluster.into(),
        retry_policy: None,
        hedge_policy: None,
    }
}

fn make_router(routes: Vec<Route>) -> RouterFilter {
    #[cfg_attr(
        not(feature = "upstream-binding"),
        expect(unused_mut, reason = "only binding enablement mutates the router")
    )]
    let mut router = RouterFilter::new(routes).expect("test routes should be valid");
    #[cfg(feature = "upstream-binding")]
    router.enable_upstream_binding(std::sync::Arc::default());
    router
}

#[cfg(feature = "router-json-aliases")]
fn json_alias_config_yaml() -> &'static str {
    r#"
json_alias_header: X-AI-Model
json_alias_max_body_bytes: 4096
routes:
  - path_prefix: "/v1/chat/"
    cluster: "provider-a"
    json_aliases:
      - field: model
        match: fast
        target: model-fast
  - path_prefix: "/tenant/"
    cluster: "tenant"
    json_aliases:
      - field: tenant_id
        match: fast
        target: tenant-fast
  - path_prefix: "/"
    cluster: "fallback"
"#
}

#[cfg(feature = "router-json-aliases")]
fn parse_json_alias_config() -> RouterConfig {
    serde_yaml::from_str(json_alias_config_yaml()).unwrap()
}

fn prefix_route(prefix: &str, cluster: &str) -> Route {
    Route {
        path_match: PathMatch::Prefix {
            path_prefix: prefix.to_owned(),
        },
        host: None,
        headers: None,
        cluster: cluster.into(),
        retry_policy: None,
        hedge_policy: None,
    }
}

fn header_route(headers: &[(&str, &str)], cluster: &str) -> Route {
    Route {
        headers: Some(
            headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        ),
        ..prefix_route("/", cluster)
    }
}

fn exact_route(path: &str, cluster: &str) -> Route {
    Route {
        path_match: PathMatch::Exact { path: path.to_owned() },
        host: None,
        headers: None,
        cluster: cluster.into(),
        retry_policy: None,
        hedge_policy: None,
    }
}

#[cfg(feature = "router-json-aliases")]
fn router_route(prefix: &str, cluster: &str, json_aliases: Option<Vec<JsonAlias>>) -> RouterRouteConfig {
    RouterRouteConfig {
        route: prefix_route(prefix, cluster),
        json_aliases,
    }
}

#[cfg(feature = "router-json-aliases")]
fn json_alias_route(prefix: &str, cluster: &str, aliases: Vec<(&str, &str, Option<&str>)>) -> RouterRouteConfig {
    router_route(
        prefix,
        cluster,
        Some(
            aliases
                .into_iter()
                .map(|(field, pattern, target)| JsonAlias {
                    field: field.to_owned(),
                    pattern: pattern.to_owned(),
                    target: target.map(str::to_owned),
                })
                .collect(),
        ),
    )
}

/// Exhaustive route selection independently ranks every route that matches.
fn exhaustive_winner<'a>(
    router: &'a RouterFilter,
    path: &str,
    host: Option<&str>,
    headers: &HeaderMap,
) -> Option<&'a ResolvedRoute> {
    router
        .routes
        .iter()
        .enumerate()
        .filter(|(_, route)| route_matches_request(route, path, host, headers, false))
        .max_by_key(|(ordinal, resolved)| {
            let route = &resolved.route;
            let (exact, len) = match &route.path_match {
                PathMatch::Exact { path } => (true, path.len()),
                PathMatch::Prefix { path_prefix } => {
                    let normalized = path_prefix.strip_suffix('/').unwrap_or(path_prefix);
                    (false, normalized.len().max(1))
                },
            };
            let constraints = usize::from(route.host.is_some()) + route.headers.as_ref().map_or(0, HashMap::len);
            (exact, len, constraints, std::cmp::Reverse(*ordinal))
        })
        .map(|(_, route)| route)
}

/// Route shapes that can compete for the same request.
fn cutoff_route_cases() -> Vec<Route> {
    vec![
        prefix_route("/api/", "first"),
        prefix_route("/api", "second"),
        Route {
            host: Some("example.com".to_owned()),
            ..prefix_route("/api", "host")
        },
        Route {
            headers: Some(HashMap::from([("x-tier".to_owned(), "gold".to_owned())])),
            ..prefix_route("/api/", "header")
        },
        Route {
            host: Some("*.example.com".to_owned()),
            headers: Some(HashMap::from([("x-tier".to_owned(), "gold".to_owned())])),
            ..prefix_route("/api", "wildcard-and-header")
        },
        exact_route("/api", "exact"),
        Route {
            host: Some("example.com".to_owned()),
            ..exact_route("/api", "exact-host")
        },
        prefix_route("/api//", "double-trailing-slash"),
        prefix_route("/á", "multibyte"),
        prefix_route("/api/users", "deep"),
        prefix_route("/z", "unrelated"),
        exact_route("", "exact-empty"),
        prefix_route("/", "root"),
        prefix_route("", "empty-prefix"),
        prefix_route("//", "double-slash"),
    ]
}

#[test]
fn cutoff_matches_exhaustive_winner() {
    let mut routes = cutoff_route_cases();
    let gold = HeaderMap::from_iter([(HeaderName::from_static("x-tier"), HeaderValue::from_static("gold"))]);
    let empty = HeaderMap::new();
    let paths = [
        "",
        "/",
        "//x",
        "/api",
        "/api/",
        "/api//x",
        "/api/users/1",
        "/á/b",
        "/apikey",
        "/unrelated",
    ];
    for _ in 0..routes.len() {
        for size in [0, 1, 4, routes.len()] {
            let router = make_router(routes[..size].to_vec());
            for path in paths {
                for host in [None, Some("EXAMPLE.com.:80"), Some("one.example.com")] {
                    for headers in [&empty, &gold] {
                        let expected = exhaustive_winner(&router, path, host, headers);
                        let actual = router.match_route(path, host, headers);
                        assert_eq!(
                            actual.map(std::ptr::from_ref),
                            expected.map(std::ptr::from_ref),
                            "size={size}, path={path:?}, host={host:?}, headers={headers:?}",
                        );
                    }
                }
            }
        }
        routes.rotate_left(1);
    }
}

#[tokio::test]
async fn cutoff_still_rejects_ambiguity_on_shorter_route() {
    let router = make_router(vec![
        prefix_route("/api", "api"),
        header_route(&[("x-tier", "gold")], "fallback"),
    ]);
    let req = crate::test_utils::make_request(http::Method::GET, "/api/v1");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.extra_request_headers
        .push((Cow::Borrowed("x-tier"), "gold".to_owned()));
    ctx.extra_request_headers
        .push((Cow::Borrowed("x-tier"), "silver".to_owned()));

    let err = router.on_request(&mut ctx).await.unwrap_err();

    assert!(err.to_string().contains("ambiguous"), "{err}");
    assert!(ctx.cluster.is_none());
}

/// Count header predicates so lookup work can be checked without a clock.
#[derive(Default)]
struct CountHeaderChecks(std::cell::Cell<usize>);

impl super::matching::RouteHeaderSource for CountHeaderChecks {
    fn has_value(&self, _name: &str, expected: &str) -> bool {
        self.0.set(self.0.get().saturating_add(1));
        expected == "gold"
    }
}

#[test]
fn lookup_checks_tied_peer_without_visiting_shorter_candidates() {
    for shorter_count in [1, 4096, 16384] {
        let mut routes = vec![
            prefix_route("/long", "first"),
            Route {
                path_match: PathMatch::Prefix {
                    path_prefix: "/long/".to_owned(),
                },
                ..header_route(&[("x-tier", "gold")], "tie")
            },
        ];
        routes.extend(std::iter::repeat_n(
            header_route(&[("x-tier", "silver")], "fallback"),
            shorter_count,
        ));
        let router = make_router(routes);
        let headers = CountHeaderChecks::default();

        let winner = router.match_route("/long/child", None, &headers).unwrap();
        assert_eq!(&*winner.route.cluster, "tie");
        assert_eq!(headers.0.get(), 1, "{shorter_count} shorter routes");
    }
}

mod properties {
    use proptest::{collection::vec, prelude::*, sample::select};

    use super::*;

    proptest! {
        #[test]
        fn generated_lookup_matches_exhaustive_winner(
            routes in vec(select(cutoff_route_cases()), 0..=24),
            path in select(vec!["", "/", "/api", "/api/", "/api/users/1", "/api//x", "/á/b", "/absent"]),
            host in select(vec![None, Some("EXAMPLE.com.:80"), Some("one.example.com"), Some("other.net")]),
            gold in any::<bool>(),
        ) {
            let router = make_router(routes);
            let mut headers = HeaderMap::new();
            if gold {
                headers.insert("x-tier", HeaderValue::from_static("gold"));
            }

            let actual = router.match_route(path, host, &headers);
            let expected = exhaustive_winner(&router, path, host, &headers);
            prop_assert_eq!(
                actual.map(std::ptr::from_ref),
                expected.map(std::ptr::from_ref),
                "path={:?}, host={:?}, gold={}", path, host, gold,
            );
        }
    }
}
