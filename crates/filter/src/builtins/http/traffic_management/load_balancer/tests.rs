// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Tests for the load balancer filter.

use std::{collections::HashMap, sync::Arc, time::Duration};

use praxis_core::{
    config::{Cluster, ConsistentHashOpts, Endpoint, LoadBalancerStrategy, ParameterisedStrategy, SimpleStrategy},
    health::{ClusterHealthEntry, ClusterHealthState, EndpointHealth, HealthRegistry},
};

use super::{LoadBalancerFilter, entry::build_cluster_entry, strategy::build_strategy};
use crate::{
    FilterAction,
    filter::HttpFilter as _,
    load_balancing::{endpoint::WeightedEndpoint, strategy::Strategy as SharedStrategy},
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn new_creates_clusters() {
    let clusters = vec![test_cluster("web", &["127.0.0.1:8080"])];
    let lb = LoadBalancerFilter::new(&clusters);
    assert!(lb.clusters.contains_key("web"), "cluster 'web' should be registered");
}

#[test]
fn try_new_rejects_semantically_invalid_authority() {
    let cluster = Cluster {
        http: praxis_core::config::ClusterHttpOptions {
            version: praxis_core::config::UpstreamHttpVersion::default(),
            authority: Some("https://api.example.com".into()),
            ..praxis_core::config::ClusterHttpOptions::default()
        },
        ..test_cluster("api", &["127.0.0.1:8080"])
    };

    let error = LoadBalancerFilter::try_new(&[cluster])
        .err()
        .expect("scheme-bearing authority should be rejected");
    assert!(
        error.to_string().contains("not a valid HTTP authority"),
        "error should identify the invalid authority component: {error}"
    );
}

#[test]
fn from_config_rejects_semantically_invalid_authority() {
    let config: serde_yaml::Value = serde_yaml::from_str(
        r#"
clusters:
  - name: api
    endpoints: ["127.0.0.1:8080"]
    http:
      authority: "api.example.com/v1"
"#,
    )
    .unwrap();

    let error = LoadBalancerFilter::from_config(&config)
        .err()
        .expect("path-bearing authority should be rejected");
    assert!(
        error.to_string().contains("not a valid HTTP authority"),
        "error should identify the invalid authority component: {error}"
    );
}

#[test]
#[should_panic(expected = "invalid load balancer cluster configuration")]
fn new_panics_on_invalid_authority() {
    let cluster = Cluster {
        http: praxis_core::config::ClusterHttpOptions {
            version: praxis_core::config::UpstreamHttpVersion::default(),
            authority: Some("user@api.example.com".into()),
            ..praxis_core::config::ClusterHttpOptions::default()
        },
        ..test_cluster("api", &["127.0.0.1:8080"])
    };

    drop(LoadBalancerFilter::new(&[cluster]));
}

#[test]
fn new_multiple_clusters() {
    let clusters = vec![
        test_cluster("web", &["127.0.0.1:8080"]),
        test_cluster("api", &["127.0.0.1:9090"]),
    ];
    let lb = LoadBalancerFilter::new(&clusters);
    assert_eq!(lb.clusters.len(), 2, "both clusters should be registered");
}

#[test]
fn load_balancer_clusters_reports_configured_clusters() {
    let clusters = vec![
        test_cluster("web", &["127.0.0.1:8080"]),
        test_cluster("api", &["127.0.0.1:9090"]),
    ];
    let lb = LoadBalancerFilter::new(&clusters);
    let mut cluster_names = lb.load_balancer_clusters();
    cluster_names.sort();
    assert_eq!(
        cluster_names,
        vec!["api".to_owned(), "web".to_owned()],
        "load balancer should report configured clusters"
    );
}

#[test]
fn empty_load_balancer_reports_no_clusters() {
    let lb = LoadBalancerFilter::new(&[]);
    assert!(
        lb.load_balancer_clusters().is_empty(),
        "empty load balancer should report no clusters"
    );
}

#[tokio::test]
async fn on_request_sets_upstream_round_robin() {
    let lb = LoadBalancerFilter::new(&[test_cluster("web", &["127.0.0.1:8080"])]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut ctx).await.unwrap();
    assert!(matches!(action, FilterAction::Continue), "round robin should continue");
    let upstream = ctx.upstream.expect("upstream should be set");
    assert_eq!(
        &*upstream.address, "127.0.0.1:8080",
        "upstream address should match endpoint"
    );
}

#[tokio::test]
async fn on_request_sets_upstream_least_connections() {
    let cluster = cluster_with_strategy(
        "web",
        &["127.0.0.1:8080", "127.0.0.1:8081"],
        LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
    );
    let lb = LoadBalancerFilter::new(&[cluster]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "least connections should continue"
    );
    assert!(ctx.upstream.is_some(), "upstream should be set by least connections");
}

#[tokio::test]
async fn dropping_request_context_releases_least_connections_reservation() {
    let cluster = cluster_with_strategy(
        "web",
        &["127.0.0.1:8080"],
        LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
    );
    let lb = LoadBalancerFilter::new(&[cluster]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("web"));
        drop(lb.on_request(&mut ctx).await.unwrap());
        assert_eq!(
            least_connections_load(&lb, "web", "127.0.0.1:8080"),
            Some(1),
            "selection should reserve the endpoint"
        );
    }
    assert_eq!(
        least_connections_load(&lb, "web", "127.0.0.1:8080"),
        Some(0),
        "dropping a cancelled request context should release the endpoint"
    );
}

#[tokio::test]
async fn on_request_sets_upstream_consistent_hash() {
    let cluster = cluster_with_strategy(
        "web",
        &["127.0.0.1:8080", "127.0.0.1:8081"],
        LoadBalancerStrategy::Parameterised(ParameterisedStrategy::ConsistentHash(ConsistentHashOpts {
            header: None,
        })),
    );
    let lb = LoadBalancerFilter::new(&[cluster]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut ctx).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "consistent hash should continue"
    );
    assert!(ctx.upstream.is_some(), "upstream should be set by consistent hash");
}

#[tokio::test]
async fn on_response_releases_least_connections_counter() {
    let cluster = cluster_with_strategy(
        "web",
        &["127.0.0.1:8080"],
        LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
    );
    let lb = LoadBalancerFilter::new(&[cluster]);

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("web"));

    drop(lb.on_request(&mut ctx).await.unwrap());

    let entry = lb.clusters.get("web").unwrap();
    if let SharedStrategy::LeastConnections(lc) = entry.strategy.inner() {
        assert_eq!(lc.load_for("127.0.0.1:8080"), 1, "counter should be 1 after request");
    }

    drop(lb.on_response(&mut ctx).await.unwrap());

    if let SharedStrategy::LeastConnections(lc) = entry.strategy.inner() {
        assert_eq!(lc.load_for("127.0.0.1:8080"), 0, "counter should be 0 after response");
    }
}

#[tokio::test]
async fn on_request_errors_when_no_cluster() {
    let lb = LoadBalancerFilter::new(&[test_cluster("web", &["127.0.0.1:8080"])]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let result = lb.on_request(&mut ctx).await;
    assert!(result.is_err(), "missing cluster should produce error");
    assert!(
        result.unwrap_err().to_string().contains("no cluster set"),
        "error should mention no cluster set"
    );
}

#[tokio::test]
async fn on_request_errors_for_unknown_cluster() {
    let lb = LoadBalancerFilter::new(&[test_cluster("web", &["127.0.0.1:8080"])]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("nonexistent"));
    let result = lb.on_request(&mut ctx).await;
    assert!(result.is_err(), "unknown cluster should produce error");
    assert!(
        result.unwrap_err().to_string().contains("unknown cluster"),
        "error should mention unknown cluster"
    );
}

#[test]
fn from_config_parses_yaml() {
    let yaml = serde_yaml::from_str::<serde_yaml::Value>(
        r#"
            clusters:
              - name: "backend"
                endpoints: ["10.0.0.1:80"]
            "#,
    )
    .unwrap();
    let filter = LoadBalancerFilter::from_config(&yaml).unwrap();
    assert_eq!(filter.name(), "load_balancer", "filter name should be load_balancer");
}

#[test]
fn from_config_empty_clusters_rejected() {
    let yaml = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
    let Err(err) = LoadBalancerFilter::from_config(&yaml) else {
        panic!("empty clusters must be rejected");
    };
    assert!(
        err.to_string().contains("empty"),
        "an empty cluster table can serve nothing and must be rejected, got: {err}"
    );
}

#[test]
fn timeout_options_from_cluster() {
    let cluster = Cluster {
        connection_timeout_ms: Some(5000),
        idle_timeout_ms: Some(30000),
        read_timeout_ms: Some(10000),
        ..Cluster::with_defaults("web", vec!["127.0.0.1:80".into()])
    };
    let opts = praxis_core::connectivity::ConnectionOptions::from(&cluster);
    assert_eq!(
        opts.connection_timeout,
        Some(Duration::from_millis(5000)),
        "connection timeout should be parsed from config"
    );
    assert_eq!(
        opts.idle_timeout,
        Some(Duration::from_millis(30000)),
        "idle timeout should be parsed from config"
    );
    assert_eq!(
        opts.read_timeout,
        Some(Duration::from_millis(10000)),
        "read timeout should be parsed from config"
    );
    assert!(opts.write_timeout.is_none(), "unset write timeout should be None");
}

#[test]
fn timeout_options_all_none() {
    let cluster = test_cluster("web", &["127.0.0.1:80"]);
    let opts = praxis_core::connectivity::ConnectionOptions::from(&cluster);
    assert!(
        opts.connection_timeout.is_none(),
        "default connection timeout should be None"
    );
    assert!(opts.idle_timeout.is_none(), "default idle timeout should be None");
    assert!(opts.read_timeout.is_none(), "default read timeout should be None");
    assert!(opts.write_timeout.is_none(), "default write timeout should be None");
}

#[tokio::test]
async fn weighted_endpoints_expand_proportionally() {
    let cluster = Cluster::with_defaults(
        "weighted",
        vec![
            Endpoint::Simple("10.0.0.1:80".into()),
            Endpoint::Weighted {
                address: "10.0.0.2:80".into(),
                weight: 3,
                metadata: HashMap::default(),
                zone: None,
                priority: 0,
            },
        ],
    );

    let lb = LoadBalancerFilter::new(&[cluster]);

    let mut counts = HashMap::new();
    for _ in 0..4 {
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("weighted"));
        let action = lb.on_request(&mut ctx).await.unwrap();
        assert!(
            matches!(action, FilterAction::Continue),
            "weighted selection should continue"
        );
        *counts.entry(ctx.upstream.unwrap().address).or_insert(0_u32) += 1;
    }

    assert_eq!(
        *counts.get("10.0.0.1:80").unwrap_or(&0),
        1,
        "weight-1 endpoint should be selected once per cycle"
    );
    assert_eq!(
        *counts.get("10.0.0.2:80").unwrap_or(&0),
        3,
        "weight-3 endpoint should be selected three times per cycle"
    );
}

#[tokio::test]
async fn sni_fallback_to_host_header_when_sni_none() {
    let cluster = Cluster {
        tls: Some(praxis_core::config::ClusterTls::default()),
        ..Cluster::with_defaults("no-sni", vec!["10.0.0.1:443".into()])
    };
    let lb = LoadBalancerFilter::new(&[cluster]);

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("host", http::HeaderValue::from_static("api.example.com"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("no-sni"));

    drop(lb.on_request(&mut ctx).await.unwrap());
    let upstream = ctx.upstream.expect("upstream should be set");
    assert!(upstream.tls.is_some(), "TLS should be enabled");
    assert_eq!(
        upstream.tls.as_ref().unwrap().sni(),
        Some("api.example.com"),
        "SNI should fall back to Host header when sni is None"
    );
}

#[tokio::test]
async fn sni_fallback_is_none_when_no_host_header() {
    let cluster = Cluster {
        tls: Some(praxis_core::config::ClusterTls::default()),
        ..Cluster::with_defaults("no-sni", vec!["10.0.0.1:443".into()])
    };
    let lb = LoadBalancerFilter::new(&[cluster]);

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("no-sni"));

    drop(lb.on_request(&mut ctx).await.unwrap());
    let upstream = ctx.upstream.expect("upstream should be set");
    assert!(upstream.tls.is_some(), "TLS should be enabled");
    assert!(
        upstream.tls.as_ref().unwrap().sni().is_none(),
        "SNI should be None when no Host header and no explicit sni"
    );
}

#[tokio::test]
async fn sni_prefers_cluster_authority_over_host_header() -> Result<(), crate::FilterError> {
    let cluster = Cluster {
        tls: Some(praxis_core::config::ClusterTls::default()),
        http: praxis_core::config::ClusterHttpOptions {
            authority: Some("backend.internal:8443".into()),
            ..praxis_core::config::ClusterHttpOptions::default()
        },
        ..Cluster::with_defaults("authority-sni", vec!["10.0.0.1:443".into()])
    };
    let lb = LoadBalancerFilter::new(&[cluster]);

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("host", http::HeaderValue::from_static("attacker.example.com"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("authority-sni"));

    drop(lb.on_request(&mut ctx).await?);
    let upstream = ctx.upstream.ok_or("upstream should be set")?;
    assert_eq!(
        upstream.tls.as_ref().and_then(|t| t.sni()),
        Some("backend.internal"),
        "cluster authority should win over the client Host for SNI"
    );
    Ok(())
}

#[tokio::test]
async fn explicit_sni_overrides_host_header() {
    let cluster = Cluster {
        tls: Some(praxis_core::config::ClusterTls {
            sni: Some("override.example.com".into()),
            ..praxis_core::config::ClusterTls::default()
        }),
        ..Cluster::with_defaults("explicit-sni", vec!["10.0.0.1:443".into()])
    };
    let lb = LoadBalancerFilter::new(&[cluster]);

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("host", http::HeaderValue::from_static("original.example.com"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("explicit-sni"));

    drop(lb.on_request(&mut ctx).await.unwrap());
    let upstream = ctx.upstream.expect("upstream should be set");
    assert_eq!(
        upstream.tls.as_ref().unwrap().sni(),
        Some("override.example.com"),
        "explicit sni should override Host header"
    );
}

#[tokio::test]
async fn endpoint_authority_names_each_selected_endpoint() {
    let lb = LoadBalancerFilter::new(&[endpoint_authority_cluster(
        "mixed",
        &["api-a.example.com:8080", "api-b.example.com:80"],
    )]);
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("host", http::HeaderValue::from_static("client.example.com"));

    let mut seen = HashMap::new();
    for _ in 0..2 {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("mixed"));
        drop(lb.on_request(&mut ctx).await.unwrap());
        let upstream = ctx.upstream.expect("upstream should be set");
        let authority = upstream.authority.expect("authority should follow the endpoint");
        seen.insert(upstream.address.to_string(), authority.to_str().unwrap().to_owned());
    }

    assert_eq!(
        seen.get("api-a.example.com:8080").map(String::as_str),
        Some("api-a.example.com:8080"),
        "a non-default port should stay in the endpoint authority"
    );
    assert_eq!(
        seen.get("api-b.example.com:80").map(String::as_str),
        Some("api-b.example.com"),
        "port 80 is the plaintext default and should be left out"
    );
}

#[tokio::test]
async fn endpoint_authority_leaves_sni_unset_instead_of_copying_host() {
    let cluster = Cluster {
        tls: Some(praxis_core::config::ClusterTls::default()),
        ..endpoint_authority_cluster("mixed", &["api-a.example.com:443"])
    };
    let lb = LoadBalancerFilter::new(&[cluster]);

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("host", http::HeaderValue::from_static("client.example.com"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("mixed"));

    drop(lb.on_request(&mut ctx).await.unwrap());
    let upstream = ctx.upstream.expect("upstream should be set");
    assert!(
        upstream.tls.as_ref().unwrap().sni().is_none(),
        "SNI must not copy the downstream Host; the peer derives it from the endpoint"
    );
    assert_eq!(
        upstream.authority.as_ref().and_then(|value| value.to_str().ok()),
        Some("api-a.example.com"),
        "port 443 is the TLS default and should be left out of the authority"
    );
}

#[tokio::test]
async fn endpoint_authority_keeps_an_explicit_sni() {
    let cluster = Cluster {
        tls: Some(praxis_core::config::ClusterTls {
            sni: Some("shared.example.com".into()),
            ..praxis_core::config::ClusterTls::default()
        }),
        ..endpoint_authority_cluster("mixed", &["api-a.example.com:443"])
    };
    let lb = LoadBalancerFilter::new(&[cluster]);

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("host", http::HeaderValue::from_static("client.example.com"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("mixed"));

    drop(lb.on_request(&mut ctx).await.unwrap());
    let upstream = ctx.upstream.expect("upstream should be set");
    assert_eq!(
        upstream.tls.as_ref().unwrap().sni(),
        Some("shared.example.com"),
        "a configured tls.sni still wins for every endpoint"
    );
}

#[tokio::test]
async fn endpoint_authority_reselection_names_the_new_endpoint() {
    let lb = LoadBalancerFilter::new(&[endpoint_authority_cluster(
        "mixed",
        &["api-a.example.com:80", "api-b.example.com:8080"],
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("mixed"));

    drop(lb.on_request(&mut ctx).await.unwrap());
    let first = ctx.upstream.take().expect("upstream should be set");

    let reselector = ctx.endpoint_reselector.clone().expect("reselector should be set");
    let next = reselector
        .select_address(None, &ctx.attempted_endpoints)
        .expect("an alternate endpoint should be available for retry");
    let retry = reselector.build_upstream(next);

    assert_ne!(
        retry.address, first.address,
        "the retry should go to the other endpoint"
    );
    let want = if retry.address.as_ref() == "api-a.example.com:80" {
        "api-a.example.com"
    } else {
        "api-b.example.com:8080"
    };
    assert_eq!(
        retry.authority.as_ref().and_then(|value| value.to_str().ok()),
        Some(want),
        "a reselected attempt must send its own endpoint's authority, not the first one's"
    );
}

#[tokio::test]
async fn endpoint_authority_names_a_pinned_endpoint() {
    let lb = LoadBalancerFilter::new(&[endpoint_authority_cluster("mixed", &["api-a.example.com:8080"])]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("mixed"));
    ctx.pinned_endpoint_address = Some(Arc::from("api-a.example.com:8080"));

    drop(lb.on_request(&mut ctx).await.unwrap());
    let upstream = ctx.upstream.expect("the pinned endpoint should have been used");
    assert_eq!(
        upstream.authority.as_ref().and_then(|value| value.to_str().ok()),
        Some("api-a.example.com:8080"),
        "a session-affinity pin should still send the endpoint's own authority"
    );
}

#[test]
fn build_cluster_entry_rejects_endpoint_authority_from_an_unusable_address() {
    let Err(err) = build_cluster_entry(&endpoint_authority_cluster("mixed", &["bad host:80"])) else {
        panic!("an endpoint that cannot be an HTTP authority must fail the build");
    };
    assert!(
        err.to_string().contains("cannot be used as the upstream authority"),
        "the error should explain why the endpoint was refused: {err}"
    );
}

#[test]
fn build_cluster_entry_preserves_endpoints_via_selection() {
    let cluster = test_cluster("web", &["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"]);
    let entry = build_cluster_entry(&cluster).unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let ctx = crate::test_utils::make_filter_context(&req);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..3 {
        seen.insert(entry.strategy.select(&ctx, None, &[]).unwrap().to_string());
    }
    assert_eq!(seen.len(), 3, "all three endpoints should be reachable");
}

#[test]
fn build_cluster_entry_preserves_weights_via_distribution() {
    let cluster = Cluster::with_defaults(
        "weighted",
        vec![
            Endpoint::Weighted {
                address: "10.0.0.1:80".into(),
                weight: 5,
                metadata: HashMap::default(),
                zone: None,
                priority: 0,
            },
            Endpoint::Weighted {
                address: "10.0.0.2:80".into(),
                weight: 3,
                metadata: HashMap::default(),
                zone: None,
                priority: 0,
            },
        ],
    );
    let entry = build_cluster_entry(&cluster).unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let ctx = crate::test_utils::make_filter_context(&req);
    let mut counts = HashMap::new();
    for _ in 0..8 {
        *counts
            .entry(entry.strategy.select(&ctx, None, &[]).unwrap().to_string())
            .or_insert(0_u32) += 1;
    }
    assert_eq!(
        counts["10.0.0.1:80"], 5,
        "weight-5 endpoint should be selected 5 times per 8-slot cycle"
    );
    assert_eq!(
        counts["10.0.0.2:80"], 3,
        "weight-3 endpoint should be selected 3 times per 8-slot cycle"
    );
}

#[test]
fn build_cluster_entry_tls_and_sni() {
    let cluster = Cluster {
        tls: Some(praxis_core::config::ClusterTls {
            sni: Some("api.example.com".to_owned()),
            ..praxis_core::config::ClusterTls::default()
        }),
        ..Cluster::with_defaults("secure", vec!["10.0.0.1:443".into()])
    };
    let entry = build_cluster_entry(&cluster).unwrap();
    assert!(entry.tls.is_some(), "TLS should be present");
    assert_eq!(
        entry.tls.as_ref().unwrap().sni(),
        Some("api.example.com"),
        "SNI should be preserved"
    );
}

#[test]
fn build_cluster_entry_unreadable_tls_material_fails_closed() {
    let cluster = Cluster {
        tls: Some(praxis_core::config::ClusterTls {
            ca: Some(praxis_tls::CaConfig {
                ca_path: "/nonexistent/ca.pem".to_owned(),
                crl_paths: vec![],
            }),
            ..praxis_core::config::ClusterTls::default()
        }),
        ..Cluster::with_defaults("secure", vec!["10.0.0.1:443".into()])
    };
    let Err(err) = build_cluster_entry(&cluster) else {
        panic!("unreadable TLS material must fail the build, not silently disable TLS");
    };
    assert!(
        err.to_string().contains("refusing to fall back to plaintext"),
        "the error should say TLS will not silently downgrade: {err}"
    );
}

#[test]
fn build_strategy_round_robin() {
    let endpoints = vec![WeightedEndpoint::simple(Arc::from("10.0.0.1:80"), 1)];
    let strategy = build_strategy(&LoadBalancerStrategy::Simple(SimpleStrategy::RoundRobin), endpoints);
    assert!(
        matches!(strategy.inner(), SharedStrategy::RoundRobin(_)),
        "RoundRobin config should produce RoundRobin strategy"
    );
}

#[test]
fn build_strategy_least_connections() {
    let endpoints = vec![WeightedEndpoint::simple(Arc::from("10.0.0.1:80"), 1)];
    let strategy = build_strategy(
        &LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        endpoints,
    );
    assert!(
        matches!(strategy.inner(), SharedStrategy::LeastConnections(_)),
        "LeastConnections config should produce LeastConnections strategy"
    );
}

#[test]
fn build_strategy_consistent_hash() {
    let endpoints = vec![WeightedEndpoint::simple(Arc::from("10.0.0.1:80"), 1)];
    let strategy = build_strategy(
        &LoadBalancerStrategy::Parameterised(ParameterisedStrategy::ConsistentHash(ConsistentHashOpts {
            header: None,
        })),
        endpoints,
    );
    assert!(
        matches!(strategy.inner(), SharedStrategy::ConsistentHash(_)),
        "ConsistentHash config should produce ConsistentHash strategy"
    );
}

#[tokio::test]
async fn tls_and_sni_wired_from_cluster() {
    let cluster = Cluster {
        http: praxis_core::config::ClusterHttpOptions {
            version: praxis_core::config::UpstreamHttpVersion::default(),
            authority: Some("public.example.com".into()),
            ..praxis_core::config::ClusterHttpOptions::default()
        },
        tls: Some(praxis_core::config::ClusterTls {
            sni: Some("api.example.com".into()),
            ..praxis_core::config::ClusterTls::default()
        }),
        ..Cluster::with_defaults("secure", vec!["10.0.0.1:443".into()])
    };
    let lb = LoadBalancerFilter::new(&[cluster]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("secure"));
    drop(lb.on_request(&mut ctx).await.unwrap());
    let upstream = ctx.upstream.unwrap();
    assert_eq!(
        upstream.authority.as_ref().and_then(|value| value.to_str().ok()),
        Some("public.example.com"),
        "HTTP authority should remain independent from TLS SNI"
    );
    assert!(upstream.tls.is_some(), "TLS should be enabled from cluster config");
    assert_eq!(
        upstream.tls.as_ref().unwrap().sni(),
        Some("api.example.com"),
        "SNI should match cluster config"
    );
}

#[tokio::test]
async fn on_request_errors_when_cluster_has_no_endpoints() {
    let lb = LoadBalancerFilter::new(&[test_cluster("empty", &[])]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("empty"));
    let result = lb.on_request(&mut ctx).await;
    assert!(result.is_err(), "empty cluster should produce error");
    assert!(
        result.unwrap_err().to_string().contains("no available endpoints"),
        "error should mention no available endpoints"
    );
}

// -----------------------------------------------------------------------------
// Health-based failover tests
// -----------------------------------------------------------------------------

#[tokio::test]
async fn failover_releases_admission_at_headers_even_with_full_metadata() {
    let mut lb = LoadBalancerFilter::new(&[
        test_cluster("web", &["127.0.0.1:8080"]),
        test_cluster("spare", &["127.0.0.1:9090"]),
    ]);
    lb.clusters.get_mut("web").unwrap().fallback_cluster = Some(Arc::from("spare"));
    let registry = health_registry("web", &["127.0.0.1:8080"], &[0]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    for count in [crate::metadata::MAX_ENTRIES - 1, crate::metadata::MAX_ENTRIES] {
        let mut response = response_with_status(200);
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("web"));
        ctx.health_registry = Some(&registry);
        for index in 0..count {
            assert!(
                ctx.filter_metadata
                    .insert(format!("key.{index}"), "value")
                    .unwrap()
                    .is_none()
            );
        }
        drop(lb.on_request(&mut ctx).await.unwrap());
        assert!(!ctx.filter_metadata.contains_key("lb.selected"));
        ctx.response_header = Some(&mut response);
        assert!(!ctx.cluster_admission.as_ref().unwrap().is_released());
        ctx.finish_upstream_response();
        assert!(ctx.cluster_admission.as_ref().unwrap().is_released());
    }
}

#[cfg(feature = "fallback-cluster")]
#[tokio::test]
async fn failover_reentering_the_same_route_keeps_the_backup_base_path() {
    let router = crate::builtins::http::traffic_management::RouterFilter::from_config(
        &serde_yaml::from_str("routes: [{ path_prefix: /, cluster: web }]").unwrap(),
    )
    .unwrap();
    let mut lb = LoadBalancerFilter::new(&[
        test_cluster("web", &["127.0.0.1:8080"]),
        test_cluster("spare", &["127.0.0.1:9090"]),
    ]);
    lb.clusters.get_mut("web").unwrap().fallback_cluster = Some(Arc::from("spare"));
    lb.clusters.get_mut("web").unwrap().base_path = Some(Arc::from("/primary"));
    lb.clusters.get_mut("spare").unwrap().base_path = Some(Arc::from("/backup"));
    let registry = health_registry("web", &["127.0.0.1:8080"], &[0]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.health_registry = Some(&registry);
    for _ in 0..2 {
        assert!(matches!(
            router.on_request(&mut ctx).await.unwrap(),
            FilterAction::Continue
        ));
        ctx.hold_failover().unwrap();
        assert!(matches!(lb.on_request(&mut ctx).await.unwrap(), FilterAction::Continue));
        assert_eq!(ctx.cluster.as_deref(), Some("spare"));
        let upstream = ctx.upstream.as_ref().unwrap();
        assert_eq!(upstream.address.as_ref(), "127.0.0.1:9090");
        assert_eq!(upstream.base_path.as_deref(), Some("/backup"));
    }
}

#[cfg(feature = "fallback-cluster")]
#[tokio::test]
async fn a_later_balancer_does_not_replace_the_backup_settings_after_failover() {
    let backup = |base_path: &str, provider: &str| {
        let mut cluster = cluster_with_application("spare", &["127.0.0.1:9090"], None, Some(provider));
        cluster.http.base_path = Some(Arc::from(base_path));
        cluster
    };
    let mut first = LoadBalancerFilter::new(&[test_cluster("web", &["127.0.0.1:8080"]), backup("/first", "one")]);
    first.clusters.get_mut("web").unwrap().fallback_cluster = Some(Arc::from("spare"));
    let later = LoadBalancerFilter::new(&[backup("/later", "two")]);
    let registry = health_registry("web", &["127.0.0.1:8080"], &[0]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    for (routed, base_path, provider) in [("web", "/first", "one"), ("spare", "/later", "two")] {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from(routed));
        ctx.health_registry = Some(&registry);
        for lb in [&first, &later] {
            assert!(matches!(lb.on_request(&mut ctx).await.unwrap(), FilterAction::Continue));
        }
        assert_eq!(
            ctx.selected_application_provider(),
            Some(provider),
            "routed to {routed}"
        );
        let upstream = ctx.upstream.as_ref().unwrap();
        assert_eq!(upstream.address.as_ref(), "127.0.0.1:9090");
        assert_eq!(upstream.base_path.as_deref(), Some(base_path), "routed to {routed}");
    }
}

#[tokio::test]
async fn failover_rechecks_health_on_each_request() {
    let mut lb = LoadBalancerFilter::new(&[
        test_cluster("web", &["127.0.0.1:8080"]),
        test_cluster("spare", &["127.0.0.1:9090"]),
    ]);
    // Exercise the runtime table independently of the optional YAML key.
    lb.clusters.get_mut("web").unwrap().fallback_cluster = Some(Arc::from("spare"));
    assert_eq!(lb.failover_routes(), [("web".to_owned(), "spare".to_owned())]);
    assert_eq!(lb.fallback_clusters(), ["spare"]);

    let registry = health_registry("web", &["127.0.0.1:8080"], &[0]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    for (expected, address, from) in [
        ("spare", "127.0.0.1:9090", Some("web")),
        ("web", "127.0.0.1:8080", None),
    ] {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("web"));
        ctx.health_registry = Some(&registry);
        assert!(matches!(lb.on_request(&mut ctx).await.unwrap(), FilterAction::Continue));
        assert_eq!(ctx.cluster.as_deref(), Some(expected));
        assert_eq!(ctx.filter_metadata.get("lb.fallback_from"), from);
        assert_eq!(
            ctx.extensions
                .get::<crate::extensions::FailoverOrigin>()
                .map(|origin| origin.routed.as_ref()),
            from
        );
        assert_eq!(&*ctx.upstream.unwrap().address, address);
        registry["web"].endpoints()[0].mark_healthy();
    }
}

#[cfg(feature = "fallback-cluster")]
mod failover_tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::test_utils::{cluster_with_fallback, metric_value, multi_health_registry};

    #[tokio::test]
    async fn all_unhealthy_primary_fails_over_to_healthy_fallback() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("primary", &["127.0.0.1:8080"], "backup"),
            test_cluster("backup", &["127.0.0.1:9090"]),
        ]);
        let registry = multi_health_registry(&[
            ("primary", &["127.0.0.1:8080"], &[0]),
            ("backup", &["127.0.0.1:9090"], &[]),
        ]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("primary"));
        ctx.health_registry = Some(&registry);

        let action = lb.on_request(&mut ctx).await.unwrap();
        assert!(matches!(action, FilterAction::Continue));

        assert_eq!(
            ctx.cluster.as_deref(),
            Some("backup"),
            "ctx.cluster should be the effective (fallback) cluster"
        );
        assert_eq!(ctx.filter_metadata.get("lb.fallback_from"), Some("primary"));
        let upstream = ctx.upstream.expect("upstream should be set from the fallback cluster");
        assert_eq!(&*upstream.address, "127.0.0.1:9090");
        assert_eq!(
            ctx.selected_endpoint_index,
            Some(0),
            "selected_endpoint_index should resolve against the fallback cluster's own endpoints"
        );
    }

    #[tokio::test]
    async fn healthy_primary_stays_routed() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("primary", &["127.0.0.1:8080"], "backup"),
            test_cluster("backup", &["127.0.0.1:9090"]),
        ]);
        let registry = multi_health_registry(&[("primary", &["127.0.0.1:8080"], &[])]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("primary"));
        ctx.health_registry = Some(&registry);

        drop(lb.on_request(&mut ctx).await.unwrap());

        assert_eq!(
            ctx.cluster.as_deref(),
            Some("primary"),
            "the primary has a healthy endpoint, so no failover occurs"
        );
        assert_eq!(ctx.filter_metadata.get("lb.fallback_from"), None);
        let upstream = ctx.upstream.expect("upstream should be set");
        assert_eq!(&*upstream.address, "127.0.0.1:8080");
    }

    #[tokio::test]
    async fn all_down_fallback_serves_in_panic_mode() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("panic-a", &["127.0.0.1:8080"], "panic-b"),
            test_cluster("panic-b", &["127.0.0.1:8081", "127.0.0.1:8082"]),
        ]);
        let registry = multi_health_registry(&[
            ("panic-a", &["127.0.0.1:8080"], &[0]),
            ("panic-b", &["127.0.0.1:8081", "127.0.0.1:8082"], &[0, 1]),
        ]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("panic-a"));
        ctx.health_registry = Some(&registry);

        crate::test_utils::install_metrics_recorder();
        drop(lb.on_request(&mut ctx).await.unwrap());

        assert_eq!(
            ctx.cluster.as_deref(),
            Some("panic-b"),
            "both clusters are fully unhealthy, so panic mode selects from the fallback cluster, not the original primary"
        );
        assert!(ctx.upstream.is_some(), "panic mode should still select an upstream");
        assert_eq!(
            metric_value(r#"praxis_lb_panic_mode_total{cluster="panic-b"}"#).as_deref(),
            Some("1"),
            "panic-mode attribution should name the effective cluster"
        );
        assert_eq!(
            metric_value(r#"praxis_lb_panic_mode_total{cluster="panic-a"}"#),
            None,
            "the routed cluster is not attributed with panic mode"
        );
        assert_eq!(
            metric_value(r#"praxis_lb_fallback_total{cluster="panic-a",fallback="panic-b"}"#).as_deref(),
            Some("1"),
            "the failover into the panicking fallback is still counted"
        );
    }

    #[tokio::test]
    async fn no_fallback_cluster_configured_behaves_like_before() {
        let lb = LoadBalancerFilter::new(&[test_cluster("solo", &["127.0.0.1:8080"])]);
        let registry = multi_health_registry(&[("solo", &["127.0.0.1:8080"], &[0])]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("solo"));
        ctx.health_registry = Some(&registry);

        drop(lb.on_request(&mut ctx).await.unwrap());

        assert_eq!(ctx.cluster.as_deref(), Some("solo"));
        assert_eq!(ctx.filter_metadata.get("lb.fallback_from"), None);
    }

    #[tokio::test]
    async fn explicit_upstream_selection_is_not_substituted_when_its_cluster_is_all_down() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("explicit_primary", &["127.0.0.1:8080"], "explicit_backup"),
            test_cluster("explicit_backup", &["127.0.0.1:9090"]),
        ]);
        let registry = multi_health_registry(&[("explicit_primary", &["127.0.0.1:8080"], &[0])]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("explicit_primary"));
        ctx.health_registry = Some(&registry);
        ctx.upstream = Some(praxis_core::connectivity::Upstream {
            address: Arc::from("127.0.0.1:8080"),
            authority: None,
            base_path: None,
            connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });

        crate::test_utils::install_metrics_recorder();
        drop(lb.on_request(&mut ctx).await.unwrap());

        assert_eq!(
            &*ctx.upstream.expect("preset upstream should be preserved").address,
            "127.0.0.1:8080",
            "an explicit endpoint_selector set ctx.upstream before this filter ran, and the fallback must not substitute it"
        );
        assert_eq!(ctx.filter_metadata.get("lb.fallback_from"), None);
        assert_eq!(
            metric_value(r#"praxis_lb_fallback_total{cluster="explicit_primary",fallback="explicit_backup"}"#),
            None,
            "no fallback metric should be emitted for an explicit upstream selection"
        );
    }

    #[tokio::test]
    async fn retry_state_and_release_follow_the_fallback_cluster() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("primary", &["127.0.0.1:8080"], "backup"),
            cluster_with_strategy(
                "backup",
                &["127.0.0.1:9090"],
                LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
            ),
        ]);
        let registry = multi_health_registry(&[("primary", &["127.0.0.1:8080"], &[0])]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("primary"));
        ctx.health_registry = Some(&registry);
        let (primary, backup) = (&lb.clusters["primary"], &lb.clusters["backup"]);

        drop(lb.on_request(&mut ctx).await.unwrap());

        assert_eq!(
            least_connections_load(&lb, "backup", "127.0.0.1:9090"),
            Some(1),
            "the fallback endpoint is counted in flight"
        );
        assert!(
            ctx.cluster_admission
                .as_ref()
                .is_some_and(|lease| std::ptr::eq(lease.state(), backup.retry_state.as_ref())),
            "the retry budget is tracked against the fallback cluster"
        );
        assert!(
            ctx.retry_policy.as_ref().is_some_and(
                |policy| Arc::ptr_eq(policy, &backup.retry_policy) && !Arc::ptr_eq(policy, &primary.retry_policy)
            ),
            "the fallback cluster's retry policy applies"
        );
        assert_eq!(backup.retry_state.active_requests.load(Ordering::Relaxed), 1);
        assert_eq!(
            primary.retry_state.active_requests.load(Ordering::Relaxed),
            0,
            "the unhealthy routed cluster carries no in-flight request"
        );

        drop(lb.on_response(&mut ctx).await.unwrap());

        assert_eq!(
            least_connections_load(&lb, "backup", "127.0.0.1:9090"),
            Some(0),
            "on_response releases the endpoint on the fallback cluster"
        );
        assert_eq!(
            backup.retry_state.active_requests.load(Ordering::Relaxed),
            0,
            "on_response leaves the fallback cluster's retry state"
        );
    }

    #[tokio::test]
    async fn failover_drops_an_endpoint_pinned_against_the_routed_cluster() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("primary", &["127.0.0.1:8080"], "backup"),
            test_cluster("backup", &["127.0.0.1:9090"]),
        ]);
        let registry = multi_health_registry(&[("primary", &["127.0.0.1:8080"], &[0])]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("primary"));
        ctx.health_registry = Some(&registry);
        ctx.pinned_endpoint_address = Some(Arc::from("127.0.0.1:8080"));

        drop(lb.on_request(&mut ctx).await.unwrap());

        assert_eq!(
            &*ctx.upstream.as_ref().expect("an upstream is selected").address,
            "127.0.0.1:9090",
            "the fallback has no health entry, so a kept pin would be honored and send the request back to the down primary endpoint"
        );
        assert!(ctx.pinned_endpoint_address.is_none(), "the stale pin is consumed");
    }

    #[tokio::test]
    async fn failover_refuses_a_credential_queued_for_any_other_cluster() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("primary", &["127.0.0.1:8080"], "backup"),
            test_cluster("backup", &["127.0.0.1:9090"]),
        ]);
        let registry = multi_health_registry(&[
            ("primary", &["127.0.0.1:8080"], &[0]),
            ("backup", &["127.0.0.1:9090"], &[]),
        ]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        for queued in ["primary", "other"] {
            let mut ctx = crate::test_utils::make_filter_context(&req);
            ctx.cluster = Some(Arc::from("primary"));
            ctx.health_registry = Some(&registry);
            ctx.extensions
                .get_or_insert_with(crate::extensions::QueuedCredentialClusters::default)
                .record(&Arc::from(queued));

            let action = lb.on_request(&mut ctx).await.unwrap();

            assert!(
                matches!(&action, FilterAction::Reject(rejection) if rejection.status == 503),
                "a credential for {queued} must not reach the backup: {action:?}"
            );
            assert!(ctx.upstream.is_none(), "no upstream is selected");
        }
    }

    #[tokio::test]
    async fn failover_keeps_a_credential_queued_for_the_fallback() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("primary", &["127.0.0.1:8080"], "backup"),
            test_cluster("backup", &["127.0.0.1:9090"]),
        ]);
        let registry = multi_health_registry(&[
            ("primary", &["127.0.0.1:8080"], &[0]),
            ("backup", &["127.0.0.1:9090"], &[]),
        ]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("primary"));
        ctx.health_registry = Some(&registry);
        ctx.extensions
            .get_or_insert_with(crate::extensions::QueuedCredentialClusters::default)
            .record(&Arc::from("backup"));

        let action = lb.on_request(&mut ctx).await.unwrap();

        assert!(matches!(action, FilterAction::Continue));
        assert_eq!(&*ctx.upstream.expect("fallback upstream").address, "127.0.0.1:9090");
    }

    /// `router` → `load_balancer` (with `primary` falling back to `backup`)
    /// and `credential_injection` for both clusters, in `order`.
    fn credential_failover_entries(credentials_first: bool) -> Vec<crate::FilterEntry> {
        let lb = r#"
- filter: load_balancer
  clusters:
    - { name: primary, endpoints: ["127.0.0.1:8080"], fallback_cluster: backup }
    - { name: backup, endpoints: ["127.0.0.1:9090"] }
"#;
        let creds = "
- filter: credential_injection
  clusters:
    - { name: primary, header: x-primary-key, value: primary-secret }
    - { name: backup, header: x-backup-key, value: backup-secret }
";
        let router = r#"
- filter: router
  routes:
    - { path_prefix: "/", cluster: primary }
"#;
        let yaml = if credentials_first {
            format!("{router}{creds}{lb}")
        } else {
            format!("{router}{lb}{creds}")
        };
        serde_yaml::from_str(&yaml).unwrap()
    }

    #[tokio::test]
    async fn credential_injection_after_the_load_balancer_injects_the_fallback_credential() {
        let mut entries = credential_failover_entries(false);
        let pipeline = crate::FilterPipeline::build(&mut entries, &crate::FilterRegistry::with_builtins()).unwrap();
        let skip = praxis_core::config::SkipPipelineChecks::default();
        assert!(
            !pipeline
                .ordering_errors(&entries, false, &skip)
                .iter()
                .any(|err| err.contains("credential_injection")),
            "credential_injection after the load balancer is accepted"
        );
        let registry = multi_health_registry(&[
            ("primary", &["127.0.0.1:8080"], &[0]),
            ("backup", &["127.0.0.1:9090"], &[]),
        ]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.health_registry = Some(&registry);

        drop(pipeline.execute_http_request(&mut ctx).await.unwrap());

        assert_eq!(
            &*ctx.upstream.as_ref().expect("fallback upstream").address,
            "127.0.0.1:9090"
        );
        let headers: Vec<&str> = ctx
            .extra_request_headers
            .iter()
            .map(|(name, _)| name.as_ref())
            .collect();
        assert_eq!(
            headers,
            ["x-backup-key"],
            "only the fallback cluster's credential is queued"
        );
    }

    /// Points the request at another cluster or address, as a custom filter can.
    struct MoveRequest(serde_yaml::Value);

    #[async_trait::async_trait]
    impl crate::HttpFilter for MoveRequest {
        fn name(&self) -> &'static str {
            "move_request"
        }

        async fn on_request(&self, ctx: &mut crate::HttpFilterContext<'_>) -> Result<FilterAction, crate::FilterError> {
            if let Some(cluster) = self.0.get("cluster").and_then(|value| value.as_str()) {
                ctx.cluster = Some(Arc::from(cluster));
            }
            if let (Some(address), Some(upstream)) = (
                self.0.get("address").and_then(|value| value.as_str()),
                ctx.upstream.as_mut(),
            ) {
                upstream.address = Arc::from(address);
            }
            Ok(FilterAction::Continue)
        }
    }

    /// Run `credential_failover_entries` with `moves` applied after the
    /// failover, and return the action, final cluster and queued headers.
    async fn run_with_move(moves: &str) -> (FilterAction, Option<String>, Vec<String>) {
        let mut factories = crate::FilterRegistry::with_builtins();
        factories
            .register(
                "move_request",
                crate::FilterFactory::Http(Arc::new(|config| Ok(Box::new(MoveRequest(config.clone()))))),
            )
            .unwrap();
        let mut entries = credential_failover_entries(false);
        entries.insert(2, serde_yaml::from_str(moves).unwrap());
        let pipeline = crate::FilterPipeline::build_with_chains(
            &mut entries,
            &factories,
            &HashMap::new(),
            &praxis_core::config::InsecureOptions::default(),
            &[],
        )
        .unwrap();
        let health = multi_health_registry(&[
            ("primary", &["127.0.0.1:8080"], &[0]),
            ("backup", &["127.0.0.1:9090"], &[]),
        ]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.health_registry = Some(&health);
        let action = pipeline.execute_http_request(&mut ctx).await.unwrap();
        let queued = ctx.extra_request_headers.iter().map(|(name, _)| name.to_string());
        (action, ctx.cluster.as_deref().map(str::to_owned), queued.collect())
    }

    #[tokio::test]
    async fn no_filter_can_move_a_failed_over_request() {
        for (moves, served) in [
            ("cluster: primary", true),
            ("cluster: backup", true),
            ("cluster: other", false),
            ("address: '127.0.0.1:6060'", false),
        ] {
            let mover = format!("{{ filter: move_request, {moves} }}");
            let branch = format!(
                "{{ filter: request_id, branch_chains: [{{ name: b, chains: [{{ name: c, filters: [{mover}] }}] }}] }}"
            );
            for entry in [mover, branch] {
                let (action, cluster, queued) = run_with_move(&entry).await;
                if served {
                    assert!(matches!(action, FilterAction::Continue), "{entry}: {action:?}");
                    assert_eq!(cluster.as_deref(), Some("backup"), "{entry}");
                    assert!(queued.contains(&"x-backup-key".to_owned()), "{entry}: {queued:?}");
                } else {
                    assert!(
                        matches!(&action, FilterAction::Reject(rejection) if rejection.status == 503),
                        "{entry}: {action:?}"
                    );
                    assert!(!queued.contains(&"x-backup-key".to_owned()), "{entry}: {queued:?}");
                }
                assert!(!queued.contains(&"x-primary-key".to_owned()), "{entry}: {queued:?}");
            }
        }
    }

    #[test]
    fn endpoint_selector_after_a_failover_load_balancer_is_rejected() {
        let skip = praxis_core::config::SkipPipelineChecks::default();
        for (selector_first, rejected) in [(false, true), (true, false)] {
            let mut entries = credential_failover_entries(false);
            let selector = serde_yaml::from_str("{ filter: endpoint_selector, source_header: x-endpoint }").unwrap();
            entries.insert(if selector_first { 1 } else { entries.len() }, selector);
            let pipeline = crate::FilterPipeline::build(&mut entries, &crate::FilterRegistry::with_builtins()).unwrap();

            let errors = pipeline.ordering_errors(&entries, false, &skip);

            assert_eq!(
                errors
                    .iter()
                    .any(|err| err.contains("runs after a load_balancer with a fallback_cluster")),
                rejected,
                "selector first: {selector_first}: {errors:?}"
            );
        }
    }

    #[test]
    fn credential_injection_before_a_failover_load_balancer_is_rejected() {
        let mut entries = credential_failover_entries(true);
        let pipeline = crate::FilterPipeline::build(&mut entries, &crate::FilterRegistry::with_builtins()).unwrap();
        let skip = praxis_core::config::SkipPipelineChecks::default();

        let errors = pipeline.ordering_errors(&entries, false, &skip);

        assert!(
            errors
                .iter()
                .any(|err| err.contains("credential_injection runs before a load_balancer with a fallback_cluster")),
            "the routed cluster's credential would reach the fallback: {errors:?}"
        );
    }

    /// `router`, then `credential_injection` inside an unconditional branch
    /// that rejoins the main path, with the failover `load_balancer` before
    /// or after the branch host.
    fn branch_credential_failover_entries(lb_first: bool) -> Vec<crate::FilterEntry> {
        let router = r#"
- filter: router
  routes:
    - { path_prefix: "/", cluster: primary }
"#;
        let host = "
- filter: request_id
  branch_chains:
    - name: inject_creds
      chains:
        - name: creds_chain
          filters:
            - filter: credential_injection
              clusters:
                - { name: primary, header: x-primary-key, value: primary-secret }
                - { name: backup, header: x-backup-key, value: backup-secret }
";
        let lb = r#"
- filter: load_balancer
  clusters:
    - { name: primary, endpoints: ["127.0.0.1:8080"], fallback_cluster: backup }
    - { name: backup, endpoints: ["127.0.0.1:9090"] }
"#;
        let yaml = if lb_first {
            format!("{router}{lb}{host}")
        } else {
            format!("{router}{host}{lb}")
        };
        serde_yaml::from_str(&yaml).unwrap()
    }

    #[test]
    fn credential_injection_in_a_branch_before_a_failover_load_balancer_is_rejected() {
        let mut entries = branch_credential_failover_entries(false);
        let pipeline = crate::FilterPipeline::build_with_chains(
            &mut entries,
            &crate::FilterRegistry::with_builtins(),
            &HashMap::new(),
            &praxis_core::config::InsecureOptions::default(),
            &[],
        )
        .unwrap();
        let skip = praxis_core::config::SkipPipelineChecks::default();

        let errors = pipeline.ordering_errors(&entries, false, &skip);

        assert!(
            errors
                .iter()
                .any(|err| err.contains("credential_injection runs before a load_balancer with a fallback_cluster")),
            "a branch credential rejoining ahead of the load balancer must be rejected: {errors:?}"
        );
    }

    #[test]
    fn credential_injection_in_a_branch_after_a_failover_load_balancer_is_accepted() {
        let mut entries = branch_credential_failover_entries(true);
        let pipeline = crate::FilterPipeline::build_with_chains(
            &mut entries,
            &crate::FilterRegistry::with_builtins(),
            &HashMap::new(),
            &praxis_core::config::InsecureOptions::default(),
            &[],
        )
        .unwrap();
        let skip = praxis_core::config::SkipPipelineChecks::default();

        let errors = pipeline.ordering_errors(&entries, false, &skip);

        assert!(
            !errors.iter().any(|err| err.contains("credential_injection")),
            "a branch credential after the load balancer is accepted: {errors:?}"
        );
    }

    #[test]
    fn credential_injection_before_a_skipped_terminal_host_is_rejected() {
        let yaml = r#"
- filter: router
  routes:
    - { path_prefix: "/", cluster: primary }
- filter: credential_injection
  clusters:
    - { name: primary, header: x-primary-key, value: primary-secret }
    - { name: backup, header: x-backup-key, value: backup-secret }
- filter: request_id
  conditions:
    - when: { path_prefix: "/local" }
  branch_chains:
    - name: local_only
      rejoin: terminal
      chains:
        - name: local_chain
          filters:
            - filter: static_response
              status: 200
- filter: load_balancer
  clusters:
    - { name: primary, endpoints: ["127.0.0.1:8080"], fallback_cluster: backup }
    - { name: backup, endpoints: ["127.0.0.1:9090"] }
"#;
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(yaml).unwrap();
        let pipeline = crate::FilterPipeline::build_with_chains(
            &mut entries,
            &crate::FilterRegistry::with_builtins(),
            &HashMap::new(),
            &praxis_core::config::InsecureOptions::default(),
            &[],
        )
        .unwrap();
        let skip = praxis_core::config::SkipPipelineChecks::default();

        let errors = pipeline.ordering_errors(&entries, false, &skip);

        assert!(
            errors
                .iter()
                .any(|err| err.contains("credential_injection runs before a load_balancer with a fallback_cluster")),
            "a skipped host must carry the credential to the load balancer: {errors:?}"
        );
    }

    /// `router`, a `circuit_breaker` for `breaker_cluster`, and a failover
    /// `load_balancer`, with the breaker before or after the load balancer.
    fn breaker_failover_pipeline(breaker_cluster: &str, breaker_first: bool) -> (crate::FilterPipeline, Vec<String>) {
        let router = r#"
- filter: router
  routes:
    - { path_prefix: "/", cluster: primary }
"#;
        let breaker = format!(
            "
- filter: circuit_breaker
  clusters:
    - {{ name: {breaker_cluster}, consecutive_failures: 5, recovery_window_secs: 30 }}
"
        );
        let lb = r#"
- filter: load_balancer
  clusters:
    - { name: primary, endpoints: ["127.0.0.1:8080"], fallback_cluster: backup }
    - { name: backup, endpoints: ["127.0.0.1:9090"] }
"#;
        let yaml = if breaker_first {
            format!("{router}{breaker}{lb}")
        } else {
            format!("{router}{lb}{breaker}")
        };
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
        let pipeline = crate::FilterPipeline::build(&mut entries, &crate::FilterRegistry::with_builtins()).unwrap();
        let errors = pipeline.ordering_errors(&entries, false, &praxis_core::config::SkipPipelineChecks::default());
        (pipeline, errors)
    }

    #[test]
    fn circuit_breaker_for_the_primary_before_a_failover_load_balancer_is_rejected() {
        let (_, errors) = breaker_failover_pipeline("primary", true);

        assert!(
            errors
                .iter()
                .any(|err| err.contains("circuit_breaker for cluster 'primary' runs before a load_balancer")),
            "the fallback's outcomes would trip the primary's breaker: {errors:?}"
        );
    }

    #[test]
    fn circuit_breaker_for_the_fallback_before_a_failover_load_balancer_warns() {
        let (pipeline, errors) = breaker_failover_pipeline("backup", true);

        assert!(
            !errors.iter().any(|err| err.contains("circuit_breaker")),
            "a fallback-only breaker is not an error: {errors:?}"
        );
        let warnings = pipeline.ordering_warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("circuit_breaker for fallback cluster 'backup' runs before the load_balancer")),
            "failed-over requests skip the breaker: {warnings:?}"
        );
    }

    #[test]
    fn circuit_breaker_after_a_failover_load_balancer_is_accepted() {
        for cluster in ["primary", "backup"] {
            let (pipeline, errors) = breaker_failover_pipeline(cluster, false);

            assert!(
                !errors.iter().any(|err| err.contains("circuit_breaker")),
                "{cluster}: {errors:?}"
            );
            assert!(
                !pipeline
                    .ordering_warnings()
                    .iter()
                    .any(|w| w.contains("circuit_breaker")),
                "{cluster}: breaker after the load balancer sees the effective cluster"
            );
        }
    }

    /// Ordering errors for `host_and_breaker` placed between the router and a
    /// failover `load_balancer` named `lb`.
    fn breaker_layout_errors(host_and_breaker: &str) -> Vec<String> {
        let yaml = format!(
            r#"
- filter: router
  routes:
    - {{ path_prefix: "/", cluster: primary }}
{host_and_breaker}
- filter: load_balancer
  name: lb
  clusters:
    - {{ name: primary, endpoints: ["127.0.0.1:8080"], fallback_cluster: backup }}
    - {{ name: backup, endpoints: ["127.0.0.1:9090"] }}
"#
        );
        let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
        let pipeline = crate::FilterPipeline::build_with_chains(
            &mut entries,
            &crate::FilterRegistry::with_builtins(),
            &HashMap::new(),
            &praxis_core::config::InsecureOptions::default(),
            &[],
        )
        .unwrap();
        pipeline.ordering_errors(&entries, false, &praxis_core::config::SkipPipelineChecks::default())
    }

    #[test]
    fn circuit_breaker_jumped_over_by_an_unconditional_skip_is_accepted() {
        let errors = breaker_layout_errors(
            "
- filter: request_id
  branch_chains:
    - name: jump_to_lb
      rejoin: lb
      chains:
        - name: jump_chain
          filters:
            - filter: request_id
- filter: circuit_breaker
  clusters:
    - { name: primary, consecutive_failures: 5, recovery_window_secs: 30 }
",
        );

        assert!(
            !errors.iter().any(|err| err.contains("circuit_breaker")),
            "a breaker no path reaches cannot precede the load balancer: {errors:?}"
        );
    }

    #[test]
    fn circuit_breaker_after_a_terminated_nested_path_is_accepted() {
        let errors = breaker_layout_errors(
            "
- filter: headers
  request_add:
    - { name: X-Tag, value: checked }
  branch_chains:
    - name: optional_branch
      on_result:
        filter: headers
        result: tagged
      chains:
        - name: optional_chain
          filters:
            - filter: request_id
              branch_chains:
                - name: respond_now
                  rejoin: terminal
                  chains:
                    - name: respond_chain
                      filters:
                        - filter: static_response
                          status: 200
            - filter: circuit_breaker
              clusters:
                - { name: primary, consecutive_failures: 5, recovery_window_secs: 30 }
",
        );

        assert!(
            !errors.iter().any(|err| err.contains("circuit_breaker")),
            "a breaker behind a terminating response never precedes the load balancer: {errors:?}"
        );
    }

    #[test]
    fn fallback_clusters_lists_declared_targets() {
        let lb = LoadBalancerFilter::new(&[
            cluster_with_fallback("primary", &["127.0.0.1:8080"], "backup"),
            test_cluster("backup", &["127.0.0.1:9090"]),
        ]);

        assert_eq!(lb.fallback_clusters(), vec!["backup".to_owned()]);
    }

    #[cfg(feature = "upstream-binding")]
    #[tokio::test]
    async fn bound_upstream_failover_keeps_the_frozen_binding_and_is_not_rerun() {
        crate::test_utils::install_metrics_recorder();
        let lb = LoadBalancerFilter::try_new_with_source(
            &[
                cluster_with_fallback("bound-primary", &["127.0.0.1:8080"], "bound-backup"),
                test_cluster("bound-backup", &["127.0.0.1:9090"]),
            ],
            super::super::ClusterSource::BoundUpstream,
        )
        .expect("a valid bound-source load balancer builds");
        let registry = multi_health_registry(&[("bound-primary", &["127.0.0.1:8080"], &[0])]);
        let req = crate::test_utils::make_request(http::Method::GET, "/");
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.publish_bound_upstream(Arc::from("bound-primary"), None, None)
            .expect("publish before freeze succeeds");
        ctx.health_registry = Some(&registry);
        let failovers = r#"praxis_lb_fallback_total{cluster="bound-primary",fallback="bound-backup"}"#;

        drop(
            lb.on_request(&mut ctx)
                .await
                .expect("bound failover selects an endpoint"),
        );

        assert_eq!(
            ctx.bound_cluster(),
            Some("bound-primary"),
            "the frozen logical binding keeps the routed cluster"
        );
        assert_eq!(
            ctx.cluster.as_deref(),
            Some("bound-backup"),
            "selection, logs, and release key off the effective cluster"
        );
        assert_eq!(ctx.filter_metadata.get("lb.fallback_from"), Some("bound-primary"));
        assert_eq!(
            metric_value(failovers).as_deref(),
            Some("1"),
            "the failover is counted once"
        );

        drop(
            lb.on_request(&mut ctx)
                .await
                .expect("re-running after selection is a no-op, not a bound-cluster conflict"),
        );

        assert_eq!(
            &*ctx.upstream.as_ref().expect("the upstream is kept").address,
            "127.0.0.1:9090"
        );
        assert_eq!(ctx.cluster.as_deref(), Some("bound-backup"));
        assert_eq!(ctx.filter_metadata.get("lb.fallback_from"), Some("bound-primary"));
        assert_eq!(
            metric_value(failovers).as_deref(),
            Some("1"),
            "the failover is not counted twice"
        );
    }
}

// -----------------------------------------------------------------------------
// Selected Cluster Application Tests
// -----------------------------------------------------------------------------

/// Cluster selection publishes declared modalities and clears them on reselection.
#[tokio::test]
async fn selected_application_input_modalities_follow_cluster() {
    use praxis_core::config::InputModality::{Image, Text};

    let mut vision = cluster_with_application(
        "vision",
        &["127.0.0.1:8080"],
        Some("openai_chat_completions"),
        Some("vllm"),
    );
    vision.http.input_modalities.extend([Text, Image]);
    let mut text = vision.clone();
    text.name = Arc::from("text");
    text.http.input_modalities.remove(&Image);
    let mut modality_only = test_cluster("modality-only", &["127.0.0.1:8080"]);
    modality_only.http.input_modalities.insert(Image);
    let untagged = test_cluster("untagged", &["127.0.0.1:8080"]);
    let lb = LoadBalancerFilter::new(&[vision, text, modality_only, untagged]);
    let req = crate::test_utils::make_request(http::Method::POST, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    assert!(!ctx.selected_input_modality_declared(Image));

    for (cluster, has_text, has_image) in [
        ("vision", true, true),
        ("text", true, false),
        ("modality-only", false, true),
        ("untagged", false, false),
    ] {
        ctx.upstream = None;
        ctx.cluster = Some(Arc::from(cluster));
        drop(lb.on_request(&mut ctx).await.unwrap());
        assert_eq!(ctx.selected_input_modality_declared(Text), has_text, "{cluster}");
        assert_eq!(ctx.selected_input_modality_declared(Image), has_image, "{cluster}");
    }
}

#[tokio::test]
async fn on_request_publishes_selected_application_ordinary_path() {
    let lb = LoadBalancerFilter::new(&[cluster_with_application(
        "llm",
        &["127.0.0.1:8080"],
        Some("openai_chat_completions"),
        Some("vllm"),
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("llm"));

    drop(lb.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.selected_application_protocol(),
        Some("openai_chat_completions"),
        "ordinary selection should publish the selected cluster's application protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        Some("vllm"),
        "ordinary selection should publish the selected cluster's application provider"
    );
}

#[tokio::test]
async fn on_request_publishes_selected_application_for_preset_upstream() {
    let lb = LoadBalancerFilter::new(&[cluster_with_application(
        "llm",
        &["127.0.0.1:8080"],
        Some("openai_chat_completions"),
        Some("vllm"),
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("llm"));
    ctx.upstream = Some(praxis_core::connectivity::Upstream {
        address: Arc::from("10.0.0.7:8000"),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });

    drop(lb.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.upstream.as_ref().map(|upstream| upstream.address.as_ref()),
        Some("10.0.0.7:8000"),
        "a preset upstream (e.g. from endpoint_selector) must be kept"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        Some("vllm"),
        "the routed cluster's metadata must be published even when the upstream was preset"
    );
}

#[tokio::test]
async fn on_request_publishes_selected_application_pinned_endpoint() {
    let lb = LoadBalancerFilter::new(&[cluster_with_application(
        "llm",
        &["127.0.0.1:8080"],
        Some("openai_responses"),
        Some("openai"),
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("llm"));
    ctx.pinned_endpoint_address = Some(Arc::from("127.0.0.1:8080"));

    drop(lb.on_request(&mut ctx).await.unwrap());

    assert!(ctx.upstream.is_some(), "the pinned endpoint should have been used");
    assert_eq!(
        ctx.selected_application_protocol(),
        Some("openai_responses"),
        "the pinned-endpoint path should publish the selected cluster's application protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        Some("openai"),
        "the pinned-endpoint path should publish the selected cluster's application provider"
    );
}

#[tokio::test]
async fn on_request_publishes_selected_application_panic_mode() {
    let lb = LoadBalancerFilter::new(&[cluster_with_application(
        "llm",
        &["127.0.0.1:8080", "127.0.0.1:8081"],
        Some("openai_chat_completions"),
        Some("vllm"),
    )]);
    let registry = health_registry("llm", &["127.0.0.1:8080", "127.0.0.1:8081"], &[0, 1]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("llm"));
    ctx.health_registry = Some(&registry);

    drop(lb.on_request(&mut ctx).await.unwrap());

    assert!(ctx.upstream.is_some(), "panic mode should still select an upstream");
    assert_eq!(
        ctx.selected_application_protocol(),
        Some("openai_chat_completions"),
        "panic-mode selection should publish the selected cluster's application protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        Some("vllm"),
        "panic-mode selection should publish the selected cluster's application provider"
    );
}

#[tokio::test]
async fn on_request_leaves_application_absent_for_untagged_cluster() {
    let lb = LoadBalancerFilter::new(&[test_cluster("web", &["127.0.0.1:8080"])]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("web"));

    drop(lb.on_request(&mut ctx).await.unwrap());

    assert!(
        ctx.upstream.is_some(),
        "an untagged cluster should still select an upstream"
    );
    assert_eq!(
        ctx.selected_application_protocol(),
        None,
        "an untagged cluster must not publish an application protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        None,
        "an untagged cluster must not publish an application provider"
    );
}

#[tokio::test]
async fn on_request_leaves_application_absent_on_failed_selection() {
    let lb = LoadBalancerFilter::new(&[cluster_with_application(
        "empty",
        &[],
        Some("openai_chat_completions"),
        Some("vllm"),
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("empty"));

    let result = lb.on_request(&mut ctx).await;

    assert!(result.is_err(), "a cluster with no endpoints must fail selection");
    assert_eq!(
        ctx.selected_application_protocol(),
        None,
        "a failed selection must not publish an application protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        None,
        "a failed selection must not publish an application provider"
    );
}

#[tokio::test]
async fn selected_application_survives_on_response() {
    let lb = LoadBalancerFilter::new(&[cluster_with_application(
        "llm",
        &["127.0.0.1:8080"],
        Some("openai_responses"),
        Some("openai"),
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("llm"));

    drop(lb.on_request(&mut ctx).await.unwrap());
    drop(lb.on_response(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.selected_application_protocol(),
        Some("openai_responses"),
        "the response phase must observe the same application protocol published at selection"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        Some("openai"),
        "the response phase must observe the same application provider published at selection"
    );
}

#[tokio::test]
async fn transport_retry_does_not_change_selected_application() {
    let lb = LoadBalancerFilter::new(&[cluster_with_application(
        "llm",
        &["127.0.0.1:8080", "127.0.0.1:8081"],
        Some("openai_chat_completions"),
        Some("vllm"),
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("llm"));

    drop(lb.on_request(&mut ctx).await.unwrap());

    let reselector = ctx.endpoint_reselector.clone().expect("reselector should be set");
    let attempted = ctx.attempted_endpoints.clone();
    let next = reselector
        .select_address(None, &attempted)
        .expect("an alternate endpoint should be available for retry");
    ctx.upstream = Some(reselector.build_upstream(next));

    assert_eq!(
        ctx.selected_application_protocol(),
        Some("openai_chat_completions"),
        "a transport retry must not change the published application protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        Some("vllm"),
        "a transport retry must not change the published application provider"
    );
}

#[tokio::test]
async fn selected_application_survives_pipeline_drop() {
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("llm"));

    {
        let lb = LoadBalancerFilter::new(&[cluster_with_application(
            "llm",
            &["127.0.0.1:8080"],
            Some("openai_chat_completions"),
            Some("vllm"),
        )]);
        drop(lb.on_request(&mut ctx).await.unwrap());
    }

    assert_eq!(
        ctx.selected_application_protocol(),
        Some("openai_chat_completions"),
        "dropping the selecting pipeline (as a hot reload does) must not disturb this exchange's protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        Some("vllm"),
        "dropping the selecting pipeline (as a hot reload does) must not disturb this exchange's provider"
    );
}

#[tokio::test]
async fn irr_style_reuse_untagged_step_clears_prior_application() {
    let tagged_step = LoadBalancerFilter::new(&[cluster_with_application(
        "llm",
        &["127.0.0.1:8080"],
        Some("openai_chat_completions"),
        Some("vllm"),
    )]);
    let untagged_step = LoadBalancerFilter::new(&[test_cluster("web", &["127.0.0.1:9090"])]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    ctx.cluster = Some(Arc::from("llm"));
    drop(tagged_step.on_request(&mut ctx).await.unwrap());
    assert_eq!(
        ctx.selected_application_protocol(),
        Some("openai_chat_completions"),
        "the first step must publish its tagged cluster's application protocol"
    );

    ctx.upstream = None;
    ctx.cluster = Some(Arc::from("web"));
    drop(untagged_step.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.selected_application_protocol(),
        None,
        "a later untagged step reusing the same extensions must not observe the prior step's protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        None,
        "a later untagged step reusing the same extensions must not observe the prior step's provider"
    );
}

// -----------------------------------------------------------------------------
// Bound Upstream Source Tests
// -----------------------------------------------------------------------------

#[cfg(feature = "upstream-binding")]
#[test]
fn consumes_bound_upstream_reflects_cluster_source() {
    let router_lb = LoadBalancerFilter::new(&[test_cluster("backend", &["127.0.0.1:8080"])]);
    assert!(
        !router_lb.consumes_bound_upstream(),
        "the default router source must not consume a binding"
    );

    let bound_lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &["127.0.0.1:8080"])],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    assert!(
        bound_lb.consumes_bound_upstream(),
        "the bound_upstream source must report that it consumes a binding"
    );
}

#[test]
fn from_config_rejects_unknown_cluster_source() {
    let config: serde_yaml::Value = serde_yaml::from_str(
        r#"
cluster_source: sideways
clusters:
  - name: backend
    endpoints: ["127.0.0.1:8080"]
"#,
    )
    .unwrap();

    let error = LoadBalancerFilter::from_config(&config)
        .err()
        .expect("an unknown cluster_source value must be rejected");
    assert!(
        error.to_string().contains("sideways") || error.to_string().contains("variant"),
        "the error should identify the invalid cluster_source: {error}"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_selects_bound_cluster_from_config() {
    let config: serde_yaml::Value = serde_yaml::from_str(
        r#"
cluster_source: bound_upstream
clusters:
  - name: backend
    endpoints: ["127.0.0.1:8080"]
    http:
      application_protocol: openai_responses
      application_provider: openai
"#,
    )
    .unwrap();
    let lb = LoadBalancerFilter::from_config(&config).unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.publish_bound_upstream(
        Arc::from("backend"),
        Some(Arc::from("openai_responses")),
        Some(Arc::from("openai")),
    )
    .unwrap();

    let action = lb.on_request(&mut ctx).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "a resolved bound selection should continue"
    );
    let upstream = ctx
        .upstream
        .as_ref()
        .expect("upstream should be selected from the bound cluster");
    assert_eq!(
        &*upstream.address, "127.0.0.1:8080",
        "the endpoint must come from the bound cluster"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("backend"),
        "the bound path must seed ctx.cluster so retry, health, and release paths key off the same cluster"
    );
    assert_eq!(
        ctx.selected_application_protocol(),
        Some("openai_responses"),
        "the bound path must publish the selected cluster's application protocol"
    );
    assert_eq!(
        ctx.selected_application_provider(),
        Some("openai"),
        "the bound path must publish the selected cluster's application provider"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_does_not_mutate_binding() {
    let lb = LoadBalancerFilter::try_new_with_source(
        &[cluster_with_application(
            "backend",
            &["127.0.0.1:8080"],
            Some("openai_responses"),
            Some("openai"),
        )],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.publish_bound_upstream(
        Arc::from("backend"),
        Some(Arc::from("bound_proto")),
        Some(Arc::from("bound_prov")),
    )
    .unwrap();

    drop(lb.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.bound_cluster(),
        Some("backend"),
        "the frozen binding cluster must be untouched by endpoint selection"
    );
    assert_eq!(
        ctx.bound_application_protocol(),
        Some("bound_proto"),
        "the frozen binding protocol must be untouched by endpoint selection"
    );
    assert_eq!(
        ctx.bound_application_provider(),
        Some("bound_prov"),
        "the frozen binding provider must be untouched by endpoint selection"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_rejects_conflicting_context_cluster() {
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &["127.0.0.1:8080"])],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("stale"));
    ctx.publish_bound_upstream(Arc::from("backend"), None, None).unwrap();

    let error = lb.on_request(&mut ctx).await.unwrap_err();

    assert_eq!(
        ctx.cluster.as_deref(),
        Some("stale"),
        "a conflicting exchange selection must remain visible for diagnostics"
    );
    assert!(
        ctx.upstream.is_none(),
        "a conflicting selection must not choose an endpoint"
    );
    assert!(
        error.to_string().contains("conflicts with bound cluster 'backend'"),
        "the error must name both selection domains: {error}"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_preserves_retry_policy_when_conflict_is_rejected() {
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &["127.0.0.1:8080"])],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("stale"));
    ctx.route_retry_policy = Some(Arc::new(praxis_core::config::RetryPolicy::default()));
    ctx.publish_bound_upstream(Arc::from("backend"), None, None).unwrap();

    let error = lb.on_request(&mut ctx).await.unwrap_err();

    assert!(
        ctx.route_retry_policy.is_some(),
        "rejected resolution must not mutate retry state"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("stale"),
        "rejected resolution must not overwrite the selected cluster"
    );
    assert!(
        error.to_string().contains("conflicts with bound cluster"),
        "error should report the conflict with the bound cluster: {error}"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_with_existing_upstream_preserves_context() {
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &["127.0.0.1:8080"])],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("already-selected"));
    ctx.upstream = Some(praxis_core::connectivity::Upstream {
        address: Arc::from("127.0.0.1:9090"),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    });
    ctx.publish_bound_upstream(Arc::from("backend"), None, None).unwrap();

    let action = lb.on_request(&mut ctx).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "an existing upstream should let the pipeline continue: {action:?}"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("already-selected"),
        "an existing upstream should keep its selected cluster"
    );
    assert_eq!(
        ctx.upstream.as_ref().map(|upstream| upstream.address.as_ref()),
        Some("127.0.0.1:9090"),
        "an existing upstream should not be replaced by the bound cluster's endpoint"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_honors_session_affinity() {
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &["127.0.0.1:8080", "127.0.0.1:8081"])],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.publish_bound_upstream(Arc::from("backend"), None, None).unwrap();
    ctx.pinned_endpoint_address = Some(Arc::from("127.0.0.1:8081"));

    drop(lb.on_request(&mut ctx).await.unwrap());

    assert_eq!(
        ctx.upstream.as_ref().map(|upstream| upstream.address.as_ref()),
        Some("127.0.0.1:8081"),
        "the bound cluster should honor the pinned session-affinity endpoint"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("backend"),
        "the bound cluster should become the selected cluster"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_skips_unhealthy_endpoints() {
    let endpoints = ["127.0.0.1:8080", "127.0.0.1:8081"];
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &endpoints)],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let registry = health_registry("backend", &endpoints, &[0]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    for _ in 0..4 {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.publish_bound_upstream(Arc::from("backend"), None, None).unwrap();
        ctx.health_registry = Some(&registry);

        drop(lb.on_request(&mut ctx).await.unwrap());

        assert_eq!(
            ctx.upstream.as_ref().map(|upstream| upstream.address.as_ref()),
            Some("127.0.0.1:8081"),
            "the bound load balancer must skip the unhealthy endpoint"
        );
        assert_eq!(
            ctx.selected_endpoint_index,
            Some(1),
            "the healthy endpoint's index must be recorded for release"
        );
    }
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_panics_to_all_endpoints_when_none_are_healthy() {
    let endpoints = ["127.0.0.1:8080", "127.0.0.1:8081"];
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &endpoints)],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let registry = health_registry("backend", &endpoints, &[0, 1]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut reached = std::collections::HashSet::new();

    for _ in 0..4 {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.publish_bound_upstream(Arc::from("backend"), None, None).unwrap();
        ctx.health_registry = Some(&registry);

        drop(lb.on_request(&mut ctx).await.unwrap());

        assert!(
            ctx.selected_endpoint_index.is_some(),
            "panic mode must still record the selected endpoint for release"
        );
        reached.extend(ctx.upstream.map(|upstream| upstream.address.to_string()));
    }

    assert_eq!(
        reached,
        endpoints.iter().map(ToString::to_string).collect(),
        "with every endpoint down, panic mode spreads over all of them"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_preserves_consistent_hash_selection() {
    let cluster = cluster_with_strategy(
        "backend",
        &["127.0.0.1:8080", "127.0.0.1:8081", "127.0.0.1:8082"],
        LoadBalancerStrategy::Parameterised(ParameterisedStrategy::ConsistentHash(ConsistentHashOpts {
            header: Some("x-session".to_owned()),
        })),
    );
    let lb = LoadBalancerFilter::try_new_with_source(&[cluster], super::ClusterSource::BoundUpstream).unwrap();
    let mut req = crate::test_utils::make_request(http::Method::GET, "/different-paths-do-not-matter");
    req.headers
        .insert("x-session", http::HeaderValue::from_static("stable-key"));

    let mut first = crate::test_utils::make_filter_context(&req);
    first.publish_bound_upstream(Arc::from("backend"), None, None).unwrap();
    drop(lb.on_request(&mut first).await.unwrap());

    let mut second = crate::test_utils::make_filter_context(&req);
    second.publish_bound_upstream(Arc::from("backend"), None, None).unwrap();
    drop(lb.on_request(&mut second).await.unwrap());

    assert_eq!(
        first.upstream.as_ref().map(|upstream| upstream.address.as_ref()),
        second.upstream.as_ref().map(|upstream| upstream.address.as_ref()),
        "bound selection must use the same strategy and hash key as router-source selection"
    );
}

#[tokio::test]
async fn bound_upstream_source_errors_when_unbound() {
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &["127.0.0.1:8080"])],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    let error = lb.on_request(&mut ctx).await.unwrap_err();

    assert!(
        error.to_string().contains("no upstream is bound"),
        "a bound-source LB with no binding must fail closed: {error}"
    );
    assert!(ctx.upstream.is_none(), "no upstream may be selected without a binding");
    assert!(
        ctx.cluster.is_none(),
        "a failed bound resolution must not seed the exchange cluster"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_errors_when_bound_cluster_not_declared() {
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &["127.0.0.1:8080"])],
        super::ClusterSource::BoundUpstream,
    )
    .unwrap();
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.publish_bound_upstream(Arc::from("other"), None, None).unwrap();

    let error = lb.on_request(&mut ctx).await.unwrap_err();

    assert!(
        error.to_string().contains("not declared in this load_balancer"),
        "a binding to a cluster this load balancer does not declare must fail closed: {error}"
    );
    assert!(
        ctx.upstream.is_none(),
        "no upstream may be selected for an undeclared cluster"
    );
    assert!(
        ctx.cluster.is_none(),
        "an undeclared bound cluster must not be seeded as the exchange cluster"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_upstream_source_accepts_matching_context_cluster() {
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("backend", &["127.0.0.1:8080"])],
        super::ClusterSource::BoundUpstream,
    )
    .expect("a valid bound-source load balancer builds");
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.cluster = Some(Arc::from("backend"));
    ctx.publish_bound_upstream(Arc::from("backend"), None, None)
        .expect("publish before freeze succeeds");

    let action = lb
        .on_request(&mut ctx)
        .await
        .expect("an exchange cluster that agrees with the binding is accepted");

    assert!(
        matches!(action, FilterAction::Continue),
        "an agreeing exchange cluster should continue: {action:?}"
    );
    assert_eq!(
        ctx.upstream.as_ref().map(|upstream| upstream.address.as_ref()),
        Some("127.0.0.1:8080"),
        "the endpoint must come from the bound cluster"
    );
    assert_eq!(
        ctx.cluster.as_deref(),
        Some("backend"),
        "an agreeing exchange cluster is left in place"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn bound_upstream_clusters_lists_declared_clusters_only_for_the_bound_source() {
    let clusters = r#"
clusters:
  - name: alpha
    endpoints: ["127.0.0.1:8080"]
  - name: beta
    endpoints: ["127.0.0.1:8081"]
"#;
    let bound: serde_yaml::Value =
        serde_yaml::from_str(&format!("cluster_source: bound_upstream{clusters}")).expect("valid YAML");
    let router: serde_yaml::Value = serde_yaml::from_str(clusters).expect("valid YAML");
    let bound_lb = LoadBalancerFilter::from_config(&bound).expect("the bound source parses");
    let router_lb = LoadBalancerFilter::from_config(&router).expect("the default source parses");

    let mut declared = bound_lb.bound_upstream_clusters();
    declared.sort();

    assert_eq!(
        declared,
        vec!["alpha".to_owned(), "beta".to_owned()],
        "a bound-source load balancer reports every cluster it can resolve from the binding"
    );
    assert!(
        router_lb.bound_upstream_clusters().is_empty(),
        "a router-source load balancer resolves nothing from the binding"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn declared_cluster_metadata_is_sorted_and_keeps_untagged_clusters() {
    let lb = LoadBalancerFilter::new(&[
        cluster_with_application("zeta", &["127.0.0.1:8080"], Some("openai_responses"), Some("openai")),
        test_cluster("alpha", &["127.0.0.1:8081"]),
        cluster_with_application("mid", &["127.0.0.1:8082"], Some("openai_chat_completions"), None),
    ]);

    let declared = lb.declared_cluster_metadata();

    let names: Vec<&str> = declared.iter().map(|decl| decl.name.as_ref()).collect();
    assert_eq!(
        names,
        vec!["alpha", "mid", "zeta"],
        "declarations are sorted by cluster name so the catalog is deterministic"
    );
    let tags: Vec<(Option<&str>, Option<&str>)> = declared
        .iter()
        .map(|decl| (decl.metadata.protocol(), decl.metadata.provider()))
        .collect();
    assert_eq!(
        tags,
        vec![
            (None, None),
            (Some("openai_chat_completions"), None),
            (Some("openai_responses"), Some("openai")),
        ],
        "every cluster is declared, with untagged ones carrying no metadata"
    );
}

#[cfg(feature = "upstream-binding")]
#[test]
fn explicit_router_cluster_source_parses_as_the_default() {
    let config: serde_yaml::Value = serde_yaml::from_str(
        r#"
cluster_source: router
clusters:
  - name: backend
    endpoints: ["127.0.0.1:8080"]
"#,
    )
    .expect("valid YAML");

    let lb = LoadBalancerFilter::from_config(&config).expect("an explicit router source is accepted");

    assert!(
        !lb.consumes_bound_upstream(),
        "an explicit router source behaves like the omitted default"
    );
    assert!(
        lb.bound_upstream_clusters().is_empty(),
        "an explicit router source resolves nothing from the binding"
    );
    assert_eq!(
        lb.load_balancer_clusters(),
        vec!["backend".to_owned()],
        "the declared cluster is still served through the router path"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_source_releases_least_connections_on_response() {
    let cluster = cluster_with_strategy(
        "backend",
        &["127.0.0.1:8080"],
        LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
    );
    let lb = LoadBalancerFilter::try_new_with_source(&[cluster], super::ClusterSource::BoundUpstream)
        .expect("a valid bound-source load balancer builds");
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.publish_bound_upstream(Arc::from("backend"), None, None)
        .expect("publish before freeze succeeds");

    drop(lb.on_request(&mut ctx).await.expect("bound selection succeeds"));

    assert_eq!(
        least_connections_load(&lb, "backend", "127.0.0.1:8080"),
        Some(1),
        "the bound selection is counted in flight"
    );

    drop(lb.on_response(&mut ctx).await.expect("release succeeds"));

    assert_eq!(
        least_connections_load(&lb, "backend", "127.0.0.1:8080"),
        Some(0),
        "on_response releases the in-flight count through the cluster the bound path seeded"
    );
}

#[cfg(feature = "upstream-binding")]
#[tokio::test]
async fn bound_source_panic_mode_metric_uses_the_bound_cluster() {
    crate::test_utils::install_metrics_recorder();
    let endpoints = ["127.0.0.1:8080", "127.0.0.1:8081"];
    let lb = LoadBalancerFilter::try_new_with_source(
        &[test_cluster("bound-panic", &endpoints)],
        super::ClusterSource::BoundUpstream,
    )
    .expect("a valid bound-source load balancer builds");
    let registry = health_registry("bound-panic", &endpoints, &[0, 1]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.publish_bound_upstream(Arc::from("bound-panic"), None, None)
        .expect("publish before freeze succeeds");
    ctx.health_registry = Some(&registry);

    drop(
        lb.on_request(&mut ctx)
            .await
            .expect("panic mode still selects an endpoint"),
    );

    let rendered = crate::test_utils::render_metrics();
    assert!(
        rendered.contains("praxis_lb_panic_mode_total{cluster=\"bound-panic\"}"),
        "panic mode under the bound source must label the counter with the bound cluster:\n{rendered}"
    );
}

// -----------------------------------------------------------------------------
// Max Connections
// -----------------------------------------------------------------------------

#[tokio::test]
async fn max_connections_sheds_the_request_past_the_cap() {
    let lb = LoadBalancerFilter::new(&[capped_cluster("web", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    let mut first = crate::test_utils::make_filter_context(&req);
    first.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut first).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "the request filling the cap should be admitted"
    );

    let mut second = crate::test_utils::make_filter_context(&req);
    second.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut second).await.unwrap();
    let FilterAction::Reject(rejection) = action else {
        panic!("a request past the cap should be rejected, got {action:?}");
    };
    assert_eq!(rejection.status, 503, "shedding should answer 503");
    assert!(
        rejection
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("Retry-After") && value == "1"),
        "shedding should carry Retry-After: 1 like the listener cap"
    );
    assert!(
        second.upstream.is_none(),
        "a shed request must not be given an upstream"
    );
}

#[tokio::test]
async fn max_connections_takes_no_endpoint_slot_when_shedding() {
    let cluster = Cluster {
        max_connections: Some(1),
        ..cluster_with_strategy(
            "web",
            &["127.0.0.1:8080"],
            LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        )
    };
    let lb = LoadBalancerFilter::new(&[cluster]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    let mut first = crate::test_utils::make_filter_context(&req);
    first.cluster = Some(Arc::from("web"));
    drop(lb.on_request(&mut first).await.unwrap());

    let mut second = crate::test_utils::make_filter_context(&req);
    second.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut second).await.unwrap();
    let FilterAction::Reject(rejection) = action else {
        panic!("the second request must be shed by the ceiling, got {action:?}");
    };
    assert_eq!(rejection.status, 503, "shedding should answer 503");

    let entry = lb.clusters.get("web").unwrap();
    let SharedStrategy::LeastConnections(lc) = entry.strategy.inner() else {
        panic!("the capped cluster must keep its least_connections strategy for this assertion to mean anything");
    };
    assert_eq!(
        lc.load_for("127.0.0.1:8080"),
        1,
        "a shed request must not take an endpoint slot it will never use"
    );
}

#[tokio::test]
async fn max_connections_slot_returns_on_response() {
    let lb = LoadBalancerFilter::new(&[capped_cluster("web", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    let mut first = crate::test_utils::make_filter_context(&req);
    first.cluster = Some(Arc::from("web"));
    drop(lb.on_request(&mut first).await.unwrap());
    drop(lb.on_response(&mut first).await.unwrap());

    let mut second = crate::test_utils::make_filter_context(&req);
    second.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut second).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "the released slot should admit the next request"
    );
}

#[tokio::test]
async fn max_connections_keeps_the_slot_until_the_final_response() {
    let lb = LoadBalancerFilter::new(&[capped_cluster("web", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut hints = response_with_status(103);

    let mut first = crate::test_utils::make_filter_context(&req);
    first.cluster = Some(Arc::from("web"));
    drop(lb.on_request(&mut first).await.unwrap());
    first.response_header = Some(&mut hints);
    drop(lb.on_response(&mut first).await.unwrap());
    assert!(
        first
            .cluster_admission
            .as_ref()
            .is_some_and(|lease| !lease.is_released()),
        "a 103 must leave the in-flight request holding its slot"
    );

    let mut second = crate::test_utils::make_filter_context(&req);
    second.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut second).await.unwrap();
    let FilterAction::Reject(rejection) = action else {
        panic!("the cap must still shed while the first request is only part-answered, got {action:?}");
    };
    assert_eq!(rejection.status, 503, "the shed request should answer 503");
}

#[tokio::test]
async fn max_connections_releases_the_slot_once_per_request() {
    let lb = LoadBalancerFilter::new(&[Cluster {
        max_connections: Some(1),
        ..cluster_with_strategy(
            "web",
            &["127.0.0.1:8080"],
            LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        )
    }]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let state = Arc::clone(&lb.clusters.get("web").unwrap().retry_state);

    let mut first = crate::test_utils::make_filter_context(&req);
    first.cluster = Some(Arc::from("web"));
    drop(lb.on_request(&mut first).await.unwrap());
    drop(lb.on_response(&mut first).await.unwrap());

    let mut second = crate::test_utils::make_filter_context(&req);
    second.cluster = Some(Arc::from("web"));
    drop(lb.on_request(&mut second).await.unwrap());
    drop(lb.on_response(&mut first).await.unwrap());

    assert_eq!(
        least_connections_load(&lb, "web", "127.0.0.1:8080"),
        Some(1),
        "the repeated release must leave the second request's endpoint counter alone"
    );
    assert_eq!(
        state.active_requests.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the repeated release must leave the second request's slot alone"
    );
    let mut third = crate::test_utils::make_filter_context(&req);
    third.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut third).await.unwrap();
    let FilterAction::Reject(rejection) = action else {
        panic!("the cap must still be full, got {action:?}");
    };
    assert_eq!(rejection.status, 503, "the shed request should answer 503");
}

#[tokio::test]
async fn response_conditions_do_not_gate_admission_or_endpoint_cleanup() {
    let lb = LoadBalancerFilter::new(&[Cluster {
        max_connections: Some(1),
        ..cluster_with_strategy(
            "web",
            &["127.0.0.1:8080"],
            LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
        )
    }]);
    let strategy = Arc::clone(&lb.clusters.get("web").unwrap().strategy);
    let SharedStrategy::LeastConnections(counter) = strategy.inner() else {
        panic!("the test must track endpoint load");
    };
    let conditions = serde_yaml::from_str("- when:\n    status: [201]\n").unwrap();
    let pipeline = crate::FilterPipeline::from_filters(vec![crate::pipeline::filter::PipelineFilter::new(
        0,
        crate::any_filter::AnyFilter::Http(Box::new(lb)),
        vec![],
        conditions,
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut first = crate::test_utils::make_filter_context(&req);
    first.cluster = Some(Arc::from("web"));
    drop(pipeline.execute_http_request(&mut first).await.unwrap());
    let lease = Arc::clone(first.cluster_admission.as_ref().unwrap());

    let mut hints = response_with_status(103);
    first.response_header = Some(&mut hints);
    drop(pipeline.execute_http_response(&mut first).await.unwrap());
    assert!(!lease.is_released(), "informational headers must retain admission");
    assert_eq!(counter.load_for("127.0.0.1:8080"), 1);

    let mut response = response_with_status(200);
    first.response_header = Some(&mut response);
    drop(pipeline.execute_http_response(&mut first).await.unwrap());
    assert!(
        lease.is_released(),
        "final headers must release despite the skipped hook"
    );
    assert_eq!(counter.load_for("127.0.0.1:8080"), 0);

    let mut second = crate::test_utils::make_filter_context(&req);
    second.cluster = Some(Arc::from("web"));
    assert!(matches!(
        pipeline.execute_http_request(&mut second).await.unwrap(),
        FilterAction::Continue
    ));
    let mut matching = response_with_status(201);
    first.response_header = Some(&mut matching);
    drop(pipeline.execute_http_response(&mut first).await.unwrap());
    assert_eq!(
        counter.load_for("127.0.0.1:8080"),
        1,
        "even a matching hook must not release twice"
    );
    assert!(!second.cluster_admission.as_ref().unwrap().is_released());
}

#[tokio::test]
async fn max_connections_slot_returns_on_a_101_upgrade() {
    let lb = LoadBalancerFilter::new(&[capped_cluster("web", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut switching = response_with_status(101);

    let mut first = crate::test_utils::make_filter_context(&req);
    first.cluster = Some(Arc::from("web"));
    drop(lb.on_request(&mut first).await.unwrap());
    first.response_header = Some(&mut switching);
    drop(lb.on_response(&mut first).await.unwrap());

    assert!(
        first
            .cluster_admission
            .as_ref()
            .is_some_and(|lease| lease.is_released()),
        "a 101 ends the exchange, so it must hand the slot back"
    );
}

#[tokio::test]
async fn max_connections_unset_admits_beyond_any_ceiling() {
    let lb = LoadBalancerFilter::new(&[test_cluster("web", &["127.0.0.1:8080"])]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    for attempt in 0..32 {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("web"));
        let action = lb.on_request(&mut ctx).await.unwrap();
        assert!(
            matches!(action, FilterAction::Continue),
            "an uncapped cluster must admit request {attempt}"
        );
    }
}

#[tokio::test]
async fn max_connections_slot_returns_when_no_endpoint_is_selectable() {
    let cluster = Cluster {
        max_connections: Some(1),
        ..test_cluster("web", &[])
    };
    let lb = LoadBalancerFilter::new(&[cluster]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    for attempt in 0..3 {
        let mut ctx = crate::test_utils::make_filter_context(&req);
        ctx.cluster = Some(Arc::from("web"));
        let error = lb
            .on_request(&mut ctx)
            .await
            .expect_err("an endpointless cluster should error");
        assert!(
            error.to_string().contains("no available endpoints"),
            "attempt {attempt} should fail on selection, not on the cap: {error}"
        );
    }
}

#[tokio::test]
async fn max_connections_counts_a_preset_upstream() {
    let lb = LoadBalancerFilter::new(&[capped_cluster("web", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    let mut preset = crate::test_utils::make_filter_context(&req);
    preset.cluster = Some(Arc::from("web"));
    preset.upstream = Some(preset_upstream("10.0.0.7:8000"));
    let action = lb.on_request(&mut preset).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "the request filling the cap should be admitted, got {action:?}"
    );
    assert_eq!(
        preset.upstream.as_ref().map(|upstream| upstream.address.as_ref()),
        Some("10.0.0.7:8000"),
        "admission must leave the preset address alone"
    );
    assert!(
        preset.cluster_admission.is_some(),
        "a preset upstream serving a capped cluster must hold that cluster's slot"
    );

    let mut second = crate::test_utils::make_filter_context(&req);
    second.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut second).await.unwrap();
    let FilterAction::Reject(rejection) = action else {
        panic!("the slot the preset upstream took must shed the next request, got {action:?}");
    };
    assert_eq!(rejection.status, 503, "shedding should answer 503");
}

#[tokio::test]
async fn max_connections_sheds_a_preset_upstream_past_the_cap() {
    crate::test_utils::install_metrics_recorder();
    let lb = LoadBalancerFilter::new(&[capped_cluster("preset-shed", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    let mut first = crate::test_utils::make_filter_context(&req);
    first.cluster = Some(Arc::from("preset-shed"));
    drop(lb.on_request(&mut first).await.unwrap());

    let mut preset = crate::test_utils::make_filter_context(&req);
    preset.cluster = Some(Arc::from("preset-shed"));
    preset.upstream = Some(preset_upstream("10.0.0.7:8000"));
    let action = lb.on_request(&mut preset).await.unwrap();
    let FilterAction::Reject(rejection) = action else {
        panic!("a preset upstream to a full cluster must be shed, got {action:?}");
    };
    assert_eq!(rejection.status, 503, "shedding should answer 503");
    assert!(
        rejection
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("Retry-After") && value == "1"),
        "a shed preset upstream should carry Retry-After: 1 like any other shed request"
    );
    assert!(
        preset.cluster_admission.is_none(),
        "a shed request must not be left holding a slot"
    );

    let rendered = crate::test_utils::render_metrics();
    assert!(
        rendered.contains("praxis_cluster_overload_rejects_total{cluster=\"preset-shed\"}"),
        "shedding a preset upstream should be counted under the cluster that shed it:\n{rendered}"
    );
}

#[tokio::test]
async fn max_connections_preset_slot_returns_on_response() {
    let lb = LoadBalancerFilter::new(&[capped_cluster("web", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    let mut preset = crate::test_utils::make_filter_context(&req);
    preset.cluster = Some(Arc::from("web"));
    preset.upstream = Some(preset_upstream("10.0.0.7:8000"));
    drop(lb.on_request(&mut preset).await.unwrap());
    drop(lb.on_response(&mut preset).await.unwrap());

    assert!(
        preset
            .cluster_admission
            .as_ref()
            .is_some_and(|lease| lease.is_released()),
        "the response phase must hand a preset upstream's slot back"
    );
    let mut second = crate::test_utils::make_filter_context(&req);
    second.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut second).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "the released slot should admit the next request, got {action:?}"
    );
}

#[tokio::test]
async fn max_connections_preset_response_leaves_endpoint_counters_alone() {
    let lb = LoadBalancerFilter::new(&[cluster_with_strategy(
        "web",
        &["127.0.0.1:8080"],
        LoadBalancerStrategy::Simple(SimpleStrategy::LeastConnections),
    )]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    let mut selected = crate::test_utils::make_filter_context(&req);
    selected.cluster = Some(Arc::from("web"));
    drop(lb.on_request(&mut selected).await.unwrap());

    // The preset request lands on the same address without going through
    // the strategy, so it holds no endpoint counter to give back.
    let mut preset = crate::test_utils::make_filter_context(&req);
    preset.cluster = Some(Arc::from("web"));
    preset.upstream = Some(preset_upstream("127.0.0.1:8080"));
    drop(lb.on_request(&mut preset).await.unwrap());
    drop(lb.on_response(&mut preset).await.unwrap());

    assert_eq!(
        least_connections_load(&lb, "web", "127.0.0.1:8080"),
        Some(1),
        "a preset upstream's response must not release the in-flight count of the request that selected it"
    );
}

#[tokio::test]
async fn max_connections_leaves_a_preset_upstream_without_a_cluster_alone() {
    let lb = LoadBalancerFilter::new(&[capped_cluster("web", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");

    let mut preset = crate::test_utils::make_filter_context(&req);
    preset.upstream = Some(preset_upstream("10.0.0.7:8000"));
    let action = lb.on_request(&mut preset).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "a preset upstream outside any routed cluster passes through, got {action:?}"
    );
    assert!(
        preset.cluster_admission.is_none(),
        "with no routed cluster there is no ceiling to charge"
    );

    let mut routed = crate::test_utils::make_filter_context(&req);
    routed.cluster = Some(Arc::from("web"));
    let action = lb.on_request(&mut routed).await.unwrap();
    assert!(
        matches!(action, FilterAction::Continue),
        "the unrouted request must not have spent the cluster's only slot, got {action:?}"
    );
}

#[tokio::test]
async fn max_connections_preset_upstream_keeps_an_existing_lease() {
    let lb = LoadBalancerFilter::new(&[capped_cluster("web", &["127.0.0.1:8080"], 1)]);
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let state = Arc::clone(&lb.clusters.get("web").unwrap().retry_state);
    let held = praxis_core::retry::AdmissionLease::claim(&state).expect("the first claim fits");

    let mut preset = crate::test_utils::make_filter_context(&req);
    preset.cluster = Some(Arc::from("web"));
    preset.upstream = Some(preset_upstream("10.0.0.7:8000"));
    preset.cluster_admission = Some(Arc::clone(&held));
    let action = lb.on_request(&mut preset).await.unwrap();

    assert!(
        matches!(action, FilterAction::Continue),
        "a request already admitted to the cluster must not be shed by its own slot, got {action:?}"
    );
    assert_eq!(
        state.active_requests.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the request keeps the slot it holds rather than taking a second one"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// An [`Upstream`] a preceding filter preset, as `endpoint_selector` does.
///
/// [`Upstream`]: praxis_core::connectivity::Upstream
fn preset_upstream(address: &str) -> praxis_core::connectivity::Upstream {
    praxis_core::connectivity::Upstream {
        address: Arc::from(address),
        authority: None,
        base_path: None,
        connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
        tls: None,
    }
}

/// A bare response header carrying `status`, for the response phase.
fn response_with_status(status: u16) -> crate::context::Response {
    crate::context::Response {
        status: http::StatusCode::from_u16(status).unwrap(),
        headers: http::HeaderMap::new(),
    }
}

/// Build a [`Cluster`] with default strategy for testing.
fn test_cluster(name: &str, endpoints: &[&str]) -> Cluster {
    Cluster::with_defaults(name, endpoints.iter().map(|s| (*s).into()).collect())
}

/// Build a [`Cluster`] capped at `max_connections` concurrent requests.
fn capped_cluster(name: &str, endpoints: &[&str], max_connections: u32) -> Cluster {
    Cluster {
        max_connections: Some(max_connections),
        ..test_cluster(name, endpoints)
    }
}

/// Build a [`Cluster`] tagged with application protocol and/or provider.
fn cluster_with_application(name: &str, endpoints: &[&str], protocol: Option<&str>, provider: Option<&str>) -> Cluster {
    Cluster {
        http: praxis_core::config::ClusterHttpOptions {
            application_protocol: protocol.map(Arc::from),
            application_provider: provider.map(Arc::from),
            ..praxis_core::config::ClusterHttpOptions::default()
        },
        ..Cluster::with_defaults(name, endpoints.iter().map(|s| (*s).into()).collect())
    }
}

/// Build a plaintext [`Cluster`] whose upstream `Host` follows the selected endpoint.
fn endpoint_authority_cluster(name: &str, endpoints: &[&str]) -> Cluster {
    Cluster {
        http: praxis_core::config::ClusterHttpOptions {
            authority: Some(praxis_core::config::UpstreamAuthority::Derived {
                from: praxis_core::config::AuthoritySource::Endpoint,
            }),
            ..praxis_core::config::ClusterHttpOptions::default()
        },
        ..Cluster::with_defaults(name, endpoints.iter().map(|s| (*s).into()).collect())
    }
}

/// Build a [`HealthRegistry`] for `cluster` with the endpoints at `unhealthy`
/// marked down.
fn health_registry(cluster: &str, endpoints: &[&str], unhealthy: &[usize]) -> HealthRegistry {
    let entry: ClusterHealthState = Arc::new(ClusterHealthEntry::new(
        endpoints.iter().map(|_| EndpointHealth::new()).collect(),
        endpoints.iter().map(|s| Arc::from(*s)).collect(),
        None,
        None,
    ));
    for (idx, ep) in entry.endpoints().iter().enumerate() {
        if unhealthy.contains(&idx) {
            ep.mark_unhealthy();
        }
    }
    Arc::new(HashMap::from([(Arc::from(cluster), entry)]))
}

/// Build a [`Cluster`] with a specific load balancer strategy.
fn cluster_with_strategy(name: &str, endpoints: &[&str], strategy: LoadBalancerStrategy) -> Cluster {
    Cluster {
        load_balancer_strategy: strategy,
        ..Cluster::with_defaults(name, endpoints.iter().map(|s| (*s).into()).collect())
    }
}

/// In-flight count the least-connections strategy tracks for `endpoint` in
/// `cluster`, or `None` when the cluster is unknown or uses another strategy.
fn least_connections_load(lb: &LoadBalancerFilter, cluster: &str, endpoint: &str) -> Option<usize> {
    match lb.clusters.get(cluster)?.strategy.inner() {
        SharedStrategy::LeastConnections(lc) => Some(lc.load_for(endpoint)),
        _ => None,
    }
}

#[cfg(not(feature = "upstream-binding"))]
#[test]
fn bound_upstream_source_needs_the_upstream_binding_feature() {
    let config: serde_yaml::Value = serde_yaml::from_str(
        r#"
cluster_source: bound_upstream
clusters:
  - name: backend
    endpoints: ["127.0.0.1:9"]
"#,
    )
    .unwrap();

    let error = LoadBalancerFilter::from_config(&config)
        .map(drop)
        .expect_err("a bound source is rejected without the feature");

    assert!(
        error.to_string().contains("needs the upstream-binding build feature"),
        "the error names the missing feature instead of failing at request time: {error}"
    );
}
