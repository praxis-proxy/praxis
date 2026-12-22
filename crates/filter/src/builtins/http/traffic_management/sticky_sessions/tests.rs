// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Unit tests for the sticky sessions filter.

#![expect(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
#![expect(clippy::disallowed_methods, reason = "sync tests need thread::sleep")]

use super::*;

#[test]
fn from_config_parses_valid_cookie_config() {
    let yaml = serde_yaml::from_str(
        r#"
clusters:
  - name: backend
    type: cookie
    cookie_name: "_praxis_route"
    ttl_secs: 3600
    cookie_attributes:
      path: "/"
      http_only: true
      secure: true
    max_entries: 1000
    storage: local
"#,
    )
    .unwrap();
    let filter = StickySessionsFilter::from_config(&yaml);
    filter.unwrap();
}

#[test]
fn from_config_rejects_missing_cookie_name() {
    let yaml = serde_yaml::from_str(
        "
clusters:
  - name: backend
    type: cookie
    ttl_secs: 3600
    storage: local
",
    )
    .unwrap();
    let filter = StickySessionsFilter::from_config(&yaml);
    assert!(filter.is_err());
}

#[test]
fn from_config_rejects_missing_header_name() {
    let yaml = serde_yaml::from_str(
        "
clusters:
  - name: backend
    type: header
    ttl_secs: 3600
    storage: local
",
    )
    .unwrap();
    let filter = StickySessionsFilter::from_config(&yaml);
    assert!(filter.is_err());
}

#[test]
fn filter_owns_stores() {
    let yaml = serde_yaml::from_str(
        r#"
clusters:
  - name: cluster-a
    type: cookie
    cookie_name: "_sess"
    ttl_secs: 3600
    max_entries: 1000
    storage: local
"#,
    )
    .unwrap();
    let filter = StickySessionsFilter::from_config(&yaml);
    assert!(filter.is_ok(), "filter should be created successfully with stores");
}

#[test]
fn from_config_rejects_omitted_storage() {
    let yaml = serde_yaml::from_str(
        r#"
clusters:
  - name: backend
    type: cookie
    cookie_name: "_sess"
"#,
    )
    .unwrap();
    // `Box<dyn HttpFilter>` is not `Debug`, so unwrap the error side.
    let err = StickySessionsFilter::from_config(&yaml).err().unwrap();
    assert!(err.to_string().contains("storage"), "got: {err}");
}

#[test]
fn session_store_falls_back_to_filter_registry_without_pipeline_stores() {
    let cfg = Arc::new(ClusterSessionConfig {
        name: "cluster-a".into(),
        persistence: PersistenceConfig::Cookie {
            cookie_name: "_sess".into(),
            cookie_attributes: CookieAttributes::default(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    });
    let mut configs = HashMap::new();
    configs.insert(Arc::<str>::from("cluster-a"), Arc::clone(&cfg));
    let filter = StickySessionsFilter {
        stores: Arc::new(SessionStoreRegistry::new()),
        bound_stores: configs.keys().map(|name| (Arc::clone(name), OnceLock::new())).collect(),
        configs,
    };

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let ctx = crate::test_utils::make_filter_context(&req);
    assert!(ctx.session_stores.is_none(), "context should lack pipeline stores");

    let store = filter.session_store(&ctx, &cfg, "cluster-a");
    store.put("sess-1", Arc::from("10.0.0.1:80"));

    let again = filter.session_store(&ctx, &cfg, "cluster-a");
    assert_eq!(
        again.get("sess-1").as_deref(),
        Some("10.0.0.1:80"),
        "fallback registry should return the same store across calls"
    );
}

#[test]
fn generate_session_id_is_unique() {
    let id1 = generate_session_id();
    let id2 = generate_session_id();
    assert_ne!(id1, id2, "consecutive session IDs should differ");
    assert_eq!(id1.len(), 16, "session ID should be 16 hex characters");
    assert!(
        id1.bytes().all(|b| b.is_ascii_hexdigit()),
        "session ID should be hex: {id1}"
    );
}

#[test]
fn extract_session_key_header_mode() {
    let cfg = ClusterSessionConfig {
        name: "backend".into(),
        persistence: PersistenceConfig::Header {
            header_name: "X-Session-Id".into(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    };

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("x-session-id", http::HeaderValue::from_static("abc-123"));
    let ctx = crate::test_utils::make_filter_context(&req);

    let key = StickySessionsFilter::extract_session_key(&cfg, &ctx);
    assert_eq!(key.as_deref(), Some("abc-123"));
}

#[test]
fn extract_session_key_learn_mode_reads_cookie() {
    let cfg = ClusterSessionConfig {
        name: "backend".into(),
        persistence: PersistenceConfig::Learn {
            cookie_name: "JSESSIONID".into(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    };

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers.insert(
        http::header::COOKIE,
        http::HeaderValue::from_static("JSESSIONID=sess42; other=val"),
    );
    let ctx = crate::test_utils::make_filter_context(&req);

    let key = StickySessionsFilter::extract_session_key(&cfg, &ctx);
    assert_eq!(key.as_deref(), Some("sess42"));
}

#[test]
fn extract_session_key_rejects_overlong_key() {
    let cfg = ClusterSessionConfig {
        name: "backend".into(),
        persistence: PersistenceConfig::Header {
            header_name: "X-Session-Id".into(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    };

    let long_key = "x".repeat(MAX_SESSION_KEY_LEN + 1);
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("x-session-id", http::HeaderValue::from_str(&long_key).unwrap());
    let ctx = crate::test_utils::make_filter_context(&req);

    let key = StickySessionsFilter::extract_session_key(&cfg, &ctx);
    assert!(
        key.is_none(),
        "should reject keys longer than {MAX_SESSION_KEY_LEN} bytes"
    );
}

#[test]
fn handle_learn_response_records_session() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.1:80");

    let cfg = Arc::new(ClusterSessionConfig {
        name: "backend".into(),
        persistence: PersistenceConfig::Learn {
            cookie_name: "JSESSIONID".into(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    });

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let mut resp = crate::test_utils::make_response();
    resp.headers.insert(
        http::header::SET_COOKIE,
        http::HeaderValue::from_static("JSESSIONID=learned123; Path=/"),
    );
    ctx.response_header = Some(&mut resp);

    StickySessionsFilter::handle_learn_response(&cfg, &ctx, &store, "backend", &endpoint);

    assert_eq!(store.get("learned123").as_deref(), Some("10.0.0.1:80"));
}

/// A header-mode session config for cluster `backend`, keyed on `x-session-id`.
fn header_cfg() -> ClusterSessionConfig {
    ClusterSessionConfig {
        name: "backend".into(),
        persistence: PersistenceConfig::Header {
            header_name: "x-session-id".into(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    }
}

#[test]
fn handle_header_response_records_session() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.2:80");

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "header-key-abc")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    ctx.upstream_reached = true;
    ctx.extensions
        .insert(crate::UpstreamForwardedEndpoint(Arc::clone(&endpoint)));

    StickySessionsFilter::handle_header_response(&header_cfg(), &ctx, &store, "backend", &endpoint);

    assert_eq!(store.get("header-key-abc").as_deref(), Some("10.0.0.2:80"));
}

#[test]
fn request_session_key_reads_fallback_key_without_primary_metadata() {
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers.insert("x-session-id", "backup-key".parse().unwrap());
    let mut ctx = crate::test_utils::make_filter_context(&req);
    let cfg = header_cfg();

    assert_eq!(
        StickySessionsFilter::request_session_key(&cfg, &ctx, "backend"),
        None,
        "same-cluster pinned hit records no key"
    );

    ctx.extensions.insert(FailoverOrigin {
        routed: "primary".into(),
        fallback: "backend".into(),
        address: None,
    });
    assert!(ctx.filter_metadata.get("lb.fallback_from").is_none());

    assert_eq!(
        StickySessionsFilter::request_session_key(&cfg, &ctx, "backend").as_deref(),
        Some("backup-key"),
        "after failover the fallback's key is read from the request"
    );
}

#[test]
fn request_session_key_reextracts_when_origin_is_missing() {
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers.insert("x-session-id", "header-key".parse().unwrap());
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "stale-key")
        .expect("entry must fit in the filter's metadata");

    assert_eq!(
        StickySessionsFilter::request_session_key(&header_cfg(), &ctx, "backend").as_deref(),
        Some("header-key")
    );
}

#[test]
fn header_connect_failure_does_not_create_binding() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.2:80");
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "failed-key")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    ctx.upstream_reached = true;

    StickySessionsFilter::handle_header_response(&header_cfg(), &ctx, &store, "backend", &endpoint);

    assert!(
        store.get("failed-key").is_none(),
        "selecting a peer is not a successful dial"
    );
}

#[test]
fn header_local_rejection_does_not_create_binding() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.2:80");
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "local-key")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    // An earlier attempt can leave this request-level bit true while the
    // response hook sees a later local terminal header.
    ctx.upstream_reached = true;

    let mut local_response = crate::test_utils::make_response();
    local_response.status = http::StatusCode::FORBIDDEN;
    ctx.response_header = Some(&mut local_response);
    StickySessionsFilter::handle_header_response(&header_cfg(), &ctx, &store, "backend", &endpoint);

    assert!(
        store.get("local-key").is_none(),
        "a local response header cannot establish a backend session"
    );
}

/// Emit an actual terminal response after endpoint selection in the unit fixture.
struct LocalTerminalFilter;

#[async_trait::async_trait]
impl HttpFilter for LocalTerminalFilter {
    fn name(&self) -> &'static str {
        "test_local_terminal"
    }

    async fn on_request(&self, _ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-fixture-terminal", http::HeaderValue::from_static("local"));
        Ok(FilterAction::TerminalResponse(Box::new(
            crate::TerminalResponse::new(202)
                .with_headers(headers)
                .with_body("local-terminal"),
        )))
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the fixture and local response assertions prove the complete pipeline path"
)]
async fn header_local_terminal_response_with_header_does_not_bind() -> Result<(), FilterError> {
    let yaml = "
- filter: router
  routes:
    - path_prefix: /
      cluster: backend
- filter: sticky_sessions
  clusters:
    - name: backend
      type: header
      header_name: X-Session-Id
      ttl_secs: 3600
      max_entries: 1000
      storage: local
- filter: load_balancer
  clusters:
    - name: backend
      endpoints: ['127.0.0.1:9']
- filter: test_local_terminal
";
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "test_local_terminal",
            crate::FilterFactory::Http(Arc::new(|_| Ok(Box::new(LocalTerminalFilter)))),
        )
        .unwrap();
    let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(yaml).unwrap();
    let mut pipeline = crate::FilterPipeline::build(&mut entries, &registry).unwrap();
    let stores = Arc::new(SessionStoreRegistry::new());
    pipeline.set_session_stores(Arc::clone(&stores));
    let store = stores.get_or_create("backend", 1000, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .insert("x-session-id", http::HeaderValue::from_static("local-terminal"));
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.session_stores = Some(&stores);

    let terminal = match pipeline.execute_http_request(&mut ctx).await.unwrap() {
        FilterAction::TerminalResponse(terminal) => terminal,
        other => return Err(format!("expected a real terminal response after selection, got {other:?}").into()),
    };
    assert_eq!(terminal.status, 202, "the local status is synthetic");
    assert_eq!(terminal.body.as_deref(), Some(b"local-terminal".as_slice()));
    assert_eq!(
        terminal.headers.get("x-fixture-terminal"),
        Some(&http::HeaderValue::from_static("local"))
    );
    assert!(
        ctx.upstream.is_some(),
        "load balancer must have selected an endpoint before local terminal"
    );
    assert_eq!(
        ctx.filter_metadata.get(META_SESSION_KEY),
        Some("local-terminal"),
        "the sticky filter must carry this exact key into response processing"
    );
    let mut response = crate::Response {
        status: http::StatusCode::from_u16(terminal.status).unwrap(),
        headers: terminal.headers.clone(),
    };
    ctx.response_header = Some(&mut response);
    drop(pipeline.execute_http_response(&mut ctx).await.unwrap());
    drop(ctx);
    assert_eq!(response.status, http::StatusCode::ACCEPTED);

    assert!(
        store.get("local-terminal").is_none(),
        "a synthetic local header must not authorize a binding"
    );
    Ok(())
}

#[test]
fn header_failed_failover_keeps_previous_binding() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let previous: Arc<str> = Arc::from("10.0.0.1:80");
    let failed: Arc<str> = Arc::from("10.0.0.2:80");
    store.put("existing-key", Arc::clone(&previous));
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "existing-key")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");

    StickySessionsFilter::handle_header_response(&header_cfg(), &ctx, &store, "backend", &failed);

    assert_eq!(
        store.get("existing-key"),
        Some(previous),
        "failed failover must retain the usable binding"
    );
}

#[test]
fn header_later_failed_dial_does_not_claim_endpoint() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let connected: Arc<str> = Arc::from("10.0.0.1:80");
    let failed: Arc<str> = Arc::from("10.0.0.2:80");
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "retry-key")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    ctx.upstream_reached = true;
    ctx.extensions.insert(crate::UpstreamForwardedEndpoint(connected));

    StickySessionsFilter::handle_header_response(&header_cfg(), &ctx, &store, "backend", &failed);

    assert!(
        store.get("retry-key").is_none(),
        "an earlier endpoint cannot authorize a later failed dial"
    );
}

#[test]
fn header_read_failure_obeys_binding_policy() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.2:80");
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "ambiguous-key")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    ctx.upstream_reached = true;
    ctx.extensions
        .insert(crate::UpstreamForwardedEndpoint(Arc::clone(&endpoint)));

    StickySessionsFilter::handle_header_response(&header_cfg(), &ctx, &store, "backend", &endpoint);

    assert_eq!(
        store.get("ambiguous-key"),
        Some(endpoint),
        "the backend may have created state before read failed"
    );
}

#[test]
fn header_successful_exchange_creates_binding() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.2:80");
    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "served-key")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    ctx.upstream_reached = true;
    ctx.extensions
        .insert(crate::UpstreamForwardedEndpoint(Arc::clone(&endpoint)));
    let mut response = crate::test_utils::make_response();
    ctx.response_header = Some(&mut response);

    StickySessionsFilter::handle_header_response(&header_cfg(), &ctx, &store, "backend", &endpoint);

    assert_eq!(
        store.get("served-key"),
        Some(endpoint),
        "a served header-mode request must remain sticky"
    );
}

#[test]
fn put_update_replaces_endpoint_without_duplicate_entry() {
    let store = SessionStore::new(100, Duration::from_millis(500), config::EvictionPolicy::Ttl);
    store.put("key1", "ep1".into());
    std::thread::sleep(Duration::from_millis(10));
    store.put("key1", "ep2".into());

    assert_eq!(
        store.get("key1").as_deref(),
        Some("ep2"),
        "update should replace the endpoint in place"
    );
    assert_eq!(store.len(), 1, "update must not create a duplicate map entry");
}

#[test]
fn opportunistic_sweep_fires_after_half_ttl() {
    let store = SessionStore::new(100, Duration::from_millis(20), config::EvictionPolicy::Lru);
    store.put("a", "ep1".into());
    store.put("b", "ep2".into());

    std::thread::sleep(Duration::from_millis(25));

    assert!(
        store.get("a").is_none(),
        "expired 'a' should be gone, and the miss should trigger a sweep"
    );
    assert_eq!(store.len(), 0, "the opportunistic sweep should also remove expired 'b'");
}

// -----------------------------------------------------------------------------
// Regression tests for review fixes
// -----------------------------------------------------------------------------

/// A cookie-mode cluster config for response-handling tests.
fn cookie_cfg() -> Arc<ClusterSessionConfig> {
    Arc::new(ClusterSessionConfig {
        name: "backend".into(),
        persistence: PersistenceConfig::Cookie {
            cookie_name: "_praxis_route".into(),
            cookie_attributes: CookieAttributes::default(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    })
}

#[test]
fn cookie_response_does_not_adopt_unknown_client_value() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.1:80");
    let cfg = cookie_cfg();

    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers.insert(
        http::header::COOKIE,
        http::HeaderValue::from_static("_praxis_route=attacker-chosen"),
    );
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "attacker-chosen")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    let mut resp = crate::test_utils::make_response();
    ctx.response_header = Some(&mut resp);

    StickySessionsFilter::handle_cookie_response(&cfg, &mut ctx, &store, "backend", &endpoint);

    assert!(
        store.get("attacker-chosen").is_none(),
        "client-chosen keys must never be adopted into the store"
    );
    assert_eq!(store.len(), 1, "a fresh server-minted binding should exist");
}

#[test]
fn cookie_response_repins_known_value_after_failover() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    store.put("sessA", Arc::from("10.0.0.1:80"));
    let new_endpoint: Arc<str> = Arc::from("10.0.0.2:80");
    let cfg = cookie_cfg();

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "sessA")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    let mut resp = crate::test_utils::make_response();
    ctx.response_header = Some(&mut resp);

    StickySessionsFilter::handle_cookie_response(&cfg, &mut ctx, &store, "backend", &new_endpoint);

    assert_eq!(
        store.get("sessA").as_deref(),
        Some("10.0.0.2:80"),
        "an established session should re-pin to the serving endpoint"
    );
    assert_eq!(store.len(), 1, "failover must not mint a second binding");
}

#[test]
fn cookie_response_skips_store_when_no_response_header() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.1:80");
    let cfg = cookie_cfg();

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);

    StickySessionsFilter::handle_cookie_response(&cfg, &mut ctx, &store, "backend", &endpoint);

    assert!(
        store.is_empty(),
        "no binding should be written when the exchange produced no response headers"
    );
}

#[tokio::test]
async fn uncontacted_cluster_preserves_existing_affinity() -> Result<(), FilterError> {
    for mode in ["cookie", "learn", "header"] {
        let (filter, store) = session_filter_and_store(mode)?;
        store.put("existing", Arc::from("127.0.0.1:8080"));
        let mut request = crate::test_utils::make_request(http::Method::CONNECT, "localhost:443");
        request
            .headers
            .insert(http::header::COOKIE, http::HeaderValue::from_static("route=existing"));
        request
            .headers
            .insert("x-session-id", http::HeaderValue::from_static("existing"));
        let mut ctx = crate::test_utils::make_filter_context(&request);
        ctx.cluster = Some(Arc::from("app"));
        ctx.extensions.insert(crate::ClusterNotContacted);

        assert!(matches!(filter.on_request(&mut ctx).await?, FilterAction::Continue));
        assert_eq!(ctx.pinned_endpoint_address.as_deref(), Some("127.0.0.1:8080"), "{mode}");
    }
    Ok(())
}

#[tokio::test]
async fn uncontacted_cluster_neither_creates_nor_repins_sessions() -> Result<(), FilterError> {
    for mode in ["cookie", "learn"] {
        let (filter, store) = session_filter_and_store(mode)?;
        store.put("existing", Arc::from("127.0.0.1:8080"));

        let request = crate::test_utils::make_request(http::Method::CONNECT, "localhost:443");
        let mut response = crate::test_utils::make_response();
        let mut ctx = crate::test_utils::make_filter_context(&request);
        ctx.extensions.insert(crate::ClusterNotContacted);
        ctx.cluster = Some(Arc::from("app"));
        ctx.upstream = Some(praxis_core::connectivity::Upstream {
            address: Arc::from("127.0.0.1:8081"),
            authority: None,
            base_path: None,
            connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });
        ctx.response_header = Some(&mut response);
        if mode == "learn" {
            ctx.filter_metadata.insert(META_SESSION_KEY, "existing").unwrap();
        }

        assert!(matches!(filter.on_response(&mut ctx).await?, FilterAction::Continue));
        assert!(!response.headers.contains_key(http::header::SET_COOKIE));
        assert_eq!(store.len(), 1, "a tunnel must not mint a new session");
        assert_eq!(store.get("existing").as_deref(), Some("127.0.0.1:8080"));
    }
    Ok(())
}

#[test]
fn learn_response_repins_existing_binding_after_failover() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    store.put("sess1", Arc::from("10.0.0.1:80"));
    let new_endpoint: Arc<str> = Arc::from("10.0.0.2:80");

    let cfg = Arc::new(ClusterSessionConfig {
        name: "backend".into(),
        persistence: PersistenceConfig::Learn {
            cookie_name: "JSESSIONID".into(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    });

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "sess1")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    let mut resp = crate::test_utils::make_response();
    ctx.response_header = Some(&mut resp);

    StickySessionsFilter::handle_learn_response(&cfg, &ctx, &store, "backend", &new_endpoint);

    assert_eq!(
        store.get("sess1").as_deref(),
        Some("10.0.0.2:80"),
        "existing learn-mode binding should re-pin to the serving endpoint"
    );
}

#[test]
fn learn_response_does_not_adopt_unknown_metadata_key() {
    let store = SessionStore::new(100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let endpoint: Arc<str> = Arc::from("10.0.0.1:80");

    let cfg = Arc::new(ClusterSessionConfig {
        name: "backend".into(),
        persistence: PersistenceConfig::Learn {
            cookie_name: "JSESSIONID".into(),
        },
        ttl_secs: 3600,
        failover: true,
        max_entries: config::MaxEntries::try_from(1000).unwrap(),
        eviction: config::EvictionPolicy::Lru,
        storage: StorageConfig::Local,
    });

    let req = crate::test_utils::make_request(http::Method::GET, "/");
    let mut ctx = crate::test_utils::make_filter_context(&req);
    ctx.filter_metadata
        .insert(META_SESSION_KEY, "never-bound")
        .expect("entry must fit in the filter's metadata");
    ctx.filter_metadata
        .insert(META_SESSION_CLUSTER, "backend")
        .expect("entry must fit in the filter's metadata");
    let mut resp = crate::test_utils::make_response();
    ctx.response_header = Some(&mut resp);

    StickySessionsFilter::handle_learn_response(&cfg, &ctx, &store, "backend", &endpoint);

    assert!(
        store.is_empty(),
        "learn mode must not adopt client-presented keys that were never bound"
    );
}

#[test]
fn registry_preserves_store_across_reload_when_config_unchanged() {
    let registry = SessionStoreRegistry::new();
    let first = registry.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    first.put("sess1", Arc::from("10.0.0.1:80"));

    let candidate = registry.candidate();
    let second = candidate.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    assert!(
        Arc::ptr_eq(&first, &second),
        "unchanged config must reuse the existing store"
    );
    assert_eq!(
        second.get("sess1").as_deref(),
        Some("10.0.0.1:80"),
        "session bindings must survive a reload"
    );

    registry.publish(&candidate);
    let changed_candidate = registry.candidate();
    let third = changed_candidate.get_or_create("backend", 100, Duration::from_secs(60), config::EvictionPolicy::Lru);
    assert!(!Arc::ptr_eq(&first, &third), "changed config must replace the store");
    assert!(third.get("sess1").is_none(), "replaced store starts empty");
}

#[test]
fn unchanged_reload_retains_binding_without_old_guards() {
    let live = SessionStoreRegistry::new();
    let old = live.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    old.put("session", Arc::from("10.0.0.1:80"));
    drop(old);

    let candidate = live.candidate();
    let bound = candidate.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    live.publish(&candidate);
    drop(bound);
    drop(candidate);

    let next = live.candidate();
    let retained = next.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    assert_eq!(
        retained.get("session").as_deref(),
        Some("10.0.0.1:80"),
        "zero-overlap reload must retain binding"
    );
}

#[test]
fn old_response_cannot_replace_reloaded_store() {
    for (max_entries, ttl, eviction) in [
        (101, Duration::from_secs(3600), config::EvictionPolicy::Lru),
        (100, Duration::from_secs(1800), config::EvictionPolicy::Lru),
        (100, Duration::from_secs(3600), config::EvictionPolicy::Ttl),
    ] {
        let live = SessionStoreRegistry::new();
        let old = live.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
        let candidate = live.candidate();
        let new = candidate.get_or_create("backend", max_entries, ttl, eviction);
        new.put("new-session", Arc::from("10.0.0.2:80"));
        live.publish(&candidate);

        old.put("old-response", Arc::from("10.0.0.1:80"));
        let next = live.candidate().get_or_create("backend", max_entries, ttl, eviction);
        assert!(!Arc::ptr_eq(&old, &new), "changed bounds must own a different store");
        assert!(Arc::ptr_eq(&new, &next), "an old response must not republish its store");
        assert_eq!(next.get("new-session").as_deref(), Some("10.0.0.2:80"));
        assert!(
            next.get("old-response").is_none(),
            "old response cannot contaminate new bounds"
        );
    }
}

#[test]
fn failed_reload_retains_session_store() {
    let live = SessionStoreRegistry::new();
    let original = live.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    original.put("session", Arc::from("10.0.0.1:80"));
    let failed_candidate = live.candidate();
    let _replacement =
        failed_candidate.get_or_create("backend", 101, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    drop(failed_candidate);

    let next = live
        .candidate()
        .get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    assert!(
        Arc::ptr_eq(&original, &next),
        "an uncommitted candidate cannot mutate live stores"
    );
    assert_eq!(next.get("session").as_deref(), Some("10.0.0.1:80"));
}

#[test]
fn retired_generation_metadata_is_pruned() {
    let live = SessionStoreRegistry::new();
    let retained = live.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let retired = live.get_or_create("backend", 101, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let retired_weak = Arc::downgrade(&retired);
    drop(retired);

    let candidate = live.candidate();
    let rebound = candidate.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    live.publish(&candidate);
    drop(candidate);

    assert!(
        Arc::ptr_eq(&retained, &rebound),
        "the active store must survive publication"
    );
    assert!(
        retired_weak.upgrade().is_none(),
        "retired store and its key must leave both registries"
    );
}

#[test]
fn retained_listener_store_survives_removed_generation() {
    let live = SessionStoreRegistry::new();
    let old_listener = live.candidate();
    let old_store = old_listener.get_or_create("retained", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    old_store.put("session", Arc::from("10.0.0.1:80"));
    live.publish(&old_listener);

    let removed = live.candidate();
    removed.retain_used_from(&old_listener);
    live.publish(&removed);
    drop(removed);

    let restored = live.candidate();
    let restored_store =
        restored.get_or_create("retained", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    assert!(Arc::ptr_eq(&old_store, &restored_store));
    assert_eq!(restored_store.get("session").as_deref(), Some("10.0.0.1:80"));
}

#[test]
fn conflicting_listener_sticky_bounds_do_not_flap() {
    let live = SessionStoreRegistry::new();
    let first = live.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    let second = live.get_or_create("backend", 200, Duration::from_secs(3600), config::EvictionPolicy::Lru);
    first.put("first", Arc::from("10.0.0.1:80"));
    second.put("second", Arc::from("10.0.0.2:80"));

    for _ in 0..4 {
        let left = live.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
        let right = live.get_or_create("backend", 200, Duration::from_secs(3600), config::EvictionPolicy::Lru);
        assert!(Arc::ptr_eq(&left, &first));
        assert!(Arc::ptr_eq(&right, &second));
        assert_eq!(left.get("first").as_deref(), Some("10.0.0.1:80"));
        assert_eq!(right.get("second").as_deref(), Some("10.0.0.2:80"));
    }
}

#[test]
fn first_use_shares_one_session_store() {
    use std::sync::Barrier;

    let registry = Arc::new(SessionStoreRegistry::new());
    let gate = Arc::new(Barrier::new(3));
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|index| {
                let registry = Arc::clone(&registry);
                let gate = Arc::clone(&gate);
                scope.spawn(move || {
                    gate.wait();
                    let store =
                        registry.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
                    store.put(&format!("session-{index}"), Arc::from("10.0.0.1:80"));
                    store
                })
            })
            .collect();
        gate.wait();
        let stores: Vec<_> = handles.into_iter().map(|handle| handle.join().unwrap()).collect();
        let first = stores.first().unwrap();
        let second = stores.get(1).unwrap();
        assert!(Arc::ptr_eq(first, second), "concurrent first use must share one Arc");
        assert_eq!(first.len(), 2, "both concurrently inserted sessions must survive");
    });
}

#[test]
fn find_request_cookie_checks_all_cookie_headers() {
    let mut req = crate::test_utils::make_request(http::Method::GET, "/");
    req.headers
        .append(http::header::COOKIE, http::HeaderValue::from_static("other=1"));
    req.headers.append(
        http::header::COOKIE,
        http::HeaderValue::from_static("_praxis_route=split-value"),
    );
    let ctx = crate::test_utils::make_filter_context(&req);

    assert_eq!(
        StickySessionsFilter::find_request_cookie(&ctx, "_praxis_route").as_deref(),
        Some("split-value"),
        "cookie lookup must consider every Cookie header"
    );
}

/// Select streaming without changing affinity processing.
struct StickyStreamingSelector;

#[async_trait::async_trait]
impl HttpFilter for StickyStreamingSelector {
    fn name(&self) -> &'static str {
        "sticky_streaming_selector"
    }

    fn may_select_streaming_subrequest_response(&self) -> bool {
        true
    }

    async fn on_request(&self, ctx: &mut HttpFilterContext<'_>) -> Result<FilterAction, FilterError> {
        ctx.set_subrequest_response_mode(crate::SubRequestResponseMode::Streaming);
        Ok(FilterAction::Continue)
    }
}

/// A backend whose receipt counter also witnesses deliberately missing responses.
async fn sticky_counted_backend(
    reply: bool,
) -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let receipt = Arc::clone(&count);
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            receipt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if reply {
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
        }
    });
    (address, count, task)
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "exercises real buffered and streaming nested exchanges"
)]
#[expect(
    clippy::too_many_lines,
    reason = "both response modes verify backend receipt and parent scope restoration"
)]
async fn nested_header_affinity_preserves_success_and_ambiguous_read_bindings() -> Result<(), FilterError> {
    for streaming in [false, true] {
        for reply in [false, true] {
            let (first, first_count, first_task) = sticky_counted_backend(reply).await;
            let (second, second_count, second_task) = sticky_counted_backend(true).await;
            let (pipeline, stores) = nested_sticky_pipeline(first, second, streaming);
            let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(4, None));
            let executor = crate::FilteredSubrequestExecutor::for_callout(
                client,
                crate::SubrequestRuntime::new(None, false, None, std::time::Instant::now()),
                0,
                1024,
                Duration::from_secs(2),
            );
            let mut request = crate::SubRequest {
                method: http::Method::GET,
                uri: http::Uri::from_static("/"),
                headers: http::HeaderMap::new(),
                body: bytes::Bytes::new(),
            };
            request
                .headers
                .insert("x-session-id", http::HeaderValue::from_static("nested-session"));
            for _ in 0..2 {
                let parent_endpoint: Arc<str> = Arc::from("parent.example:80");
                let mut extensions = crate::RequestExtensions::default();
                extensions.insert(crate::UpstreamForwardedEndpoint(Arc::clone(&parent_endpoint)));
                let input = crate::filtered_subrequest::FilteredSubrequestInput::callout(
                    &pipeline,
                    &request,
                    std::time::Instant::now() + Duration::from_secs(2),
                    extensions,
                );
                let crate::filtered_subrequest::OpenedSubrequest { continuation, kind, .. } =
                    match executor.execute(input).await {
                        Ok(opened) => opened,
                        Err(error) => return Err(error.into_parts().0),
                    };
                let status = match &kind {
                    crate::filtered_subrequest::OpenedResponse::Complete(outcome)
                    | crate::filtered_subrequest::OpenedResponse::Streaming { outcome, .. } => outcome.response.status,
                };
                assert_eq!(
                    status,
                    if reply { 200 } else { 502 },
                    "must observe the first backend's actual exchange outcome"
                );
                drop(kind);
                let restored = continuation.into_parent_extensions();
                assert_eq!(
                    restored
                        .get::<crate::UpstreamForwardedEndpoint>()
                        .map(|marker| &marker.0),
                    Some(&parent_endpoint),
                    "child forwarding must restore parent evidence"
                );
            }
            let store = stores.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
            assert_eq!(store.get("nested-session").as_deref(), Some(first.to_string().as_str()));
            assert_eq!(
                first_count.load(std::sync::atomic::Ordering::SeqCst),
                2,
                "both actual requests must reach the bound endpoint"
            );
            assert_eq!(
                second_count.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "the second round-robin endpoint must be bypassed by affinity"
            );
            first_task.abort();
            second_task.abort();
        }
    }
    Ok(())
}

/// Build the actual nested sticky chain for two observable transport endpoints.
fn nested_sticky_pipeline(
    first: std::net::SocketAddr,
    second: std::net::SocketAddr,
    streaming: bool,
) -> (Arc<crate::FilterPipeline>, Arc<SessionStoreRegistry>) {
    let selector = if streaming {
        "- filter: sticky_streaming_selector\n"
    } else {
        ""
    };
    let yaml = format!(
        "{selector}- filter: router\n  routes:\n    - path_prefix: /\n      cluster: backend\n- filter: sticky_sessions\n  clusters:\n    - name: backend\n      type: header\n      header_name: X-Session-Id\n      ttl_secs: 3600\n      max_entries: 100\n      storage: local\n- filter: load_balancer\n  clusters:\n    - name: backend\n      load_balancer_strategy: round_robin\n      endpoints: ['{first}', '{second}']\n"
    );
    let mut registry = crate::FilterRegistry::with_builtins();
    registry
        .register(
            "sticky_streaming_selector",
            crate::FilterFactory::Http(Arc::new(|_| Ok(Box::new(StickyStreamingSelector)))),
        )
        .unwrap();
    let mut entries = serde_yaml::from_str::<Vec<crate::FilterEntry>>(&yaml).unwrap();
    let mut pipeline = crate::FilterPipeline::build(&mut entries, &registry).unwrap();
    let stores = Arc::new(SessionStoreRegistry::new());
    pipeline.set_session_stores(Arc::clone(&stores));
    pipeline.set_allow_private_upstreams(true);
    let pipeline = Arc::new(pipeline);
    (pipeline, stores)
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "exercises nested failed dial followed by real forwarded requests"
)]
#[expect(
    clippy::too_many_lines,
    reason = "failed dial and subsequent exchanges prove absence then establishment of affinity"
)]
async fn nested_failed_dial_cannot_inherit_parent_forwarding_or_create_affinity() {
    for streaming in [false, true] {
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused_address = refused.local_addr().unwrap();
        drop(refused);
        let (healthy, count, backend) = sticky_counted_backend(true).await;
        let (pipeline, stores) = nested_sticky_pipeline(refused_address, healthy, streaming);
        let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(4, None));
        let executor = crate::FilteredSubrequestExecutor::for_callout(
            client,
            crate::SubrequestRuntime::new(None, false, None, std::time::Instant::now()),
            0,
            1024,
            Duration::from_secs(2),
        );
        let mut request = crate::SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        request
            .headers
            .insert("x-session-id", http::HeaderValue::from_static("failed-then-healthy"));
        let store = stores.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
        for expected in [502, 200, 200] {
            let mut extensions = crate::RequestExtensions::default();
            extensions.insert(crate::UpstreamForwardedEndpoint(Arc::from(refused_address.to_string())));
            let result = executor
                .run(
                    &pipeline,
                    &request,
                    extensions,
                    std::time::Instant::now() + Duration::from_secs(2),
                )
                .await
                .unwrap();
            let status = match result {
                crate::CalloutResponse::Buffered(response) | crate::CalloutResponse::Streaming { response, .. } => {
                    response.status
                },
            };
            assert_eq!(
                status, expected,
                "failed dial must permit a fresh selection, then successful affinity"
            );
            if expected == 502 {
                assert!(
                    store.get("failed-then-healthy").is_none(),
                    "parent forwarding cannot authorize a failed child dial"
                );
                assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
            } else {
                assert_eq!(
                    store.get("failed-then-healthy").as_deref(),
                    Some(healthy.to_string().as_str())
                );
            }
        }
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "both later requests must reach the healthy pinned endpoint"
        );
        backend.abort();
    }
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "drives real staged-address fallback in both nested response modes"
)]
#[expect(
    clippy::too_many_lines,
    reason = "first fallback and subsequent pinned exchange require distinct transport assertions"
)]
async fn nested_fallback_binds_the_address_that_forwarded_the_request() {
    for streaming in [false, true] {
        let (_reserved, refused) = crate::test_support::refusing_addr();
        let (healthy, count, backend) = sticky_counted_backend(true).await;
        let (pipeline, stores) = nested_sticky_pipeline(refused, healthy, streaming);
        let client = praxis_core::subrequest::SubRequestClient::new(crate::test_support::connector(4, None));
        let executor = crate::FilteredSubrequestExecutor::for_callout(
            client,
            crate::SubrequestRuntime::new(None, false, None, std::time::Instant::now()),
            0,
            1024,
            Duration::from_secs(2),
        );
        let mut request = crate::SubRequest {
            method: http::Method::GET,
            uri: http::Uri::from_static("/"),
            headers: http::HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        request
            .headers
            .insert("x-session-id", http::HeaderValue::from_static("fallback-session"));
        let staged = crate::StagedUpstream(praxis_core::connectivity::Upstream {
            address: Arc::from(refused.to_string()),
            authority: None,
            base_path: None,
            connection: Arc::new(praxis_core::connectivity::ConnectionOptions::default()),
            tls: None,
        });
        let mut first_extensions = crate::RequestExtensions::default();
        first_extensions.insert(staged);
        first_extensions.insert(crate::StagedUpstreamFallback(vec![refused, healthy]));
        let first = executor
            .run(
                &pipeline,
                &request,
                first_extensions,
                std::time::Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        let first_status = match first {
            crate::CalloutResponse::Buffered(response) | crate::CalloutResponse::Streaming { response, .. } => {
                response.status
            },
        };
        assert_eq!(first_status, 200, "live fallback must answer");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        let store = stores.get_or_create("backend", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru);
        assert_eq!(
            store.get("fallback-session").as_deref(),
            Some(healthy.to_string().as_str()),
            "binding must name the backend that received the request"
        );

        for follow_up in 1..=2 {
            let next = executor
                .run(
                    &pipeline,
                    &request,
                    crate::RequestExtensions::default(),
                    std::time::Instant::now() + Duration::from_secs(2),
                )
                .await
                .unwrap();
            let status = match next {
                crate::CalloutResponse::Buffered(response) | crate::CalloutResponse::Streaming { response, .. } => {
                    response.status
                },
            };
            assert_eq!(status, 200, "follow-up {follow_up} must use the healthy binding");
            assert_eq!(
                count.load(std::sync::atomic::Ordering::SeqCst),
                follow_up + 1,
                "follow-up {follow_up} must reach the real fallback backend"
            );
            assert_eq!(
                store.get("fallback-session").as_deref(),
                Some(healthy.to_string().as_str()),
                "follow-up {follow_up} must retain the forwarded endpoint binding"
            );
        }
        backend.abort();
    }
}

// -----------------------------------------------------------------------------
// Health-Based Failover
// -----------------------------------------------------------------------------

#[cfg(feature = "fallback-cluster")]
mod failover {
    //! `sticky_sessions` in front of a `load_balancer` whose two-endpoint
    //! `primary` cluster falls back to `backup`.

    #![expect(clippy::expect_used, reason = "tests")]

    use praxis_core::health::HealthRegistry;

    use super::*;
    use crate::{FilterPipeline, FilterRegistry, test_utils::multi_health_registry};

    const P1: &str = "10.0.0.1:80";
    const P2: &str = "10.0.0.2:80";
    const BACKUP: &str = "10.0.1.1:80";

    // Cookie-type failover and recovery semantics (primary pin kept across an
    // outage, fallback pinning under its own cookie, recovery to the original
    // endpoint) are covered end-to-end by the health-based-failover example
    // integration test; the cases here cover the variants it does not.

    #[tokio::test]
    async fn learn_failover_pins_the_fallback_store_and_recovers_the_primary_mapping() {
        let harness = Harness::new(
            "
    - { name: primary, type: learn, cookie_name: primary_session, storage: local }
    - { name: backup, type: learn, cookie_name: backup_session, storage: local }",
        );
        let first = harness.exchange(&health(&[]), &[], Some("primary_session=p-1")).await;
        assert_eq!(first.served, P1);

        let failover = harness
            .exchange(
                &health(&[0, 1]),
                &[("cookie", "primary_session=p-1")],
                Some("backup_session=b-1"),
            )
            .await;

        failover.assert_served_by_backup();
        harness.assert_failover_bindings("p-1", "b-1");
        let cookies = [("cookie", "primary_session=p-1; backup_session=b-1")];
        let recovered = harness.exchange(&health(&[]), &cookies, None).await;
        assert_eq!(
            recovered.served, P1,
            "recovery reuses the primary cluster's original mapping"
        );
    }

    #[tokio::test]
    async fn header_failover_rekeys_with_the_fallback_header() {
        let harness = Harness::new(
            "
    - { name: primary, type: header, header_name: x-primary-session, storage: local }
    - { name: backup, type: header, header_name: x-backup-session, storage: local }",
        );
        let headers = [("x-primary-session", "p-1"), ("x-backup-session", "b-1")];

        let failover = harness.exchange(&health(&[0, 1]), &headers, None).await;

        failover.assert_served_by_backup();
        assert_eq!(
            harness.binding("backup", "b-1").as_deref(),
            Some(BACKUP),
            "the fallback pins the key its own header names"
        );
        assert!(
            harness.binding("backup", "p-1").is_none(),
            "the key read with the primary's header is not bound in the fallback store"
        );
    }

    #[tokio::test]
    async fn failover_keeps_a_backup_session_pinned_to_a_healthy_endpoint() {
        const OTHER: &str = "10.0.1.2:80";
        let headers = [("cookie", "backup_session=b-1"), ("x-backup-session", "b-1")];
        for backup in [
            "type: cookie, cookie_name: backup_session",
            "type: learn, cookie_name: backup_session",
            "type: header, header_name: x-backup-session",
        ] {
            for (endpoints, down, bound) in [
                (&[BACKUP, OTHER][..], &[][..], OTHER),
                (&[BACKUP, OTHER][..], &[1][..], BACKUP),
                (&[BACKUP][..], &[][..], BACKUP),
            ] {
                let harness = Harness::with_backup_session(backup, "b-1", OTHER);
                let health = multi_health_registry(&[("primary", &[P1, P2], &[0, 1]), ("backup", endpoints, down)]);

                harness
                    .exchange(&health, &headers, None)
                    .await
                    .assert_served_by_backup();

                assert_eq!(
                    harness.binding("backup", "b-1").as_deref(),
                    Some(bound),
                    "{backup}: endpoints {endpoints:?}, down {down:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn fallback_without_sticky_config_pins_nothing() {
        let harness = Harness::new(
            "
    - { name: primary, type: cookie, cookie_name: _praxis_primary, storage: local }",
        );
        let key = harness
            .exchange(&health(&[]), &[], None)
            .await
            .pinned_on_primary("_praxis_primary");
        let primary_cookie = format!("_praxis_primary={key}");

        let failover = harness
            .exchange(&health(&[0, 1]), &[("cookie", &primary_cookie)], None)
            .await;

        failover.assert_served_by_backup();
        assert!(
            failover.set_cookies.is_empty(),
            "no session is minted for the unconfigured fallback"
        );
        assert!(
            harness.stores.get("backup").is_none(),
            "no store exists for the fallback cluster"
        );
        assert_eq!(harness.binding("primary", &key).as_deref(), Some(P1));
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    /// What one request/response exchange produced.
    struct Exchange {
        /// Address of the endpoint that served the request.
        served: String,
        /// The `lb.fallback_from` filter metadata, if any.
        fallback_from: Option<String>,
        /// `Set-Cookie` values in the response to the client.
        set_cookies: Vec<String>,
    }

    impl Exchange {
        /// The value of the `Set-Cookie` named `name`.
        fn cookie(&self, name: &str) -> Option<String> {
            self.set_cookies.iter().find_map(|header| {
                let pair = header.split(';').next()?;
                pair.strip_prefix(name)?.strip_prefix('=').map(str::to_owned)
            })
        }

        /// Assert the primary served and set the session cookie `name`;
        /// returns the session key.
        fn pinned_on_primary(&self, name: &str) -> String {
            assert_eq!(self.served, P1, "round robin starts on the first primary endpoint");
            self.cookie(name).expect("the primary pins a new session")
        }

        /// Assert the request failed over to the `backup` cluster.
        fn assert_served_by_backup(&self) {
            assert_eq!(
                (self.served.as_str(), self.fallback_from.as_deref()),
                (BACKUP, Some("primary"))
            );
        }
    }

    /// A `router` → `sticky_sessions` → `load_balancer` pipeline and the
    /// session stores it writes.
    struct Harness {
        pipeline: FilterPipeline,
        stores: Arc<SessionStoreRegistry>,
    }

    impl Harness {
        /// Build the pipeline with `sticky_clusters` as the `sticky_sessions`
        /// cluster list.
        fn new(sticky_clusters: &str) -> Self {
            let yaml = format!(
                r#"
- filter: router
  routes:
    - {{ path_prefix: "/", cluster: primary }}
- filter: sticky_sessions
  clusters:{sticky_clusters}
- filter: load_balancer
  clusters:
    - {{ name: primary, endpoints: ["{P1}", "{P2}"], fallback_cluster: backup }}
    - {{ name: backup, endpoints: ["{BACKUP}"] }}
"#
            );
            let mut entries: Vec<crate::FilterEntry> = serde_yaml::from_str(&yaml).unwrap();
            Self {
                pipeline: FilterPipeline::build(&mut entries, &FilterRegistry::with_builtins()).unwrap(),
                stores: Arc::new(SessionStoreRegistry::new()),
            }
        }

        /// Build the pipeline with `backup` as the fallback's persistence
        /// settings and its session `key` already pinned to `endpoint`.
        fn with_backup_session(backup: &str, key: &str, endpoint: &str) -> Self {
            let harness = Self::new(&format!(
                "
    - {{ name: primary, type: cookie, cookie_name: primary_session, storage: local }}
    - {{ name: backup, {backup}, storage: local, max_entries: 100, ttl_secs: 3600 }}"
            ));
            harness
                .stores
                .get_or_create("backup", 100, Duration::from_secs(3600), config::EvictionPolicy::Lru)
                .put(key, Arc::from(endpoint));
            harness
        }

        /// Run one request and response through the pipeline. The upstream
        /// answers with `upstream_set_cookie`, if any.
        async fn exchange(
            &self,
            health: &HealthRegistry,
            request_headers: &[(&'static str, &str)],
            upstream_set_cookie: Option<&str>,
        ) -> Exchange {
            let mut req = crate::test_utils::make_request(http::Method::GET, "/");
            for (name, value) in request_headers {
                req.headers.append(*name, http::HeaderValue::from_str(value).unwrap());
            }
            let mut resp = crate::test_utils::make_response();
            if let Some(cookie) = upstream_set_cookie {
                resp.headers
                    .append(http::header::SET_COOKIE, http::HeaderValue::from_str(cookie).unwrap());
            }
            let mut ctx = crate::test_utils::make_filter_context(&req);
            ctx.health_registry = Some(health);
            ctx.session_stores = Some(&self.stores);
            drop(self.pipeline.execute_http_request(&mut ctx).await.unwrap());
            let served = forward_to_selected_upstream(&mut ctx);
            let fallback_from = ctx.filter_metadata.get("lb.fallback_from").map(str::to_owned);
            ctx.response_header = Some(&mut resp);
            drop(self.pipeline.execute_http_response(&mut ctx).await.unwrap());
            let set_cookies = resp.headers.get_all(http::header::SET_COOKIE).iter();
            let set_cookies = set_cookies.map(|value| value.to_str().unwrap().to_owned()).collect();
            Exchange {
                served,
                fallback_from,
                set_cookies,
            }
        }

        /// The endpoint `cluster`'s session store binds `key` to.
        fn binding(&self, cluster: &str, key: &str) -> Option<Arc<str>> {
            self.stores.get(cluster)?.get(key)
        }

        /// Assert the fallback pinned `backup_key` into its own store while
        /// the primary store still holds only the original `primary_key`.
        fn assert_failover_bindings(&self, primary_key: &str, backup_key: &str) {
            assert_eq!(self.binding("backup", backup_key).as_deref(), Some(BACKUP));
            assert_eq!(
                self.binding("primary", primary_key).as_deref(),
                Some(P1),
                "the primary store keeps the original mapping"
            );
            assert_eq!(
                self.stores.get("primary").unwrap().len(),
                1,
                "the primary store is untouched"
            );
        }
    }

    /// Record a successful forward to the selected upstream, as the HTTP
    /// adapter does; returns its address.
    fn forward_to_selected_upstream(ctx: &mut HttpFilterContext<'_>) -> String {
        let served = Arc::clone(&ctx.upstream.as_ref().expect("an upstream is selected").address);
        ctx.upstream_reached = true;
        ctx.extensions
            .insert(crate::UpstreamForwardedEndpoint(Arc::clone(&served)));
        served.to_string()
    }

    /// Health for both clusters, with the listed `primary` endpoints down.
    fn health(primary_down: &[usize]) -> HealthRegistry {
        multi_health_registry(&[("primary", &[P1, P2], primary_down), ("backup", &[BACKUP], &[])])
    }
}

// Test Utilities

/// A sticky session filter and the local store bound to its cluster.
type SessionFixture = (Box<dyn HttpFilter>, Arc<SessionStore>);

/// Bind the filter and its test to the same local store.
fn session_filter_and_store(mode: &str) -> Result<SessionFixture, FilterError> {
    let key = if mode == "header" {
        "header_name: X-Session-Id"
    } else {
        "cookie_name: route"
    };
    let config = serde_yaml::from_str(&format!(
        "clusters: [{{name: app, type: {mode}, {key}, max_entries: 100, ttl_secs: 60, storage: local}}]"
    ))
    .unwrap();
    let filter = StickySessionsFilter::from_config(&config)?;
    let stores = Arc::new(SessionStoreRegistry::new());
    filter.bind_session_stores(&stores);
    let store = stores.get_or_create("app", 100, Duration::from_secs(60), config::EvictionPolicy::Lru);
    Ok((filter, store))
}
