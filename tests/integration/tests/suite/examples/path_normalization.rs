// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for the request path normalization example configuration.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use praxis_test_utils::{
    BackendGuard, ProxyGuard, example_config_path, free_port, http_get, patch_yaml, start_backend_with_shutdown,
    start_proxy, start_reloadable_proxy, start_uri_echo_backend, wait_for_tcp,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn every_spelling_of_a_path_reaches_its_route_in_canonical_form() {
    let example = Example::start();

    let (status, body) = http_get(&example.api, "/%61pi//users/./42?q=%61", None);
    assert_eq!(status, 200, "a non-canonical spelling of /api is served");
    assert_eq!(
        body, "/api/users/42?q=%61",
        "the upstream sees the canonical path and the query as sent"
    );

    let (status, body) = http_get(&example.api, "/%61dmin/stats", None);
    assert_eq!(
        status, 200,
        "an escaped spelling of /admin still takes the /admin route"
    );
    assert_eq!(body, "admin", "the admin backend serves it");
}

#[test]
fn refused_spellings_are_answered_with_400() {
    let example = Example::start();

    for path in [
        "/api/a%2Fb",
        "/api/%2e%2e/admin",
        "/api/a%5Cb",
        "/api/%zz",
        "/api/..;/admin",
        "/..;x/api",
        "/admin;x/stats",
    ] {
        let (status, _body) = http_get(&example.api, path, None);
        assert_eq!(status, 400, "{path} is refused before any filter runs");
    }
}

#[test]
fn kept_escaped_slash_reaches_the_upstream_in_uppercase_hex() {
    let example = Example::start();

    let (status, body) = http_get(&example.gitlab, "/api/v4/projects/group%2fproject", None);
    assert_eq!(status, 200, "an escaped slash inside a segment is accepted under keep");
    assert_eq!(body, "/api/v4/projects/group%2Fproject");
}

#[test]
fn reloading_path_settings_applies_to_fresh_requests() {
    let old = start_backend_with_shutdown("old");
    let new = start_uri_echo_backend();
    let admin = start_backend_with_shutdown("admin");
    let port = free_port();
    let source = std::fs::read_to_string(example_config_path("security/path-normalization.yaml")).unwrap();
    let gitlab = free_port();
    let yaml = |mode: &str, backend| {
        patch_yaml(
            &source.replace("escaped_slashes: keep", &format!("escaped_slashes: {mode}")),
            port,
            &HashMap::from([
                ("127.0.0.1:8081", gitlab),
                ("127.0.0.1:3000", backend),
                ("127.0.0.1:3001", admin.port()),
            ]),
        )
    };
    let proxy = start_reloadable_proxy(&yaml("reject", old.port()));
    let addr = format!("127.0.0.1:{gitlab}");
    wait_for_tcp(&addr);
    let path = "/api/v4/projects/group%2Fproject";
    assert_eq!(http_get(&addr, path, None).0, 400);
    assert_eq!(http_get(&addr, "/api/v4/version", None).1, "old");
    proxy.write_config(&yaml("keep", new.port()));
    let deadline = Instant::now() + Duration::from_secs(15);
    while http_get(&addr, "/api/v4/version", None).1 != "/api/v4/version" {
        assert!(Instant::now() < deadline, "the updated route must become active");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(http_get(&addr, path, None), (200, path.to_owned()));
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// The example proxy and its backends.
struct Example {
    /// Address of the `api` listener.
    api: String,

    /// Address of the `gitlab` listener.
    gitlab: String,

    /// The running proxy.
    _proxy: ProxyGuard,

    /// Backend echoing each request target.
    _backend: BackendGuard,

    /// Admin backend answering `admin`.
    _admin: BackendGuard,
}

impl Example {
    /// Start the example with its backends on free ports.
    fn start() -> Self {
        let backend = start_uri_echo_backend();
        let admin = start_backend_with_shutdown("admin");
        let gitlab_port = free_port();
        let config = super::load_example_config(
            "security/path-normalization.yaml",
            free_port(),
            HashMap::from([
                ("127.0.0.1:8081", gitlab_port),
                ("127.0.0.1:3000", backend.port()),
                ("127.0.0.1:3001", admin.port()),
            ]),
        );
        let proxy = start_proxy(&config);
        let gitlab = format!("127.0.0.1:{gitlab_port}");
        wait_for_tcp(&gitlab);
        Self {
            api: proxy.addr().to_owned(),
            gitlab,
            _proxy: proxy,
            _backend: backend,
            _admin: admin,
        }
    }
}
