// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for the request path normalization example configuration.

use std::collections::HashMap;

use praxis_test_utils::{
    BackendGuard, ProxyGuard, free_port, http_get, start_backend_with_shutdown, start_proxy, start_uri_echo_backend,
    wait_for_tcp,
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

    for path in ["/api/a%2Fb", "/api/%2e%2e/admin", "/api/a%5Cb", "/api/%zz"] {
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
