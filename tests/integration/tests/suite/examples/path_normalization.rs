// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Tests for the request path normalization example.

use std::collections::HashMap;

use praxis_test_utils::{free_port, http_get, start_backend_with_shutdown, start_proxy, start_uri_echo_backend};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn path_normalization() {
    let admin = start_uri_echo_backend();
    let public = start_backend_with_shutdown("public");
    let projects = start_uri_echo_backend();
    let proxy_port = free_port();
    let projects_port = free_port();
    let config = super::load_example_config(
        "security/path-normalization.yaml",
        proxy_port,
        HashMap::from([
            ("127.0.0.1:8081", projects_port),
            ("127.0.0.1:3000", admin.port()),
            ("127.0.0.1:3001", public.port()),
            ("127.0.0.1:3002", projects.port()),
        ]),
    );
    let proxy = start_proxy(&config);

    for spelling in ["//admin", "/./admin", "/%61dmin"] {
        let (status, body) = http_get(proxy.addr(), spelling, None);
        assert_eq!(
            (status, body.as_str()),
            (200, "/admin"),
            "{spelling} reaches the admin backend as /admin"
        );
    }
    assert_eq!(
        http_get(proxy.addr(), "/admin%2f", None).0,
        400,
        "the default listener refuses an escaped slash"
    );
    assert_eq!(http_get(proxy.addr(), "/other", None).1, "public");

    let projects_addr = format!("127.0.0.1:{projects_port}");
    let (status, body) = http_get(&projects_addr, "/api/v4/projects/group%2fproject//issues", None);
    assert_eq!(
        (status, body.as_str()),
        (200, "/api/v4/projects/group%2Fproject/issues"),
        "the keep listener forwards the escaped slash with uppercase hex"
    );
}
