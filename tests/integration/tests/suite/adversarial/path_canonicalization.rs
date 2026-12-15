// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Request paths reach routing and the upstream in one canonical spelling.
//!
//! Each test asserts the exact status and the exact request target the
//! upstream received, so a second spelling of a protected path cannot reach
//! a looser route.

use praxis_core::config::Config;
use praxis_test_utils::{
    free_port, h2c_get_authority_only, http_get, start_backend_with_shutdown, start_proxy, start_uri_echo_backend,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn harmless_spellings_reach_the_admin_route_as_admin() {
    let admin = start_uri_echo_backend();
    let public = start_backend_with_shutdown("public");
    let proxy = start_proxy(&admin_route_config("", admin.port(), public.port()));

    for spelling in ["//admin", "/./admin", "/%61dmin", "/admin/.//x"] {
        let (status, body) = http_get(proxy.addr(), spelling, None);
        assert_eq!(status, 200, "{spelling} is admitted");
        assert!(
            body == "/admin" || body == "/admin/x",
            "{spelling} reaches the admin route in canonical form, got {body:?}"
        );
    }
    let (_, body) = http_get(proxy.addr(), "/%2Eadmin", None);
    assert_eq!(body, "public", "/%2Eadmin is /.admin, a different path");
}

#[test]
fn query_reaches_the_upstream_byte_for_byte() {
    let admin = start_uri_echo_backend();
    let public = start_backend_with_shutdown("public");
    let proxy = start_proxy(&admin_route_config("", admin.port(), public.port()));

    let (status, body) = http_get(proxy.addr(), "/admin//x?x=%2f//", None);
    assert_eq!((status, body.as_str()), (200, "/admin/x?x=%2f//"));
}

#[test]
fn escaped_slash_is_refused_by_default() {
    let admin = start_uri_echo_backend();
    let public = start_backend_with_shutdown("public");
    let proxy = start_proxy(&admin_route_config("", admin.port(), public.port()));

    for path in ["/step2/admin%2f", "/a%2Fb", "/a%5cb", "/a%5Cb", "/a%zz", "/a%"] {
        assert_eq!(http_get(proxy.addr(), path, None).0, 400, "{path} is refused");
    }
}

#[test]
fn keep_forwards_escaped_slash_with_uppercase_hex() {
    let admin = start_uri_echo_backend();
    let public = start_uri_echo_backend();
    let settings = "    escaped_slashes: keep\n";
    let proxy = start_proxy(&admin_route_config(settings, admin.port(), public.port()));

    let (status, body) = http_get(proxy.addr(), "/api/v4/projects/group%2fproject//x", None);
    assert_eq!((status, body.as_str()), (200, "/api/v4/projects/group%2Fproject/x"));
    assert_eq!(
        http_get(proxy.addr(), "/public/..%2Fadmin", None).0,
        400,
        "a dot-dot piece between escaped slashes is refused"
    );
}

#[test]
fn none_forwards_every_spelling_as_received_but_dot_dot() {
    let admin = start_uri_echo_backend();
    let public = start_uri_echo_backend();
    let settings = "    path_normalization: none\n";
    let proxy = start_proxy(&admin_route_config(settings, admin.port(), public.port()));

    for path in ["//admin", "/%61dmin", "/step2/admin%2f"] {
        let (status, body) = http_get(proxy.addr(), path, None);
        assert_eq!((status, body.as_str()), (200, path), "{path} is forwarded as received");
    }
    assert_eq!(
        http_get(proxy.addr(), "/a/../b", None).0,
        400,
        "dot-dot is still refused"
    );
}

#[test]
fn http2_path_is_canonical_and_host_routing_still_resolves() {
    let echo = start_uri_echo_backend();
    let other = start_backend_with_shutdown("other host");
    let proxy_port = free_port();
    let yaml = format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            host: "a.example"
            cluster: "echo"
          - path_prefix: "/"
            cluster: "other"
      - filter: load_balancer
        clusters:
          - name: "echo"
            endpoints: ["127.0.0.1:{echo}"]
          - name: "other"
            endpoints: ["127.0.0.1:{other}"]
insecure_options:
  allow_private_endpoints: true
"#,
        echo = echo.port(),
        other = other.port(),
    );
    let proxy = start_proxy(&Config::from_yaml(&yaml).unwrap());

    let (status, body) = h2c_get_authority_only(proxy.addr(), "//x/./y", "a.example");
    assert_eq!((status, body.as_str()), (200, "/x/y"), "the authority still routes");
}

#[test]
fn base_path_is_prefixed_to_the_canonical_path() {
    let echo = start_uri_echo_backend();
    let proxy_port = free_port();
    let yaml = format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/"
            cluster: "backend"
      - filter: load_balancer
        clusters:
          - name: "backend"
            endpoints: ["127.0.0.1:{port}"]
            http:
              base_path: "/base"
insecure_options:
  allow_private_endpoints: true
"#,
        port = echo.port(),
    );
    let proxy = start_proxy(&Config::from_yaml(&yaml).unwrap());

    let (status, body) = http_get(proxy.addr(), "//a/./b", None);
    assert_eq!((status, body.as_str()), (200, "/base/a/b"));
}

#[test]
fn non_canonical_route_fails_load_naming_the_canonical_spelling() {
    let yaml = admin_route_yaml("", 1, 2).replace("path_prefix: \"/admin\"", "path_prefix: \"/caf%c3%a9\"");
    let err = Config::from_yaml(&yaml)
        .err()
        .map(|err| err.to_string())
        .unwrap_or_default();
    assert!(err.contains("use '/caf%C3%A9' instead"), "load is refused: {err}");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A config whose listener (with extra `settings` lines) routes `/admin`
/// to `admin_port` and everything else to `public_port`.
fn admin_route_config(settings: &str, admin_port: u16, public_port: u16) -> Config {
    Config::from_yaml(&admin_route_yaml(settings, admin_port, public_port)).unwrap()
}

/// The YAML behind [`admin_route_config`].
fn admin_route_yaml(settings: &str, admin_port: u16, public_port: u16) -> String {
    let proxy_port = free_port();
    format!(
        r#"
listeners:
  - name: default
    address: "127.0.0.1:{proxy_port}"
    filter_chains: [main]
{settings}filter_chains:
  - name: main
    filters:
      - filter: router
        routes:
          - path_prefix: "/admin"
            cluster: "admin"
          - path_prefix: "/"
            cluster: "public"
      - filter: load_balancer
        clusters:
          - name: "admin"
            endpoints: ["127.0.0.1:{admin_port}"]
          - name: "public"
            endpoints: ["127.0.0.1:{public_port}"]
insecure_options:
  allow_private_endpoints: true
"#
    )
}
