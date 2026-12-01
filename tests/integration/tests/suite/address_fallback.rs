// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Falling back across the addresses of a configured endpoint's name.
//!
//! The endpoint's name resolves to `127.0.0.1` and `::1`, and the backend
//! listens on `[::1]` only. IPv4 is dialed first and refuses the connection,
//! so the request is served only if the proxy dials the name's next address.
//! The clusters allow no retries, so nothing but the fallback can reach the
//! IPv6 address: a fallback is part of the attempt, not a retry.
//!
//! While the proxy starts, the name resolves to `::1` alone, so its
//! readiness probe connects at the first address and leaves nothing
//! remembered; the tests then publish both answers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use praxis_core::{config::Config, connectivity::peer::seed_dns};
use praxis_test_utils::{
    ProxyGuard, free_port, http_get, http_send, ipv6_available, parse_status, start_backend_v6, start_proxy,
};

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn a_refused_ipv4_address_falls_back_to_ipv6_within_the_attempt() {
    let Some(proxy) = dual_stack_proxy("served.address-fallback.test") else {
        return;
    };

    let (status, body) = http_get(proxy.addr(), "/", None);
    assert_eq!(
        (status, body.as_str()),
        (200, "from-ipv6"),
        "the next address is dialed even when the cluster allows no retries"
    );
}

#[test]
fn later_requests_keep_reaching_the_address_that_answered() {
    let Some(proxy) = dual_stack_proxy("later.address-fallback.test") else {
        return;
    };

    for request in 1..=3 {
        let (status, body) = http_get(proxy.addr(), "/", None);
        assert_eq!(
            (status, body.as_str()),
            (200, "from-ipv6"),
            "request {request} must reach the IPv6 address"
        );
    }
}

#[test]
fn a_non_idempotent_request_falls_back() {
    let Some(proxy) = dual_stack_proxy("post.address-fallback.test") else {
        return;
    };

    let response = http_send(
        proxy.addr(),
        "POST /orders HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    );
    assert_eq!(
        parse_status(&response),
        200,
        "nothing reached the refusing address, so a POST may move on: {response}"
    );
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Start a proxy whose only endpoint is `host`, which allows no retries,
/// with a backend on `[::1]` only, then make `host` resolve to `127.0.0.1`
/// and `::1`. `None`, after saying so, when this host has no IPv6 loopback.
fn dual_stack_proxy(host: &str) -> Option<ProxyGuard> {
    if !ipv6_available() {
        eprintln!("skipping: no IPv6 loopback in this environment");
        return None;
    }
    let backend_port = start_backend_v6("from-ipv6");
    seed_dns(host, &[IpAddr::V6(Ipv6Addr::LOCALHOST)]);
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
            endpoints:
              - "{host}:{backend_port}"
            retry_policy:
              max_retries: 0
insecure_options:
  allow_private_upstreams: true
"#
    );
    let proxy = start_proxy(&Config::from_yaml(&yaml).unwrap());
    seed_dns(
        host,
        &[IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)],
    );
    Some(proxy)
}
