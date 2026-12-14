// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

#![expect(
    clippy::tests_outside_test_module,
    reason = "test functions live in this cfg(test) module"
)]

//! `identity/basic` through the filter: the failure limit keys on the client
//! address, and a denial carries the plugin's Basic challenge.

use std::net::{IpAddr, Ipv4Addr};

use http::{HeaderValue, Method};

use super::{
    feature_tests::{filter_config, write_policy},
    filter::PolicyFilter,
};
use crate::{
    FilterAction, Rejection,
    filter::HttpFilter as _,
    test_utils::{make_filter_context, make_request},
};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// An `.htpasswd` line for `alice`, bcrypt at the lowest cost to keep the
/// test fast. Only wrong passwords are sent, so the password is irrelevant.
const HTPASSWD: &str = "alice:$2y$04$e5ogAOi4IjMGqjQDjAc3vurMQmbLgo9KfOIHP2lXNr6ewuY0Pb9Sq\n";

/// A Basic policy allowing two failures per user and client; `{path}` is the
/// `.htpasswd` file.
const BASIC_POLICY: &str = r#"plugins:
  - name: ops-basic
    kind: identity/basic
    hooks: [identity.resolve]
    config:
      realm: "ops"
      credential:
        kind: header
        name: Authorization
      provider:
        kind: htpasswd
        path: "{path}"
        refresh_secs: 30
        max_staleness_secs: 300
      failure_limit:
        max_failures: 2
global:
  authentication: [ops-basic]
  authorization:
    pre_invocation:
      - "require(authenticated)"
"#;

/// `Basic` credentials for `alice:wrong`.
const WRONG_PASSWORD: &str = "Basic YWxpY2U6d3Jvbmc=";

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn a_basic_denial_carries_the_realm_challenge() {
    let (_dirs, filter) = basic_filter();
    let denied = attempt(&filter, 1).await;
    assert_eq!(denied.status, 401, "a wrong password is a 401");
    assert_eq!(
        header(&denied, "WWW-Authenticate"),
        Some(r#"Basic realm="ops""#),
        "the plugin's challenge replaces Bearer"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_failure_limit_is_per_client_address() {
    let (_dirs, filter) = basic_filter();
    for _ in 0..2 {
        assert_eq!(
            header(&attempt(&filter, 1).await, "X-Policy-Violation"),
            Some("auth.invalid_credentials"),
            "failures within the budget are plain denials"
        );
    }
    assert_eq!(
        header(&attempt(&filter, 1).await, "X-Policy-Violation"),
        Some("auth.too_many_failures"),
        "the guessing client is locked out"
    );
    assert_eq!(
        header(&attempt(&filter, 2).await, "X-Policy-Violation"),
        Some("auth.invalid_credentials"),
        "another client keeps its own budget for the same user"
    );
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A filter over [`BASIC_POLICY`], with the directories it reads.
///
/// [`BASIC_POLICY`]: BASIC_POLICY
fn basic_filter() -> ((tempfile::TempDir, tempfile::TempDir), PolicyFilter) {
    let users = tempfile::TempDir::new().expect("create tempdir");
    let htpasswd = users.path().join("htpasswd");
    std::fs::write(&htpasswd, HTPASSWD).expect("write htpasswd");
    let yaml = BASIC_POLICY.replace("{path}", htpasswd.to_str().expect("a UTF-8 tempdir path"));
    let (dir, path) = write_policy(&yaml);
    let filter = PolicyFilter::new(filter_config(path), None).expect("the Basic policy builds");
    ((users, dir), filter)
}

/// One wrong-password attempt from `203.0.113.<peer>`, which must be denied.
async fn attempt(filter: &PolicyFilter, peer: u8) -> Rejection {
    let mut req = make_request(Method::GET, "/");
    req.headers
        .insert("Authorization", HeaderValue::from_static(WRONG_PASSWORD));
    let mut ctx = make_filter_context(&req);
    ctx.client_addr = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, peer)));
    match filter.on_request(&mut ctx).await.expect("the filter runs") {
        FilterAction::Reject(rejection) => rejection,
        _ => panic!("a wrong password must be rejected"),
    }
}

/// The header `name` on `rejection`.
fn header<'r>(rejection: &'r Rejection, name: &str) -> Option<&'r str> {
    rejection
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}
