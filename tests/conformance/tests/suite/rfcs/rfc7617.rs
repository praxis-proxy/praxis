// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! [RFC 7617] Basic HTTP Authentication Scheme conformance tests.
//!
//! [RFC 7617]: https://datatracker.ietf.org/doc/html/rfc7617

use praxis_test_utils::{http_send, parse_header, parse_status};

use super::test_utils::{BASIC_REALM, start_basic_auth_proxy};

// -----------------------------------------------------------------------------
// RFC 7617 Section 2 - The 'Basic' Authentication Scheme
// -----------------------------------------------------------------------------

/// [RFC 7617 Section 2]: the `realm` parameter of a Basic
/// challenge is REQUIRED. A wrong password denied by the
/// `policy` filter's `identity/basic` resolver is
/// challenged with the scheme and its configured realm.
///
/// [RFC 7617 Section 2]: https://datatracker.ietf.org/doc/html/rfc7617#section-2
#[test]
fn rfc7617_basic_challenge_has_a_realm() {
    let auth = start_basic_auth_proxy();
    let raw = http_send(
        auth.proxy.addr(),
        "GET / HTTP/1.1\r\n\
         Host: localhost\r\n\
         Authorization: Basic YWxpY2U6d3JvbmctcGFzc3dvcmQ=\r\n\
         Connection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&raw), 401, "a wrong password is a 401: {raw}");
    assert_basic_challenge(&raw);
}

/// [RFC 7617 Section 2]: a request with no credentials is
/// also challenged with the realm, so the client knows
/// which credentials to send.
///
/// [RFC 7617 Section 2]: https://datatracker.ietf.org/doc/html/rfc7617#section-2
#[test]
fn rfc7617_missing_credentials_challenge_has_a_realm() {
    let auth = start_basic_auth_proxy();
    let raw = http_send(
        auth.proxy.addr(),
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(parse_status(&raw), 401, "missing credentials are a 401: {raw}");
    assert_basic_challenge(&raw);
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// Assert that `raw` carries a `Basic` challenge, matched case-insensitively,
/// with exactly the configured realm parameter.
fn assert_basic_challenge(raw: &str) {
    let challenge = parse_header(raw, "WWW-Authenticate").expect("a 401 must carry WWW-Authenticate");
    let (scheme, params) = challenge.split_once(' ').expect("a Basic challenge has parameters");
    assert!(scheme.eq_ignore_ascii_case("Basic"), "the scheme is Basic: {challenge}");
    assert!(
        params
            .split(',')
            .any(|param| param.trim() == format!("realm=\"{BASIC_REALM}\"")),
        "the challenge must carry the realm parameter: {challenge}"
    );
}
