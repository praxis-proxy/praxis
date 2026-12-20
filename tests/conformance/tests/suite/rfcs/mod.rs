// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! RFC conformance tests.
//!
//! Verifies proxy behavior against specific RFC
//! requirements. Tests are organized by RFC number and
//! section.
//!
//! - [RFC 768]: User Datagram Protocol
//! - [RFC 6265]: HTTP State Management (Cookies)
//! - [RFC 6455]: The WebSocket Protocol
//! - [RFC 7239]: Forwarded Header
//! - [RFC 7617]: The 'Basic' HTTP Authentication Scheme
//! - [RFC 9110]: HTTP Semantics
//! - [RFC 9112]: HTTP/1.1
//! - [RFC 9113]: HTTP/2
//! - [RFC 10008]: The HTTP QUERY Method
//!
//! [RFC 768]: https://datatracker.ietf.org/doc/html/rfc768
//! [RFC 6265]: https://datatracker.ietf.org/doc/html/rfc6265
//! [RFC 6455]: https://datatracker.ietf.org/doc/html/rfc6455
//! [RFC 7239]: https://datatracker.ietf.org/doc/html/rfc7239
//! [RFC 7617]: https://datatracker.ietf.org/doc/html/rfc7617
//! [RFC 9110]: https://datatracker.ietf.org/doc/html/rfc9110
//! [RFC 9112]: https://datatracker.ietf.org/doc/html/rfc9112
//! [RFC 9113]: https://datatracker.ietf.org/doc/html/rfc9113
//! [RFC 10008]: https://datatracker.ietf.org/doc/html/rfc10008

mod rfc10008;

mod expect_continue;
mod rfc6265;
mod rfc6455;
mod rfc7239;
#[cfg(feature = "policy-builtins")]
mod rfc7617;
#[cfg(feature = "udp-proxy")]
mod rfc768;
mod rfc9110;
mod rfc9112;
mod rfc9113;
mod test_utils;
