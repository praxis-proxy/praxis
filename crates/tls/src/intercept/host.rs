// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The host an intercepted tunnel's leaf certificate names.

use std::net::IpAddr;

use crate::TlsError;

/// The CONNECT host a leaf is minted for, normalized.
///
/// A trailing dot is dropped first, so `10.1.2.3.` is the address
/// 10.1.2.3, never a DNS name that would share its cache entry. An IP
/// literal, IPv6 with or without brackets, keeps its address, so its leaf
/// gets an `iPAddress` SAN; a DNS name is lowercased.
///
/// ```
/// use praxis_tls::intercept::TunnelHost;
///
/// let host = TunnelHost::parse("API.Example.com.").unwrap();
/// assert_eq!(host.as_str(), "api.example.com");
/// assert!(TunnelHost::parse("[::1]").unwrap().ip().is_some());
/// assert!(TunnelHost::parse("*.example.com").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelHost {
    /// Lowercase DNS name, or the address in canonical text form.
    name: String,

    /// The address, for an IP literal.
    ip: Option<IpAddr>,
}

impl TunnelHost {
    /// Parse and normalize a CONNECT host.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError::MintFailed`] when `host` is neither an IP literal
    /// nor a DNS name.
    pub fn parse(host: &str) -> Result<Self, TlsError> {
        let undotted = host.strip_suffix('.').unwrap_or(host);
        let bare = undotted
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(undotted);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(Self {
                name: ip.to_string(),
                ip: Some(ip),
            });
        }
        let name = undotted.to_ascii_lowercase();
        let invalid = |detail: String| TlsError::MintFailed {
            host: host.to_owned(),
            detail: format!("not a DNS name or IP address: {detail}"),
        };
        // The validator allows one trailing dot of its own; a second one here
        // would survive into the name and never match an SNI.
        if name.ends_with('.') {
            return Err(invalid("empty label".to_owned()));
        }
        crate::dns::validate_resolvable_hostname(&name).map_err(|err| invalid(err.to_string()))?;
        Ok(Self { name, ip: None })
    }

    /// The normalized name: the cache key and the leaf's subject.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }

    /// The address, when the host is an IP literal.
    #[must_use]
    pub const fn ip(&self) -> Option<IpAddr> {
        self.ip
    }

    /// Whether a `ClientHello`'s SNI names this host, ignoring ASCII case and
    /// a trailing dot.
    pub(super) fn matches_sni(&self, sni: &str) -> bool {
        sni.strip_suffix('.').unwrap_or(sni).eq_ignore_ascii_case(&self.name)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn dns_names_are_lowercased_without_a_trailing_dot() {
        let host = TunnelHost::parse("API.Example.COM.").expect("valid name");
        assert_eq!(host.as_str(), "api.example.com");
        assert_eq!(host.ip(), None, "a DNS name has no address");
    }

    #[test]
    fn ip_literals_keep_their_address() {
        let v4 = TunnelHost::parse("10.1.2.3").expect("IPv4");
        assert_eq!(v4.ip(), Some(IpAddr::from([10, 1, 2, 3])));
        assert_eq!(v4.as_str(), "10.1.2.3");
        let bracketed = TunnelHost::parse("[2001:DB8::1]").expect("bracketed IPv6");
        let bare = TunnelHost::parse("2001:db8::1").expect("bare IPv6");
        assert_eq!(bracketed, bare, "brackets and case don't change the host");
        assert_eq!(bare.as_str(), "2001:db8::1");
    }

    #[test]
    fn a_trailing_dot_does_not_turn_an_address_into_a_name() {
        for (dotted, plain) in [("10.1.2.3.", "10.1.2.3"), ("[::1].", "::1")] {
            let host = TunnelHost::parse(dotted).expect("valid host");
            assert!(host.ip().is_some(), "{dotted:?} is an address");
            assert_eq!(host, TunnelHost::parse(plain).expect("valid host"), "{dotted:?}");
        }
    }

    #[test]
    fn non_hosts_are_refused() {
        for host in ["", "*.example.com", "bad host", "a..b", "[::1", "example.com..", "."] {
            assert!(
                matches!(TunnelHost::parse(host), Err(TlsError::MintFailed { .. })),
                "{host:?} must be refused"
            );
        }
    }

    #[test]
    fn sni_matches_ignoring_case_and_trailing_dot() {
        let host = TunnelHost::parse("api.example.com").expect("valid name");
        for sni in ["api.example.com", "API.Example.com", "api.example.com."] {
            assert!(host.matches_sni(sni), "{sni:?} names the host");
        }
        for sni in ["example.com", "api.example.com.evil", "xapi.example.com"] {
            assert!(!host.matches_sni(sni), "{sni:?} names another host");
        }
    }
}
