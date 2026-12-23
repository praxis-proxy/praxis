// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The host an intercepted tunnel's leaf certificate names.

use std::net::{IpAddr, Ipv6Addr};

use super::InterceptError;

/// The CONNECT host a leaf is minted for, normalized.
///
/// A trailing dot is dropped first, so `10.1.2.3.` is the address
/// 10.1.2.3, never a DNS name that would share its cache entry. An IP
/// literal keeps its address, so its leaf gets an `iPAddress` SAN; only an
/// IPv6 address may be in brackets. A DNS name is lowercased and held to the CONNECT
/// handler's rules: letter-digit-hyphen labels, the last not starting with a
/// digit, since a resolver reads `10.1` or `0x7f.1` as an IPv4 address.
///
/// An IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) stays IPv6, though the
/// CONNECT handler dials it as IPv4: the client checks the leaf against the
/// address it asked for, and an IPv4 SAN doesn't match the IPv6 form.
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
    /// Returns [`InterceptError::MintFailed`] when `host` is neither an IP literal
    /// nor a DNS name, or brackets enclose anything but an IPv6 address.
    pub fn parse(host: &str) -> Result<Self, InterceptError> {
        let undotted = host.strip_suffix('.').unwrap_or(host);
        let invalid = |detail: String| InterceptError::MintFailed {
            host: host.to_owned(),
            detail: format!("not a DNS name or IP address: {detail}"),
        };
        let ip = match undotted.strip_prefix('[') {
            Some(literal) => Some(
                literal
                    .strip_suffix(']')
                    .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
                    .map(IpAddr::V6)
                    .ok_or_else(|| invalid("brackets enclose only an IPv6 address".to_owned()))?,
            ),
            None => undotted.parse::<IpAddr>().ok(),
        };
        if let Some(ip) = ip {
            return Ok(Self {
                name: ip.to_string(),
                ip: Some(ip),
            });
        }
        let name = undotted.to_ascii_lowercase();
        crate::dns::validate_dns_hostname(&name).map_err(|err| invalid(err.to_string()))?;
        if crate::dns::ends_in_numeric_label(&name) {
            return Err(invalid(
                "the last label starts with a digit, which resolvers read as an IPv4 address".to_owned(),
            ));
        }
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
        for host in [
            "",
            "*.example.com",
            "bad host",
            "a..b",
            "[::1",
            "[10.1.2.3]",
            "[example.com]",
            "example.com..",
            ".",
            "my_host",
            "10.1",
            "0x7f.1",
            "10.0x1",
            "host.123",
        ] {
            assert!(
                matches!(TunnelHost::parse(host), Err(InterceptError::MintFailed { .. })),
                "{host:?} must be refused"
            );
        }
    }

    #[test]
    fn an_ipv4_mapped_address_stays_ipv6() {
        let mapped = TunnelHost::parse("[::ffff:192.0.2.1]").expect("valid host");
        assert!(
            mapped.ip().is_some_and(|ip| ip.is_ipv6()),
            "the leaf names what the client asked for"
        );
        assert_ne!(mapped, TunnelHost::parse("192.0.2.1").expect("valid host"));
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
