// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! Network utilities: CIDR range matching and IP address normalization.

use std::net::{IpAddr, SocketAddr};

use super::classification::{classify_ip, classify_without_nat64};

// -----------------------------------------------------------------------------
// IP Normalization
// -----------------------------------------------------------------------------

/// Convert IPv4-mapped IPv6 addresses (`::ffff:A.B.C.D`) to plain IPv4.
///
/// Native IPv4 and non-mapped IPv6 addresses pass through unchanged.
///
/// ```
/// use std::net::IpAddr;
///
/// use praxis_core::connectivity::normalize_mapped_ipv4;
///
/// let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
/// assert_eq!(
///     normalize_mapped_ipv4(mapped),
///     IpAddr::V4("10.0.0.1".parse().unwrap()),
/// );
///
/// let native_v4: IpAddr = "10.0.0.1".parse().unwrap();
/// assert_eq!(normalize_mapped_ipv4(native_v4), native_v4);
///
/// let native_v6: IpAddr = "2001:db8::1".parse().unwrap();
/// assert_eq!(normalize_mapped_ipv4(native_v6), native_v6);
/// ```
pub fn normalize_mapped_ipv4(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Convert an IPv4-mapped IPv6 socket address (`[::ffff:A.B.C.D]:port`) to
/// plain IPv4, keeping the port.
///
/// Native IPv4 and non-mapped IPv6 socket addresses pass through unchanged.
///
/// ```
/// use std::net::SocketAddr;
///
/// use praxis_core::connectivity::normalize_mapped_socket_addr;
///
/// let mapped: SocketAddr = "[::ffff:10.0.0.1]:41234".parse().unwrap();
/// assert_eq!(
///     normalize_mapped_socket_addr(mapped),
///     "10.0.0.1:41234".parse::<SocketAddr>().unwrap(),
/// );
/// ```
pub fn normalize_mapped_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(SocketAddr::V6(v6), |v4| SocketAddr::from((v4, v6.port()))),
        v4 @ SocketAddr::V4(_) => v4,
    }
}

// -----------------------------------------------------------------------------
// Private/Reserved IP Detection
// -----------------------------------------------------------------------------

/// Returns `true` if the IP address is in a private or reserved range.
///
/// Detects addresses that should not be reachable as public upstream
/// targets, protecting against DNS rebinding and SSRF attacks where
/// a DNS name resolves to an internal IP at runtime.
///
/// This composes the specific private-ish categories it has always covered
/// (sharing the classification tables behind [`classify_ip`]) and is
/// deliberately **narrower** than [`IpClassification::is_non_public`] (it does
/// not flag multicast, documentation, benchmarking, or other special-use
/// ranges). Unlike [`classify_ip`], it does **not** unwrap NAT64
/// (`64:ff9b::/96`) wrappers, preserving its historical result set. The
/// runtime upstream gate is [`is_private_upstream_ip`].
///
/// [`classify_ip`]: super::classify_ip
/// [`IpClassification::is_non_public`]: super::IpClassification::is_non_public
///
/// Covered ranges:
/// - IPv4 loopback (`127.0.0.0/8`)
/// - IPv4 private / RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
/// - IPv4 link-local (`169.254.0.0/16`)
/// - IPv4 current network (`0.0.0.0/8`)
/// - IPv4 CGNAT / shared address space (`100.64.0.0/10`)
/// - IPv6 loopback (`::1`)
/// - IPv6 unspecified (`::`)
/// - IPv6 link-local (`fe80::/10`)
/// - IPv6 unique local (`fc00::/7`)
/// - IPv4-mapped IPv6 variants (`::ffff:A.B.C.D`) of all the above
///
/// ```
/// use std::net::IpAddr;
///
/// use praxis_core::connectivity::is_private_ip;
///
/// assert!(is_private_ip(&"127.0.0.1".parse().unwrap()));
/// assert!(is_private_ip(&"10.0.0.1".parse().unwrap()));
/// assert!(is_private_ip(&"172.16.5.1".parse().unwrap()));
/// assert!(is_private_ip(&"192.168.1.1".parse().unwrap()));
/// assert!(is_private_ip(&"169.254.1.1".parse().unwrap()));
/// assert!(is_private_ip(&"0.0.0.0".parse().unwrap()));
/// assert!(is_private_ip(&"100.64.0.1".parse().unwrap()));
/// assert!(is_private_ip(&"::1".parse().unwrap()));
/// assert!(is_private_ip(&"::".parse().unwrap()));
/// assert!(is_private_ip(&"fe80::1".parse().unwrap()));
/// assert!(is_private_ip(&"fc00::1".parse().unwrap()));
/// assert!(is_private_ip(&"::ffff:10.0.0.1".parse().unwrap()));
///
/// assert!(!is_private_ip(&"8.8.8.8".parse().unwrap()));
/// assert!(!is_private_ip(&"2001:db8::1".parse().unwrap()));
/// ```
pub fn is_private_ip(ip: &IpAddr) -> bool {
    let class = classify_without_nat64(ip);
    class.is_loopback()
        || class.is_private_network()
        || class.is_link_local()
        || class.is_shared_address_space()
        || class.is_this_host()
        || class.is_unspecified()
}

/// Returns `true` if the runtime upstream gate refuses `ip`: any address
/// that is not globally reachable ([`IpClassification::is_non_public`]).
///
/// It classifies through NAT64 (`64:ff9b::/96`) wrappers: on a DNS64 network
/// a public name that resolves to a private IPv4 address is synthesized as
/// `64:ff9b::a.b.c.d`, and unwrapping it keeps the runtime rebinding check
/// from being bypassed.
///
/// [`IpClassification::is_non_public`]: super::IpClassification::is_non_public
///
/// ```
/// use praxis_core::connectivity::is_private_upstream_ip;
///
/// assert!(is_private_upstream_ip(&"198.18.0.1".parse().unwrap()));
/// assert!(!is_private_upstream_ip(&"8.8.8.8".parse().unwrap()));
/// ```
pub fn is_private_upstream_ip(ip: &IpAddr) -> bool {
    classify_ip(ip).is_non_public()
}

// -----------------------------------------------------------------------------
// CIDR Range
// -----------------------------------------------------------------------------

/// A parsed CIDR range (e.g. "10.0.0.0/8").
///
/// ```
/// use praxis_core::connectivity::CidrRange;
///
/// let range = CidrRange::parse("10.0.0.0/8").unwrap();
/// assert!(range.contains(&"10.1.2.3".parse().unwrap()));
/// assert!(!range.contains(&"192.168.1.1".parse().unwrap()));
/// ```
#[derive(Clone, Debug)]
pub struct CidrRange {
    /// Network base address.
    addr: IpAddr,

    /// Prefix length (e.g. 24 for a /24).
    prefix_len: u8,
}

impl CidrRange {
    /// Parse a CIDR string like `"10.0.0.0/8"` or `"fd00::/16"`.
    ///
    /// # Errors
    ///
    /// Returns an error string if the input is not a valid CIDR notation.
    ///
    /// ```
    /// use praxis_core::connectivity::CidrRange;
    ///
    /// let range = CidrRange::parse("192.168.0.0/16").unwrap();
    /// assert!(CidrRange::parse("10.0.0.0/33").is_err());
    /// ```
    pub fn parse(cidr: &str) -> Result<Self, String> {
        let (addr_str, len_str) = cidr
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR: {cidr} (missing /)"))?;

        let addr: IpAddr = addr_str
            .parse()
            .map_err(|err| format!("invalid IP in CIDR {cidr}: {err}"))?;

        let prefix_len: u8 = len_str
            .parse()
            .map_err(|err| format!("invalid prefix length in {cidr}: {err}"))?;

        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max {
            return Err(format!("prefix length {prefix_len} exceeds maximum {max} for {cidr}"));
        }

        Ok(Self { addr, prefix_len })
    }

    /// Returns `true` if `ip` falls within this CIDR range.
    ///
    /// IPv4-mapped IPv6 addresses (e.g. `::ffff:10.0.0.1`) are
    /// transparently matched against IPv4 CIDR ranges, and vice versa.
    ///
    /// A `/0` range (`0.0.0.0/0` or `::/0`) matches **any** address of
    /// either family. Without this, `0.0.0.0/0` would match no native
    /// IPv6 address — so a `deny: ["0.0.0.0/0"]` ACL would silently
    /// admit every IPv6 peer on a dual-stack listener (fail-open).
    ///
    /// ```
    /// use praxis_core::connectivity::CidrRange;
    ///
    /// let range = CidrRange::parse("10.0.0.0/8").unwrap();
    /// assert!(range.contains(&"10.255.0.1".parse().unwrap()));
    /// assert!(!range.contains(&"11.0.0.1".parse().unwrap()));
    ///
    /// // IPv4-mapped IPv6 matches IPv4 CIDR
    /// assert!(range.contains(&"::ffff:10.1.2.3".parse().unwrap()));
    /// assert!(!range.contains(&"::ffff:192.168.1.1".parse().unwrap()));
    ///
    /// // A /0 wildcard matches every address, both families
    /// let all_v4 = CidrRange::parse("0.0.0.0/0").unwrap();
    /// assert!(all_v4.contains(&"2001:db8::1".parse().unwrap()));
    /// let all_v6 = CidrRange::parse("::/0").unwrap();
    /// assert!(all_v6.contains(&"203.0.113.7".parse().unwrap()));
    /// ```
    pub fn contains(&self, ip: &IpAddr) -> bool {
        if self.prefix_len == 0 {
            return true;
        }
        match (&self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(candidate)) => v4_contains(*net, *candidate, self.prefix_len),
            (IpAddr::V6(net), IpAddr::V6(candidate)) => v6_contains(*net, *candidate, self.prefix_len),
            (IpAddr::V4(net), IpAddr::V6(candidate)) => v4_contains_mapped_v6(*net, *candidate, self.prefix_len),
            (IpAddr::V6(net), IpAddr::V4(candidate)) => v6_contains_v4(*net, *candidate, self.prefix_len),
        }
    }

    /// Like [`contains`](Self::contains), but only within this range's
    /// address family, so `/0` does not widen. For trust decisions.
    ///
    /// ```
    /// use praxis_core::connectivity::CidrRange;
    ///
    /// let all_v4 = CidrRange::parse("0.0.0.0/0").unwrap();
    /// assert!(all_v4.contains_same_family(&"::ffff:203.0.113.7".parse().unwrap()));
    /// assert!(!all_v4.contains_same_family(&"2001:db8::1".parse().unwrap()));
    /// ```
    pub fn contains_same_family(&self, ip: &IpAddr) -> bool {
        let candidate_is_v4 = match ip {
            IpAddr::V4(_) => true,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
        };
        let range_is_v4 = match self.addr {
            IpAddr::V4(_) => true,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some() && self.prefix_len >= 96,
        };
        candidate_is_v4 == range_is_v4 && self.contains(ip)
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Check whether two IPv4 addresses share the same prefix.
fn v4_contains(net: std::net::Ipv4Addr, candidate: std::net::Ipv4Addr, prefix_len: u8) -> bool {
    let mask = v4_mask(prefix_len);
    u32::from(net) & mask == u32::from(candidate) & mask
}

/// Check whether two IPv6 addresses share the same prefix.
fn v6_contains(net: std::net::Ipv6Addr, candidate: std::net::Ipv6Addr, prefix_len: u8) -> bool {
    let mask = v6_mask(prefix_len);
    u128::from(net) & mask == u128::from(candidate) & mask
}

/// Check if an IPv4-mapped IPv6 address falls within an IPv4 CIDR.
fn v4_contains_mapped_v6(net: std::net::Ipv4Addr, candidate: std::net::Ipv6Addr, prefix_len: u8) -> bool {
    candidate
        .to_ipv4_mapped()
        .is_some_and(|mapped| v4_contains(net, mapped, prefix_len))
}

/// Check if a plain IPv4 address falls within an IPv4-mapped IPv6 CIDR.
fn v6_contains_v4(net: std::net::Ipv6Addr, candidate: std::net::Ipv4Addr, prefix_len: u8) -> bool {
    net.to_ipv4_mapped()
        .filter(|_| prefix_len >= 96)
        .is_some_and(|mapped| v4_contains(mapped, candidate, prefix_len.saturating_sub(96)))
}

/// Compute a 32-bit mask for the given IPv4 prefix length.
fn v4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << 32_u8.saturating_sub(prefix_len)
    }
}

/// Compute a 128-bit mask for the given IPv6 prefix length.
fn v6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << 128_u8.saturating_sub(prefix_len)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::allow_attributes, reason = "blanket test suppressions")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::needless_raw_strings,
    clippy::needless_raw_string_hashes,
    clippy::min_ident_chars,
    reason = "tests use unwrap/expect/indexing/raw strings for brevity"
)]
mod tests {
    use super::*;

    #[test]
    fn mapped_socket_addr_becomes_ipv4_with_its_port() {
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:50123".parse().unwrap();
        assert_eq!(
            normalize_mapped_socket_addr(mapped),
            "192.0.2.7:50123".parse::<SocketAddr>().unwrap(),
            "a mapped address should become IPv4 and keep its port"
        );
    }

    #[test]
    fn native_socket_addrs_pass_through() {
        let v4: SocketAddr = "192.0.2.7:443".parse().unwrap();
        assert_eq!(normalize_mapped_socket_addr(v4), v4, "IPv4 should be unchanged");
        let v6 = SocketAddr::V6(std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 8080, 0, 3));
        assert_eq!(
            normalize_mapped_socket_addr(v6),
            v6,
            "native IPv6 should keep its port and scope"
        );
    }

    #[test]
    fn parse_v4() {
        let r = CidrRange::parse("10.0.0.0/8").unwrap();
        assert_eq!(r.prefix_len, 8, "IPv4 /8 prefix should parse as 8");
    }

    #[test]
    fn parse_v6() {
        let r = CidrRange::parse("fd00::/8").unwrap();
        assert_eq!(r.prefix_len, 8, "IPv6 /8 prefix should parse as 8");
    }

    #[test]
    fn parse_invalid_missing_slash() {
        assert!(CidrRange::parse("10.0.0.0").is_err(), "CIDR without slash should fail");
    }

    #[test]
    fn parse_invalid_prefix_too_large() {
        assert!(CidrRange::parse("10.0.0.0/33").is_err(), "/33 exceeds IPv4 max of 32");
    }

    #[test]
    fn contains_v4_match() {
        let r = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(
            r.contains(&"10.1.2.3".parse().unwrap()),
            "10.1.2.3 is within 10.0.0.0/8"
        );
    }

    #[test]
    fn contains_v4_no_match() {
        let r = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(
            !r.contains(&"192.168.1.1".parse().unwrap()),
            "192.168.1.1 is outside 10.0.0.0/8"
        );
    }

    #[test]
    fn contains_v4_exact() {
        let r = CidrRange::parse("192.168.1.100/32").unwrap();
        assert!(
            r.contains(&"192.168.1.100".parse().unwrap()),
            "/32 should match exact IP"
        );
    }

    #[test]
    fn v4_zero_prefix_matches_all() {
        let r = CidrRange::parse("0.0.0.0/0").unwrap();
        assert!(r.contains(&"8.8.8.8".parse().unwrap()), "/0 should match any IPv4");
    }

    #[test]
    fn v4_v6_mismatch() {
        let r = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(
            !r.contains(&"fd00::1".parse().unwrap()),
            "IPv4 range should not match non-mapped IPv6"
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_matches_v4_range() {
        let r = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(
            r.contains(&"::ffff:10.1.2.3".parse().unwrap()),
            "::ffff:10.1.2.3 should match 10.0.0.0/8"
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_outside_v4_range() {
        let r = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(
            !r.contains(&"::ffff:192.168.1.1".parse().unwrap()),
            "::ffff:192.168.1.1 should not match 10.0.0.0/8"
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_exact_match() {
        let r = CidrRange::parse("192.168.1.100/32").unwrap();
        assert!(
            r.contains(&"::ffff:192.168.1.100".parse().unwrap()),
            "::ffff:192.168.1.100 should match 192.168.1.100/32"
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_zero_prefix() {
        let r = CidrRange::parse("0.0.0.0/0").unwrap();
        assert!(
            r.contains(&"::ffff:8.8.8.8".parse().unwrap()),
            "::ffff:8.8.8.8 should match 0.0.0.0/0"
        );
    }

    #[test]
    fn same_family_zero_prefix_keeps_to_its_family() {
        let all_v4 = CidrRange::parse("0.0.0.0/0").unwrap();
        let all_v6 = CidrRange::parse("::/0").unwrap();
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(all_v4.contains_same_family(&v4));
        assert!(all_v4.contains_same_family(&mapped), "mapped IPv4 is IPv4");
        assert!(!all_v4.contains_same_family(&v6), "an IPv4 /0 must not trust IPv6");
        assert!(all_v6.contains_same_family(&v6));
        assert!(!all_v6.contains_same_family(&v4), "an IPv6 /0 must not trust IPv4");
        assert!(!all_v6.contains_same_family(&mapped), "nor mapped IPv4");
        assert!(all_v4.contains(&v6), "contains still widens /0 for deny lists");
    }

    #[test]
    fn same_family_matches_like_contains_within_a_family() {
        let v4 = CidrRange::parse("10.0.0.0/8").unwrap();
        assert!(v4.contains_same_family(&"10.1.2.3".parse().unwrap()));
        assert!(v4.contains_same_family(&"::ffff:10.1.2.3".parse().unwrap()));
        assert!(!v4.contains_same_family(&"11.0.0.1".parse().unwrap()));
        let v6 = CidrRange::parse("fd00::/8").unwrap();
        assert!(v6.contains_same_family(&"fd12::1".parse().unwrap()));
        assert!(!v6.contains_same_family(&"10.1.2.3".parse().unwrap()));
        let mapped = CidrRange::parse("::ffff:10.0.0.0/104").unwrap();
        assert!(
            mapped.contains_same_family(&"10.1.2.3".parse().unwrap()),
            "a mapped range is IPv4"
        );
        assert!(!mapped.contains_same_family(&"fd12::1".parse().unwrap()));
    }

    #[test]
    fn plain_v4_matches_mapped_v6_range() {
        let r = CidrRange::parse("::ffff:10.0.0.0/104").unwrap();
        assert!(
            r.contains(&"10.1.2.3".parse().unwrap()),
            "10.1.2.3 should match ::ffff:10.0.0.0/104 (equivalent to 10.0.0.0/8)"
        );
    }

    #[test]
    fn plain_v4_outside_mapped_v6_range() {
        let r = CidrRange::parse("::ffff:10.0.0.0/104").unwrap();
        assert!(
            !r.contains(&"192.168.1.1".parse().unwrap()),
            "192.168.1.1 should not match ::ffff:10.0.0.0/104"
        );
    }

    #[test]
    fn v6_range_below_96_does_not_match_v4() {
        let r = CidrRange::parse("::ffff:0.0.0.0/64").unwrap();
        assert!(
            !r.contains(&"10.0.0.1".parse().unwrap()),
            "IPv6 /64 range should not match plain IPv4 (prefix < 96)"
        );
    }

    #[test]
    fn v6_range_at_96_matches_all_v4() {
        let r = CidrRange::parse("::ffff:0.0.0.0/96").unwrap();
        assert!(
            r.contains(&"10.0.0.1".parse().unwrap()),
            "/96 mapped range covers all IPv4 addresses"
        );
        assert!(
            r.contains(&"192.168.1.1".parse().unwrap()),
            "/96 mapped range covers all IPv4 addresses"
        );
    }

    #[test]
    fn contains_v6_match() {
        let r = CidrRange::parse("fd00::/16").unwrap();
        assert!(r.contains(&"fd00::1".parse().unwrap()), "fd00::1 is within fd00::/16");
    }

    #[test]
    fn contains_v6_no_match() {
        let r = CidrRange::parse("fd00::/16").unwrap();
        assert!(!r.contains(&"fe80::1".parse().unwrap()), "fe80::1 is outside fd00::/16");
    }

    #[test]
    fn is_private_ip_loopback_v4() {
        assert!(is_private_ip(&"127.0.0.1".parse().unwrap()), "127.0.0.1 is loopback");
        assert!(
            is_private_ip(&"127.255.255.255".parse().unwrap()),
            "127.255.255.255 is loopback"
        );
    }

    #[test]
    fn is_private_ip_rfc1918_10() {
        assert!(is_private_ip(&"10.0.0.1".parse().unwrap()), "10.0.0.1 is RFC 1918");
        assert!(
            is_private_ip(&"10.255.255.255".parse().unwrap()),
            "10.255.255.255 is RFC 1918"
        );
    }

    #[test]
    fn is_private_ip_rfc1918_172() {
        assert!(is_private_ip(&"172.16.0.1".parse().unwrap()), "172.16.0.1 is RFC 1918");
        assert!(
            is_private_ip(&"172.31.255.255".parse().unwrap()),
            "172.31.255.255 is RFC 1918"
        );
        assert!(
            !is_private_ip(&"172.32.0.1".parse().unwrap()),
            "172.32.0.1 is outside 172.16/12"
        );
    }

    #[test]
    fn is_private_ip_rfc1918_192() {
        assert!(
            is_private_ip(&"192.168.0.1".parse().unwrap()),
            "192.168.0.1 is RFC 1918"
        );
        assert!(
            is_private_ip(&"192.168.255.255".parse().unwrap()),
            "192.168.255.255 is RFC 1918"
        );
    }

    #[test]
    fn is_private_ip_link_local_v4() {
        assert!(
            is_private_ip(&"169.254.1.1".parse().unwrap()),
            "169.254.1.1 is link-local"
        );
        assert!(
            is_private_ip(&"169.254.169.254".parse().unwrap()),
            "169.254.169.254 is link-local"
        );
    }

    #[test]
    fn is_private_ip_current_network() {
        assert!(is_private_ip(&"0.0.0.0".parse().unwrap()), "0.0.0.0 is current network");
        assert!(
            is_private_ip(&"0.255.255.255".parse().unwrap()),
            "0.255.255.255 is current network"
        );
    }

    #[test]
    fn is_private_ip_cgnat() {
        assert!(is_private_ip(&"100.64.0.1".parse().unwrap()), "100.64.0.1 is CGNAT");
        assert!(
            is_private_ip(&"100.127.255.255".parse().unwrap()),
            "100.127.255.255 is CGNAT"
        );
        assert!(
            !is_private_ip(&"100.128.0.1".parse().unwrap()),
            "100.128.0.1 is outside CGNAT"
        );
    }

    #[test]
    fn is_private_ip_loopback_v6() {
        assert!(is_private_ip(&"::1".parse().unwrap()), "::1 is IPv6 loopback");
    }

    #[test]
    fn is_private_ip_unspecified_v6() {
        assert!(
            is_private_ip(&"::".parse().unwrap()),
            ":: (unspecified) must match the config-time is_ssrf_sensitive verdict: connecting to it lands on loopback"
        );
    }

    #[test]
    fn is_private_ip_link_local_v6() {
        assert!(is_private_ip(&"fe80::1".parse().unwrap()), "fe80::1 is IPv6 link-local");
    }

    #[test]
    fn is_private_ip_unique_local_v6() {
        assert!(
            is_private_ip(&"fc00::1".parse().unwrap()),
            "fc00::1 is IPv6 unique local"
        );
        assert!(
            is_private_ip(&"fd00::1".parse().unwrap()),
            "fd00::1 is IPv6 unique local"
        );
    }

    #[test]
    fn is_private_ip_mapped_v4() {
        assert!(
            is_private_ip(&"::ffff:10.0.0.1".parse().unwrap()),
            "mapped 10.0.0.1 is private"
        );
        assert!(
            is_private_ip(&"::ffff:127.0.0.1".parse().unwrap()),
            "mapped 127.0.0.1 is private"
        );
        assert!(
            !is_private_ip(&"::ffff:8.8.8.8".parse().unwrap()),
            "mapped 8.8.8.8 is public"
        );
    }

    #[test]
    fn is_private_upstream_ip_unwraps_nat64() {
        assert!(
            is_private_upstream_ip(&"64:ff9b::a00:1".parse().unwrap()),
            "NAT64-wrapped 10.0.0.1 is private for the upstream gate"
        );
        assert!(
            is_private_upstream_ip(&"64:ff9b::127.0.0.1".parse().unwrap()),
            "NAT64-wrapped loopback is private for the upstream gate"
        );
        assert!(
            !is_private_upstream_ip(&"64:ff9b::8.8.8.8".parse().unwrap()),
            "NAT64-wrapped public address is not private"
        );
    }

    #[test]
    fn is_private_upstream_ip_refuses_non_public_ranges() {
        for addr in ["198.18.0.1", "240.0.0.1", "224.0.0.1", "2002::1", "fec0::1", "ff02::1"] {
            assert!(
                is_private_upstream_ip(&addr.parse().unwrap()),
                "{addr} is not globally reachable"
            );
        }
        for addr in ["8.8.8.8", "2606:4700::1111"] {
            assert!(
                !is_private_upstream_ip(&addr.parse().unwrap()),
                "{addr} is globally reachable"
            );
        }
    }

    #[test]
    fn is_private_ip_does_not_unwrap_nat64() {
        assert!(
            !is_private_ip(&"64:ff9b::10.0.0.1".parse().unwrap()),
            "NAT64 wrappers are not unwrapped here, preserving the legacy result set"
        );
        assert!(
            !is_private_ip(&"64:ff9b::127.0.0.1".parse().unwrap()),
            "NAT64-wrapped loopback is not flagged by is_private_ip"
        );
        assert!(
            !is_private_ip(&"64:ff9b::8.8.8.8".parse().unwrap()),
            "NAT64-wrapped public address is not private"
        );
    }

    #[test]
    fn is_private_ip_public_addresses() {
        assert!(!is_private_ip(&"8.8.8.8".parse().unwrap()), "8.8.8.8 is public");
        assert!(!is_private_ip(&"1.1.1.1".parse().unwrap()), "1.1.1.1 is public");
        assert!(!is_private_ip(&"2001:db8::1".parse().unwrap()), "2001:db8::1 is public");
        assert!(!is_private_ip(&"203.0.113.1".parse().unwrap()), "203.0.113.1 is public");
    }
}
