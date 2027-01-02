// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The interception CA chain's name constraints, as they apply to tunnel
//! hosts.

use std::net::IpAddr;

use x509_parser::{
    certificate::X509Certificate,
    extensions::{GeneralName, GeneralSubtree},
};

use super::TunnelHost;

/// One certificate's `nameConstraints`: the DNS and IP subtrees, the name
/// types a leaf's SAN carries, and whether any subtree constrains subjects.
#[derive(Debug)]
pub(super) struct HostConstraints {
    /// Subtrees a host must fall within, when any of its type are listed.
    permitted: Vec<Subtree>,

    /// Subtrees a host must not fall within.
    excluded: Vec<Subtree>,

    /// Whether a permitted or excluded subtree is a `directoryName`, which
    /// applies to a leaf's subject when it isn't empty (RFC 5280 Section
    /// 4.2.1.10).
    subjects: bool,
}

/// A DNS or IP subtree.
#[derive(Debug)]
enum Subtree {
    /// A lowercase DNS name and the names under it; with a leading dot,
    /// only the names under it.
    Dns(String),

    /// An address then a mask of one family: 8 bytes for IPv4, 32 for IPv6.
    Ip(Vec<u8>),
}

impl HostConstraints {
    /// A certificate's constraints, or `None` when it has none.
    ///
    /// # Errors
    ///
    /// Returns the reason when the extension can't be read, or an IP
    /// subtree isn't an IPv4 or IPv6 address and a prefix mask.
    pub(super) fn read(cert: &X509Certificate<'_>) -> Result<Option<Self>, String> {
        let constraints = cert
            .name_constraints()
            .map_err(|err| format!("unreadable nameConstraints: {err}"))?;
        let Some(ext) = constraints else {
            return Ok(None);
        };
        let (permitted, excluded) = (
            ext.value.permitted_subtrees.as_deref(),
            ext.value.excluded_subtrees.as_deref(),
        );
        Ok(Some(Self {
            permitted: subtrees(permitted)?,
            excluded: subtrees(excluded)?,
            subjects: [permitted, excluded]
                .into_iter()
                .flat_map(Option::unwrap_or_default)
                .any(|subtree| matches!(subtree.base, GeneralName::DirectoryName(_))),
        }))
    }

    /// Whether a subtree constrains a leaf's subject, so a leaf must have an
    /// empty one.
    pub(super) const fn constrain_subjects(&self) -> bool {
        self.subjects
    }

    /// Whether a permitted or excluded subtree names DNS names.
    pub(super) fn constrain_dns(&self) -> bool {
        self.subtrees().any(|subtree| matches!(subtree, Subtree::Dns(_)))
    }

    /// Whether a permitted or excluded subtree names IP addresses.
    pub(super) fn constrain_ips(&self) -> bool {
        self.subtrees().any(|subtree| matches!(subtree, Subtree::Ip(_)))
    }

    /// The permitted subtrees, then the excluded ones.
    fn subtrees(&self) -> impl Iterator<Item = &Subtree> {
        self.permitted.iter().chain(&self.excluded)
    }

    /// Whether `host` is within a permitted subtree of its type, when any
    /// are listed, and within no excluded one (RFC 5280 Section 4.2.1.10).
    pub(super) fn permit(&self, host: &TunnelHost) -> bool {
        let mut of_its_type = self
            .permitted
            .iter()
            .filter(|subtree| subtree.same_type(host))
            .peekable();
        let permitted = of_its_type.peek().is_none() || of_its_type.any(|subtree| subtree.contains(host));
        permitted && !self.excluded.iter().any(|subtree| subtree.contains(host))
    }
}

impl Subtree {
    /// The subtree a constraint's base names, when it is DNS or IP. An IP
    /// subtree of another length, or whose mask isn't a prefix, is refused,
    /// as clients refuse it: rustls rejects every leaf under such a mask.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "only the DNS and IP name types apply to a leaf's names"
    )]
    fn from_name(name: &GeneralName<'_>) -> Result<Option<Self>, String> {
        match name {
            GeneralName::DNSName(base) => Ok(Some(Self::Dns(base.to_ascii_lowercase()))),
            GeneralName::IPAddress(range) if matches!(range.len(), 8 | 32) => prefix_mask(range)
                .then(|| Some(Self::Ip(range.to_vec())))
                .ok_or_else(|| "nameConstraints has an IP subtree whose mask isn't a prefix".to_owned()),
            GeneralName::IPAddress(range) => Err(format!(
                "nameConstraints has an IP subtree of {} bytes; an IPv4 one is 8 and an IPv6 one 32",
                range.len()
            )),
            _ => Ok(None),
        }
    }

    /// Whether the subtree names hosts of `host`'s type.
    const fn same_type(&self, host: &TunnelHost) -> bool {
        matches!((self, host.ip()), (Self::Dns(_), None) | (Self::Ip(_), Some(_)))
    }

    /// Whether `host` falls within the subtree.
    fn contains(&self, host: &TunnelHost) -> bool {
        match (self, host.ip()) {
            (Self::Dns(base), None) => dns_within(host.as_str(), base),
            (Self::Ip(range), Some(ip)) => ip_within(ip, range),
            (Self::Dns(_), Some(_)) | (Self::Ip(_), None) => false,
        }
    }
}

/// The DNS and IP subtrees in a list.
fn subtrees(list: Option<&[GeneralSubtree<'_>]>) -> Result<Vec<Subtree>, String> {
    list.unwrap_or_default()
        .iter()
        .filter_map(|subtree| Subtree::from_name(&subtree.base).transpose())
        .collect()
}

/// Whether the mask of `range`, an address then a mask, is a prefix: ones,
/// then zeros.
fn prefix_mask(range: &[u8]) -> bool {
    let half = range.len().checked_div(2).unwrap_or_default();
    let mut mask = range.iter().skip(half).skip_while(|byte| **byte == u8::MAX);
    mask.next()
        .is_none_or(|byte| byte.leading_ones().saturating_add(byte.trailing_zeros()) == u8::BITS)
        && mask.all(|byte| *byte == 0)
}

/// Whether `name` is `base` or a name under it. A base with a leading dot
/// matches only names under it, as OpenSSL reads it; an empty base matches
/// every name.
fn dns_within(name: &str, base: &str) -> bool {
    if base.starts_with('.') {
        return name.len() > base.len() && name.ends_with(base);
    }
    base.is_empty() || name == base || name.strip_suffix(base).is_some_and(|label| label.ends_with('.'))
}

/// Whether `ip` is in `range`, an address then a mask of its family.
fn ip_within(ip: IpAddr, range: &[u8]) -> bool {
    let octets = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    range.len() == octets.len().saturating_mul(2)
        && range.split_at_checked(octets.len()).is_some_and(|(network, mask)| {
            octets
                .iter()
                .zip(network)
                .zip(mask)
                .all(|((byte, network), mask)| byte & mask == network & mask)
        })
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;

    /// A parsed host.
    fn host(name: &str) -> TunnelHost {
        TunnelHost::parse(name).expect("valid host")
    }

    /// Constraints from DNS and IP subtrees.
    fn constraints(permitted: Vec<Subtree>, excluded: Vec<Subtree>) -> HostConstraints {
        HostConstraints {
            permitted,
            excluded,
            subjects: false,
        }
    }

    #[test]
    fn a_dns_base_covers_itself_and_the_names_under_it() {
        assert!(dns_within("example.com", "example.com"));
        assert!(dns_within("api.example.com", "example.com"));
        assert!(
            !dns_within("badexample.com", "example.com"),
            "a label boundary, not a suffix"
        );
        assert!(!dns_within("example.org", "example.com"));
        assert!(dns_within("api.example.com", ".example.com"));
        assert!(
            !dns_within("example.com", ".example.com"),
            "a leading dot covers only names under it"
        );
        assert!(dns_within("anything.org", ""), "an empty base covers every name");
    }

    #[test]
    fn an_ip_range_covers_addresses_of_its_family_only() {
        let ten = [10, 0, 0, 0, 255, 0, 0, 0];
        assert!(ip_within("10.1.2.3".parse().expect("ip"), &ten));
        assert!(!ip_within("11.1.2.3".parse().expect("ip"), &ten));
        assert!(
            !ip_within("::ffff:10.1.2.3".parse().expect("ip"), &ten),
            "IPv6 is another family"
        );
        let mut documentation = vec![0x20, 0x01, 0x0D, 0xB8];
        documentation.resize(16, 0);
        documentation.extend([0xFF; 4]);
        documentation.resize(32, 0);
        assert!(ip_within("2001:db8::1".parse().expect("ip"), &documentation));
        assert!(!ip_within("2001:db9::1".parse().expect("ip"), &documentation));
    }

    #[test]
    fn an_ip_subtree_must_be_an_address_and_mask() {
        for length in [8, 32] {
            let range = vec![0; length];
            assert!(
                matches!(Subtree::from_name(&GeneralName::IPAddress(&range)), Ok(Some(_))),
                "{length} bytes"
            );
        }
        for length in [0, 4, 5, 16, 33] {
            let range = vec![0; length];
            let refused = Subtree::from_name(&GeneralName::IPAddress(&range));
            assert!(
                refused.is_err_and(|reason| reason.contains(&format!("{length} bytes"))),
                "{length} bytes must be refused"
            );
        }
    }

    #[test]
    fn an_ip_subtree_mask_must_be_a_prefix() {
        for mask in [[255, 255, 255, 255], [255, 255, 240, 0], [128, 0, 0, 0], [0, 0, 0, 0]] {
            let range = [[10, 0, 0, 0], mask].concat();
            assert!(prefix_mask(&range), "{mask:?} is a prefix");
            assert!(
                matches!(Subtree::from_name(&GeneralName::IPAddress(&range)), Ok(Some(_))),
                "{mask:?}"
            );
        }
        for mask in [[255, 0, 255, 0], [255, 255, 244, 0], [0, 0, 0, 1], [254, 255, 0, 0]] {
            let range = [[10, 0, 0, 0], mask].concat();
            let refused = Subtree::from_name(&GeneralName::IPAddress(&range));
            assert!(
                refused.is_err_and(|reason| reason.contains("isn't a prefix")),
                "{mask:?} must be refused"
            );
        }
        let mut v6 = vec![0x20, 0x01, 0x0D, 0xB8];
        v6.resize(16, 0);
        v6.extend([0xFF, 0xFF, 0x00, 0xFF]);
        v6.resize(32, 0);
        assert!(!prefix_mask(&v6), "a gap in an IPv6 mask");
    }

    #[test]
    fn constraints_report_which_host_types_they_bind() {
        let dns = constraints(vec![Subtree::Dns("example.com".to_owned())], Vec::new());
        assert!(dns.constrain_dns() && !dns.constrain_ips(), "DNS only");
        let no_ips = constraints(Vec::new(), vec![Subtree::Ip(vec![0; 8])]);
        assert!(
            no_ips.constrain_ips() && !no_ips.constrain_dns(),
            "an excluded subtree counts"
        );
        let none = constraints(Vec::new(), Vec::new());
        assert!(
            !none.constrain_dns() && !none.constrain_ips(),
            "email-only constraints bind neither"
        );
    }

    #[test]
    fn permitted_subtrees_bind_only_hosts_of_their_type() {
        let dns_only = constraints(vec![Subtree::Dns("example.com".to_owned())], Vec::new());
        assert!(dns_only.permit(&host("api.example.com")));
        assert!(!dns_only.permit(&host("example.org")));
        assert!(
            dns_only.permit(&host("192.0.2.1")),
            "no IP subtree is listed, so addresses are free"
        );
        let ip_only = constraints(vec![Subtree::Ip(vec![10, 0, 0, 0, 255, 0, 0, 0])], Vec::new());
        assert!(
            !ip_only.permit(&host("[::1]")),
            "an IP subtree is listed, and ::1 is in none"
        );
    }

    #[test]
    fn excluded_subtrees_win() {
        let constraints = constraints(
            vec![Subtree::Dns("example.com".to_owned())],
            vec![Subtree::Dns("blocked.example.com".to_owned())],
        );
        assert!(constraints.permit(&host("api.example.com")));
        assert!(!constraints.permit(&host("blocked.example.com")));
        assert!(!constraints.permit(&host("deep.blocked.example.com")));
    }
}
