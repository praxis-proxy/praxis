// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! X.509-SVID leaf conformance corpus.
//!
//! Each case is one certificate under `tests/fixtures/svid/`, tied to a section
//! of the SPIFFE standards and to the verdict the leaf validator must return.
//! Every case departs from [`BASE`], the conforming leaf, in one respect, so a
//! rejection has one cause. `manifest.tsv` carries the same table for readers
//! outside this crate.

use std::path::{Path, PathBuf};

use Expect::{Accept, Reject};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber, date_time_ymd,
};
use x509_parser::{certificate::X509Certificate, prelude::FromDer as _};

use super::{svid_id_matches, validated_svid_id_from_der};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Header row of the manifest.
const HEADER: &str = "file\tsection\tstatus\texpect\tspiffe_id\n";

/// Trust domain every fixture is issued in.
const TRUST_DOMAIN: &str = "spiffe://example.org";

/// SPIFFE ID of the conforming leaf.
const ID: &str = "spiffe://example.org/workload";

/// Total length of the longest SPIFFE ID an implementation must support.
const MAX_ID_LEN: usize = 2048;

/// The conforming leaf every other case departs from.
const BASE: Spec = Spec {
    basic: Basic::CaFalse,
    dns: &[],
    eku: Eku::Purposes(&[ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth]),
    extra: Extra::None,
    key_usage: KeyUsage::Bits(&[KeyUsagePurpose::DigitalSignature]),
    subject: true,
    uris: Uris::List(&[ID]),
};

/// The corpus, ordered by section.
#[rustfmt::skip]
const CASES: &[Case] = &[
    // X509-SVID 2: exactly one URI SAN, any number of other SAN types.
    case("conforming", "X509-SVID 2", Accept, BASE),
    case("san-extra-dns", "X509-SVID 2", Accept, Spec { dns: &["workload.example.org"], ..BASE }),
    id_case("san-uri-absent", "X509-SVID 2", Reject, &[]),
    id_case("san-uri-two-spiffe", "X509-SVID 2", Reject, &[ID, "spiffe://example.org/other"]),
    id_case("san-uri-duplicate", "X509-SVID 2", Reject, &[ID, ID]),
    id_case("san-uri-spiffe-and-https", "X509-SVID 2", Reject, &[ID, "https://example.org/workload"]),
    case("san-uri-second-not-utf8", "X509-SVID 2", Reject, Spec { uris: Uris::SecondNotUtf8(ID), ..BASE }),
    case("san-spiffe-id-as-dns", "X509-SVID 2", Reject, Spec { uris: Uris::List(&[]), dns: &["spiffe.example.org"], ..BASE }),
    // X509-SVID 3.1: a leaf names a workload, and an empty subject needs a critical SAN.
    id_case("path-root", "X509-SVID 3.1", Reject, &[TRUST_DOMAIN]),
    id_case("path-multi-segment", "X509-SVID 3.1", Accept, &["spiffe://example.org/ns/prod/sa/api"]),
    case("subject-empty-san-critical", "X509-SVID 3.1", Accept, Spec { subject: false, ..BASE }),
    open("subject-empty-san-non-critical", "X509-SVID 3.1", Accept, Spec { subject: false, uris: Uris::NonCriticalSan(ID), ..BASE }),
    // X509-SVID 4.1 and 5.2: a leaf is not a CA.
    open("basic-constraints-absent", "X509-SVID 4.1", Accept, Spec { basic: Basic::Absent, ..BASE }),
    case("basic-constraints-ca-true", "X509-SVID 5.2", Reject, Spec { basic: Basic::CaTrue, ..BASE }),
    case("basic-constraints-malformed-critical", "X509-SVID 5.2", Reject, Spec { basic: Basic::Malformed(true), ..BASE }),
    case("basic-constraints-malformed-non-critical", "X509-SVID 5.2", Reject, Spec { basic: Basic::Malformed(false), ..BASE }),
    // X509-SVID 4.3 and 5.2: keyUsage is present, critical, and signs data only.
    case("key-usage-absent", "X509-SVID 4.3", Reject, Spec { key_usage: KeyUsage::Absent, ..BASE }),
    case("key-usage-non-critical", "X509-SVID 4.3", Reject, Spec { key_usage: KeyUsage::NonCritical, ..BASE }),
    case("key-usage-no-digital-signature", "X509-SVID 4.3", Reject, Spec { key_usage: KeyUsage::Bits(&[KeyUsagePurpose::KeyEncipherment]), ..BASE }),
    case("key-usage-key-encipherment", "X509-SVID 4.3", Accept, Spec { key_usage: KeyUsage::Bits(&[KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment]), ..BASE }),
    case("key-usage-key-agreement", "X509-SVID 4.3", Accept, Spec { key_usage: KeyUsage::Bits(&[KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyAgreement]), ..BASE }),
    case("key-usage-key-cert-sign", "X509-SVID 5.2", Reject, Spec { key_usage: KeyUsage::Bits(&[KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyCertSign]), ..BASE }),
    case("key-usage-crl-sign", "X509-SVID 5.2", Reject, Spec { key_usage: KeyUsage::Bits(&[KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::CrlSign]), ..BASE }),
    // X509-SVID 4.4: when present, extendedKeyUsage sets serverAuth and clientAuth.
    case("eku-absent", "X509-SVID 4.4", Accept, Spec { eku: Eku::Absent, ..BASE }),
    case("eku-critical", "X509-SVID 4.4", Accept, Spec { eku: Eku::CriticalBoth, ..BASE }),
    case("eku-server-auth-only", "X509-SVID 4.4", Reject, Spec { eku: Eku::Purposes(&[ExtendedKeyUsagePurpose::ServerAuth]), ..BASE }),
    case("eku-client-auth-only", "X509-SVID 4.4", Reject, Spec { eku: Eku::Purposes(&[ExtendedKeyUsagePurpose::ClientAuth]), ..BASE }),
    case("eku-with-code-signing", "X509-SVID 4.4", Accept, Spec { eku: Eku::Purposes(&[ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::CodeSigning]), ..BASE }),
    // RFC 5280 4.2: an unrecognized critical extension rejects.
    case("extension-unknown-critical", "RFC 5280 4.2", Reject, Spec { extra: Extra::Unknown(true), ..BASE }),
    case("extension-unknown-non-critical", "RFC 5280 4.2", Accept, Spec { extra: Extra::Unknown(false), ..BASE }),
    // SPIFFE-ID 2: the scheme, and no query or fragment.
    id_case("id-scheme-https", "SPIFFE-ID 2", Reject, &["https://example.org/workload"]),
    id_case("id-scheme-uppercase", "SPIFFE-ID 2", Reject, &["SPIFFE://example.org/workload"]),
    id_case("id-query", "SPIFFE-ID 2", Reject, &["spiffe://example.org/workload?x=1"]),
    id_case("id-fragment", "SPIFFE-ID 2", Reject, &["spiffe://example.org/workload#frag"]),
    // SPIFFE-ID 2.1: the trust domain.
    id_case("trust-domain-empty", "SPIFFE-ID 2.1", Reject, &["spiffe:///workload"]),
    id_case("trust-domain-uppercase", "SPIFFE-ID 2.1", Reject, &["spiffe://EXAMPLE.ORG/workload"]),
    id_case("trust-domain-port", "SPIFFE-ID 2.1", Reject, &["spiffe://example.org:8443/workload"]),
    id_case("trust-domain-userinfo", "SPIFFE-ID 2.1", Reject, &["spiffe://user@example.org/workload"]),
    id_case("trust-domain-percent-encoded", "SPIFFE-ID 2.1", Reject, &["spiffe://exa%6dple.org/workload"]),
    id_case("trust-domain-underscore", "SPIFFE-ID 2.1", Accept, &["spiffe://example_1.org/workload"]),
    id_case("trust-domain-ipv6", "SPIFFE-ID 2.1", Reject, &["spiffe://[2001:db8::1]/workload"]),
    id_case("trust-domain-ipv4", "SPIFFE-ID 2.1", Accept, &["spiffe://192.0.2.1/workload"]),
    // SPIFFE-ID 2.2: the path.
    id_case("path-mixed-case", "SPIFFE-ID 2.2", Accept, &["spiffe://example.org/Workload"]),
    id_case("path-percent-encoded", "SPIFFE-ID 2.2", Reject, &["spiffe://example.org/work%6eoad"]),
    id_case("path-empty-segment", "SPIFFE-ID 2.2", Reject, &["spiffe://example.org//workload"]),
    id_case("path-dot-segment", "SPIFFE-ID 2.2", Reject, &["spiffe://example.org/a/./workload"]),
    id_case("path-dot-dot-segment", "SPIFFE-ID 2.2", Reject, &["spiffe://example.org/a/../workload"]),
    id_case("path-trailing-slash", "SPIFFE-ID 2.2", Reject, &["spiffe://example.org/workload/"]),
    id_case("path-invalid-character", "SPIFFE-ID 2.2", Reject, &["spiffe://example.org/work load"]),
    // SPIFFE-ID 2.3: an implementation supports 2048 bytes.
    case("id-length-2048", "SPIFFE-ID 2.3", Accept, Spec { uris: Uris::Long(MAX_ID_LEN), ..BASE }),
    open("trust-domain-length-255", "SPIFFE-ID 2.3", Accept, Spec { uris: Uris::LongTrustDomain(255), ..BASE }),
    open("trust-domain-length-256", "SPIFFE-ID 2.3", Reject, Spec { uris: Uris::LongTrustDomain(256), ..BASE }),
    open("id-length-2049", "SPIFFE-ID 2.3", Accept, Spec { uris: Uris::Long(2049), ..BASE }),
];

// -----------------------------------------------------------------------------
// Corpus Types
// -----------------------------------------------------------------------------

/// The verdict the leaf validator must return.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Expect {
    /// A valid X.509-SVID leaf.
    Accept,

    /// Not a valid X.509-SVID leaf.
    Reject,
}

/// Whether the standard settles the verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Status {
    /// A normative statement decides the verdict.
    Must,

    /// The standard leaves room. The verdict records today's behavior.
    Open,
}

/// The basicConstraints extension of a fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Basic {
    /// No extension.
    Absent,

    /// Present with cA false.
    CaFalse,

    /// Present with cA true.
    CaTrue,

    /// Present and unparseable, with the given criticality.
    Malformed(bool),
}

/// The keyUsage extension of a fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyUsage {
    /// No extension.
    Absent,

    /// Critical, with these bits.
    Bits(&'static [KeyUsagePurpose]),

    /// digitalSignature, not marked critical.
    NonCritical,
}

/// The extendedKeyUsage extension of a fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Eku {
    /// No extension.
    Absent,

    /// serverAuth and clientAuth, marked critical.
    CriticalBoth,

    /// Non-critical, with these purposes.
    Purposes(&'static [ExtendedKeyUsagePurpose]),
}

/// The URI names of a fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Uris {
    /// These names, in a SAN whose criticality follows RFC 5280.
    List(&'static [&'static str]),

    /// One SPIFFE ID of this total length.
    Long(usize),

    /// One SPIFFE ID whose trust domain has this length.
    LongTrustDomain(usize),

    /// One name in a SAN that is not critical though the subject is empty.
    NonCriticalSan(&'static str),

    /// This name, then a second URI name whose bytes are not UTF-8.
    SecondNotUtf8(&'static str),
}

/// An extension outside the X.509-SVID profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Extra {
    /// None.
    None,

    /// An unrecognized extension with the given criticality.
    Unknown(bool),
}

/// The fields of one fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Spec {
    /// basicConstraints.
    basic: Basic,

    /// DNS names.
    dns: &'static [&'static str],

    /// extendedKeyUsage.
    eku: Eku,

    /// An extension outside the profile.
    extra: Extra,

    /// keyUsage.
    key_usage: KeyUsage,

    /// Whether the subject carries a common name.
    subject: bool,

    /// URI names.
    uris: Uris,
}

/// One corpus entry.
#[derive(Clone, Copy, Debug)]
struct Case {
    /// File stem under the fixture directory.
    name: &'static str,

    /// The verdict.
    expect: Expect,

    /// Section of the standard the case exercises.
    section: &'static str,

    /// The certificate.
    spec: Spec,

    /// Whether the standard settles the verdict.
    status: Status,
}

impl Expect {
    /// The manifest word for the verdict.
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Reject => "reject",
        }
    }
}

impl Status {
    /// The manifest word for the status.
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Must => "must",
            Self::Open => "open",
        }
    }
}

impl Uris {
    /// The URI names as owned strings.
    fn names(self) -> Vec<String> {
        match self {
            Self::List(names) => names.iter().map(|name| (*name).to_owned()).collect(),
            Self::NonCriticalSan(name) | Self::SecondNotUtf8(name) => vec![name.to_owned()],
            Self::LongTrustDomain(len) => vec![format!("spiffe://{}/workload", "a".repeat(len))],
            Self::Long(len) => {
                let prefix = format!("{TRUST_DOMAIN}/");
                let pad = len.saturating_sub(prefix.len());
                vec![format!("{prefix}{}", "a".repeat(pad))]
            },
        }
    }
}

impl Case {
    /// The SPIFFE ID an accepted case carries.
    fn id(&self) -> Option<String> {
        (self.expect == Accept)
            .then(|| self.spec.uris.names().into_iter().next())
            .flatten()
    }

    /// The manifest row: file, section, status, verdict, SPIFFE ID.
    fn row(&self) -> String {
        let (status, expect) = (self.status.label(), self.expect.label());
        let id = self.id().unwrap_or_else(|| "-".to_owned());
        format!("{}.der\t{}\t{status}\t{expect}\t{id}\n", self.name, self.section)
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn every_fixture_gets_its_verdict() {
    let wrong: Vec<_> = CASES.iter().filter_map(mismatch).collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn the_conforming_case_is_the_base() {
    let conforming: Vec<_> = CASES.iter().filter(|case| case.spec == BASE).collect();
    assert_eq!(conforming.len(), 1, "one baseline every other case departs from");
    assert!(conforming.iter().all(|case| case.expect == Accept));
}

#[test]
fn case_names_are_unique() {
    let mut names: Vec<_> = CASES.iter().map(|case| case.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), CASES.len());
}

#[test]
fn the_manifest_matches_the_corpus() {
    let on_disk = std::fs::read_to_string(fixture_dir().join("manifest.tsv")).expect("manifest.tsv");
    assert_eq!(on_disk, manifest(), "regenerate the fixtures after changing CASES");
}

#[test]
fn the_fixture_directory_holds_only_the_corpus() {
    let mut on_disk: Vec<_> = std::fs::read_dir(fixture_dir())
        .expect("fixture directory")
        .map(|entry| entry.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".der") && name != "root.der")
        .collect();
    on_disk.sort_unstable();
    let mut expected: Vec<_> = CASES.iter().map(|case| format!("{}.der", case.name)).collect();
    expected.sort_unstable();
    assert_eq!(on_disk, expected);
}

#[test]
#[ignore = "rewrites tests/fixtures/svid with new signatures; run by hand after changing CASES"]
fn regenerate_svid_fixtures() {
    let dir = fixture_dir();
    std::fs::create_dir_all(&dir).expect("fixture directory");
    let (root_der, issuer) = root();
    std::fs::write(dir.join("root.der"), root_der).expect("root.der");
    for (index, case) in CASES.iter().enumerate() {
        let der = leaf(&case.spec, index, &issuer);
        std::fs::write(dir.join(format!("{}.der", case.name)), der).expect("fixture");
    }
    std::fs::write(dir.join("manifest.tsv"), manifest()).expect("manifest.tsv");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A case with one URI name.
const fn id_case(name: &'static str, section: &'static str, expect: Expect, id: &'static [&'static str]) -> Case {
    Case {
        name,
        section,
        status: Status::Must,
        expect,
        spec: Spec {
            uris: Uris::List(id),
            ..BASE
        },
    }
}

/// A case that changes one field of [`BASE`].
const fn case(name: &'static str, section: &'static str, expect: Expect, spec: Spec) -> Case {
    Case {
        name,
        section,
        status: Status::Must,
        expect,
        spec,
    }
}

/// A case the standard does not settle.
const fn open(name: &'static str, section: &'static str, expect: Expect, spec: Spec) -> Case {
    Case {
        name,
        section,
        status: Status::Open,
        expect,
        spec,
    }
}

/// What the validator got wrong for `case`, if anything. A rejected fixture
/// must still parse, so the verdict comes from the validator and not the parser.
fn mismatch(case: &Case) -> Option<String> {
    let der = match std::fs::read(fixture_dir().join(format!("{}.der", case.name))) {
        Ok(der) => der,
        Err(err) => return Some(format!("{}: {err}", case.name)),
    };
    if X509Certificate::from_der(&der).is_err() {
        return Some(format!("{}: the fixture does not parse", case.name));
    }
    let got = validated_svid_id_from_der(&der);
    let want = case.id();
    let pinned = want.as_deref().is_none_or(|id| svid_id_matches(&der, id));
    (got != want || !pinned).then(|| format!("{} ({}): want {want:?}, got {got:?}", case.name, case.section))
}

/// The manifest for [`CASES`].
fn manifest() -> String {
    std::iter::once(HEADER.to_owned())
        .chain(CASES.iter().map(Case::row))
        .collect()
}

/// Every case as `leaf/<name>` with its section.
pub(super) fn index() -> impl Iterator<Item = (String, &'static str)> {
    CASES.iter().map(|case| (format!("leaf/{}", case.name), case.section))
}

/// The fixture directory.
pub(super) fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/svid")
}

/// Parameters shared by the root and every leaf: a fixed validity window.
fn params() -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.distinguished_name = DistinguishedName::new();
    params.not_before = date_time_ymd(2025, 1, 1);
    params.not_after = date_time_ymd(2035, 1, 1);
    params
}

/// The signing certificate of the corpus, and its issuer handle.
fn root() -> (Vec<u8>, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().expect("key");
    let mut params = params();
    params
        .distinguished_name
        .push(DnType::CommonName, "svid conformance root");
    params
        .subject_alt_names
        .push(SanType::URI(TRUST_DOMAIN.try_into().expect("uri")));
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.serial_number = Some(SerialNumber::from(1_u64));
    let der = params.self_signed(&key).expect("root").der().to_vec();
    (der, Issuer::new(params, key))
}

/// The certificate for `spec`, signed by `issuer`.
fn leaf(spec: &Spec, index: usize, issuer: &Issuer<'static, KeyPair>) -> Vec<u8> {
    let key = KeyPair::generate().expect("key");
    let mut params = params();
    let serial = u64::try_from(index).expect("index").saturating_add(2);
    params.serial_number = Some(SerialNumber::from(serial));
    if spec.subject {
        params.distinguished_name.push(DnType::CommonName, "workload");
    }
    names(spec, &mut params);
    constraints(spec, &mut params);
    usages(spec, &mut params);
    if let Extra::Unknown(critical) = spec.extra {
        let mut ext = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 55_555, 1], vec![0x05, 0x00]);
        ext.set_criticality(critical);
        params.custom_extensions.push(ext);
    }
    params.signed_by(&key, issuer).expect("leaf").der().to_vec()
}

/// Sets the subject alternative names.
fn names(spec: &Spec, params: &mut CertificateParams) {
    match spec.uris {
        Uris::NonCriticalSan(uri) => return params.custom_extensions.push(raw_san(&[uri.as_bytes()])),
        Uris::SecondNotUtf8(uri) => {
            return params
                .custom_extensions
                .push(raw_san(&[uri.as_bytes(), b"spiffe://example.org/\xff"]));
        },
        Uris::List(_) | Uris::Long(_) | Uris::LongTrustDomain(_) => {},
    }
    for uri in spec.uris.names() {
        params
            .subject_alt_names
            .push(SanType::URI(uri.try_into().expect("uri")));
    }
    for dns in spec.dns {
        params
            .subject_alt_names
            .push(SanType::DnsName((*dns).try_into().expect("dns")));
    }
}

/// A SAN holding these URI names as raw bytes, not marked critical. rcgen
/// marks the SAN critical whenever the subject is empty and refuses bytes that
/// are not IA5, so this one is built by hand.
fn raw_san(uris: &[&[u8]]) -> CustomExtension {
    let names: Vec<u8> = uris.iter().flat_map(|uri| tlv(0x86, uri)).collect();
    let mut san = CustomExtension::from_oid_content(&[2, 5, 29, 17], tlv(0x30, &names));
    san.set_criticality(false);
    san
}

/// A DER element with a short-form length, which ends at 127 bytes.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = u8::try_from(content.len())
        .ok()
        .filter(|len| *len < 128)
        .expect("content under 128 bytes");
    [&[tag, len], content].concat()
}

/// Sets basicConstraints.
fn constraints(spec: &Spec, params: &mut CertificateParams) {
    match spec.basic {
        Basic::Absent => params.is_ca = IsCa::NoCa,
        Basic::CaFalse => params.is_ca = IsCa::ExplicitNoCa,
        Basic::CaTrue => params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained),
        Basic::Malformed(critical) => {
            // A NULL where a SEQUENCE belongs.
            let mut ext = CustomExtension::from_oid_content(&[2, 5, 29, 19], vec![0x05, 0x00]);
            ext.set_criticality(critical);
            params.custom_extensions.push(ext);
        },
    }
}

/// Sets keyUsage and extendedKeyUsage.
fn usages(spec: &Spec, params: &mut CertificateParams) {
    match spec.key_usage {
        KeyUsage::Absent => {},
        KeyUsage::Bits(bits) => params.key_usages = bits.to_vec(),
        KeyUsage::NonCritical => {
            // BIT STRING with digitalSignature only.
            let mut ext = CustomExtension::from_oid_content(&[2, 5, 29, 15], vec![0x03, 0x02, 0x07, 0x80]);
            ext.set_criticality(false);
            params.custom_extensions.push(ext);
        },
    }
    match spec.eku {
        Eku::Absent => {},
        Eku::Purposes(purposes) => params.extended_key_usages = purposes.to_vec(),
        Eku::CriticalBoth => {
            // SEQUENCE of the serverAuth and clientAuth OIDs.
            let content = vec![
                0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x06, 0x08, 0x2B, 0x06, 0x01,
                0x05, 0x05, 0x07, 0x03, 0x02,
            ];
            let mut ext = CustomExtension::from_oid_content(&[2, 5, 29, 37], content);
            ext.set_criticality(true);
            params.custom_extensions.push(ext);
        },
    }
}
