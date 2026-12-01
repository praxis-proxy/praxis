// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! X.509-SVID chain conformance corpus.
//!
//! Each case is a leaf, and for some an intermediate, under
//! `tests/fixtures/svid/chain/`. Both verifiers judge it at a fixed time against
//! `roots.pem`: the listener side with an empty allowlist, and the connecting
//! side pinned to the SPIFFE ID of the leaf. Every case departs from [`BASE`],
//! a conforming leaf the root signs, in one respect.

use std::{path::PathBuf, sync::Arc, time::Duration};

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, date_time_ymd,
};
use rustls::{
    client::danger::ServerCertVerifier as _,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

use super::conformance::{
    Expect::{self, Accept, Reject},
    Status, fixture_dir,
};
use crate::{ClientCertMode, client_auth, server_auth::SpiffePinnedPeer, test_utils::ensure_crypto_provider};

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// Header row of the manifest.
const HEADER: &str = "leaf\tintermediates\tsection\tstatus\texpect\tspiffe_id\n";

/// Verification time of every case: 2030-01-01T00:00:00Z.
const NOW: Duration = Duration::from_secs(1_893_456_000);

/// Trust domain of the roots.
const TRUST_DOMAIN: &str = "spiffe://example.org";

/// SPIFFE ID of the conforming leaf.
const ID: &str = "spiffe://example.org/workload";

/// The conforming chain every other case departs from.
const BASE: Chain = Chain {
    corrupt: false,
    id: ID,
    present: true,
    signer: Signer::Root,
    validity: Validity::Current,
};

/// The corpus, ordered by section.
#[rustfmt::skip]
const CASES: &[Case] = &[
    // X509-SVID 5.1: RFC 5280 path validation against the CA bundle.
    case("direct", "X509-SVID 5.1", Accept, BASE),
    case("via-intermediate", "X509-SVID 5.1", Accept, Chain { signer: Signer::Intermediate(Int::Good), ..BASE }),
    case("via-two-intermediates", "X509-SVID 3.2", Accept, Chain { signer: Signer::Intermediate(Int::BelowIntermediate), ..BASE }),
    case("intermediate-not-presented", "X509-SVID 5.1", Reject, Chain { signer: Signer::Intermediate(Int::Good), present: false, ..BASE }),
    case("untrusted-root", "X509-SVID 5.1", Reject, Chain { signer: Signer::Untrusted, ..BASE }),
    case("leaf-expired", "X509-SVID 5.1", Reject, Chain { validity: Validity::Expired, ..BASE }),
    case("leaf-not-yet-valid", "X509-SVID 5.1", Reject, Chain { validity: Validity::NotYetValid, ..BASE }),
    case("leaf-signature-corrupt", "X509-SVID 5.1", Reject, Chain { corrupt: true, ..BASE }),
    case("intermediate-expired", "X509-SVID 5.1", Reject, Chain { signer: Signer::Intermediate(Int::Expired), ..BASE }),
    case("intermediate-unknown-critical-extension", "RFC 5280 4.2", Reject, Chain { signer: Signer::Intermediate(Int::UnknownCritical), ..BASE }),
    // X509-SVID 3.2, 4.1 and 4.3: what a signing certificate is.
    case("root-as-leaf", "X509-SVID 3.2", Reject, Chain { id: TRUST_DOMAIN, signer: Signer::Itself, ..BASE }),
    case("issuer-not-ca", "X509-SVID 4.1", Reject, Chain { signer: Signer::Intermediate(Int::NotCa), ..BASE }),
    case("issuer-path-length-exceeded", "X509-SVID 4.1", Reject, Chain { signer: Signer::Intermediate(Int::BelowPathLenZero), ..BASE }),
    open("issuer-no-key-cert-sign", "X509-SVID 4.3", Accept, Chain { signer: Signer::Intermediate(Int::NoKeyCertSign), ..BASE }),
    open("issuer-key-usage-absent", "X509-SVID 4.3", Accept, Chain { signer: Signer::Intermediate(Int::NoKeyUsage), ..BASE }),
    case("issuer-path-length-zero", "X509-SVID 4.1", Accept, Chain { signer: Signer::Intermediate(Int::PathLenZero), ..BASE }),
    case("issuer-key-cert-sign-only", "X509-SVID 4.3", Accept, Chain { signer: Signer::Intermediate(Int::KeyCertSignOnly), ..BASE }),
    open("issuer-key-usage-non-critical", "X509-SVID 4.3", Accept, Chain { signer: Signer::Intermediate(Int::KeyUsageNonCritical), ..BASE }),
    case("issuer-with-eku", "X509-SVID 4.4", Accept, Chain { signer: Signer::Intermediate(Int::WithEku), ..BASE }),
    open("issuer-not-an-svid", "X509-SVID 3.2", Accept, Chain { signer: Signer::Intermediate(Int::NoSpiffeId), ..BASE }),
    open("issuer-foreign-trust-domain", "X509-SVID 3.2", Accept, Chain { signer: Signer::Intermediate(Int::ForeignTrustDomain), ..BASE }),
    open("issuer-id-with-path", "X509-SVID 3.2", Accept, Chain { signer: Signer::Intermediate(Int::IdWithPath), ..BASE }),
    // X509-SVID 4.2: URI name constraints on a signing certificate. rustls-webpki
    // rejects any chain that carries one, so the last two rows cannot tell a
    // violated constraint from an unsupported one.
    open("name-constraint-uri-permitted-match", "X509-SVID 4.2", Reject, Chain { signer: Signer::Intermediate(Int::PermitsUri("example.org")), ..BASE }),
    case("name-constraint-uri-permitted-mismatch", "X509-SVID 4.2", Reject, Chain { signer: Signer::Intermediate(Int::PermitsUri("other.example")), ..BASE }),
    case("name-constraint-uri-excluded-match", "X509-SVID 4.2", Reject, Chain { signer: Signer::Intermediate(Int::ExcludesUri("example.org")), ..BASE }),
    // SPIFFE Trust Domain and Bundle: a bundle belongs to one trust domain.
    open("leaf-foreign-trust-domain", "Trust Domain and Bundle 3", Accept, Chain { id: "spiffe://other.example/workload", ..BASE }),
];

// -----------------------------------------------------------------------------
// Corpus Types
// -----------------------------------------------------------------------------

/// Who signs the leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Signer {
    /// An intermediate the trusted root signs.
    Intermediate(Int),

    /// Nobody: the trusted root itself is presented as the leaf.
    Itself,

    /// The trusted root.
    Root,

    /// A root outside the bundle.
    Untrusted,
}

/// The intermediate of a case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Int {
    /// Conforming, below another conforming intermediate.
    BelowIntermediate,

    /// Conforming, below an intermediate whose pathLenConstraint is zero.
    BelowPathLenZero,

    /// URI name constraint excluding this host.
    ExcludesUri(&'static str),

    /// Expired before the verification time.
    Expired,

    /// A SPIFFE ID in another trust domain.
    ForeignTrustDomain,

    /// A conforming signing certificate.
    Good,

    /// A SPIFFE ID with a path component.
    IdWithPath,

    /// keyUsage keyCertSign without cRLSign.
    KeyCertSignOnly,

    /// keyUsage keyCertSign and cRLSign, not marked critical.
    KeyUsageNonCritical,

    /// cA true, with keyUsage digitalSignature only.
    NoKeyCertSign,

    /// cA true, with no keyUsage extension.
    NoKeyUsage,

    /// No URI name.
    NoSpiffeId,

    /// cA false, with keyUsage keyCertSign.
    NotCa,

    /// pathLenConstraint zero.
    PathLenZero,

    /// URI name constraint permitting only this host.
    PermitsUri(&'static str),

    /// An unrecognized critical extension.
    UnknownCritical,

    /// extendedKeyUsage with serverAuth and clientAuth.
    WithEku,
}

/// The validity window of a leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Validity {
    /// Valid at the verification time.
    Current,

    /// Expired before it.
    Expired,

    /// Not valid until after it.
    NotYetValid,
}

/// The fields of one chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Chain {
    /// Whether the leaf signature is damaged.
    corrupt: bool,

    /// SPIFFE ID of the leaf.
    id: &'static str,

    /// Whether the peer presents its intermediate.
    present: bool,

    /// Who signs the leaf.
    signer: Signer,

    /// Validity window of the leaf.
    validity: Validity,
}

/// One corpus entry.
#[derive(Clone, Copy, Debug)]
struct Case {
    /// File stem under the fixture directory.
    name: &'static str,

    /// The verdict the standard gives.
    expect: Expect,

    /// The chain.
    chain: Chain,

    /// Section of the standard the case exercises.
    section: &'static str,

    /// Whether the standard settles the verdict.
    status: Status,
}

impl Case {
    /// File names of the intermediates the peer presents, nearest the leaf first.
    fn intermediate_files(&self) -> Vec<String> {
        let count = match self.chain.signer {
            Signer::Intermediate(Int::BelowIntermediate | Int::BelowPathLenZero) => 2,
            Signer::Intermediate(_) => 1,
            Signer::Itself | Signer::Root | Signer::Untrusted => 0,
        };
        (1..=count)
            .filter(|_| self.chain.present)
            .map(|index| format!("{}.intermediate-{index}.der", self.name))
            .collect()
    }

    /// The manifest row.
    fn row(&self) -> String {
        let files = self.intermediate_files();
        let intermediate = if files.is_empty() {
            "-".to_owned()
        } else {
            files.join(",")
        };
        format!(
            "{}.leaf.der\t{intermediate}\t{}\t{}\t{}\t{}\n",
            self.name,
            self.section,
            self.status.label(),
            self.expect.label(),
            self.chain.id
        )
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[test]
fn every_chain_gets_its_verdict() {
    ensure_crypto_provider();
    let wrong: Vec<_> = CASES.iter().flat_map(mismatches).collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn the_direct_case_is_the_base() {
    let base: Vec<_> = CASES.iter().filter(|case| case.chain == BASE).collect();
    assert_eq!(base.len(), 1, "one baseline every other case departs from");
    assert!(base.iter().all(|case| case.expect == Accept));
}

#[test]
fn chain_case_names_are_unique() {
    let mut names: Vec<_> = CASES.iter().map(|case| case.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), CASES.len());
}

#[test]
fn the_chain_manifest_matches_the_corpus() {
    let on_disk = std::fs::read_to_string(chain_dir().join("manifest.tsv")).expect("manifest.tsv");
    assert_eq!(on_disk, manifest(), "regenerate the fixtures after changing CASES");
}

#[test]
#[ignore = "rewrites tests/fixtures/svid/chain with new keys; run by hand after changing CASES"]
fn regenerate_svid_chain_fixtures() {
    let dir = chain_dir();
    std::fs::create_dir_all(&dir).expect("fixture directory");
    let pki = Pki::new();
    std::fs::write(dir.join("roots.pem"), &pki.root.pem).expect("roots.pem");
    for case in CASES {
        let (leaf, intermediates) = pki.mint(&case.chain);
        std::fs::write(dir.join(format!("{}.leaf.der", case.name)), leaf).expect("leaf");
        for (index, der) in (1..).zip(intermediates) {
            std::fs::write(dir.join(format!("{}.intermediate-{index}.der", case.name)), der).expect("intermediate");
        }
    }
    std::fs::write(dir.join("manifest.tsv"), manifest()).expect("manifest.tsv");
}

// -----------------------------------------------------------------------------
// Test Utilities
// -----------------------------------------------------------------------------

/// A case the standard settles.
const fn case(name: &'static str, section: &'static str, expect: Expect, chain: Chain) -> Case {
    Case {
        name,
        expect,
        chain,
        section,
        status: Status::Must,
    }
}

/// A case the standard does not settle.
const fn open(name: &'static str, section: &'static str, expect: Expect, chain: Chain) -> Case {
    Case {
        name,
        expect,
        chain,
        section,
        status: Status::Open,
    }
}

/// Every case as `chain/<name>` with its section.
pub(super) fn index() -> impl Iterator<Item = (String, &'static str)> {
    CASES.iter().map(|case| (format!("chain/{}", case.name), case.section))
}

/// The chain fixture directory.
fn chain_dir() -> PathBuf {
    fixture_dir().join("chain")
}

/// The manifest for [`CASES`].
fn manifest() -> String {
    std::iter::once(HEADER.to_owned())
        .chain(CASES.iter().map(Case::row))
        .collect()
}

/// What either verifier got wrong for `case`, with the error it returned.
fn mismatches(case: &Case) -> Vec<String> {
    let Ok(leaf) = std::fs::read(chain_dir().join(format!("{}.leaf.der", case.name))) else {
        return vec![format!("{}: no leaf fixture", case.name)];
    };
    let intermediates = intermediates(case);
    let leaf = CertificateDer::from(leaf);
    let verdicts = [
        ("listener", listener(&leaf, &intermediates)),
        ("pin", pin(&leaf, &intermediates, case.chain.id)),
    ];
    let want = case.expect;
    verdicts
        .into_iter()
        .filter(|(_, got)| got.is_ok() != (want == Accept))
        .map(|(side, got)| format!("{} ({}), {side}: want {want:?}, got {got:?}", case.name, case.section))
        .collect()
}

/// The intermediates the peer presents for `case`.
fn intermediates(case: &Case) -> Vec<CertificateDer<'static>> {
    case.intermediate_files()
        .iter()
        .map(|file| std::fs::read(chain_dir().join(file)).expect("intermediate"))
        .map(CertificateDer::from)
        .collect()
}

/// The listener verdict under `require_named` with an empty allowlist.
fn listener(leaf: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>]) -> Result<(), rustls::Error> {
    let roots = chain_dir().join("roots.pem");
    let verifier = client_auth::build_client_verifier(
        roots.to_str().expect("utf-8 path"),
        ClientCertMode::RequireNamed,
        &[],
        &[],
    )
    .expect("verifier");
    verifier
        .verify_client_cert(leaf, intermediates, UnixTime::since_unix_epoch(NOW))
        .map(|_verified| ())
}

/// The connecting-side verdict with the peer pinned to `id`.
fn pin(leaf: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], id: &str) -> Result<(), rustls::Error> {
    let pem = std::fs::read(chain_dir().join("roots.pem")).expect("roots.pem");
    let roots = client_auth::roots_from_pem(&pem).expect("roots");
    let provider = crate::provider::installed_provider().expect("provider");
    let verifier = SpiffePinnedPeer::new(&provider, Arc::new(roots), Arc::from(id));
    let name = ServerName::try_from("workload.example.org").expect("name");
    verifier
        .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::since_unix_epoch(NOW))
        .map(|_verified| ())
}

/// A signing certificate with its PEM form and issuer handle.
struct Authority {
    /// DER certificate.
    der: Vec<u8>,

    /// Issuer handle for signing.
    issuer: Issuer<'static, KeyPair>,

    /// PEM certificate.
    pem: String,
}

/// The roots every chain hangs from.
struct Pki {
    /// The trusted root.
    root: Authority,

    /// A root outside the bundle.
    untrusted: Authority,
}

impl Pki {
    /// Fresh roots.
    fn new() -> Self {
        Self {
            root: root("svid chain root"),
            untrusted: root("svid chain untrusted root"),
        }
    }

    /// The leaf for `chain` and its intermediates, nearest the leaf first.
    fn mint(&self, chain: &Chain) -> (Vec<u8>, Vec<Vec<u8>>) {
        let (mut der, intermediates) = match chain.signer {
            Signer::Itself => (self.root.der.clone(), Vec::new()),
            Signer::Root => (leaf(chain, &self.root.issuer), Vec::new()),
            Signer::Untrusted => (leaf(chain, &self.untrusted.issuer), Vec::new()),
            Signer::Intermediate(int) => {
                let authorities = self.intermediates(int);
                let issuer = &authorities.first().expect("an intermediate").issuer;
                (
                    leaf(chain, issuer),
                    authorities.iter().map(|authority| authority.der.clone()).collect(),
                )
            },
        };
        if chain.corrupt
            && let Some(last) = der.last_mut()
        {
            *last ^= 0x01;
        }
        (der, intermediates)
    }

    /// The intermediates of kind `int`, nearest the leaf first.
    fn intermediates(&self, int: Int) -> Vec<Authority> {
        if matches!(int, Int::BelowIntermediate | Int::BelowPathLenZero) {
            let mut upper_params = signing_params("svid chain upper intermediate", TRUST_DOMAIN);
            if int == Int::BelowPathLenZero {
                upper_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            }
            let upper = authority(upper_params, &self.root.issuer);
            let lower = authority(intermediate_params(int), &upper.issuer);
            return vec![lower, upper];
        }
        vec![authority(intermediate_params(int), &self.root.issuer)]
    }
}

/// A signing certificate from `params`, signed by `parent`.
fn authority(params: CertificateParams, parent: &Issuer<'static, KeyPair>) -> Authority {
    let key = KeyPair::generate().expect("key");
    let cert = params.signed_by(&key, parent).expect("signing certificate");
    Authority {
        der: cert.der().to_vec(),
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

/// Parameters with an empty subject and the window `from..until`, in years.
fn params(from: i32, until: i32) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.distinguished_name = DistinguishedName::new();
    params.not_before = date_time_ymd(from, 1, 1);
    params.not_after = date_time_ymd(until, 1, 1);
    params
}

/// Parameters of a conforming signing certificate named `name`.
fn signing_params(name: &str, id: &str) -> CertificateParams {
    let mut params = params(2025, 2035);
    params.distinguished_name.push(DnType::CommonName, name);
    params.subject_alt_names.push(SanType::URI(id.try_into().expect("uri")));
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

/// A self-signed root.
fn root(name: &str) -> Authority {
    let key = KeyPair::generate().expect("key");
    let params = signing_params(name, TRUST_DOMAIN);
    let cert = params.self_signed(&key).expect("root");
    Authority {
        der: cert.der().to_vec(),
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

/// Parameters of the intermediate of kind `int`.
fn intermediate_params(int: Int) -> CertificateParams {
    let mut params = signing_params("svid chain intermediate", TRUST_DOMAIN);
    match int {
        Int::BelowIntermediate | Int::BelowPathLenZero | Int::Good => {},
        Int::ForeignTrustDomain => {
            params.subject_alt_names = vec![SanType::URI("spiffe://other.example".try_into().expect("uri"))];
        },
        Int::KeyCertSignOnly => params.key_usages = vec![KeyUsagePurpose::KeyCertSign],
        Int::KeyUsageNonCritical => {
            params.key_usages = Vec::new();
            params.custom_extensions.push(non_critical_signing_key_usage());
        },
        Int::NoSpiffeId => params.subject_alt_names = Vec::new(),
        Int::PathLenZero => params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0)),
        Int::WithEku => {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
        },
        Int::Expired => params.not_after = date_time_ymd(2029, 1, 1),
        Int::IdWithPath => {
            params.subject_alt_names = vec![SanType::URI("spiffe://example.org/ca".try_into().expect("uri"))];
        },
        Int::NoKeyCertSign => params.key_usages = vec![KeyUsagePurpose::DigitalSignature],
        Int::NoKeyUsage => params.key_usages = Vec::new(),
        Int::NotCa => params.is_ca = IsCa::ExplicitNoCa,
        Int::ExcludesUri(host) => params.custom_extensions.push(uri_constraint(host, 0xA1)),
        Int::PermitsUri(host) => params.custom_extensions.push(uri_constraint(host, 0xA0)),
        Int::UnknownCritical => params.custom_extensions.push(unknown_critical()),
    }
    params
}

/// A conforming leaf for `chain`, signed by `issuer`.
fn leaf(chain: &Chain, issuer: &Issuer<'static, KeyPair>) -> Vec<u8> {
    let key = KeyPair::generate().expect("key");
    let mut params = match chain.validity {
        Validity::Current => params(2025, 2035),
        Validity::Expired => params(2025, 2029),
        Validity::NotYetValid => params(2031, 2035),
    };
    params.distinguished_name.push(DnType::CommonName, "workload");
    params
        .subject_alt_names
        .push(SanType::URI(chain.id.try_into().expect("uri")));
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    params.signed_by(&key, issuer).expect("leaf").der().to_vec()
}

/// A critical nameConstraints extension with one URI subtree for `host`. `tag`
/// is 0xa0 for permittedSubtrees and 0xa1 for excludedSubtrees.
fn uri_constraint(host: &str, tag: u8) -> CustomExtension {
    // Short-form DER lengths end at 127, and the outer one is six bytes longer.
    let len = u8::try_from(host.len())
        .ok()
        .filter(|len| *len < 120)
        .expect("a short host");
    let mut content = vec![
        0x30,
        len.saturating_add(6),
        tag,
        len.saturating_add(4),
        0x30,
        len.saturating_add(2),
        0x86,
        len,
    ];
    content.extend_from_slice(host.as_bytes());
    let mut ext = CustomExtension::from_oid_content(&[2, 5, 29, 30], content);
    ext.set_criticality(true);
    ext
}

/// A keyUsage with keyCertSign and cRLSign, not marked critical.
fn non_critical_signing_key_usage() -> CustomExtension {
    // BIT STRING with bits 5 and 6 set and one unused bit.
    let mut ext = CustomExtension::from_oid_content(&[2, 5, 29, 15], vec![0x03, 0x02, 0x01, 0x06]);
    ext.set_criticality(false);
    ext
}

/// An unrecognized critical extension.
fn unknown_critical() -> CustomExtension {
    let mut ext = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 55_555, 1], vec![0x05, 0x00]);
    ext.set_criticality(true);
    ext
}
