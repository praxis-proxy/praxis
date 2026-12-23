// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Leaf certificates for intercepted tunnels, signed by the interception CA.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::{BigNum, MsbOption},
    error::ErrorStack,
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey, Private, Public},
    pkey_ctx::PkeyCtx,
    x509::{
        X509, X509Builder, X509Name, X509NameBuilder, X509Ref,
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
            SubjectKeyIdentifier,
        },
    },
};
use rustls::{
    SignatureAlgorithm, SignatureScheme,
    pki_types::{CertificateDer, SubjectPublicKeyInfoDer},
    sign::{CertifiedKey, Signer, SigningKey},
};

use super::{InterceptCa, InterceptError, TunnelHost, from_unix_secs, unix_secs};

/// How far a leaf's `notBefore` is backdated, and its `notAfter` set past
/// its refresh time, to absorb clock skew.
const VALIDITY_MARGIN_SECS: i64 = 3_600; // 1 hour

/// Random bits in a leaf's serial number.
const SERIAL_BITS: i32 = 128;

/// Longest subject common name X.509 allows (RFC 5280 `ub-common-name`).
const MAX_COMMON_NAME_LEN: usize = 64;

/// Shortest leaf validity: shorter would re-mint on nearly every tunnel.
pub const MIN_LEAF_VALIDITY: Duration = Duration::from_secs(3_600); // 1 hour

/// Longest leaf validity, far inside the 825 days Apple clients accept.
pub const MAX_LEAF_VALIDITY: Duration = Duration::from_secs(604_800); // 7 days

/// Signs leaf certificates for tunnel hosts with the interception CA.
///
/// Every leaf carries one P-256 key, generated when the minter is built and
/// never exported from OpenSSL; a restart gets a new one. A key
/// per leaf would protect nothing more, since the CA key lives in the same
/// process, and generating a key costs more than signing a certificate.
///
/// [`mint`](Self::mint) signs on the calling thread. Async callers go
/// through [`LeafCache`](super::LeafCache), which signs on the blocking pool.
pub struct LeafMinter {
    /// The signing CA.
    ca: InterceptCa,

    /// The shared leaf key, as rustls signs with it.
    leaf_key: Arc<dyn SigningKey>,

    /// The shared leaf key's public half, written into each leaf.
    leaf_public: PKey<Public>,

    /// How long a leaf is served before it is minted again.
    validity: Duration,
}

/// A minted leaf and when to replace it.
#[derive(Debug, Clone)]
pub struct MintedLeaf {
    /// The leaf, followed by the CA's chain, with the shared leaf key.
    pub certified: Arc<CertifiedKey>,

    /// The leaf's `notBefore`: if the clock goes back past it, the leaf is
    /// minted again.
    pub not_before: SystemTime,

    /// When the leaf is due to be minted again: its validity after minting,
    /// or the first `notAfter` in the CA's chain if that comes first.
    pub refresh_at: SystemTime,

    /// The leaf's `notAfter`: until then it can be served while its
    /// replacement mints.
    pub not_after: SystemTime,
}

impl MintedLeaf {
    /// Whether the leaf is valid at `now` and not yet due for refresh.
    #[must_use]
    pub fn fresh_at(&self, now: SystemTime) -> bool {
        self.not_before <= now && now < self.refresh_at
    }

    /// Whether the leaf is valid at `now`.
    #[must_use]
    pub fn valid_at(&self, now: SystemTime) -> bool {
        self.not_before <= now && now < self.not_after
    }
}

/// A leaf's validity window and refresh time, in Unix seconds.
struct LeafWindow {
    /// The leaf's `notBefore`.
    not_before: i64,

    /// The leaf's `notAfter`.
    not_after: i64,

    /// When the leaf is due to be minted again.
    refresh_at: i64,
}

impl LeafMinter {
    /// Build a minter that signs with `ca` and serves each leaf for
    /// `validity`, from [`MIN_LEAF_VALIDITY`] to [`MAX_LEAF_VALIDITY`]. A
    /// leaf's `notAfter` is an hour past that, and never past the first
    /// `notAfter` in the CA's chain.
    ///
    /// # Errors
    ///
    /// Returns [`InterceptError::LeafValidity`] when `validity` is out of
    /// range, or [`InterceptError::LeafKey`] when the leaf key can't be
    /// generated.
    pub fn new(ca: InterceptCa, validity: Duration) -> Result<Self, InterceptError> {
        if !(MIN_LEAF_VALIDITY..=MAX_LEAF_VALIDITY).contains(&validity) {
            return Err(InterceptError::LeafValidity {
                secs: validity.as_secs(),
            });
        }
        let (leaf_key, leaf_public) = leaf_key()?;
        Ok(Self {
            ca,
            leaf_key,
            leaf_public,
            validity,
        })
    }

    /// The signing CA.
    #[must_use]
    pub const fn ca(&self) -> &InterceptCa {
        &self.ca
    }

    /// Mint a leaf for `host`, valid at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`InterceptError::MintFailed`] when the CA chain's name constraints
    /// don't allow `host`, a certificate in the chain isn't valid at `now`, or
    /// OpenSSL fails to build or sign the certificate.
    pub fn mint(&self, host: &TunnelHost, now: SystemTime) -> Result<MintedLeaf, InterceptError> {
        self.check_host(host)?;
        let failed = |detail: String| InterceptError::MintFailed {
            host: host.as_str().to_owned(),
            detail,
        };
        let window = self
            .window(now)
            .ok_or_else(|| failed("the interception CA chain is not valid at this time".to_owned()))?;
        let leaf = self
            .build(host, &window)
            .and_then(|leaf| leaf.to_der())
            .map_err(|err| failed(err.to_string()))?;
        let chain = std::iter::once(CertificateDer::from(leaf))
            .chain(self.ca.chain.iter().cloned())
            .collect();
        Ok(MintedLeaf {
            certified: Arc::new(CertifiedKey::new(chain, Arc::clone(&self.leaf_key))),
            not_before: from_unix_secs(window.not_before),
            refresh_at: from_unix_secs(window.refresh_at),
            not_after: from_unix_secs(window.not_after),
        })
    }

    /// Refuse a host outside the CA chain's name constraints: clients would
    /// reject its leaf.
    ///
    /// # Errors
    ///
    /// Returns [`InterceptError::MintFailed`] for such a host.
    pub fn check_host(&self, host: &TunnelHost) -> Result<(), InterceptError> {
        self.ca
            .permits(host)
            .then_some(())
            .ok_or_else(|| InterceptError::MintFailed {
                host: host.as_str().to_owned(),
                detail: "outside the interception CA's nameConstraints".to_owned(),
            })
    }

    /// The validity window of a leaf minted at `now`, clamped to the span
    /// the whole CA chain is valid for; `None` unless that window contains
    /// `now`, which it does only while every certificate in the chain is
    /// valid.
    fn window(&self, now: SystemTime) -> Option<LeafWindow> {
        let now_secs = unix_secs(now);
        let refresh_at = now_secs.saturating_add(i64::try_from(self.validity.as_secs()).unwrap_or(i64::MAX));
        let not_before = now_secs.saturating_sub(VALIDITY_MARGIN_SECS).max(self.ca.not_before);
        let not_after = refresh_at.saturating_add(VALIDITY_MARGIN_SECS).min(self.ca.not_after);
        (not_before <= now_secs && now_secs < not_after).then(|| LeafWindow {
            not_before,
            not_after,
            refresh_at: refresh_at.min(not_after),
        })
    }

    /// Build and sign the leaf certificate.
    fn build(&self, host: &TunnelHost, window: &LeafWindow) -> Result<X509, ErrorStack> {
        let mut builder = X509Builder::new()?;
        builder.set_version(2)?; // X.509 v3
        let serial = serial()?;
        builder.set_serial_number(&serial)?;
        let subject = subject_name(host, self.ca.constrains_subjects())?;
        builder.set_subject_name(&subject)?;
        builder.set_issuer_name(self.ca.signer.subject_name())?;
        builder.set_pubkey(&self.leaf_public)?;
        let not_before = Asn1Time::from_unix(window.not_before)?;
        builder.set_not_before(&not_before)?;
        let not_after = Asn1Time::from_unix(window.not_after)?;
        builder.set_not_after(&not_after)?;
        self.add_extensions(&mut builder, host, subject.entries().next().is_none())?;
        builder.sign(&self.ca.key, self.ca.digest)?;
        Ok(builder.build())
    }

    /// A server leaf's extensions. The SAN is critical when the subject is
    /// empty, as RFC 5280 requires. The authority key identifier is left out
    /// when the CA has no subject key identifier to copy, rather than written
    /// empty.
    fn add_extensions(
        &self,
        builder: &mut X509Builder,
        host: &TunnelHost,
        empty_subject: bool,
    ) -> Result<(), ErrorStack> {
        builder.append_extension(BasicConstraints::new().critical().build()?)?;
        builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
        let issuer: &X509Ref = &self.ca.signer;
        let context = builder.x509v3_context(Some(issuer), None);
        let key_id = SubjectKeyIdentifier::new().build(&context)?;
        let authority_key_id = issuer
            .subject_key_id()
            .map(|_| AuthorityKeyIdentifier::new().keyid(true).build(&context))
            .transpose()?;
        let mut san = SubjectAlternativeName::new();
        if empty_subject {
            san.critical();
        }
        match host.ip() {
            Some(ip) => san.ip(&ip.to_string()),
            None => san.dns(host.as_str()),
        };
        let san = san.build(&context)?;
        builder.append_extension(key_id)?;
        if let Some(authority_key_id) = authority_key_id {
            builder.append_extension(authority_key_id)?;
        }
        builder.append_extension(san)
    }
}

/// A positive serial of [`SERIAL_BITS`] random bits, so no two leaves share
/// one with each other or with the CA.
pub(super) fn serial() -> Result<Asn1Integer, ErrorStack> {
    let mut serial = BigNum::new()?;
    serial.rand(SERIAL_BITS, MsbOption::MAYBE_ZERO, false)?;
    serial.to_asn1_integer()
}

/// The host as the subject's common name, or an empty subject when the host
/// is too long to be one, is an IP address, or the CA chain `constrains
/// subjects`. OpenSSL 3.0 tests the common name of a leaf with no DNS SAN
/// against the CA's DNS name constraints, so `CN=10.1.2.3` from a CA that
/// permits only `example.com` is refused. A `directoryName` constraint
/// applies to any subject that isn't empty, and `CN=<host>` is outside a
/// permitted one.
fn subject_name(host: &TunnelHost, constrains_subjects: bool) -> Result<X509Name, ErrorStack> {
    let mut name = X509NameBuilder::new()?;
    if !constrains_subjects && host.ip().is_none() && host.as_str().len() <= MAX_COMMON_NAME_LEN {
        name.append_entry_by_nid(Nid::COMMONNAME, host.as_str())?;
    }
    Ok(name.build())
}

/// The shared leaf key as rustls signs with it, and its public half.
type LeafKeyPair = (Arc<dyn SigningKey>, PKey<Public>);

/// Generate the shared leaf key.
fn leaf_key() -> Result<LeafKeyPair, InterceptError> {
    let failed = |err: ErrorStack| InterceptError::LeafKey {
        detail: err.to_string(),
    };
    let private = generate_p256().map_err(failed)?;
    let public = private
        .public_key_to_der()
        .and_then(|der| PKey::public_key_from_der(&der))
        .map_err(failed)?;
    Ok((Arc::new(LeafKey(Arc::new(private))), public))
}

/// A P-256 key from `EVP_PKEY_keygen`. `EC_KEY_generate_key` would bypass
/// OpenSSL's provider layer, so a FIPS build would generate the key outside
/// the validated module, and skip its pairwise consistency test, without
/// any error.
fn generate_p256() -> Result<PKey<Private>, ErrorStack> {
    let mut context = PkeyCtx::new_id(Id::EC)?;
    context.keygen_init()?;
    context.set_ec_paramgen_curve_nid(Nid::X9_62_PRIME256V1)?;
    context.keygen()
}

/// The shared P-256 leaf key, signing in OpenSSL. Unlike a key loaded
/// through the rustls provider, which takes it as DER, it is never encoded,
/// so no copy outlives OpenSSL's, which is cleared when freed.
#[derive(Debug)]
struct LeafKey(Arc<PKey<Private>>);

impl SigningKey for LeafKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if !offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            return None;
        }
        let signer: Box<dyn Signer> = Box::new(LeafSigner(Arc::clone(&self.0)));
        Some(signer)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key_to_der().ok().map(Into::into)
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

/// Signs a handshake with the shared leaf key: ECDSA P-256 with SHA-256.
#[derive(Debug)]
struct LeafSigner(Arc<PKey<Private>>);

impl Signer for LeafSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        openssl::sign::Signer::new(MessageDigest::sha256(), &self.0)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(message))
            .map_err(|err| rustls::Error::General(format!("signing with the interception leaf key failed: {err}")))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::wildcard_enum_match_arm,
    reason = "tests"
)]
mod tests {
    use std::net::IpAddr;

    use openssl::{
        stack::Stack,
        x509::{
            X509StoreContext,
            store::X509StoreBuilder,
            verify::{X509VerifyFlags, X509VerifyParam},
        },
    };
    use x509_parser::{
        certificate::X509Certificate,
        extensions::{GeneralName, ParsedExtension},
        prelude::FromDer as _,
    };

    use super::*;
    use crate::test_utils::intercept::{TestCaFlaw, TestCaKey, TestInterceptCa, gen_intercept_ca, gen_intermediate_ca};

    /// A day, the validity the tests mint with.
    const DAY: Duration = Duration::from_secs(86_400);

    /// A generated CA and a minter that signs with it.
    fn minter(key: TestCaKey) -> (TestInterceptCa, LeafMinter) {
        minter_with(key, TestCaFlaw::None)
    }

    /// A generated CA with `flaw` and a minter that signs with it.
    fn minter_with(key: TestCaKey, flaw: TestCaFlaw) -> (TestInterceptCa, LeafMinter) {
        crate::test_utils::ensure_crypto_provider();
        let ca = gen_intercept_ca(key, flaw);
        let loaded = InterceptCa::load(&ca.cert_path, &ca.key_path).expect("valid CA");
        (ca, LeafMinter::new(loaded, DAY).expect("minter"))
    }

    /// Mint for `host` now.
    fn mint(minter: &LeafMinter, host: &str) -> MintedLeaf {
        minter
            .mint(&TunnelHost::parse(host).expect("valid host"), SystemTime::now())
            .expect("mint")
    }

    /// The leaf's DER.
    fn leaf_der(leaf: &MintedLeaf) -> Vec<u8> {
        leaf.certified.end_entity_cert().expect("a leaf").to_vec()
    }

    /// The subject key identifier and authority key identifier of a cert.
    fn key_ids(der: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let (_, cert) = X509Certificate::from_der(der).expect("parse");
        let find = |want_authority: bool| {
            cert.extensions().iter().find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) if !want_authority => Some(id.0.to_vec()),
                ParsedExtension::AuthorityKeyIdentifier(aki) if want_authority => {
                    aki.key_identifier.as_ref().map(|id| id.0.to_vec())
                },
                _ => None,
            })
        };
        (find(false), find(true))
    }

    /// Verify the leaf against the CA with OpenSSL, for the given host.
    fn verifies_with_openssl(ca: &TestInterceptCa, leaf: &MintedLeaf, host: &str) -> bool {
        let mut param = X509VerifyParam::new().unwrap();
        param.set_flags(X509VerifyFlags::X509_STRICT).unwrap();
        match host.parse::<IpAddr>() {
            Ok(ip) => param.set_ip(ip).unwrap(),
            Err(_) => param.set_host(host).unwrap(),
        }
        let mut store = X509StoreBuilder::new().unwrap();
        store.add_cert(ca.cert.clone()).unwrap();
        store.set_param(&param).unwrap();
        let store = store.build();
        let cert = X509::from_der(&leaf_der(leaf)).unwrap();
        let mut context = X509StoreContext::new().unwrap();
        context
            .init(
                &store,
                &cert,
                &Stack::new().unwrap(),
                openssl::x509::X509StoreContextRef::verify_cert,
            )
            .unwrap()
    }

    #[test]
    fn leaf_names_the_host_and_its_issuer() {
        let (ca, minter) = minter(TestCaKey::P256);
        let leaf = mint(&minter, "API.Example.com");
        let der = leaf_der(&leaf);
        let (_, cert) = X509Certificate::from_der(&der).expect("parse");
        assert_eq!(cert.version(), x509_parser::x509::X509Version::V3);
        assert_eq!(cert.subject().to_string(), "CN=api.example.com");
        assert_eq!(cert.issuer().to_string(), "CN=Praxis Test Interception CA");
        let san = cert.subject_alternative_name().unwrap().expect("SAN");
        assert!(!san.critical, "the SAN is not critical when the subject names the host");
        assert_eq!(san.value.general_names, vec![GeneralName::DNSName("api.example.com")]);
        let (ca_key_id, _) = key_ids(&ca.cert.to_der().unwrap());
        let (leaf_key_id, authority_key_id) = key_ids(&der);
        assert!(leaf_key_id.is_some(), "the leaf has a subject key identifier");
        assert_eq!(authority_key_id, ca_key_id, "the authority key identifier names the CA");
        assert!(
            verifies_with_openssl(&ca, &leaf, "api.example.com"),
            "the leaf verifies"
        );
        assert!(
            !verifies_with_openssl(&ca, &leaf, "other.example.com"),
            "only for its host"
        );
    }

    #[test]
    fn a_ca_without_a_key_id_gets_leaves_without_an_authority_key_id() {
        let (_ca, minter) = minter_with(TestCaKey::P256, TestCaFlaw::NoKeyId);
        let der = leaf_der(&mint(&minter, "api.example.com"));
        let (_, cert) = X509Certificate::from_der(&der).expect("parse");
        assert!(
            cert.extensions()
                .iter()
                .all(|ext| ext.oid != x509_parser::oid_registry::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER),
            "no authority key identifier at all, not an empty one"
        );
        assert!(key_ids(&der).0.is_some(), "the leaf still has its own key identifier");
    }

    #[test]
    fn leaf_serves_only_as_a_server() {
        let (_ca, minter) = minter(TestCaKey::P256);
        let der = leaf_der(&mint(&minter, "api.example.com"));
        let (_, cert) = X509Certificate::from_der(&der).expect("parse");
        let constraints = cert.basic_constraints().unwrap().expect("basicConstraints");
        assert!(constraints.critical && !constraints.value.ca, "critical CA:FALSE");
        let usage = cert.key_usage().unwrap().expect("keyUsage");
        assert!(
            usage.critical && usage.value.digital_signature(),
            "critical digitalSignature"
        );
        assert!(!usage.value.key_cert_sign(), "a leaf can't sign certificates");
        let extended = cert.extended_key_usage().unwrap().expect("extendedKeyUsage");
        assert!(
            extended.value.server_auth && !extended.value.client_auth,
            "serverAuth only"
        );
    }

    #[test]
    fn ip_hosts_get_an_ip_san_and_no_common_name() {
        let (ca, minter) = minter(TestCaKey::P256);
        for (host, octets) in [
            ("10.1.2.3", vec![10, 1, 2, 3]),
            ("[::1]", std::net::Ipv6Addr::LOCALHOST.octets().to_vec()),
        ] {
            let leaf = mint(&minter, host);
            let der = leaf_der(&leaf);
            let (_, cert) = X509Certificate::from_der(&der).expect("parse");
            assert_eq!(
                cert.subject().iter().count(),
                0,
                "{host}: empty subject, so OpenSSL 3.0 has no CN to test against DNS name constraints"
            );
            let san = cert.subject_alternative_name().unwrap().expect("SAN");
            assert!(san.critical, "{host}: critical SAN");
            assert_eq!(
                san.value.general_names,
                vec![GeneralName::IPAddress(octets.as_slice())],
                "{host}"
            );
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            assert!(verifies_with_openssl(&ca, &leaf, bare), "{host} verifies by address");
        }
    }

    #[test]
    fn a_host_too_long_for_a_common_name_gets_a_critical_san() {
        let (ca, minter) = minter(TestCaKey::P256);
        let host = format!("{}.example.com", "a".repeat(60));
        let leaf = mint(&minter, &host);
        let der = leaf_der(&leaf);
        let (_, cert) = X509Certificate::from_der(&der).expect("parse");
        assert_eq!(cert.subject().iter().count(), 0, "empty subject");
        assert!(
            cert.subject_alternative_name().unwrap().expect("SAN").critical,
            "critical SAN"
        );
        assert!(verifies_with_openssl(&ca, &leaf, &host), "the leaf verifies");
    }

    #[test]
    fn validity_outside_an_hour_to_a_week_is_refused() {
        crate::test_utils::ensure_crypto_provider();
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let build = |validity| LeafMinter::new(InterceptCa::load(&ca.cert_path, &ca.key_path).expect("CA"), validity);
        let second = Duration::from_secs(1);
        for validity in [Duration::ZERO, MIN_LEAF_VALIDITY - second, MAX_LEAF_VALIDITY + second] {
            let refused = build(validity).err().expect("refused");
            assert!(
                matches!(refused, InterceptError::LeafValidity { .. }),
                "{validity:?}: {refused}"
            );
        }
        for validity in [MIN_LEAF_VALIDITY, MAX_LEAF_VALIDITY] {
            assert!(build(validity).is_ok(), "{validity:?} is in range");
        }
    }

    /// A leaf minted at `now`: its `notBefore`, `notAfter` and refresh time.
    fn leaf_window(minter: &LeafMinter, host: &TunnelHost, now: i64) -> (i64, i64, i64) {
        let leaf = minter.mint(host, from_unix_secs(now)).expect("mint");
        let der = leaf_der(&leaf);
        let (_, cert) = X509Certificate::from_der(&der).expect("parse");
        let validity = cert.validity();
        assert_eq!(
            (unix_secs(leaf.not_before), unix_secs(leaf.not_after)),
            (validity.not_before.timestamp(), validity.not_after.timestamp()),
            "the cache sees the leaf's validity"
        );
        (
            validity.not_before.timestamp(),
            validity.not_after.timestamp(),
            unix_secs(leaf.refresh_at),
        )
    }

    #[test]
    fn validity_is_backdated_and_clamped_to_the_ca() {
        let (_ca, minter) = minter(TestCaKey::P256);
        let host = TunnelHost::parse("api.example.com").expect("valid host");
        let window = |now: i64| leaf_window(&minter, &host, now);
        let day = 86_400;
        let now = unix_secs(SystemTime::now());
        assert_eq!(window(now), (now - 3_600, now + day + 3_600, now + day), "mid-CA");
        let (ca_start, ca_end) = (minter.ca.not_before, minter.ca.not_after);
        assert_eq!(
            window(ca_end - 600),
            (ca_end - 600 - 3_600, ca_end, ca_end),
            "near the CA's end"
        );
        assert_eq!(window(ca_start + 600).0, ca_start, "near the CA's start");
        for outside in [ca_end, ca_start - 1] {
            let refused = minter
                .mint(&host, from_unix_secs(outside))
                .expect_err("outside the CA's validity");
            assert!(
                matches!(refused, InterceptError::MintFailed { .. }),
                "{outside}: {refused}"
            );
        }
    }

    #[test]
    fn leaves_end_when_the_first_certificate_in_the_chain_does() {
        crate::test_utils::ensure_crypto_provider();
        let root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::ExpiresSoon);
        let root_end = InterceptCa::load(&root.cert_path, &root.key_path)
            .expect("valid root")
            .not_after;
        let intermediate = gen_intermediate_ca(TestCaKey::P256, &root);
        let loaded = InterceptCa::load(&intermediate.cert_path, &intermediate.key_path).expect("valid chain");
        let minter = LeafMinter::new(loaded, DAY).expect("minter");
        let host = TunnelHost::parse("api.example.com").expect("valid host");
        let (_, not_after, refresh_at) = leaf_window(&minter, &host, root_end - 600);
        assert_eq!(
            (not_after, refresh_at),
            (root_end, root_end),
            "the root's end, not the intermediate's"
        );
        let refused = minter.mint(&host, from_unix_secs(root_end));
        assert!(
            matches!(refused, Err(InterceptError::MintFailed { .. })),
            "nothing once the root expires"
        );
    }

    #[test]
    fn hosts_outside_the_name_constraints_get_no_leaf() {
        let (ca, minter) = minter_with(TestCaKey::P256, TestCaFlaw::NameConstrained);
        for inside in ["api.example.com", "10.1.2.3"] {
            assert!(
                verifies_with_openssl(&ca, &mint(&minter, inside), inside),
                "{inside} verifies"
            );
        }
        for outside in ["example.org", "blocked.example.com", "192.168.1.1"] {
            let refused = minter
                .mint(&TunnelHost::parse(outside).expect("valid host"), SystemTime::now())
                .expect_err("outside the constraints");
            assert!(refused.to_string().contains("nameConstraints"), "{outside}: {refused}");
        }
    }

    #[test]
    fn a_ca_constraining_subjects_gets_leaves_with_an_empty_subject() {
        let (ca, minter) = minter_with(TestCaKey::P256, TestCaFlaw::DirectoryConstrained);
        let leaf = mint(&minter, "api.example.com");
        let der = leaf_der(&leaf);
        let (_, cert) = X509Certificate::from_der(&der).expect("parse");
        assert_eq!(
            cert.subject().iter().count(),
            0,
            "CN=api.example.com is outside O=Praxis Test, and an empty subject isn't checked"
        );
        assert!(
            cert.subject_alternative_name().unwrap().expect("SAN").critical,
            "critical SAN"
        );
        assert!(
            verifies_with_openssl(&ca, &leaf, "api.example.com"),
            "the leaf verifies"
        );
        let (_, dns_only) = minter_with(TestCaKey::P256, TestCaFlaw::NameConstrained);
        let dns_only_der = leaf_der(&mint(&dns_only, "api.example.com"));
        let (_, dns_only_cert) = X509Certificate::from_der(&dns_only_der).expect("parse");
        assert_eq!(
            dns_only_cert.subject().to_string(),
            "CN=api.example.com",
            "DNS and IP constraints leave the subject alone"
        );
    }

    #[test]
    fn the_leaf_key_signs_only_ecdsa_p256_sha256() {
        let (_ca, minter) = minter(TestCaKey::P256);
        let key = &mint(&minter, "api.example.com").certified.key;
        assert!(key.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256]).is_none());
        let signer = key
            .choose_scheme(&[SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("P-256 with SHA-256 is offered");
        let signature = signer.sign(b"handshake transcript").expect("signs");
        let mut verifier = openssl::sign::Verifier::new(MessageDigest::sha256(), &minter.leaf_public).unwrap();
        assert!(
            verifier.verify_oneshot(&signature, b"handshake transcript").unwrap(),
            "verifies"
        );
    }

    #[test]
    fn signatures_follow_the_ca_key() {
        for (key, algorithm) in [
            (TestCaKey::P256, Nid::ECDSA_WITH_SHA256),
            (TestCaKey::P384, Nid::ECDSA_WITH_SHA384),
            (TestCaKey::Rsa(2048), Nid::SHA256WITHRSAENCRYPTION),
        ] {
            let (ca, minter) = minter(key);
            let leaf = mint(&minter, "api.example.com");
            let cert = X509::from_der(&leaf_der(&leaf)).unwrap();
            assert_eq!(cert.signature_algorithm().object().nid(), algorithm, "{key:?}");
            assert!(verifies_with_openssl(&ca, &leaf, "api.example.com"), "{key:?} verifies");
        }
    }

    #[test]
    fn leaves_share_the_key_and_chain_but_not_the_serial() {
        let (ca, minter) = minter(TestCaKey::P256);
        let first = mint(&minter, "api.example.com");
        let second = mint(&minter, "api.example.com");
        let parse = |leaf: &MintedLeaf| X509::from_der(&leaf_der(leaf)).unwrap();
        let (one, two) = (parse(&first), parse(&second));
        assert_ne!(
            one.serial_number().to_bn().unwrap(),
            two.serial_number().to_bn().unwrap(),
            "serials are random"
        );
        assert!(
            one.public_key().unwrap().public_eq(&two.public_key().unwrap()),
            "one leaf key"
        );
        assert_eq!(
            first.certified.cert.get(1).map(|der| der.to_vec()),
            Some(ca.cert.to_der().unwrap()),
            "the CA follows the leaf"
        );
        assert!(first.certified.keys_match().is_ok(), "the leaf matches the shared key");
    }
}
