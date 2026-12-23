// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The interception CA: loaded and checked once, then used to sign leaves.

use std::{cmp::Ordering, fmt, fs::File, io::Read as _, time::SystemTime};

use openssl::{
    asn1::{Asn1Time, Asn1TimeRef},
    error::ErrorStack,
    hash::MessageDigest,
    pkey::{Id, PKey, Private},
    stack::Stack,
    x509::{
        X509, X509Builder, X509NameBuilder, X509StoreContext, X509VerifyResult,
        extension::AuthorityKeyIdentifier,
        store::X509StoreBuilder,
        verify::{X509VerifyFlags, X509VerifyParam},
    },
};
use rustls::pki_types::CertificateDer;
use tracing::{info, warn};
use x509_parser::{
    certificate::X509Certificate,
    error::X509Error,
    extensions::ParsedExtension,
    oid_registry::{OID_EC_P256, OID_NIST_EC_P384, Oid},
    prelude::FromDer as _,
    time::ASN1Time,
};
use zeroize::Zeroizing;

use super::{InterceptError, TunnelHost, constraints::HostConstraints, mint, unix_secs};

/// Smallest accepted RSA CA key, in bits.
const MIN_RSA_BITS: u32 = 2048;

/// A CA closer than this to its `notAfter` gets a warning at load.
const EXPIRY_WARNING_SECS: i64 = 2_592_000; // 30 days

/// OpenSSL's security level for the chain check: 112-bit security, which
/// refuses SHA-1 signatures and RSA keys under 2048 bits, as rustls does.
const CHAIN_AUTH_LEVEL: i32 = 2;

/// The permission bit that lets every user read a file.
#[cfg(unix)]
const WORLD_READABLE: u32 = 0o004;

/// The operator-supplied CA that signs intercepted tunnels' leaves.
///
/// [`load`](Self::load) checks it once. The private key never appears in
/// `Debug` output or logs, and OpenSSL clears it when the CA is dropped.
pub struct InterceptCa {
    /// The signing certificate, first in the PEM file.
    pub(super) signer: X509,

    /// The signing key.
    pub(super) key: PKey<Private>,

    /// The leaf signature digest: SHA-384 for a P-384 key, else SHA-256.
    pub(super) digest: MessageDigest,

    /// Every certificate in the PEM file, signer first, served after the leaf.
    pub(super) chain: Vec<CertificateDer<'static>>,

    /// The latest `notBefore` in the chain, in Unix seconds.
    pub(super) not_before: i64,

    /// The earliest `notAfter` in the chain, in Unix seconds: no leaf is
    /// valid past it, since clients reject a chain with an expired
    /// certificate.
    pub(super) not_after: i64,

    /// The name constraints of every certificate in the chain that has them.
    constraints: Vec<HostConstraints>,

    /// SHA-256 fingerprint of the signer.
    fingerprint: String,

    /// The certificate file.
    cert_path: String,
}

impl InterceptCa {
    /// Load the CA from a PEM certificate file and a PEM private key file.
    ///
    /// The certificate file holds the signing CA, optionally followed by its
    /// issuers in order, each valid now. The key is unencrypted PKCS#8,
    /// PKCS#1 or SEC1: RSA of at least 2048 bits, or EC P-256 or P-384, in a
    /// file other users can't read.
    ///
    /// A CA loads with a warning when a certificate in its chain expires
    /// within 30 days or has no `keyUsage`, which strict OpenSSL clients
    /// reject; when the chain's name constraints leave DNS names or IP
    /// addresses unconstrained; when the signer has no subject key
    /// identifier; or when a certificate has a `directoryName` name
    /// constraint. OpenSSL clients accept leaves under one, which get an
    /// empty subject, but rustls clients reject them.
    ///
    /// # Errors
    ///
    /// - [`InterceptError::FileLoad`] when a file can't be read or parsed, or the key is encrypted.
    /// - [`InterceptError::WorldReadableKey`] when every user can read the key, as they can a Kubernetes Secret
    ///   volume's files at its default mode, 0644.
    /// - [`InterceptError::CaRefused`], naming the certificate file, when the signer isn't a CA, its key usage lacks
    ///   `keyCertSign`, it isn't valid yet or has expired, or an issuer after it didn't issue the one before it, isn't
    ///   valid now, or isn't a CA that may issue server certificates; when a path length is exceeded; when OpenSSL
    ///   rejects the chain, such as for an unrecognized critical extension, a CA certificate outside an issuer's name
    ///   constraints, a SHA-1 signature on any certificate but the last, or an RSA key under 2048 bits; naming the key
    ///   file when the key doesn't match the signer or its type or size isn't accepted.
    pub fn load(cert_path: &str, key_path: &str) -> Result<Self, InterceptError> {
        let now = unix_secs(SystemTime::now());
        let (signer, chain) = read_certs(cert_path)?;
        let key = read_key(key_path)?;
        if !signer.public_key().is_ok_and(|public| public.public_eq(&key)) {
            let reason = format!("the private key does not match the certificate in {cert_path}");
            return Err(refused(key_path, reason));
        }
        let digest = signing_digest(&key, &signer).map_err(|reason| refused(key_path, reason))?;
        let subject = inspect_signer(&signer, cert_path, now).map_err(|reason| refused(cert_path, reason))?;
        check_issuers(&chain, now).map_err(|reason| refused(cert_path, reason))?;
        let limits = chain_limits(&chain, cert_path, now).map_err(|reason| refused(cert_path, reason))?;
        verify_chain(&chain, &key, digest).map_err(|reason| refused(cert_path, reason))?;
        let fingerprint = fingerprint(&signer).map_err(|err| refused(cert_path, err.to_string()))?;
        info!(path = cert_path, %subject, %fingerprint, "loaded TLS interception CA");
        Ok(Self {
            signer,
            key,
            digest,
            chain,
            not_before: limits.not_before,
            not_after: limits.not_after,
            constraints: limits.constraints,
            fingerprint,
            cert_path: cert_path.to_owned(),
        })
    }

    /// SHA-256 fingerprint of the signing certificate, as
    /// `openssl x509 -noout -fingerprint -sha256` prints it.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The certificate file the CA was loaded from.
    #[must_use]
    pub fn cert_path(&self) -> &str {
        &self.cert_path
    }

    /// Whether the name constraints of every certificate in the chain allow
    /// a leaf for `host`. Clients reject a leaf they don't.
    #[must_use]
    pub fn permits(&self, host: &TunnelHost) -> bool {
        self.constraints.iter().all(|constraints| constraints.permit(host))
    }

    /// Whether a certificate in the chain has a `directoryName` name
    /// constraint, which a leaf meets only with an empty subject.
    pub(super) fn constrains_subjects(&self) -> bool {
        self.constraints.iter().any(HostConstraints::constrain_subjects)
    }
}

impl fmt::Debug for InterceptCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InterceptCa")
            .field("cert_path", &self.cert_path)
            .field("fingerprint", &self.fingerprint)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A refusal of the CA, naming the file at fault.
fn refused(path: &str, reason: String) -> InterceptError {
    InterceptError::CaRefused {
        path: path.to_owned(),
        reason,
    }
}

/// Read the signing certificate and the chain served after each leaf,
/// through a buffer zeroed on drop in case the file holds the key too.
fn read_certs(path: &str) -> Result<(X509, Vec<CertificateDer<'static>>), InterceptError> {
    let load_error = |detail: String| InterceptError::FileLoad {
        path: path.to_owned(),
        detail,
    };
    let pem = File::open(path)
        .and_then(|mut file| read_zeroized(&mut file))
        .map_err(|err| load_error(format!("failed to read cert: {err}")))?;
    let certs = X509::stack_from_pem(&pem).map_err(|err| load_error(format!("failed to parse cert PEM: {err}")))?;
    let chain = certs
        .iter()
        .map(|cert| cert.to_der().map(CertificateDer::from))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| load_error(format!("failed to encode cert: {err}")))?;
    let signer = certs
        .into_iter()
        .next()
        .ok_or_else(|| load_error("no certificates found in PEM file".to_owned()))?;
    Ok((signer, chain))
}

/// Read the private key through the handle whose mode was checked, so the
/// file can't be swapped in between. An encrypted key is refused, without
/// prompting for a passphrase, whenever OpenSSL asks for one.
fn read_key(path: &str) -> Result<PKey<Private>, InterceptError> {
    let load_error = |detail: String| InterceptError::FileLoad {
        path: path.to_owned(),
        detail,
    };
    let mut file = File::open(path).map_err(|err| load_error(format!("failed to read key: {err}")))?;
    let metadata = file
        .metadata()
        .map_err(|err| load_error(format!("failed to read key: {err}")))?;
    refuse_world_readable(&metadata, path)?;
    let pem = read_zeroized(&mut file).map_err(|err| load_error(format!("failed to read key: {err}")))?;
    let mut asked = false;
    let key = PKey::private_key_from_pem_callback(&pem, |_| {
        asked = true;
        Ok(0)
    });
    if asked {
        return Err(load_error("encrypted keys are not supported".to_owned()));
    }
    key.map_err(|err| load_error(format!("failed to parse key PEM: {err}")))
}

/// The rest of `file`, in a buffer zeroed on drop and sized from the file's
/// length, so it doesn't grow and leave unzeroed copies behind.
#[expect(
    clippy::verbose_file_reads,
    reason = "reading through an open handle into a zeroed buffer"
)]
fn read_zeroized(file: &mut File) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let len = file.metadata()?.len();
    let mut buffer = Zeroizing::new(Vec::with_capacity(usize::try_from(len).unwrap_or(0).saturating_add(1)));
    file.read_to_end(&mut buffer)?;
    Ok(buffer)
}

/// Refuse a key file that every user can read.
#[cfg(unix)]
fn refuse_world_readable(metadata: &std::fs::Metadata, path: &str) -> Result<(), InterceptError> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = metadata.permissions().mode() & 0o7777;
    if mode & WORLD_READABLE == 0 {
        return Ok(());
    }
    Err(InterceptError::WorldReadableKey {
        path: path.to_owned(),
        mode,
    })
}

/// File modes are a Unix notion; elsewhere there is nothing to check.
#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "matches the Unix signature")]
fn refuse_world_readable(_metadata: &std::fs::Metadata, _path: &str) -> Result<(), InterceptError> {
    Ok(())
}

/// The digest leaf signatures use, refusing key types that aren't accepted.
/// An EC key's curve is read from `signer`, whose key it is, rather than by
/// copying the private key out of OpenSSL's provider into a legacy `EC_KEY`.
fn signing_digest(key: &PKey<Private>, signer: &X509) -> Result<MessageDigest, String> {
    match key.id() {
        Id::RSA if key.bits() >= MIN_RSA_BITS => Ok(MessageDigest::sha256()),
        Id::RSA => Err(format!(
            "RSA key of {} bits; at least {MIN_RSA_BITS} are required",
            key.bits()
        )),
        Id::EC => match named_curve(signer) {
            Some(curve) if curve == OID_EC_P256 => Ok(MessageDigest::sha256()),
            Some(curve) if curve == OID_NIST_EC_P384 => Ok(MessageDigest::sha384()),
            Some(_) | None => Err("EC key on a curve other than P-256 or P-384".to_owned()),
        },
        _ => Err("unsupported key type; use RSA (2048 bits or more) or EC P-256 or P-384".to_owned()),
    }
}

/// The named curve of `cert`'s EC public key.
fn named_curve(cert: &X509) -> Option<Oid<'static>> {
    let der = cert.to_der().ok()?;
    let (_, parsed) = X509Certificate::from_der(&der).ok()?;
    let curve = parsed.public_key().algorithm.parameters.as_ref()?.as_oid().ok()?;
    Some(curve.to_owned())
}

/// Check that the signer can sign certificates now, and return its
/// subject for the load log.
fn inspect_signer(signer: &X509, path: &str, now: i64) -> Result<String, String> {
    let der = signer.to_der().map_err(|err| err.to_string())?;
    let (_, cert) = X509Certificate::from_der(&der).map_err(|err| format!("unparseable certificate: {err}"))?;
    check_usage(&cert)?;
    let validity = cert.validity();
    if validity.not_before.timestamp() > now {
        return Err(format!("not valid until {}", validity.not_before));
    }
    if validity.not_after.timestamp() <= now {
        return Err(format!("expired at {}", validity.not_after));
    }
    warn_weaknesses(&cert, path);
    Ok(cert.subject().to_string())
}

/// Refuse a signer that can't issue server certificates: not a CA, a key
/// usage without `keyCertSign`, or an extended key usage without
/// `serverAuth`, which verifiers apply to every certificate in the chain.
/// `anyExtendedKeyUsage` doesn't stand in for `serverAuth`: rustls's
/// verifier accepts only `serverAuth` itself. An extension that can't be
/// read, such as one that appears twice, is refused rather than taken as
/// absent.
fn check_usage(cert: &X509Certificate<'_>) -> Result<(), String> {
    let unreadable = |name: &str, err: X509Error| format!("unreadable {name}: {err}");
    let constraints = cert
        .basic_constraints()
        .map_err(|err| unreadable("basicConstraints", err))?;
    if !constraints.is_some_and(|ext| ext.value.ca) {
        return Err("not a CA certificate (basicConstraints lacks CA:TRUE)".to_owned());
    }
    let usage = cert.key_usage().map_err(|err| unreadable("keyUsage", err))?;
    if usage.is_none() {
        warn!(
            subject = %cert.subject(),
            "TLS interception CA certificate has no keyUsage; strict verifiers (OpenSSL's X509_STRICT, on by default \
             in Python 3.13+) reject its chain"
        );
    }
    if usage.is_some_and(|ext| !ext.value.key_cert_sign()) {
        return Err("keyUsage lacks keyCertSign".to_owned());
    }
    let extended = cert
        .extended_key_usage()
        .map_err(|err| unreadable("extendedKeyUsage", err))?;
    if extended.is_some_and(|ext| !ext.value.server_auth) {
        return Err("extendedKeyUsage lacks serverAuth".to_owned());
    }
    Ok(())
}

/// Refuse issuers after the signer that clients would reject: each must
/// have issued the certificate before it and be valid at `now`.
fn check_issuers(chain: &[CertificateDer<'_>], now: i64) -> Result<(), String> {
    let certs = parse_chain(chain)?;
    let now = Asn1Time::from_unix(now).map_err(|err| err.to_string())?;
    for (position, (child, issuer)) in certs.iter().zip(certs.iter().skip(1)).enumerate() {
        let (child_number, issuer_number) = (position.saturating_add(1), position.saturating_add(2));
        if !issued(issuer, child) {
            return Err(format!(
                "certificate {issuer_number} in the file did not issue certificate {child_number}; \
                 list the signing CA first, then each issuer in order"
            ));
        }
        if !valid_at(issuer, &now) {
            return Err(format!(
                "certificate {issuer_number} in the file has expired or is not yet valid"
            ));
        }
    }
    Ok(())
}

/// Whether `issuer`'s name, key identifier and key usage fit `child`'s
/// issuer, and its key signed `child`.
fn issued(issuer: &X509, child: &X509) -> bool {
    issuer.issued(child) == X509VerifyResult::OK
        && issuer.public_key().and_then(|key| child.verify(&key)).unwrap_or(false)
}

/// Whether `now` falls within `cert`'s validity.
fn valid_at(cert: &X509, now: &Asn1TimeRef) -> bool {
    cert.not_before().compare(now).is_ok_and(Ordering::is_le)
        && cert.not_after().compare(now).is_ok_and(Ordering::is_gt)
}

/// The chain's certificates, signer first.
fn parse_chain(chain: &[CertificateDer<'_>]) -> Result<Vec<X509>, String> {
    chain
        .iter()
        .map(|der| X509::from_der(der))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| err.to_string())
}

/// Refuse a chain that OpenSSL rejects for what the checks above don't
/// cover, such as an unrecognized critical extension, a CA certificate
/// outside an issuer's name constraints, or, at [`CHAIN_AUTH_LEVEL`], a weak
/// signature or key, as clients would. It verifies a
/// leaf without names that `key` signs, so each CA is checked as an issuer,
/// as clients check it: a self-issued CA, such as a key rollover, is exempt
/// from name constraints only there.
fn verify_chain(chain: &[CertificateDer<'_>], key: &PKey<Private>, digest: MessageDigest) -> Result<(), String> {
    let certs = parse_chain(chain)?;
    let (Some(signer), Some(anchor)) = (certs.first(), certs.last()) else {
        return Ok(());
    };
    let leaf = probe_leaf(signer, key, digest).map_err(|err| err.to_string())?;
    match openssl_verdict(&leaf, anchor, &certs).map_err(|err| err.to_string())? {
        Some((0, error)) => Err(format!("a leaf it signs fails verification: {error}")),
        Some((depth, error)) => Err(format!("certificate {depth} in the file: {error}")),
        None => Ok(()),
    }
}

/// A leaf without names, valid for a day, that `key` signs as `signer`.
/// Like a minted leaf, it has a random serial, which no CA in the chain
/// shares, and names the signer's key identifier when there is one.
fn probe_leaf(signer: &X509, key: &PKey<Private>, digest: MessageDigest) -> Result<X509, ErrorStack> {
    let (serial, not_before, not_after) = (
        mint::serial()?,
        Asn1Time::days_from_now(0)?,
        Asn1Time::days_from_now(1)?,
    );
    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&X509NameBuilder::new()?.build())?;
    builder.set_issuer_name(signer.subject_name())?;
    builder.set_pubkey(key)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    if signer.subject_key_id().is_some() {
        let context = builder.x509v3_context(Some(signer), None);
        let authority_key_id = AuthorityKeyIdentifier::new().keyid(true).build(&context)?;
        builder.append_extension(authority_key_id)?;
    }
    builder.sign(key, digest)?;
    Ok(builder.build())
}

/// OpenSSL's verdict on `leaf`, chained through `certs` to `anchor`, which
/// it trusts, at [`CHAIN_AUTH_LEVEL`]: the depth and error of a failure.
fn openssl_verdict(leaf: &X509, anchor: &X509, certs: &[X509]) -> Result<Option<(u32, X509VerifyResult)>, ErrorStack> {
    let mut param = X509VerifyParam::new()?;
    param.set_auth_level(CHAIN_AUTH_LEVEL);
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(anchor.clone())?;
    store.set_param(&param)?;
    store.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
    let store = store.build();
    let mut issuers = Stack::new()?;
    for issuer in certs {
        issuers.push(issuer.clone())?;
    }
    let mut context = X509StoreContext::new()?;
    context.init(&store, leaf, &issuers, |verifying| {
        Ok((!verifying.verify_cert()?).then(|| (verifying.error_depth(), verifying.error())))
    })
}

/// What the whole chain allows a leaf: the span every certificate in it is
/// valid for, in Unix seconds, and their name constraints.
struct ChainLimits {
    /// The latest `notBefore`.
    not_before: i64,

    /// The earliest `notAfter`.
    not_after: i64,

    /// The name constraints of each certificate that has them.
    constraints: Vec<HostConstraints>,
}

impl ChainLimits {
    /// Fold in one certificate. An issuer must be a CA that may issue server
    /// certificates. Path lengths are left to [`verify_chain`], which tells
    /// a self-issued CA by comparing names as RFC 5280 does.
    fn add(&mut self, cert: &X509Certificate<'_>, issuer: bool) -> Result<(), String> {
        if issuer {
            check_usage(cert)?;
        }
        let validity = cert.validity();
        self.not_before = self.not_before.max(validity.not_before.timestamp());
        self.not_after = self.not_after.min(validity.not_after.timestamp());
        self.constraints.extend(HostConstraints::read(cert)?);
        Ok(())
    }
}

/// Check each issuer's CA extensions, and read what the chain allows a leaf.
fn chain_limits(chain: &[CertificateDer<'_>], path: &str, now: i64) -> Result<ChainLimits, String> {
    let mut limits = ChainLimits {
        not_before: i64::MIN,
        not_after: i64::MAX,
        constraints: Vec::new(),
    };
    for (position, der) in chain.iter().enumerate() {
        let number = position.saturating_add(1);
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|err| format!("certificate {number} in the file is unparseable: {err}"))?;
        limits
            .add(&cert, position > 0)
            .map_err(|reason| format!("certificate {number} in the file: {reason}"))?;
    }
    warn_chain(&limits, path, now);
    Ok(limits)
}

/// Warn about each host type, DNS name or IP address, that no certificate in
/// the chain constrains, a `directoryName` constraint, which rustls clients
/// reject, and a certificate that expires within 30 days.
fn warn_chain(limits: &ChainLimits, path: &str, now: i64) {
    let constrained = |kind: fn(&HostConstraints) -> bool| limits.constraints.iter().any(kind);
    for (hosts, _) in [
        ("DNS names", constrained(HostConstraints::constrain_dns)),
        ("IP addresses", constrained(HostConstraints::constrain_ips)),
    ]
    .into_iter()
    .filter(|(_, constrained)| !constrained)
    {
        warn!(
            path,
            hosts,
            "the TLS interception CA's chain has no nameConstraints for these hosts, so clients that trust it accept \
             its leaves for any of them"
        );
    }
    if constrained(HostConstraints::constrain_subjects) {
        warn!(
            path,
            "a certificate in the TLS interception CA's chain has a directoryName name constraint; rustls clients \
             reject every leaf under it"
        );
    }
    if limits.not_after.saturating_sub(now) < EXPIRY_WARNING_SECS {
        let not_after = ASN1Time::from_timestamp(limits.not_after).map(|time| time.to_string());
        warn!(
            path,
            not_after = not_after.unwrap_or_default(),
            "a certificate in the TLS interception CA's chain expires within 30 days"
        );
    }
}

/// Warn about a signer without a subject key identifier.
fn warn_weaknesses(cert: &X509Certificate<'_>, path: &str) {
    let has_key_id = cert
        .extensions()
        .iter()
        .any(|ext| matches!(ext.parsed_extension(), ParsedExtension::SubjectKeyIdentifier(_)));
    if !has_key_id {
        warn!(
            path,
            "TLS interception CA has no subject key identifier, so its leaves have no authority key identifier; \
             strict verifiers (OpenSSL's X509_STRICT, on by default in Python 3.13+) reject them"
        );
    }
}

/// SHA-256 fingerprint as colon-separated uppercase hex.
fn fingerprint(cert: &X509) -> Result<String, ErrorStack> {
    let digest = cert.digest(MessageDigest::sha256())?;
    Ok(digest
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":"))
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, clippy::unwrap_used, reason = "tests")]
mod tests {
    use std::path::Path;

    use openssl::{nid::Nid, symm::Cipher};

    use super::*;
    use crate::test_utils::intercept::{
        TestCaFlaw, TestCaKey, TestInterceptCa, gen_intercept_ca, gen_intermediate_ca, gen_rollover_ca, write_key,
    };

    /// Load a generated CA.
    fn load(ca: &TestInterceptCa) -> Result<InterceptCa, InterceptError> {
        InterceptCa::load(&ca.cert_path, &ca.key_path)
    }

    /// Assert the CA is refused for a reason mentioning `needle`, and return
    /// the file the refusal names.
    fn assert_refused(ca: &TestInterceptCa, needle: &str) -> String {
        let err = load(ca).expect_err("the CA must be refused");
        let path = if let InterceptError::CaRefused { path, .. } = &err {
            Some(path.clone())
        } else {
            None
        };
        assert!(
            path.is_some() && err.to_string().contains(needle),
            "expected a refusal mentioning {needle:?}, got: {err}"
        );
        path.unwrap_or_default()
    }

    #[test]
    fn accepts_each_key_type_with_its_digest() {
        for (key, digest) in [
            (TestCaKey::P256, Nid::SHA256),
            (TestCaKey::P384, Nid::SHA384),
            (TestCaKey::Rsa(2048), Nid::SHA256),
        ] {
            let loaded = load(&gen_intercept_ca(key, TestCaFlaw::None)).expect("valid CA");
            assert_eq!(loaded.digest.type_(), digest, "{key:?} signs with the wrong digest");
            assert_eq!(loaded.chain.len(), 1, "a lone CA is the whole chain");
        }
    }

    #[test]
    fn accepts_pkcs1_and_sec1_keys() {
        let rsa = gen_intercept_ca(TestCaKey::Rsa(2048), TestCaFlaw::None);
        let pkcs1 = rsa.key.rsa().unwrap().private_key_to_pem().unwrap();
        write_key(Path::new(&rsa.key_path), &pkcs1);
        assert!(load(&rsa).is_ok(), "a PKCS#1 RSA key must load");

        let ec = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let sec1 = ec.key.ec_key().unwrap().private_key_to_pem().unwrap();
        write_key(Path::new(&ec.key_path), &sec1);
        assert!(load(&ec).is_ok(), "a SEC1 EC key must load");
    }

    #[test]
    fn fingerprint_is_colon_separated_sha256() {
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let loaded = load(&ca).expect("valid CA");
        let groups: Vec<&str> = loaded.fingerprint().split(':').collect();
        assert_eq!(groups.len(), 32, "SHA-256 is 32 bytes");
        assert!(
            groups.iter().all(|group| group.len() == 2
                && group
                    .chars()
                    .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_lowercase())),
            "uppercase hex pairs: {}",
            loaded.fingerprint()
        );
        assert_eq!(loaded.cert_path(), ca.cert_path);
    }

    #[test]
    fn issuers_after_the_signer_join_the_chain() {
        let root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let intermediate = gen_intermediate_ca(TestCaKey::P256, &root);
        let loaded = load(&intermediate).expect("signer first, issuer after");
        assert_eq!(loaded.chain.len(), 2, "the issuer is served too");
        assert_eq!(
            loaded.chain.first().map(|der| der.to_vec()),
            Some(intermediate.cert.to_der().unwrap()),
            "the signer comes first"
        );
    }

    #[test]
    fn the_first_certificate_in_the_chain_to_expire_ends_it() {
        let root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::ExpiresSoon);
        let root_end = load(&root).expect("valid root").not_after;
        let intermediate = gen_intermediate_ca(TestCaKey::P256, &root);
        let intermediate_end = X509Certificate::from_der(&intermediate.cert.to_der().unwrap())
            .expect("parse")
            .1
            .validity()
            .not_after
            .timestamp();
        let loaded = load(&intermediate).expect("valid chain, with a warning");
        assert!(root_end < intermediate_end, "the root expires first");
        assert_eq!(loaded.not_after, root_end, "so the chain ends with it");
    }

    #[test]
    fn refuses_issuers_that_may_not_issue_server_certificates() {
        for (flaw, reason) in [
            (TestCaFlaw::NotCa, "certificate 2 in the file: not a CA"),
            (
                TestCaFlaw::ClientAuthOnly,
                "certificate 2 in the file: extendedKeyUsage lacks serverAuth",
            ),
            (
                TestCaFlaw::AnyEkuOnly,
                "certificate 2 in the file: extendedKeyUsage lacks serverAuth",
            ),
            (
                TestCaFlaw::PathLenZero,
                "certificate 2 in the file: path length constraint exceeded",
            ),
        ] {
            let root = gen_intercept_ca(TestCaKey::P256, flaw);
            assert_refused(&gen_intermediate_ca(TestCaKey::P256, &root), reason);
        }
        let alone = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::PathLenZero);
        assert!(load(&alone).is_ok(), "a path length of 0 still allows leaves");
    }

    #[test]
    fn name_constraints_anywhere_in_the_chain_decide_which_hosts_get_leaves() {
        let root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NameConstrained);
        let loaded = load(&gen_intermediate_ca(TestCaKey::P256, &root)).expect("valid chain");
        let permits = |name: &str| loaded.permits(&TunnelHost::parse(name).expect("valid host"));
        assert!(
            permits("api.example.com") && permits("10.1.2.3"),
            "inside the root's constraints"
        );
        for outside in ["example.org", "blocked.example.com", "192.168.1.1", "[::1]"] {
            assert!(!permits(outside), "{outside} is outside them");
        }
        let unconstrained = load(&gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None)).expect("valid CA");
        assert!(unconstrained.permits(&TunnelHost::parse("example.org").expect("valid host")));
    }

    #[test]
    fn refuses_issuers_that_clients_would_reject() {
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let unrelated = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let mut pem = ca.cert.to_pem().unwrap();
        pem.extend(unrelated.cert.to_pem().unwrap());
        std::fs::write(&ca.cert_path, pem).unwrap();
        assert_eq!(
            assert_refused(&ca, "certificate 2 in the file did not issue certificate 1"),
            ca.cert_path
        );

        let root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let intermediate = gen_intermediate_ca(TestCaKey::P256, &root);
        let mut reversed = root.cert.to_pem().unwrap();
        reversed.extend(intermediate.cert.to_pem().unwrap());
        std::fs::write(&root.cert_path, reversed).unwrap();
        assert_refused(&root, "did not issue");

        let expired_root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::Expired);
        let under_expired = gen_intermediate_ca(TestCaKey::P256, &expired_root);
        assert_refused(&under_expired, "certificate 2 in the file has expired");
    }

    #[test]
    fn refuses_chains_that_openssl_rejects() {
        let unknown = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::UnknownCriticalExtension);
        assert_refused(&unknown, "certificate 1 in the file: unhandled critical extension");
        assert_refused(
            &gen_intermediate_ca(TestCaKey::P256, &unknown),
            "certificate 2 in the file: unhandled critical extension",
        );
        let subjects_under_o = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::DirectoryConstrained);
        assert_refused(
            &gen_intermediate_ca(TestCaKey::P256, &subjects_under_o),
            "certificate 1 in the file: permitted subtree violation",
        );
    }

    #[test]
    fn a_rollover_ca_is_checked_as_an_issuer() {
        let root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::DirectoryConstrained);
        let rollover = gen_rollover_ca(TestCaKey::P256, TestCaFlaw::None, &root);
        let loaded = load(&rollover);
        assert!(
            loaded.is_ok(),
            "a self-issued CA is exempt from its issuer's name constraints: {loaded:?}"
        );
        let without_key_id = gen_rollover_ca(TestCaKey::P256, TestCaFlaw::NoKeyId, &root);
        assert_refused(
            &without_key_id,
            "a leaf it signs fails verification: certificate signature failure",
        );
    }

    #[test]
    fn a_rollover_ca_does_not_count_toward_a_path_length() {
        let root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::PathLenZero);
        let rollover = gen_rollover_ca(TestCaKey::P256, TestCaFlaw::PrintableSubject, &root);
        let loaded = load(&rollover);
        assert!(
            loaded.is_ok(),
            "a self-issued CA, its name encoded differently, is not one more CA below the root: {loaded:?}"
        );
    }

    #[test]
    fn refuses_flawed_certificates() {
        let not_ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NotCa);
        assert_eq!(assert_refused(&not_ca, "not a CA"), not_ca.cert_path, "names the cert");
        assert_refused(
            &gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NoKeyCertSign),
            "keyCertSign",
        );
        assert_refused(&gen_intercept_ca(TestCaKey::P256, TestCaFlaw::Expired), "expired");
        assert_refused(
            &gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NotYetValid),
            "not valid until",
        );
        for flaw in [TestCaFlaw::ClientAuthOnly, TestCaFlaw::AnyEkuOnly] {
            assert_refused(&gen_intercept_ca(TestCaKey::P256, flaw), "serverAuth");
        }
        assert_refused(
            &gen_intercept_ca(TestCaKey::P256, TestCaFlaw::DuplicateKeyUsage),
            "unreadable keyUsage",
        );
    }

    #[test]
    fn a_ca_without_a_subject_key_identifier_or_key_usage_loads() {
        for flaw in [TestCaFlaw::NoKeyId, TestCaFlaw::NoKeyUsage] {
            let ca = gen_intercept_ca(TestCaKey::P256, flaw);
            assert!(load(&ca).is_ok(), "{flaw:?}: it loads, with a warning");
        }
    }

    #[test]
    fn refuses_weak_signatures_and_keys_in_the_chain() {
        crate::test_utils::ensure_crypto_provider();
        if crate::provider::status().provider_fips {
            info!("skipping: FIPS OpenSSL won't sign with SHA-1 or generate an RSA key under 2048 bits");
            return;
        }
        let root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let sha1_below_root = gen_rollover_ca(TestCaKey::P256, TestCaFlaw::Sha1Signature, &root);
        assert_refused(
            &sha1_below_root,
            "certificate 1 in the file: CA signature digest algorithm too weak",
        );
        let sha1_root = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::Sha1Signature);
        assert!(
            load(&sha1_root).is_ok(),
            "a client checks no signature on the certificate it trusts"
        );
        let weak_root = gen_intercept_ca(TestCaKey::Rsa(1024), TestCaFlaw::None);
        assert_refused(
            &gen_intermediate_ca(TestCaKey::P256, &weak_root),
            "certificate 2 in the file: CA certificate key too weak",
        );
    }

    #[test]
    fn refuses_a_key_that_does_not_match() {
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let other = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let mismatched = InterceptCa::load(&ca.cert_path, &other.key_path).expect_err("mismatched key");
        assert!(
            matches!(&mismatched, InterceptError::CaRefused { path, reason }
                if *path == other.key_path && reason.contains(&ca.cert_path)),
            "names the key and the certificate: {mismatched}"
        );
    }

    #[test]
    fn refuses_weak_and_unsupported_keys() {
        crate::test_utils::ensure_crypto_provider();
        if crate::provider::status().provider_fips {
            info!("skipping RSA-1024: FIPS OpenSSL refuses to generate an RSA key under 2048 bits");
        } else {
            let weak = gen_intercept_ca(TestCaKey::Rsa(1024), TestCaFlaw::None);
            assert_eq!(assert_refused(&weak, "at least 2048"), weak.key_path, "names the key");
        }
        let p521 = gen_intercept_ca(TestCaKey::P521, TestCaFlaw::None);
        assert_eq!(assert_refused(&p521, "P-256 or P-384"), p521.key_path, "names the key");
    }

    #[test]
    #[cfg(unix)]
    fn refuses_a_world_readable_key() {
        use std::os::unix::fs::PermissionsExt as _;

        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        for mode in [0o644, 0o604, 0o444] {
            std::fs::set_permissions(&ca.key_path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = load(&ca).expect_err("world-readable key");
            assert!(
                matches!(err, InterceptError::WorldReadableKey { mode: found, .. } if found == mode),
                "mode {mode:o}: {err}"
            );
        }
        for mode in [0o600, 0o640, 0o440, 0o400] {
            std::fs::set_permissions(&ca.key_path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(load(&ca).is_ok(), "mode {mode:o} must load");
        }
    }

    #[test]
    fn refuses_an_encrypted_key_without_prompting() {
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let encrypted = ca
            .key
            .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"a passphrase FIPS PBKDF2 accepts")
            .unwrap();
        write_key(Path::new(&ca.key_path), &encrypted);
        let err = load(&ca).expect_err("encrypted key");
        assert!(
            matches!(err, InterceptError::FileLoad { .. }) && err.to_string().contains("encrypted"),
            "{err}"
        );
    }

    #[test]
    fn refuses_a_key_encrypted_with_an_empty_passphrase() {
        crate::test_utils::ensure_crypto_provider();
        if crate::provider::status().provider_fips {
            info!("skipping: FIPS PBKDF2 refuses an empty passphrase");
            return;
        }
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let encrypted = ca
            .key
            .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"")
            .unwrap();
        assert!(
            PKey::private_key_from_pem_passphrase(&encrypted, b"").is_ok(),
            "an empty passphrase, which a callback returning no bytes supplies, decrypts it"
        );
        write_key(Path::new(&ca.key_path), &encrypted);
        let err = load(&ca).expect_err("encrypted key");
        assert!(
            matches!(err, InterceptError::FileLoad { .. }) && err.to_string().contains("encrypted"),
            "{err}"
        );
    }

    #[test]
    fn reports_missing_and_empty_files() {
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let missing = ca.temp_dir.path().join("missing.pem");
        let missing = missing.to_str().unwrap();
        for (cert, key) in [(missing, ca.key_path.as_str()), (ca.cert_path.as_str(), missing)] {
            let err = InterceptCa::load(cert, key).expect_err("missing file");
            assert!(
                matches!(&err, InterceptError::FileLoad { path, .. } if path == missing),
                "{err}"
            );
        }
        std::fs::write(&ca.cert_path, b"").unwrap();
        let err = load(&ca).expect_err("empty cert file");
        assert!(err.to_string().contains("no certificates"), "{err}");
    }

    #[test]
    fn debug_output_redacts_the_key() {
        let loaded = load(&gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None)).expect("valid CA");
        let debug = format!("{loaded:?}");
        assert!(debug.contains("<redacted>"), "{debug}");
        assert!(!debug.contains("PRIVATE"), "{debug}");
    }
}
