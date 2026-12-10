// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! The interception CA: loaded and checked once, then used to sign leaves.

use std::{fmt, fs::File, io::Read as _, time::SystemTime};

use openssl::{
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey, Private},
    x509::X509,
};
use rustls::pki_types::CertificateDer;
use tracing::{info, warn};
use x509_parser::{certificate::X509Certificate, extensions::ParsedExtension, prelude::FromDer as _};
use zeroize::Zeroizing;

use super::unix_secs;
use crate::TlsError;

/// Smallest accepted RSA CA key, in bits.
const MIN_RSA_BITS: u32 = 2048;

/// A CA closer than this to its `notAfter` gets a warning at load.
const EXPIRY_WARNING_SECS: i64 = 2_592_000; // 30 days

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

    /// The signer's `notBefore`, in Unix seconds.
    pub(super) not_before: i64,

    /// The signer's `notAfter`, in Unix seconds.
    pub(super) not_after: i64,

    /// SHA-256 fingerprint of the signer.
    fingerprint: String,

    /// The certificate file.
    cert_path: String,
}

/// What [`inspect_signer`] reads from the signing certificate.
struct SignerInfo {
    /// `notBefore`, in Unix seconds.
    not_before: i64,

    /// `notAfter`, in Unix seconds.
    not_after: i64,

    /// The subject, for the load log.
    subject: String,
}

impl InterceptCa {
    /// Load the CA from a PEM certificate file and a PEM private key file.
    ///
    /// The certificate file holds the signing CA, optionally followed by its
    /// issuers. The key is unencrypted PKCS#8, PKCS#1 or SEC1: RSA of at
    /// least 2048 bits, or EC P-256 or P-384. A CA that expires within 30
    /// days, or has no `nameConstraints`, loads with a warning.
    ///
    /// # Errors
    ///
    /// - [`TlsError::FileLoadError`] when a file can't be read or parsed.
    /// - [`TlsError::WorldReadableKey`] when every user can read the key.
    /// - [`TlsError::InterceptCaRefused`] when the certificate isn't a CA, its key usage lacks `keyCertSign`, it isn't
    ///   valid yet or has expired, the key doesn't match it, or the key's type or size isn't accepted.
    pub fn load(cert_path: &str, key_path: &str) -> Result<Self, TlsError> {
        let refused = |reason: String| TlsError::InterceptCaRefused {
            path: cert_path.to_owned(),
            reason,
        };
        let (signer, chain) = read_certs(cert_path)?;
        let key = read_key(key_path)?;
        let digest = signing_digest(&key).map_err(refused)?;
        if !signer.public_key().is_ok_and(|public| public.public_eq(&key)) {
            return Err(refused("the private key does not match the certificate".to_owned()));
        }
        let info = inspect_signer(&signer, cert_path, unix_secs(SystemTime::now())).map_err(refused)?;
        let fingerprint = fingerprint(&signer).map_err(|err| refused(err.to_string()))?;
        info!(path = cert_path, subject = %info.subject, %fingerprint, "loaded TLS interception CA");
        Ok(Self {
            signer,
            key,
            digest,
            chain,
            not_before: info.not_before,
            not_after: info.not_after,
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

/// Read the signing certificate and the chain served after each leaf.
fn read_certs(path: &str) -> Result<(X509, Vec<CertificateDer<'static>>), TlsError> {
    let load_error = |detail: String| TlsError::FileLoadError {
        path: path.to_owned(),
        detail,
    };
    let pem = std::fs::read(path).map_err(|err| load_error(format!("failed to read cert: {err}")))?;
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

/// Read the private key through the handle whose mode was checked, into a
/// buffer that is zeroed on drop. An encrypted key fails to parse rather
/// than prompting for a passphrase.
#[expect(
    clippy::verbose_file_reads,
    reason = "reading through the checked handle, so the file can't be swapped in between"
)]
fn read_key(path: &str) -> Result<PKey<Private>, TlsError> {
    let load_error = |detail: String| TlsError::FileLoadError {
        path: path.to_owned(),
        detail,
    };
    let mut file = File::open(path).map_err(|err| load_error(format!("failed to read key: {err}")))?;
    let metadata = file
        .metadata()
        .map_err(|err| load_error(format!("failed to read key: {err}")))?;
    refuse_world_readable(&metadata, path)?;
    let capacity = usize::try_from(metadata.len()).unwrap_or(0).saturating_add(1);
    let mut pem = Zeroizing::new(Vec::with_capacity(capacity));
    file.read_to_end(&mut pem)
        .map_err(|err| load_error(format!("failed to read key: {err}")))?;
    PKey::private_key_from_pem_callback(&pem, |_| Ok(0)).map_err(|err| {
        load_error(format!(
            "failed to parse key PEM (encrypted keys are not supported): {err}"
        ))
    })
}

/// Refuse a key file that every user can read.
#[cfg(unix)]
fn refuse_world_readable(metadata: &std::fs::Metadata, path: &str) -> Result<(), TlsError> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = metadata.permissions().mode() & 0o7777;
    if mode & WORLD_READABLE == 0 {
        return Ok(());
    }
    Err(TlsError::WorldReadableKey {
        path: path.to_owned(),
        mode,
    })
}

/// File modes are a Unix notion; elsewhere there is nothing to check.
#[cfg(not(unix))]
#[expect(clippy::unnecessary_wraps, reason = "matches the Unix signature")]
fn refuse_world_readable(_metadata: &std::fs::Metadata, _path: &str) -> Result<(), TlsError> {
    Ok(())
}

/// The digest leaf signatures use, refusing key types that aren't accepted.
fn signing_digest(key: &PKey<Private>) -> Result<MessageDigest, String> {
    match key.id() {
        Id::RSA if key.bits() >= MIN_RSA_BITS => Ok(MessageDigest::sha256()),
        Id::RSA => Err(format!(
            "RSA key of {} bits; at least {MIN_RSA_BITS} are required",
            key.bits()
        )),
        Id::EC => match key.ec_key().ok().and_then(|ec| ec.group().curve_name()) {
            Some(Nid::X9_62_PRIME256V1) => Ok(MessageDigest::sha256()),
            Some(Nid::SECP384R1) => Ok(MessageDigest::sha384()),
            Some(_) | None => Err("EC key on a curve other than P-256 or P-384".to_owned()),
        },
        _ => Err("unsupported key type; use RSA (2048 bits or more) or EC P-256 or P-384".to_owned()),
    }
}

/// Check that the signer can sign certificates now.
fn inspect_signer(signer: &X509, path: &str, now: i64) -> Result<SignerInfo, String> {
    let der = signer.to_der().map_err(|err| err.to_string())?;
    let (_, cert) = X509Certificate::from_der(&der).map_err(|err| format!("unparseable certificate: {err}"))?;
    check_usage(&cert)?;
    let validity = cert.validity();
    let not_before = validity.not_before.timestamp();
    if not_before > now {
        return Err(format!("not valid until {}", validity.not_before));
    }
    let not_after = validity.not_after.timestamp();
    if not_after <= now {
        return Err(format!("expired at {}", validity.not_after));
    }
    warn_weaknesses(&cert, path, not_after.saturating_sub(now));
    Ok(SignerInfo {
        not_before,
        not_after,
        subject: cert.subject().to_string(),
    })
}

/// Refuse a signer that can't issue server certificates: not a CA, a key
/// usage without `keyCertSign`, or an extended key usage without
/// `serverAuth`, which verifiers apply to every certificate in the chain.
fn check_usage(cert: &X509Certificate<'_>) -> Result<(), String> {
    if !cert.basic_constraints().ok().flatten().is_some_and(|ext| ext.value.ca) {
        return Err("not a CA certificate (basicConstraints lacks CA:TRUE)".to_owned());
    }
    if cert
        .key_usage()
        .ok()
        .flatten()
        .is_some_and(|ext| !ext.value.key_cert_sign())
    {
        return Err("keyUsage lacks keyCertSign".to_owned());
    }
    if cert
        .extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|ext| !ext.value.server_auth && !ext.value.any)
    {
        return Err("extendedKeyUsage lacks serverAuth".to_owned());
    }
    Ok(())
}

/// Warn about a CA with less than 30 days left, without `nameConstraints`,
/// or without a subject key identifier.
fn warn_weaknesses(cert: &X509Certificate<'_>, path: &str, remaining_secs: i64) {
    if remaining_secs < EXPIRY_WARNING_SECS {
        warn!(path, not_after = %cert.validity().not_after, "TLS interception CA expires within 30 days");
    }
    if matches!(cert.name_constraints(), Ok(None)) {
        warn!(
            path,
            "TLS interception CA has no nameConstraints; clients that trust it accept it for every host"
        );
    }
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
fn fingerprint(cert: &X509) -> Result<String, openssl::error::ErrorStack> {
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
    use std::{os::unix::fs::PermissionsExt as _, path::Path};

    use openssl::symm::Cipher;

    use super::*;
    use crate::test_utils::intercept::{TestCaFlaw, TestCaKey, TestInterceptCa, gen_intercept_ca, write_key};

    /// Load a generated CA.
    fn load(ca: &TestInterceptCa) -> Result<InterceptCa, TlsError> {
        InterceptCa::load(&ca.cert_path, &ca.key_path)
    }

    /// Assert the CA is refused for a reason mentioning `needle`.
    fn assert_refused(ca: &TestInterceptCa, needle: &str) {
        let err = load(ca).expect_err("the CA must be refused");
        assert!(
            matches!(err, TlsError::InterceptCaRefused { .. }) && err.to_string().contains(needle),
            "expected a refusal mentioning {needle:?}, got: {err}"
        );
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
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let issuer = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let mut pem = ca.cert.to_pem().unwrap();
        pem.extend(issuer.cert.to_pem().unwrap());
        std::fs::write(&ca.cert_path, pem).unwrap();
        let loaded = load(&ca).expect("signer first, issuer after");
        assert_eq!(loaded.chain.len(), 2, "the issuer is served too");
        assert_eq!(
            loaded.chain.first().map(|der| der.to_vec()),
            Some(ca.cert.to_der().unwrap()),
            "the signer comes first"
        );
    }

    #[test]
    fn refuses_flawed_certificates() {
        assert_refused(&gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NotCa), "not a CA");
        assert_refused(
            &gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NoKeyCertSign),
            "keyCertSign",
        );
        assert_refused(&gen_intercept_ca(TestCaKey::P256, TestCaFlaw::Expired), "expired");
        assert_refused(
            &gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NotYetValid),
            "not valid until",
        );
        assert_refused(
            &gen_intercept_ca(TestCaKey::P256, TestCaFlaw::ClientAuthOnly),
            "serverAuth",
        );
    }

    #[test]
    fn a_ca_without_a_subject_key_identifier_loads() {
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::NoKeyId);
        assert!(load(&ca).is_ok(), "it loads, with a warning");
    }

    #[test]
    fn refuses_a_key_that_does_not_match() {
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let other = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        let mismatched = InterceptCa::load(&ca.cert_path, &other.key_path).expect_err("mismatched key");
        assert!(mismatched.to_string().contains("does not match"), "{mismatched}");
    }

    #[test]
    fn refuses_weak_and_unsupported_keys() {
        crate::test_utils::ensure_crypto_provider();
        // FIPS OpenSSL refuses to generate an RSA key under 2048 bits.
        if !crate::provider::status().provider_fips {
            assert_refused(
                &gen_intercept_ca(TestCaKey::Rsa(1024), TestCaFlaw::None),
                "at least 2048",
            );
        }
        assert_refused(&gen_intercept_ca(TestCaKey::P521, TestCaFlaw::None), "P-256 or P-384");
    }

    #[test]
    fn refuses_a_world_readable_key() {
        let ca = gen_intercept_ca(TestCaKey::P256, TestCaFlaw::None);
        for mode in [0o644, 0o604, 0o444] {
            std::fs::set_permissions(&ca.key_path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = load(&ca).expect_err("world-readable key");
            assert!(
                matches!(err, TlsError::WorldReadableKey { mode: found, .. } if found == mode),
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
            matches!(err, TlsError::FileLoadError { .. }) && err.to_string().contains("encrypted"),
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
                matches!(&err, TlsError::FileLoadError { path, .. } if path == missing),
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
