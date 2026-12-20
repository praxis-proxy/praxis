// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2024 Praxis Contributors

//! TLS certificate material cached for use by protocol adapters.
//!
//! File constructors read and validate certs and keys at config time, then
//! store DER bytes in [`Arc`]-wrapped containers. Raw constructors only store
//! bytes; adapters must validate their library-specific conversion and handle
//! errors before using the material, without touching the filesystem.

use std::{
    any::Any,
    fmt,
    sync::{Arc, OnceLock},
};

use zeroize::Zeroizing;

use crate::TlsError;

// -----------------------------------------------------------------------------
// ConvertedSlot
// -----------------------------------------------------------------------------

/// Memoized library-specific conversion of cached DER material.
///
/// The TLS crate cannot name protocol-library types, so the slot is
/// type erased: the consumer supplies both the conversion closure and
/// the concrete type. Populated once on first use; clones start empty.
struct ConvertedSlot(OnceLock<Box<dyn Any + Send + Sync>>);

impl ConvertedSlot {
    /// Return the memoized value, initializing it on first use.
    ///
    /// Returns `None` only if a previously stored value has a
    /// different type than `T`.
    fn get_or_init<T, F>(&self, init: F) -> Option<&T>
    where
        T: Send + Sync + 'static,
        F: FnOnce() -> T,
    {
        self.0.get_or_init(|| Box::new(init())).downcast_ref::<T>()
    }
}

impl Default for ConvertedSlot {
    fn default() -> Self {
        Self(OnceLock::new())
    }
}

impl Clone for ConvertedSlot {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl fmt::Debug for ConvertedSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.get().is_some() {
            "ConvertedSlot(initialized)"
        } else {
            "ConvertedSlot(empty)"
        })
    }
}

// -----------------------------------------------------------------------------
// Material
// -----------------------------------------------------------------------------

/// Upstream TLS material storage: a fixed snapshot or a live slot.
///
/// Static: material loaded once at pipeline build.
/// Reloadable reads always return what is current; the watcher swaps new
/// material in when the files change.
enum Material<T> {
    /// Material loaded once at config time.
    Static(Arc<T>),

    /// A watcher-refreshed slot.
    #[cfg(feature = "config-reload")]
    Reloadable(crate::upstream_reload::Reloadable<T>),
}

impl<T> Material<T> {
    /// Return the material that is current right now.
    fn load(&self) -> Arc<T> {
        match self {
            Self::Static(material) => Arc::clone(material),
            #[cfg(feature = "config-reload")]
            Self::Reloadable(live) => live.load(),
        }
    }
}

impl<T> Clone for Material<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Static(material) => Self::Static(Arc::clone(material)),
            #[cfg(feature = "config-reload")]
            Self::Reloadable(live) => Self::Reloadable(live.clone()),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Material<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(material) => fmt::Debug::fmt(material, f),
            #[cfg(feature = "config-reload")]
            Self::Reloadable(_) => f.write_str("Reloadable"),
        }
    }
}

// -----------------------------------------------------------------------------
// CachedCaCerts
// -----------------------------------------------------------------------------

/// Cached DER-encoded CA certificate bytes.
///
/// File-loaded certificates are validated at config time. Raw bytes passed to
/// [`Self::new`] remain unchecked until an adapter converts them.
///
/// ```
/// use praxis_tls::CachedCaCerts;
///
/// let cached = CachedCaCerts::new(vec![vec![1, 2, 3]]);
/// assert_eq!(cached.der_certs().len(), 1);
/// ```
#[derive(Clone, Debug)]
pub struct CachedCaCerts {
    /// Memoized library-specific conversion of the DER certificates.
    converted: ConvertedSlot,

    /// DER-encoded certificate bytes.
    der_certs: Vec<Vec<u8>>,
}

impl CachedCaCerts {
    /// Store DER certificate bytes without validating them.
    ///
    /// [`Self::from_pem_file`] validates file inputs early. Adapters must use
    /// fallible conversion for values created directly with this constructor.
    pub fn new(der_certs: Vec<Vec<u8>>) -> Self {
        Self {
            converted: ConvertedSlot::default(),
            der_certs,
        }
    }

    /// Borrow the DER-encoded certificates.
    pub fn der_certs(&self) -> &[Vec<u8>] {
        &self.der_certs
    }

    /// Return the memoized library-specific conversion of these
    /// certificates, initializing it on first use.
    ///
    /// The conversion runs at most once per instance; shared clones of
    /// the containing [`Arc`] observe the same value. Returns `None`
    /// only if a previously stored conversion has a different type.
    pub fn converted_or_init<T, F>(&self, init: F) -> Option<&T>
    where
        T: Send + Sync + 'static,
        F: FnOnce() -> T,
    {
        self.converted.get_or_init(init)
    }

    /// Read and parse a PEM CA file into cached DER certificates.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if the file cannot be read, contains no
    /// certificates, has invalid PEM encoding, or has no usable trust anchor.
    ///
    /// [`TlsError`]: crate::TlsError
    pub fn from_pem_file(ca_path: &str) -> Result<Self, TlsError> {
        Self::from_pem_file_observed(ca_path, |_| {})
    }

    /// Expose the CA input to the watcher before parsing it.
    pub(crate) fn from_pem_file_observed(ca_path: &str, observe: impl FnOnce(&[u8])) -> Result<Self, TlsError> {
        let pem = read_pem_file(ca_path)?;
        observe(&pem);
        let mut roots = rustls::RootCertStore::empty();
        let certs = parse_and_validate_certs(ca_path, &pem, "CA")?
            .into_iter()
            .enumerate()
            .filter_map(|(index, der)| {
                validate_ca_der(&der, &mut roots)
                    .inspect_err(|error| {
                        tracing::warn!(ca_path, index, %error, "skipping unusable upstream CA certificate");
                    })
                    .ok()
                    .map(|()| der)
            })
            .collect::<Vec<_>>();
        if certs.is_empty() {
            return Err(TlsError::FileLoadError {
                path: ca_path.to_owned(),
                detail: "no usable CA certificates found".to_owned(),
            });
        }
        tracing::info!(ca_path, count = certs.len(), "cached CA certificates");
        Ok(Self::new(certs))
    }
}

// -----------------------------------------------------------------------------
// CachedClientCert
// -----------------------------------------------------------------------------

/// DER-encoded private key bytes with a redacted [`Debug`] representation.
#[derive(Clone)]
struct CachedPrivateKeyDer(
    /// DER-encoded private key bytes, zeroized when dropped.
    Zeroizing<Vec<u8>>,
);

impl CachedPrivateKeyDer {
    /// Wrap DER-encoded private key bytes.
    fn new(key_der: Zeroizing<Vec<u8>>) -> Self {
        Self(key_der)
    }

    /// Borrow the underlying DER bytes for TLS client certificate setup.
    fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for CachedPrivateKeyDer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Cached DER-encoded client certificate chain and private key bytes.
///
/// File-loaded identities are validated at config time. Raw bytes passed to
/// [`Self::new`] remain unchecked until an adapter converts them.
///
/// The private key is wrapped in [`Zeroizing`] so it is cleared
/// from memory when the struct is dropped.
///
/// ```
/// use praxis_tls::CachedClientCert;
/// use zeroize::Zeroizing;
///
/// let cached = CachedClientCert::new(vec![vec![1, 2, 3]], Zeroizing::new(vec![4, 5, 6]));
/// assert_eq!(cached.cert_der().len(), 1);
/// assert_eq!(cached.key_der(), &[4, 5, 6]);
/// ```
///
/// [`Zeroizing`]: zeroize::Zeroizing
#[derive(Clone)]
pub struct CachedClientCert {
    /// DER-encoded certificate chain.
    cert_der: Vec<Vec<u8>>,

    /// Memoized library-specific conversion of the cert and key.
    converted: ConvertedSlot,

    /// DER-encoded private key (zeroized on drop).
    key_der: CachedPrivateKeyDer,
}

impl fmt::Debug for CachedClientCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cert_count = self.cert_der.len();
        let cert_der_total_bytes = self.cert_der.iter().map(Vec::len).sum::<usize>();

        f.debug_struct("CachedClientCert")
            .field("cert_count", &cert_count)
            .field("cert_der_total_bytes", &cert_der_total_bytes)
            .field("key_der", &self.key_der)
            .finish()
    }
}

impl CachedClientCert {
    /// Store DER certificate chain and private key bytes without validating them.
    ///
    /// [`Self::from_pem_files`] validates file inputs early. Adapters must use
    /// fallible conversion for values created directly with this constructor.
    pub fn new(cert_der: Vec<Vec<u8>>, key_der: Zeroizing<Vec<u8>>) -> Self {
        Self {
            cert_der,
            converted: ConvertedSlot::default(),
            key_der: CachedPrivateKeyDer::new(key_der),
        }
    }

    /// Borrow the DER-encoded certificate chain.
    pub fn cert_der(&self) -> &[Vec<u8>] {
        &self.cert_der
    }

    /// Return the memoized library-specific conversion of this cert and
    /// key, initializing it on first use.
    ///
    /// The conversion runs at most once per instance; shared clones of
    /// the containing [`Arc`] observe the same value. Returns `None`
    /// only if a previously stored conversion has a different type.
    pub fn converted_or_init<T, F>(&self, init: F) -> Option<&T>
    where
        T: Send + Sync + 'static,
        F: FnOnce() -> T,
    {
        self.converted.get_or_init(init)
    }

    /// Borrow the DER-encoded private key.
    pub fn key_der(&self) -> &[u8] {
        self.key_der.as_slice()
    }

    /// Read and parse PEM cert + key files into cached DER data.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if either file cannot be read, contains
    /// no valid PEM data, the key file has no private key, the certificate
    /// is not valid X.509, or the certificate and key do not match.
    ///
    /// [`TlsError`]: crate::TlsError
    pub fn from_pem_files(cert_path: &str, key_path: &str) -> Result<Self, TlsError> {
        Self::from_pem_files_observed(cert_path, key_path, |_, _| {})
    }

    /// Expose the identity input to the watcher before parsing it.
    pub(crate) fn from_pem_files_observed(
        cert_path: &str,
        key_path: &str,
        observe: impl FnOnce(&[u8], &[u8]),
    ) -> Result<Self, TlsError> {
        // Same parsing and key-match checks the listener path runs, so a
        // pair that could never complete an upstream handshake fails at
        // config time rather than on the first connection.
        let pair = crate::CertKeyPair {
            cert_path: cert_path.to_owned(),
            default: false,
            key_path: key_path.to_owned(),
            server_names: Vec::new(),
        };
        let (certs, key) = crate::setup::loader::load_cert_and_key_observed(&pair, observe)?;
        let cert_der: Vec<Vec<u8>> = certs.iter().map(|cert| cert.to_vec()).collect();
        let key_der = Zeroizing::new(key.secret_der().to_vec());
        crate::setup::loader::certify(certs, key, &pair)?;
        for (index, der) in cert_der.iter().enumerate() {
            validate_x509_der(der).map_err(|error| TlsError::FileLoadError {
                path: cert_path.to_owned(),
                detail: format!("invalid certificate chain member {index}: {error}"),
            })?;
        }
        tracing::info!(cert_path, "cached client certificate");
        Ok(Self::new(cert_der, key_der))
    }
}

// -----------------------------------------------------------------------------
// CachedClusterTls
// -----------------------------------------------------------------------------

/// Pre-parsed TLS material for a cluster, ready for per-connection use.
///
/// Created at config time by [`CachedClusterTls::try_from_config`] and
/// stored on the cluster entry. Avoids any filesystem I/O on the
/// connection path.
///
/// ```
/// use praxis_tls::{CachedClusterTls, ClusterTls};
///
/// let tls = ClusterTls::default();
/// let cached = CachedClusterTls::try_from_config(&tls).unwrap();
/// assert!(cached.ca().is_none());
/// assert!(cached.client_cert().is_none());
/// ```
///
/// [`CachedClusterTls::try_from_config`]: CachedClusterTls::try_from_config
#[derive(Clone, Debug)]
pub struct CachedClusterTls {
    /// Cached CA certificates.
    ca: Option<Material<CachedCaCerts>>,

    /// Cached client certificate and key.
    client_cert: Option<Material<CachedClientCert>>,

    /// SNI hostname for outbound connections.
    sni: Option<Arc<str>>,

    /// Whether to verify upstream certificates.
    verify: bool,
}

impl CachedClusterTls {
    /// Build cached TLS material from a [`ClusterTls`] config.
    ///
    /// Reads and parses any referenced cert/key/CA files eagerly. With
    /// `hot_reload: true` (and the `config-reload` feature) the material is
    /// instead served from a live slot that a watcher refreshes on file
    /// change.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if any referenced file cannot be read
    /// or parsed.
    ///
    /// [`ClusterTls`]: crate::ClusterTls
    /// [`TlsError`]: crate::TlsError
    pub fn try_from_config(tls: &crate::ClusterTls) -> Result<Self, TlsError> {
        #[cfg(feature = "config-reload")]
        if tls.hot_reload {
            // Configs parsed from YAML already validated at deserialization;
            // programmatically constructed ones did not. The registry is
            // process-global, so an unvalidated struct must not reach it.
            tls.validate()?;
            let material = crate::upstream_reload::acquire(tls)?;
            return Ok(Self {
                ca: material.ca.map(Material::Reloadable),
                client_cert: material.client_cert.map(Material::Reloadable),
                sni: tls.sni.as_deref().map(Arc::from),
                verify: tls.verify,
            });
        }

        let ca = tls
            .ca
            .as_ref()
            .map(|cfg| CachedCaCerts::from_pem_file(&cfg.ca_path).map(Arc::new))
            .transpose()?;

        let client_cert = tls
            .client_cert
            .as_ref()
            .map(|cfg| CachedClientCert::from_pem_files(&cfg.cert_path, &cfg.key_path).map(Arc::new))
            .transpose()?;

        Ok(Self {
            ca: ca.map(Material::Static),
            client_cert: client_cert.map(Material::Static),
            sni: tls.sni.as_deref().map(Arc::from),
            verify: tls.verify,
        })
    }

    /// Cached CA certificates, if configured.
    ///
    /// With hot-reload enabled this is the bundle that is current at the
    /// call, not the one loaded at startup.
    pub fn ca(&self) -> Option<Arc<CachedCaCerts>> {
        self.ca.as_ref().map(Material::load)
    }

    /// Cached client certificate and key, if configured.
    ///
    /// With hot-reload enabled this is the identity that is current at the
    /// call, not the one loaded at startup.
    pub fn client_cert(&self) -> Option<Arc<CachedClientCert>> {
        self.client_cert.as_ref().map(Material::load)
    }

    /// SNI hostname for outbound connections.
    pub fn sni(&self) -> Option<&str> {
        self.sni.as_deref()
    }

    /// Set the SNI hostname.
    pub fn set_sni<S: Into<Arc<str>>>(&mut self, sni: S) {
        self.sni = Some(sni.into());
    }

    /// Whether to verify upstream certificates.
    pub fn verify(&self) -> bool {
        self.verify
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Check syntax with the same parser as Pingora, without imposing leaf policy on roots.
fn validate_x509_der(der: &[u8]) -> Result<(), String> {
    x509_parser::parse_x509_certificate(der)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Require both a parseable X.509 certificate and a usable rustls trust anchor.
fn validate_ca_der(der: &[u8], roots: &mut rustls::RootCertStore) -> Result<(), String> {
    validate_x509_der(der)?;
    roots
        .add(rustls::pki_types::CertificateDer::from(der))
        .map_err(|error| error.to_string())
}

/// Parse a PEM certificate bundle and validate
/// that at least one is present.
fn parse_and_validate_certs(path: &str, pem: &[u8], context: &str) -> Result<Vec<Vec<u8>>, TlsError> {
    tracing::debug!(path, context, "loading certificates");
    let certs = parse_cert_pem(path, pem)?;
    if certs.is_empty() {
        return Err(TlsError::FileLoadError {
            path: path.to_owned(),
            detail: format!("no certificates found in {context} file"),
        });
    }
    Ok(certs)
}

/// Return the DER-encoded certificate bytes in a PEM bundle.
fn parse_cert_pem(cert_path: &str, pem: &[u8]) -> Result<Vec<Vec<u8>>, TlsError> {
    use rustls::pki_types::{CertificateDer, pem::PemObject as _};

    CertificateDer::pem_slice_iter(pem)
        .map(|item| item.map(|cert| cert.to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| TlsError::FileLoadError {
            path: cert_path.to_owned(),
            detail: err.to_string(),
        })
}

/// Read a file into a zeroizing byte vector, mapping I/O errors
/// to [`TlsError`].
///
/// PEM files may contain private key material in combined
/// cert+key bundles, so all reads are wrapped in [`Zeroizing`]
/// to clear memory on drop.
///
/// [`TlsError`]: crate::TlsError
/// [`Zeroizing`]: zeroize::Zeroizing
fn read_pem_file(path: &str) -> Result<Zeroizing<Vec<u8>>, TlsError> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|err| TlsError::FileLoadError {
            path: path.to_owned(),
            detail: err.to_string(),
        })
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;
    use crate::test_utils::{gen_ca_file, gen_test_certs};

    #[test]
    fn cached_ca_certs_stores_der() {
        let certs = vec![vec![1, 2, 3], vec![4, 5, 6]];
        let cached = CachedCaCerts::new(certs.clone());
        assert_eq!(cached.der_certs().len(), 2, "should store two CA certs");
        assert_eq!(cached.der_certs()[0], certs[0], "first cert DER should match");
    }

    #[test]
    fn cached_client_cert_stores_der() {
        let cert_der = vec![vec![10, 20]];
        let key_der = Zeroizing::new(vec![30, 40]);
        let cached = CachedClientCert::new(cert_der.clone(), key_der.clone());
        assert_eq!(cached.cert_der().len(), 1, "should store one client cert");
        assert_eq!(cached.key_der(), &*key_der, "key DER should match");
    }

    #[test]
    fn cached_ca_from_pem_file_nonexistent() {
        let err = CachedCaCerts::from_pem_file("/nonexistent/ca.pem");
        assert!(err.is_err(), "nonexistent file should fail");
    }

    #[test]
    fn cached_ca_from_pem_file_empty() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("empty.pem");
        std::fs::write(&path, "").unwrap();

        let err = CachedCaCerts::from_pem_file(path.to_str().unwrap());
        assert!(err.is_err(), "empty PEM should fail");
    }

    #[test]
    fn cached_ca_from_pem_file_valid() {
        let ca = gen_ca_file();
        let cached = CachedCaCerts::from_pem_file(ca.ca_path.to_str().unwrap()).expect("valid CA PEM should parse");
        assert_eq!(cached.der_certs().len(), 1, "should parse one CA cert");
    }

    #[test]
    fn cached_ca_from_pem_file_multi_cert() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("multi-ca.pem");

        let key1 = rcgen::KeyPair::generate().unwrap();
        let mut params1 = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params1.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params1.distinguished_name.push(rcgen::DnType::CommonName, "CA One");
        let cert1 = params1.self_signed(&key1).unwrap();

        let key2 = rcgen::KeyPair::generate().unwrap();
        let mut params2 = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params2.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params2.distinguished_name.push(rcgen::DnType::CommonName, "CA Two");
        let cert2 = params2.self_signed(&key2).unwrap();

        let pem = format!("{}{}", cert1.pem(), cert2.pem());
        std::fs::write(&path, pem).unwrap();

        let cached = CachedCaCerts::from_pem_file(path.to_str().unwrap()).expect("multi-cert PEM should parse");
        assert_eq!(cached.der_certs().len(), 2, "should parse two CA certs");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table covers empty, invalid, mixed, and multiple usable roots"
    )]
    fn ca_bundle_requires_usable_trust_material() {
        let ca = gen_ca_file();
        let valid = std::fs::read_to_string(&ca.ca_path).unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("ca-bundle.pem");

        for content in [String::new(), malformed_cert_pem()] {
            std::fs::write(&path, content).unwrap();
            let result = CachedCaCerts::from_pem_file(path.to_str().unwrap());
            assert!(
                matches!(result, Err(TlsError::FileLoadError { path: error_path, .. }) if error_path == path.to_str().unwrap()),
                "an empty or unusable CA file must report its path"
            );
        }

        std::fs::write(&path, &valid).unwrap();
        assert_eq!(
            CachedCaCerts::from_pem_file(path.to_str().unwrap())
                .unwrap()
                .der_certs()
                .len(),
            1,
            "a valid CA must be retained"
        );

        std::fs::write(&path, format!("{valid}{}", malformed_cert_pem())).unwrap();
        assert_eq!(
            CachedCaCerts::from_pem_file(path.to_str().unwrap())
                .unwrap()
                .der_certs()
                .len(),
            1,
            "a mixed CA bundle must retain the usable root"
        );

        let second = gen_ca_file();
        let second_pem = std::fs::read_to_string(&second.ca_path).unwrap();
        std::fs::write(&path, format!("{valid}{second_pem}")).unwrap();
        assert_eq!(
            CachedCaCerts::from_pem_file(path.to_str().unwrap())
                .unwrap()
                .der_certs()
                .len(),
            2,
            "two usable roots must both be retained"
        );
    }

    /// Corrupt only the root fixture's known validity date.
    fn root_with_malformed_date() -> Vec<u8> {
        let mut der = include_bytes!("../tests/fixtures/svid/root.der").to_vec();
        let not_before = b"250101000000Z";
        let offset = der
            .windows(not_before.len())
            .position(|window| window == not_before)
            .expect("root fixture notBefore");
        der[offset] = b'x';
        der
    }

    #[test]
    fn ca_bundle_rejects_malformed_validity_and_keeps_valid_member() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_str().unwrap();
        let der = root_with_malformed_date();
        let valid = certificate_pem(include_bytes!("../tests/fixtures/svid/root.der"));
        assert!(
            validate_x509_der(&der).is_err(),
            "the malformed date must fail X.509 parsing"
        );
        assert!(
            rustls::RootCertStore::empty()
                .add(rustls::pki_types::CertificateDer::from(der.as_slice()))
                .is_ok(),
            "trust-anchor extraction alone must miss this malformed X.509 date"
        );
        let malformed = certificate_pem(&der);
        std::fs::write(file.path(), &malformed).unwrap();
        assert!(
            matches!(CachedCaCerts::from_pem_file(path),
                Err(TlsError::FileLoadError { path: error_path, .. }) if error_path == path),
            "an all-unusable Pingora bundle must fail at file loading with its path"
        );
        std::fs::write(file.path(), format!("{malformed}{valid}")).unwrap();
        let cached = CachedCaCerts::from_pem_file(path).unwrap();
        assert_eq!(
            cached.der_certs().len(),
            1,
            "mixed bundles must retain the valid member"
        );
        validate_x509_der(&cached.der_certs()[0]).expect("the retained CA must pass X.509 syntax parsing");
    }

    #[test]
    fn cached_client_cert_from_pem_nonexistent() {
        let err = CachedClientCert::from_pem_files("/no/cert.pem", "/no/key.pem");
        assert!(err.is_err(), "nonexistent files should fail");
    }

    #[test]
    fn cached_client_cert_from_pem_missing_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, "").unwrap();
        std::fs::write(&key_path, "").unwrap();

        let err = CachedClientCert::from_pem_files(cert_path.to_str().unwrap(), key_path.to_str().unwrap());
        assert!(err.is_err(), "empty key PEM should fail");
    }

    #[test]
    fn cached_client_cert_from_pem_empty_cert() {
        let pair = gen_test_certs();
        let dir = tempfile::TempDir::new().unwrap();
        let empty_cert = dir.path().join("empty.pem");
        std::fs::write(&empty_cert, "").unwrap();

        let err = CachedClientCert::from_pem_files(empty_cert.to_str().unwrap(), pair.key_path.to_str().unwrap());
        assert!(err.is_err(), "empty cert PEM should fail");
        let msg = err.unwrap_err().to_string();
        assert!(
            msg.contains("no certificates found"),
            "error should mention missing certificates: {msg}"
        );
    }

    #[test]
    fn cached_client_cert_from_pem_mismatched_key_fails() {
        let pair_a = gen_test_certs();
        let pair_b = gen_test_certs();
        let err =
            CachedClientCert::from_pem_files(pair_a.cert_path.to_str().unwrap(), pair_b.key_path.to_str().unwrap())
                .expect_err("a cert and a key from different pairs must be rejected at config time");
        assert!(
            err.to_string().contains("do not match"),
            "error should mention the cert/key mismatch: {err}"
        );
    }

    #[test]
    fn cached_client_cert_from_pem_valid() {
        let pair = gen_test_certs();
        let cached =
            CachedClientCert::from_pem_files(pair.cert_path.to_str().unwrap(), pair.key_path.to_str().unwrap())
                .expect("valid cert+key PEM should parse");
        assert!(!cached.cert_der().is_empty(), "should parse at least one cert");
        assert!(!cached.key_der().is_empty(), "key DER should not be empty");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture checks leaf, intermediate, malformed DER, and key mismatch"
    )]
    fn client_chain_rejects_malformed_member_and_preserves_valid_chains() {
        crate::provider::install();
        let (leaf_pem, intermediate_pem, key_pem) = intermediate_chain();
        let dir = tempfile::TempDir::new().unwrap();
        let cert_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client-key.pem");
        std::fs::write(&key_path, key_pem).unwrap();

        for (chain, count) in [(leaf_pem.clone(), 1), (format!("{leaf_pem}{intermediate_pem}"), 2)] {
            std::fs::write(&cert_path, chain).unwrap();
            let cached =
                CachedClientCert::from_pem_files(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();
            assert_eq!(
                cached.cert_der().len(),
                count,
                "valid leaf and intermediate must survive"
            );
        }

        std::fs::write(&cert_path, format!("{leaf_pem}{}", malformed_cert_pem())).unwrap();
        let error =
            CachedClientCert::from_pem_files(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap_err();
        assert!(
            matches!(&error, TlsError::FileLoadError { path, detail } if path == cert_path.to_str().unwrap() && detail.contains("member 1")),
            "malformed trailing DER must fail early with path and index: {error}"
        );

        std::fs::write(&cert_path, malformed_cert_pem()).unwrap();
        assert!(
            CachedClientCert::from_pem_files(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).is_err(),
            "malformed leaf must still fail"
        );

        std::fs::write(&cert_path, leaf_pem).unwrap();
        let other_key = gen_test_certs();
        let mismatch =
            CachedClientCert::from_pem_files(cert_path.to_str().unwrap(), other_key.key_path.to_str().unwrap())
                .unwrap_err();
        assert!(
            mismatch.to_string().contains("do not match"),
            "a mismatched key must keep its specific diagnostic: {mismatch}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "prove the full chain authenticates with its included v1 root"
    )]
    fn client_chain_preserves_included_v1_trust_anchor() {
        crate::provider::install();
        let root_key = rcgen::KeyPair::generate().unwrap();
        let root_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        let template = root_params.self_signed(&root_key).unwrap();
        let root = v1_root(&template, &root_key);
        let root_der = rustls::pki_types::CertificateDer::from(root.to_der().unwrap());
        assert_eq!(root.version(), 0, "the fixture must be an X.509 v1 root");
        assert!(
            rustls::server::ParsedCertificate::try_from(&root_der).is_err(),
            "end-entity parsing must reject the otherwise usable root fixture"
        );
        let issuer = rcgen::Issuer::from_params(&root_params, &root_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["client.example".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let cert_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client-key.pem");
        std::fs::write(
            &cert_path,
            format!("{}{}", leaf.pem(), certificate_pem(root_der.as_ref())),
        )
        .unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        let cached = CachedClientCert::from_pem_files(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
            .expect("a valid client chain may include its v1 trust anchor");
        assert_eq!(cached.cert_der().len(), 2, "the full chain must be preserved");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root_der).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .unwrap();
        let chain = cached
            .cert_der()
            .iter()
            .map(|der| rustls::pki_types::CertificateDer::from(der.as_slice()))
            .collect::<Vec<_>>();
        verifier
            .verify_client_cert(&chain[0], &chain[1..], rustls::pki_types::UnixTime::now())
            .expect("the unchanged client chain must authenticate against its v1 trust anchor");
    }

    #[test]
    #[cfg(feature = "config-reload")]
    fn hot_reload_branch_rejects_an_unvalidated_config_before_the_registry() {
        let pair = gen_test_certs();
        let tls = crate::ClusterTls {
            client_cert: Some(crate::CertKeyPair {
                cert_path: pair.cert_path.to_str().unwrap().to_owned(),
                default: false,
                key_path: pair.key_path.to_str().unwrap().to_owned(),
                // `server_names` is a listener-only selector; a cluster
                // client cert carrying it never passes validation.
                server_names: vec!["api.example.com".to_owned()],
            }),
            hot_reload: true,
            ..crate::ClusterTls::default()
        };
        assert!(
            matches!(
                CachedClusterTls::try_from_config(&tls),
                Err(TlsError::ClusterClientCertSelectors)
            ),
            "a programmatically built hot-reload config must fail closed before acquire"
        );
    }

    #[test]
    fn cached_cluster_tls_no_certs() {
        let tls = crate::ClusterTls::default();
        let cached = CachedClusterTls::try_from_config(&tls).expect("default tls should succeed");
        assert!(cached.ca().is_none(), "no CA should be cached");
        assert!(cached.client_cert().is_none(), "no client cert should be cached");
        assert!(cached.verify(), "verify should default to true");
    }

    #[test]
    fn cached_cluster_tls_with_ca() {
        let ca = gen_ca_file();
        let tls = crate::ClusterTls {
            ca: Some(crate::CaConfig {
                ca_path: ca.ca_path.to_str().unwrap().to_owned(),
                crl_paths: Vec::new(),
            }),
            ..crate::ClusterTls::default()
        };
        let cached = CachedClusterTls::try_from_config(&tls).expect("tls with CA should succeed");
        assert!(cached.ca().is_some(), "CA should be cached");
        assert_eq!(cached.ca().unwrap().der_certs().len(), 1, "should cache one CA cert");
    }

    #[test]
    fn cached_cluster_tls_with_client_cert() {
        let pair = gen_test_certs();
        let tls = crate::ClusterTls {
            client_cert: Some(crate::CertKeyPair {
                cert_path: pair.cert_path.to_str().unwrap().to_owned(),
                default: false,
                key_path: pair.key_path.to_str().unwrap().to_owned(),
                server_names: Vec::new(),
            }),
            ..crate::ClusterTls::default()
        };
        let cached = CachedClusterTls::try_from_config(&tls).expect("tls with client cert should succeed");
        assert!(cached.client_cert().is_some(), "client cert should be cached");
    }

    #[test]
    fn cached_cluster_tls_sni_accessors() {
        let tls = crate::ClusterTls {
            sni: Some("api.example.com".to_owned()),
            ..crate::ClusterTls::default()
        };
        let cached = CachedClusterTls::try_from_config(&tls).unwrap();
        assert_eq!(cached.sni(), Some("api.example.com"), "sni should match");
    }

    #[test]
    fn cached_cluster_tls_set_sni() {
        let tls = crate::ClusterTls::default();
        let mut cached = CachedClusterTls::try_from_config(&tls).unwrap();
        assert!(cached.sni().is_none(), "sni should start as None");
        cached.set_sni("new.example.com".to_owned());
        assert_eq!(cached.sni(), Some("new.example.com"), "sni should be updated");
    }

    #[test]
    fn cached_cluster_tls_verify_disabled() {
        let tls = crate::ClusterTls {
            verify: false,
            ..crate::ClusterTls::default()
        };
        let cached = CachedClusterTls::try_from_config(&tls).unwrap();
        assert!(!cached.verify(), "verify should be false");
    }

    #[test]
    fn cached_cluster_tls_invalid_ca_path_fails() {
        let tls = crate::ClusterTls {
            ca: Some(crate::CaConfig {
                ca_path: "/nonexistent/ca.pem".to_owned(),
                crl_paths: Vec::new(),
            }),
            ..crate::ClusterTls::default()
        };
        assert!(
            CachedClusterTls::try_from_config(&tls).is_err(),
            "invalid CA path should fail"
        );
    }

    #[test]
    fn cached_cluster_tls_invalid_client_cert_fails() {
        let tls = crate::ClusterTls {
            client_cert: Some(crate::CertKeyPair {
                cert_path: "/nonexistent/cert.pem".to_owned(),
                default: false,
                key_path: "/nonexistent/key.pem".to_owned(),
                server_names: Vec::new(),
            }),
            ..crate::ClusterTls::default()
        };
        assert!(
            CachedClusterTls::try_from_config(&tls).is_err(),
            "invalid client cert path should fail"
        );
    }

    #[test]
    fn converted_slot_initializes_once() {
        let cached = CachedCaCerts::new(vec![vec![1, 2, 3]]);
        let mut calls = 0_u32;
        let first = *cached
            .converted_or_init(|| {
                calls += 1;
                42_u64
            })
            .unwrap();
        let second = *cached.converted_or_init(|| 99_u64).unwrap();
        assert_eq!(calls, 1, "conversion must run exactly once");
        assert_eq!(first, 42, "first call stores the converted value");
        assert_eq!(second, 42, "second call returns the memoized value");
    }

    #[test]
    fn converted_slot_type_mismatch_returns_none() {
        let cached = CachedCaCerts::new(vec![vec![1]]);
        let _stored = cached.converted_or_init(|| 1_u64);
        assert!(
            cached.converted_or_init(|| "other".to_owned()).is_none(),
            "a mismatched type must not observe the stored value"
        );
    }

    #[test]
    fn converted_slot_clone_starts_empty() {
        let cached = CachedCaCerts::new(vec![vec![1]]);
        let _stored = cached.converted_or_init(|| 7_u64);
        let cloned = cached.clone();
        let value = *cloned.converted_or_init(|| 8_u64).unwrap();
        assert_eq!(value, 8, "clones must not share the memoized conversion");
    }

    #[test]
    fn client_cert_converted_slot_initializes_once() {
        let cached = CachedClientCert::new(vec![vec![1]], Zeroizing::new(vec![2]));
        let first = *cached.converted_or_init(|| 5_u64).unwrap();
        let second = *cached.converted_or_init(|| 6_u64).unwrap();
        assert_eq!(first, second, "client cert conversion must be memoized");
    }

    #[test]
    fn cached_ca_clone() {
        let cached = CachedCaCerts::new(vec![vec![1, 2, 3]]);
        let cloned = cached.clone();
        assert_eq!(cached.der_certs(), cloned.der_certs(), "cloned CA certs should match");
    }

    #[test]
    fn cached_client_cert_debug_redacts_key() {
        let cert_der = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let key_der = [0xCA, 0xFE, 0xBA, 0xBE];
        let cached = CachedClientCert::new(vec![cert_der], Zeroizing::new(key_der.to_vec()));
        let debug = format!("{cached:?}");
        assert!(debug.contains("REDACTED"), "Debug output should redact the key");
        assert!(debug.contains("cert_count"), "Debug output should retain cert metadata");
        assert!(!debug.contains("222"), "Debug output must not contain cert DER bytes");
        assert!(!debug.contains("202"), "Debug output must not contain key bytes");
        assert!(!debug.contains("254"), "Debug output must not contain key bytes");
        assert!(!debug.contains("186"), "Debug output must not contain key bytes");
    }

    #[test]
    fn cached_cluster_tls_debug_redacts_client_key() {
        let key_der = [250, 251, 252];
        let client_cert = CachedClientCert::new(vec![vec![10]], Zeroizing::new(key_der.to_vec()));
        let cached = CachedClusterTls {
            ca: None,
            client_cert: Some(Material::Static(Arc::new(client_cert))),
            sni: Some(Arc::from("api.example.com")),
            verify: true,
        };

        let debug = format!("{cached:?}");
        assert!(debug.contains("REDACTED"), "Debug output should redact the client key");
        assert!(!debug.contains("250"), "Debug output must not contain key bytes");
        assert!(!debug.contains("251"), "Debug output must not contain key bytes");
        assert!(!debug.contains("252"), "Debug output must not contain key bytes");
    }

    #[test]
    fn cached_client_cert_clone() {
        let cached = CachedClientCert::new(vec![vec![10]], Zeroizing::new(vec![20]));
        let cloned = cached.clone();
        assert_eq!(cached.cert_der(), cloned.cert_der(), "cloned cert DER should match");
        assert_eq!(cached.key_der(), cloned.key_der(), "cloned key DER should match");
    }

    #[test]
    fn cached_cluster_tls_clone_preserves_arc() {
        let ca = gen_ca_file();
        let tls = crate::ClusterTls {
            ca: Some(crate::CaConfig {
                ca_path: ca.ca_path.to_str().unwrap().to_owned(),
                crl_paths: Vec::new(),
            }),
            ..crate::ClusterTls::default()
        };
        let cached = CachedClusterTls::try_from_config(&tls).unwrap();
        let cloned = cached.clone();
        assert!(
            Arc::ptr_eq(cached.ca().as_ref().unwrap(), cloned.ca().as_ref().unwrap()),
            "cloned CachedClusterTls should share CA Arc"
        );
    }

    /// Encode non-X.509 bytes as a well-formed certificate PEM block.
    fn malformed_cert_pem() -> String {
        "-----BEGIN CERTIFICATE-----\nbm90LXg1MDk=\n-----END CERTIFICATE-----\n".to_owned()
    }

    /// PEM-encode mutated fixture bytes without reparsing or repairing them.
    fn certificate_pem(der: &[u8]) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            openssl::base64::encode_block(der)
        )
    }

    /// Preserve the issuer name and key while creating a genuine extension-free v1 root.
    fn v1_root(template: &rcgen::Certificate, key: &rcgen::KeyPair) -> openssl::x509::X509 {
        let template = openssl::x509::X509::from_der(template.der()).unwrap();
        let key = openssl::pkey::PKey::private_key_from_der(&key.serialize_der()).unwrap();
        let mut root = openssl::x509::X509::builder().unwrap();
        root.set_version(0).unwrap();
        root.set_serial_number(template.serial_number()).unwrap();
        root.set_subject_name(template.subject_name()).unwrap();
        root.set_issuer_name(template.subject_name()).unwrap();
        root.set_pubkey(&key).unwrap();
        root.set_not_before(template.not_before()).unwrap();
        root.set_not_after(template.not_after()).unwrap();
        root.sign(&key, openssl::hash::MessageDigest::sha256()).unwrap();
        root.build()
    }

    /// Generate a client leaf signed by a real intermediate CA.
    fn intermediate_chain() -> (String, String, String) {
        let root_key = rcgen::KeyPair::generate().unwrap();
        let mut root_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root_issuer = rcgen::Issuer::from_params(&root_params, &root_key);

        let intermediate_key = rcgen::KeyPair::generate().unwrap();
        let mut intermediate_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        intermediate_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let intermediate = intermediate_params.signed_by(&intermediate_key, &root_issuer).unwrap();
        let intermediate_issuer = rcgen::Issuer::from_params(&intermediate_params, &intermediate_key);

        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &intermediate_issuer).unwrap();
        (leaf.pem(), intermediate.pem(), leaf_key.serialize_pem())
    }
}
