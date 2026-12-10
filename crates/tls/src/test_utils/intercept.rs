// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Interception CAs for tests and benchmarks, generated with OpenSSL so any
//! key type, RSA included, can be chosen.

use std::{os::unix::fs::PermissionsExt as _, path::Path, time::SystemTime};

use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{
        X509, X509Builder, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
    },
};

/// Seconds in a day.
const DAY_SECS: i64 = 86_400;

/// The test CA's key.
#[derive(Debug, Clone, Copy)]
pub enum TestCaKey {
    /// EC P-256.
    P256,
    /// EC P-384.
    P384,
    /// EC P-521, which the interception CA refuses.
    P521,
    /// RSA of the given size in bits.
    Rsa(u32),
}

/// A defect to build into the test CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestCaFlaw {
    /// A valid CA: valid from a day ago for a year.
    None,
    /// `basicConstraints` without `CA:TRUE`.
    NotCa,
    /// `keyUsage` without `keyCertSign`.
    NoKeyCertSign,
    /// Expired yesterday.
    Expired,
    /// Valid from tomorrow.
    NotYetValid,
    /// No subject key identifier.
    NoKeyId,
    /// An extended key usage of `clientAuth` only.
    ClientAuthOnly,
}

/// A generated interception CA, as PEM files in a temp dir, the key at mode
/// 0600.
pub struct TestInterceptCa {
    /// Holds the files.
    pub temp_dir: tempfile::TempDir,
    /// The CA certificate PEM.
    pub cert_path: String,
    /// The PKCS#8 private key PEM.
    pub key_path: String,
    /// The CA certificate.
    pub cert: X509,
    /// The CA key.
    pub key: PKey<Private>,
}

/// Generate an interception CA with the given key and flaw.
///
/// # Panics
///
/// Panics if OpenSSL or the temp dir fails.
pub fn gen_intercept_ca(key_type: TestCaKey, flaw: TestCaFlaw) -> TestInterceptCa {
    let key = gen_key(key_type);
    let cert = build_ca(&key, flaw);
    let temp_dir = tempfile::TempDir::new().expect("tempdir");
    let cert_path = temp_dir.path().join("ca.crt");
    let key_path = temp_dir.path().join("ca.key");
    std::fs::write(&cert_path, cert.to_pem().expect("cert PEM")).expect("write cert");
    write_key(&key_path, &key.private_key_to_pem_pkcs8().expect("key PEM"));
    TestInterceptCa {
        cert_path: cert_path.to_str().expect("utf-8 path").to_owned(),
        key_path: key_path.to_str().expect("utf-8 path").to_owned(),
        temp_dir,
        cert,
        key,
    }
}

/// Write a private key PEM readable by its owner only.
///
/// # Panics
///
/// Panics if the file can't be written.
pub fn write_key(path: &Path, pem: &[u8]) {
    std::fs::write(path, pem).expect("write key");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod key");
}

/// Generate a private key of the given type.
fn gen_key(key_type: TestCaKey) -> PKey<Private> {
    let ec = |nid| PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(nid).unwrap()).unwrap()).unwrap();
    match key_type {
        TestCaKey::P256 => ec(Nid::X9_62_PRIME256V1),
        TestCaKey::P384 => ec(Nid::SECP384R1),
        TestCaKey::P521 => ec(Nid::SECP521R1),
        TestCaKey::Rsa(bits) => PKey::from_rsa(Rsa::generate(bits).expect("RSA key")).expect("RSA pkey"),
    }
}

/// Build a self-signed CA certificate for `key`.
fn build_ca(key: &PKey<Private>, flaw: TestCaFlaw) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Praxis Test Interception CA")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(key).unwrap();
    set_validity(&mut builder, flaw);
    add_ca_extensions(&mut builder, flaw);
    builder.sign(key, MessageDigest::sha256()).unwrap();
    builder.build()
}

/// A day ago for a year, or the window the flaw calls for.
fn set_validity(builder: &mut X509Builder, flaw: TestCaFlaw) {
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let (from_days, to_days) = match flaw {
        TestCaFlaw::Expired => (-2, -1),
        TestCaFlaw::NotYetValid => (1, 365),
        TestCaFlaw::None
        | TestCaFlaw::NotCa
        | TestCaFlaw::NoKeyCertSign
        | TestCaFlaw::NoKeyId
        | TestCaFlaw::ClientAuthOnly => (-1, 365),
    };
    let not_before = Asn1Time::from_unix(now.saturating_add(DAY_SECS.saturating_mul(from_days))).unwrap();
    let not_after = Asn1Time::from_unix(now.saturating_add(DAY_SECS.saturating_mul(to_days))).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();
}

/// A CA's basic constraints, key usage and subject key identifier, with the
/// requested flaw.
fn add_ca_extensions(builder: &mut X509Builder, flaw: TestCaFlaw) {
    let mut constraints = BasicConstraints::new();
    constraints.critical();
    if flaw != TestCaFlaw::NotCa {
        constraints.ca();
    }
    builder.append_extension(constraints.build().unwrap()).unwrap();
    let mut usage = KeyUsage::new();
    usage.critical();
    if flaw == TestCaFlaw::NoKeyCertSign {
        usage.digital_signature();
    } else {
        usage.key_cert_sign().crl_sign();
    }
    builder.append_extension(usage.build().unwrap()).unwrap();
    if flaw == TestCaFlaw::ClientAuthOnly {
        let extended = ExtendedKeyUsage::new().client_auth().build().unwrap();
        builder.append_extension(extended).unwrap();
    }
    if flaw != TestCaFlaw::NoKeyId {
        let key_id = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(key_id).unwrap();
    }
}
