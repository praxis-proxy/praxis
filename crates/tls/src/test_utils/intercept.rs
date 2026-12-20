// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Interception CAs for tests and benchmarks, generated with OpenSSL so any
//! key type, RSA included, can be chosen.

use std::{path::Path, time::SystemTime};

use openssl::{
    asn1::{Asn1Object, Asn1OctetString, Asn1Time, Asn1Type},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{
        X509, X509Builder, X509Extension, X509NameBuilder, X509NameRef, X509Ref,
        extension::{AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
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
    /// Not a defect to RFC 5280: no `keyUsage`, which strict verifiers reject.
    NoKeyUsage,
    /// Expired yesterday.
    Expired,
    /// Valid from tomorrow.
    NotYetValid,
    /// No subject key identifier.
    NoKeyId,
    /// An extended key usage of `clientAuth` only.
    ClientAuthOnly,
    /// An extended key usage of `anyExtendedKeyUsage` only, which rustls
    /// clients reject.
    AnyEkuOnly,
    /// Two `keyUsage` extensions, which X.509 forbids.
    DuplicateKeyUsage,
    /// Expires in ten days.
    ExpiresSoon,
    /// A path length of 0: no CA may sit below it.
    PathLenZero,
    /// Not a defect: name constraints permitting `example.com` and
    /// 10.0.0.0/8, and excluding `blocked.example.com`.
    NameConstrained,
    /// Not a defect: name constraints permitting only subjects under
    /// `O=Praxis Test`, a `directoryName` subtree.
    DirectoryConstrained,
    /// A critical extension that no verifier recognizes.
    UnknownCriticalExtension,
    /// Not a defect: for a rollover CA, its issuer's common name as a
    /// `PrintableString` rather than a `UTF8String`, which still names the
    /// same CA (RFC 5280 Section 7.1).
    PrintableSubject,
    /// Signed with SHA-1, which clients refuse below the certificate they trust.
    Sha1Signature,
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
    let cert = build_ca(&key, flaw, None);
    let pem = cert.to_pem().expect("cert PEM");
    write_ca(cert, key, &pem)
}

/// Generate an intermediate interception CA signed by `issuer`. Its PEM
/// file holds the intermediate, then the issuer.
///
/// # Panics
///
/// Panics if OpenSSL or the temp dir fails.
pub fn gen_intermediate_ca(key_type: TestCaKey, issuer: &TestInterceptCa) -> TestInterceptCa {
    let key = gen_key(key_type);
    let cert = build_ca(&key, TestCaFlaw::None, Some(issuer));
    let mut pem = cert.to_pem().expect("cert PEM");
    pem.extend(issuer.cert.to_pem().expect("issuer PEM"));
    write_ca(cert, key, &pem)
}

/// Generate a key-rollover CA: a new key under `issuer`'s own name, signed
/// by `issuer`, with the given flaw. Its PEM file holds the rollover CA,
/// then the issuer.
///
/// # Panics
///
/// Panics if OpenSSL or the temp dir fails.
pub fn gen_rollover_ca(key_type: TestCaKey, flaw: TestCaFlaw, issuer: &TestInterceptCa) -> TestInterceptCa {
    let key = gen_key(key_type);
    let name = if flaw == TestCaFlaw::PrintableSubject {
        let common_name = issuer
            .cert
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .unwrap();
        let mut printable = X509NameBuilder::new().unwrap();
        printable
            .append_entry_by_nid_with_type(
                Nid::COMMONNAME,
                &common_name.data().to_string().unwrap(),
                Asn1Type::PRINTABLESTRING,
            )
            .unwrap();
        printable.build()
    } else {
        issuer.cert.subject_name().to_owned().unwrap()
    };
    let cert = build_named_ca(&key, &name, flaw, Some(issuer));
    let mut pem = cert.to_pem().expect("cert PEM");
    pem.extend(issuer.cert.to_pem().expect("issuer PEM"));
    write_ca(cert, key, &pem)
}

/// Write the CA's certificate PEM and key to a new temp dir.
fn write_ca(cert: X509, key: PKey<Private>, cert_pem: &[u8]) -> TestInterceptCa {
    let temp_dir = tempfile::TempDir::new().expect("tempdir");
    let cert_path = temp_dir.path().join("ca.crt");
    let key_path = temp_dir.path().join("ca.key");
    std::fs::write(&cert_path, cert_pem).expect("write cert");
    write_key(&key_path, &key.private_key_to_pem_pkcs8().expect("key PEM"));
    TestInterceptCa {
        cert_path: cert_path.to_str().expect("utf-8 path").to_owned(),
        key_path: key_path.to_str().expect("utf-8 path").to_owned(),
        temp_dir,
        cert,
        key,
    }
}

/// Write a private key PEM, readable by its owner only on Unix.
///
/// # Panics
///
/// Panics if the file can't be written.
pub fn write_key(path: &Path, pem: &[u8]) {
    std::fs::write(path, pem).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod key");
    }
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

/// Build a CA certificate for `key`, signed by `issuer` or self-signed.
fn build_ca(key: &PKey<Private>, flaw: TestCaFlaw, issuer: Option<&TestInterceptCa>) -> X509 {
    let common_name = issuer.map_or("Praxis Test Interception CA", |_| "Praxis Test Intermediate CA");
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, common_name).unwrap();
    build_named_ca(key, &name.build(), flaw, issuer)
}

/// Build a CA certificate named `name` for `key`, signed by `issuer` or
/// self-signed.
fn build_named_ca(key: &PKey<Private>, name: &X509NameRef, flaw: TestCaFlaw, issuer: Option<&TestInterceptCa>) -> X509 {
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(issuer.map_or(1, |_| 2))
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(name).unwrap();
    builder
        .set_issuer_name(issuer.map_or(name, |issuer| issuer.cert.subject_name()))
        .unwrap();
    builder.set_pubkey(key).unwrap();
    set_validity(&mut builder, flaw);
    add_ca_extensions(&mut builder, flaw, issuer.map(|issuer| &*issuer.cert));
    let digest = if flaw == TestCaFlaw::Sha1Signature {
        MessageDigest::sha1()
    } else {
        MessageDigest::sha256()
    };
    builder.sign(issuer.map_or(key, |issuer| &issuer.key), digest).unwrap();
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
        TestCaFlaw::ExpiresSoon => (-1, 10),
        TestCaFlaw::None
        | TestCaFlaw::NotCa
        | TestCaFlaw::NoKeyCertSign
        | TestCaFlaw::NoKeyUsage
        | TestCaFlaw::NoKeyId
        | TestCaFlaw::ClientAuthOnly
        | TestCaFlaw::AnyEkuOnly
        | TestCaFlaw::DuplicateKeyUsage
        | TestCaFlaw::PathLenZero
        | TestCaFlaw::NameConstrained
        | TestCaFlaw::DirectoryConstrained
        | TestCaFlaw::UnknownCriticalExtension
        | TestCaFlaw::PrintableSubject
        | TestCaFlaw::Sha1Signature => (-1, 365),
    };
    let not_before = Asn1Time::from_unix(now.saturating_add(DAY_SECS.saturating_mul(from_days))).unwrap();
    let not_after = Asn1Time::from_unix(now.saturating_add(DAY_SECS.saturating_mul(to_days))).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();
}

/// A CA's basic constraints, key usage and key identifiers, with the
/// requested flaw.
fn add_ca_extensions(builder: &mut X509Builder, flaw: TestCaFlaw, issuer: Option<&X509Ref>) {
    add_usage(builder, flaw);
    add_key_ids(builder, flaw, issuer);
    if flaw == TestCaFlaw::UnknownCriticalExtension {
        let oid = Asn1Object::from_str("1.3.6.1.4.1.55555.1").unwrap();
        let null = Asn1OctetString::new_from_bytes(&[0x05, 0x00]).unwrap();
        builder
            .append_extension(X509Extension::new_from_der(&oid, true, &null).unwrap())
            .unwrap();
    }
}

/// A CA's basic constraints and key usages, with the requested flaw.
fn add_usage(builder: &mut X509Builder, flaw: TestCaFlaw) {
    let mut constraints = BasicConstraints::new();
    constraints.critical();
    if flaw != TestCaFlaw::NotCa {
        constraints.ca();
    }
    if flaw == TestCaFlaw::PathLenZero {
        constraints.pathlen(0);
    }
    builder.append_extension(constraints.build().unwrap()).unwrap();
    if let Some(names) = name_constraints(flaw) {
        builder.append_extension(names).unwrap();
    }
    let mut usage = KeyUsage::new();
    usage.critical();
    if flaw == TestCaFlaw::NoKeyCertSign {
        usage.digital_signature();
    } else {
        usage.key_cert_sign().crl_sign();
    }
    if flaw != TestCaFlaw::NoKeyUsage {
        builder.append_extension(usage.build().unwrap()).unwrap();
    }
    if flaw == TestCaFlaw::DuplicateKeyUsage {
        builder.append_extension(usage.build().unwrap()).unwrap();
    }
    add_extended_usage(builder, flaw);
}

/// An extended key usage of `clientAuth` or `anyExtendedKeyUsage` alone,
/// for the flaws that call for one.
fn add_extended_usage(builder: &mut X509Builder, flaw: TestCaFlaw) {
    let mut extended = ExtendedKeyUsage::new();
    if flaw == TestCaFlaw::ClientAuthOnly {
        extended.client_auth();
    } else if flaw == TestCaFlaw::AnyEkuOnly {
        extended.other("anyExtendedKeyUsage");
    } else {
        return;
    }
    builder.append_extension(extended.build().unwrap()).unwrap();
}

/// A subject key identifier unless the flaw drops it, and an authority key
/// identifier naming the issuer, if there is one.
fn add_key_ids(builder: &mut X509Builder, flaw: TestCaFlaw, issuer: Option<&X509Ref>) {
    if flaw != TestCaFlaw::NoKeyId {
        let key_id = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(key_id).unwrap();
    }
    if let Some(issuer) = issuer {
        let authority_key_id = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(issuer), None))
            .unwrap();
        builder.append_extension(authority_key_id).unwrap();
    }
}

/// The critical name constraints of a flaw that has them, encoded by hand:
/// the openssl crate has no builder for them.
fn name_constraints(flaw: TestCaFlaw) -> Option<X509Extension> {
    let subtree = |tag: u8, base: &[u8]| der(0x30, &der(tag, base));
    let trees = if flaw == TestCaFlaw::NameConstrained {
        let permitted = [
            subtree(0x82, b"example.com"),
            subtree(0x87, &[10, 0, 0, 0, 255, 0, 0, 0]),
        ]
        .concat();
        [der(0xA0, &permitted), der(0xA1, &subtree(0x82, b"blocked.example.com"))].concat()
    } else if flaw == TestCaFlaw::DirectoryConstrained {
        let mut organization = X509NameBuilder::new().unwrap();
        organization
            .append_entry_by_nid(Nid::ORGANIZATIONNAME, "Praxis Test")
            .unwrap();
        der(0xA0, &subtree(0xA4, &organization.build().to_der().unwrap()))
    } else {
        return None;
    };
    let oid = Asn1Object::from_str("2.5.29.30").unwrap();
    let value = Asn1OctetString::new_from_bytes(&der(0x30, &trees)).unwrap();
    Some(X509Extension::new_from_der(&oid, true, &value).unwrap())
}

/// A DER element with a short-form length.
fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let length = u8::try_from(body.len()).ok().filter(|length| *length < 0x80).unwrap();
    [&[tag, length], body].concat()
}
