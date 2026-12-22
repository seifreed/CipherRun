use chrono::{DateTime, Utc};
use cipherrun::certificates::delegated_credentials::{
    DELEGATION_USAGE_OID, DelegatedCredentialStatus, analyze_delegated_credential,
};
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer};
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};

const NOT_BEFORE: i64 = 1_700_000_000;

fn certificate_and_key() -> (Vec<u8>, PKey<openssl::pkey::Private>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "delegated-credential.example")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(NOT_BEFORE).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    let oid = Asn1Object::from_str(DELEGATION_USAGE_OID).unwrap();
    let null = Asn1OctetString::new_from_bytes(&[0x05, 0x00]).unwrap();
    builder
        .append_extension(X509Extension::new_from_der(&oid, false, &null).unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (builder.build().to_der().unwrap(), key)
}

/// An RFC 9345 credential (one-hour lifetime, ECDSA P-256 key scheme) signed
/// by the leaf key with `signature_scheme`.
fn signed_credential(
    certificate_der: &[u8],
    key: &PKey<openssl::pkey::Private>,
    signature_scheme: u16,
) -> Vec<u8> {
    let mut extension = vec![0, 0, 0x0e, 0x10, 0x04, 0x03, 0, 0, 3, 1, 2, 3];
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(b"TLS, server delegated credentials");
    signed.push(0);
    signed.extend_from_slice(certificate_der);
    signed.extend_from_slice(&extension);
    signed.extend_from_slice(&signature_scheme.to_be_bytes());

    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    if signature_scheme == 0x0804 {
        signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        signer
            .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
            .unwrap();
    }
    signer.update(&signed).unwrap();
    let signature = signer.sign_to_vec().unwrap();
    extension.extend_from_slice(&signature_scheme.to_be_bytes());
    extension.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    extension.extend_from_slice(&signature);
    extension
}

#[test]
fn credentials_signed_with_pkcs1_and_pss_verify_and_tampering_is_rejected() {
    let (certificate_der, key) = certificate_and_key();
    let now = DateTime::<Utc>::from_timestamp(NOT_BEFORE + 60, 0).unwrap();
    for scheme in [0x0401, 0x0804] {
        let mut extension = signed_credential(&certificate_der, &key, scheme);
        let report = analyze_delegated_credential(&certificate_der, &extension, now).unwrap();
        assert_eq!(report.status, DelegatedCredentialStatus::Verified);
        assert_eq!(report.signature_verified, Some(true));
        assert_eq!(report.certificate_allows_delegation, Some(true));

        *extension.last_mut().unwrap() ^= 1;
        let report = analyze_delegated_credential(&certificate_der, &extension, now).unwrap();
        assert_eq!(report.status, DelegatedCredentialStatus::Invalid);
        assert_eq!(report.signature_verified, Some(false));
    }
}

#[test]
fn an_expired_credential_is_rejected() {
    let (certificate_der, key) = certificate_and_key();
    let extension = signed_credential(&certificate_der, &key, 0x0804);
    let later = DateTime::<Utc>::from_timestamp(NOT_BEFORE + 3600, 0).unwrap();
    let report = analyze_delegated_credential(&certificate_der, &extension, later).unwrap();
    assert_eq!(report.status, DelegatedCredentialStatus::Invalid);
    assert!(report.issues.iter().any(|issue| issue.contains("expired")));
}
