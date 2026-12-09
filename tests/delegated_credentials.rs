use cipherrun::certificates::advanced::{
    DelegatedCredentialRole, analyze_delegated_credential_tls_transcript,
};
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer};
use openssl::x509::{X509Builder, X509NameBuilder};

fn push_u24(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u32).to_be_bytes()[1..]);
}

fn certificate_transcript(certificate_der: &[u8], extension: &[u8]) -> Vec<u8> {
    let mut entry = Vec::new();
    push_u24(&mut entry, certificate_der.len());
    entry.extend_from_slice(certificate_der);
    let mut extensions = 34u16.to_be_bytes().to_vec();
    extensions.extend_from_slice(&(extension.len() as u16).to_be_bytes());
    extensions.extend_from_slice(extension);
    entry.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    entry.extend_from_slice(&extensions);

    let mut body = vec![0];
    push_u24(&mut body, entry.len());
    body.extend_from_slice(&entry);
    let mut message = vec![11];
    push_u24(&mut message, body.len());
    message.extend_from_slice(&body);

    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&(message.len() as u16).to_be_bytes());
    record.extend_from_slice(&message);
    record
}

fn certificate_and_key() -> (Vec<u8>, PKey<openssl::pkey::Private>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "delegated-credential.example")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (builder.build().to_der().unwrap(), key)
}

fn signed_credential(
    certificate_der: &[u8],
    key: &PKey<openssl::pkey::Private>,
    signature_scheme: u16,
) -> Vec<u8> {
    let mut extension = vec![0, 0, 0, 60, 0x04, 0x03, 0, 0, 3, 1, 2, 3];
    let credential_end = extension.len();
    extension.extend_from_slice(&signature_scheme.to_be_bytes());
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(b"TLS, server delegated credentials");
    signed.push(0);
    signed.extend_from_slice(certificate_der);
    signed.extend_from_slice(&extension[..credential_end]);
    signed.extend_from_slice(&signature_scheme.to_be_bytes());

    let digest = match signature_scheme {
        0x0401 | 0x0804 => MessageDigest::sha256(),
        _ => unreachable!(),
    };
    let mut signer = Signer::new(digest, key).unwrap();
    if signature_scheme == 0x0804 {
        signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        signer
            .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
            .unwrap();
    }
    signer.update(&signed).unwrap();
    let signature = signer.sign_to_vec().unwrap();
    extension.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    extension.extend_from_slice(&signature);
    extension
}

#[test]
fn tls_record_transcript_verifies_delegated_pkcs1_and_pss_signatures() {
    let (certificate_der, key) = certificate_and_key();
    for scheme in [0x0401, 0x0804] {
        let mut extension = signed_credential(&certificate_der, &key, scheme);
        let transcript = certificate_transcript(&certificate_der, &extension);
        let analysis = analyze_delegated_credential_tls_transcript(
            &transcript,
            DelegatedCredentialRole::Server,
        )
        .unwrap()
        .expect("TLS CertificateEntry should be detected");
        assert_eq!(analysis.signature_verified, Some(true));
        assert_eq!(analysis.status, "verified");

        *extension.last_mut().unwrap() ^= 1;
        let transcript = certificate_transcript(&certificate_der, &extension);
        let analysis = analyze_delegated_credential_tls_transcript(
            &transcript,
            DelegatedCredentialRole::Server,
        )
        .unwrap()
        .expect("tampered TLS CertificateEntry should still parse");
        assert_eq!(analysis.signature_verified, Some(false));
        assert_eq!(analysis.status, "invalid");
    }
}
