use super::ClientSimulator;
use crate::utils::network::Target;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::x509::{X509, X509NameBuilder};

fn self_signed_certificate(key: &PKey<Private>) -> Vec<u8> {
    let mut name = X509NameBuilder::new().expect("certificate name builder should initialize");
    name.append_entry_by_text("CN", "coverage.example.test")
        .expect("certificate name should be valid");
    let name = name.build();
    let mut certificate = X509::builder().expect("certificate builder should initialize");
    certificate
        .set_subject_name(&name)
        .expect("certificate subject should be set");
    certificate
        .set_issuer_name(&name)
        .expect("certificate issuer should be set");
    certificate
        .set_pubkey(key)
        .expect("certificate public key should be set");
    certificate
        .set_not_before(openssl::asn1::Asn1Time::days_from_now(0).unwrap().as_ref())
        .expect("certificate start should be set");
    certificate
        .set_not_after(openssl::asn1::Asn1Time::days_from_now(1).unwrap().as_ref())
        .expect("certificate expiry should be set");
    certificate
        .sign(key, MessageDigest::sha256())
        .expect("certificate should be signed");
    certificate
        .build()
        .to_der()
        .expect("certificate should serialize")
}

#[tokio::test]
async fn popular_client_simulation_visits_profiles_without_network_access() {
    let target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };

    let results = ClientSimulator::new(target)
        .simulate_popular_clients()
        .await
        .expect("bundled client database should load");

    assert!(
        !results.is_empty(),
        "the bundled database should include popular families"
    );
    assert!(results.iter().all(|result| !result.success));
    assert!(results.iter().all(|result| {
        result
            .error
            .as_deref()
            .is_some_and(|error| error.contains("No socket addresses"))
    }));
}

#[tokio::test]
async fn absent_popular_client_profile_is_skipped() {
    let target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };

    let result = ClientSimulator::new(target)
        .simulate_optional_client(None)
        .await;

    assert!(result.is_none());
}

#[test]
fn certificate_key_parser_falls_back_when_rsa_public_key_der_is_invalid() {
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(1024).unwrap()).unwrap();
    let mut der = self_signed_certificate(&key);
    let rsa_oid = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    let oid_end = der
        .windows(rsa_oid.len())
        .position(|window| window == rsa_oid)
        .expect("RSA algorithm OID should exist")
        + rsa_oid.len();
    let null_end = oid_end
        + der[oid_end..]
            .windows(2)
            .position(|window| window == [0x05, 0x00])
            .expect("RSA algorithm parameters should contain NULL")
        + 2;
    let bit_string_tag = null_end;
    assert_eq!(der[bit_string_tag], 0x03);
    let length_offset = bit_string_tag + 1;
    let first_length_byte = der[length_offset];
    let (length_width, content_length) = if first_length_byte & 0x80 == 0 {
        (1, usize::from(first_length_byte))
    } else {
        let length_width = usize::from(first_length_byte & 0x7f);
        let mut content_length = 0usize;
        for byte in &der[length_offset + 1..length_offset + 1 + length_width] {
            content_length = (content_length << 8) | usize::from(*byte);
        }
        (1 + length_width, content_length)
    };
    let content_offset = length_offset + length_width;
    let rsa_key_offset = content_offset + 1;
    assert_eq!(
        der[rsa_key_offset], 0x30,
        "RSA key should use a DER sequence"
    );
    der[rsa_key_offset] = 0xff;

    let cert_der = rustls_pki_types::CertificateDer::from(der);
    let fallback_bits = (content_length - 1) * 8;
    assert_eq!(
        ClientSimulator::extract_certificate_info(&cert_der).as_deref(),
        Some(format!("RSA {fallback_bits} (SHA256)").as_str())
    );
}

#[test]
fn certificate_key_parser_reports_and_logs_unknown_ec_curve_size() {
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP224R1).unwrap();
    let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(self_signed_certificate(&key));
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(std::io::sink)
        .finish();

    let result = crate::test_tracing::with_subscriber(subscriber, || {
        ClientSimulator::extract_certificate_info(&cert_der)
    });

    assert_eq!(result.as_deref(), Some("ECDSA unknown curve (SHA256)"));
}
