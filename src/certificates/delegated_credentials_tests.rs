use super::*;
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use openssl::ssl::{SslAcceptor, SslVersion};
use openssl::x509::extension::KeyUsage;
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};
use std::sync::Arc;

const NOT_BEFORE: i64 = 1_700_000_000;

fn at(offset: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(NOT_BEFORE + offset, 0).unwrap()
}

fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn rsa_key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

struct Leaf {
    key: PKey<Private>,
    delegation_usage: bool,
    key_usage: Option<KeyUsage>,
    duplicate_key_usage: bool,
    not_before: Asn1Time,
}

impl Leaf {
    fn new(key: PKey<Private>) -> Self {
        let mut key_usage = KeyUsage::new();
        key_usage.digital_signature();
        Self {
            key,
            delegation_usage: true,
            key_usage: Some(key_usage),
            duplicate_key_usage: false,
            not_before: Asn1Time::from_unix(NOT_BEFORE).unwrap(),
        }
    }

    fn build(self) -> Vec<u8> {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&self.key).unwrap();
        builder.set_not_before(&self.not_before).unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        if self.delegation_usage {
            let oid = Asn1Object::from_str(DELEGATION_USAGE_OID).unwrap();
            let null = Asn1OctetString::new_from_bytes(&[0x05, 0x00]).unwrap();
            builder
                .append_extension(X509Extension::new_from_der(&oid, false, &null).unwrap())
                .unwrap();
        }
        if let Some(key_usage) = &self.key_usage {
            builder
                .append_extension(key_usage.build().unwrap())
                .unwrap();
            if self.duplicate_key_usage {
                builder
                    .append_extension(key_usage.build().unwrap())
                    .unwrap();
            }
        }
        builder.sign(&self.key, MessageDigest::sha256()).unwrap();
        builder.build().to_der().unwrap()
    }
}

struct Credential {
    valid_time: u32,
    credential_scheme: u16,
    signature_scheme: u16,
}

impl Credential {
    fn ecdsa() -> Self {
        Self {
            valid_time: 3600,
            credential_scheme: 0x0403,
            signature_scheme: 0x0403,
        }
    }

    fn sign(&self, certificate: &[u8], key: &PKey<Private>) -> Vec<u8> {
        let delegated_public_key = ec_key().public_key_to_der().unwrap();
        let mut credential = self.valid_time.to_be_bytes().to_vec();
        credential.extend_from_slice(&self.credential_scheme.to_be_bytes());
        credential.extend_from_slice(&(delegated_public_key.len() as u32).to_be_bytes()[1..]);
        credential.extend_from_slice(&delegated_public_key);

        let mut signed = vec![0x20; 64];
        signed.extend_from_slice(SERVER_CONTEXT);
        signed.push(0);
        signed.extend_from_slice(certificate);
        signed.extend_from_slice(&credential);
        signed.extend_from_slice(&self.signature_scheme.to_be_bytes());
        let digest = digest_for_signature_scheme(self.signature_scheme)
            .unwrap_or_else(MessageDigest::sha256);
        let mut signer = Signer::new(digest, key).unwrap();
        if matches!(self.signature_scheme, 0x0804..=0x0806) {
            signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            signer
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .unwrap();
        }
        signer.update(&signed).unwrap();
        let signature = signer.sign_to_vec().unwrap();

        let mut extension = credential;
        extension.extend_from_slice(&self.signature_scheme.to_be_bytes());
        extension.extend_from_slice(&(signature.len() as u16).to_be_bytes());
        extension.extend_from_slice(&signature);
        extension
    }
}

fn certificate_message(body: &[u8]) -> Vec<u8> {
    let mut message = vec![11];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(body);
    message
}

fn certificate_handshake(certificate: &[u8], extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let mut entry = (certificate.len() as u32).to_be_bytes()[1..].to_vec();
    entry.extend_from_slice(certificate);
    let mut encoded = Vec::new();
    for (extension_type, data) in extensions {
        encoded.extend_from_slice(&extension_type.to_be_bytes());
        encoded.extend_from_slice(&(data.len() as u16).to_be_bytes());
        encoded.extend_from_slice(data);
    }
    entry.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
    entry.extend_from_slice(&encoded);
    let mut body = vec![0];
    body.extend_from_slice(&(entry.len() as u32).to_be_bytes()[1..]);
    body.extend_from_slice(&entry);
    certificate_message(&body)
}

#[test]
fn capture_callback_keeps_only_bounded_incoming_handshake_messages() {
    let capture = HandshakeCapture::default();
    let byte = 0x16u8;
    let buffer = (&byte as *const u8).cast::<c_void>();
    let argument = (&capture as *const HandshakeCapture)
        .cast_mut()
        .cast::<c_void>();
    let null = std::ptr::null_mut();
    unsafe {
        capture_tls_message(1, 0x0304, 22, buffer, 1, null, argument);
        capture_tls_message(0, 0x0304, 21, buffer, 1, null, argument);
        capture_tls_message(0, 0x0304, 22, std::ptr::null(), 1, null, argument);
        capture_tls_message(0, 0x0304, 22, buffer, 1, null, null);
        capture_tls_message(0, 0x0304, 22, buffer, 16 * 1024 * 1024 + 1, null, argument);
        capture_tls_message(0, 0x0304, 22, buffer, 1, null, argument);
    }
    assert_eq!(
        *capture.messages.lock().unwrap(),
        vec![(TLS_1_3_VERSION, vec![byte])]
    );
}

#[test]
fn capture_callback_ignores_a_poisoned_message_lock() {
    let capture = HandshakeCapture::default();
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _messages = capture.messages.lock().unwrap();
        panic!("poison the capture lock for this test");
    }));
    assert!(poisoned.is_err());
    let byte = 0x16u8;
    unsafe {
        capture_tls_message(
            0,
            TLS_1_3_VERSION,
            22,
            (&byte as *const u8).cast::<c_void>(),
            1,
            std::ptr::null_mut(),
            (&capture as *const HandshakeCapture)
                .cast_mut()
                .cast::<c_void>(),
        );
    }
    assert!(capture.messages.is_poisoned());
}

#[test]
fn credential_parser_rejects_invalid_lengths_and_fields() {
    let mut base = vec![0; 16];
    base[8] = 1;
    base[13] = 1;
    let with_time = |mut bytes: Vec<u8>| {
        bytes[0..4].copy_from_slice(&1u32.to_be_bytes());
        bytes
    };
    let mut empty_public_key = with_time(base.clone());
    empty_public_key[8] = 0;
    let mut truncated_before_signature_length = with_time(base.clone());
    truncated_before_signature_length[8] = 10;
    let mut maximum_public_key_length = with_time(base.clone());
    maximum_public_key_length[6..9].copy_from_slice(&[0xff, 0xff, 0xff]);
    let mut empty_signature = with_time(base.clone());
    empty_signature[12..14].copy_from_slice(&0u16.to_be_bytes());
    let mut trailing = with_time(base.clone());
    trailing[12..14].copy_from_slice(&2u16.to_be_bytes());
    trailing.pop();

    for (extension, expected) in [
        (vec![0; 14], "shorter than its fixed-width fields"),
        (base, "valid_time must be greater than zero"),
        (empty_public_key, "public key must not be empty"),
        (
            truncated_before_signature_length,
            "truncated before signature length",
        ),
        (
            maximum_public_key_length,
            "truncated before signature length",
        ),
        (empty_signature, "signature must not be empty"),
        (trailing, "trailing bytes"),
    ] {
        let error = parse_delegated_credential_extension(&extension)
            .err()
            .expect("malformed credentials are rejected");
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn signature_schemes_select_their_digests() {
    for scheme in [
        0x0401, 0x0403, 0x0804, 0x0809, 0x0501, 0x0503, 0x0805, 0x080a, 0x0601, 0x0603, 0x0806,
        0x080b,
    ] {
        assert!(digest_for_signature_scheme(scheme).is_some(), "{scheme:#x}");
    }
    assert!(digest_for_signature_scheme(0x0807).is_none());
}

#[test]
fn certificate_message_parser_rejects_malformed_entries() {
    for (message, expected) in [
        (vec![12, 0, 0, 0], "expected a TLS Certificate"),
        (vec![11, 0, 0, 2, 0], "length does not match payload"),
        (vec![11, 0, 0, 0], "missing request context"),
        (
            certificate_message(&[0]),
            "truncated before certificate list",
        ),
        (
            certificate_message(&[0, 0, 0, 1]),
            "list length does not match payload",
        ),
        (certificate_message(&[0, 0, 0, 0]), "list is empty"),
        (
            certificate_message(&[0, 0, 0, 4, 0, 0, 1, 0]),
            "truncated before extensions",
        ),
        (
            certificate_message(&[0, 0, 0, 10, 0, 0, 0, 0, 5, 0, 1, 0, 2, 0xff]),
            "extension data is truncated",
        ),
        (
            certificate_message(&[0, 0, 0, 6, 0, 0, 0, 0, 1, 0xaa]),
            "extension is truncated before its length",
        ),
        (
            certificate_message(&[0, 0, 0, 6, 0, 0, 0, 0, 9, 0xaa]),
            "extensions are truncated",
        ),
    ] {
        let error = parse_leaf_certificate_entry(&message)
            .expect_err("malformed Certificate messages are rejected");
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn certificate_message_parser_returns_the_leaf_credential_only() {
    let message = certificate_handshake(b"leaf", &[(5, b"ocsp"), (34, b"dc")]);
    assert_eq!(
        parse_leaf_certificate_entry(&message).unwrap(),
        (b"leaf".to_vec(), Some(b"dc".to_vec()))
    );
    let message = certificate_handshake(b"leaf", &[(5, b"ocsp")]);
    assert_eq!(
        parse_leaf_certificate_entry(&message).unwrap(),
        (b"leaf".to_vec(), None)
    );
}

#[test]
fn a_valid_ecdsa_credential_is_verified() {
    let key = ec_key();
    let certificate = Leaf::new(key.clone()).build();
    let extension = Credential::ecdsa().sign(&certificate, &key);

    let report = analyze_delegated_credential(&certificate, &extension, at(60)).unwrap();

    assert_eq!(report.status, DelegatedCredentialStatus::Verified);
    assert!(report.issues.is_empty(), "{:?}", report.issues);
    assert_eq!(report.certificate_allows_delegation, Some(true));
    assert_eq!(report.certificate_digital_signature, Some(true));
    assert_eq!(report.valid_time_seconds, Some(3600));
    assert_eq!(report.expires_at, Some(at(3600)));
    assert_eq!(report.credential_scheme, Some(0x0403));
    assert_eq!(report.signature_scheme, Some(0x0403));
    assert_eq!(report.signature_verified, Some(true));
    assert!(report.details.contains("ecdsa_secp256r1_sha256 (0x0403)"));
}

#[test]
fn a_valid_rsa_pss_credential_without_key_usage_is_verified() {
    let key = rsa_key();
    let mut leaf = Leaf::new(key.clone());
    leaf.key_usage = None;
    let certificate = leaf.build();
    let credential = Credential {
        signature_scheme: 0x0804,
        ..Credential::ecdsa()
    };

    let report =
        analyze_delegated_credential(&certificate, &credential.sign(&certificate, &key), at(60))
            .unwrap();

    assert_eq!(report.status, DelegatedCredentialStatus::Verified);
    assert_eq!(report.certificate_digital_signature, Some(true));
}

#[test]
fn credentials_a_client_must_reject_are_invalid() {
    let key = ec_key();
    let issue_for = |leaf: Leaf, credential: Credential, now: DateTime<Utc>| {
        let certificate = leaf.build();
        let report =
            analyze_delegated_credential(&certificate, &credential.sign(&certificate, &key), now)
                .unwrap();
        assert_eq!(report.status, DelegatedCredentialStatus::Invalid);
        report.issues.join("; ")
    };

    let mut leaf = Leaf::new(key.clone());
    leaf.delegation_usage = false;
    assert!(issue_for(leaf, Credential::ecdsa(), at(60)).contains("DelegationUsage"));

    let mut leaf = Leaf::new(key.clone());
    let mut key_usage = KeyUsage::new();
    key_usage.key_encipherment();
    leaf.key_usage = Some(key_usage);
    assert!(issue_for(leaf, Credential::ecdsa(), at(60)).contains("digitalSignature"));

    let mut leaf = Leaf::new(key.clone());
    leaf.duplicate_key_usage = true;
    assert!(issue_for(leaf, Credential::ecdsa(), at(60)).contains("digitalSignature"));

    assert!(issue_for(Leaf::new(key.clone()), Credential::ecdsa(), at(3600)).contains("expired"));

    let long_lived = Credential {
        valid_time: 8 * 24 * 3600,
        ..Credential::ecdsa()
    };
    assert!(issue_for(Leaf::new(key.clone()), long_lived, at(60)).contains("7-day maximum"));

    let not_offered = Credential {
        credential_scheme: 0x0401,
        ..Credential::ecdsa()
    };
    assert!(
        issue_for(Leaf::new(key.clone()), not_offered, at(60))
            .contains("rsa_pkcs1_sha256 (0x0401) was not offered")
    );
}

#[test]
fn a_credential_signed_by_another_key_is_invalid() {
    let key = ec_key();
    let certificate = Leaf::new(key).build();
    let extension = Credential::ecdsa().sign(&certificate, &ec_key());

    let report = analyze_delegated_credential(&certificate, &extension, at(60)).unwrap();

    assert_eq!(report.status, DelegatedCredentialStatus::Invalid);
    assert_eq!(report.signature_verified, Some(false));
    assert!(report.issues[0].contains("does not verify"));
}

#[test]
fn a_signature_of_the_wrong_shape_is_invalid() {
    let key = ec_key();
    let certificate = Leaf::new(key.clone()).build();
    let mut extension = Credential::ecdsa().sign(&certificate, &key);
    // Replace the ECDSA DER signature with bytes that are not DER at all.
    let signature_length_at = 9 + read_u24(&extension, 6) + 2;
    extension.truncate(signature_length_at);
    extension.extend_from_slice(&[0, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);

    let report = analyze_delegated_credential(&certificate, &extension, at(60)).unwrap();

    assert_eq!(report.signature_verified, Some(false));
    assert_eq!(report.status, DelegatedCredentialStatus::Invalid);
}

#[test]
fn a_verifier_error_counts_as_a_failed_signature() {
    assert!(!malformed_signature(openssl::error::ErrorStack::get()));
}

#[test]
fn an_unsupported_signature_scheme_is_reported_unverified() {
    let key = ec_key();
    let certificate = Leaf::new(key.clone()).build();
    let credential = Credential {
        signature_scheme: 0x0807,
        ..Credential::ecdsa()
    };

    let report =
        analyze_delegated_credential(&certificate, &credential.sign(&certificate, &key), at(60))
            .unwrap();

    assert_eq!(report.status, DelegatedCredentialStatus::Unverified);
    assert_eq!(report.signature_verified, None);
    assert!(report.details.contains("ed25519 (0x0807)"));
}

#[test]
fn a_malformed_credential_and_certificate_are_reported() {
    let certificate = Leaf::new(ec_key()).build();
    let report = analyze_delegated_credential(&certificate, &[0; 3], at(60)).unwrap();
    assert_eq!(report.status, DelegatedCredentialStatus::Invalid);
    assert!(report.details.contains("malformed"));
    assert!(report.issues[0].contains("shorter"));

    let error = analyze_delegated_credential(b"not a certificate", &[0; 3], at(60))
        .expect_err("garbage certificates are rejected");
    assert!(error.to_string().contains("Invalid leaf certificate"));
}

#[test]
fn a_certificate_openssl_cannot_load_is_an_error() {
    // x509-parser accepts this certificate, but its EC public key point is not
    // on the curve, so OpenSSL refuses to load the key for verification.
    let key = ec_key();
    let mut certificate = Leaf::new(key.clone()).build();
    let point = key.public_key_to_der().unwrap();
    let point = &point[point.len() - 64..];
    let at_point = certificate
        .windows(point.len())
        .position(|window| window == point)
        .unwrap();
    certificate[at_point + 63] ^= 0x01;
    let extension = Credential::ecdsa().sign(&certificate, &key);

    assert!(analyze_delegated_credential(&certificate, &extension, at(60)).is_err());
}

#[test]
fn transcripts_are_classified_by_their_tls13_certificate_message() {
    let key = ec_key();
    let certificate = Leaf::new(key.clone()).build();
    let extension = Credential::ecdsa().sign(&certificate, &key);
    let with_credential = certificate_handshake(&certificate, &[(34, &extension)]);
    let without_credential = certificate_handshake(&certificate, &[]);
    let server_hello = vec![2, 0, 0, 0];

    let tls13 = |message: &Vec<u8>| {
        vec![
            (0x0303, server_hello.clone()),
            (TLS_1_3_VERSION, message.clone()),
        ]
    };

    let verified = classify_transcript(&tls13(&with_credential), Err("tls_error"), at(60));
    assert_eq!(verified.status, DelegatedCredentialStatus::Verified);

    let none = classify_transcript(&tls13(&without_credential), Ok("TLSv1.3".into()), at(60));
    assert_eq!(none.status, DelegatedCredentialStatus::NotOffered);
    assert!(none.details.contains("without a delegated credential"));

    let malformed = classify_transcript(&tls13(&vec![11, 0, 0, 1]), Ok("TLSv1.3".into()), at(60));
    assert_eq!(malformed.status, DelegatedCredentialStatus::Inconclusive);
    assert_eq!(malformed.error_code.as_deref(), Some("parse_error"));

    let unanalyzable = certificate_handshake(b"garbage", &[(34, &extension)]);
    let unanalyzable = classify_transcript(&tls13(&unanalyzable), Ok("TLSv1.3".into()), at(60));
    assert_eq!(unanalyzable.status, DelegatedCredentialStatus::Inconclusive);

    // A TLS 1.2 Certificate message has no CertificateEntry extensions.
    let tls12 = vec![(0x0303, with_credential.clone())];
    let older = classify_transcript(&tls12, Ok("TLSv1.2".into()), at(60));
    assert_eq!(older.status, DelegatedCredentialStatus::NotOffered);
    assert!(older.details.contains("negotiated TLSv1.2"));

    let failed = classify_transcript(&[], Err("tls_error"), at(60));
    assert_eq!(failed.status, DelegatedCredentialStatus::Inconclusive);
    assert_eq!(failed.error_code.as_deref(), Some("tls_error"));
}

#[test]
fn statuses_order_and_label_for_aggregation() {
    use DelegatedCredentialStatus::*;
    let statuses = [NotOffered, Inconclusive, Unverified, Verified, Invalid];
    assert!(statuses.windows(2).all(|pair| pair[0] < pair[1]));
    for status in statuses {
        assert!(!status.label().is_empty());
    }
    let not_offered = classify_transcript(&[], Ok("TLSv1.2".into()), at(0));
    let inconclusive = DelegatedCredentialReport::inconclusive("io_error");
    assert_eq!(
        not_offered.clone().worst(inconclusive.clone()).status,
        Inconclusive
    );
    assert_eq!(inconclusive.worst(not_offered).status, Inconclusive);
    assert_eq!(scheme_label(0x0403), "ecdsa_secp256r1_sha256 (0x0403)");
    assert_eq!(scheme_label(0xfefe), "0xfefe");
}

#[test]
fn reports_round_trip_through_json() {
    let key = ec_key();
    let certificate = Leaf::new(key.clone()).build();
    let report = analyze_delegated_credential(
        &certificate,
        &Credential::ecdsa().sign(&certificate, &key),
        at(60),
    )
    .unwrap();
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["status"], "verified");
    assert_eq!(json["credential_scheme"], 0x0403);
    let back: DelegatedCredentialReport = serde_json::from_value(json).unwrap();
    assert_eq!(back, report);
}

/// A TLS 1.3 OpenSSL server that attaches `credential` to its leaf
/// CertificateEntry when the client offers extension 34, and records the
/// ClientHello extension body it received.
async fn spawn_server(
    key: PKey<Private>,
    certificate: Vec<u8>,
    credential: Option<Vec<u8>>,
    max_version: SslVersion,
) -> (std::net::SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let offered = Arc::new(Mutex::new(Vec::new()));
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor
        .set_certificate(&X509::from_der(&certificate).unwrap())
        .unwrap();
    acceptor.set_max_proto_version(Some(max_version)).unwrap();
    if let Some(credential) = credential {
        let seen = offered.clone();
        acceptor
            .add_custom_ext(
                DELEGATED_CREDENTIAL_EXTENSION_TYPE,
                ExtensionContext::CLIENT_HELLO | ExtensionContext::TLS1_3_CERTIFICATE,
                move |_, context, certificate| {
                    let leaf = matches!(certificate, Some((0, _)));
                    Ok(
                        (context.contains(ExtensionContext::TLS1_3_CERTIFICATE) && leaf)
                            .then(|| credential.clone()),
                    )
                },
                move |_, _, data, _| {
                    *seen.lock().unwrap() = data.to_vec();
                    Ok(())
                },
            )
            .unwrap();
    }
    let acceptor = Arc::new(acceptor.build());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            if let Ok(mut tls) = acceptor.accept(stream) {
                let mut byte = [0u8; 1];
                // Wait for the client to close; its error is irrelevant.
                let _closed = std::io::Read::read(&mut tls, &mut byte);
            }
        }
    });
    (address, offered)
}

fn probe(address: std::net::SocketAddr) -> DelegatedCredentialProbe {
    DelegatedCredentialProbe {
        target: Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()])
            .unwrap(),
        sni: None,
        starttls: None,
        starttls_hostname: None,
        starttls_server_mode: false,
        timeout: Duration::from_secs(5),
    }
}

#[tokio::test]
async fn the_probe_offers_and_verifies_a_served_credential() {
    let key = ec_key();
    let mut leaf = Leaf::new(key.clone());
    leaf.not_before = Asn1Time::days_from_now(0).unwrap();
    let certificate = leaf.build();
    let credential = Credential::ecdsa().sign(&certificate, &key);
    let (address, offered) =
        spawn_server(key, certificate, Some(credential), SslVersion::TLS1_3).await;

    let report = probe(address).run().await;

    assert_eq!(
        report.status,
        DelegatedCredentialStatus::Verified,
        "{report:?}"
    );
    let offered = offered.lock().unwrap().clone();
    let mut expected = vec![0, 14];
    for scheme in OFFERED_CREDENTIAL_SCHEMES {
        expected.extend_from_slice(&scheme.to_be_bytes());
    }
    assert_eq!(offered, expected);
}

#[tokio::test]
async fn the_probe_reports_servers_without_credentials() {
    let key = ec_key();
    let certificate = Leaf::new(key.clone()).build();
    let (address, _) =
        spawn_server(key.clone(), certificate.clone(), None, SslVersion::TLS1_3).await;
    let report = probe(address).run().await;
    assert_eq!(
        report.status,
        DelegatedCredentialStatus::NotOffered,
        "{report:?}"
    );
    assert!(report.details.contains("TLS 1.3 certificate"));

    let (address, _) = spawn_server(key, certificate, None, SslVersion::TLS1_2).await;
    let report = probe(address).run().await;
    assert_eq!(
        report.status,
        DelegatedCredentialStatus::NotOffered,
        "{report:?}"
    );
    assert!(report.details.contains("TLSv1.2"));
}

#[tokio::test]
async fn the_probe_is_inconclusive_when_it_cannot_handshake() {
    // A listener that closes every connection before the ServerHello.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            drop(stream);
        }
    });
    let report = probe(address).run().await;
    assert_eq!(report.status, DelegatedCredentialStatus::Inconclusive);
    assert!(report.error_code.is_some());

    let mut no_address = probe(address);
    no_address.target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };
    let report = no_address.run().await;
    assert_eq!(report.status, DelegatedCredentialStatus::Inconclusive);
}

#[tokio::test]
async fn a_failed_probe_task_is_reported() {
    let panicked = tokio::spawn(async { panic!("probe task panicked for this test") })
        .await
        .expect_err("the task panics");
    assert!(task_failed(panicked).to_string().contains("task failed"));
}

/// Regression: the probe used OpenSSL's default client policy, so a server
/// offering only legacy suites failed the handshake locally and came out
/// inconclusive instead of "negotiated TLS 1.0; delegated credentials need
/// TLS 1.3".
#[tokio::test]
async fn a_legacy_only_server_does_not_offer_credentials() {
    let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
        SslVersion::TLS1,
        "AECDH-AES128-SHA",
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        acceptor.accept(socket).is_ok()
    });

    let report = probe(address).run().await;

    assert!(server.join().unwrap());
    assert_eq!(
        report.status,
        DelegatedCredentialStatus::NotOffered,
        "{report:?}"
    );
}
