use super::*;
use crate::certificates::ct::tests::{ocsp_response_for, ocsp_sct_extension, sct, sct_list, tlv};
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{ExtensionContext, SslAcceptor, SslVersion};
use openssl::x509::{X509, X509Builder, X509Extension, X509NameBuilder};

fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn name(common_name: &str) -> openssl::x509::X509Name {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", common_name).unwrap();
    name.build()
}

/// EC leaf for `localhost` issued by a throwaway CA (OpenSSL servers never
/// staple for a self-signed leaf), with SCTs from `embedded_logs` embedded
/// when any are given.
fn leaf(embedded_logs: &[u8]) -> (PKey<Private>, X509) {
    let ca_key = ec_key();
    let key = ec_key();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name("localhost")).unwrap();
    builder.set_issuer_name(&name("Test CA")).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    if !embedded_logs.is_empty() {
        let scts: Vec<Vec<u8>> = embedded_logs.iter().map(|log| sct(*log)).collect();
        let value = tlv(0x04, &sct_list(&scts));
        let extension = X509Extension::new_from_der(
            &Asn1Object::from_str("1.3.6.1.4.1.11129.2.4.2").unwrap(),
            false,
            &Asn1OctetString::new_from_bytes(&value).unwrap(),
        )
        .unwrap();
        builder.append_extension(extension).unwrap();
    }
    builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

/// SHA-1 CertID of `certificate` (issuer key hash left opaque), which the
/// server matches its staple against.
fn cert_id(certificate: &X509) -> Vec<u8> {
    let issuer = certificate.issuer_name().to_der().unwrap();
    let issuer_hash = openssl::sha::sha1(&issuer);
    let mut algorithm = tlv(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
    algorithm.extend(tlv(0x05, &[]));
    let mut cert_id = tlv(0x30, &algorithm);
    cert_id.extend(tlv(0x04, &issuer_hash));
    cert_id.extend(tlv(0x04, &[0x11; 20]));
    cert_id.extend(tlv(0x02, &[42]));
    tlv(0x30, &cert_id)
}

/// What the test server delivers besides its certificate.
#[derive(Clone, Default)]
struct Delivery {
    embedded_logs: Vec<u8>,
    tls_extension: Option<Vec<u8>>,
    /// Single-response extensions of a stapled OCSP response for the leaf
    staple: Option<Vec<Vec<u8>>>,
}

/// An OpenSSL server (up to `max_version`) that answers the client's
/// `signed_certificate_timestamp` offer in its ServerHello (TLS 1.2) or leaf
/// CertificateEntry (TLS 1.3) and staples an OCSP response for its leaf when
/// asked; returns its address and the stapled response.
fn spawn_server(
    delivery: Delivery,
    max_version: SslVersion,
) -> (std::net::SocketAddr, Option<Vec<u8>>) {
    let (key, certificate) = leaf(&delivery.embedded_logs);
    let staple = delivery
        .staple
        .map(|extensions| ocsp_response_for(&cert_id(&certificate), &extensions, &[]));
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&certificate).unwrap();
    acceptor.set_max_proto_version(Some(max_version)).unwrap();
    if let Some(list) = delivery.tls_extension {
        acceptor
            .add_custom_ext(
                0x0012,
                ExtensionContext::CLIENT_HELLO
                    | ExtensionContext::TLS1_2_SERVER_HELLO
                    | ExtensionContext::TLS1_3_CERTIFICATE,
                move |_, context, certificate| {
                    let leaf = matches!(certificate, Some((0, _)));
                    let answer = context.contains(ExtensionContext::TLS1_2_SERVER_HELLO)
                        || (context.contains(ExtensionContext::TLS1_3_CERTIFICATE) && leaf);
                    Ok(answer.then(|| list.clone()))
                },
                |_, _, _, _| Ok(()),
            )
            .unwrap();
    }
    if let Some(staple) = staple.clone() {
        acceptor
            .set_status_callback(move |ssl| {
                ssl.set_ocsp_status(&staple)?;
                Ok(true)
            })
            .unwrap();
    }
    let acceptor = acceptor.build();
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
    (address, staple)
}

fn probe(address: std::net::SocketAddr) -> SctProbe {
    SctProbe {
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
async fn the_probe_reads_tls_extension_scts_and_the_staple_on_every_version() {
    let list = sct_list(&[sct(0x0c), sct(0x0e)]);
    for version in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
        let (address, staple) = spawn_server(
            Delivery {
                embedded_logs: vec![0x0a],
                tls_extension: Some(list.clone()),
                staple: Some(vec![ocsp_sct_extension(&[sct(0x0d)])]),
            },
            version,
        );
        let carriers = probe(address).run().await.expect("handshake succeeds");
        // Embedded SCTs are counted from the certificate, not here.
        assert_eq!(
            carriers.tls_extension.as_deref(),
            Some(&list[..]),
            "{version:?}"
        );
        assert!(staple.is_some());
        assert_eq!(carriers.ocsp_response, staple, "{version:?}");
    }
}

#[tokio::test]
async fn the_probe_reports_servers_delivering_nothing_outside_the_certificate() {
    for embedded_logs in [vec![], vec![0x0a]] {
        let (address, _) = spawn_server(
            Delivery {
                embedded_logs,
                ..Default::default()
            },
            SslVersion::TLS1_3,
        );
        let carriers = probe(address).run().await.expect("handshake succeeds");
        assert_eq!(carriers, SctCarriers::default());
    }
}

#[tokio::test]
async fn the_probe_fails_when_it_cannot_handshake() {
    // A listener that closes every connection before the ServerHello.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            drop(stream);
        }
    });
    assert!(probe(address).run().await.is_err());

    let mut no_address = probe(address);
    no_address.target = Target {
        hostname: "localhost".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    };
    assert!(matches!(
        no_address.run().await,
        Err(crate::TlsError::NoSocketAddresses)
    ));
}

#[tokio::test]
async fn a_failed_probe_task_is_reported() {
    let panicked = tokio::spawn(async { panic!("probe task panicked for this test") })
        .await
        .expect_err("the task panics");
    assert!(
        task_failed(panicked)
            .to_string()
            .contains("SCT probe task failed")
    );
}

#[test]
fn only_the_leaf_certificate_entry_scts_are_kept() {
    let (_, certificate) = leaf(&[]);
    let received = ReceivedScts::default();
    store_leaf_scts(&received, &[0x00, 0x00], Some((1, &certificate)));
    assert_eq!(*received.lock().unwrap(), None);
    store_leaf_scts(&received, &[0x00, 0x01], Some((0, &certificate)));
    store_leaf_scts(&received, &[0x00, 0x02], Some((2, &certificate)));
    assert_eq!(*received.lock().unwrap(), Some(vec![0x00, 0x01]));
    store_leaf_scts(&received, &[0x00, 0x03], None);
    assert_eq!(*received.lock().unwrap(), Some(vec![0x00, 0x03]));
}
