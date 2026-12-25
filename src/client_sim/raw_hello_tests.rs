use super::*;
use crate::client_sim::raw_flight::tests::{
    certificate_message, dhe_key_exchange, handshake_message, record, server_hello,
    server_hello_done,
};

fn profile() -> ClientProfile {
    ClientProfile {
        name: "Raw".to_string(),
        short_id: "raw".to_string(),
        cipher_string: None,
        tls13_ciphers: None,
        uses_sni: true,
        warning: None,
        handshake_bytes: None,
        protocol_flags: Vec::new(),
        tls_version: None,
        lowest_protocol: None,
        highest_protocol: None,
        services: Vec::new(),
        min_dh_bits: Some(-1),
        max_dh_bits: Some(-1),
        min_rsa_bits: Some(-1),
        max_rsa_bits: Some(-1),
        min_ecdsa_bits: Some(-1),
        curves: Vec::new(),
        requires_sha2: false,
        current: true,
    }
}

/// ClientHello record with the given extensions (type, body).
fn client_hello(extensions: Option<&[(u16, Vec<u8>)]>) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[9u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x00, 0x9e]);
    body.extend_from_slice(&[0x01, 0x00]);
    if let Some(extensions) = extensions {
        let mut block = Vec::new();
        for (kind, ext) in extensions {
            block.extend_from_slice(&kind.to_be_bytes());
            block.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            block.extend_from_slice(ext);
        }
        body.extend_from_slice(&(block.len() as u16).to_be_bytes());
        body.extend_from_slice(&block);
    }
    let mut record = vec![0x16, 0x03, 0x01];
    let handshake = handshake_message(1, &body);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Extensions of a ClientHello record, in order.
fn extensions_of(record: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut reader = Reader {
        bytes: &record[9..],
    };
    reader.take(34).unwrap();
    reader.vec_u8().unwrap();
    reader.vec_u16().unwrap();
    reader.vec_u8().unwrap();
    let mut list = Reader {
        bytes: reader.vec_u16().unwrap(),
    };
    let mut out = Vec::new();
    while !list.bytes.is_empty() {
        let kind = list.u16().unwrap();
        out.push((kind, list.vec_u16().unwrap().to_vec()));
    }
    out
}

#[test]
fn server_name_is_rewritten_and_padding_keeps_the_size() {
    let original = client_hello(Some(&[
        (0x0000, server_name_body("www.ssllabs.com").unwrap()),
        (0x0015, vec![0u8; 40]),
        (0x000a, vec![0, 2, 0, 0x17]),
    ]));

    let rewritten = rewrite_server_name(&original, Some("example.com")).unwrap();

    assert_eq!(rewritten.len(), original.len());
    let extensions = extensions_of(&rewritten);
    assert_eq!(extensions[0], (0, server_name_body("example.com").unwrap()));
    assert_eq!(extensions[1], (0x0015, vec![0u8; 44]));
    assert_eq!(extensions[2], (0x000a, vec![0, 2, 0, 0x17]));
    assert_eq!(&rewritten[..3], &[0x16, 0x03, 0x01]);

    let without_sni = rewrite_server_name(&original, None).unwrap();
    assert_eq!(without_sni.len(), original.len());
    assert!(
        extensions_of(&without_sni)
            .iter()
            .all(|(kind, _)| *kind != 0)
    );
}

#[test]
fn hellos_without_sni_padding_or_extensions_are_kept() {
    let plain = client_hello(Some(&[(0x000a, vec![0, 2, 0, 0x17])]));
    assert_eq!(
        rewrite_server_name(&plain, Some("example.com")),
        Some(plain)
    );
    let bare = client_hello(None);
    assert_eq!(rewrite_server_name(&bare, Some("example.com")), Some(bare));
}

#[test]
fn non_tls_hellos_and_bad_captures_are_unusable() {
    let mut not_handshake = client_hello(None);
    not_handshake[0] = 0x15;
    assert_eq!(rewrite_server_name(&not_handshake, None), None);
    let mut not_client_hello = client_hello(None);
    not_client_hello[5] = 2;
    assert_eq!(rewrite_server_name(&not_client_hello, None), None);
    assert_eq!(rewrite_server_name(&[0x16, 0x03], None), None);
    assert_eq!(server_name_body(&"a".repeat(70_000)), None);

    let mut bad = profile();
    assert_eq!(captured_client_hello(&bad, None), None);
    bad.handshake_bytes = Some("80zz".to_string());
    assert_eq!(captured_client_hello(&bad, None), None);
    // SSLv2-format hello (IE 6 era): not replayable.
    bad.handshake_bytes = Some("802e0103010015".to_string());
    assert_eq!(captured_client_hello(&bad, None), None);
}

#[test]
fn bundled_captures_get_the_target_server_name() {
    let db = crate::data::client_data::client_db().unwrap();
    for client in db.current_clients() {
        let hello = captured_client_hello(client, Some("dh1024.badssl.com"))
            .unwrap_or_else(|| panic!("{} capture should replay", client.short_id));
        let sni = extensions_of(&hello)
            .into_iter()
            .find(|(kind, _)| *kind == 0)
            .map(|(_, body)| body);
        assert_eq!(
            sni,
            Some(server_name_body("dh1024.badssl.com").unwrap()),
            "{}",
            client.short_id
        );
    }
}

fn negotiated_flight(version: u16, cipher: u16) -> NegotiatedFlight {
    NegotiatedFlight {
        version,
        cipher,
        ..NegotiatedFlight::default()
    }
}

fn handshake(profile: &ClientProfile, flight: NegotiatedFlight) -> HandshakeInfo {
    match evaluate(profile, RawFlight::Negotiated(flight), &[]).expect("evaluates") {
        RawOutcome::Handshake(info) => info,
        RawOutcome::Refused(reason) => panic!("refused: {reason}"),
    }
}

fn refusal(profile: &ClientProfile, flight: RawFlight) -> String {
    match evaluate(profile, flight, &[]).expect("evaluates") {
        RawOutcome::Refused(reason) => reason,
        RawOutcome::Handshake(info) => panic!("negotiated: {info:?}"),
    }
}

#[test]
fn refusals_name_the_alert_or_close() {
    assert_eq!(
        refusal(&profile(), RawFlight::Alert(40)),
        "Server refused the client's ClientHello with a HandshakeFailure alert: no cipher suite, group or signature algorithm in common"
    );
    assert!(refusal(&profile(), RawFlight::Alert(71)).contains("InsufficientSecurity"));
    assert!(refusal(&profile(), RawFlight::Alert(70)).ends_with("no protocol version in common"));
    assert!(refusal(&profile(), RawFlight::Alert(112)).ends_with("UnrecognisedName alert"));
    assert!(refusal(&profile(), RawFlight::Closed).starts_with("Server closed the connection"));
}

#[test]
fn dh_limits_apply_to_the_server_prime() {
    let mut flight = negotiated_flight(0x0303, 0x009e);
    flight.key_exchange = Some(Tls12KeyExchangeGroup::FiniteField {
        bits: 1024,
        rfc7919: false,
    });
    let lenient = handshake(&profile(), flight.clone());
    assert_eq!(lenient.key_exchange.as_deref(), Some("DH 1024"));
    assert_eq!(
        lenient.cipher.as_deref(),
        Some("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256")
    );
    assert_eq!(lenient.protocol, Protocol::TLS12);
    assert_eq!(lenient.client_rejection, None);

    let strict = ClientProfile {
        min_dh_bits: Some(2048),
        ..profile()
    };
    assert_eq!(
        handshake(&strict, flight.clone())
            .client_rejection
            .as_deref(),
        Some("Client rejects the server's 1024-bit DH group: below its 2048-bit minimum")
    );

    let capped = ClientProfile {
        max_dh_bits: Some(1024),
        ..profile()
    };
    flight.key_exchange = Some(Tls12KeyExchangeGroup::FiniteField {
        bits: 2048,
        rfc7919: false,
    });
    assert_eq!(
        handshake(&capped, flight).client_rejection.as_deref(),
        Some("Client rejects the server's 2048-bit DH group: above its 1024-bit maximum")
    );

    let mut ffdhe = negotiated_flight(0x0304, 0x1301);
    ffdhe.group = Some(0x0100);
    let info = handshake(&strict, ffdhe.clone());
    assert_eq!(info.key_exchange.as_deref(), Some("DH 2048"));
    assert_eq!(info.client_rejection, None);
    assert_eq!(info.cipher.as_deref(), Some("TLS_AES_128_GCM_SHA256"));
    for (group, bits) in [
        (0x0101, 3072),
        (0x0102, 4096),
        (0x0103, 6144),
        (0x0104, 8192),
    ] {
        ffdhe.group = Some(group);
        assert_eq!(
            handshake(&profile(), ffdhe.clone()).key_exchange,
            Some(format!("DH {bits}"))
        );
    }
}

#[test]
fn key_exchange_and_cipher_names() {
    let mut ecdhe = negotiated_flight(0x0303, 0xc02f);
    ecdhe.key_exchange = Some(Tls12KeyExchangeGroup::NamedCurve(0x0017));
    ecdhe.alpn = Some(b"h2".to_vec());
    let info = handshake(&profile(), ecdhe.clone());
    assert_eq!(info.key_exchange.as_deref(), Some("ECDH secp256r1"));
    assert_eq!(info.alpn.as_deref(), Some("h2"));

    ecdhe.key_exchange = Some(Tls12KeyExchangeGroup::ExplicitCurve);
    assert_eq!(
        handshake(&profile(), ecdhe).key_exchange.as_deref(),
        Some("ECDH explicit curve")
    );

    let mut tls13 = negotiated_flight(0x0304, 0x1301);
    tls13.group = Some(0x11ec);
    assert_eq!(
        handshake(&profile(), tls13).key_exchange.as_deref(),
        Some("ECDH X25519MLKEM768")
    );

    let rsa = handshake(&profile(), negotiated_flight(0x0301, 0x002f));
    assert_eq!(rsa.key_exchange.as_deref(), Some("RSA"));
    assert_eq!(rsa.protocol, Protocol::TLS10);
    assert_eq!(rsa.cipher.as_deref(), Some("TLS_RSA_WITH_AES_128_CBC_SHA"));

    let gost = handshake(&profile(), negotiated_flight(0x0300, 0xff85));
    assert_eq!(gost.cipher.as_deref(), Some("GOST2012256-GOST89-GOST89"));
    assert_eq!((gost.key_exchange, gost.protocol), (None, Protocol::SSLv3));

    let unknown = handshake(&profile(), negotiated_flight(0x0302, 0x0a0a));
    assert_eq!(unknown.cipher.as_deref(), Some("0x0A0A"));
    assert_eq!(unknown.protocol, Protocol::TLS11);
}

#[test]
fn protocol_below_the_client_minimum_or_unknown_fails() {
    let modern = ClientProfile {
        lowest_protocol: Some("0x0303".to_string()),
        ..profile()
    };
    assert_eq!(
        refusal(
            &modern,
            RawFlight::Negotiated(negotiated_flight(0x0301, 0x002f))
        ),
        "Server selected TLS 1.0, below the client's minimum TLS 1.2"
    );
    assert!(
        evaluate(
            &profile(),
            RawFlight::Negotiated(negotiated_flight(0x0305, 0x002f)),
            &[]
        )
        .is_err()
    );
    let invalid_minimum = ClientProfile {
        lowest_protocol: Some("0x9999".to_string()),
        ..profile()
    };
    assert!(
        evaluate(
            &invalid_minimum,
            RawFlight::Negotiated(negotiated_flight(0x0303, 0x002f)),
            &[]
        )
        .is_err()
    );
    let mut bad_alpn = negotiated_flight(0x0303, 0x002f);
    bad_alpn.alpn = Some(vec![0xff]);
    assert!(evaluate(&profile(), RawFlight::Negotiated(bad_alpn), &[]).is_err());
}

#[tokio::test]
async fn certificates_from_the_flight_meet_the_profile_limits() {
    let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(1024).unwrap()).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "dhe.test").unwrap();
    let name = name.build();
    let mut cert = openssl::x509::X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&openssl::asn1::Asn1Time::days_from_now(5).unwrap())
        .unwrap();
    cert.sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let der = cert.build().to_der().unwrap();

    let mut bytes = server_hello(0x0303, 0x009e, &[]);
    bytes.extend(certificate_message(&[&der]));
    bytes.extend(dhe_key_exchange(2048));
    bytes.extend(server_hello_done());
    let flight = crate::client_sim::raw_flight::read_flight(&mut record(22, &bytes).as_slice())
        .await
        .unwrap();
    let strict = ClientProfile {
        min_rsa_bits: Some(2048),
        ..profile()
    };
    let RawOutcome::Handshake(info) = evaluate(&strict, flight, &[]).unwrap() else {
        panic!("negotiated flight expected");
    };
    assert_eq!(info.certificate_type.as_deref(), Some("RSA 1024 (SHA256)"));
    assert_eq!(
        info.client_rejection.as_deref(),
        Some(
            "Client rejects the server certificate: RSA key of 1024 bits is below its 2048-bit minimum"
        )
    );

    let mut garbage = negotiated_flight(0x0303, 0x009e);
    garbage.certificates = vec![vec![0u8; 4]];
    let sha2 = ClientProfile {
        requires_sha2: true,
        ..profile()
    };
    assert!(evaluate(&sha2, RawFlight::Negotiated(garbage), &[]).is_err());
}
