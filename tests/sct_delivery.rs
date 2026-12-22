//! Certificate Transparency counts SCTs from every RFC 6962 §3.3 channel: a
//! local TLS 1.2 server delivers one SCT embedded in its certificate, one in
//! the ServerHello `signed_certificate_timestamp` extension and one in its
//! stapled OCSP response, and the scan reports all three under `--sni-name`.

use std::process::Command;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SNI_NAME: &str = "sct.example.test";

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len @ 0x80..=0xff => out.extend_from_slice(&[0x81, len as u8]),
        len => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// SignedCertificateTimestampList with one v1 SCT from log `[log_byte; 32]`.
fn sct_list(log_byte: u8) -> Vec<u8> {
    let mut sct = vec![0x00];
    sct.extend_from_slice(&[log_byte; 32]);
    sct.extend_from_slice(&[0u8; 8]);
    sct.extend_from_slice(&[0x00, 0x00, 0x04, 0x03, 0x00, 0x00]);
    let mut entry = (sct.len() as u16).to_be_bytes().to_vec();
    entry.extend_from_slice(&sct);
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    list
}

/// Successful OCSPResponse whose single response carries the SCT extension.
fn ocsp_response() -> Vec<u8> {
    let oid = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05];
    let mut extension = tlv(0x06, &oid);
    extension.extend(tlv(0x04, &tlv(0x04, &sct_list(0x0d))));
    let mut single = tlv(0x30, &[0u8; 4]);
    single.extend(tlv(0x80, &[]));
    single.extend(tlv(0x18, b"20261222000000Z"));
    single.extend(tlv(0xa1, &tlv(0x30, &tlv(0x30, &extension))));
    let mut tbs = tlv(0xa2, &tlv(0x04, &[0x11; 20]));
    tbs.extend(tlv(0x18, b"20261222000000Z"));
    tbs.extend(tlv(0x30, &tlv(0x30, &single)));
    let mut basic = tlv(0x30, &tbs);
    basic.extend(tlv(
        0x30,
        &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    ));
    basic.extend(tlv(0x03, &[0x00, 0xaa]));
    let mut response_bytes = tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01],
    );
    response_bytes.extend(tlv(0x04, &tlv(0x30, &basic)));
    let mut response = tlv(0x0a, &[0x00]);
    response.extend(tlv(0xa0, &tlv(0x30, &response_bytes)));
    tlv(0x30, &response)
}

fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut message = vec![kind, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    message.extend_from_slice(body);
    message
}

fn u24(len: usize) -> [u8; 3] {
    [(len >> 16) as u8, (len >> 8) as u8, len as u8]
}

/// ServerHello (SCT extension), Certificate, CertificateStatus, ServerHelloDone.
fn server_flight(certificate_der: &[u8]) -> Vec<u8> {
    let sct_extension = sct_list(0x0c);
    let mut extensions = vec![0x00, 0x12];
    extensions.extend_from_slice(&(sct_extension.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sct_extension);
    let mut hello = vec![0x03, 0x03];
    hello.extend_from_slice(&[0x42; 32]);
    hello.extend_from_slice(&[0x00, 0xc0, 0x2f, 0x00]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut entry = u24(certificate_der.len()).to_vec();
    entry.extend_from_slice(certificate_der);
    let mut certificate = u24(entry.len()).to_vec();
    certificate.extend_from_slice(&entry);

    let ocsp = ocsp_response();
    let mut status = vec![0x01];
    status.extend_from_slice(&u24(ocsp.len()));
    status.extend_from_slice(&ocsp);

    let mut flight = handshake_message(0x02, &hello);
    flight.extend(handshake_message(0x0b, &certificate));
    flight.extend(handshake_message(0x16, &status));
    flight.extend(handshake_message(0x0e, &[]));
    let mut record = vec![0x16, 0x03, 0x03];
    record.extend_from_slice(&(flight.len() as u16).to_be_bytes());
    record.extend_from_slice(&flight);
    record
}

/// Answer every connection with the same flight; record each ClientHello.
async fn start_server() -> (u16, Arc<Mutex<Vec<Vec<u8>>>>) {
    let key = rcgen::KeyPair::generate().expect("key should generate");
    let mut params =
        rcgen::CertificateParams::new(vec![SNI_NAME.to_string()]).expect("params should build");
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2],
            tlv(0x04, &sct_list(0x0a)),
        ));
    let certificate = params.self_signed(&key).expect("certificate should sign");
    let flight = server_flight(certificate.der());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let hellos = Arc::new(Mutex::new(Vec::new()));
    let seen = hellos.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let flight = flight.clone();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut hello = vec![0u8; 4096];
                if let Ok(read) = socket.read(&mut hello).await {
                    hello.truncate(read);
                    seen.lock().unwrap().push(hello);
                    let _ = socket.write_all(&flight).await;
                }
            });
        }
    });
    (port, hellos)
}

#[tokio::test(flavor = "multi_thread")]
async fn scan_counts_scts_from_the_certificate_tls_extension_and_stapled_ocsp() {
    let (port, hellos) = start_server().await;
    let output_dir = tempfile::tempdir().expect("temp dir");
    let json_path = output_dir.path().join("scan.json");
    let json_arg = json_path.to_string_lossy().into_owned();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_cipherrun"))
            .args([&format!("127.0.0.1:{port}"), "--allow-private", "--ocsp"])
            .args(["--sni-name", SNI_NAME, "--connect-timeout", "5"])
            .args(["--json", &json_arg])
            .output()
            .expect("CLI should execute")
    })
    .await
    .expect("scan task");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");

    let results: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&json_path).expect("JSON written"))
            .expect("JSON parses");
    let certificate_chain = &results["certificate_chain"];
    let delivery = &certificate_chain["sct_delivery"];
    for (channel, log_byte) in [
        ("embedded", 0x0a),
        ("tls_extension", 0x0c),
        ("ocsp_response", 0x0d),
    ] {
        assert_eq!(delivery[channel]["count"], 1, "{channel}: {delivery}");
        let log_id =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [log_byte; 32]);
        assert_eq!(
            delivery[channel]["log_ids"][0],
            log_id.as_str(),
            "{channel}"
        );
    }
    assert_eq!(
        certificate_chain["chain"]["certificates"][0]["certificate_transparency"],
        "Yes (certificate, TLS extension, OCSP)"
    );
    assert!(
        stdout.contains("SCT Sources:        certificate 1, TLS extension 1, OCSP 1"),
        "{stdout}"
    );

    // The probe offered the SCT extension under the --sni-name.
    let hellos = hellos.lock().unwrap();
    assert!(
        hellos.iter().any(|hello| {
            hello.windows(4).any(|w| w == [0x00, 0x12, 0x00, 0x00])
                && hello
                    .windows(SNI_NAME.len())
                    .any(|w| w == SNI_NAME.as_bytes())
        }),
        "no ClientHello offered signed_certificate_timestamp with the SNI name"
    );
}
