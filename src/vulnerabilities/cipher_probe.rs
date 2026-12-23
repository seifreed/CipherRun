//! Shared raw-handshake cipher-suite probe for vulnerability checks.
//!
//! The vendored OpenSSL build is compiled without legacy/weak ciphers (RC4,
//! 3DES, DES, export, Blowfish), so `SslContextBuilder::set_cipher_list`
//! rejects their names with "no cipher match". An OpenSSL-based probe therefore
//! reports those suites unsupported regardless of the server — a structural
//! false negative for the very weaknesses these checks exist to detect.
//!
//! Probing by wire cipher-suite ID over a raw ClientHello is unaffected by the
//! local OpenSSL cipher availability: the bytes go on the wire as-is and the
//! server's ServerHello (or alert) is the authority.

use crate::constants::{
    BUFFER_SIZE_MAX_WITH_OVERHEAD, CONTENT_TYPE_ALERT, CONTENT_TYPE_HANDSHAKE,
    HANDSHAKE_TYPE_SERVER_HELLO, TLS_RECORD_HEADER_SIZE,
};
use crate::protocols::Protocol;
use crate::utils::network::Target;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod client_hello;
mod model;

pub(crate) use model::{CipherProbeOptions, CipherProbeStatus};

/// Connect timeout for a single cipher probe.
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Read timeout for a single cipher probe.
const PROBE_READ_TIMEOUT: Duration = Duration::from_secs(3);

const MIN_SERVER_HELLO_LEN: usize = 43;

/// Probe a single cipher suite by its wire ID across the given protocol
/// versions.
///
/// Returns `Supported` as soon as any version yields a ServerHello;
/// `NotSupported` only if at least one version conclusively rejected the suite
/// and none were inconclusive; otherwise `Inconclusive` so a transport anomaly
/// is never reported as "not vulnerable".
/// TLS 1.0-1.2 CBC-mode suites (AES, 3DES, DES, Camellia, SEED, IDEA) with
/// RSA, ECDHE and DHE key exchange, probed by wire ID. The vendored OpenSSL
/// cannot offer 3DES, DES, SEED or IDEA, so an OpenSSL handshake reports a
/// 3DES-only server as having no CBC suites.
pub(crate) const CBC_SUITES: &[u16] = &[
    0xc013, 0xc014, 0xc009, 0xc00a, 0xc027, 0xc028, 0xc023, 0xc024, 0x002f, 0x0035, 0x003c, 0x003d,
    0x0033, 0x0039, 0x0067, 0x006b, 0xc012, 0xc008, 0x000a, 0x0016, 0x0013, 0x0009, 0x0015, 0x0041,
    0x0084, 0x0045, 0x0088, 0x0096, 0x0007,
];

/// Probe whether the server accepts any of `suites` (offered together in one
/// ClientHello per protocol version).
pub(crate) async fn probe_any_suite(
    target: &Target,
    suites: &[u16],
    protocols: &[Protocol],
    options: CipherProbeOptions<'_>,
) -> CipherProbeStatus {
    let mut saw_inconclusive = false;
    for &protocol in protocols {
        match probe_cipher_at_protocol(target, suites, protocol, options).await {
            CipherProbeStatus::Supported => return CipherProbeStatus::Supported,
            CipherProbeStatus::NotSupported => {}
            CipherProbeStatus::Inconclusive => saw_inconclusive = true,
        }
    }

    if saw_inconclusive {
        CipherProbeStatus::Inconclusive
    } else {
        CipherProbeStatus::NotSupported
    }
}

pub(crate) async fn probe_cipher_suite(
    target: &Target,
    hexcode: u16,
    protocols: &[Protocol],
    options: CipherProbeOptions<'_>,
) -> CipherProbeStatus {
    let mut saw_inconclusive = false;
    for &protocol in protocols {
        match probe_cipher_at_protocol(target, &[hexcode], protocol, options).await {
            CipherProbeStatus::Supported => return CipherProbeStatus::Supported,
            CipherProbeStatus::NotSupported => {}
            CipherProbeStatus::Inconclusive => saw_inconclusive = true,
        }
    }

    if saw_inconclusive {
        CipherProbeStatus::Inconclusive
    } else {
        CipherProbeStatus::NotSupported
    }
}

/// Probe a list of named cipher suites and collect which the server supports.
///
/// Returns `(supported_names, saw_inconclusive)`. A suite is included in
/// `supported_names` only when a ServerHello confirmed it; `saw_inconclusive` is
/// set when any suite could not be classified, so callers can avoid reporting a
/// clean "not vulnerable" verdict on a transport anomaly. This is the shared
/// engine behind the weak-cipher vulnerability checks (RC4, NULL, SWEET32) —
/// necessary because the vendored OpenSSL build cannot offer these legacy
/// ciphers and the default cipher enumeration deliberately excludes them.
///
/// One ClientHello per protocol first offers the whole family: a server shares
/// one of them or refuses, so a refusal at every protocol settles the common
/// "none supported" case without a connection per suite, which keeps the full
/// suite families affordable. Only otherwise is each suite probed to name it; a
/// family accepted as a whole but by no single suite stays inconclusive.
pub(crate) async fn probe_supported_suites(
    target: &Target,
    suites: &[(u16, &str)],
    protocols: &[Protocol],
    options: CipherProbeOptions<'_>,
) -> (Vec<String>, bool) {
    let ids: Vec<u16> = suites.iter().map(|(id, _)| *id).collect();
    let family = probe_any_suite(target, &ids, protocols, options).await;
    if family == CipherProbeStatus::NotSupported {
        return (Vec::new(), false);
    }
    let mut supported = Vec::new();
    let mut inconclusive = false;
    for (hexcode, name) in suites {
        match probe_cipher_suite(target, *hexcode, protocols, options).await {
            CipherProbeStatus::Supported => supported.push((*name).to_string()),
            CipherProbeStatus::NotSupported => {}
            CipherProbeStatus::Inconclusive => inconclusive = true,
        }
    }
    let unnamed = family == CipherProbeStatus::Supported && supported.is_empty();
    (supported, inconclusive || unnamed)
}

async fn probe_cipher_at_protocol(
    target: &Target,
    suites: &[u16],
    protocol: Protocol,
    options: CipherProbeOptions<'_>,
) -> CipherProbeStatus {
    let Ok(addr) = crate::utils::target_addrs::first_socket_addr(target) else {
        return CipherProbeStatus::Inconclusive;
    };
    probe_cipher_at_protocol_on_addr(target, addr, suites, protocol, options).await
}

async fn probe_cipher_at_protocol_on_addr(
    target: &Target,
    addr: std::net::SocketAddr,
    suites: &[u16],
    protocol: Protocol,
    options: CipherProbeOptions<'_>,
) -> CipherProbeStatus {
    // STARTTLS negotiation hostname (e.g. XMPP stream `to=`, SMTP EHLO): honor
    // the explicit override (--xmpphost) when set, else the target hostname.
    let starttls_host = options
        .starttls_hostname
        .unwrap_or(target.hostname.as_str());
    let mut stream = match crate::utils::network::connect_with_starttls(
        addr,
        PROBE_CONNECT_TIMEOUT,
        options.starttls,
        starttls_host,
        options.starttls_server_mode,
    )
    .await
    {
        Ok(s) => s,
        Err(_) => return CipherProbeStatus::Inconclusive,
    };

    let sni =
        crate::utils::network::sni_hostname_for_target(&target.hostname, options.sni_override);
    let client_hello = match client_hello::cipher_list(protocol, suites, sni.as_deref()) {
        Ok(hello) => hello,
        Err(_) => return CipherProbeStatus::Inconclusive,
    };

    let exchange = tokio::time::timeout(PROBE_READ_TIMEOUT, async {
        stream.write_all(&client_hello).await?;
        let mut header = [0u8; 5];
        if stream.read_exact(&mut header).await.is_err() {
            return Ok::<_, crate::TlsError>((Vec::new(), 0));
        }

        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let total_len = TLS_RECORD_HEADER_SIZE + record_len;
        if total_len > BUFFER_SIZE_MAX_WITH_OVERHEAD {
            return Ok::<_, crate::TlsError>((Vec::new(), 0));
        }

        let mut response = vec![0u8; total_len];
        response[..TLS_RECORD_HEADER_SIZE].copy_from_slice(&header);
        if stream
            .read_exact(&mut response[TLS_RECORD_HEADER_SIZE..])
            .await
            .is_err()
        {
            return Ok::<_, crate::TlsError>((Vec::new(), 0));
        }
        Ok::<_, crate::TlsError>((response, total_len))
    })
    .await;

    match exchange {
        Ok(Ok((response, n))) => classify_probe_response(&response, n),
        _ => CipherProbeStatus::Inconclusive,
    }
}

/// Classify a probe response: a ServerHello means the server accepted the suite
/// (`Supported`); a TLS alert means it rejected it (`NotSupported`); anything
/// else (truncated, closed, non-TLS) is `Inconclusive`.
fn classify_probe_response(response: &[u8], n: usize) -> CipherProbeStatus {
    let Some(response) = response.get(..n) else {
        return CipherProbeStatus::Inconclusive;
    };

    if n >= MIN_SERVER_HELLO_LEN && response.first() == Some(&CONTENT_TYPE_HANDSHAKE) {
        let record_len = u16::from_be_bytes([response[3], response[4]]) as usize;
        let handshake_len = u32::from_be_bytes([0, response[6], response[7], response[8]]) as usize;
        let record_end = record_len + 5;
        if response.get(5) == Some(&HANDSHAKE_TYPE_SERVER_HELLO)
            && record_end <= n
            && handshake_len + 9 <= record_end
        {
            return CipherProbeStatus::Supported;
        }
    }

    if n >= 7 && response.first() == Some(&CONTENT_TYPE_ALERT) {
        let alert_record_len = u16::from_be_bytes([response[3], response[4]]) as usize;
        if alert_record_len != 2 {
            return CipherProbeStatus::Inconclusive;
        }
        if n != 5 + alert_record_len {
            return CipherProbeStatus::Inconclusive;
        }
        CipherProbeStatus::NotSupported
    } else {
        CipherProbeStatus::Inconclusive
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::BUFFER_SIZE_DEFAULT;
    use crate::utils::network::Target;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn set_byte(response: &mut [u8], offset: usize, value: u8) {
        *response
            .get_mut(offset)
            .expect("test response should contain byte offset") = value;
    }

    fn set_u16_be(response: &mut [u8], offset: usize, value: u16) {
        response
            .get_mut(offset..offset + 2)
            .expect("test response should contain u16 offset")
            .copy_from_slice(&value.to_be_bytes());
    }

    fn set_u24_be(response: &mut [u8], offset: usize, value: usize) {
        response
            .get_mut(offset..offset + 3)
            .expect("test response should contain u24 offset")
            .copy_from_slice(&[
                ((value >> 16) & 0xff) as u8,
                ((value >> 8) & 0xff) as u8,
                (value & 0xff) as u8,
            ]);
    }

    fn server_hello_record(protocol: Protocol) -> Vec<u8> {
        let mut response = vec![0u8; MIN_SERVER_HELLO_LEN];
        set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
        set_u16_be(&mut response, 3, (MIN_SERVER_HELLO_LEN - 5) as u16);
        set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
        set_u24_be(&mut response, 6, MIN_SERVER_HELLO_LEN - 9);
        set_u16_be(&mut response, 9, protocol.as_hex());
        response
    }

    fn large_server_hello_record(protocol: Protocol) -> Vec<u8> {
        let mut response = vec![0u8; TLS_RECORD_HEADER_SIZE + BUFFER_SIZE_DEFAULT];
        set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
        set_u16_be(&mut response, 3, BUFFER_SIZE_DEFAULT as u16);
        set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
        set_u24_be(&mut response, 6, MIN_SERVER_HELLO_LEN - 9);
        set_u16_be(&mut response, 9, protocol.as_hex());
        response
    }

    #[test]
    fn test_classify_serverhello_is_supported() {
        let mut response = vec![0u8; MIN_SERVER_HELLO_LEN];
        set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
        set_u16_be(&mut response, 3, (MIN_SERVER_HELLO_LEN - 5) as u16);
        set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
        set_u24_be(&mut response, 6, MIN_SERVER_HELLO_LEN - 9);
        assert_eq!(
            classify_probe_response(&response, response.len()),
            CipherProbeStatus::Supported
        );
    }

    #[test]
    fn test_classify_alert_is_not_supported() {
        let mut response = vec![0u8; 7];
        set_byte(&mut response, 0, CONTENT_TYPE_ALERT);
        set_u16_be(&mut response, 3, 2);
        set_byte(&mut response, 5, 0x02);
        set_byte(&mut response, 6, 0x46);
        assert_eq!(
            classify_probe_response(&response, response.len()),
            CipherProbeStatus::NotSupported
        );
    }

    #[test]
    fn test_classify_malformed_responses_are_inconclusive() {
        for response in [
            vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00],
            {
                let mut response = vec![0u8; 7];
                set_byte(&mut response, 0, CONTENT_TYPE_ALERT);
                set_u16_be(&mut response, 3, 3);
                response
            },
            vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02],
            {
                let mut response = vec![0u8; 16];
                set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
                set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO + 1);
                response
            },
            {
                let mut response = vec![0u8; 16];
                set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
                set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
                response
            },
        ] {
            assert_eq!(
                classify_probe_response(&response, response.len()),
                CipherProbeStatus::Inconclusive
            );
        }
    }

    #[test]
    fn test_classify_serverhello_rejects_handshake_length_past_record() {
        let mut response = vec![0u8; MIN_SERVER_HELLO_LEN + 32];
        set_byte(&mut response, 0, CONTENT_TYPE_HANDSHAKE);
        set_u16_be(&mut response, 3, (MIN_SERVER_HELLO_LEN - 5) as u16);
        set_byte(&mut response, 5, HANDSHAKE_TYPE_SERVER_HELLO);
        set_u24_be(&mut response, 6, MIN_SERVER_HELLO_LEN);
        assert_eq!(
            classify_probe_response(&response, response.len()),
            CipherProbeStatus::Inconclusive
        );
    }

    #[test]
    fn test_classify_closed_connection_is_inconclusive() {
        assert_eq!(
            classify_probe_response(&[], 0),
            CipherProbeStatus::Inconclusive
        );
        assert_eq!(
            classify_probe_response(&[CONTENT_TYPE_ALERT], 2),
            CipherProbeStatus::Inconclusive
        );
    }

    #[tokio::test]
    async fn probe_cipher_rejects_an_oversized_sni_override() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = listener.accept().await.unwrap();
        });
        let target = Target::with_ips(
            "example.test".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .unwrap();
        let sni_override = "x".repeat(usize::from(u16::MAX) + 1);

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: Some(&sni_override),
                starttls_hostname: None,
                starttls_server_mode: false,
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Inconclusive);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_cipher_treats_oversized_and_truncated_records_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for record_len in [BUFFER_SIZE_MAX_WITH_OVERHEAD as u16, 2] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let _ = socket.read(&mut client_hello).await.unwrap();
                socket
                    .write_all(&[
                        CONTENT_TYPE_HANDSHAKE,
                        0x03,
                        0x03,
                        (record_len >> 8) as u8,
                        record_len as u8,
                    ])
                    .await
                    .unwrap();
            }
        });
        let target = Target::with_ips(
            "example.test".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .unwrap();

        for _ in 0..2 {
            let status = probe_cipher_at_protocol(
                &target,
                &[0x1301],
                Protocol::TLS12,
                CipherProbeOptions {
                    starttls: None,
                    sni_override: None,
                    starttls_hostname: None,
                    starttls_server_mode: false,
                },
            )
            .await;
            assert_eq!(status, CipherProbeStatus::Inconclusive);
        }

        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_cipher_read_timeout_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = [0u8; 4096];
            let _ = socket.read(&mut client_hello).await.unwrap();
            tokio::time::sleep(PROBE_READ_TIMEOUT + Duration::from_millis(100)).await;
        });
        let target = Target::with_ips(
            "example.test".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .unwrap();

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Inconclusive);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_supported_suites_keeps_supported_names_and_reports_inconclusive_probes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for response in [
                // Screening ClientHello offering the whole family.
                server_hello_record(Protocol::TLS12),
                server_hello_record(Protocol::TLS12),
                vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46],
                Vec::new(),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let _ = socket.read(&mut client_hello).await.unwrap();
                socket.write_all(&response).await.unwrap();
            }
        });

        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();
        let (supported, saw_inconclusive) = probe_supported_suites(
            &target,
            &[
                (0x1301, "TLS_AES_128_GCM_SHA256"),
                (0x1302, "TLS_AES_256_GCM_SHA384"),
                (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
            ],
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
            },
        )
        .await;

        assert_eq!(supported, ["TLS_AES_128_GCM_SHA256"]);
        assert!(saw_inconclusive);
        server.await.unwrap();
    }

    async fn serve_responses(responses: Vec<Vec<u8>>) -> (Target, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for response in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let _ = socket.read(&mut client_hello).await.unwrap();
                socket.write_all(&response).await.unwrap();
            }
        });
        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();
        (target, server)
    }

    #[tokio::test]
    async fn probe_supported_suites_settles_a_refused_family_with_one_hello_per_protocol() {
        let alert = vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        // Exactly one connection per protocol: a per-suite probe would hang
        // waiting for a connection the server never accepts.
        let (target, server) = serve_responses(vec![alert.clone(), alert]).await;
        let options = CipherProbeOptions {
            starttls: None,
            sni_override: None,
            starttls_hostname: None,
            starttls_server_mode: false,
        };

        let result = probe_supported_suites(
            &target,
            &[(0x000a, "DES-CBC3-SHA"), (0x0007, "IDEA-CBC-SHA")],
            &[Protocol::TLS12, Protocol::TLS10],
            options,
        )
        .await;

        assert_eq!(result, (Vec::<String>::new(), false));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_supported_suites_keeps_an_unnamed_accepted_family_inconclusive() {
        let alert = vec![CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        let (target, server) =
            serve_responses(vec![server_hello_record(Protocol::TLS12), alert]).await;

        let result = probe_supported_suites(
            &target,
            &[(0x000a, "DES-CBC3-SHA")],
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
            },
        )
        .await;

        assert_eq!(result, (Vec::<String>::new(), true));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn probe_cipher_at_protocol_without_addresses_is_inconclusive() {
        let target = Target {
            hostname: "example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Inconclusive);
    }

    #[tokio::test]
    async fn test_probe_cipher_at_protocol_reads_fragmented_serverhello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();

            let response = server_hello_record(Protocol::TLS12);
            let split = 6;
            socket.write_all(&response[..split]).await.unwrap();
            socket.write_all(&response[split..]).await.unwrap();
        });

        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Supported);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_probe_cipher_at_protocol_accepts_large_serverhello_record() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();

            let response = large_server_hello_record(Protocol::TLS12);
            socket.write_all(&response).await.unwrap();
        });

        let target =
            Target::with_ips("example.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();

        let status = probe_cipher_at_protocol(
            &target,
            &[0x1301],
            Protocol::TLS12,
            CipherProbeOptions {
                starttls: None,
                sni_override: None,
                starttls_hostname: None,
                starttls_server_mode: false,
            },
        )
        .await;

        assert_eq!(status, CipherProbeStatus::Supported);
        server.await.unwrap();
    }
}
