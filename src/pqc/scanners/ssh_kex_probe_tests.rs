use super::*;
use std::sync::{Arc, Mutex};
use tokio::io::AsyncRead;
use tokio::net::TcpListener;

pub(crate) const PQ_KEX: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com";
pub(crate) const HOST_KEYS: &str = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512";

#[derive(Clone)]
struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture() -> (Arc<Mutex<Vec<u8>>>, tracing::dispatcher::DefaultGuard) {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let writer_logs = Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || LogWriter(Arc::clone(&writer_logs)))
        .finish();
    let guard = crate::test_tracing::set_subscriber(subscriber);
    (logs, guard)
}

fn logged(logs: &Arc<Mutex<Vec<u8>>>) -> String {
    std::io::Write::flush(&mut LogWriter(Arc::clone(logs))).unwrap();
    String::from_utf8(logs.lock().unwrap().clone()).unwrap()
}

fn name_list(out: &mut Vec<u8>, names: &str) {
    out.extend_from_slice(&(names.len() as u32).to_be_bytes());
    out.extend_from_slice(names.as_bytes());
}

fn kexinit_payload(kex: &str, host_keys: &str) -> Vec<u8> {
    let mut payload = vec![SSH_MSG_KEXINIT];
    payload.extend_from_slice(&[0xAB; KEXINIT_COOKIE_LEN]);
    for list in [
        kex,
        host_keys,
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
        "aes128-ctr",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512",
        "none,zlib@openssh.com",
        "none",
        "",
        "",
    ] {
        name_list(&mut payload, list);
    }
    payload.push(0);
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload
}

fn packet(payload: &[u8]) -> Vec<u8> {
    let padding = 4usize;
    let mut out = ((1 + payload.len() + padding) as u32)
        .to_be_bytes()
        .to_vec();
    out.push(padding as u8);
    out.extend_from_slice(payload);
    out.extend_from_slice(&[0; 4]);
    out
}

fn server_bytes(ident: &str, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = ident.as_bytes().to_vec();
    for p in packets {
        out.extend_from_slice(p);
    }
    out
}

/// One-shot fake SSH server: writes `bytes`, then collects what the client sent.
pub(crate) async fn fake_server(bytes: Vec<u8>) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        let _ = stream.read_to_end(&mut received).await;
        received
    });
    (port, handle)
}

fn local_network() -> ScanRequestNetwork {
    ScanRequestNetwork {
        allow_private: true,
        ..ScanRequestNetwork::default()
    }
}

async fn probe_bytes(bytes: Vec<u8>) -> Result<SshKexProbeResult> {
    let (port, _server) = fake_server(bytes).await;
    SshKexProbe::new("127.0.0.1", Some(port), local_network())
        .with_timeouts(Duration::from_secs(5), Duration::from_secs(5))
        .run()
        .await
}

pub(crate) fn kexinit_server(kex: &str, host_keys: &str) -> Vec<u8> {
    server_bytes(
        "SSH-2.0-OpenSSH_9.9 Ubuntu-3\r\n",
        &[packet(&kexinit_payload(kex, host_keys))],
    )
}

#[tokio::test]
async fn pq_hybrid_server_is_reported_with_banner_lists_and_partial_exposure() {
    let (logs, _guard) = capture();
    let mut bytes = b"Welcome to the fake SSH server\r\nsecond pre-banner line\n".to_vec();
    bytes.extend(server_bytes(
        "SSH-2.0-OpenSSH_9.9 Ubuntu-3\r\n",
        &[
            packet(&[SSH_MSG_IGNORE, 0, 0, 0, 0]),
            packet(&[SSH_MSG_DEBUG, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            packet(&kexinit_payload(PQ_KEX, HOST_KEYS)),
        ],
    ));
    let (port, server) = fake_server(bytes).await;

    let result = SshKexProbe::new(format!("127.0.0.1:{port}"), None, local_network())
        .run()
        .await
        .expect("probe should succeed");

    assert_eq!(result.host, "127.0.0.1");
    assert_eq!(result.port, port);
    assert_eq!(result.address, format!("127.0.0.1:{port}"));
    assert_eq!(result.banner, "SSH-2.0-OpenSSH_9.9 Ubuntu-3");
    assert_eq!(result.protocol_version, "2.0");
    assert_eq!(result.software, "OpenSSH_9.9");
    assert_eq!(result.comments.as_deref(), Some("Ubuntu-3"));
    assert_eq!(result.pre_banner_lines, 2);
    assert!(result.pq_hybrid_offered);
    assert_eq!(
        result.preferred_kex.as_deref(),
        Some("mlkem768x25519-sha256")
    );
    assert!(result.preferred_kex_is_pq_hybrid);
    assert_eq!(result.pq_hybrid_kex.len(), 3);
    assert_eq!(
        result.classical_kex,
        vec![
            "curve25519-sha256",
            "ecdh-sha2-nistp256",
            "diffie-hellman-group14-sha256"
        ]
    );
    assert_eq!(result.kex_extension_markers.len(), 2);
    assert!(result.unrecognized_kex.is_empty());
    assert_eq!(result.quantum_vulnerable_host_keys.len(), 3);
    assert!(result.pqc_host_keys.is_empty());
    assert_eq!(result.ciphers_client_to_server.len(), 2);
    assert_eq!(result.ciphers_server_to_client, vec!["aes128-ctr"]);
    assert_eq!(result.macs_client_to_server.len(), 1);
    assert_eq!(result.macs_server_to_client, vec!["hmac-sha2-512"]);
    assert_eq!(result.compression_client_to_server.len(), 2);
    assert_eq!(result.compression_server_to_client, vec!["none"]);
    assert_eq!(result.hndl_exposure, SshHndlExposure::Partial);
    assert!(result.has_findings());
    assert!(result.notes[0].contains("classical key exchange remains negotiable"));
    assert!(result.notes.iter().any(|n| n.contains("Host-key")));

    let received = server.await.unwrap();
    assert!(received.starts_with(CLIENT_IDENTIFICATION));
    assert_eq!(
        &received[CLIENT_IDENTIFICATION.len()..],
        disconnect_packet()
    );

    let logs = logged(&logs);
    assert!(logs.contains(COMPLETED_EVENT), "{logs}");
    assert!(logs.contains("\"outcome\":\"success\""), "{logs}");
    assert!(logs.contains("\"hndl_exposure\":\"partial\""), "{logs}");
    assert!(
        !logs.contains("127.0.0.1"),
        "target must not be logged: {logs}"
    );
}

#[tokio::test]
async fn classical_only_server_has_high_exposure() {
    let result = probe_bytes(kexinit_server(
        "curve25519-sha256,diffie-hellman-group14-sha256,weird-kex@example.com",
        HOST_KEYS,
    ))
    .await
    .unwrap();

    assert!(!result.pq_hybrid_offered);
    assert_eq!(result.hndl_exposure, SshHndlExposure::High);
    assert_eq!(result.unrecognized_kex, vec!["weird-kex@example.com"]);
    assert!(result.notes[0].contains("No PQ hybrid key exchange offered"));
    assert!(result.has_findings());
}

#[tokio::test]
async fn pq_only_server_is_mitigated_and_pq_host_keys_are_split_out() {
    let result = probe_bytes(server_bytes(
        "SSH-1.99-FakeSSH_1\n",
        &[packet(&kexinit_payload(
            "kex-strict-s-v00@openssh.com,sntrup761x25519-sha512",
            "ssh-mldsa65,ssh-ed25519",
        ))],
    ))
    .await
    .unwrap();

    assert_eq!(result.protocol_version, "1.99");
    assert!(result.comments.is_none());
    assert_eq!(
        result.preferred_kex.as_deref(),
        Some("sntrup761x25519-sha512")
    );
    assert_eq!(result.hndl_exposure, SshHndlExposure::Mitigated);
    assert!(!result.has_findings());
    assert_eq!(result.pqc_host_keys, vec!["ssh-mldsa65"]);
    assert!(result.notes[0].contains("Only PQ hybrid"));
}

#[tokio::test]
async fn classical_first_preference_gets_an_ordering_note() {
    let result = probe_bytes(kexinit_server(
        "curve25519-sha256,mlkem768x25519-sha256",
        "ssh-mldsa65",
    ))
    .await
    .unwrap();

    assert!(!result.preferred_kex_is_pq_hybrid);
    assert!(
        result
            .notes
            .iter()
            .any(|n| n.contains("lists a classical key exchange first"))
    );
    assert!(!result.notes.iter().any(|n| n.contains("Host-key")));
}

#[tokio::test]
async fn kexinit_with_only_extension_markers_has_no_preferred_kex() {
    let result = probe_bytes(kexinit_server("ext-info-s", HOST_KEYS))
        .await
        .unwrap();
    assert!(result.preferred_kex.is_none());
    assert!(!result.preferred_kex_is_pq_hybrid);
}

async fn expect_error(bytes: Vec<u8>, needle: &str) {
    let error = probe_bytes(bytes).await.expect_err("probe should fail");
    assert!(error.to_string().contains(needle), "{needle}: {error}");
}

#[tokio::test]
async fn malformed_identification_is_rejected() {
    expect_error(b"SSH-1.5-OldSSH\r\n".to_vec(), "SSH-1.5").await;
    expect_error(b"SSH-20\r\n".to_vec(), "malformed SSH identification").await;
    let long = format!("SSH-2.0-{}\r\n", "a".repeat(260));
    expect_error(long.into_bytes(), "exceeds 255 bytes").await;
    let flood = "noise\r\n".repeat(MAX_PRE_BANNER_LINES + 1);
    expect_error(flood.into_bytes(), "too many lines").await;
    expect_error(
        vec![b'x'; MAX_PRE_BANNER_LINE + 10],
        "exceeds the size limit",
    )
    .await;
    expect_error(b"HTTP/1.1 400".to_vec(), "closed the connection").await;
}

#[tokio::test]
async fn malformed_packets_are_rejected_with_limits() {
    let ident = "SSH-2.0-Fake\r\n";
    let oversized = (MAX_PACKET_LENGTH + 1).to_be_bytes().to_vec();
    expect_error(server_bytes(ident, &[oversized]), "outside 5..=35000").await;
    expect_error(server_bytes(ident, &[vec![0, 0, 0, 1]]), "outside").await;
    expect_error(
        server_bytes(ident, &[vec![0, 0, 0, 5, 9, 0, 0, 0, 0]]),
        "padding length exceeds",
    )
    .await;
    expect_error(
        server_bytes(ident, &[vec![0, 0, 0, 5, 4, 0, 0, 0, 0]]),
        "empty SSH packet",
    )
    .await;
    expect_error(
        server_bytes(ident, &[packet(&[SSH_MSG_DISCONNECT, 0])]),
        "got message type 1",
    )
    .await;
    let ignores: Vec<Vec<u8>> = (0..MAX_PACKETS_BEFORE_KEXINIT)
        .map(|_| packet(&[SSH_MSG_IGNORE]))
        .collect();
    expect_error(
        server_bytes(ident, &ignores),
        "did not send SSH_MSG_KEXINIT",
    )
    .await;
    expect_error(
        server_bytes(ident, &[packet(&[SSH_MSG_KEXINIT, 1, 2])]),
        "truncated",
    )
    .await;
    let mut truncated_list = kexinit_payload("curve25519-sha256", HOST_KEYS);
    truncated_list.truncate(1 + KEXINIT_COOKIE_LEN + 6);
    expect_error(server_bytes(ident, &[packet(&truncated_list)]), "truncated").await;
    let mut binary = vec![SSH_MSG_KEXINIT];
    binary.extend_from_slice(&[0; KEXINIT_COOKIE_LEN]);
    binary.extend_from_slice(&[0, 0, 0, 2, b'a', 0x01]);
    expect_error(server_bytes(ident, &[packet(&binary)]), "non-printable").await;
    // Server closes in the middle of a packet.
    expect_error(server_bytes(ident, &[vec![0, 0, 0, 40, 4]]), "").await;
}

#[test]
fn sanitize_replaces_control_characters() {
    assert_eq!(sanitize(b"SSH-2.0-x\x1b[31m\xff"), "SSH-2.0-x?[31m?");
}

#[test]
fn disconnect_packet_is_block_aligned_with_minimum_padding() {
    let packet = disconnect_packet();
    assert_eq!(packet.len() % 8, 0);
    assert!(packet[4] >= 4);
    assert_eq!(packet[5], SSH_MSG_DISCONNECT);
    let length = u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize;
    assert_eq!(length + 4, packet.len());
}

#[test]
fn hndl_exposure_labels_are_stable() {
    assert_eq!(SshHndlExposure::High.as_str(), "high");
    assert_eq!(SshHndlExposure::Partial.as_str(), "partial");
    assert_eq!(SshHndlExposure::Mitigated.as_str(), "mitigated");
    assert_eq!(
        serde_json::to_string(&SshHndlExposure::Partial).unwrap(),
        "\"partial\""
    );
}

struct BrokenStream;

impl AsyncRead for BrokenStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::other("read broke")))
    }
}

impl AsyncWrite for BrokenStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::Error::other("write broke")))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn broken_streams_surface_read_errors_and_log_failed_disconnects() {
    let mut reader = tokio::io::BufReader::new(BrokenStream);
    let error = read_line(&mut reader, 10)
        .await
        .expect_err("read must fail");
    assert!(error.to_string().contains("read broke"), "{error}");

    let mut flush_target = BrokenStream;
    assert!(flush_target.flush().await.is_ok());
    assert!(flush_target.shutdown().await.is_ok());

    let (logs, _guard) = capture();
    send_disconnect(&mut BrokenStream).await;
    let logs = logged(&logs);
    assert!(
        logs.contains("pqc.ssh_kex_probe.disconnect_failed"),
        "{logs}"
    );
}

#[tokio::test]
async fn ssrf_rules_block_loopback_unless_allowed() {
    let (logs, _guard) = capture();
    let error = SshKexProbe::new("127.0.0.1", None, ScanRequestNetwork::default())
        .run()
        .await
        .expect_err("loopback must be refused without --allow-private");
    assert!(!error.to_string().is_empty());
    let logs = logged(&logs);
    assert!(logs.contains("\"outcome\":\"failure\""), "{logs}");

    let scoped = ScanRequestNetwork {
        allow_cidrs: vec!["10.0.0.0/8".parse().unwrap()],
        ..ScanRequestNetwork::default()
    };
    let error = SshKexProbe::new("127.0.0.1", None, scoped)
        .run()
        .await
        .expect_err("loopback is outside the allowed CIDR");
    assert!(error.to_string().contains("--allow-private"), "{error}");
}

#[tokio::test]
async fn ip_family_filter_and_connect_failures_are_reported() {
    let ipv6_only = ScanRequestNetwork {
        ipv6_only: true,
        ..local_network()
    };
    let error = SshKexProbe::new("127.0.0.1", Some(22), ipv6_only)
        .run()
        .await
        .expect_err("no IPv6 address");
    assert!(error.to_string().contains("IP family"), "{error}");

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let (logs, _guard) = capture();
    SshKexProbe::new("127.0.0.1", Some(port), local_network())
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(2))
        .run()
        .await
        .expect_err("closed port must fail");
    let logs = logged(&logs);
    assert!(logs.contains("pqc.ssh_kex_probe.connect_failed"), "{logs}");
}

#[tokio::test]
async fn silent_server_hits_the_io_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(stream);
    });
    let error = SshKexProbe::new("127.0.0.1", Some(port), local_network())
        .with_timeouts(Duration::from_secs(2), Duration::from_millis(200))
        .run()
        .await
        .expect_err("silent server must time out");
    assert!(matches!(error, TlsError::Timeout { .. }), "{error}");
}
