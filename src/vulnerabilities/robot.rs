// ROBOT (Return Of Bleichenbacher's Oracle Threat) Vulnerability Test
// Vendor CVEs listed on https://robotattack.org/ (see ROBOT_CVES)
//
// ROBOT is a variant of Bleichenbacher's attack against RSA PKCS#1 v1.5 encryption.
// It affects TLS implementations that support RSA key exchange.

use crate::Result;
use crate::constants::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_CHANGE_CIPHER_SPEC, TLS_HANDSHAKE_TIMEOUT,
};
use crate::utils::network::Target;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Every vendor CVE assigned to ROBOT, as listed on <https://robotattack.org/>.
/// ROBOT is a class of Bleichenbacher oracles, so the scan cannot tell which
/// vendor stack answered; the finding carries the whole list.
pub const ROBOT_CVES: &str = "CVE-2017-6168, CVE-2017-17382, CVE-2017-17427, CVE-2017-17428, \
CVE-2017-12373, CVE-2017-13098, CVE-2017-1000385, CVE-2017-13099, CVE-2017-17841, \
CVE-2018-1388, CVE-2018-5762, CVE-2017-18268, CVE-2017-15533, CVE-2018-9192, \
CVE-2018-9194, CVE-2016-6883, CVE-2012-5081";
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

mod alert_signal;
mod certificate;
mod client_hello;
mod messages;
mod oracle_analysis;
mod result;

use alert_signal::RobotResponse;
pub use result::{RobotStatus, RobotTestResult};

/// Record version for the client's second flight: the version the ServerHello
/// selected, or the server's record version when no ServerHello is present.
/// Implementations reject records whose version differs from the negotiated
/// one, which would mask a padding oracle behind a uniform protocol alert.
fn negotiated_version(server_flight: &[u8]) -> u16 {
    let server_hello_version = (server_flight.get(5) == Some(&0x02))
        .then(|| server_flight.get(9..11))
        .flatten();
    let version = server_hello_version.or_else(|| server_flight.get(1..3));
    version.map_or(crate::constants::VERSION_TLS_1_2, |bytes| {
        u16::from_be_bytes([bytes[0], bytes[1]])
    })
}

/// Whether the server's flight opens with a ServerHello selecting one of the
/// offered RSA key-exchange suites. Anything else is logged and skipped.
fn selected_rsa_suite(server_flight: &[u8]) -> bool {
    match crate::vulnerabilities::cipher_probe::server_hello_cipher(server_flight) {
        Some(suite) if client_hello::RSA_KEY_EXCHANGE_CIPHERS.contains(&suite) => true,
        Some(suite) => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "vulnerability.robot.unoffered_suite", selected_suite = suite, outcome = "missing_sample", "ServerHello selected a cipher suite that was not offered; skipping the ROBOT sample");
            false
        }
        None => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.robot.server_hello_unreadable", response_bytes = server_flight.len(), outcome = "missing_sample", "ROBOT probe could not read the ServerHello cipher suite; recording a missing sample");
            false
        }
    }
}

fn record_probe_result(
    result: Result<Option<RobotResponse>>,
    variant: u8,
) -> Option<RobotResponse> {
    match result {
        Ok(response) => response,
        Err(err) => {
            let event_name = "vulnerability.robot.probe.failed";
            let error_type = "TlsError";
            let error_code = err.observability_code();
            let outcome = "missing_sample";
            #[rustfmt::skip] tracing::debug!(event_name, vector_index = variant, error_type, error_code, outcome, "ROBOT probe failed transiently; recording a missing sample");
            None
        }
    }
}

/// Classify a read error on the second-flight answer: a peer close and a reset
/// are oracle signals, anything else a missing sample.
fn connection_ending(err: &std::io::Error) -> Option<RobotResponse> {
    match err.kind() {
        std::io::ErrorKind::UnexpectedEof => Some(RobotResponse::ConnectionClosed),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => {
            Some(RobotResponse::ConnectionReset)
        }
        kind => {
            #[rustfmt::skip] tracing::debug!(event_name = "vulnerability.robot.response_read_failed", error_kind = %kind, outcome = "missing_sample", "ROBOT response read failed; recording a missing sample");
            None
        }
    }
}

/// The sample of a probe whose second flight write failed. A reset reaches
/// the socket once: on Linux the failed write reports it (ECONNRESET) and the
/// read that follows sees only the end of the stream, while macOS reports it
/// to the read. Both are the server resetting the connection, so an end of
/// stream after a reset write is a reset, not a close, and vectors do not
/// differ by when the reset arrived.
fn answer_after_write(
    write_error: Option<std::io::ErrorKind>,
    answer: Option<RobotResponse>,
) -> Option<RobotResponse> {
    let write_reset = matches!(
        write_error,
        Some(std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted)
    );
    match answer {
        Some(RobotResponse::ConnectionClosed) if write_reset => {
            Some(RobotResponse::ConnectionReset)
        }
        answer => answer,
    }
}

/// ROBOT vulnerability tester
pub struct RobotTester {
    target: Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
    /// Probes whose ClientHello the server answered with a TLS alert, i.e. it
    /// refused every offered RSA key-exchange suite.
    rsa_refusals: AtomicUsize,
}

impl RobotTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            sni_hostname: None,
            rsa_refusals: AtomicUsize::new(0),
        }
    }

    /// Configure STARTTLS negotiation before each ROBOT oracle probe.
    pub fn with_starttls(
        mut self,
        protocol: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
        server_mode: bool,
    ) -> Self {
        self.starttls = protocol;
        self.starttls_hostname = hostname;
        self.starttls_server_mode = server_mode;
        self
    }

    /// Send `sni` (from `--sni-name`) instead of the target hostname as SNI.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_hostname = sni;
        self
    }

    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        crate::utils::target_addrs::first_socket_addr(&self.target)
    }

    /// Test for ROBOT vulnerability
    pub async fn test(&self) -> Result<RobotTestResult> {
        let started = std::time::Instant::now();
        let status = self.test_robot_oracle().await?;
        let outcome = match status {
            RobotStatus::Vulnerable => "vulnerable",
            RobotStatus::WeakOracle => "weak_oracle",
            RobotStatus::NotVulnerable => "not_vulnerable",
            RobotStatus::RsaKeyExchangeNotSupported => "not_applicable",
            RobotStatus::Inconclusive => "inconclusive",
        };
        #[rustfmt::skip]
        tracing::info!(event_name = "vulnerability.robot.completed", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), outcome, vulnerable = matches!(status, RobotStatus::Vulnerable), "ROBOT vulnerability probe completed");
        Ok(RobotTestResult::from_status(status))
    }

    /// Test for ROBOT padding oracle
    ///
    /// Uses multiple test vectors to detect Bleichenbacher-style padding oracles.
    /// Testing methodology based on ROBOT attack research which found that different
    /// error codes or timing differences can reveal oracle behavior.
    async fn test_robot_oracle(&self) -> Result<RobotStatus> {
        // Test with multiple different invalid RSA paddings
        // ROBOT research shows that 3+ test vectors can reveal oracle behavior
        // but we should use timing analysis as well for robust detection
        const TEST_VECTORS: [u8; 5] = [0, 1, 2, 3, 4];
        const MIN_SAMPLES: usize = 3;

        // A real Bleichenbacher oracle is deterministic: a given malformed padding
        // always yields the same alert. Multi-backend CDNs / load balancers return
        // varying alerts for the SAME input across separate connections, which must
        // not be mistaken for an oracle. Probe each vector across multiple rounds
        // and keep the responses per vector so the verdict can require per-vector
        // determinism before reporting an oracle.
        const CONFIRMATION_ROUNDS: usize = 2;
        let mut responses: Vec<Option<RobotResponse>> =
            Vec::with_capacity(TEST_VECTORS.len() * CONFIRMATION_ROUNDS);
        let mut per_vector: Vec<Vec<RobotResponse>> = vec![Vec::new(); TEST_VECTORS.len()];
        self.rsa_refusals.store(0, Ordering::Relaxed);

        for _round in 0..CONFIRMATION_ROUNDS {
            for (variant, vector_responses) in
                TEST_VECTORS.iter().copied().zip(per_vector.iter_mut())
            {
                // A transient error is recorded as a missing sample rather than
                // aborting the whole probe set (MIN_SAMPLES gates the verdict).
                match record_probe_result(self.send_invalid_rsa_ciphertext(variant).await, variant)
                {
                    Some(response) => {
                        vector_responses.push(response.clone());
                        responses.push(Some(response));
                    }
                    None => responses.push(None),
                }

                // Small delay to avoid rate limiting
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }

        // Count answered probes; only the records feed the byte-pattern analysis.
        let answered = responses.iter().flatten().count();
        let successful_responses: Vec<_> = responses
            .iter()
            .flatten()
            .filter_map(|response| match response {
                RobotResponse::Record(record) => Some(record),
                _ => None,
            })
            .collect();

        if answered < MIN_SAMPLES {
            // A server that answers every RSA-only ClientHello with an alert
            // does not offer RSA key exchange, so the Bleichenbacher oracle
            // cannot exist; anything else is inconclusive.
            let refusals = self.rsa_refusals.load(Ordering::Relaxed);
            if refusals > 0 && refusals == responses.len() {
                return Ok(RobotStatus::RsaKeyExchangeNotSupported);
            }
            return Ok(RobotStatus::Inconclusive);
        }

        Ok(oracle_analysis::classify_responses(
            &successful_responses,
            &per_vector,
            CONFIRMATION_ROUNDS,
        ))
    }

    /// Send ClientKeyExchange with invalid RSA ciphertext
    async fn send_invalid_rsa_ciphertext(&self, variant: u8) -> Result<Option<RobotResponse>> {
        self.send_invalid_rsa_ciphertext_addr(self.probe_addr()?, variant)
            .await
    }

    async fn send_invalid_rsa_ciphertext_addr(
        &self,
        addr: std::net::SocketAddr,
        variant: u8,
    ) -> Result<Option<RobotResponse>> {
        let hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());
        let mut stream = match crate::utils::network::connect_with_starttls(
            addr,
            TLS_HANDSHAKE_TIMEOUT,
            self.starttls,
            &hostname,
            self.starttls_server_mode,
        )
        .await
        {
            Ok(s) => s,
            Err(_) => return Ok(None),
        };

        // Send ClientHello
        let sni = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let client_hello = client_hello::tls12_rsa(sni.as_deref())?;
        stream.write_all(&client_hello).await?;

        // Read until ServerHelloDone so the full certificate chain is in the buffer,
        // even for large chains (e.g. RSA-4096) that span multiple TLS records.
        // Warning alerts ahead of the ServerHello (unrecognized_name for the
        // SNI) are dropped, so they are not mistaken for a refusal.
        let mut buffer = vec![0u8; 32768];
        let total = super::handshake_read::read_until_server_hello_done(
            &mut stream,
            &mut buffer,
            Duration::from_secs(3),
        )
        .await;
        if total == 0 {
            return Ok(None);
        }
        buffer.truncate(total);
        if buffer.first() == Some(&CONTENT_TYPE_ALERT) {
            self.rsa_refusals.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        // RFC 5246 §7.4.1.3: a server selecting a suite we did not offer is
        // not doing RSA key exchange with us, so the malformed RSA ciphertext
        // would test nothing; record a missing sample, not an oracle answer.
        if !selected_rsa_suite(&buffer) {
            return Ok(None);
        }
        let version = negotiated_version(&buffer);

        // Encrypt the ROBOT test vectors with the server's RSA public key from
        // the Certificate message, so every ciphertext is a valid RSA input.
        let rsa = certificate::extract_rsa_public_key(&buffer)?;

        // The second flight: ClientKeyExchange with the malformed padding,
        // ChangeCipherSpec and an (invalid) Finished, sent in one write as a
        // TLS client sends a flight.
        let mut second_flight =
            messages::client_key_exchange(&messages::robot_ciphertext(variant, &rsa)?, version)?;
        let [major, minor] = version.to_be_bytes();
        second_flight.extend_from_slice(&[
            CONTENT_TYPE_CHANGE_CIPHER_SPEC, // 0x14
            major,
            minor, // negotiated record version
            0x00,
            0x01, // Length: 1 byte
            0x01, // CCS message
        ]);
        second_flight.extend_from_slice(&messages::finished(version));
        let write_error = stream.write_all(&second_flight).await.err();
        if let Some(error) = &write_error {
            // A server that answers the ClientKeyExchange and closes before
            // the rest of the flight arrives fails this write, but its answer
            // (or the reset) is still waiting to be read: that is the sample.
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.robot.second_flight_write_failed", vector_index = variant, error_kind = %error.kind(), outcome = "reading_answer", "Server closed before the ROBOT second flight was written; reading its answer");
        }

        let answer = self
            .read_first_response_record(&mut stream, Duration::from_secs(2))
            .await?;
        Ok(answer_after_write(
            write_error.map(|error| error.kind()),
            answer,
        ))
    }

    /// Read the server's answer to the malformed second flight. How the
    /// server ends the connection without a record (timeout, close, reset) is
    /// an answer too; any other read failure is a missing sample.
    async fn read_first_response_record(
        &self,
        stream: &mut tokio::net::TcpStream,
        timeout_duration: Duration,
    ) -> Result<Option<RobotResponse>> {
        let mut header = [0u8; 5];
        match timeout(timeout_duration, stream.read_exact(&mut header)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Ok(connection_ending(&err)),
            Err(_) => return Ok(Some(RobotResponse::Timeout)),
        }

        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let total_len = match 5usize.checked_add(record_len) {
            Some(len) if len <= 1024 => len,
            _ => return Ok(None),
        };

        let mut response = vec![0u8; total_len];
        response[..5].copy_from_slice(&header);
        match timeout(timeout_duration, stream.read_exact(&mut response[5..])).await {
            Ok(Ok(_)) => Ok(Some(RobotResponse::Record(response))),
            _ => Ok(None),
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_FINISHED};
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::{X509Builder, X509NameBuilder};

    fn server_certificate_handshake() -> Vec<u8> {
        let rsa = Rsa::generate(1024).expect("RSA key should generate");
        let pkey = PKey::from_rsa(rsa).expect("PKey should build");
        let mut name = X509NameBuilder::new().expect("name builder should build");
        name.append_entry_by_text("CN", "robot.test")
            .expect("CN should set");
        let name = name.build();

        let mut builder = X509Builder::new().expect("X509 builder should build");
        builder.set_version(2).expect("version should set");
        builder.set_subject_name(&name).expect("subject should set");
        builder.set_issuer_name(&name).expect("issuer should set");
        builder.set_pubkey(&pkey).expect("pubkey should set");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("not_before should build"))
            .expect("not_before should set");
        builder
            .set_not_after(&Asn1Time::days_from_now(30).expect("not_after should build"))
            .expect("not_after should set");
        builder
            .sign(&pkey, MessageDigest::sha256())
            .expect("cert should sign");
        let cert_der = builder.build().to_der().expect("cert DER should serialize");

        let mut certificate_body = Vec::new();
        certificate_body.extend_from_slice(&((cert_der.len() + 3) as u32).to_be_bytes()[1..]);
        certificate_body.extend_from_slice(&(cert_der.len() as u32).to_be_bytes()[1..]);
        certificate_body.extend_from_slice(&cert_der);

        let mut handshake = vec![0x0b];
        handshake.extend_from_slice(&(certificate_body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&certificate_body);
        handshake.extend_from_slice(&[0x0e, 0x00, 0x00, 0x00]);

        let mut record = crate::vulnerabilities::test_support::server_hello_selecting(0x002f);
        record.extend_from_slice(&[0x16, 0x03, 0x03]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn test_robot_status() {
        assert_eq!(RobotStatus::Vulnerable, RobotStatus::Vulnerable);
        assert_ne!(RobotStatus::Vulnerable, RobotStatus::NotVulnerable);
    }

    #[tokio::test]
    async fn test_without_resolved_addresses_is_inconclusive() {
        let target = Target {
            hostname: "robot.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };

        let result = RobotTester::new(target)
            .test()
            .await
            .expect("an empty address list should produce a result");

        assert_eq!(result.status, RobotStatus::Inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn malformed_server_certificate_is_recorded_as_a_missing_sample() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            drop(listener);

            let mut client_hello = [0; 1024];
            assert!(
                socket
                    .read(&mut client_hello)
                    .await
                    .expect("ClientHello should be read")
                    > 0
            );
            socket
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00])
                .await
                .expect("malformed Certificate flight should be sent");
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let result = RobotTester::new(target)
            .test()
            .await
            .expect("a malformed certificate should remain an inconclusive probe");
        server.await.expect("mock server should finish");

        assert_eq!(result.status, RobotStatus::Inconclusive);
        assert!(!result.vulnerable);
    }

    #[tokio::test]
    async fn silent_peer_timeout_is_recorded_as_a_missing_sample() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let mut client_hello = [0; 4096];
            assert!(
                socket
                    .read(&mut client_hello)
                    .await
                    .expect("ClientHello should be read")
                    > 0
            );
            std::future::pending::<()>().await;
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let result = RobotTester::new(target)
            .send_invalid_rsa_ciphertext_addr(addr, 0)
            .await
            .expect("a read timeout should be treated as a missing sample");
        server.abort();

        assert!(result.is_none());
    }

    /// A server that answers before the second flight is written (the
    /// write then fails) still gave an answer: the reset is read as the
    /// sample instead of the failed write dropping it. Unix kernels only:
    /// the fixture needs the server's flight to stay readable after its
    /// reset arrived, and Winsock discards unread data when a reset arrives.
    #[cfg(not(windows))]
    #[tokio::test]
    async fn a_reset_before_the_second_flight_is_written_is_a_sample() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let certificate_handshake = server_certificate_handshake();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
            socket
                .write_all(&certificate_handshake)
                .await
                .expect("certificate flight should be sent");
            socket2::SockRef::from(&socket)
                .set_linger(Some(std::time::Duration::ZERO))
                .expect("abortive close should be configured");
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let (logs, guard) = crate::test_tracing::capture_json_logs();

        let response = RobotTester::new(target)
            .send_invalid_rsa_ciphertext_addr(addr, 2)
            .await
            .expect("a peer that closed early should not fail the probe");
        server.await.expect("reset fixture should finish");

        drop(guard);
        assert_eq!(response, Some(RobotResponse::ConnectionReset));
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .find(|event| {
                event["fields"]["event_name"] == "vulnerability.robot.second_flight_write_failed"
            })
            .unwrap_or_else(|| panic!("write failure should be logged: {logs}"));
        assert_eq!(event["level"], "DEBUG", "{event}");
        assert_eq!(event["fields"]["vector_index"], 2, "{event}");
        assert_eq!(event["fields"]["outcome"], "reading_answer", "{event}");
        assert!(event["fields"]["error_kind"].as_str().is_some(), "{event}");
    }

    /// Linux reports a reset to the failed write and then an end of stream to
    /// the read; that is still the server's reset.
    #[test]
    fn an_end_of_stream_after_a_reset_write_is_a_reset() {
        use RobotResponse::{ConnectionClosed, ConnectionReset, Timeout};
        use std::io::ErrorKind;
        let cases = [
            (
                Some(ErrorKind::ConnectionReset),
                Some(ConnectionClosed),
                Some(ConnectionReset),
            ),
            (
                Some(ErrorKind::ConnectionAborted),
                Some(ConnectionClosed),
                Some(ConnectionReset),
            ),
            (
                Some(ErrorKind::BrokenPipe),
                Some(ConnectionClosed),
                Some(ConnectionClosed),
            ),
            (None, Some(ConnectionClosed), Some(ConnectionClosed)),
            (
                Some(ErrorKind::ConnectionReset),
                Some(Timeout),
                Some(Timeout),
            ),
            (Some(ErrorKind::ConnectionReset), None, None),
        ];
        for (write_error, answer, expected) in cases {
            assert_eq!(
                answer_after_write(write_error, answer),
                expected,
                "{write_error:?}"
            );
        }
    }

    #[tokio::test]
    async fn reset_peer_errors_are_recorded_as_missing_samples() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            for _ in 0..10 {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                let mut client_hello = [0; 4096];
                assert!(
                    socket
                        .read(&mut client_hello)
                        .await
                        .expect("ClientHello should be read")
                        > 0
                );
                socket2::SockRef::from(&socket)
                    .set_linger(Some(std::time::Duration::ZERO))
                    .expect("abortive close should be configured");
            }
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let status = RobotTester::new(target)
            .test_robot_oracle()
            .await
            .expect("transient probe errors should remain inconclusive");
        server.await.expect("reset fixture should finish");

        assert_eq!(status, RobotStatus::Inconclusive);
    }

    #[tokio::test]
    async fn repeated_consistent_alert_samples_produce_a_classified_robot_result() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let certificate_handshake = server_certificate_handshake();
        let server = tokio::spawn(async move {
            for _ in 0..10 {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                let mut buffer = [0; 4096];
                let client_hello_bytes = socket
                    .read(&mut buffer)
                    .await
                    .expect("ClientHello should be read");
                assert!(client_hello_bytes > 0);
                socket
                    .write_all(&certificate_handshake)
                    .await
                    .expect("certificate flight should be sent");
                let client_flight_bytes = socket
                    .read(&mut buffer)
                    .await
                    .expect("invalid client flight should be read");
                assert!(client_flight_bytes > 0);
                socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                    .await
                    .expect("consistent alert should be sent");
            }
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let result = RobotTester::new(target)
            .test()
            .await
            .expect("complete alert samples should produce a classification");

        server
            .await
            .expect("mock server should complete all probe rounds");
        assert_ne!(result.status, RobotStatus::Inconclusive);
    }

    #[tokio::test]
    async fn warning_alert_before_the_server_hello_is_not_an_rsa_refusal() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (`openssl s_server -servername other`) was counted as a
        // refusal of every RSA suite, so ROBOT reported "server does not
        // accept RSA key exchange" for a server that does.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let mut flight = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70];
        flight.extend_from_slice(&server_certificate_handshake());
        let server = tokio::spawn(async move {
            for _ in 0..10 {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                let mut buffer = [0; 4096];
                assert!(socket.read(&mut buffer).await.unwrap() > 0);
                socket.write_all(&flight).await.unwrap();
                assert!(socket.read(&mut buffer).await.unwrap() > 0);
                socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                    .await
                    .unwrap();
            }
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let result = RobotTester::new(target).test().await.unwrap();
        server.await.expect("mock server should answer every probe");

        assert_eq!(result.status, RobotStatus::NotVulnerable);
    }

    #[tokio::test]
    async fn test_reports_confirmed_and_weak_robot_oracles() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let certificate_handshake = server_certificate_handshake();
        let server = tokio::spawn(async move {
            for probe_index in 0..20 {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                let mut buffer = [0; 4096];
                let client_hello_bytes = socket
                    .read(&mut buffer)
                    .await
                    .expect("ClientHello should be read");
                assert!(client_hello_bytes > 0);
                socket
                    .write_all(&certificate_handshake)
                    .await
                    .expect("certificate flight should be sent");
                let client_flight_bytes = socket
                    .read(&mut buffer)
                    .await
                    .expect("invalid client flight should be read");
                assert!(client_flight_bytes > 0);

                let vector = (probe_index % 5) as u8;
                let response = if probe_index < 10 {
                    let alert = if vector < 3 { 0x46 } else { 0x47 };
                    vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alert]
                } else {
                    vec![0x16, 0x03, 0x03, 0x00, 0x02, 0x01, vector]
                };
                socket
                    .write_all(&response)
                    .await
                    .expect("test response should be sent");
            }
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let tester = RobotTester::new(target);

        let confirmed = tester
            .test()
            .await
            .expect("confirmed oracle probe should finish");
        let weak = tester
            .test()
            .await
            .expect("weak oracle probe should finish");
        server.await.expect("mock server should finish all probes");

        assert_eq!(confirmed.status, RobotStatus::Vulnerable);
        assert_eq!(weak.status, RobotStatus::WeakOracle);
    }

    /// The classic Bleichenbacher oracle of the ROBOT paper: the correctly
    /// padded vector makes the server wait or hang up, while every malformed
    /// padding gets an alert. Ending the connection without a record must be
    /// compared like any other answer, not dropped as a missing sample.
    #[tokio::test]
    async fn alert_versus_silent_close_is_a_confirmed_oracle() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let certificate_handshake = server_certificate_handshake();
        let server = tokio::spawn(async move {
            for probe_index in 0..10 {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
                socket
                    .write_all(&certificate_handshake)
                    .await
                    .expect("certificate flight should be sent");
                // Read the whole second flight (ClientKeyExchange,
                // ChangeCipherSpec, Finished): closing with unread bytes
                // makes the kernel answer RST, which the client reads as a
                // reset instead of the silent close this vector models.
                for _ in 0..3 {
                    crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
                }
                if probe_index % 5 != 0 {
                    socket
                        .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                        .await
                        .expect("alert should be sent");
                }
                // Vector 0 (valid padding): close without any record.
            }
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let result = RobotTester::new(target).test().await.unwrap();
        server.await.expect("mock server should answer every probe");

        assert_eq!(result.status, RobotStatus::Vulnerable);
        assert!(result.vulnerable);
    }

    #[test]
    fn unexpected_read_errors_are_missing_samples() {
        assert_eq!(
            connection_ending(&std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
            Some(RobotResponse::ConnectionClosed)
        );
        assert_eq!(
            connection_ending(&std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
            Some(RobotResponse::ConnectionReset)
        );
        assert_eq!(
            connection_ending(&std::io::Error::from(std::io::ErrorKind::ConnectionAborted)),
            Some(RobotResponse::ConnectionReset)
        );
        assert_eq!(connection_ending(&std::io::Error::other("injected")), None);
    }

    #[test]
    fn test_build_finished_structure() {
        let msg = messages::finished(crate::constants::VERSION_TLS_1_2);
        assert_eq!(msg.first(), Some(&CONTENT_TYPE_HANDSHAKE));
        assert_eq!(msg.get(5), Some(&HANDSHAKE_TYPE_FINISHED));
    }

    #[test]
    fn negotiated_version_follows_server_hello_then_record_version() {
        let mut server_hello = vec![0x16, 0x03, 0x03, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26];
        server_hello.extend_from_slice(&[0x03, 0x01]);
        assert_eq!(negotiated_version(&server_hello), 0x0301);
        assert_eq!(negotiated_version(&server_certificate_handshake()), 0x0303);
        assert_eq!(negotiated_version(&[]), crate::constants::VERSION_TLS_1_2);
    }

    #[test]
    fn rsa_client_hello_offers_tls12_rsa_suites_with_sni() {
        let hello = client_hello::tls12_rsa(Some("robot.test")).unwrap();

        // TLS 1.2 maximum so TLS 1.2-only RSA servers can be probed.
        assert_eq!(&hello[9..11], &[0x03, 0x03]);
        let ciphers = crate::vulnerabilities::test_support::offered_cipher_suites(&hello);
        assert!(ciphers.contains(&0x009c));
        assert!(ciphers.iter().all(|suite| *suite < 0xc000));
        let extensions = crate::vulnerabilities::test_support::offered_extension_types(&hello);
        // SNI, and signature_algorithms so TLS 1.2 servers accept SHA-256 chains.
        assert!(extensions.contains(&0x0000));
        assert!(extensions.contains(&0x000d));
        assert!(
            !crate::vulnerabilities::test_support::offered_extension_types(
                &client_hello::tls12_rsa(None).unwrap()
            )
            .contains(&0)
        );
    }

    #[tokio::test]
    async fn server_refusing_rsa_key_exchange_is_not_vulnerable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let server = tokio::spawn(async move {
            for _ in 0..10 {
                let (mut socket, _) = listener.accept().await.expect("accept should succeed");
                let mut buffer = [0; 4096];
                assert!(socket.read(&mut buffer).await.unwrap() > 0);
                // handshake_failure: no shared (RSA key-exchange) cipher suite.
                socket
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                    .await
                    .expect("alert should be sent");
            }
        });
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let result = RobotTester::new(target).test().await.unwrap();
        server.await.expect("mock server should answer every probe");

        assert_eq!(result.status, RobotStatus::RsaKeyExchangeNotSupported);
        assert!(!result.vulnerable);
        assert!(result.details.contains("does not accept RSA key exchange"));
    }

    /// A server answering the RSA-only ClientHello with an ECDHE suite it was
    /// never offered is not doing RSA key exchange: its uniform answers to the
    /// malformed ciphertexts must not read as "not vulnerable".
    #[tokio::test]
    async fn server_selecting_an_unoffered_suite_leaves_robot_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_hello = crate::vulnerabilities::test_support::server_hello_selecting(0xc02f);
        let mut flight = server_hello.clone();
        // The RSA certificate and ServerHelloDone after the fixture's own
        // ServerHello.
        flight.extend_from_slice(&server_certificate_handshake()[server_hello.len()..]);
        let server = tokio::spawn(async move {
            for _ in 0..10 {
                let (mut socket, _) = listener.accept().await.unwrap();
                crate::vulnerabilities::test_support::read_client_hello(&mut socket).await;
                socket.write_all(&flight).await.unwrap();
                // Every second flight the client still sends gets the same
                // alert, which reads as a server without an oracle.
                let mut second_flight = [0u8; 4096];
                if matches!(socket.read(&mut second_flight).await, Ok(n) if n > 0) {
                    socket
                        .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a])
                        .await
                        .unwrap();
                }
            }
        });
        let target =
            Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()]).unwrap();

        let result = RobotTester::new(target).test().await.unwrap();
        server.await.unwrap();

        assert_eq!(result.status, RobotStatus::Inconclusive);
        assert!(!result.vulnerable);
    }

    #[test]
    fn test_build_client_hello_non_empty() {
        let hello = client_hello::tls12_rsa(Some("robot.test")).expect("ClientHello should build");
        assert!(!hello.is_empty());
        assert_eq!(hello.first(), Some(&CONTENT_TYPE_HANDSHAKE));
    }

    #[test]
    fn test_extract_rsa_key_len_rejects_missing_certificate() {
        let err =
            certificate::extract_rsa_public_key(&[]).expect_err("missing handshake should fail");
        assert!(
            err.to_string()
                .contains("Unable to determine RSA key length")
        );
    }

    #[test]
    fn test_extract_rsa_key_len_rejects_certificate_beyond_handshake() {
        let rsa = Rsa::generate(2048).expect("RSA key should generate");
        let pkey = PKey::from_rsa(rsa).expect("PKey should build");
        let mut name = X509NameBuilder::new().expect("name builder should build");
        name.append_entry_by_text("CN", "robot.test")
            .expect("CN should set");
        let name = name.build();

        let mut builder = X509Builder::new().expect("X509 builder should build");
        builder.set_version(2).expect("version should set");
        builder.set_subject_name(&name).expect("subject should set");
        builder.set_issuer_name(&name).expect("issuer should set");
        builder.set_pubkey(&pkey).expect("pubkey should set");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("not_before should build"))
            .expect("not_before should set");
        builder
            .set_not_after(&Asn1Time::days_from_now(30).expect("not_after should build"))
            .expect("not_after should set");
        builder
            .sign(&pkey, MessageDigest::sha256())
            .expect("cert should sign");
        let cert_der = builder.build().to_der().expect("cert DER should serialize");

        let cert_len = cert_der.len();
        let mut record = vec![
            0x16,
            0x03,
            0x03,
            0x00,
            0x00, // record header
            0x0b,
            0x00,
            0x00,
            0x06, // Certificate hs_len excludes DER
            0x00,
            0x00,
            0x00, // certificate_list length placeholder
            ((cert_len >> 16) & 0xff) as u8,
            ((cert_len >> 8) & 0xff) as u8,
            (cert_len & 0xff) as u8,
        ];
        record.extend_from_slice(&cert_der);
        let record_len = record.len() - 5;
        record[3] = ((record_len >> 8) & 0xff) as u8;
        record[4] = (record_len & 0xff) as u8;

        let err = certificate::extract_rsa_public_key(&record)
            .expect_err("certificate bytes outside hs_len must be ignored");
        assert!(
            err.to_string()
                .contains("ROBOT Certificate list length mismatch")
        );
    }

    #[test]
    fn test_extract_rsa_key_len_rejects_certificate_list_mismatch() {
        let record = [
            0x16, 0x03, 0x03, 0x00, 0x0a, // record header
            0x0b, 0x00, 0x00, 0x06, // Certificate handshake
            0x00, 0x00, 0x02, // list claims 2 bytes, but body has 3 bytes after list len
            0x00, 0x00, 0x00,
        ];

        let err =
            certificate::extract_rsa_public_key(&record).expect_err("mismatched list should fail");
        assert!(
            err.to_string()
                .contains("ROBOT Certificate list length mismatch")
        );
    }

    #[test]
    fn test_alert_description_code_rejects_trailing_bytes() {
        let response = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00];
        assert_eq!(alert_signal::alert_description_code(&response), None);
    }

    #[test]
    fn test_robot_alert_code_signal_requires_confirmed_samples() {
        let alert_46 = RobotResponse::Record(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]);
        let alert_47 = RobotResponse::Record(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x47]);
        let per_vector = vec![vec![alert_46], vec![alert_47]];

        assert_eq!(
            alert_signal::classify(&per_vector, 2),
            alert_signal::CodeSignal::Inconclusive
        );
    }

    #[test]
    fn test_robot_alert_code_signal_flags_confirmed_oracle() {
        let alert_46 = RobotResponse::Record(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]);
        let alert_47 = RobotResponse::Record(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x47]);
        let per_vector = vec![
            vec![alert_46.clone(), alert_46],
            vec![alert_47.clone(), alert_47],
        ];

        assert_eq!(
            alert_signal::classify(&per_vector, 2),
            alert_signal::CodeSignal::ConfirmedOracle
        );
    }

    #[tokio::test]
    async fn test_robot_reads_fragmented_final_alert_record() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            server.write_all(&[0x15, 0x03, 0x03]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            server.write_all(&[0x00, 0x02, 0x02, 0x46]).await.unwrap();
        });

        let mut header = [0u8; 5];
        timeout(Duration::from_secs(2), client.read_exact(&mut header))
            .await
            .unwrap()
            .unwrap();
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut response = vec![0u8; 5 + record_len];
        response[..5].copy_from_slice(&header);
        timeout(
            Duration::from_secs(2),
            client.read_exact(&mut response[5..]),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&response, &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]);

        writer.await.unwrap();
    }

    #[tokio::test]
    async fn test_invalid_rsa_probe_completes_against_local_tls_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        let certificate_handshake = server_certificate_handshake();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept should succeed");
            let mut buffer = [0; 4096];
            let client_hello_bytes = socket
                .read(&mut buffer)
                .await
                .expect("ClientHello should be read");
            assert!(client_hello_bytes > 0, "ClientHello should not be empty");
            socket
                .write_all(&certificate_handshake[..certificate_handshake.len() - 4])
                .await
                .expect("certificate handshake should be sent");
            tokio::time::sleep(Duration::from_millis(20)).await;
            socket
                .write_all(&certificate_handshake[certificate_handshake.len() - 4..])
                .await
                .expect("ServerHelloDone should be sent separately");
            let client_flight_bytes = socket
                .read(&mut buffer)
                .await
                .expect("client key exchange should be read");
            assert!(client_flight_bytes > 0, "client flight should not be empty");
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                .await
                .expect("alert should be sent");
        });

        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");
        let tester = RobotTester::new(target);
        let response = tester
            .send_invalid_rsa_ciphertext_addr(addr, 1)
            .await
            .expect("local ROBOT probe should complete")
            .expect("peer alert should be returned");
        server.await.expect("mock server should finish");

        assert_eq!(
            response,
            RobotResponse::Record(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
        );
    }

    #[tokio::test]
    async fn test_invalid_rsa_probe_returns_none_when_connect_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("local addr should exist");
        drop(listener);
        let target = Target::with_ips("robot.test".to_string(), addr.port(), vec![addr.ip()])
            .expect("test target should be valid");

        let response = RobotTester::new(target)
            .send_invalid_rsa_ciphertext_addr(addr, 0)
            .await
            .expect("connection failure should remain an absent sample");

        assert!(response.is_none());
    }

    #[tokio::test]
    async fn test_invalid_rsa_probe_returns_none_when_peer_closes_before_certificate() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = [0; 1024];
            assert!(socket.read(&mut client_hello).await.unwrap() > 0);
            drop(socket);
        });
        let target = Target::with_ips("robot.test".to_string(), address.port(), vec![address.ip()])
            .expect("test target should be valid");

        assert_eq!(
            RobotTester::new(target)
                .send_invalid_rsa_ciphertext_addr(address, 1)
                .await
                .expect("peer close should remain an empty sample"),
            None
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_first_response_record_rejects_timeout_oversize_and_truncation() {
        use tokio::io::AsyncWriteExt;

        async fn read_fixture(
            bytes: &'static [u8],
            timeout_ms: u64,
            hold_open_ms: u64,
        ) -> Option<RobotResponse> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener should bind");
            let address = listener.local_addr().expect("local address should exist");
            let server = tokio::spawn(async move {
                let (mut peer, _) = listener.accept().await.expect("accept should succeed");
                if !bytes.is_empty() {
                    peer.write_all(bytes)
                        .await
                        .expect("fixture bytes should write");
                }
                tokio::time::sleep(Duration::from_millis(hold_open_ms)).await;
            });
            let mut client = tokio::net::TcpStream::connect(address)
                .await
                .expect("client should connect");
            let target =
                Target::with_ips("robot.test".to_string(), address.port(), vec![address.ip()])
                    .expect("target should be valid");
            let result = RobotTester::new(target)
                .read_first_response_record(&mut client, Duration::from_millis(timeout_ms))
                .await
                .expect("record reads should report incomplete records as absent");
            server.await.expect("fixture server should finish");
            result
        }

        // A silent peer and a peer that closes without a record are answers
        // (ROBOT oracle signals), not missing samples.
        assert_eq!(read_fixture(&[], 5, 20).await, Some(RobotResponse::Timeout));
        assert_eq!(
            read_fixture(&[], 2_000, 0).await,
            Some(RobotResponse::ConnectionClosed)
        );
        assert!(
            read_fixture(&[0x15, 0x03, 0x03, 0x04, 0x00], 50, 0)
                .await
                .is_none()
        );
        assert!(
            read_fixture(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02], 50, 0)
                .await
                .is_none()
        );
    }
}

#[cfg(test)]
mod production_coverage_tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    struct Writer(Arc<Mutex<Vec<u8>>>);

    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Output {
        type Writer = Writer;

        fn make_writer(&'a self) -> Self::Writer {
            Writer(self.0.clone())
        }
    }

    #[test]
    fn transient_probe_errors_emit_a_safe_structured_event() {
        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();

        let result = crate::test_tracing::with_subscriber(subscriber, || {
            record_probe_result(Err(crate::TlsError::Timeout { duration: None }), 2)
        });
        assert_eq!(result, None);

        let captured_output = output.0.clone();
        let output = output.0.lock().unwrap();
        let event: serde_json::Value =
            serde_json::from_slice(&output).expect("probe failure should emit structured JSON");
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(
            event["fields"]["event_name"],
            "vulnerability.robot.probe.failed"
        );
        assert_eq!(event["fields"]["vector_index"], 2);
        assert_eq!(event["fields"]["error_code"], "timeout");
        assert_eq!(event["fields"]["outcome"], "missing_sample");
        Writer(captured_output)
            .flush()
            .expect("captured event writer should flush");
    }

    #[test]
    fn a_server_hello_selecting_an_unoffered_suite_is_a_logged_missing_sample() {
        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let flight = crate::vulnerabilities::test_support::server_hello_selecting(0xc02f);

        let selected = crate::test_tracing::with_subscriber(subscriber, || {
            (
                selected_rsa_suite(&flight),
                selected_rsa_suite(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0b, 0, 0, 0]),
                selected_rsa_suite(
                    &crate::vulnerabilities::test_support::server_hello_selecting(0x009c),
                ),
            )
        });
        assert_eq!(selected, (false, false, true));

        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "vulnerability.robot.unoffered_suite"
        );
        assert_eq!(events[0]["fields"]["selected_suite"], 0xc02f);
        assert_eq!(events[0]["fields"]["outcome"], "missing_sample");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "vulnerability.robot.server_hello_unreadable"
        );
    }

    #[tokio::test]
    async fn robot_probe_sends_sni_override_instead_of_target_hostname() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let (addr, captured) = spawn_sni_capture().await;
        let tester = RobotTester::new(sni_capture_target(addr))
            .with_sni(Some("vhost.example.test".to_string()));
        tester.test().await.expect("ROBOT should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );

        let (addr, captured) = spawn_sni_capture().await;
        RobotTester::new(sni_capture_target(addr))
            .test()
            .await
            .expect("ROBOT should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("localhost")
        );
    }
}
