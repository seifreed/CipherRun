use super::{
    GREASE_CIPHER_SUITES, GREASE_EXTENSIONS, GREASE_SUPPORTED_GROUPS, GreaseTestOutcome,
    GreaseTester,
};
use crate::Result;
use crate::constants::{BUFFER_SIZE_MAX_WITH_OVERHEAD, TLS_RECORD_HEADER_SIZE};
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Duration, timeout};

impl GreaseTester {
    fn add_sni(&self, builder: &mut ClientHelloBuilder) -> crate::Result<()> {
        if let Some(hostname) = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        ) {
            builder.add_sni(&hostname)?;
        }
        Ok(())
    }

    fn add_common_tls12_extensions(builder: &mut ClientHelloBuilder) -> crate::Result<()> {
        builder.add_signature_algorithms(&[
            (0x04, 0x03),
            (0x05, 0x03),
            (0x06, 0x03),
            (0x08, 0x04),
            (0x08, 0x05),
            (0x08, 0x06),
        ])?;
        builder.add_ec_point_formats();
        builder.add_renegotiation_info();
        builder.add_extended_master_secret();
        builder.add_session_ticket();
        Ok(())
    }

    /// Groups listed after the classical ones: the ML-KEM groups when the
    /// hello offers TLS 1.3, so a server accepting only post-quantum key
    /// exchange (`openssl s_server -groups MLKEM768`) answers the x25519 key
    /// share with a HelloRetryRequest instead of refusing every hello; TLS
    /// 1.2 has no ML-KEM key exchange, so its hellos list none.
    fn post_quantum_groups(&self) -> &'static [u16] {
        if self.offer_tls13 {
            crate::protocols::handshake::ML_KEM_GROUPS
        } else {
            &[]
        }
    }

    /// `groups` followed by [`Self::post_quantum_groups`].
    fn with_post_quantum_groups(&self, groups: &[u16]) -> Vec<u16> {
        let mut groups = groups.to_vec();
        groups.extend_from_slice(self.post_quantum_groups());
        groups
    }

    /// Offers TLS 1.3 when the server refused TLS 1.2: the TLS 1.3 suites, a
    /// supported_versions extension naming only TLS 1.3 and an x25519 key
    /// share (every hello also lists x25519 in supported_groups).
    fn add_tls13_offer(&self, builder: &mut ClientHelloBuilder) -> crate::Result<()> {
        if self.offer_tls13 {
            builder.add_ciphers(&TLS13_CIPHER_SUITES);
            builder.add_supported_versions(&[TLS13_VERSION])?;
            builder.add_key_share(X25519_GROUP)?;
        }
        Ok(())
    }

    fn build_grease_client_hello(builder: ClientHelloBuilder) -> crate::Result<Vec<u8>> {
        builder
            .build()
            .map_err(|e| crate::TlsError::Other(format!("GREASE ClientHello build failed: {}", e)))
    }

    /// Send raw TLS ClientHello and check server response
    pub(super) async fn send_client_hello(&self, client_hello: &[u8]) -> Result<GreaseTestOutcome> {
        Ok(classify_hello_response(
            &self.send_client_hello_response(client_hello).await?,
        ))
    }

    /// Sends a raw ClientHello and returns the server's first record(s);
    /// empty when the server closed the connection without answering.
    pub(super) async fn send_client_hello_response(&self, client_hello: &[u8]) -> Result<Vec<u8>> {
        self.send_client_hello_addr(self.probe_addr()?, client_hello)
            .await
            .map_err(|e| crate::TlsError::Other(format!("GREASE ClientHello failed: {e}")))
    }

    async fn send_client_hello_addr(
        &self,
        addr: std::net::SocketAddr,
        client_hello: &[u8],
    ) -> Result<Vec<u8>> {
        use crate::error::TlsError;

        let mut stream = self.starttls_connect(addr, Duration::from_secs(10)).await?;

        Self::write_client_hello(
            &mut stream,
            client_hello,
            crate::constants::TLS_HANDSHAKE_TIMEOUT,
        )
        .await?;

        // Read the full response so fragmented ServerHello/alert records do
        // not get misclassified as inconclusive.
        let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        let n =
            match Self::read_complete_response(&mut stream, &mut buffer, Duration::from_secs(10))
                .await
            {
                Ok(n) => n,
                Err(e) => return Err(TlsError::IoError { source: e }),
            };

        buffer.truncate(n);
        Ok(buffer)
    }

    async fn write_client_hello(
        stream: &mut (impl AsyncWrite + Unpin),
        client_hello: &[u8],
        write_timeout: Duration,
    ) -> Result<()> {
        let result = match timeout(write_timeout, stream.write_all(client_hello)).await {
            Ok(result) => result,
            Err(error) => Err(error.into()),
        };
        result.map_err(Into::into)
    }

    /// Build ClientHello with GREASE cipher suites interleaved with valid
    /// ciphers (`grease`), or the same hello without them (the control).
    pub(super) fn build_client_hello_with_grease_ciphers(
        &self,
        grease: bool,
    ) -> crate::Result<Vec<u8>> {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        add_suites_with_grease(&mut builder, if grease { 8 } else { 0 });

        self.add_sni(&mut builder)?;
        builder.add_supported_groups(&self.with_post_quantum_groups(&CLASSICAL_GROUPS))?;
        Self::add_common_tls12_extensions(&mut builder)?;

        self.add_tls13_offer(&mut builder)?;
        Self::build_grease_client_hello(builder)
    }

    /// Build ClientHello with GREASE extensions (`grease`), or without them.
    pub(super) fn build_client_hello_with_grease_extensions(
        &self,
        grease: bool,
    ) -> crate::Result<Vec<u8>> {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);

        builder.add_ciphers(&BASELINE_CIPHER_SUITES);
        self.add_sni(&mut builder)?;
        builder.add_supported_groups(&self.with_post_quantum_groups(&CLASSICAL_GROUPS))?;
        Self::add_common_tls12_extensions(&mut builder)?;

        // Add GREASE extensions per RFC 8701
        for grease_ext in GREASE_EXTENSIONS.iter().take(if grease { 5 } else { 0 }) {
            builder.add_extension(crate::protocols::Extension::new(
                *grease_ext,
                vec![
                    0x00,
                    0x01,
                    (*grease_ext >> 8) as u8,
                    (*grease_ext & 0xff) as u8,
                ],
            ));
        }

        self.add_tls13_offer(&mut builder)?;
        Self::build_grease_client_hello(builder)
    }

    /// Build ClientHello with GREASE supported groups (`grease`), or without.
    pub(super) fn build_client_hello_with_grease_groups(
        &self,
        grease: bool,
    ) -> crate::Result<Vec<u8>> {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);

        builder.add_ciphers(&BASELINE_CIPHER_SUITES);
        self.add_sni(&mut builder)?;

        // Add valid supported groups interleaved with GREASE values per RFC 8701
        let grease_groups = GREASE_SUPPORTED_GROUPS.iter().take(3);
        let mut groups = Vec::new();
        for (valid, grease_group) in CLASSICAL_GROUPS.iter().zip(grease_groups) {
            groups.push(*valid);
            if grease {
                groups.push(*grease_group);
            }
        }
        builder.add_supported_groups(&self.with_post_quantum_groups(&groups))?;

        Self::add_common_tls12_extensions(&mut builder)?;

        self.add_tls13_offer(&mut builder)?;
        Self::build_grease_client_hello(builder)
    }

    /// Build ClientHello with all GREASE values combined (`grease`), or the
    /// same hello without any of them.
    pub(super) fn build_client_hello_combined_grease(
        &self,
        grease: bool,
    ) -> crate::Result<Vec<u8>> {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);

        // Ciphers with GREASE interleaved. ECDSA and RSA suites are both
        // offered, matching the single-category GREASE probes.
        add_suites_with_grease(&mut builder, if grease { 5 } else { 0 });

        self.add_sni(&mut builder)?;

        // Add supported groups with GREASE
        let grease_count = if grease { 2 } else { 0 };
        let mut groups = vec![0x001d, 0x0017];
        groups.extend(GREASE_SUPPORTED_GROUPS.iter().take(grease_count).copied());
        builder.add_supported_groups(&self.with_post_quantum_groups(&groups))?;

        // ECDSA-only signature algorithms made RSA-certificate servers answer
        // handshake_failure, which was misreported as GREASE intolerance.
        Self::add_common_tls12_extensions(&mut builder)?;

        // Add GREASE extensions
        for grease_ext in GREASE_EXTENSIONS.iter().take(if grease { 3 } else { 0 }) {
            builder.add_extension(crate::protocols::Extension::new(
                *grease_ext,
                vec![0x00, 0x01, 0x00],
            ));
        }

        self.add_tls13_offer(&mut builder)?;
        Self::build_grease_client_hello(builder)
    }

    async fn read_complete_response(
        stream: &mut (impl AsyncRead + Unpin),
        buffer: &mut [u8],
        read_timeout: Duration,
    ) -> std::io::Result<usize> {
        use std::io::{Error, ErrorKind};

        let mut total = 0;
        while total < buffer.len() {
            match timeout(read_timeout, stream.read(&mut buffer[total..])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    total += n;
                    // A warning alert (unrecognized_name for the SNI) may
                    // precede the ServerHello without ending the handshake.
                    while let Some(skip) =
                        crate::protocols::tls_record::leading_warning_alert_len(&buffer[..total])
                    {
                        buffer.copy_within(skip..total, 0);
                        total -= skip;
                    }
                    if total >= TLS_RECORD_HEADER_SIZE {
                        let record_len = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
                        // The wire length is 16-bit, so adding the fixed TLS header cannot overflow.
                        let record_total = TLS_RECORD_HEADER_SIZE + record_len;
                        if record_total > buffer.len() {
                            return Err(Error::new(
                                ErrorKind::InvalidData,
                                "GREASE TLS record length exceeds buffer",
                            ));
                        }
                        if total >= record_total {
                            break;
                        }
                    }
                }
                Ok(Err(err))
                    if total == 0
                        && matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
                {
                    return Ok(0);
                }
                Ok(Err(err))
                    if total > 0
                        && matches!(
                            err.kind(),
                            ErrorKind::TimedOut
                                | ErrorKind::WouldBlock
                                | ErrorKind::UnexpectedEof
                                | ErrorKind::ConnectionReset
                        ) =>
                {
                    break;
                }
                Ok(Err(err)) => return Err(err),
                Err(_) if total > 0 => break,
                Err(_) => return Ok(0),
            }
        }

        Ok(total)
    }

    /// Test with GREASE cipher suites
    pub(super) async fn test_grease_cipher_suites(&self) -> Result<GreaseTestOutcome> {
        self.probe_category(Self::build_client_hello_with_grease_ciphers)
            .await
    }

    /// Test with GREASE extensions
    pub(super) async fn test_grease_extensions(&self) -> Result<GreaseTestOutcome> {
        self.probe_category(Self::build_client_hello_with_grease_extensions)
            .await
    }

    /// Test with GREASE supported groups
    pub(super) async fn test_grease_supported_groups(&self) -> Result<GreaseTestOutcome> {
        self.probe_category(Self::build_client_hello_with_grease_groups)
            .await
    }

    /// Test with combined GREASE values
    pub(super) async fn test_combined_grease(&self) -> Result<GreaseTestOutcome> {
        self.probe_category(Self::build_client_hello_combined_grease)
            .await
    }

    /// Sends the GREASE hello of a category. A refusal is GREASE intolerance
    /// only when the same hello without the GREASE values is accepted; a
    /// server that refuses both (one lacking the offered suites, say) says
    /// nothing about GREASE. A TLS 1.3-only server answers every TLS 1.2
    /// hello with protocol_version, so the category is probed again with
    /// hellos offering TLS 1.3, as testssl.sh sends GREASE in the highest
    /// protocol the server supports.
    async fn probe_category(&self, build: HelloBuilder) -> Result<GreaseTestOutcome> {
        let (outcome, control_refused_version) = self.probe_category_once(build).await?;
        if !control_refused_version {
            return Ok(outcome);
        }
        #[rustfmt::skip]
        tracing::debug!(event_name = "grease.probe.tls13_retry", outcome = "retry", "Server refused the TLS 1.2 control hello with protocol_version; probing GREASE over TLS 1.3");
        let mut tls13 = self.clone();
        tls13.offer_tls13 = true;
        Ok(tls13.probe_category_once(build).await?.0)
    }

    /// One GREASE/control round: the outcome, and whether the control hello
    /// was refused with a protocol_version alert.
    async fn probe_category_once(&self, build: HelloBuilder) -> Result<(GreaseTestOutcome, bool)> {
        let outcome = self.send_client_hello(&build(self, true)?).await?;
        if outcome != GreaseTestOutcome::Rejected {
            return Ok((outcome, false));
        }
        let control = self
            .send_client_hello_response(&build(self, false)?)
            .await?;
        let outcome = match classify_hello_response(&control) {
            GreaseTestOutcome::Tolerated => GreaseTestOutcome::Rejected,
            _ => GreaseTestOutcome::Inconclusive(
                "server also refused the same ClientHello without GREASE values".to_string(),
            ),
        };
        Ok((
            outcome,
            crate::protocols::tls_record::is_protocol_version_alert(&control),
        ))
    }
}

/// TLS 1.2-and-older suites every GREASE hello offers: AEAD, CBC, DHE,
/// static RSA, 3DES and RC4 with ECDSA, RSA and DSS authentication, then
/// NULL-encryption and anonymous suites last, so a legacy server (TLS 1.0
/// only, CBC, DHE, NULL or anonymous only) completes the handshake and its
/// answer to GREASE values means something.
const BASELINE_CIPHER_SUITES: [u16; 48] = [
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009e, 0x009f, 0xccaa, 0xc009, 0xc013, 0xc00a,
    0xc014, 0xc023, 0xc027, 0xc024, 0xc028, 0x0033, 0x0039, 0x0067, 0x006b, 0x0032, 0x0038, 0x009c,
    0x009d, 0x002f, 0x0035, 0x003c, 0x003d, 0xc008, 0xc012, 0x0016, 0x000a, 0xc007, 0xc011, 0x0005,
    0x0004, 0x0013,
    // NULL encryption: ECDHE-ECDSA/ECDHE-RSA-NULL-SHA, NULL-SHA256, NULL-SHA, NULL-MD5.
    0xc006, 0xc010, 0x003b, 0x0002, 0x0001,
    // Anonymous: AECDH-AES128/256-SHA, ADH-AES128-GCM-SHA256, ADH-AES128/256-SHA.
    0xc018, 0xc019, 0x00a6, 0x0034, 0x003a,
];

/// Adds the baseline suites, a GREASE suite after each of the first
/// `grease_count` of them (RFC 8701 values interleaved with real ones).
fn add_suites_with_grease(builder: &mut ClientHelloBuilder, grease_count: usize) {
    for (index, cipher) in BASELINE_CIPHER_SUITES.iter().enumerate() {
        builder.add_cipher(*cipher);
        if let Some(grease_cipher) = GREASE_CIPHER_SUITES[..grease_count].get(index) {
            builder.add_cipher(*grease_cipher);
        }
    }
}

/// TLS 1.3 cipher suites (RFC 8446 B.4) offered when probing over TLS 1.3.
const TLS13_CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
const TLS13_VERSION: u16 = 0x0304;
const X25519_GROUP: u16 = 0x001d;
/// x25519, secp256r1 and secp384r1, the groups every GREASE hello lists first.
const CLASSICAL_GROUPS: [u16; 3] = [X25519_GROUP, 0x0017, 0x0018];

/// Classifies a server's answer to a raw ClientHello; an empty answer means
/// the server closed the connection.
pub(super) fn classify_hello_response(response: &[u8]) -> GreaseTestOutcome {
    if response.is_empty() {
        // Connection closed - could be rejection or timeout
        return GreaseTestOutcome::Inconclusive(
            "Server closed connection without response".to_string(),
        );
    }
    classify_grease_response(response)
}

/// Builds a category's ClientHello with (`true`) or without its GREASE values.
type HelloBuilder = fn(&GreaseTester, bool) -> crate::Result<Vec<u8>>;

fn classify_grease_response(response: &[u8]) -> GreaseTestOutcome {
    if response.first() == Some(&0x15) {
        if response.len() < 7 {
            return GreaseTestOutcome::Inconclusive("Truncated TLS alert record".to_string());
        }

        let alert_record_len = usize::from(u16::from_be_bytes([response[3], response[4]]));
        if alert_record_len != 2 {
            return GreaseTestOutcome::Inconclusive(
                "Malformed TLS alert record length".to_string(),
            );
        }
        if response.len() != 5 + alert_record_len {
            return GreaseTestOutcome::Inconclusive(
                "TLS alert record length does not match buffer length".to_string(),
            );
        }

        let alert_level = response[5];
        let alert_description = response[6];
        return match alert_description {
            0x46 | 0x28 | 0x2F => GreaseTestOutcome::Rejected,
            0x32 => GreaseTestOutcome::Inconclusive("Server returned internal error".to_string()),
            _ => GreaseTestOutcome::Inconclusive(format!(
                "Server returned TLS alert {} (level {})",
                alert_description, alert_level
            )),
        };
    }

    if response.first() == Some(&0x16) {
        return match crate::protocols::handshake::ServerHelloParser::parse(response) {
            Ok(_) => GreaseTestOutcome::Tolerated,
            Err(_) => {
                GreaseTestOutcome::Inconclusive("Truncated or malformed ServerHello".to_string())
            }
        };
    }

    GreaseTestOutcome::Inconclusive(format!(
        "Unexpected response (first bytes: {:02X?})",
        response.get(..response.len().min(10)).unwrap_or(response)
    ))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{BUFFER_SIZE_DEFAULT, CONTENT_TYPE_HANDSHAKE};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{Duration, sleep};

    /// Replays scripted reads; an empty chunk is an orderly EOF and an
    /// exhausted script stalls forever (a silent peer).
    struct ScriptedReader(std::collections::VecDeque<std::io::Result<Vec<u8>>>);

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            match self.0.pop_front() {
                Some(Ok(bytes)) => {
                    buffer.put_slice(&bytes);
                    std::task::Poll::Ready(Ok(()))
                }
                Some(Err(error)) => std::task::Poll::Ready(Err(error)),
                None => std::task::Poll::Pending,
            }
        }
    }

    struct ScriptedWriter {
        pending: bool,
    }

    impl AsyncWrite for ScriptedWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buffer: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.pending {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "scripted write failure",
                )))
            }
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

    #[test]
    fn test_grease_client_hello_builders_with_and_without_sni() {
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            443,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        let tester = GreaseTester::new(target);
        let client_hellos = [
            tester.build_client_hello_with_grease_ciphers(true).unwrap(),
            tester
                .build_client_hello_with_grease_extensions(true)
                .unwrap(),
            tester.build_client_hello_with_grease_groups(true).unwrap(),
            tester.build_client_hello_combined_grease(true).unwrap(),
        ];
        assert!(client_hellos.iter().all(|hello| !hello.is_empty()));

        let ip_target = crate::utils::network::Target::with_ips(
            "127.0.0.1".to_string(),
            443,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        let no_sni_tester = GreaseTester::new(ip_target);
        assert!(
            !no_sni_tester
                .build_client_hello_with_grease_ciphers(true)
                .unwrap()
                .is_empty()
        );

        let overridden_tester = tester.with_sni(Some("override.example.test".to_string()));
        assert!(
            !overridden_tester
                .build_client_hello_combined_grease(true)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_write_client_hello_returns_write_errors_and_timeouts() {
        use std::io::ErrorKind;

        let error = GreaseTester::write_client_hello(
            &mut ScriptedWriter { pending: false },
            b"client hello",
            Duration::from_secs(1),
        )
        .await
        .expect_err("write errors must be returned to the probe caller");
        assert!(matches!(
            error,
            crate::TlsError::IoError { source } if source.kind() == ErrorKind::BrokenPipe
        ));

        let error = GreaseTester::write_client_hello(
            &mut ScriptedWriter { pending: true },
            b"client hello",
            Duration::from_millis(1),
        )
        .await
        .expect_err("a stalled write should respect the configured timeout");
        assert!(matches!(
            error,
            crate::TlsError::IoError { source } if source.kind() == ErrorKind::TimedOut
        ));
    }

    #[test]
    fn test_grease_client_hello_builder_maps_encoding_failures() {
        let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
        builder.set_session_id(&vec![0; 256]);

        let error = GreaseTester::build_grease_client_hello(builder)
            .expect_err("oversized session IDs should fail ClientHello encoding");

        assert!(
            error
                .to_string()
                .contains("GREASE ClientHello build failed")
        );
    }

    #[test]
    fn test_grease_client_hello_builder_propagates_invalid_sni() {
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            443,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        let tester =
            GreaseTester::new(target).with_sni(Some("x".repeat(usize::from(u16::MAX) + 1)));

        let error = tester
            .build_client_hello_with_grease_ciphers(true)
            .expect_err("an unencodable SNI hostname should be rejected");

        assert!(error.to_string().contains("SNI hostname"));
    }

    #[test]
    fn test_classify_grease_response_rejects_malformed_inputs() {
        for (response, expected) in [
            (
                vec![0x15, 0x03, 0x03, 0x00, 0x03, 0x02, 0x46],
                "Malformed TLS alert record length",
            ),
            (
                vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46, 0x00],
                "record length does not match buffer length",
            ),
            (vec![0x16, 0x03, 0x03, 0x00, 0x01, 0x02], "ServerHello"),
        ] {
            match classify_grease_response(&response) {
                GreaseTestOutcome::Inconclusive(reason) => {
                    assert!(reason.contains(expected));
                }
                _ => panic!("expected inconclusive"),
            }
        }
    }

    #[test]
    fn test_classify_grease_response_handles_alert_outcomes() {
        assert!(matches!(
            classify_grease_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02]),
            GreaseTestOutcome::Inconclusive(reason) if reason == "Truncated TLS alert record"
        ));

        for description in [0x46, 0x28, 0x2f] {
            assert_eq!(
                classify_grease_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description]),
                GreaseTestOutcome::Rejected
            );
        }

        assert!(matches!(
            classify_grease_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32]),
            GreaseTestOutcome::Inconclusive(reason) if reason == "Server returned internal error"
        ));
        assert!(matches!(
            classify_grease_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x0a]),
            GreaseTestOutcome::Inconclusive(reason) if reason.contains("alert 10 (level 1)")
        ));
    }

    #[test]
    fn test_classify_grease_response_accepts_a_complete_server_hello() {
        let mut response = vec![
            0x16, 0x03, 0x03, 0x00, 0x2c, // TLS record header
            0x02, 0x00, 0x00, 0x28, // ServerHello handshake header
            0x03, 0x03, // TLS 1.2 legacy version
        ];
        response.extend_from_slice(&[0; 32]);
        response.extend_from_slice(&[0x00, 0xc0, 0x2f, 0x00, 0x00, 0x00]);

        assert_eq!(
            classify_grease_response(&response),
            GreaseTestOutcome::Tolerated
        );
    }

    #[test]
    fn test_classify_grease_response_bounds_unexpected_response_preview() {
        let response = [0x17, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

        assert!(matches!(
            classify_grease_response(&response),
            GreaseTestOutcome::Inconclusive(reason)
                if reason.contains("Unexpected response") && !reason.contains("0B")
        ));
    }

    #[tokio::test]
    async fn test_read_complete_response_handles_fragmented_alert() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            let response = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];
            let _ = socket.write_all(&response[..TLS_RECORD_HEADER_SIZE]).await;
            sleep(Duration::from_millis(50)).await;
            let _ = socket.write_all(&response[TLS_RECORD_HEADER_SIZE..]).await;
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();

        let mut buffer = [0u8; 32];
        let n =
            GreaseTester::read_complete_response(&mut stream, &mut buffer, Duration::from_secs(10))
                .await
                .expect("read should succeed");
        assert_eq!(n, 7);
        match classify_grease_response(&buffer[..n]) {
            GreaseTestOutcome::Rejected => {}
            other => panic!("expected rejected, got {other:?}"),
        }

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_complete_response_skips_a_warning_alert_before_the_server_hello() {
        // Regression: a warning unrecognized_name alert ahead of the
        // ServerHello (`openssl s_server -servername other`) failed the GREASE
        // baseline ("Server returned TLS alert 112 (level 1)").
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_hello = [0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            let mut response = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x70];
            response.extend_from_slice(&server_hello);
            socket.write_all(&response).await.unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut buffer = [0u8; 32];
        let n =
            GreaseTester::read_complete_response(&mut stream, &mut buffer, Duration::from_secs(10))
                .await
                .expect("read should succeed");
        assert_eq!(&buffer[..n], &server_hello);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_complete_response_accepts_large_record_without_peer_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            let record_len = BUFFER_SIZE_DEFAULT as u16;
            let header = [
                CONTENT_TYPE_HANDSHAKE,
                0x03,
                0x03,
                (record_len >> 8) as u8,
                record_len as u8,
            ];
            socket.write_all(&header).await.unwrap();
            socket
                .write_all(&vec![0u8; BUFFER_SIZE_DEFAULT])
                .await
                .unwrap();
            sleep(Duration::from_secs(1)).await;
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();

        let mut buffer = vec![0u8; BUFFER_SIZE_MAX_WITH_OVERHEAD];
        let n =
            GreaseTester::read_complete_response(&mut stream, &mut buffer, Duration::from_secs(10))
                .await
                .expect("read should succeed");

        assert_eq!(n, TLS_RECORD_HEADER_SIZE + BUFFER_SIZE_DEFAULT);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_complete_response_rejects_record_larger_than_buffer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 16];
            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0x00, 0x20])
                .await
                .unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let error = GreaseTester::read_complete_response(
            &mut stream,
            &mut [0u8; 8],
            Duration::from_secs(10),
        )
        .await
        .expect_err("oversized TLS record should be rejected");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("exceeds buffer"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_complete_response_returns_partial_header_on_peer_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 32];
            let _ = socket.read(&mut request).await.unwrap();
            socket.write_all(&[0x16, 0x03]).await.unwrap();
            socket.shutdown().await.unwrap();
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut response = [0u8; 32];

        let bytes_read = GreaseTester::read_complete_response(
            &mut stream,
            &mut response,
            Duration::from_secs(10),
        )
        .await
        .expect("peer EOF after partial response should be recoverable");

        assert_eq!(bytes_read, 2);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_complete_response_returns_zero_when_peer_stays_silent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 32];
            let _ = socket.read(&mut request).await.unwrap();
            sleep(Duration::from_millis(50)).await;
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let bytes_read = GreaseTester::read_complete_response(
            &mut stream,
            &mut [0u8; 32],
            Duration::from_millis(5),
        )
        .await
        .expect("a response timeout before any bytes should be inconclusive");

        assert_eq!(bytes_read, 0);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_complete_response_keeps_partial_data_on_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 32];
            let _ = socket.read(&mut request).await.unwrap();
            socket.write_all(&[0x16, 0x03]).await.unwrap();
            sleep(Duration::from_millis(50)).await;
        });

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut response = [0u8; 32];
        let bytes_read = GreaseTester::read_complete_response(
            &mut stream,
            &mut response,
            Duration::from_millis(5),
        )
        .await
        .expect("partial response should survive a later read timeout");

        assert_eq!(bytes_read, 2);
        assert_eq!(&response[..bytes_read], &[0x16, 0x03]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_complete_response_classifies_reader_errors() {
        use std::io::{Error, ErrorKind};

        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let mut no_data = ScriptedReader(std::collections::VecDeque::from([Err(Error::new(
                kind,
                "read unavailable",
            ))]));
            assert_eq!(
                GreaseTester::read_complete_response(
                    &mut no_data,
                    &mut [0u8; 32],
                    Duration::from_secs(1),
                )
                .await
                .unwrap(),
                0
            );
        }

        for kind in [ErrorKind::ConnectionReset, ErrorKind::UnexpectedEof] {
            let mut partial_error = ScriptedReader(std::collections::VecDeque::from([
                Ok(vec![0x16, 0x03]),
                Err(Error::new(kind, "partial read interrupted")),
            ]));
            let mut partial = [0u8; 32];
            assert_eq!(
                GreaseTester::read_complete_response(
                    &mut partial_error,
                    &mut partial,
                    Duration::from_secs(1),
                )
                .await
                .unwrap(),
                2
            );
            assert_eq!(&partial[..2], &[0x16, 0x03]);
        }

        let mut fatal = ScriptedReader(std::collections::VecDeque::from([
            Ok(vec![0x16]),
            Err(Error::new(ErrorKind::PermissionDenied, "read failed")),
        ]));
        assert_eq!(
            GreaseTester::read_complete_response(
                &mut fatal,
                &mut [0u8; 32],
                Duration::from_secs(1),
            )
            .await
            .expect_err("non-recoverable reader errors must be returned")
            .kind(),
            ErrorKind::PermissionDenied
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_read_complete_response_record_framing_eof_and_timeouts() {
        use std::collections::VecDeque;
        use std::io::ErrorKind;

        let read = |chunks: Vec<std::io::Result<Vec<u8>>>, buffer_len: usize| async move {
            let mut reader = ScriptedReader(VecDeque::from(chunks));
            let mut buffer = vec![0u8; buffer_len];
            GreaseTester::read_complete_response(&mut reader, &mut buffer, Duration::from_secs(1))
                .await
        };

        // Orderly EOF before any data.
        assert_eq!(read(vec![Ok(Vec::new())], 32).await.unwrap(), 0);

        // A complete record delivered in one read stops at the record boundary.
        let record = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        assert_eq!(
            read(vec![Ok(record.clone())], 32).await.unwrap(),
            record.len()
        );

        // A record split across reads is reassembled up to its declared length.
        assert_eq!(
            read(
                vec![Ok(vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02]), Ok(vec![0x28])],
                32
            )
            .await
            .unwrap(),
            record.len()
        );

        // A record header that advertises more than the buffer can hold is rejected.
        let oversized = vec![0x16, 0x03, 0x03, 0x00, 0x40];
        assert_eq!(
            read(vec![Ok(oversized)], 32).await.unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        // A peer that goes silent after partial data keeps the partial bytes.
        assert_eq!(read(vec![Ok(vec![0x16, 0x03])], 32).await.unwrap(), 2);

        // A peer that never answers yields an empty response.
        assert_eq!(read(Vec::new(), 32).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_send_client_hello_classifies_server_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = [0u8; 4096];
            let bytes_read = socket.read(&mut client_hello).await.unwrap();
            assert!(bytes_read > 0);
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                .await
                .unwrap();
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        let tester = GreaseTester::new(target);

        assert_eq!(
            tester.send_client_hello(b"client hello").await.unwrap(),
            GreaseTestOutcome::Rejected
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_send_client_hello_classifies_closed_connection_as_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = [0u8; 4096];
            let bytes_read = socket.read(&mut client_hello).await.unwrap();
            assert!(bytes_read > 0);
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        let tester = GreaseTester::new(target);

        assert!(matches!(
            tester.send_client_hello(b"client hello").await.unwrap(),
            GreaseTestOutcome::Inconclusive(reason)
                if reason == "Server closed connection without response"
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_send_client_hello_reports_oversized_server_record() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut client_hello = [0u8; 4096];
            let bytes_read = socket.read(&mut client_hello).await.unwrap();
            assert!(bytes_read > 0);
            socket
                .write_all(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x03, 0xff, 0xff])
                .await
                .unwrap();
        });
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();

        let error = GreaseTester::new(target)
            .send_client_hello(b"client hello")
            .await
            .expect_err("oversized server records should be reported as probe errors");

        assert!(error.to_string().contains("exceeds buffer"));
        server.await.unwrap();
    }

    fn complete_server_hello() -> Vec<u8> {
        let mut response = vec![
            0x16, 0x03, 0x03, 0x00, 0x2c, 0x02, 0x00, 0x00, 0x28, 0x03, 0x03,
        ];
        response.extend_from_slice(&[0; 32]);
        response.extend_from_slice(&[0x00, 0xc0, 0x2f, 0x00, 0x00, 0x00]);
        response
    }

    /// Answers `connections` ClientHellos in turn with `answer(index)`.
    async fn scripted_server(
        connections: usize,
        answer: fn(usize) -> Vec<u8>,
    ) -> (crate::utils::network::Target, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for index in 0..connections {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut client_hello = [0u8; 4096];
                let bytes_read = socket.read(&mut client_hello).await.unwrap();
                assert!(bytes_read > 0);
                socket.write_all(&answer(index)).await.unwrap();
            }
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            port,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        (target, server)
    }

    async fn probe_every_category(tester: &GreaseTester) -> Vec<GreaseTestOutcome> {
        vec![
            tester.test_grease_cipher_suites().await.unwrap(),
            tester.test_grease_extensions().await.unwrap(),
            tester.test_grease_supported_groups().await.unwrap(),
            tester.test_combined_grease().await.unwrap(),
        ]
    }

    /// The GREASE hello is refused and the same hello without GREASE values
    /// accepted: GREASE intolerance.
    #[tokio::test]
    async fn refusal_of_only_the_grease_hello_is_a_rejection() {
        let (target, server) = scripted_server(8, |index| {
            if index % 2 == 0 {
                vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
            } else {
                complete_server_hello()
            }
        })
        .await;

        let outcomes = probe_every_category(&GreaseTester::new(target)).await;
        server.await.unwrap();

        assert!(
            outcomes
                .iter()
                .all(|outcome| *outcome == GreaseTestOutcome::Rejected)
        );
    }

    /// A server refusing every hello, GREASE or not and with or without a
    /// TLS 1.3 offer, says nothing about GREASE.
    #[tokio::test]
    async fn refusal_of_the_control_hello_too_is_inconclusive() {
        // TLS 1.2 GREASE + control, then TLS 1.3 GREASE + control per category.
        let (target, server) =
            scripted_server(16, |_| vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]).await;

        let outcomes = probe_every_category(&GreaseTester::new(target)).await;
        server.await.unwrap();

        for outcome in outcomes {
            assert!(
                matches!(&outcome, GreaseTestOutcome::Inconclusive(reason) if reason.contains("without GREASE values")),
                "{outcome:?}"
            );
        }
    }

    /// The baseline is a raw hello without GREASE values; protocol_version
    /// sends it again over TLS 1.3, and a refusal or a non-TLS answer fails it.
    #[tokio::test]
    async fn baseline_retries_over_tls13_and_reports_refusals() {
        let (target, server) = scripted_server(2, |index| {
            if index == 0 {
                vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]
            } else {
                complete_server_hello()
            }
        })
        .await;
        GreaseTester::new(target)
            .test_baseline_connection()
            .await
            .unwrap();
        server.await.unwrap();

        let (target, server) =
            scripted_server(1, |_| vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]).await;
        let refused = GreaseTester::new(target)
            .test_baseline_connection()
            .await
            .unwrap_err();
        server.await.unwrap();
        assert!(
            refused.to_string().contains("without GREASE values"),
            "{refused}"
        );

        let (target, server) = scripted_server(1, |_| vec![0x48, 0x54, 0x00, 0x00, 0x00]).await;
        let garbled = GreaseTester::new(target)
            .test_baseline_connection()
            .await
            .unwrap_err();
        server.await.unwrap();
        assert!(
            garbled.to_string().contains("Unexpected response"),
            "{garbled}"
        );
    }

    fn offers_tls13(hello: &[u8]) -> bool {
        crate::vulnerabilities::test_support::offered_extensions(hello)
            .iter()
            .any(|(kind, data)| *kind == 0x002b && data[1..].chunks(2).any(|v| v == [0x03, 0x04]))
    }

    /// Regression: a TLS 1.3-only server (`openssl s_server -tls1_3`) answers
    /// every TLS 1.2 hello with protocol_version, which left all four GREASE
    /// categories inconclusive. They are now probed again over TLS 1.3.
    #[tokio::test]
    async fn tls13_only_server_is_probed_over_tls13() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut tls13_hellos = 0;
            // Per category: TLS 1.2 GREASE and control hellos, TLS 1.3 GREASE.
            for _ in 0..12 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut hello = vec![0u8; 4096];
                let n = socket.read(&mut hello).await.unwrap();
                hello.truncate(n);
                let answer = if offers_tls13(&hello) {
                    tls13_hellos += 1;
                    assert!(
                        crate::vulnerabilities::test_support::offered_cipher_suites(&hello)
                            .contains(&0x1301)
                    );
                    complete_server_hello()
                } else {
                    vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]
                };
                socket.write_all(&answer).await.unwrap();
            }
            tls13_hellos
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            port,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();

        let outcomes = probe_every_category(&GreaseTester::new(target)).await;

        assert_eq!(server.await.unwrap(), 4);
        assert!(
            outcomes
                .iter()
                .all(|outcome| *outcome == GreaseTestOutcome::Tolerated),
            "{outcomes:?}"
        );
    }

    #[test]
    fn tls13_offer_is_added_only_when_requested() {
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            443,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        let mut tester = GreaseTester::new(target);
        let tls12 = tester.build_client_hello_combined_grease(true).unwrap();
        tester.offer_tls13 = true;
        let tls13 = tester.build_client_hello_combined_grease(true).unwrap();
        assert!(!offers_tls13(&tls12));
        assert!(offers_tls13(&tls13));
        assert!(
            crate::vulnerabilities::test_support::offered_extensions(&tls13)
                .iter()
                .any(|(kind, _)| *kind == 0x0033)
        );
    }

    #[test]
    fn control_hellos_carry_no_grease_values() {
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            443,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        let tester = GreaseTester::new(target);
        let builders: [HelloBuilder; 4] = [
            GreaseTester::build_client_hello_with_grease_ciphers,
            GreaseTester::build_client_hello_with_grease_extensions,
            GreaseTester::build_client_hello_with_grease_groups,
            GreaseTester::build_client_hello_combined_grease,
        ];
        let is_grease = |value: u16| value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff;
        for build in builders {
            let grease = build(&tester, true).unwrap();
            let control = build(&tester, false).unwrap();
            assert!(control.len() < grease.len());
            let ciphers = crate::vulnerabilities::test_support::offered_cipher_suites(&control);
            assert!(!ciphers.iter().any(|suite| is_grease(*suite)));
            // Past the cipher list, no GREASE code point appears anywhere.
            let tail_start = 44 + 2 + ciphers.len() * 2;
            assert!(
                !control[tail_start..]
                    .windows(2)
                    .any(|pair| is_grease(u16::from_be_bytes([pair[0], pair[1]])))
            );
        }
    }

    #[tokio::test]
    async fn test_send_client_hello_reports_connection_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let target = crate::utils::network::Target::with_ips(
            "localhost".to_string(),
            port,
            vec![std::net::Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
        let tester = GreaseTester::new(target);

        let error = tester
            .send_client_hello(b"client hello")
            .await
            .expect_err("a closed loopback port should fail the probe");

        assert!(error.to_string().contains("GREASE ClientHello failed:"));
    }
}
