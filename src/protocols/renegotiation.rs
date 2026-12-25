// TLS Renegotiation Testing
// Tests for secure and insecure renegotiation support
// CVE-2009-3555 (insecure renegotiation vulnerability) and
// CVE-2011-1473 (client-initiated renegotiation DoS)

use crate::Result;
use crate::constants::{DEFAULT_READ_TIMEOUT, SHORT_TIMEOUT};
use crate::utils::network::Target;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

mod bytes;
mod client_hello;
mod client_initiated;
use client_initiated::AttemptRun;
mod model;
mod record;
mod result_analysis;
mod server_hello;

pub use client_initiated::RENEGOTIATION_ATTEMPTS;
pub use model::{
    ClientInitiatedVerdict, RenegotiationAttempt, RenegotiationSupport, RenegotiationTestResult,
};
pub use result_analysis::client_initiated_verdict;

/// Renegotiation tester
pub struct RenegotiationTester<'a> {
    target: &'a Target,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    sni_hostname: Option<String>,
}

impl<'a> RenegotiationTester<'a> {
    pub fn new(target: &'a Target) -> Self {
        Self {
            target,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            sni_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before each renegotiation probe.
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

    fn sni(&self) -> Option<String> {
        crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        )
    }

    /// The address probed. A multi-address target is scanned once per
    /// address by the scanner, which merges the per-address verdicts.
    fn probe_addr(&self) -> Result<std::net::SocketAddr> {
        self.target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)
    }

    /// Connect, upgrading via STARTTLS first for plaintext-first services.
    async fn starttls_connect(
        &self,
        addr: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> Result<tokio::net::TcpStream> {
        let hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());
        crate::utils::network::connect_with_starttls(
            addr,
            timeout,
            self.starttls,
            &hostname,
            self.starttls_server_mode,
        )
        .await
    }

    /// Test renegotiation support
    pub async fn test(&self) -> Result<RenegotiationTestResult> {
        match self.test_secure_renegotiation_extension().await? {
            ExtensionProbe::Failed => Ok(result_analysis::failed_secure_extension_probe()),
            ExtensionProbe::Tls12Refused => Ok(result_analysis::tls12_refused_result()),
            // RFC 5746 server: does it accept client-initiated (secure)
            // renegotiation at all? (CVE-2011-1473, its own finding)
            ExtensionProbe::Signalled(true) => Ok(result_analysis::secure_result(
                self.attempt_renegotiation(false).await?,
            )),
            // No RFC 5746: does it actually perform an insecure
            // renegotiation? (CVE-2009-3555)
            ExtensionProbe::Signalled(false) => Ok(result_analysis::insecure_result(
                self.attempt_renegotiation(true).await?,
            )),
        }
    }

    async fn attempt_renegotiation(&self, allow_legacy: bool) -> Result<RenegotiationAttempt> {
        let outcome = self
            .attempt_renegotiation_addr(self.probe_addr()?, allow_legacy)
            .await?;
        tracing::info!(event_name = "protocol.renegotiation.attempt", allow_legacy, outcome = ?outcome, "Client-initiated renegotiation attempt finished");
        Ok(outcome)
    }

    /// A reset attempt runs again while the backend throttles this client
    /// (see `crate::utils::backend_pacer`). A reset of the first
    /// renegotiation request it keeps is the server refusing it, unless the
    /// backend throttles this client: then it is the limiter's, and nothing
    /// was learned.
    async fn attempt_renegotiation_addr(
        &self,
        addr: std::net::SocketAddr,
        allow_legacy: bool,
    ) -> Result<RenegotiationAttempt> {
        let run = crate::utils::backend_pacer::retry_resets(addr, attempt_run, || {
            self.attempt_once(addr, allow_legacy)
        })
        .await?;
        Ok(match run {
            AttemptRun::Done(outcome) => outcome,
            AttemptRun::RenegotiationReset
                if !crate::utils::backend_pacer::resets_throttled(addr) =>
            {
                RenegotiationAttempt::Refused
            }
            AttemptRun::HandshakeReset | AttemptRun::RenegotiationReset => {
                log_attempt_reset(run);
                RenegotiationAttempt::Inconclusive
            }
        })
    }

    async fn attempt_once(
        &self,
        addr: std::net::SocketAddr,
        allow_legacy: bool,
    ) -> Result<AttemptRun> {
        let stream = match self.starttls_connect(addr, DEFAULT_READ_TIMEOUT).await {
            Ok(stream) => stream,
            Err(err) => {
                tracing::warn!(event_name = "protocol.renegotiation.connect_failed", outcome = "inconclusive", error = %err, "Connection for the renegotiation attempt failed");
                return Ok(AttemptRun::Done(RenegotiationAttempt::Inconclusive));
            }
        };
        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, DEFAULT_READ_TIMEOUT)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        crate::utils::task::spawn_blocking_with_current_span(move || {
            client_initiated::attempt(std_stream, &hostname, use_sni, allow_legacy)
        })
        .await
        .map_err(map_renegotiation_task_error)?
    }

    async fn test_secure_renegotiation_extension(&self) -> Result<ExtensionProbe> {
        self.test_secure_renegotiation_extension_addr(self.probe_addr()?)
            .await
    }

    /// A reset probe runs again while the backend throttles this client; a
    /// reset it keeps is no usable answer.
    async fn test_secure_renegotiation_extension_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<ExtensionProbe> {
        let outcome = crate::utils::backend_pacer::retry_resets(addr, extension_run, || {
            self.extension_probe_once(addr)
        })
        .await;
        match outcome {
            Err(error) if crate::utils::backend_pacer::is_connection_reset(&error) => {
                Ok(ExtensionProbe::Failed)
            }
            outcome => outcome,
        }
    }

    async fn extension_probe_once(&self, addr: std::net::SocketAddr) -> Result<ExtensionProbe> {
        match self.starttls_connect(addr, DEFAULT_READ_TIMEOUT).await {
            Ok(mut stream) => {
                // Send ClientHello
                let client_hello = client_hello::with_renegotiation_info(self.sni().as_deref())?;
                stream.write_all(&client_hello).await?;

                // Read ServerHello as a complete TLS record before parsing.
                match timeout(SHORT_TIMEOUT, record::read_tls_record(&mut stream)).await {
                    Ok(Ok(Some(buffer)))
                        if crate::protocols::tls_record::is_protocol_version_alert(&buffer) =>
                    {
                        Ok(ExtensionProbe::Tls12Refused)
                    }
                    Ok(Ok(Some(buffer))) => {
                        // Look for renegotiation_info extension (0xff01)
                        Ok(server_hello::has_renegotiation_info_extension(&buffer)
                            .map_or(ExtensionProbe::Failed, ExtensionProbe::Signalled))
                    }
                    Ok(Err(reset)) => Err(reset.into()),
                    _ => Ok(ExtensionProbe::Failed),
                }
            }
            _ => Ok(ExtensionProbe::Failed),
        }
    }
}

/// How a run of the renegotiation attempt ended, for the backend pacer.
fn attempt_run(run: &Result<AttemptRun>) -> crate::utils::backend_pacer::ProbeRun {
    use crate::utils::backend_pacer::ProbeRun;
    match run {
        Ok(AttemptRun::HandshakeReset | AttemptRun::RenegotiationReset) => ProbeRun::Reset,
        Ok(AttemptRun::Done(RenegotiationAttempt::Inconclusive)) | Err(_) => ProbeRun::Failed,
        Ok(AttemptRun::Done(_)) => ProbeRun::Answered,
    }
}

/// How a run of the RFC 5746 probe ended: no usable answer is no answer.
fn extension_run(run: &Result<ExtensionProbe>) -> crate::utils::backend_pacer::ProbeRun {
    match run {
        Ok(ExtensionProbe::Failed) => crate::utils::backend_pacer::ProbeRun::Failed,
        run => crate::utils::backend_pacer::error_run(run),
    }
}

#[rustfmt::skip]
fn log_attempt_reset(run: AttemptRun) { tracing::warn!(event_name = "protocol.renegotiation.reset", run = ?run, outcome = "inconclusive", "Renegotiation attempt was reset (handshake, or a request while the server throttles this client); attempt left inconclusive"); }

/// What the RFC 5746 probe learned from the server's answer.
#[derive(Debug, PartialEq, Eq)]
enum ExtensionProbe {
    /// A ServerHello that does (`true`) or does not signal RFC 5746.
    Signalled(bool),
    /// A protocol_version alert: the server refuses TLS 1.2 and lower.
    Tls12Refused,
    /// No usable answer.
    Failed,
}

fn map_renegotiation_task_error(error: impl std::fmt::Display) -> crate::TlsError {
    crate::TlsError::Other(format!("renegotiation task failed: {error}"))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_support::example_com_loopback_target;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn blocking_task_errors_keep_renegotiation_context() {
        let error = map_renegotiation_task_error("worker task cancelled");

        assert!(error.to_string().contains("renegotiation task failed"));
        assert!(error.to_string().contains("worker task cancelled"));
    }

    #[test]
    fn test_tls_record_total_len_rejects_oversized_record() {
        let max_record_len = crate::constants::BUFFER_SIZE_MAX_WITH_OVERHEAD
            - crate::constants::TLS_RECORD_HEADER_SIZE;
        let allowed = max_record_len as u16;
        let rejected = (max_record_len + 1) as u16;

        let allowed_header = [0x16, 0x03, 0x03, (allowed >> 8) as u8, allowed as u8];
        assert_eq!(
            record::total_len(&allowed_header),
            Some(crate::constants::BUFFER_SIZE_MAX_WITH_OVERHEAD)
        );

        let rejected_header = [0x16, 0x03, 0x03, (rejected >> 8) as u8, rejected as u8];
        assert_eq!(record::total_len(&rejected_header), None);
    }

    #[test]
    fn test_renegotiation_probes_the_first_address_only() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()],
        )
        .unwrap();
        assert_eq!(
            RenegotiationTester::new(&target).probe_addr().unwrap(),
            "192.0.2.1:443".parse().unwrap()
        );

        let empty = Target {
            ip_addresses: Vec::new(),
            ..target
        };
        assert!(matches!(
            RenegotiationTester::new(&empty).probe_addr(),
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }

    fn patch_test_server_hello_lengths(response: &mut [u8]) {
        let rec_len = u16::try_from(response.len() - 5)
            .expect("test ServerHello record length must fit in u16");
        bytes::write_u16_at(
            response,
            3,
            rec_len,
            "test ServerHello record length placeholder",
        )
        .expect("test ServerHello should contain record length placeholder");

        let hs_len = response.len() - 9;
        bytes::write_u24_at(
            response,
            6,
            hs_len,
            "test ServerHello handshake length placeholder",
        )
        .expect("test ServerHello should contain handshake length placeholder");
    }

    fn test_server_hello(extensions: &[u8]) -> Vec<u8> {
        let mut response = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, // record
            0x02, 0x00, 0x00, 0x00, // ServerHello
            0x03, 0x03,
        ];
        response.extend_from_slice(&[0x00; 32]);
        response.push(0x00);
        response.extend_from_slice(&[0x00, 0x9c]);
        response.push(0x00);
        response.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        response.extend_from_slice(extensions);
        patch_test_server_hello_lengths(&mut response);
        response
    }

    fn assert_renegotiation_info_error_contains(response: &[u8], expected: &str) {
        let err = server_hello::has_renegotiation_info_extension(response).expect_err(expected);
        assert!(err.to_string().contains(expected), "{err}");
    }

    #[tokio::test]
    async fn test_renegotiation_closed_target_is_inconclusive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                drop(socket);
            }
        });

        let target = example_com_loopback_target(addr.port());

        let tester = RenegotiationTester::new(&target);
        let result = tester.test().await.expect("test assertion should succeed");

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(result.needs_verification);
    }

    #[tokio::test]
    async fn test_renegotiation_classifies_secure_extension_from_loopback_server() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test assertion should succeed");
        let addr = listener
            .local_addr()
            .expect("test assertion should succeed");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener
                    .accept()
                    .await
                    .expect("renegotiation probe should connect");
                let mut header = [0; 5];
                socket
                    .read_exact(&mut header)
                    .await
                    .expect("probe should send a complete ClientHello record");
                let body_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
                let mut body = vec![0; body_len];
                socket
                    .read_exact(&mut body)
                    .await
                    .expect("probe should send a complete ClientHello body");

                let response = test_server_hello(&[0xff, 0x01, 0x00, 0x01, 0x00]);
                socket
                    .write_all(&response)
                    .await
                    .expect("server should send a valid ServerHello");
            }
        });
        let target = example_com_loopback_target(addr.port());

        let result = RenegotiationTester::new(&target)
            .test()
            .await
            .expect("valid secure-renegotiation responses should be classified");
        server
            .await
            .expect("loopback server should finish both probes");

        assert_eq!(result.support, RenegotiationSupport::SecureRenegotiation);
        assert!(result.secure_extension);
        assert!(!result.vulnerable);
        assert!(!result.inconclusive);
    }

    #[cfg_attr(windows, ignore = "transport error classification differs on Windows")]
    #[test]
    fn test_client_hello_with_renegotiation_info() {
        let hello = client_hello::with_renegotiation_info(None).unwrap();

        assert!(hello.len() > 50);
        // Check for renegotiation_info extension (0xff01)
        let has_reneg_info = hello.windows(2).any(|w| w == [0xff, 0x01]);
        assert!(has_reneg_info);
    }

    #[test]
    fn test_has_renegotiation_info_extension_detects_absent() {
        let response = vec![0x01, 0x02, 0x03, 0x04];
        assert!(server_hello::has_renegotiation_info_extension(&response).is_err());
    }

    #[test]
    fn test_has_renegotiation_info_extension_detects_present() {
        // Build a minimal valid ServerHello with renegotiation_info extension
        let response = test_server_hello(&[0xff, 0x01, 0x00, 0x01, 0x00]);

        assert!(server_hello::has_renegotiation_info_extension(&response).unwrap());
    }

    #[test]
    fn test_has_renegotiation_info_extension_ignores_bytes_after_handshake() {
        let mut response = test_server_hello(&[]);

        let handshake_len = [response[6], response[7], response[8]];
        response.extend_from_slice(&[0x00, 0x05, 0xff, 0x01, 0x00, 0x01, 0x00]);
        let rec_len = u16::try_from(response.len() - 5 - 7)
            .expect("test ServerHello record length must fit in u16");
        bytes::write_u16_at(
            &mut response,
            3,
            rec_len,
            "test ServerHello record length placeholder",
        )
        .expect("test ServerHello should contain record length placeholder");
        response[6..9].copy_from_slice(&handshake_len);

        assert!(!server_hello::has_renegotiation_info_extension(&response).unwrap());
    }

    #[test]
    fn test_client_hello_record_length_matches() {
        let hello = client_hello::with_renegotiation_info(None).unwrap();
        assert!(hello.len() > 10);

        let rec_len = bytes::read_u16_at(&hello, 3, "ClientHello record length").unwrap() as usize;
        assert_eq!(rec_len, hello.len() - 5);
    }

    #[test]
    fn test_has_renegotiation_info_extension_partial_bytes() {
        let response = vec![0xff];
        assert!(server_hello::has_renegotiation_info_extension(&response).is_err());
    }

    #[test]
    fn test_has_renegotiation_info_extension_rejects_truncated_serverhello() {
        let response = vec![
            0x16, 0x03, 0x03, 0x00, 0x1a, // handshake record claims 26 bytes
            0x02, 0x00, 0x00, 0x16, // ServerHello, handshake length 22
            0x03, 0x03, // version
            0x00, 0x00, 0x00, 0x00, // truncated before random/session_id
        ];

        assert_renegotiation_info_error_contains(
            &response,
            "truncated before minimum renegotiation extension length",
        );
    }

    #[test]
    fn test_has_renegotiation_info_extension_rejects_truncated_extension_data() {
        let response = test_server_hello(&[0xff, 0x01, 0x00, 0x02, 0x01]);

        assert_renegotiation_info_error_contains(
            &response,
            "truncated in renegotiation extension data",
        );
    }

    #[test]
    fn test_has_renegotiation_info_extension_rejects_truncated_extension_block() {
        let mut response = test_server_hello(&[0xff, 0x01, 0x00, 0x01]);
        response[48] = 0x06; // claims 6 bytes of extensions

        assert_renegotiation_info_error_contains(
            &response,
            "extension block extends beyond declared length",
        );
    }

    #[test]
    fn test_has_renegotiation_info_extension_rejects_trailing_bytes_in_record() {
        let mut response = test_server_hello(&[]);
        response.push(0xff); // trailing byte inside the record

        patch_test_server_hello_lengths(&mut response);

        assert_renegotiation_info_error_contains(
            &response,
            "ServerHello extension block contains trailing bytes",
        );
    }

    #[test]
    fn test_has_renegotiation_info_extension_rejects_partial_extension_header() {
        let response = test_server_hello(&[0x00, 0x01, 0x00]); // partial extension header

        assert_renegotiation_info_error_contains(
            &response,
            "ServerHello extension block contains trailing bytes",
        );
    }

    #[test]
    fn test_has_renegotiation_info_extension_rejects_non_serverhello() {
        assert_renegotiation_info_error_contains(
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28],
            "handshake type",
        );
    }

    #[test]
    fn server_hello_without_extensions_field_lacks_renegotiation_info() {
        let mut response = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, // record
            0x02, 0x00, 0x00, 0x00, // ServerHello
            0x03, 0x03,
        ];
        response.extend_from_slice(&[0x00; 32]);
        response.push(0x00);
        response.extend_from_slice(&[0x00, 0x9c]);
        response.push(0x00);
        let record_len = (response.len() - 5) as u16;
        bytes::write_u16_at(
            &mut response,
            3,
            record_len,
            "test ServerHello record length placeholder",
        )
        .expect("test ServerHello should contain record length placeholder");
        let handshake_len = (response.len() - 9) as u32;
        response[6] = ((handshake_len >> 16) & 0xff) as u8;
        response[7] = ((handshake_len >> 8) & 0xff) as u8;
        response[8] = (handshake_len & 0xff) as u8;

        assert!(!server_hello::has_renegotiation_info_extension(&response).unwrap());

        // A single stray byte after compression_method is still malformed.
        response.push(0x00);
        bytes::write_u16_at(
            &mut response,
            3,
            record_len + 1,
            "test ServerHello record length placeholder",
        )
        .expect("test ServerHello should contain record length placeholder");
        response[8] += 1;
        assert_renegotiation_info_error_contains(&response, "truncated before extensions length");
    }

    #[tokio::test]
    async fn insecure_attempt_is_inconclusive_when_the_connect_fails() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("local addr").port();
        async fn answer_without_extension(socket: &mut tokio::net::TcpStream) {
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.expect("ClientHello");
            let mut body = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            socket
                .read_exact(&mut body)
                .await
                .expect("ClientHello body");
            // extended_master_secret only: no RFC 5746 renegotiation_info.
            let response = test_server_hello(&[0x00, 0x17, 0x00, 0x00]);
            socket.write_all(&response).await.expect("ServerHello");
        }
        let server = tokio::spawn(async move {
            let (mut probe, _) = listener.accept().await.expect("RFC 5746 probe");
            // Close the port before answering: the renegotiation attempt
            // that follows is refused.
            drop(listener);
            answer_without_extension(&mut probe).await;
            probe
        });
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let target =
            Target::with_ips("localhost".to_string(), port, vec![loopback]).expect("target");

        let result = RenegotiationTester::new(&target)
            .test()
            .await
            .expect("probe should complete");
        drop(server.await.expect("server task"));

        assert_eq!(result.support, RenegotiationSupport::NotSupported);
        assert!(!result.secure_extension);
        assert_eq!(
            result.client_initiated,
            Some(RenegotiationAttempt::Inconclusive)
        );
        assert!(result.inconclusive && !result.vulnerable);
    }

    #[tokio::test]
    async fn test_renegotiation_probe_inconclusive_when_secure_extension_probe_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let port = listener.local_addr().expect("local addr").port();

        let server = tokio::spawn(async move {
            let (mut socket1, _) = listener.accept().await.expect("accept first");
            let mut buf = vec![0u8; 4096];
            let _ = socket1.read(&mut buf).await.expect("read first hello");
            let malformed = [0x16, 0x03, 0x03, 0x00, 0x01, 0x02];
            socket1
                .write_all(&malformed)
                .await
                .expect("write malformed");
        });

        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let tester = RenegotiationTester::new(&target);

        let result = tester.test().await.expect("probe should succeed");
        server.await.expect("server task");

        assert!(!result.vulnerable);
        assert!(result.inconclusive);
        assert!(matches!(result.support, RenegotiationSupport::Inconclusive));
        assert!(
            result
                .details
                .contains("secure extension probe did not complete")
        );
    }

    /// A TLS 1.3-only server (OpenSSL `s_server -tls1_3`) answers the TLS 1.2
    /// ClientHello with a protocol_version alert.
    #[tokio::test]
    async fn tls13_only_server_is_not_vulnerable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await.expect("read client hello");
            socket
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                .await
                .expect("write alert");
        });
        let target = example_com_loopback_target(addr.port());

        let result = RenegotiationTester::new(&target)
            .test()
            .await
            .expect("probe should succeed");
        server.await.expect("server task should complete");

        assert_eq!(result.support, RenegotiationSupport::NotApplicable);
        assert!(!result.vulnerable && !result.inconclusive && !result.needs_verification);
        assert!(
            client_initiated_verdict(&result)
                .details
                .contains("TLS 1.3 has no renegotiation")
        );
    }

    #[tokio::test]
    async fn test_secure_renegotiation_extension_handles_fragmented_server_hello() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await.expect("read client hello");

            let response = test_server_hello(&[0xff, 0x01, 0x00, 0x01, 0x00]);

            socket
                .write_all(&response[..8])
                .await
                .expect("write first fragment");
            socket.flush().await.expect("flush first fragment");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            socket
                .write_all(&response[8..])
                .await
                .expect("write second fragment");
            socket.flush().await.expect("flush second fragment");
        });

        let target = example_com_loopback_target(addr.port());
        let tester = RenegotiationTester::new(&target);

        let secure = tester
            .test_secure_renegotiation_extension()
            .await
            .expect("probe should succeed");

        assert_eq!(secure, ExtensionProbe::Signalled(true));
        server.await.expect("server task should complete");
    }

    /// An OpenSSL TLS 1.2 server allowing client-initiated renegotiation
    /// for `connections` connections, resetting (SO_LINGER 0) the ones
    /// numbered in `resets` when the renegotiation request arrives.
    fn spawn_renegotiating_server(
        connections: usize,
        resets: &'static [usize],
    ) -> std::net::SocketAddr {
        use foreign_types_shared::ForeignTypeRef;
        use std::io::Read;
        let acceptor = crate::vulnerabilities::test_support::tls12_acceptor(false);
        // SAFETY: the context is owned by `acceptor` and not yet shared;
        // 0x100 is SSL_OP_ALLOW_CLIENT_RENEGOTIATION.
        unsafe {
            openssl_sys::SSL_CTX_set_options(acceptor.context().as_ptr(), 0x0000_0100);
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for (index, socket) in listener.incoming().take(connections).flatten().enumerate() {
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut raw = socket.try_clone().unwrap();
                let Ok(mut tls) = acceptor.accept(socket) else {
                    continue;
                };
                let mut buffer = [0u8; 512];
                if resets.contains(&index) {
                    let _ = raw.read(&mut buffer);
                    socket2::SockRef::from(&raw)
                        .set_linger(Some(std::time::Duration::ZERO))
                        .unwrap();
                    continue;
                }
                while matches!(tls.read(&mut buffer), Ok(n) if n > 0) {}
            }
        });
        addr
    }

    async fn attempt_against(addr: std::net::SocketAddr) -> RenegotiationAttempt {
        let target = example_com_loopback_target(addr.port());
        RenegotiationTester::new(&target)
            .attempt_renegotiation(false)
            .await
            .unwrap()
    }

    /// Regression: a connection limiter's reset of the renegotiation
    /// request read as the server refusing renegotiation. The attempt now
    /// runs again after the pacer's pause, and the server renegotiates.
    #[tokio::test]
    async fn renegotiation_reset_by_a_limiter_is_attempted_again() {
        let addr = spawn_renegotiating_server(2, &[0]);
        let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
        assert_eq!(
            attempt_against(addr).await,
            RenegotiationAttempt::Accepted(RENEGOTIATION_ATTEMPTS)
        );
    }

    /// A server resetting the request again after the cooldown resets it
    /// itself: a refusal.
    #[tokio::test]
    async fn renegotiation_reset_again_after_the_cooldown_is_a_refusal() {
        let addr = spawn_renegotiating_server(2, &[0, 1]);
        let _pacer = crate::utils::test_support::fast_backend_pacer(addr);
        assert_eq!(attempt_against(addr).await, RenegotiationAttempt::Refused);
    }

    /// On a backend that throttles this client, a request still reset after
    /// its runs is the limiter's, and a reset handshake teaches nothing.
    #[tokio::test]
    async fn resets_on_a_throttling_backend_are_inconclusive() {
        let addr = spawn_renegotiating_server(3, &[0, 1, 2]);
        let pacer = crate::utils::test_support::fast_backend_pacer(addr);
        pacer.set_verdict(crate::utils::backend_pacer::ResetVerdict::Throttling);
        let (logs, _guard) = crate::test_tracing::capture_json_logs();
        assert_eq!(
            attempt_against(addr).await,
            RenegotiationAttempt::Inconclusive
        );
        let logs = String::from_utf8_lossy(&logs.lock().unwrap()).to_string();
        assert!(logs.contains("protocol.renegotiation.reset"), "{logs}");

        let upstream = spawn_renegotiating_server(1, &[]);
        let proxy = crate::utils::test_support::spawn_reset_proxy(upstream, &[0]).await;
        assert_eq!(
            attempt_against(proxy).await,
            RenegotiationAttempt::Inconclusive
        );
    }

    /// Regression: a reset RFC 5746 probe left the renegotiation test
    /// without an answer; it is now sent again while the backend throttles.
    #[tokio::test]
    async fn reset_extension_probe_is_sent_again() {
        let upstream = spawn_renegotiating_server(1, &[]);
        let proxy = crate::utils::test_support::spawn_reset_proxy(upstream, &[0]).await;
        let _pacer = crate::utils::test_support::fast_backend_pacer(proxy);
        let target = example_com_loopback_target(proxy.port());
        assert_eq!(
            RenegotiationTester::new(&target)
                .test_secure_renegotiation_extension()
                .await
                .unwrap(),
            ExtensionProbe::Signalled(true)
        );

        let upstream = spawn_renegotiating_server(1, &[]);
        let proxy = crate::utils::test_support::spawn_reset_proxy(upstream, &[0]).await;
        let target = example_com_loopback_target(proxy.port());
        assert_eq!(
            RenegotiationTester::new(&target)
                .test_secure_renegotiation_extension()
                .await
                .unwrap(),
            ExtensionProbe::Failed
        );
    }

    #[test]
    fn attempt_runs_tell_resets_from_answers_and_failures() {
        use crate::utils::backend_pacer::ProbeRun;
        for (run, expected) in [
            (Ok(AttemptRun::HandshakeReset), ProbeRun::Reset),
            (Ok(AttemptRun::RenegotiationReset), ProbeRun::Reset),
            (
                Ok(AttemptRun::Done(RenegotiationAttempt::Inconclusive)),
                ProbeRun::Failed,
            ),
            (Err(crate::TlsError::Other("x".into())), ProbeRun::Failed),
            (
                Ok(AttemptRun::Done(RenegotiationAttempt::Refused)),
                ProbeRun::Answered,
            ),
        ] {
            assert_eq!(attempt_run(&run), expected, "{run:?}");
        }
        assert_eq!(extension_run(&Ok(ExtensionProbe::Failed)), ProbeRun::Failed);
        assert_eq!(
            extension_run(&Ok(ExtensionProbe::Tls12Refused)),
            ProbeRun::Answered
        );
    }
}
