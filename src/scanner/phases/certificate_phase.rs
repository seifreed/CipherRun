// Certificate Analysis Phase - Analyzes server certificate chain
//
// This phase is responsible for analyzing the SSL/TLS certificate chain
// presented by the target server, including validation and revocation checking.
//
// Responsibilities (Single Responsibility Principle):
// - Parse certificate chain from TLS handshake
// - Validate certificate chain against platform trust stores
// - Check revocation status (OCSP/CRL) if enabled
// - Store certificate analysis results in scan context
//
// Dependencies:
// - CertificateParser (parse certificate chain)
// - CertificateValidator (validate chain against trust stores)
// - RevocationChecker (OCSP/CRL checking)
// - ScanRequest (scan configuration for validation options)

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use crate::certificates::{
    parser::{CertificateChain, CertificateParser},
    revocation::{RevocationChecker, RevocationResult},
    revocation_strict::StrictRevocationCheckerBuilder,
    validator::{CertificateValidator, ValidationResult},
};
use crate::external::openssl_client::{OpenSslClient, OpenSslClientOptions};
use async_trait::async_trait;
use std::time::Duration;

async fn await_openssl_certificate_fetch<T: Send + 'static>(
    task: tokio::task::JoinHandle<Result<T>>,
) -> Result<T> {
    task.await.map_err(|error| {
        crate::TlsError::Other(format!("openssl certificate fetch task failed: {error}"))
    })?
}

/// Certificate analysis phase
///
/// Analyzes the server's certificate chain including:
/// - Certificate chain parsing (leaf, intermediates, root)
/// - Chain validation (expiry, trust, hostname matching)
/// - Revocation status checking (OCSP, CRL)
///
/// Configuration sources (from ScanRequest):
/// - Certificate validation (--no-check-certificate disables validation)
/// - Revocation checking (--phone-out enables OCSP/CRL checks)
/// - mTLS client authentication (--mtls, --pk, --certs)
pub struct CertificatePhase;

impl CertificatePhase {
    /// Create a new certificate analysis phase
    pub fn new() -> Self {
        Self
    }

    /// Resolve the TLS hostname used for certificate fetch and validation.
    fn tls_hostname(context: &ScanContext) -> String {
        context
            .args
            .as_ref()
            .effective_sni(&context.target.hostname)
    }

    /// Parse certificate chain from server
    ///
    /// Establishes TLS connection to server and extracts the certificate
    /// chain from the handshake. Supports both standard TLS and mTLS.
    async fn parse_certificate_chain(&self, context: &ScanContext) -> Result<CertificateChain> {
        if context.args.tls.ssl_native {
            return self.parse_certificate_chain_with_openssl(context).await;
        }

        let mut target = context.target();
        target.hostname = Self::tls_hostname(context);

        // Create parser with optional mTLS configuration
        let parser = if let Some(ref mtls_config) = context.mtls_config {
            CertificateParser::with_mtls(target, mtls_config.clone())
        } else {
            CertificateParser::new(target)
        }
        .with_starttls(
            context.args.starttls_protocol(),
            context.args.starttls.xmpphost.clone(),
        )
        .with_starttls_server_mode(context.args.starttls_server_mode());

        // Extract certificate chain from TLS handshake
        parser.get_certificate_chain().await
    }

    async fn parse_certificate_chain_with_openssl(
        &self,
        context: &ScanContext,
    ) -> Result<CertificateChain> {
        let target = context.target();
        let connect_host = target.primary_ip()?.to_string();
        let openssl = if let Some(path) = &context.args.tls.openssl_path {
            OpenSslClient::with_path(path.as_os_str())
        } else {
            OpenSslClient::new()
        };

        let options = OpenSslClientOptions {
            host: connect_host,
            port: target.port,
            starttls: Self::openssl_starttls(context),
            xmpphost: context.args.starttls.xmpphost.clone(),
            servername: Some(Self::tls_hostname(context)),
            showcerts: true,
            timeout: context.args.tls.openssl_timeout.map(Duration::from_secs),
            verify_locations: context
                .args
                .tls
                .add_ca
                .as_ref()
                .map(|path| path.as_os_str().to_os_string()),
            cert: context
                .args
                .tls
                .mtls_cert
                .as_ref()
                .map(|path| path.as_os_str().to_os_string()),
            key: context
                .args
                .tls
                .client_key
                .as_ref()
                .map(|path| path.as_os_str().to_os_string()),
            pass: context.args.tls.client_key_password.clone(),
            proxy: context.args.network.proxy.clone(),
            bugs: context.args.tls.bugs,
            ..Default::default()
        };

        // OpenSslClient::run shells out to `openssl s_client` via a blocking
        // std::process::Command; running it directly on the async scan path would
        // block a tokio worker (and `s_client` has no effective TCP handshake
        // timeout, so a slow/black-holed host can stall it for minutes). Offload
        // to a blocking thread, matching the logjam weak-DH probe.
        let result = await_openssl_certificate_fetch(
            crate::utils::task::spawn_blocking_with_current_span(move || openssl.run(&options)),
        )
        .await?;
        if !result.success && !has_pem_certificates(&result.stdout) {
            let error_output = if result.stderr.trim().is_empty() {
                result.stdout.trim()
            } else {
                result.stderr.trim()
            };
            return Err(crate::TlsError::Other(format!(
                "OpenSSL certificate fetch failed: {}",
                error_output
            )));
        }

        Self::parse_pem_certificate_chain(&result.stdout)
    }

    fn parse_pem_certificate_chain(pem_bundle: &str) -> Result<CertificateChain> {
        let certificates = openssl::x509::X509::stack_from_pem(pem_bundle.as_bytes())?;
        if certificates.is_empty() {
            return Err(crate::TlsError::Other(
                "OpenSSL did not return any certificates".to_string(),
            ));
        }

        let mut parsed_certs = Vec::with_capacity(certificates.len());
        for certificate in certificates {
            let der = certificate.to_der()?;
            parsed_certs.push(CertificateParser::parse_certificate(&der)?);
        }

        let chain_size_bytes: usize = parsed_certs.iter().map(|c| c.der_bytes.len()).sum();
        Ok(CertificateChain {
            chain_length: parsed_certs.len(),
            chain_size_bytes,
            certificates: parsed_certs,
        })
    }

    fn openssl_starttls(context: &ScanContext) -> Option<String> {
        let protocol = context.args.starttls.protocol.as_deref().map(str::trim);
        match protocol.map(|value| value.to_ascii_lowercase()) {
            Some(value) => match value.as_str() {
                "smtp" => Some("smtp".to_string()),
                "pop3" => Some("pop3".to_string()),
                "imap" => Some("imap".to_string()),
                "ftp" => Some("ftp".to_string()),
                "xmpp" => Some("xmpp".to_string()),
                "xmpp-server" => Some("xmpp-server".to_string()),
                "ldap" => Some("ldap".to_string()),
                "irc" => Some("irc".to_string()),
                "postgres" | "postgresql" | "psql" => Some("postgres".to_string()),
                "mysql" => Some("mysql".to_string()),
                "nntp" => Some("nntp".to_string()),
                "sieve" => Some("sieve".to_string()),
                "lmtp" => Some("lmtp".to_string()),
                "telnet" => Some("telnet".to_string()),
                _ => None,
            },
            None => match context.args.starttls_protocol() {
                Some(crate::starttls::StarttlsProtocol::SMTP) => Some("smtp".to_string()),
                Some(crate::starttls::StarttlsProtocol::POP3) => Some("pop3".to_string()),
                Some(crate::starttls::StarttlsProtocol::IMAP) => Some("imap".to_string()),
                Some(crate::starttls::StarttlsProtocol::FTP) => Some("ftp".to_string()),
                Some(crate::starttls::StarttlsProtocol::XMPP) => {
                    if context.args.starttls_server_mode() {
                        Some("xmpp-server".to_string())
                    } else {
                        Some("xmpp".to_string())
                    }
                }
                Some(crate::starttls::StarttlsProtocol::LDAP) => Some("ldap".to_string()),
                Some(crate::starttls::StarttlsProtocol::IRC) => Some("irc".to_string()),
                Some(crate::starttls::StarttlsProtocol::POSTGRES) => Some("postgres".to_string()),
                Some(crate::starttls::StarttlsProtocol::MYSQL) => Some("mysql".to_string()),
                Some(crate::starttls::StarttlsProtocol::NNTP) => Some("nntp".to_string()),
                Some(crate::starttls::StarttlsProtocol::SIEVE) => Some("sieve".to_string()),
                Some(crate::starttls::StarttlsProtocol::LMTP) => Some("lmtp".to_string()),
                _ => None,
            },
        }
    }

    /// Validate certificate chain
    ///
    /// Performs comprehensive certificate validation including:
    /// - Expiration checks (not before, not after dates)
    /// - Trust chain verification (against platform trust stores)
    /// - Hostname matching (against target hostname)
    /// - Key usage validation (digitalSignature, keyEncipherment)
    ///
    /// Platform trust stores used:
    /// - macOS: Security.framework
    /// - Windows: CryptoAPI
    /// - Linux: /etc/ssl/certs, /etc/pki/tls/certs
    fn validate_certificate_chain(
        &self,
        context: &ScanContext,
        chain: &CertificateChain,
    ) -> Result<ValidationResult> {
        // When --no-check-certificate is set, skip all validation and return a
        // permissive result. skip_warnings=true only suppresses minor advisories
        // (e.g. expiring-soon), not critical failures like expired or untrusted certs.
        if context.args.scan.certs.no_check_certificate {
            return Ok(ValidationResult {
                valid: true,
                not_expired: true,
                hostname_match: true,
                trust_chain_valid: true,
                signature_valid: true,
                trusted_ca: None,
                platform_trust: None,
                issues: vec![],
            });
        }

        let hostname = Self::tls_hostname(context);

        let validator = if let Some(additional_ca) = context.args.tls.add_ca.as_deref() {
            CertificateValidator::with_platform_trust_and_additional_ca(hostname, additional_ca)
                .map_err(|error| crate::TlsError::InvalidInput {
                    message: format!(
                        "Invalid additional CA path '{}': {}",
                        additional_ca.display(),
                        error
                    ),
                })?
        } else {
            CertificateValidator::with_platform_trust(hostname)?
        };

        // Validate entire chain
        validator.validate_chain(chain)
    }

    /// Check certificate revocation status
    ///
    /// Checks if the leaf certificate has been revoked using:
    /// 1. OCSP (Online Certificate Status Protocol)
    /// 2. CRL (Certificate Revocation List)
    ///
    /// This requires network access (--phone-out flag).
    /// If the issuer certificate is available, it is used to verify
    /// OCSP responses and CRL signatures.
    async fn check_revocation_status(
        &self,
        context: &ScanContext,
        chain: &CertificateChain,
    ) -> Result<Option<RevocationResult>> {
        // Revocation details can come from two sources:
        // - direct OCSP/CRL lookups when phone-out is enabled
        // - stapling analysis when --ocsp requested and pre-handshake data exists
        if !context.args.tls.phone_out && !context.args.scan.certs.ocsp {
            return Ok(None);
        }

        // Extract leaf certificate (the server's certificate)
        let Some(leaf_cert) = chain.certificates.first() else {
            return Ok(None);
        };

        // Extract issuer certificate (for OCSP/CRL verification)
        let issuer_cert = if chain.certificates.len() >= 2 {
            chain.certificates.get(1)
        } else {
            None
        };

        // Perform revocation check
        let stapling_checker = RevocationChecker::new(context.args.tls.phone_out);
        let mut revocation = if context.args.tls.phone_out {
            StrictRevocationCheckerBuilder::new()
                .with_phone_out(context.args.tls.phone_out)
                .with_hard_fail(context.args.tls.hardfail)
                .build()
                .check_revocation_with_hardfail(leaf_cert, issuer_cert)
                .await?
                .base_result
        } else {
            RevocationResult {
                status: crate::certificates::revocation::RevocationStatus::NotChecked,
                method: crate::certificates::revocation::RevocationMethod::None,
                details: "Phone-out disabled; remote OCSP/CRL lookups were skipped".to_string(),
                ocsp_stapling: false,
                ocsp_stapling_details: None,
                must_staple: stapling_checker.check_must_staple(leaf_cert)?,
            }
        };

        if let Some(pre_handshake) = context.pre_handshake.as_ref() {
            let stapling = stapling_checker.check_ocsp_stapling(&pre_handshake.handshake_data)?;
            revocation.ocsp_stapling = stapling.stapled_response_present;
            revocation.ocsp_stapling_details = Some(stapling);
        }

        Ok(Some(revocation))
    }
}

impl Default for CertificatePhase {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ScanPhase for CertificatePhase {
    fn name(&self) -> &'static str {
        "Analyzing Certificate"
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        args.should_run_certificate_phase()
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        // Phase 1: Parse certificate chain from server
        let chain = self.parse_certificate_chain(context).await?;

        // Phase 2: Validate certificate chain
        let validation = self.validate_certificate_chain(context, &chain)?;

        // Phase 3: Check revocation status (optional, requires --phone-out)
        let revocation = self.check_revocation_status(context, &chain).await?;

        // Store results in context
        context.results.certificate_chain = Some(crate::scanner::CertificateAnalysisResult {
            chain,
            validation,
            revocation,
        });

        Ok(())
    }
}

fn has_pem_certificates(output: &str) -> bool {
    output.contains("-----BEGIN CERTIFICATE-----")
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_support::example_com_loopback_target;
    #[cfg(unix)]
    use crate::utils::test_support::example_com_target;
    use std::sync::Arc;

    type StarttlsFlag = fn(&mut ScanRequest);

    #[allow(clippy::default_constructed_unit_structs)]
    #[test]
    fn default_certificate_phase_uses_the_standard_phase_name() {
        assert_eq!(CertificatePhase::default().name(), "Analyzing Certificate");
    }

    #[cfg(unix)]
    fn openssl_stub(output: &str, exit_code: i32) -> (tempfile::TempDir, std::path::PathBuf) {
        use std::{fs, os::unix::fs::PermissionsExt};

        let dir = tempfile::tempdir().expect("temporary directory should be created");
        let path = dir.path().join("openssl");
        let script = format!("#!/bin/sh\nprintf '%s' '{output}'\nexit {exit_code}\n");
        fs::write(&path, script).expect("script should be written");
        let mut permissions = fs::metadata(&path)
            .expect("script metadata should be available")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions).expect("script should be executable");
        (dir, path)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn openssl_subprocess_event_keeps_certificate_phase_span() {
        use std::{
            fs,
            io::Write,
            os::unix::fs::PermissionsExt,
            sync::{Arc, Mutex},
        };
        use tracing::{Instrument, instrument::WithSubscriber};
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

        let dir = tempfile::tempdir().expect("temporary directory should be created");
        let openssl = dir.path().join("openssl");
        fs::write(&openssl, "#!/bin/sh\nexit 7\n").expect("script should be written");
        let mut permissions = fs::metadata(&openssl)
            .expect("script metadata should be available")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&openssl, permissions).expect("script should be executable");

        let mut args = ScanRequest::default();
        args.tls.openssl_path = Some(openssl);
        let context = ScanContext::new(example_com_target(), Arc::new(args), None, None);
        let output = Output(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_span_list(true)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let dispatch = tracing::Dispatch::new(subscriber);
        let span = tracing::dispatcher::with_default(&dispatch, || {
            tracing::info_span!("scan.phase", phase = "certificate")
        });

        let result = CertificatePhase::new()
            .parse_certificate_chain_with_openssl(&context)
            .instrument(span)
            .with_subscriber(dispatch)
            .await;

        assert!(
            result.is_err(),
            "nonzero OpenSSL exit should fail certificate fetch"
        );
        let output = String::from_utf8(output.0.lock().unwrap().clone())
            .expect("JSON output should be UTF-8");
        let event: serde_json::Value =
            serde_json::from_str(output.trim()).expect("event should be valid JSON");
        assert_eq!(
            event["fields"]["event_name"],
            "subprocess.openssl.s_client.completed"
        );
        assert_eq!(
            event["spans"][0]["name"], "scan.phase",
            "captured event: {event}"
        );
        assert_eq!(event["spans"][0]["phase"], "certificate");
        assert!(!output.contains("93.184.216.34"));
    }

    #[tokio::test]
    async fn openssl_certificate_phase_uses_default_client_for_local_failure() {
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener should bind");
        let port = listener
            .local_addr()
            .expect("loopback listener should expose its address")
            .port();
        drop(listener);

        let context = ScanContext::new(
            crate::utils::network::Target::with_ips(
                "example.com".to_string(),
                port,
                vec![std::net::Ipv4Addr::LOCALHOST.into()],
            )
            .expect("loopback target should be valid"),
            Arc::new(ScanRequest::default()),
            None,
            None,
        );

        let error = CertificatePhase::new()
            .parse_certificate_chain_with_openssl(&context)
            .await
            .expect_err("unavailable local TLS endpoint should fail without external access");

        assert!(!error.to_string().is_empty());
    }

    #[tokio::test]
    async fn openssl_certificate_fetch_reports_blocking_task_panics() {
        let task = tokio::task::spawn_blocking(|| -> Result<()> {
            panic!("simulated blocking task panic");
        });

        let error = await_openssl_certificate_fetch(task)
            .await
            .expect_err("a panicked blocking task should become a diagnostic error");

        assert!(
            error
                .to_string()
                .contains("openssl certificate fetch task failed")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn openssl_certificate_phase_parses_certificate_even_when_exit_is_nonzero() {
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should be generated");
        let (dir, openssl) = openssl_stub(&generated.cert.pem(), 7);

        let mut args = ScanRequest::default();
        args.tls.openssl_path = Some(openssl);
        args.tls.add_ca = Some(dir.path().join("ca.pem"));
        args.tls.mtls_cert = Some(dir.path().join("client.pem"));
        args.tls.client_key = Some(dir.path().join("client.key"));
        let context = ScanContext::new(example_com_target(), Arc::new(args), None, None);

        let chain = CertificatePhase::new()
            .parse_certificate_chain_with_openssl(&context)
            .await
            .expect("a PEM certificate should be accepted despite the subprocess exit code");

        assert_eq!(chain.chain_length, 1);
        assert!(
            chain.certificates[0]
                .san
                .iter()
                .any(|name| name == "example.com")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn openssl_certificate_phase_reports_stderr_when_fetch_fails() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let dir = tempfile::tempdir().expect("temporary directory should be created");
        let openssl = dir.path().join("openssl");
        fs::write(
            &openssl,
            "#!/bin/sh\nprintf 'safe diagnostic' >&2\nexit 7\n",
        )
        .expect("script should be written");
        let mut permissions = fs::metadata(&openssl)
            .expect("script metadata should be available")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&openssl, permissions).expect("script should be executable");

        let mut args = ScanRequest::default();
        args.tls.openssl_path = Some(openssl);
        let context = ScanContext::new(example_com_target(), Arc::new(args), None, None);

        let error = CertificatePhase::new()
            .parse_certificate_chain_with_openssl(&context)
            .await
            .expect_err("nonzero subprocess without PEM output should fail");

        assert!(error.to_string().contains("safe diagnostic"));
    }

    #[test]
    fn parse_pem_certificate_chain_rejects_invalid_pem() {
        let error = CertificatePhase::parse_pem_certificate_chain("not a PEM certificate")
            .expect_err("invalid PEM should be rejected");

        assert!(!error.to_string().is_empty());
    }

    #[test]
    fn parse_pem_certificate_chain_rejects_empty_pem_bundle() {
        let error = CertificatePhase::parse_pem_certificate_chain("")
            .expect_err("empty PEM bundle should not produce an empty certificate chain");

        assert!(
            error
                .to_string()
                .contains("did not return any certificates")
        );
    }

    #[test]
    fn test_certificate_phase_should_run() {
        let phase = CertificatePhase::new();

        // Test with --all flag
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(phase.should_run(&args));

        // Target alone should not imply baseline scanning
        let args = ScanRequest {
            target: Some("example.com".to_string()),
            ..Default::default()
        };
        assert!(!phase.should_run(&args));

        // Test with no relevant flags
        let args = ScanRequest::default();
        assert!(!phase.should_run(&args));
    }

    #[test]
    fn test_certificate_phase_name() {
        let phase = CertificatePhase::new();
        assert_eq!(phase.name(), "Analyzing Certificate");
    }

    #[test]
    fn certificate_phase_default_uses_the_standard_constructor() {
        assert_eq!(CertificatePhase.name(), "Analyzing Certificate");
    }

    #[test]
    fn test_certificate_phase_tls_hostname_prefers_explicit_sni() {
        let target = crate::utils::network::Target::with_ips(
            "93.184.216.34".to_string(),
            443,
            vec!["93.184.216.34".parse().unwrap()],
        )
        .unwrap();

        let mut args = ScanRequest::default();
        args.tls.sni_name = Some("cdn.example".to_string());

        let context = ScanContext::new(target, Arc::new(args), None, None);

        assert_eq!(CertificatePhase::tls_hostname(&context), "cdn.example");
    }

    #[test]
    fn certificate_phase_tls_hostname_defaults_to_target_hostname() {
        let context = ScanContext::new(
            example_com_loopback_target(443),
            Arc::new(ScanRequest::default()),
            None,
            None,
        );

        assert_eq!(CertificatePhase::tls_hostname(&context), "example.com");
    }

    #[test]
    fn test_openssl_starttls_maps_telnet() {
        let target = example_com_loopback_target(23);
        let mut args = ScanRequest::default();
        args.starttls.protocol = Some("telnet".to_string());
        let context = ScanContext::new(target, Arc::new(args), None, None);

        assert_eq!(
            CertificatePhase::openssl_starttls(&context),
            Some("telnet".to_string())
        );
    }

    #[test]
    fn test_openssl_starttls_maps_xmpp_server() {
        let target = example_com_loopback_target(5269);
        let mut args = ScanRequest::default();
        args.starttls.protocol = Some(" xmpp-server ".to_string());
        let context = ScanContext::new(target, Arc::new(args), None, None);

        assert_eq!(
            CertificatePhase::openssl_starttls(&context),
            Some("xmpp-server".to_string())
        );
    }

    #[test]
    fn test_openssl_starttls_maps_xmpp_server_flag() {
        let target = example_com_loopback_target(5269);
        let mut args = ScanRequest::default();
        args.starttls.xmpp_server = true;
        let context = ScanContext::new(target, Arc::new(args), None, None);

        assert_eq!(
            CertificatePhase::openssl_starttls(&context),
            Some("xmpp-server".to_string())
        );
    }

    #[test]
    fn openssl_starttls_normalizes_supported_explicit_protocols() {
        for (input, expected) in [
            (" SMTP ", Some("smtp")),
            ("pop3", Some("pop3")),
            ("IMAP", Some("imap")),
            ("ftp", Some("ftp")),
            ("xmpp", Some("xmpp")),
            ("xmpp-server", Some("xmpp-server")),
            ("ldap", Some("ldap")),
            ("irc", Some("irc")),
            ("postgres", Some("postgres")),
            ("postgresql", Some("postgres")),
            ("psql", Some("postgres")),
            ("mysql", Some("mysql")),
            ("nntp", Some("nntp")),
            ("sieve", Some("sieve")),
            ("lmtp", Some("lmtp")),
            ("telnet", Some("telnet")),
            ("unknown", None),
        ] {
            let mut args = ScanRequest::default();
            args.starttls.protocol = Some(input.to_string());
            let context =
                ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);

            assert_eq!(
                CertificatePhase::openssl_starttls(&context).as_deref(),
                expected,
                "protocol {input:?}"
            );
        }
    }

    #[test]
    fn openssl_starttls_maps_protocol_flags() {
        let cases: [(StarttlsFlag, &str); 13] = [
            (|args| args.starttls.smtp = true, "smtp"),
            (|args| args.starttls.pop3 = true, "pop3"),
            (|args| args.starttls.imap = true, "imap"),
            (|args| args.starttls.ftp = true, "ftp"),
            (|args| args.starttls.xmpp = true, "xmpp"),
            (|args| args.starttls.xmpp_server = true, "xmpp-server"),
            (|args| args.starttls.ldap = true, "ldap"),
            (|args| args.starttls.irc = true, "irc"),
            (|args| args.starttls.psql = true, "postgres"),
            (|args| args.starttls.mysql = true, "mysql"),
            (|args| args.starttls.nntp = true, "nntp"),
            (|args| args.starttls.sieve = true, "sieve"),
            (|args| args.starttls.lmtp = true, "lmtp"),
        ];

        for (configure, expected) in cases {
            let mut args = ScanRequest::default();
            configure(&mut args);
            let context =
                ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);

            assert_eq!(
                CertificatePhase::openssl_starttls(&context).as_deref(),
                Some(expected)
            );
        }

        let context = ScanContext::new(
            example_com_loopback_target(443),
            Arc::new(ScanRequest::default()),
            None,
            None,
        );
        assert_eq!(CertificatePhase::openssl_starttls(&context), None);
    }

    #[tokio::test]
    async fn revocation_request_without_phone_out_reports_must_staple_and_stapling_data() {
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let certificate = CertificateParser::parse_certificate(generated.cert.der().as_ref())
            .expect("test certificate should parse");
        let mut args = ScanRequest::default();
        args.scan.certs.ocsp = true;
        let pre_handshake = crate::protocols::pre_handshake::PreHandshakeScanResult {
            success: true,
            certificate_data: None,
            server_hello_data: None,
            handshake_data: Vec::new(),
            handshake_time_ms: 0,
            protocol_version: None,
            cipher_suite: None,
            compression_method: None,
        };
        let context = ScanContext::new(
            example_com_loopback_target(443),
            Arc::new(args),
            None,
            Some(pre_handshake),
        );
        let chain = CertificateChain {
            certificates: vec![certificate.clone(), certificate],
            chain_length: 2,
            chain_size_bytes: 0,
        };

        let result = CertificatePhase::new()
            .check_revocation_status(&context, &chain)
            .await
            .expect("local stapling analysis should succeed")
            .expect("OCSP was requested");

        assert_eq!(
            result.status,
            crate::certificates::revocation::RevocationStatus::NotChecked
        );
        assert!(result.ocsp_stapling_details.is_some());
    }

    #[tokio::test]
    async fn phone_out_revocation_without_endpoints_stays_local_and_returns_unknown() {
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let certificate = CertificateParser::parse_certificate(generated.cert.der().as_ref())
            .expect("test certificate should parse");
        let mut args = ScanRequest::default();
        args.tls.phone_out = true;
        let context =
            ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);
        let chain = CertificateChain {
            certificates: vec![certificate],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let result = CertificatePhase::new()
            .check_revocation_status(&context, &chain)
            .await
            .expect("a certificate with no revocation URLs should not make a network request")
            .expect("phone-out revocation checking was requested");

        assert_eq!(
            result.status,
            crate::certificates::revocation::RevocationStatus::Unknown
        );
        assert_eq!(result.details, "No revocation checking method available");
    }

    #[test]
    fn certificate_validation_reports_an_invalid_additional_ca_path() {
        let mut args = ScanRequest::default();
        args.tls.add_ca = Some(std::path::PathBuf::from(
            "/path/that/does/not/exist/cipherrun-test-ca.pem",
        ));
        let context =
            ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);
        let chain = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };

        let error = CertificatePhase::new()
            .validate_certificate_chain(&context, &chain)
            .expect_err("a missing additional CA file should be rejected");

        assert!(error.to_string().contains("Invalid additional CA path"));
    }

    #[test]
    fn certificate_validation_uses_platform_trust_without_additional_ca() {
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let certificate = CertificateParser::parse_certificate(generated.cert.der().as_ref())
            .expect("test certificate should parse");
        let context = ScanContext::new(
            example_com_loopback_target(443),
            Arc::new(ScanRequest::default()),
            None,
            None,
        );
        let chain = CertificateChain {
            certificates: vec![certificate],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let validation = CertificatePhase::new()
            .validate_certificate_chain(&context, &chain)
            .expect("platform trust validation should produce a result");

        assert!(
            !validation.valid,
            "a self-signed certificate is not trusted"
        );
        assert!(validation.platform_trust.is_some());
    }

    #[tokio::test]
    async fn test_revocation_check_skipped_without_phone_out() {
        let target = example_com_loopback_target(443);
        let args = Arc::new(ScanRequest::default());
        let context = ScanContext::new(target, args, None, None);

        let chain = CertificateChain {
            certificates: vec![crate::certificates::parser::CertificateInfo::default()],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let phase = CertificatePhase::new();
        let result = phase
            .check_revocation_status(&context, &chain)
            .await
            .expect("revocation check should succeed");
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn revocation_request_without_a_leaf_certificate_returns_none() {
        let mut args = ScanRequest::default();
        args.scan.certs.ocsp = true;
        let context =
            ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);
        let chain = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };

        let result = CertificatePhase::new()
            .check_revocation_status(&context, &chain)
            .await
            .expect("an absent leaf certificate should skip revocation checks");

        assert!(result.is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_stores_certificate_analysis_when_validation_is_disabled() {
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let (_dir, openssl) = openssl_stub(&generated.cert.pem(), 0);
        let mut args = ScanRequest::default();
        args.tls.ssl_native = true;
        args.tls.openssl_path = Some(openssl);
        args.scan.certs.no_check_certificate = true;
        let mut context = ScanContext::new(example_com_target(), Arc::new(args), None, None);

        CertificatePhase::new()
            .execute(&mut context)
            .await
            .expect("certificate analysis should complete for valid PEM output");

        let analysis = context
            .results
            .certificate_chain
            .expect("certificate analysis should be stored in scan results");
        assert_eq!(analysis.chain.chain_length, 1);
        assert!(analysis.validation.valid);
        assert!(analysis.revocation.is_none());
    }

    #[tokio::test]
    async fn execute_parses_a_certificate_from_a_local_tls_server() {
        crate::utils::insecure_tls::ensure_ring_provider();
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let cert = generated.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()),
        );
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("test certificate should configure");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener should bind");
        let address = listener
            .local_addr()
            .expect("TLS listener address should exist");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("client should connect");
            tokio::time::timeout(std::time::Duration::from_secs(2), acceptor.accept(stream))
                .await
                .expect("TLS handshake should finish")
                .expect("TLS handshake should succeed");
        });

        let mut args = ScanRequest::default();
        args.scan.certs.no_check_certificate = true;
        let mut context = ScanContext::new(
            example_com_loopback_target(address.port()),
            Arc::new(args),
            None,
            None,
        );

        CertificatePhase::new()
            .execute(&mut context)
            .await
            .expect("certificate phase should parse the local TLS certificate");
        server.await.expect("mock TLS server should finish");

        let analysis = context
            .results
            .certificate_chain
            .expect("certificate analysis should be stored");
        assert_eq!(analysis.chain.chain_length, 1);
        assert!(
            analysis.chain.certificates[0]
                .san
                .contains(&"example.com".to_string())
        );
        assert!(analysis.validation.valid);
        assert!(analysis.revocation.is_none());
    }

    #[tokio::test]
    async fn certificate_parser_uses_the_mtls_configuration_when_present() {
        let generated = rcgen::generate_simple_self_signed(vec!["client.example".to_string()])
            .expect("mTLS client certificate should generate");
        let mtls = crate::utils::mtls::MtlsConfig {
            cert_chain: vec![generated.cert.der().clone()],
            private_key: rustls::pki_types::PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()),
            ),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let address = listener
            .local_addr()
            .expect("listener address should be available");
        drop(listener);
        let target = crate::utils::network::Target::with_ips(
            "example.com".to_string(),
            address.port(),
            vec![address.ip()],
        )
        .expect("loopback target should be valid");
        let context = ScanContext::new(target, Arc::new(ScanRequest::default()), Some(mtls), None);

        assert!(
            CertificatePhase::new()
                .parse_certificate_chain(&context)
                .await
                .is_err(),
            "the closed local port should fail after selecting the mTLS parser"
        );
    }

    #[test]
    fn test_certificate_phase_should_run_for_explicit_certificate_analysis() {
        let phase = CertificatePhase::new();
        let mut args = ScanRequest::default();
        args.scan.certs.analyze_certificates = true;
        assert!(phase.should_run(&args));
    }

    #[test]
    fn test_nonzero_openssl_result_can_still_provide_certificates() {
        assert!(has_pem_certificates(
            "warning\n-----BEGIN CERTIFICATE-----\n"
        ));
        assert!(!has_pem_certificates("poll error\n"));
    }

    #[test]
    fn test_parse_pem_certificate_chain_parses_generated_certificate() {
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should be generated");

        let chain = CertificatePhase::parse_pem_certificate_chain(&generated.cert.pem())
            .expect("valid PEM certificate should parse");

        assert_eq!(chain.chain_length, 1);
        assert_eq!(chain.certificates.len(), 1);
        assert_eq!(
            chain.chain_size_bytes,
            chain.certificates[0].der_bytes.len()
        );
    }
}
