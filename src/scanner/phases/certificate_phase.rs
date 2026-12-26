// Certificate Analysis Phase - Analyzes server certificate chain
//
// This phase is responsible for analyzing the SSL/TLS certificate chain
// presented by the target server, including validation and revocation checking.
//
// Responsibilities (Single Responsibility Principle):
// - Parse certificate chain from TLS handshake
// - Validate certificate chain against platform trust stores
// - Check revocation status (OCSP/CRL) if enabled
// - Offer RFC 9345 delegated credentials and validate any the server returns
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
    delegated_credentials::DelegatedCredentialProbe,
    parser::{CertificateChain, CertificateParser},
    revocation::{RevocationChecker, RevocationResult},
    revocation_strict::StrictRevocationCheckerBuilder,
    validator::{
        CertificateValidator, IssueSeverity, IssueType, ValidationIssue, ValidationResult,
    },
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

/// Cipher list for the legacy certificate-fetch fallback: every suite the
/// linked OpenSSL offers, at security level 0, so legacy-only servers complete
/// the handshake that carries their certificate.
const LEGACY_FALLBACK_CIPHERS: &str = "ALL:COMPLEMENTOFALL:@SECLEVEL=0";

/// Certificate analysis phase
///
/// Analyzes the server's certificate chain including:
/// - Certificate chain parsing (leaf, intermediates, root)
/// - Chain validation (expiry, trust, hostname matching)
/// - Revocation status checking (OCSP, CRL)
/// - RFC 9345 delegated-credential probe (one TLS 1.3 handshake)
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
        .with_starttls_server_mode(context.args.starttls_server_mode())
        // The scan's connect and socket timeouts (--connect-timeout,
        // --socket-timeout, raised under rate limiting), as in the protocol
        // and cipher phases: a server that answers within them must not lose
        // its certificate, and the grade, to a shorter fixed deadline.
        .with_timeouts(
            context.adaptive.connect_timeout(),
            context.adaptive.socket_timeout(),
        );

        // Extract certificate chain from TLS handshake
        let rustls_error = match parser.get_certificate_chain().await {
            Ok(chain) => return Ok(chain),
            Err(error) => error,
        };

        // rustls speaks only TLS 1.2/1.3 with modern suites, so servers limited
        // to TLS 1.0/1.1 or to legacy suites (3DES, RC4, CBC-only static RSA)
        // yield no certificate and the scan would be graded "Unverified". Retry
        // with a permissive OpenSSL handshake; mTLS keeps the rustls result
        // because the fallback presents no client certificate.
        if context.mtls_config.is_some() {
            return Err(rustls_error);
        }
        let mut legacy_target = context.target();
        legacy_target.hostname = Self::tls_hostname(context);
        let config = crate::utils::network::VulnSslConfig {
            cipher_list: Some(LEGACY_FALLBACK_CIPHERS),
            timeout_secs: Self::fallback_timeout(context).as_secs(),
            starttls: context.args.starttls_protocol(),
            starttls_hostname: context.args.starttls.xmpphost.clone(),
            starttls_server_mode: context.args.starttls_server_mode(),
        };
        let timeout = Duration::from_secs(config.timeout_secs);
        let started = std::time::Instant::now();
        let (method, fallback) = match Self::legacy_certificate_chain(&legacy_target, config).await
        {
            Ok(chain) => ("openssl", Ok(chain)),
            // Suites the linked OpenSSL lacks (3DES, RC4, export, NULL):
            // read the clear-text Certificate message of a raw handshake.
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "certificate.fetch.openssl_fallback_failed", operation = "certificate_fetch", error_code = error.observability_code(), error = %error, "OpenSSL certificate fetch failed; trying a raw handshake");
                (
                    "raw_handshake",
                    Self::raw_handshake_certificate_chain(context, &legacy_target, timeout).await,
                )
            }
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match fallback {
            Ok(chain) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "certificate.fetch.legacy_fallback", operation = "certificate_fetch", method, duration_ms, certificate_count = chain.certificates.len(), outcome = "success", "Certificate chain retrieved through legacy fallback");
                Ok(chain)
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "certificate.fetch.legacy_fallback", operation = "certificate_fetch", method, duration_ms, outcome = "failure", error_code = error.observability_code(), error = %error, rustls_error = %rustls_error, "Legacy certificate fetch failed");
                Err(rustls_error)
            }
        }
    }

    async fn raw_handshake_certificate_chain(
        context: &ScanContext,
        target: &crate::utils::network::Target,
        timeout: Duration,
    ) -> Result<CertificateChain> {
        let sni = crate::utils::network::sni_hostname_for_target(&target.hostname, None);
        let starttls_hostname = context
            .args
            .starttls
            .xmpphost
            .clone()
            .unwrap_or_else(|| target.hostname.clone());
        let ders = crate::certificates::legacy_fetch::fetch_certificate_chain(
            target,
            sni.as_deref(),
            context.args.starttls_protocol(),
            &starttls_hostname,
            context.args.starttls_server_mode(),
            timeout,
        )
        .await?;
        Self::chain_from_ders(&ders)
    }

    fn chain_from_ders(ders: &[Vec<u8>]) -> Result<CertificateChain> {
        let mut parsed_certs = Vec::with_capacity(ders.len());
        for der in ders {
            parsed_certs.push(CertificateParser::parse_certificate(der)?);
        }
        let chain_size_bytes: usize = parsed_certs.iter().map(|c| c.der_bytes.len()).sum();
        Ok(CertificateChain {
            chain_length: parsed_certs.len(),
            chain_size_bytes,
            certificates: parsed_certs,
        })
    }

    /// Retrieve the peer certificate chain through a non-verifying OpenSSL
    /// handshake that allows legacy protocol versions and cipher suites.
    async fn legacy_certificate_chain(
        target: &crate::utils::network::Target,
        config: crate::utils::network::VulnSslConfig,
    ) -> Result<CertificateChain> {
        let crate::utils::network::VulnSslResult::Connected(stream) =
            crate::utils::network::try_vuln_ssl_connection(target, config).await?
        else {
            return Err(crate::TlsError::Other(
                "legacy OpenSSL handshake did not complete".to_string(),
            ));
        };
        let ders = match stream.ssl().peer_cert_chain() {
            Some(stack) => crate::certificates::key_type_probe::chain_ders(stack)?,
            None => Vec::new(),
        };
        if ders.is_empty() {
            return Err(crate::TlsError::Other(
                "No certificates received from server".to_string(),
            ));
        }
        Self::chain_from_ders(&ders)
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
        // --no-check-certificate only makes the *grade* ignore trust (see
        // Scanner::calculate_rating); the report keeps the real validation
        // facts so an expired or untrusted certificate is never shown as valid.
        // Validate entire chain
        Self::certificate_validator(context)?.validate_chain(chain)
    }

    fn certificate_validator(context: &ScanContext) -> Result<CertificateValidator> {
        let hostname = Self::tls_hostname(context);

        Ok(
            if let Some(additional_ca) = context.args.tls.add_ca.as_deref() {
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
            },
        )
    }

    /// When the presented chain is not trusted, try to complete it with
    /// issuers downloaded from caIssuers URLs, as browsers and SSL Labs do
    /// (see [`crate::certificates::aia::complete_and_revalidate`]).
    async fn complete_chain_via_aia(
        context: &ScanContext,
        chain: &CertificateChain,
        validation: &mut ValidationResult,
        fetcher: &dyn crate::certificates::aia::IssuerFetcher,
    ) -> Result<Option<CertificateChain>> {
        if validation.trust_chain_valid {
            return Ok(None);
        }
        let validator = Self::certificate_validator(context)?;
        crate::certificates::aia::complete_and_revalidate(&validator, chain, validation, fetcher)
            .await
    }

    /// Check certificate revocation status
    ///
    /// Checks if the leaf certificate has been revoked using:
    /// 1. OCSP (Online Certificate Status Protocol)
    /// 2. CRL (Certificate Revocation List)
    ///
    /// The lookups need network access (--phone-out); without it the status
    /// is `NotChecked` unless a verified stapled response proves it.
    /// If the issuer certificate is available, it is used to verify
    /// OCSP responses and CRL signatures.
    async fn check_revocation_status(
        &self,
        context: &ScanContext,
        chain: &CertificateChain,
        stapling_evidence: StaplingEvidence<'_>,
    ) -> Result<Option<RevocationResult>> {
        // Revocation details can come from two sources:
        // - direct OCSP/CRL lookups when phone-out is enabled
        // - stapling analysis when --ocsp requested and pre-handshake data exists
        // Extract leaf certificate (the server's certificate)
        let Some(leaf_cert) = chain.certificates.first() else {
            return Ok(None);
        };
        // A must-staple leaf is always checked for a staple: without one,
        // Firefox refuses the connection.
        let stapling_checker = RevocationChecker::new(context.args.tls.phone_out);
        let must_staple = stapling_checker
            .check_must_staple(leaf_cert)
            .unwrap_or_else(|error| must_staple_unreadable(&error));

        // Extract issuer certificate (for OCSP/CRL verification): the leaf's
        // issuer on the issuance path, wherever the server placed it.
        let (path, _) = chain.issuance_path();
        let issuer_cert = path.certificates.get(1);

        // Perform revocation check
        let mut revocation = if context.args.tls.phone_out {
            // Run the lookup in soft mode so the outcome is always recorded.
            // `--hardfail` is applied to the verdict (the rating fails closed on
            // a revoked, unknown or failed status) instead of aborting the
            // certificate phase, which used to drop the retrieved chain and
            // report a revoked certificate as "Unverified".
            let result = StrictRevocationCheckerBuilder::new()
                .with_phone_out(true)
                .with_hard_fail(false)
                .build()
                .check_revocation_with_hardfail(leaf_cert, issuer_cert)
                .await?
                .base_result;
            if context.args.tls.hardfail && revocation_fails_hard(result.status) {
                #[rustfmt::skip]
                tracing::warn!(event_name = "certificate.revocation.hard_fail", operation = "revocation_check", status = ?result.status, outcome = "failed", "Revocation hard-fail triggered");
            }
            result
        } else if stapling_checker
            .names_no_revocation_source(leaf_cert)
            .unwrap_or_else(|error| revocation_sources_unreadable(&error))
        {
            // Nothing for --phone-out to look up: the same answer the
            // lookup gives, not advice to enable it.
            RevocationChecker::no_revocation_source_result(must_staple)
        } else {
            RevocationResult {
                status: crate::certificates::revocation::RevocationStatus::NotChecked,
                method: crate::certificates::revocation::RevocationMethod::None,
                details: REVOCATION_NOT_CHECKED.to_string(),
                ocsp_stapling: false,
                ocsp_stapling_details: None,
                must_staple,
            }
        };

        // The pre-handshake capture never asks for a staple, so its "no
        // staple" cannot judge a must-staple certificate: only the probes can.
        let stapling = match stapling_evidence {
            StaplingEvidence::Flight(flight) => Some(stapling_checker.read_ocsp_stapling(flight)?),
            StaplingEvidence::Staple(staple) => {
                Some((stapling_checker.check_stapled_response(staple), staple))
            }
            StaplingEvidence::Unavailable => {
                match context.pre_handshake.as_ref().filter(|_| !must_staple) {
                    Some(pre_handshake) => {
                        Some(stapling_checker.read_ocsp_stapling(&pre_handshake.handshake_data)?)
                    }
                    None => None,
                }
            }
        };
        if let Some((mut stapling, staple)) = stapling {
            // A stapled response is checked like a fetched one: the status it
            // proves is evidence without --phone-out, and a stapled REVOKED
            // is never overridden by a lookup that could not answer.
            let proven = staple
                .filter(|staple| !staple.is_empty())
                .and_then(|staple| {
                    stapling_checker.verify_staple(&mut stapling, staple, leaf_cert, issuer_cert)
                });
            if let Some(status) = proven {
                apply_stapled_status(&mut revocation, status);
            }
            revocation.ocsp_stapling = stapling.stapled_response_present;
            revocation.ocsp_stapling_details = Some(stapling);
        }

        Ok(Some(revocation))
    }

    /// Capture a TLS 1.2 server flight answering a ClientHello that requests
    /// OCSP stapling and SCTs. The generic pre-handshake capture offers
    /// TLS 1.3 without status_request, so a stapled response is either never
    /// requested or encrypted inside the TLS 1.3 Certificate message and
    /// stapling always read as absent. Returns `None` when the probe fails
    /// (e.g. TLS 1.3-only servers), leaving the pre-handshake capture as the
    /// stapling fallback and the TLS/OCSP SCT channels unchecked.
    async fn server_flight_probe(context: &ScanContext) -> Option<Vec<u8>> {
        let mut target = context.target();
        target.hostname = Self::tls_hostname(context);
        let sni = crate::utils::network::sni_hostname_for_target(&target.hostname, None);
        let starttls_hostname = context
            .args
            .starttls
            .xmpphost
            .clone()
            .unwrap_or_else(|| target.hostname.clone());
        let flight = crate::certificates::legacy_fetch::fetch_server_flight(
            &target,
            sni.as_deref(),
            context.args.starttls_protocol(),
            &starttls_hostname,
            context.args.starttls_server_mode(),
            Self::fallback_timeout(context),
        )
        .await
        .and_then(|flight| {
            crate::certificates::legacy_fetch::normalized_handshake_records(&flight)
        });
        let error_code = flight
            .as_ref()
            .err()
            .map(|error| error.observability_code());
        let records = flight.ok().filter(|records| !records.is_empty());
        #[rustfmt::skip]
        tracing::debug!(event_name = "certificate.server_flight.probe", operation = "server_flight_probe", outcome = if records.is_some() { "captured" } else { "unavailable" }, error_code = error_code.unwrap_or(""), "TLS 1.2 stapling/SCT probe finished");
        records
    }

    /// SCT carriers outside the certificate: from the TLS 1.2 flight when
    /// the raw probe captured one, otherwise from a CT-enabled OpenSSL
    /// handshake, which also reaches TLS 1.3-only servers (their SCTs travel
    /// in the encrypted Certificate message).
    async fn sct_carriers(
        context: &ScanContext,
        flight: Option<&[u8]>,
    ) -> Option<crate::certificates::legacy_fetch::SctCarriers> {
        if let Some(flight) = flight {
            return crate::certificates::ct::flight_sct_carriers(flight);
        }
        let probe = crate::certificates::sct_probe::SctProbe {
            target: context.target(),
            sni: Some(Self::tls_hostname(context)),
            starttls: context.args.starttls_protocol(),
            starttls_hostname: context.args.starttls.xmpphost.clone(),
            starttls_server_mode: context.args.starttls_server_mode(),
            timeout: Self::fallback_timeout(context),
        };
        let carriers = probe.run().await;
        let error_code = carriers
            .as_ref()
            .err()
            .map(|error| error.observability_code());
        #[rustfmt::skip]
        tracing::debug!(event_name = "certificate.sct.probe", operation = "openssl_sct_probe", outcome = if carriers.is_ok() { "captured" } else { "unavailable" }, error_code = error_code.unwrap_or(""), "OpenSSL SCT probe finished");
        carriers.ok()
    }

    /// Measure every SCT channel of the leaf and record the combined verdict
    /// on its `certificate_transparency` (SSL Labs counts any channel).
    fn record_sct_delivery(
        chain: &mut CertificateChain,
        carriers: Option<crate::certificates::legacy_fetch::SctCarriers>,
    ) -> Result<Option<crate::certificates::ct::SctDeliveryReport>> {
        let Some(leaf) = chain.certificates.first_mut() else {
            return Ok(None);
        };
        let report = crate::certificates::ct::sct_delivery_report(&leaf.der_bytes, carriers)?;
        leaf.certificate_transparency = Some(report.summary());
        #[rustfmt::skip]
        tracing::debug!(event_name = "certificate.sct.delivery", operation = "sct_delivery", embedded = report.embedded.count, tls_extension = report.tls_extension.as_ref().map(|source| source.count), ocsp_response = report.ocsp_response.as_ref().map(|source| source.count), has_scts = report.has_scts(), "Measured SCT delivery channels");
        Ok(Some(report))
    }

    /// Delegated-credential handshake to the scanned address with the scan's
    /// SNI and STARTTLS settings.
    fn delegated_credential_probe(context: &ScanContext) -> DelegatedCredentialProbe {
        DelegatedCredentialProbe {
            target: context.target(),
            sni: Some(Self::tls_hostname(context)),
            starttls: context.args.starttls_protocol(),
            starttls_hostname: context.args.starttls.xmpphost.clone(),
            starttls_server_mode: context.args.starttls_server_mode(),
            timeout: Self::fallback_timeout(context),
        }
    }

    fn fallback_timeout(context: &ScanContext) -> Duration {
        Duration::from_secs(
            context
                .args
                .connection
                .socket_timeout
                .or(context.args.connection.connect_timeout)
                .unwrap_or(10)
                .max(1),
        )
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

        // One TLS 1.2 handshake offering status_request and
        // signed_certificate_timestamp: feeds OCSP stapling and the SCT
        // channels other than the certificate (RFC 6962 §3.3). Servers it
        // cannot reach (TLS 1.3-only) get a CT-enabled OpenSSL handshake.
        let flight = Self::server_flight_probe(context).await;
        let carriers = Self::sct_carriers(context, flight.as_deref()).await;
        // Without a TLS 1.2 flight the staple comes from the OpenSSL
        // handshake that read the SCTs (TLS 1.3 staples are encrypted).
        let stapling_evidence = match (flight.as_deref(), carriers.as_ref()) {
            (Some(flight), _) => StaplingEvidence::Flight(flight),
            (None, Some(carriers)) => StaplingEvidence::Staple(carriers.ocsp_response.as_deref()),
            (None, None) => StaplingEvidence::Unavailable,
        };
        // Phases 2-3: validate the chain, check its revocation status
        // (lookups need --phone-out)
        let analysis = self
            .analyze_chain(context, chain, carriers.clone(), stapling_evidence)
            .await?;

        // Phase 4: Offer RFC 9345 delegated credentials (one extra handshake)
        context.results.delegated_credential =
            Some(Self::delegated_credential_probe(context).run().await);

        // Phase 5: the chains the server serves for its other key types
        let (chains, unprobed) = self
            .additional_key_type_chains(context, &analysis.chain)
            .await?;
        context.results.additional_certificate_chains = chains;
        for (key_type, warning) in unprobed {
            context
                .results
                .unprobed_certificate_key_types
                .push(key_type.label().to_string());
            context.results.add_human_warning(warning);
        }

        // Store results in context
        context.results.certificate_chain = Some(analysis);

        Ok(())
    }
}

impl CertificatePhase {
    /// SCT delivery, validation (with AIA completion), revocation and the
    /// Must-Staple check of one served chain.
    async fn analyze_chain(
        &self,
        context: &ScanContext,
        mut chain: CertificateChain,
        carriers: Option<crate::certificates::legacy_fetch::SctCarriers>,
        stapling_evidence: StaplingEvidence<'_>,
    ) -> Result<crate::scanner::CertificateAnalysisResult> {
        let sct_delivery = Self::record_sct_delivery(&mut chain, carriers)?;
        let mut validation = self.validate_certificate_chain(context, &chain)?;
        let fetcher = crate::certificates::aia::HttpIssuerFetcher {
            timeout: crate::certificates::aia::AIA_FETCH_TIMEOUT,
        };
        let completed =
            Self::complete_chain_via_aia(context, &chain, &mut validation, &fetcher).await?;
        let revocation = self
            .check_revocation_status(
                context,
                completed.as_ref().unwrap_or(&chain),
                stapling_evidence,
            )
            .await?;
        record_must_staple_unmet(&mut validation, revocation.as_ref());
        Ok(crate::scanner::CertificateAnalysisResult {
            sct_delivery,
            chain,
            validation,
            revocation,
        })
    }

    /// The chains the server serves to clients offering only another key
    /// type's signature schemes and suites (RSA, ECDSA, EdDSA besides the
    /// main chain's), each analysed like the main chain, with the staple of
    /// its own handshake. A key type the server lacks, or that returns the
    /// main leaf again, adds nothing; a probe that fails (reset, silence,
    /// no connection) is skipped, since the main chain is already graded,
    /// and returned as a scan warning: it does not show the server lacks
    /// that key type.
    async fn additional_key_type_chains(
        &self,
        context: &ScanContext,
        primary: &CertificateChain,
    ) -> Result<(
        Vec<crate::scanner::KeyTypeCertificateChain>,
        Vec<(
            crate::certificates::key_type_probe::CertificateKeyType,
            String,
        )>,
    )> {
        use crate::certificates::key_type_probe::CertificateKeyType;
        let primary_leaf = primary.leaf();
        let primary_type = primary_leaf
            .and_then(|leaf| CertificateKeyType::of_algorithm(&leaf.public_key_algorithm));
        let primary_fingerprint = primary_leaf.and_then(|leaf| leaf.fingerprint_sha256.clone());
        let probe = Self::key_type_probe(context);
        let mut chains = Vec::new();
        let mut unprobed = Vec::new();
        for key_type in CertificateKeyType::ALL
            .into_iter()
            .filter(|key_type| Some(*key_type) != primary_type)
        {
            let fetched = match probe.fetch(key_type).await {
                Ok(fetched) => fetched,
                Err(error) => {
                    unprobed.push((key_type, key_type_probe_failed(key_type, &error)));
                    continue;
                }
            };
            let (chain, staple) =
                match served_key_type_chain(key_type, fetched, primary_fingerprint.as_deref()) {
                    Ok(Some(served)) => served,
                    Ok(None) => continue,
                    Err(warning) => {
                        unprobed.push((key_type, warning));
                        continue;
                    }
                };
            let analysis = self
                .analyze_chain(
                    context,
                    chain,
                    None,
                    StaplingEvidence::Staple(staple.as_deref()),
                )
                .await?;
            #[rustfmt::skip]
            tracing::debug!(event_name = "certificate.key_type.chain", key_type = key_type.label(), certificate_count = analysis.chain.certificates.len(), valid = analysis.validation.valid, "Server serves another certificate chain for this key type");
            chains.push(crate::scanner::KeyTypeCertificateChain {
                key_type: key_type.label().to_string(),
                analysis,
            });
        }
        Ok((chains, unprobed))
    }

    /// Key-type handshakes to the scanned address with the scan's SNI and
    /// STARTTLS settings.
    fn key_type_probe(context: &ScanContext) -> crate::certificates::key_type_probe::KeyTypeProbe {
        crate::certificates::key_type_probe::KeyTypeProbe {
            target: context.target(),
            sni: Some(Self::tls_hostname(context)),
            starttls: context.args.starttls_protocol(),
            starttls_hostname: context.args.starttls.xmpphost.clone(),
            starttls_server_mode: context.args.starttls_server_mode(),
            timeout: Self::fallback_timeout(context),
        }
    }
}

/// A key-type probe that could not run adds no chain; the scan warning it
/// returns says a chain of that key type may be missing.
fn key_type_probe_failed(
    key_type: crate::certificates::key_type_probe::CertificateKeyType,
    error: &crate::TlsError,
) -> String {
    #[rustfmt::skip]
    tracing::warn!(event_name = "certificate.key_type.probe_failed", key_type = key_type.label(), error_code = error.observability_code(), error = %error, "Certificate key type probe failed; no additional chain for it");
    format!(
        "{} certificate probe failed ({error}): a certificate chain the server serves to {} clients may be missing",
        key_type.label(),
        key_type.label()
    )
}

/// A key-type handshake's parsed chain and the OCSP staple it carried.
type ServedKeyTypeChain = (CertificateChain, Option<Vec<u8>>);

/// The parsed chain (and staple) of a key-type handshake when its leaf has
/// that key type and is not the main chain's leaf. A chain that does not
/// parse is skipped, with the scan warning it returns: the main chain is
/// already analysed, and failing the phase would lose it.
fn served_key_type_chain(
    key_type: crate::certificates::key_type_probe::CertificateKeyType,
    fetched: Option<crate::certificates::key_type_probe::KeyTypeChain>,
    primary_fingerprint: Option<&str>,
) -> std::result::Result<Option<ServedKeyTypeChain>, String> {
    let Some(fetched) = fetched.filter(|fetched| !fetched.ders.is_empty()) else {
        return Ok(None);
    };
    let chain = CertificatePhase::chain_from_ders(&fetched.ders)
        .map_err(|error| key_type_chain_unparsable(key_type, &error))?;
    Ok(chain
        .leaf()
        .filter(|leaf| {
            crate::certificates::key_type_probe::CertificateKeyType::of_algorithm(
                &leaf.public_key_algorithm,
            ) == Some(key_type)
                && leaf.fingerprint_sha256.as_deref() != primary_fingerprint
        })
        .is_some()
        .then_some((chain, fetched.staple)))
}

/// A key-type chain the certificate parser rejects adds no chain; the scan
/// warning it returns says the chain the server serves was not analysed,
/// and the key type is recorded as unprobed, so comparisons do not read it
/// as no longer served.
fn key_type_chain_unparsable(
    key_type: crate::certificates::key_type_probe::CertificateKeyType,
    error: &crate::TlsError,
) -> String {
    #[rustfmt::skip]
    tracing::warn!(event_name = "certificate.key_type.chain_unparsable", key_type = key_type.label(), error_code = error.observability_code(), error = %error, "Certificate chain served for this key type does not parse; no additional chain for it");
    format!(
        "{} certificate chain does not parse ({error}): the chain the server serves to {} clients was not analysed",
        key_type.label(),
        key_type.label()
    )
}

/// Why a leaf's revocation status is `NotChecked`: OCSP/CRL lookups contact
/// the CA, so they only run with `--phone-out` (testssl.sh's flag).
pub(crate) const REVOCATION_NOT_CHECKED: &str =
    "Revocation not checked: OCSP/CRL lookups need --phone-out";

/// What a handshake that requested OCSP stapling returned.
#[derive(Debug, Clone, Copy)]
enum StaplingEvidence<'a> {
    /// The raw TLS 1.2 server flight (ServerHello, CertificateStatus, ...)
    Flight(&'a [u8]),
    /// The OCSP response an OpenSSL handshake received (`None`: no staple)
    Staple(Option<&'a [u8]>),
    /// No stapling-requesting handshake succeeded
    Unavailable,
}

impl<'a> From<Option<&'a [u8]>> for StaplingEvidence<'a> {
    fn from(flight: Option<&'a [u8]>) -> Self {
        flight.map_or(Self::Unavailable, Self::Flight)
    }
}

fn revocation_sources_unreadable(error: &crate::TlsError) -> bool {
    #[rustfmt::skip]
    tracing::debug!(event_name = "certificate.revocation.sources_unreadable", error_code = error.observability_code(), "OCSP/CRL source extensions unreadable; revocation reported as not checked");
    false
}

fn must_staple_unreadable(error: &crate::TlsError) -> bool {
    #[rustfmt::skip]
    tracing::debug!(event_name = "certificate.must_staple.unreadable", error_code = error.observability_code(), "TLS Feature extension unreadable; treating the certificate as not must-staple");
    false
}

/// A must-staple certificate (TLS Feature `status_request`, RFC 7633) for
/// which the stapling probe got a handshake without a stapled OCSP response,
/// or with one that failed verification: Firefox hard-fails such a
/// connection, so the certificate is not valid.
/// Absent stapling details (probe failed, e.g. a TLS 1.3-only server) give
/// no verdict.
fn record_must_staple_unmet(
    validation: &mut ValidationResult,
    revocation: Option<&RevocationResult>,
) {
    let unmet = revocation.is_some_and(|revocation| {
        revocation.must_staple
            && revocation
                .ocsp_stapling_details
                .as_ref()
                .is_some_and(|stapling| {
                    !stapling.stapled_response_present
                        || stapling.stapled_response_valid == Some(false)
                })
    });
    if unmet {
        validation.valid = false;
        validation.issues.push(ValidationIssue {
            severity: IssueSeverity::High,
            issue_type: IssueType::MustStapleNotStapled,
            description: "Certificate requires OCSP stapling (OCSP Must-Staple) but the server sent no valid stapled OCSP response; Firefox refuses the connection".to_string(),
        });
    }
}

/// Record the status a verified staple proves when no lookup answered
/// (`--phone-out` off, or an error/unknown answer), or when it proves the
/// certificate revoked.
fn apply_stapled_status(
    revocation: &mut RevocationResult,
    status: crate::certificates::revocation::RevocationStatus,
) {
    use crate::certificates::revocation::RevocationStatus;
    let answered = matches!(
        revocation.status,
        RevocationStatus::Good | RevocationStatus::Revoked
    );
    if answered && status != RevocationStatus::Revoked {
        return;
    }
    revocation.status = status;
    revocation.method = crate::certificates::revocation::RevocationMethod::OCSPStapling;
    revocation.details = format!(
        "Stapled OCSP response: certificate {}",
        if status == RevocationStatus::Revoked {
            "REVOKED"
        } else {
            "good"
        }
    );
}

/// Whether `--hardfail` treats this revocation status as a failure: anything
/// other than a confirmed good (or deliberately skipped) status.
pub(crate) fn revocation_fails_hard(
    status: crate::certificates::revocation::RevocationStatus,
) -> bool {
    use crate::certificates::revocation::RevocationStatus;
    !matches!(
        status,
        RevocationStatus::Good | RevocationStatus::NotChecked
    )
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

    /// Local TLS 1.2 server limited to a CBC suite that rustls does not
    /// implement, accepting `connections` handshakes (failures tolerated).
    async fn legacy_only_server(connections: usize) -> (u16, Vec<u8>, tokio::task::JoinHandle<()>) {
        use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

        let identity = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("identity should build");
        let cert_der = identity.cert.der().to_vec();
        let mut acceptor =
            SslAcceptor::mozilla_intermediate(SslMethod::tls()).expect("acceptor should build");
        acceptor
            .set_private_key(
                &openssl::pkey::PKey::private_key_from_der(&identity.signing_key.serialize_der())
                    .expect("key should load"),
            )
            .expect("key should apply");
        acceptor
            .set_certificate(&openssl::x509::X509::from_der(&cert_der).expect("cert should load"))
            .expect("certificate should apply");
        acceptor
            .set_cipher_list("ECDHE-ECDSA-AES128-SHA:@SECLEVEL=0")
            .expect("cipher list should apply");
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .expect("min version");
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .expect("max version");
        let acceptor = Arc::new(acceptor.build());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = tokio::spawn(async move {
            for _ in 0..connections {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let stream = socket.into_std().expect("std stream");
                stream.set_nonblocking(false).expect("blocking mode");
                let acceptor = Arc::clone(&acceptor);
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = acceptor.accept(stream);
                })
                .await;
            }
        });
        (port, cert_der, server)
    }

    #[tokio::test]
    async fn certificate_fetch_falls_back_to_openssl_for_legacy_only_servers() {
        let (port, cert_der, server) = legacy_only_server(2).await;
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(3);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );

        let chain = CertificatePhase::new()
            .parse_certificate_chain(&context)
            .await
            .expect("legacy fallback should retrieve the chain");
        server.await.expect("server task");

        assert_eq!(chain.chain_length, 1);
        assert_eq!(chain.certificates[0].der_bytes, cert_der);
        assert_eq!(chain.chain_size_bytes, cert_der.len());
    }

    #[tokio::test]
    async fn certificate_fetch_waits_for_the_scan_socket_timeout() {
        // Regression: the rustls fetch had a fixed 5 s handshake deadline,
        // half the scan's 10 s default socket timeout and deaf to
        // --socket-timeout, so a slow or throttled server (badssl.com under
        // load) lost its certificate and the scan graded Unverified. mTLS
        // scans, which have no fallback, could not fetch it at all.
        crate::utils::insecure_tls::ensure_ring_provider();
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let cert = generated.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()),
        );
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .expect("test certificate should configure");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("TLS listener should bind");
        let port = listener.local_addr().expect("local address").port();
        // Only the first (rustls) connection is answered, after 6 s.
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("client should connect");
            tokio::time::sleep(Duration::from_secs(6)).await;
            let handshake = acceptor.accept(stream).await;
            assert!(handshake.is_ok(), "the delayed handshake should complete");
        });
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(9);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );

        let chain = CertificatePhase::new()
            .parse_certificate_chain(&context)
            .await
            .expect("a handshake within --socket-timeout should yield the chain");
        server.await.expect("server task");

        assert_eq!(chain.certificates[0].der_bytes, cert.to_vec());
    }

    #[tokio::test]
    async fn legacy_fetch_rejects_an_anonymous_handshake_without_certificates() {
        use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

        // An anonymous (aNULL) suite completes the handshake without any
        // server certificate, which the permissive fallback cipher list allows.
        let mut acceptor =
            SslAcceptor::mozilla_intermediate(SslMethod::tls()).expect("acceptor should build");
        acceptor
            .set_cipher_list("AECDH-AES128-SHA:@SECLEVEL=0")
            .expect("anonymous cipher list should apply");
        acceptor
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .expect("max version");
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("client should connect");
            let mut stream = acceptor
                .accept(socket)
                .expect("anonymous handshake should complete");
            let mut buffer = [0u8; 1];
            let _ = std::io::Read::read(&mut stream, &mut buffer);
        });
        let config = crate::utils::network::VulnSslConfig {
            cipher_list: Some(LEGACY_FALLBACK_CIPHERS),
            timeout_secs: 3,
            ..Default::default()
        };

        let error =
            CertificatePhase::legacy_certificate_chain(&example_com_loopback_target(port), config)
                .await
                .expect_err("a certificate-less handshake yields no chain");
        server.join().expect("server thread");

        assert!(error.to_string().contains("No certificates received"));
    }

    #[tokio::test]
    async fn certificate_fetch_reads_the_clear_text_chain_when_no_library_can_negotiate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let identity = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("identity should build");
        let der = identity.cert.der().to_vec();
        let u24 = |len: usize| [(len >> 16) as u8, (len >> 8) as u8, len as u8];
        let mut entries = u24(der.len()).to_vec();
        entries.extend_from_slice(&der);
        let mut certificate = u24(entries.len()).to_vec();
        certificate.extend_from_slice(&entries);
        // ServerHello (deliberately unusable by rustls/OpenSSL), Certificate,
        // ServerHelloDone.
        let mut flight = vec![0x02, 0, 0, 2, 0x03, 0x03, 0x0b];
        flight.extend_from_slice(&u24(certificate.len()));
        flight.extend_from_slice(&certificate);
        flight.extend_from_slice(&[0x0e, 0, 0, 0]);
        let mut wire = vec![0x16, 0x03, 0x03];
        wire.extend_from_slice(&(flight.len() as u16).to_be_bytes());
        wire.extend_from_slice(&flight);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = tokio::spawn(async move {
            // rustls, OpenSSL and the raw ClientHello each connect once.
            for _ in 0..3 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut hello = [0u8; 512];
                let _ = socket.read(&mut hello).await;
                let _ = socket.write_all(&wire).await;
            }
        });
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(2);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );

        let chain = CertificatePhase::new()
            .parse_certificate_chain(&context)
            .await
            .expect("raw handshake fallback should retrieve the chain");
        server.await.expect("server task");

        assert_eq!(chain.chain_length, 1);
        assert_eq!(chain.certificates[0].der_bytes, der);
    }

    #[tokio::test]
    async fn certificate_fetch_keeps_the_rustls_error_when_no_fallback_applies() {
        // A peer that closes every connection: both handshakes fail.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                drop(socket);
            }
        });
        let mut args = ScanRequest::default();
        args.connection.connect_timeout = Some(2);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        assert!(
            CertificatePhase::new()
                .parse_certificate_chain(&context)
                .await
                .is_err()
        );
        drop(guard);
        server.await.expect("server task");
        // Each fallback's failure is diagnosable, not just the rustls error
        // the phase returns.
        let logs = String::from_utf8(logs.lock().expect("logs").clone()).expect("utf-8");
        let events: Vec<serde_json::Value> = logs
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        let field = |name: &str, key: &str| {
            events
                .iter()
                .find(|event| event["fields"]["event_name"] == name)
                .map(|event| event["fields"][key].clone())
        };
        assert!(
            field("certificate.fetch.openssl_fallback_failed", "error_code")
                .is_some_and(|code| code.is_string()),
            "{logs}"
        );
        assert_eq!(
            field("certificate.fetch.legacy_fallback", "method"),
            Some(serde_json::json!("raw_handshake")),
            "{logs}"
        );
        assert!(
            field("certificate.fetch.legacy_fallback", "rustls_error")
                .is_some_and(|error| error.is_string()),
            "{logs}"
        );

        // mTLS presents a client identity the fallback cannot, so the rustls
        // error is returned without a second handshake.
        let (port, _, server) = legacy_only_server(1).await;
        let identity = rcgen::generate_simple_self_signed(vec!["client.example".to_string()])
            .expect("client identity");
        let mut pem = tempfile::NamedTempFile::new().expect("temp file");
        std::io::Write::write_all(
            &mut pem,
            format!(
                "{}{}",
                identity.cert.pem(),
                identity.signing_key.serialize_pem()
            )
            .as_bytes(),
        )
        .expect("pem written");
        let mtls = crate::utils::mtls::MtlsConfig::from_pem_file(pem.path()).expect("mTLS config");
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(ScanRequest::default()),
            Some(mtls),
            None,
        );
        assert!(
            CertificatePhase::new()
                .parse_certificate_chain(&context)
                .await
                .is_err()
        );
        server.await.expect("server task");
    }

    #[test]
    fn default_certificate_phase_uses_the_standard_phase_name() {
        let phase: CertificatePhase = Default::default();
        assert_eq!(phase.name(), "Analyzing Certificate");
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
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let span = crate::test_tracing::with_dispatch(&dispatch, || {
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
            .check_revocation_status(&context, &chain, StaplingEvidence::Unavailable)
            .await
            .expect("local stapling analysis should succeed")
            .expect("OCSP was requested");

        assert_eq!(
            result.status,
            crate::certificates::revocation::RevocationStatus::Unknown
        );
        assert!(result.ocsp_stapling_details.is_some());
    }

    #[tokio::test]
    async fn untrusted_chain_is_completed_through_aia_and_flagged_incomplete() {
        use crate::certificates::aia::tests::{FixtureFetcher, hierarchy};

        let certs = hierarchy(1); // root, CA 1, leaf
        let dir = tempfile::tempdir().expect("tempdir");
        let root_pem = openssl::x509::X509::from_der(&certs[0].der_bytes)
            .expect("root")
            .to_pem()
            .expect("pem");
        std::fs::write(dir.path().join("root.pem"), root_pem).expect("write root");
        let mut args = ScanRequest::default();
        args.tls.add_ca = Some(dir.path().join("root.pem"));
        let context =
            ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);
        // The server sends the leaf plus an unrelated certificate, not CA 1.
        let chain = CertificateChain {
            certificates: vec![certs[2].clone(), hierarchy(0)[0].clone()],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let phase = CertificatePhase::new();
        let mut validation = phase
            .validate_certificate_chain(&context, &chain)
            .expect("validation");
        assert!(!validation.trust_chain_valid);

        // A fetcher that cannot help leaves the result untouched.
        let empty = FixtureFetcher {
            certs: Vec::new(),
            extra: None,
        };
        let unchanged =
            CertificatePhase::complete_chain_via_aia(&context, &chain, &mut validation, &empty)
                .await
                .expect("no completion");
        assert!(unchanged.is_none());
        assert!(!validation.trust_chain_valid);

        let fetcher = FixtureFetcher {
            certs: certs.clone(),
            extra: None,
        };
        let path =
            CertificatePhase::complete_chain_via_aia(&context, &chain, &mut validation, &fetcher)
                .await
                .expect("completion")
                .expect("the chain completes through AIA");
        assert_eq!(path.certificates.len(), 2);
        assert!(validation.trust_chain_valid);
        let incomplete = validation
            .issues
            .iter()
            .find(|issue| issue.issue_type == IssueType::ChainIncomplete)
            .expect("incomplete-chain issue");
        assert_eq!(incomplete.severity, IssueSeverity::Medium);
        assert!(incomplete.description.contains(&certs[1].subject));
        assert!(incomplete.description.contains("http://ca.example/1"));
        assert!(
            incomplete
                .description
                .contains("; it was downloaded through AIA.")
        );
        assert!(
            validation
                .issues
                .iter()
                .any(|issue| issue.issue_type == IssueType::ChainOrder)
        );

        // A trusted chain is never sent to AIA.
        let again =
            CertificatePhase::complete_chain_via_aia(&context, &chain, &mut validation, &fetcher)
                .await
                .expect("no completion");
        assert!(again.is_none());
    }

    #[tokio::test]
    async fn aia_incomplete_chain_issue_names_every_downloaded_issuer_in_plural() {
        use crate::certificates::aia::tests::{FixtureFetcher, hierarchy};

        let certs = hierarchy(2); // root, CA 1, CA 2, leaf
        let dir = tempfile::tempdir().expect("tempdir");
        let root_pem = openssl::x509::X509::from_der(&certs[0].der_bytes)
            .expect("root")
            .to_pem()
            .expect("pem");
        std::fs::write(dir.path().join("root.pem"), root_pem).expect("write root");
        let mut args = ScanRequest::default();
        args.tls.add_ca = Some(dir.path().join("root.pem"));
        let context =
            ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);
        // The server sends only the leaf, like incomplete-chain.badssl.com.
        let chain = CertificateChain {
            certificates: vec![certs[3].clone()],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let phase = CertificatePhase::new();
        let mut validation = phase
            .validate_certificate_chain(&context, &chain)
            .expect("validation");
        let fetcher = FixtureFetcher {
            certs: certs.clone(),
            extra: None,
        };
        CertificatePhase::complete_chain_via_aia(&context, &chain, &mut validation, &fetcher)
            .await
            .expect("completion")
            .expect("the chain completes through AIA");
        let incomplete = validation
            .issues
            .iter()
            .find(|issue| issue.issue_type == IssueType::ChainIncomplete)
            .expect("incomplete-chain issue");
        assert!(incomplete.description.contains(&certs[2].subject));
        assert!(incomplete.description.contains(&certs[1].subject));
        assert!(
            incomplete
                .description
                .contains("; they were downloaded through AIA.")
        );
    }

    /// Counts downloads; serves nothing.
    struct CountingFetcher(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl crate::certificates::aia::IssuerFetcher for CountingFetcher {
        async fn fetch(
            &self,
            _url: &str,
        ) -> Result<Vec<crate::certificates::parser::CertificateInfo>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(crate::TlsError::Other(
                "counting fetcher serves nothing".to_string(),
            ))
        }
    }

    #[tokio::test]
    async fn an_anchored_chain_failing_a_ca_constraint_downloads_nothing() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

        // root -> CA 1 (pathLen 0) -> CA 2 -> example.com: the path reaches
        // the --add-ca root but breaks CA 1's pathLenConstraint.
        let ca = |name: &str, constraint: BasicConstraints| {
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.is_ca = IsCa::Ca(constraint);
            params
        };
        let root_params = ca("Anchored Root", BasicConstraints::Unconstrained);
        let root_key = KeyPair::generate().expect("key");
        let root = root_params.self_signed(&root_key).expect("root");
        let ca1_params = ca("Anchored CA 1", BasicConstraints::Constrained(0));
        let ca1_key = KeyPair::generate().expect("key");
        let ca1 = ca1_params
            .signed_by(&ca1_key, &Issuer::from_params(&root_params, &root_key))
            .expect("CA 1");
        let ca2_params = ca("Anchored CA 2", BasicConstraints::Unconstrained);
        let ca2_key = KeyPair::generate().expect("key");
        let ca2 = ca2_params
            .signed_by(&ca2_key, &Issuer::from_params(&ca1_params, &ca1_key))
            .expect("CA 2");
        let leaf = CertificateParams::new(vec!["example.com".to_string()])
            .expect("params")
            .signed_by(
                &KeyPair::generate().expect("key"),
                &Issuer::from_params(&ca2_params, &ca2_key),
            )
            .expect("leaf");
        let parse = |der: &[u8]| crate::certificates::parser::CertificateInfo {
            aia_url: Some("http://ca.example/issuer".to_string()),
            ..crate::certificates::parser::CertificateParser::parse_certificate(der).expect("parse")
        };

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.pem"), root.pem()).expect("write root");
        let mut args = ScanRequest::default();
        args.tls.add_ca = Some(dir.path().join("root.pem"));
        let context =
            ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);
        let chain = CertificateChain {
            certificates: vec![parse(leaf.der()), parse(ca2.der()), parse(ca1.der())],
            chain_length: 3,
            chain_size_bytes: 0,
        };
        let mut validation = CertificatePhase::new()
            .validate_certificate_chain(&context, &chain)
            .expect("validation");
        assert!(!validation.trust_chain_valid);

        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let fetcher = CountingFetcher(std::sync::atomic::AtomicUsize::new(0));
        let completed =
            CertificatePhase::complete_chain_via_aia(&context, &chain, &mut validation, &fetcher)
                .await
                .expect("no completion");
        drop(guard);
        assert!(completed.is_none());
        assert_eq!(fetcher.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        let logs = String::from_utf8(logs.lock().expect("logs").clone()).expect("utf-8");
        assert!(logs.contains("certificate.aia.skipped"), "{logs}");
        assert!(logs.contains("anchored_path"), "{logs}");
    }

    fn must_staple_certificate() -> crate::certificates::parser::CertificateInfo {
        // TLS Feature: SEQUENCE { INTEGER 5 (status_request) }.
        crate::certificates::revocation::cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.24",
            &[0x30, 0x03, 0x02, 0x01, 0x05],
        )
    }

    #[tokio::test]
    async fn must_staple_leaf_is_probed_for_a_staple_without_flags() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // ServerHello without status_request, then ServerHelloDone: no staple.
        let mut server_hello = vec![0x02, 0x00, 0x00, 0x26, 0x03, 0x03];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello.extend_from_slice(&[0x00, 0xc0, 0x2f, 0x00]);
        server_hello.extend_from_slice(&[0x0e, 0x00, 0x00, 0x00]);
        let mut wire = vec![0x16, 0x03, 0x03, 0x00, server_hello.len() as u8];
        wire.extend_from_slice(&server_hello);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("probe should connect");
            let mut hello = [0u8; 512];
            let _ = socket.read(&mut hello).await;
            socket.write_all(&wire).await.expect("flight written");
        });
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(2);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );
        let chain = CertificateChain {
            certificates: vec![must_staple_certificate()],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let result = CertificatePhase::new()
            .check_revocation_status(
                &context,
                &chain,
                StaplingEvidence::from(
                    CertificatePhase::server_flight_probe(&context)
                        .await
                        .as_deref(),
                ),
            )
            .await
            .expect("stapling analysis should succeed")
            .expect("a must-staple leaf is always checked");
        server.await.expect("server task");

        assert!(result.must_staple);
        assert!(!result.ocsp_stapling);
        let mut validation = ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        };
        record_must_staple_unmet(&mut validation, Some(&result));
        assert!(!validation.valid);
        assert_eq!(validation.issues.len(), 1);
        assert_eq!(
            validation.issues[0].issue_type,
            IssueType::MustStapleNotStapled
        );
        assert_eq!(validation.issues[0].severity, IssueSeverity::High);

        // A stapled response, a non-must-staple leaf, missing stapling data
        // or no revocation result at all leave the validation untouched.
        let mut stapled = result.clone();
        stapled
            .ocsp_stapling_details
            .as_mut()
            .expect("probe details")
            .stapled_response_present = true;
        let mut not_required = result.clone();
        not_required.must_staple = false;
        let mut unknown = result.clone();
        unknown.ocsp_stapling_details = None;
        for revocation in [Some(&stapled), Some(&not_required), Some(&unknown), None] {
            let mut untouched = validation.clone();
            untouched.issues.clear();
            untouched.valid = true;
            record_must_staple_unmet(&mut untouched, revocation);
            assert!(untouched.valid && untouched.issues.is_empty());
        }
    }

    /// Regression: a failed TLS 1.2 stapling/SCT probe returned `None`
    /// before its log event, so the error never reached the logs.
    #[tokio::test]
    async fn failed_server_flight_probe_logs_its_error_code() {
        struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for LogBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer_logs = Arc::clone(&logs);
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || LogBuffer(Arc::clone(&writer_logs)))
            .finish();
        let _guard = crate::test_tracing::set_subscriber(subscriber);
        let unused = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = unused.local_addr().expect("address").port();
        drop(unused);
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(1);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );

        assert!(
            CertificatePhase::server_flight_probe(&context)
                .await
                .is_none()
        );

        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event = logs
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|event| event["fields"]["event_name"] == "certificate.server_flight.probe")
            .unwrap_or_else(|| panic!("probe event missing: {logs}"));
        assert_eq!(event["fields"]["outcome"], "unavailable");
        assert!(
            !event["fields"]["error_code"].as_str().unwrap().is_empty(),
            "{event}"
        );
    }

    #[tokio::test]
    async fn must_staple_leaf_ignores_the_pre_handshake_capture_and_bad_tls_features() {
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
        // Nothing listens on the port: the probe fails.
        let unused = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = unused.local_addr().expect("address").port();
        drop(unused);
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(1);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            Some(pre_handshake),
        );
        let chain = |certificate| CertificateChain {
            certificates: vec![certificate],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        assert!(
            CertificatePhase::server_flight_probe(&context)
                .await
                .is_none()
        );
        let result = CertificatePhase::new()
            .check_revocation_status(
                &context,
                &chain(must_staple_certificate()),
                StaplingEvidence::Unavailable,
            )
            .await
            .expect("analysis should succeed")
            .expect("a must-staple leaf is always checked");
        assert!(result.must_staple);
        // The pre-handshake never requested a staple: no stapling verdict.
        assert!(result.ocsp_stapling_details.is_none());

        // The OpenSSL handshake (TLS 1.3-only servers) did request one: its
        // staple, or its absence, is the verdict.
        for (staple, present) in [(Some(&[0x30, 0x00][..]), true), (None, false)] {
            let result = CertificatePhase::new()
                .check_revocation_status(
                    &context,
                    &chain(must_staple_certificate()),
                    StaplingEvidence::Staple(staple),
                )
                .await
                .expect("analysis should succeed")
                .expect("a must-staple leaf is always checked");
            let details = result.ocsp_stapling_details.expect("stapling judged");
            assert_eq!(details.stapled_response_present, present);
            assert_eq!(result.ocsp_stapling, present);
        }

        // An unreadable TLS Feature extension is logged, not must-staple.
        let malformed = crate::certificates::revocation::cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.24",
            &[0x04, 0x01],
        );
        let result = CertificatePhase::new()
            .check_revocation_status(&context, &chain(malformed), StaplingEvidence::Unavailable)
            .await
            .expect("analysis should succeed")
            .expect("a leaf always gets a revocation result");
        assert!(!result.must_staple);
        assert_eq!(result.details, "No revocation checking method available");
    }

    #[tokio::test]
    async fn ocsp_request_detects_a_stapled_response_fragmented_across_records() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let message = |kind: u8, body: &[u8]| {
            let mut message = vec![kind, 0, (body.len() >> 8) as u8, body.len() as u8];
            message.extend_from_slice(body);
            message
        };
        // ServerHello advertising status_request (0x0005).
        let mut server_hello = vec![0x03, 0x03];
        server_hello.extend_from_slice(&[0u8; 32]);
        server_hello
            .extend_from_slice(&[0x00, 0xc0, 0x2f, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x00]);
        // CertificateStatus: status_type ocsp(1) + u24 length + response.
        let ocsp_response = [0x30u8; 40];
        let mut status = vec![0x01, 0x00, 0x00, ocsp_response.len() as u8];
        status.extend_from_slice(&ocsp_response);
        let mut flight = message(0x02, &server_hello);
        flight.extend(message(0x16, &status));
        flight.extend(message(0x0e, &[]));
        let wire: Vec<u8> = flight
            .chunks(10)
            .flat_map(|chunk| {
                let mut record = vec![0x16, 0x03, 0x03, 0x00, chunk.len() as u8];
                record.extend_from_slice(chunk);
                record
            })
            .collect();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("probe should connect");
            let mut hello = [0u8; 512];
            let _ = socket.read(&mut hello).await;
            socket.write_all(&wire).await.expect("flight written");
        });
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let certificate = CertificateParser::parse_certificate(generated.cert.der().as_ref())
            .expect("test certificate should parse");
        let mut args = ScanRequest::default();
        args.scan.certs.ocsp = true;
        args.connection.socket_timeout = Some(2);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );
        let chain = CertificateChain {
            certificates: vec![certificate],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let result = CertificatePhase::new()
            .check_revocation_status(
                &context,
                &chain,
                StaplingEvidence::from(
                    CertificatePhase::server_flight_probe(&context)
                        .await
                        .as_deref(),
                ),
            )
            .await
            .expect("stapling analysis should succeed")
            .expect("OCSP was requested");
        server.await.expect("server task");

        assert!(result.ocsp_stapling);
        let details = result.ocsp_stapling_details.expect("stapling details");
        assert!(details.stapling_supported);
        // The chain has no issuer, so the staple cannot be verified.
        assert_eq!(details.stapled_response_valid, None);
        assert!(
            details
                .details
                .contains("issuer certificate is unavailable")
        );
    }

    fn ocsp_fixture(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/src/certificates/revocation/testdata/ocsp/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).expect("OCSP fixture")
    }

    #[tokio::test]
    async fn a_verified_staple_is_revocation_evidence_without_phone_out() {
        use crate::certificates::revocation::{RevocationMethod, RevocationStatus};
        let parse = |name: &str| {
            CertificateParser::parse_certificate(&ocsp_fixture(name)).expect("fixture parses")
        };
        let chain = CertificateChain {
            certificates: vec![parse("leaf.der"), parse("issuer.der")],
            chain_length: 2,
            chain_size_bytes: 0,
        };
        let mut args = ScanRequest::default();
        args.scan.certs.ocsp = true;
        let context = ScanContext::new(example_com_loopback_target(1), Arc::new(args), None, None);
        let check = |staple: Vec<u8>| {
            let context = &context;
            let chain = &chain;
            async move {
                CertificatePhase::new()
                    .check_revocation_status(
                        context,
                        chain,
                        StaplingEvidence::Staple(Some(&staple)),
                    )
                    .await
                    .expect("analysis should succeed")
                    .expect("OCSP was requested")
            }
        };

        let revoked = check(ocsp_fixture("revoked-response.der")).await;
        assert_eq!(revoked.status, RevocationStatus::Revoked);
        assert_eq!(revoked.method, RevocationMethod::OCSPStapling);
        let details = revoked.ocsp_stapling_details.expect("stapling details");
        assert_eq!(details.stapled_response_valid, Some(true));

        let good = check(ocsp_fixture("good-response.der")).await;
        assert_eq!(good.status, RevocationStatus::Good);
        assert_eq!(good.method, RevocationMethod::OCSPStapling);

        // A forged staple proves nothing, and fails a must-staple leaf.
        let mut forged = check(ocsp_fixture("bad-signature-response.der")).await;
        assert_eq!(forged.status, RevocationStatus::Unknown);
        assert_eq!(forged.method, RevocationMethod::None);
        let details = forged.ocsp_stapling_details.as_ref().expect("details");
        assert!(details.stapled_response_present);
        assert_eq!(details.stapled_response_valid, Some(false));
        forged.must_staple = true;
        let mut validation = ValidationResult {
            verified_path: None,
            valid: true,
            issues: Vec::new(),
            trust_chain_valid: true,
            hostname_match: true,
            not_expired: true,
            signature_valid: true,
            trusted_ca: None,
            platform_trust: None,
        };
        record_must_staple_unmet(&mut validation, Some(&forged));
        assert!(!validation.valid);
        assert_eq!(
            validation.issues[0].issue_type,
            IssueType::MustStapleNotStapled
        );
    }

    #[test]
    fn a_stapled_status_never_hides_a_lookup_answer_except_revocation() {
        use crate::certificates::revocation::{RevocationMethod, RevocationStatus};
        let lookup = |status| RevocationResult {
            status,
            method: RevocationMethod::OCSP,
            details: "lookup".to_string(),
            ocsp_stapling: true,
            ocsp_stapling_details: None,
            must_staple: false,
        };
        for (looked_up, stapled, expected, method) in [
            (
                RevocationStatus::Revoked,
                RevocationStatus::Good,
                RevocationStatus::Revoked,
                RevocationMethod::OCSP,
            ),
            (
                RevocationStatus::Good,
                RevocationStatus::Good,
                RevocationStatus::Good,
                RevocationMethod::OCSP,
            ),
            (
                RevocationStatus::Good,
                RevocationStatus::Revoked,
                RevocationStatus::Revoked,
                RevocationMethod::OCSPStapling,
            ),
            (
                RevocationStatus::Error,
                RevocationStatus::Good,
                RevocationStatus::Good,
                RevocationMethod::OCSPStapling,
            ),
            (
                RevocationStatus::Unknown,
                RevocationStatus::Revoked,
                RevocationStatus::Revoked,
                RevocationMethod::OCSPStapling,
            ),
        ] {
            let mut revocation = lookup(looked_up);
            apply_stapled_status(&mut revocation, stapled);
            assert_eq!(
                (revocation.status, revocation.method),
                (expected, method),
                "{looked_up:?} + {stapled:?}"
            );
        }
    }

    #[tokio::test]
    async fn sct_carriers_fall_back_to_the_openssl_probe_without_a_flight() {
        // Nothing listens: the OpenSSL probe fails and both channels stay
        // not checked.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        drop(listener);
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(1);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );
        assert!(
            CertificatePhase::sct_carriers(&context, None)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn sct_probe_offers_the_extension_under_the_sni_name_and_records_every_channel() {
        use crate::certificates::ct::tests::{
            ocsp_response, ocsp_sct_extension, sct, sct_extension, sct_list, server_flight, tlv,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let wire = server_flight(
            &sct_extension(&sct_list(&[sct(0x0c)])),
            Some(&ocsp_response(&[ocsp_sct_extension(&[sct(0x0d)])], &[])),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("probe should connect");
            let mut hello = vec![0u8; 2048];
            let read = socket.read(&mut hello).await.expect("ClientHello");
            hello.truncate(read);
            socket.write_all(&wire).await.expect("flight written");
            hello
        });
        let mut args = ScanRequest::default();
        args.tls.sni_name = Some("vhost.example.net".to_string());
        args.connection.socket_timeout = Some(2);
        let context = ScanContext::new(
            example_com_loopback_target(port),
            Arc::new(args),
            None,
            None,
        );
        let flight = CertificatePhase::server_flight_probe(&context)
            .await
            .expect("flight captured");
        let hello = server.await.expect("server task");
        assert!(hello.windows(4).any(|w| w == [0x00, 0x12, 0x00, 0x00]));
        assert!(hello.windows(17).any(|w| w == b"vhost.example.net"));

        let leaf = crate::certificates::revocation::cert_with_raw_extension_der(
            "1.3.6.1.4.1.11129.2.4.2",
            &tlv(0x04, &sct_list(&[sct(0x0a)])),
        );
        let leaf = CertificateParser::parse_certificate(&leaf.der_bytes).expect("leaf parses");
        let mut chain = CertificateChain {
            certificates: vec![leaf],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        #[derive(Clone)]
        struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Logs {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Logs(Arc::default());
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        let report = crate::test_tracing::with_subscriber(subscriber, || {
            CertificatePhase::record_sct_delivery(
                &mut chain,
                crate::certificates::ct::flight_sct_carriers(&flight),
            )
        })
        .expect("SCTs parse")
        .expect("leaf present");
        let logs = String::from_utf8(logs.0.lock().unwrap().clone()).expect("UTF-8 logs");
        let event: serde_json::Value = logs
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON event"))
            .find(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "certificate.sct.delivery"
            })
            .expect("SCT delivery event");
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["embedded"], 1);
        assert_eq!(event["fields"]["tls_extension"], 1);
        assert_eq!(event["fields"]["ocsp_response"], 1);
        assert_eq!(event["fields"]["has_scts"], true);
        assert_eq!(report.embedded.count, 1);
        assert_eq!(report.tls_extension.map(|source| source.count), Some(1));
        assert_eq!(report.ocsp_response.map(|source| source.count), Some(1));
        assert_eq!(
            chain.certificates[0].certificate_transparency.as_deref(),
            Some("Yes (certificate, TLS extension, OCSP)")
        );

        let mut empty = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };
        assert!(
            CertificatePhase::record_sct_delivery(
                &mut empty,
                crate::certificates::ct::flight_sct_carriers(&flight)
            )
            .expect("nothing to parse")
            .is_none()
        );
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
            .check_revocation_status(&context, &chain, StaplingEvidence::Unavailable)
            .await
            .expect("a certificate with no revocation URLs should not make a network request")
            .expect("phone-out revocation checking was requested");

        assert_eq!(
            result.status,
            crate::certificates::revocation::RevocationStatus::Unknown
        );
        assert_eq!(result.details, "No revocation checking method available");
    }

    #[tokio::test]
    async fn hardfail_keeps_the_revocation_outcome_instead_of_failing_the_phase() {
        use crate::certificates::revocation::RevocationStatus;

        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("test certificate should generate");
        let certificate = CertificateParser::parse_certificate(generated.cert.der().as_ref())
            .expect("test certificate should parse");
        let mut args = ScanRequest::default();
        args.tls.phone_out = true;
        args.tls.hardfail = true;
        let context =
            ScanContext::new(example_com_loopback_target(443), Arc::new(args), None, None);
        let chain = CertificateChain {
            certificates: vec![certificate],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let result = CertificatePhase::new()
            .check_revocation_status(&context, &chain, StaplingEvidence::Unavailable)
            .await
            .expect("hard-fail must not abort the certificate phase")
            .expect("phone-out revocation checking was requested");

        assert_eq!(result.status, RevocationStatus::Unknown);
        for (status, fails) in [
            (RevocationStatus::Good, false),
            (RevocationStatus::NotChecked, false),
            (RevocationStatus::Revoked, true),
            (RevocationStatus::Unknown, true),
            (RevocationStatus::Error, true),
        ] {
            assert_eq!(revocation_fails_hard(status), fails, "{status:?}");
        }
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
    async fn revocation_without_phone_out_is_reported_as_not_checked() {
        let target = example_com_loopback_target(443);
        let args = Arc::new(ScanRequest::default());
        let context = ScanContext::new(target, args, None, None);

        let chain = CertificateChain {
            certificates: vec![
                crate::certificates::revocation::certificate_with_revocation_endpoints(),
            ],
            chain_length: 1,
            chain_size_bytes: 0,
        };

        let phase = CertificatePhase::new();
        let result = phase
            .check_revocation_status(&context, &chain, StaplingEvidence::Unavailable)
            .await
            .expect("revocation check should succeed")
            .expect("a leaf always gets a revocation result");
        assert_eq!(
            result.status,
            crate::certificates::revocation::RevocationStatus::NotChecked
        );
        assert_eq!(result.details, REVOCATION_NOT_CHECKED);
        assert!(!result.must_staple);
    }

    #[tokio::test]
    async fn a_leaf_without_ocsp_or_crl_source_is_unknown_without_phone_out() {
        use crate::certificates::revocation::{RevocationMethod, RevocationStatus};
        let context = ScanContext::new(
            example_com_loopback_target(443),
            Arc::new(ScanRequest::default()),
            None,
            None,
        );
        let check = |leaf| {
            let context = &context;
            async move {
                let chain = CertificateChain {
                    certificates: vec![leaf],
                    chain_length: 1,
                    chain_size_bytes: 0,
                };
                CertificatePhase::new()
                    .check_revocation_status(context, &chain, StaplingEvidence::Unavailable)
                    .await
                    .expect("revocation check should succeed")
                    .expect("a leaf always gets a revocation result")
            }
        };

        // Nothing for --phone-out to look up: the answer the lookup gives,
        // not a note asking for --phone-out (nor the rating warning).
        let result = check(crate::certificates::parser::CertificateInfo::default()).await;
        assert_eq!(result.status, RevocationStatus::Unknown);
        assert_eq!(result.method, RevocationMethod::None);
        assert_eq!(result.details, "No revocation checking method available");

        // A source extension that cannot be read keeps the status unchecked.
        let unreadable = crate::certificates::revocation::cert_with_raw_extension_der(
            "1.3.6.1.5.5.7.1.1",
            &[0x04, 0x01],
        );
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let result = check(unreadable).await;
        drop(guard);
        assert_eq!(result.status, RevocationStatus::NotChecked);
        assert_eq!(result.details, REVOCATION_NOT_CHECKED);
        let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("certificate.revocation.sources_unreadable"),
            "{logs}"
        );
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
            .check_revocation_status(&context, &chain, StaplingEvidence::Unavailable)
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
        // The delegated-credential probe dials the target; fail it fast.
        args.connection.connect_timeout = Some(1);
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
        // The report keeps the real status: a self-signed certificate is not
        // shown as trusted even though the grade will ignore trust.
        assert!(!analysis.validation.valid);
        assert!(!analysis.validation.trust_chain_valid);
        let revocation = analysis.revocation.as_ref().expect("revocation reported");
        assert_eq!(
            revocation.status,
            crate::certificates::revocation::RevocationStatus::Unknown
        );
    }

    /// A server holding an ECDSA and an RSA certificate: the main chain is
    /// the one a default handshake gets, and the other key type's chain is
    /// fetched, validated and stored beside it.
    #[tokio::test]
    async fn execute_stores_the_chain_of_every_key_type_the_server_holds() {
        use crate::certificates::key_type_probe::tests::{TestKey, spawn_multi_certificate_server};
        let addr = spawn_multi_certificate_server(&[TestKey::Rsa(2048), TestKey::Ecdsa], 8);
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(3);
        let mut context = ScanContext::new(
            crate::utils::test_support::localhost_target(addr.port()),
            Arc::new(args),
            None,
            None,
        );

        CertificatePhase::new()
            .execute(&mut context)
            .await
            .expect("certificate phase should complete");

        let main = context
            .results
            .certificate_chain
            .as_ref()
            .expect("main chain stored");
        let main_type = crate::certificates::key_type_probe::CertificateKeyType::of_algorithm(
            &main.chain.certificates[0].public_key_algorithm,
        )
        .expect("main leaf has a known key type");
        let additional = &context.results.additional_certificate_chains;
        assert_eq!(additional.len(), 1, "one other key type: {additional:?}");
        let expected = if main_type.label() == "RSA" {
            "ECDSA"
        } else {
            "RSA"
        };
        assert_eq!(additional[0].key_type, expected);
        assert_eq!(additional[0].label(), format!("{expected} certificate"));
        let other = &additional[0].analysis;
        assert_ne!(
            other.chain.certificates[0].fingerprint_sha256,
            main.chain.certificates[0].fingerprint_sha256
        );
        // Validated like the main chain: self-signed, so not trusted.
        assert!(!other.validation.trust_chain_valid);
        assert!(other.revocation.is_some());
    }

    /// Key-type probes that cannot connect (the server stopped accepting)
    /// add no chain and do not fail the phase.
    #[tokio::test]
    async fn failed_key_type_probes_leave_only_the_main_chain() {
        use crate::certificates::key_type_probe::tests::{TestKey, spawn_multi_certificate_server};
        // The certificate fetch, the stapling/SCT flight probe and the
        // delegated-credential probe; nothing after them.
        let addr = spawn_multi_certificate_server(&[TestKey::Ecdsa], 3);
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(2);
        let mut context = ScanContext::new(
            crate::utils::test_support::localhost_target(addr.port()),
            Arc::new(args),
            None,
            None,
        );
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        CertificatePhase::new()
            .execute(&mut context)
            .await
            .expect("certificate phase should complete");
        drop(guard);
        let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");
        assert!(context.results.certificate_chain.is_some());
        assert!(context.results.additional_certificate_chains.is_empty());
        assert!(logs.contains("certificate.key_type.probe_failed"), "{logs}");
        // Regression: a probe that could not run read as a key type the
        // server lacks; the results now say the chain may be missing.
        let warnings = &context.results.scan_metadata.human_warnings;
        for key_type in ["RSA", "EdDSA"] {
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning
                        .starts_with(&format!("{key_type} certificate probe failed"))),
                "{warnings:?}"
            );
        }
        // ...and records the key types, so comparisons do not read the
        // missing chains as no longer served.
        assert_eq!(
            context.results.unprobed_certificate_key_types,
            ["RSA", "EdDSA"]
        );
    }

    /// Regression: an RSA chain the parser rejects (a duplicated
    /// extension, which OpenSSL serves) was dropped without a scan warning
    /// or an unprobed key type, so the diff read it as no longer served.
    #[tokio::test]
    async fn an_unparsable_key_type_chain_is_unprobed() {
        use crate::certificates::key_type_probe::tests::self_signed;
        use openssl::x509::extension::KeyUsage;
        let ecdsa = openssl::pkey::PKey::from_ec_key(
            openssl::ec::EcKey::generate(
                &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
                    .expect("P-256"),
            )
            .expect("EC key"),
        )
        .expect("EC");
        let rsa = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).expect("RSA"))
            .expect("RSA");
        let mut name = openssl::x509::X509NameBuilder::new().expect("name");
        name.append_entry_by_text("CN", "localhost").expect("CN");
        let name = name.build();
        let mut builder = openssl::x509::X509Builder::new().expect("builder");
        builder.set_version(2).expect("version");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder.set_pubkey(&rsa).expect("public key");
        builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).expect("now"))
            .expect("not before");
        builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).expect("later"))
            .expect("not after");
        for _ in 0..2 {
            builder
                .append_extension(KeyUsage::new().digital_signature().build().expect("KU"))
                .expect("append KU");
        }
        builder
            .sign(&rsa, openssl::hash::MessageDigest::sha256())
            .expect("sign");
        let mut acceptor =
            openssl::ssl::SslAcceptor::mozilla_intermediate_v5(openssl::ssl::SslMethod::tls())
                .expect("acceptor");
        acceptor
            .set_certificate(&builder.build())
            .expect("RSA certificate");
        acceptor.set_private_key(&rsa).expect("RSA key");
        acceptor
            .set_certificate(&self_signed(&ecdsa))
            .expect("ECDSA certificate");
        acceptor.set_private_key(&ecdsa).expect("ECDSA key");
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let port = listener.local_addr().expect("address").port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(5).flatten() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let _ = acceptor.accept(stream);
            }
        });
        let mut args = ScanRequest::default();
        args.connection.socket_timeout = Some(2);
        let mut context = ScanContext::new(
            crate::utils::test_support::localhost_target(port),
            Arc::new(args),
            None,
            None,
        );
        CertificatePhase::new()
            .execute(&mut context)
            .await
            .expect("certificate phase should complete");
        assert!(context.results.additional_certificate_chains.is_empty());
        assert!(
            context
                .results
                .unprobed_certificate_key_types
                .contains(&"RSA".to_string())
        );
        assert!(
            context
                .results
                .scan_metadata
                .human_warnings
                .iter()
                .any(|warning| warning.starts_with("RSA certificate chain does not parse")),
            "{:?}",
            context.results.scan_metadata.human_warnings
        );
    }

    /// A leaf of another key type than asked for, or the main leaf again,
    /// is no additional chain.
    #[test]
    fn served_key_type_chain_keeps_only_a_new_leaf_of_the_asked_key_type() {
        use crate::certificates::key_type_probe::{CertificateKeyType, KeyTypeChain};
        let generated = rcgen::generate_simple_self_signed(vec!["example.com".to_string()])
            .expect("ECDSA test certificate");
        let fetched = || {
            Some(KeyTypeChain {
                ders: vec![generated.cert.der().to_vec()],
                staple: None,
            })
        };
        let fingerprint = CertificateParser::parse_certificate(generated.cert.der())
            .expect("parses")
            .fingerprint_sha256;
        let served = |key_type, primary: Option<&str>| {
            served_key_type_chain(key_type, fetched(), primary)
                .expect("parses")
                .is_some()
        };
        assert!(served(CertificateKeyType::Ecdsa, None));
        assert!(!served(CertificateKeyType::Rsa, None));
        assert!(!served(CertificateKeyType::Ecdsa, fingerprint.as_deref()));
        let empty = Some(KeyTypeChain {
            ders: Vec::new(),
            staple: None,
        });
        assert!(
            served_key_type_chain(CertificateKeyType::Ecdsa, empty, None)
                .expect("no chain")
                .is_none()
        );

        // Regression: a chain the parser rejects (OpenSSL accepts DER that
        // x509-parser refuses, such as a duplicated extension) failed the
        // whole certificate phase, losing the main chain already analysed.
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        let unparsable = Some(KeyTypeChain {
            ders: vec![vec![0x30, 0x00]],
            staple: None,
        });
        // It is now a scan warning too, and the key type is unprobed (the
        // diff read the chain as no longer served).
        let warning = served_key_type_chain(CertificateKeyType::Rsa, unparsable, None)
            .expect_err("an unparsable chain is a warning");
        assert!(
            warning.starts_with("RSA certificate chain does not parse"),
            "{warning}"
        );
        drop(guard);
        let logs = String::from_utf8(logs.lock().expect("log buffer").clone()).expect("UTF-8 logs");
        let event: serde_json::Value = logs
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .find(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "certificate.key_type.chain_unparsable"
            })
            .expect("unparsable chain should be logged");
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["key_type"], "RSA");
        assert!(
            key_type_probe_failed(CertificateKeyType::Rsa, &crate::TlsError::NoSocketAddresses)
                .starts_with("RSA certificate probe failed")
        );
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
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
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
        // The certificate fetch, the TLS 1.2 stapling/SCT probe (which stops
        // after ServerHelloDone), then the delegated-credential probe.
        let server = tokio::spawn(async move {
            for connection in 0..3 {
                let (stream, _) = listener.accept().await.expect("client should connect");
                let handshake = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    acceptor.accept(stream),
                )
                .await
                .expect("TLS handshake should finish");
                if connection != 1 {
                    handshake.expect("TLS handshake should succeed");
                }
            }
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
        let sct_delivery = analysis
            .sct_delivery
            .as_ref()
            .expect("SCT channels measured");
        assert_eq!(sct_delivery.tls_extension, Some(Default::default()));
        assert_eq!(
            analysis.chain.certificates[0]
                .certificate_transparency
                .as_deref(),
            Some("No")
        );
        assert!(
            analysis.chain.certificates[0]
                .san
                .iter()
                .any(|i| i == "example.com")
        );
        // Self-signed: reported as untrusted even with --no-check-certificate.
        assert!(!analysis.validation.trust_chain_valid);
        let revocation = analysis.revocation.as_ref().expect("revocation reported");
        assert_eq!(
            revocation.status,
            crate::certificates::revocation::RevocationStatus::Unknown
        );
        let credential = context
            .results
            .delegated_credential
            .expect("the delegated-credential verdict should be stored");
        assert_eq!(
            credential.status,
            crate::certificates::delegated_credentials::DelegatedCredentialStatus::NotOffered
        );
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
