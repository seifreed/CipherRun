// TLS Fingerprinting Phase - Captures and analyzes TLS fingerprints
//
// This phase is responsible for capturing various TLS fingerprints to
// identify client/server software, detect CDNs, and identify load balancers.
//
// Responsibilities (Single Responsibility Principle):
// - Capture JA3 client fingerprints (passive TLS client identification)
// - Capture JA3S server fingerprints (passive TLS server identification)
// - Generate JARM fingerprints (active TLS server fingerprinting)
// - Match fingerprints against signature databases
// - Detect CDNs and load balancers
// - Store fingerprint results in scan context
//
// Dependencies:
// - ClientHelloNetworkCapture (JA3 fingerprinting)
// - ServerHelloNetworkCapture (JA3S fingerprinting)
// - JarmFingerprinter (JARM active fingerprinting)
// - Ja3Database, Ja3sDatabase, JarmDatabase (signature matching)
// - ScanRequest (scan configuration for database paths, capture options)
//
// Fingerprinting methods:
// - JA3: Client TLS fingerprint (ClientHello parameters)
// - JA3S: Server TLS fingerprint (ServerHello parameters)
// - JARM: Active server fingerprint (multiple probe responses)
//
// Use cases:
// - Malware detection (known malicious JA3 signatures)
// - Bot detection (automated tool identification)
// - CDN identification (Cloudflare, Akamai, Fastly)
// - Load balancer detection (F5, HAProxy, nginx)
// - TLS stack identification (OpenSSL, BoringSSL, NSS)

use super::{ScanContext, ScanPhase};
use crate::Result;
use crate::application::ScanRequest;
use async_trait::async_trait;

/// TLS fingerprinting phase
///
/// Captures TLS fingerprints for client identification, server profiling,
/// and infrastructure detection. Supports three fingerprinting methods:
/// - JA3 (passive client fingerprinting)
/// - JA3S (passive server fingerprinting)
/// - JARM (active server fingerprinting)
///
/// Configuration sources (from ScanRequest):
/// - JA3 capture (--ja3)
/// - JA3S capture (--ja3s)
/// - JARM capture (--jarm)
/// - Database paths (--ja3-database, --ja3s-database, --jarm-database)
/// - Raw capture (--client-hello, --server-hello)
pub struct FingerprintPhase;

impl FingerprintPhase {
    /// Create a new TLS fingerprinting phase
    pub fn new() -> Self {
        Self
    }

    fn load_ja3_database(
        &self,
        context: &mut ScanContext,
    ) -> Result<crate::fingerprint::Ja3Database> {
        use crate::fingerprint::Ja3Database;

        if let Some(db_path) = context.args.fingerprint.ja3_database.clone() {
            return Ja3Database::from_file(&db_path);
        }

        Ja3Database::load_default()
    }

    fn load_ja3s_database(
        &self,
        context: &mut ScanContext,
    ) -> Result<crate::fingerprint::Ja3sDatabase> {
        use crate::fingerprint::Ja3sDatabase;

        if let Some(db_path) = context.args.fingerprint.ja3s_database.clone() {
            return Ja3sDatabase::from_file(&db_path);
        }

        Ja3sDatabase::load_default()
    }

    fn load_jarm_database(
        &self,
        context: &mut ScanContext,
    ) -> Result<crate::fingerprint::JarmDatabase> {
        use crate::fingerprint::JarmDatabase;

        if let Some(db_path) = context.args.fingerprint.jarm_database.clone() {
            return JarmDatabase::from_file(db_path);
        }

        JarmDatabase::builtin()
    }

    fn validate_requested_databases(&self, context: &mut ScanContext) -> Result<()> {
        if context.args.should_run_ja3_fingerprint() {
            let _ = self.load_ja3_database(context)?;
        }
        if context.args.should_run_ja3s_fingerprint() {
            let _ = self.load_ja3s_database(context)?;
        }
        if context.args.should_run_jarm_fingerprint() {
            let _ = self.load_jarm_database(context)?;
        }
        Ok(())
    }

    /// Capture JA3 client fingerprint
    ///
    /// JA3 is a method for creating SSL/TLS client fingerprints that are
    /// easy to produce and can be used for identifying malware, bots, and
    /// other automated tools.
    ///
    /// The fingerprint is an MD5 hash of specific TLS ClientHello parameters:
    /// - TLS version
    /// - Accepted ciphers
    /// - List of extensions
    /// - Elliptic curves
    /// - Elliptic curve point formats
    async fn capture_ja3(&self, context: &mut ScanContext) -> Result<()> {
        use crate::fingerprint::ClientHelloNetworkCapture;

        let target = context.target();

        // Capture ClientHello and generate JA3 fingerprint
        let capture = ClientHelloNetworkCapture::new(target);
        let (client_hello, ja3) = capture.capture_and_fingerprint().await?;

        // Store JA3 fingerprint in the fingerprints sub-struct
        let fingerprints = context.results.fingerprints_mut();
        fingerprints.ja3_fingerprint = Some(ja3.clone());

        // Match against signature database
        let db = self.load_ja3_database(context)?;

        if let Some(signature) = db.match_fingerprint(&ja3.ja3_hash).cloned() {
            context.results.fingerprints_mut().ja3_match = Some(signature);
        }

        // Store raw ClientHello when requested for JSON inclusion or --export-hello.
        if context.args.fingerprint.client_hello || context.args.fingerprint.export_hello.is_some()
        {
            context.results.fingerprints_mut().client_hello_raw = Some(client_hello.to_bytes()?);
        }

        Ok(())
    }

    /// Capture JA3S server fingerprint
    ///
    /// JA3S is the server-side version of JA3. It fingerprints the TLS
    /// ServerHello message to identify the server's TLS stack.
    ///
    /// The fingerprint is an MD5 hash of specific TLS ServerHello parameters:
    /// - TLS version
    /// - Accepted cipher
    /// - List of extensions
    ///
    /// JA3S can identify:
    /// - TLS implementation (OpenSSL, BoringSSL, NSS, SChannel)
    /// - CDN providers (Cloudflare, Akamai, Fastly)
    /// - Load balancers (F5, HAProxy, nginx)
    async fn capture_ja3s(&self, context: &mut ScanContext) -> Result<()> {
        use crate::fingerprint::{Ja3sDatabase, Ja3sFingerprint, ServerHelloNetworkCapture};

        let target = context.target();

        // Capture ServerHello and generate JA3S fingerprint
        let capturer = ServerHelloNetworkCapture::new(target)
            .with_starttls(
                context.args.starttls_protocol(),
                context.args.starttls.xmpphost.clone(),
            )
            .with_starttls_server_mode(context.args.starttls_server_mode())
            .with_sni(context.args.tls.sni_name.clone());
        let server_hello = capturer.capture_async().await?;
        let server_hello_raw = server_hello.to_bytes()?;
        let ja3s = Ja3sFingerprint::from_server_hello(&server_hello);

        // Match against signature database
        let ja3s_db = match self.load_ja3s_database(context) {
            Ok(db) => db,
            Err(e) => {
                context
                    .results
                    .add_human_warning(format!("Failed to load JA3S database: {}", e));
                context
                    .results
                    .add_human_warning("Continuing without JA3S signature matching");
                Ja3sDatabase::empty()
            }
        };

        let ja3s_match = ja3s_db.match_fingerprint(&ja3s.ja3s_hash).cloned();

        // CDN / load-balancer detection. HTTP headers strengthen the result but
        // are not required: CdnDetection/LoadBalancerInfo also derive from the
        // JA3S signature match alone, so this must run even in standalone
        // fingerprint mode where the HTTP-headers phase did not populate
        // `context.results.http`. Extract headers first to avoid borrow issues;
        // fall back to an empty map when absent.
        let header_map: std::collections::HashMap<String, String> = context
            .results
            .http
            .as_ref()
            .and_then(|http| http.http_headers.as_ref())
            .map(detection_headers)
            .unwrap_or_default();

        let advanced = context.results.advanced_mut();
        advanced.cdn_detection = Some(crate::fingerprint::CdnDetection::from_ja3s_and_headers(
            &ja3s,
            ja3s_match.as_ref(),
            &header_map,
        ));

        advanced.load_balancer_info =
            Some(crate::fingerprint::LoadBalancerInfo::from_ja3s_and_headers(
                ja3s_match.as_ref(),
                &header_map,
            ));

        // Store JA3S fingerprint in the fingerprints sub-struct
        let fingerprints = context.results.fingerprints_mut();
        fingerprints.ja3s_fingerprint = Some(ja3s);
        fingerprints.ja3s_match = ja3s_match;

        // Store raw ServerHello when requested for JSON inclusion or --export-hello.
        fingerprints.server_hello_raw = (context.args.fingerprint.server_hello
            || context.args.fingerprint.export_hello.is_some())
        .then_some(server_hello_raw);

        Ok(())
    }

    /// Generate JARM server fingerprint
    ///
    /// JARM is an active TLS server fingerprinting tool. It sends 10 different
    /// TLS ClientHello packets to a server and analyzes the responses to create
    /// a unique fingerprint.
    ///
    /// JARM is more robust than JA3S because:
    /// - It uses multiple probes (10 different ClientHellos)
    /// - It detects TLS implementation variations
    /// - It's harder to evade than passive fingerprinting
    ///
    /// JARM fingerprints can identify:
    /// - Specific server applications (Apache, nginx, IIS)
    /// - Cloud providers (AWS, Google Cloud, Azure)
    /// - Security appliances (WAF, IPS)
    /// - Malicious infrastructure (C2 servers, phishing sites)
    async fn capture_jarm(&self, context: &mut ScanContext) -> Result<()> {
        use crate::fingerprint::JarmFingerprinter;
        use std::time::Duration;

        let database = self.load_jarm_database(context)?;

        // Use socket timeout if specified, otherwise default to 5 seconds
        let timeout =
            Duration::from_secs(context.args.connection.socket_timeout.unwrap_or(5).max(1));

        let fingerprinter = JarmFingerprinter::with_database(timeout, database)
            .with_starttls(
                context.args.starttls_protocol(),
                context.args.starttls.xmpphost.clone(),
            )
            .with_starttls_server_mode(context.args.starttls_server_mode())
            .with_sni(context.args.tls.sni_name.clone())
            .with_liveness_check(context.liveness_check());

        // Get first IP address for JARM fingerprinting
        let ip = context.target.ip_addresses.first().ok_or_else(|| {
            crate::error::TlsError::Other("No IP address resolved for target".into())
        })?;

        let addr = std::net::SocketAddr::new(*ip, context.target.port);
        let hostname = context.target.hostname.clone();

        // Generate JARM fingerprint
        let jarm = fingerprinter.fingerprint(addr, &hostname).await?;

        // Store JARM fingerprint in the fingerprints sub-struct
        context.results.fingerprints_mut().jarm_fingerprint = Some(jarm);

        Ok(())
    }
}

impl Default for FingerprintPhase {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ScanPhase for FingerprintPhase {
    fn name(&self) -> &'static str {
        "Capturing TLS Fingerprints"
    }

    fn should_run(&self, args: &ScanRequest) -> bool {
        args.should_run_fingerprint_phase()
    }

    async fn execute(&self, context: &mut ScanContext) -> Result<()> {
        self.validate_requested_databases(context)?;

        // Capture JA3 if requested
        if context.args.should_run_ja3_fingerprint()
            && let Err(error) = self.capture_ja3(context).await
        {
            tracing::warn!(
                event_name = "fingerprint.failed",
                fingerprint = "ja3",
                error_type = "TlsError",
                error_code = error.observability_code(),
                "Failed to generate fingerprint"
            );
        }

        // Capture JA3S if requested
        if context.args.should_run_ja3s_fingerprint()
            && let Err(error) = self.capture_ja3s(context).await
        {
            log_ja3s_failure(&error);
            // A ServerHello that never came may mean the target went silent:
            // then the JARM probes would each time out against it too.
            if !matches!(error, crate::TlsError::ProbeFailed { .. }) {
                context.ensure_target_still_answers().await?;
            }
        }

        // Capture JARM if requested
        if context.args.should_run_jarm_fingerprint()
            && let Err(error) = self.capture_jarm(context).await
        {
            // Its probes found the target gone: the phase could not complete.
            if context.target_lost() {
                return Err(error);
            }
            tracing::warn!(
                event_name = "fingerprint.failed",
                fingerprint = "jarm",
                error_type = "TlsError",
                error_code = error.observability_code(),
                "Failed to generate fingerprint"
            );
        }

        Ok(())
    }
}

/// A server that refuses every capture hello is a property of the server
/// (it answers no hello CipherRun can send), logged at INFO; other failures
/// stay WARN.
fn log_ja3s_failure(error: &crate::TlsError) {
    match error {
        #[rustfmt::skip]
        crate::TlsError::ProbeFailed { reason, .. } => tracing::info!(event_name = "fingerprint.refused", fingerprint = "ja3s", outcome = "refused", reason = %reason, "Server refused the JA3S ClientHellos; no JA3S fingerprint"),
        #[rustfmt::skip]
        _ => tracing::warn!(event_name = "fingerprint.failed", fingerprint = "ja3s", error_type = "TlsError", error_code = error.observability_code(), "Failed to generate fingerprint"),
    }
}

/// Response headers for CDN / load-balancer detection. The header phase keeps
/// Set-Cookie out of its header map (cookies are analysed separately), which
/// left the sticky-session check, which reads `set-cookie`, unreachable in a
/// real scan. Feed it the cookie names only: names such as `ROUTEID` or
/// `sticky` carry the affinity signal, and values may hold session secrets.
fn detection_headers(
    http_headers: &crate::http::tester::HeaderAnalysisResult,
) -> std::collections::HashMap<String, String> {
    let mut headers = http_headers.headers.clone();
    if let Some(cookies) = &http_headers.cookie_analysis {
        let names: Vec<&str> = cookies
            .cookies
            .iter()
            .map(|cookie| cookie.name.as_str())
            .collect();
        headers.insert("set-cookie".to_string(), names.join("; "));
    }
    headers
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_support::localhost_target;
    use std::sync::Arc;

    fn server_hello_response() -> Vec<u8> {
        let mut response = vec![
            0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        response.extend_from_slice(&[0xAA; 32]);
        response.extend_from_slice(&[0x00, 0x00, 0x9c, 0x00, 0x00, 0x04, 0x00, 0x10, 0x00, 0x00]);
        let record_len = (response.len() - 5) as u16;
        response[3..5].copy_from_slice(&record_len.to_be_bytes());
        let handshake_len = (response.len() - 9) as u32;
        response[6..9].copy_from_slice(&[
            (handshake_len >> 16) as u8,
            (handshake_len >> 8) as u8,
            handshake_len as u8,
        ]);
        response
    }

    #[test]
    fn test_fingerprint_phase_should_run() {
        let phase = FingerprintPhase::new();

        // Test with --ja3 flag (explicit)
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3 = true;
        assert!(phase.should_run(&args));

        // Test with --ja3s flag (explicit)
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3s = true;
        assert!(phase.should_run(&args));

        // Test with --jarm flag (explicit)
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_jarm = true;
        assert!(phase.should_run(&args));

        // Default args do not imply baseline on their own.
        let args = ScanRequest::default();
        assert!(
            !phase.should_run(&args),
            "Default config should not run without baseline"
        );

        // Baseline enables implicit default fingerprints.
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        assert!(
            phase.should_run(&args),
            "Baseline should enable default fingerprints"
        );

        // Test with all fingerprint flags explicitly disabled
        let mut args = ScanRequest::default();
        args.scan.scope.all = true;
        args.fingerprint.ja3 = false;
        args.fingerprint.ja3s = false;
        args.fingerprint.jarm = false;
        assert!(
            !phase.should_run(&args),
            "Should not run when all fingerprint flags disabled"
        );

        // Test with --all=false and no explicit fingerprint request
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        assert!(
            !phase.should_run(&args),
            "Should not run with --all=false and implicit defaults only"
        );
    }

    #[test]
    fn test_fingerprint_phase_name() {
        let phase = FingerprintPhase::new();
        assert_eq!(phase.name(), "Capturing TLS Fingerprints");
    }

    #[test]
    fn test_fingerprint_phase_should_run_multiple_flags() {
        let phase = FingerprintPhase::new();
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3 = true;
        args.fingerprint.explicit_jarm = true;
        assert!(phase.should_run(&args));
    }

    #[test]
    fn test_fingerprint_phase_default_trait() {
        let phase: FingerprintPhase = Default::default();
        assert_eq!(phase.name(), "Capturing TLS Fingerprints");
    }

    #[tokio::test]
    async fn test_execute_no_flags_no_fingerprints() {
        // This test verifies that when no fingerprint flags are set,
        // the execute method doesn't modify the results
        let target = localhost_target(443);

        let mut args = ScanRequest::default();
        // Explicitly ensure all fingerprint flags are false
        args.fingerprint.ja3 = false;
        args.fingerprint.ja3s = false;
        args.fingerprint.jarm = false;

        let args = Arc::new(args);
        let mut context = ScanContext::new(target, args, None, None);

        // Before execute, fingerprints should be None
        assert!(context.results.fingerprints.is_none());

        let phase = FingerprintPhase::new();

        // Execute should run without error since no fingerprint flags are set
        // and should_run returns false
        let result = phase.execute(&mut context).await;

        // The execute should complete successfully (no fingerprint methods called)
        // Even if connection fails, execute should return Ok since errors are caught internally
        // But since should_run is false, it should do nothing
        assert!(result.is_ok(), "execute should return Ok with no flags");

        // After execute, fingerprints should still be None
        // (we didn't set any fingerprint flags)
        assert!(
            context.results.fingerprints.is_none(),
            "fingerprints should remain None when no flags are set"
        );
    }

    #[tokio::test]
    async fn test_execute_fails_when_requested_fingerprints_cannot_connect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local listener should bind");
        let port = listener.local_addr().expect("listener address").port();
        drop(listener);

        let target = localhost_target(port);
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3 = true;
        args.fingerprint.explicit_ja3s = true;
        args.fingerprint.explicit_jarm = true;
        let mut context = ScanContext::new(target, Arc::new(args), None, None);

        // The target the reachability gate saw is gone: the phase cannot
        // complete (a non-fatal error the orchestrator records).
        let error = FingerprintPhase::new()
            .execute(&mut context)
            .await
            .expect_err("a target that refuses every connection stopped answering");
        assert!(error.to_string().contains("stopped answering"), "{error}");
    }

    #[tokio::test]
    async fn test_execute_captures_ja3_and_requested_client_hello_without_network() {
        let target = localhost_target(443);
        let (_, expected_ja3) = crate::fingerprint::ClientHelloNetworkCapture::new(target.clone())
            .capture_and_fingerprint()
            .await
            .expect("canonical ClientHello should produce the expected JA3 hash");
        let database_path = std::env::temp_dir().join(format!(
            "cipherrun_ja3_fixture_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock should be after UNIX epoch")
                .as_nanos()
        ));
        std::fs::write(
            &database_path,
            serde_json::to_vec(&std::collections::HashMap::from([(
                expected_ja3.ja3_hash,
                serde_json::json!({
                    "name": "Fixture client",
                    "category": "test",
                    "description": "local test signature",
                    "threat_level": "none"
                }),
            )]))
            .expect("temporary JA3 database should serialize"),
        )
        .expect("temporary JA3 signature database should be written");
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3 = true;
        args.fingerprint.client_hello = true;
        args.fingerprint.ja3_database = Some(database_path.clone());
        let mut context = ScanContext::new(target, Arc::new(args), None, None);

        FingerprintPhase::new()
            .execute(&mut context)
            .await
            .expect("the deterministic JA3 capture should succeed");
        std::fs::remove_file(database_path).expect("temporary JA3 database should be removed");

        let fingerprints = context
            .results
            .fingerprints
            .as_ref()
            .expect("requested JA3 fingerprint should be stored");
        let ja3 = fingerprints
            .ja3_fingerprint
            .as_ref()
            .expect("JA3 should be generated");
        assert_eq!(ja3.ja3_hash.len(), 32);
        assert_eq!(
            fingerprints
                .ja3_match
                .as_ref()
                .map(|signature| signature.name.as_str()),
            Some("Fixture client")
        );
        assert!(
            fingerprints
                .client_hello_raw
                .as_ref()
                .is_some_and(|hello| !hello.is_empty())
        );
    }

    #[tokio::test]
    async fn test_execute_captures_ja3s_and_requested_server_hello_from_local_server() {
        use std::io::{Read, Write};

        let server_hello = crate::fingerprint::ServerHelloCapture::parse(&server_hello_response())
            .expect("fixture ServerHello should parse");
        let ja3s = crate::fingerprint::Ja3sFingerprint::from_server_hello(&server_hello);
        let database_path = std::env::temp_dir().join(format!(
            "cipherrun_ja3s_fixture_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock should be after UNIX epoch")
                .as_nanos()
        ));
        std::fs::write(
            &database_path,
            serde_json::to_vec(&std::collections::HashMap::from([(
                ja3s.ja3s_hash.clone(),
                serde_json::json!({
                    "name": "Fixture CDN",
                    "type": "cdn",
                    "description": "local test signature",
                    "common_ports": [443],
                    "indicators": ["fixture"]
                }),
            )]))
            .expect("temporary JA3S database should serialize"),
        )
        .expect("temporary JA3S signature database should be written");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut header = [0; 5];
            stream.read_exact(&mut header).unwrap();
            let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut client_hello).unwrap();

            stream.write_all(&server_hello_response()).unwrap();
        });

        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3s = true;
        args.fingerprint.server_hello = true;
        args.fingerprint.ja3s_database = Some(database_path.clone());
        let mut context = ScanContext::new(localhost_target(port), Arc::new(args), None, None);
        context.results.http_mut().http_headers = Some(crate::http::tester::HeaderAnalysisResult {
            headers: std::collections::HashMap::from([(
                "server".to_string(),
                "cloudflare".to_string(),
            )]),
            issues: Vec::new(),
            score: 100,
            grade: crate::http::tester::SecurityGrade::A,
            hsts_analysis: None,
            hsts_preload: None,
            hpkp_analysis: None,
            cookie_analysis: None,
            datetime_check: None,
            banner_detection: None,
            reverse_proxy_detection: None,
            http_status_code: Some(200),
            redirect_location: None,
            redirect_chain: Vec::new(),
            observatory_tests: Vec::new(),
            server_hostname: None,
        });

        FingerprintPhase::new()
            .execute(&mut context)
            .await
            .expect("a valid local ServerHello should complete JA3S capture");
        server
            .join()
            .expect("local ServerHello fixture should finish");
        std::fs::remove_file(database_path).expect("temporary JA3S database should be removed");

        let fingerprints = context
            .results
            .fingerprints
            .as_ref()
            .expect("requested JA3S fingerprint should be stored");
        assert!(fingerprints.ja3s_fingerprint.is_some());
        assert!(fingerprints.ja3s_match.is_some());
        assert!(
            fingerprints
                .server_hello_raw
                .as_ref()
                .is_some_and(|hello| !hello.is_empty())
        );
        assert!(context.results.advanced.as_ref().is_some_and(|advanced| {
            advanced.cdn_detection.as_ref().is_some_and(|detection| {
                detection.is_cdn
                    && detection.cdn_provider.as_deref() == Some("Cloudflare")
                    && detection
                        .indicators
                        .iter()
                        .any(|indicator| indicator == "Server header contains 'cloudflare'")
            })
        }));
        assert!(
            context
                .results
                .advanced
                .as_ref()
                .is_some_and(|advanced| { advanced.load_balancer_info.is_some() })
        );
    }

    #[test]
    fn detection_headers_expose_cookie_names_for_sticky_session_detection() {
        let result = crate::http::tester::HeaderAnalysisResult {
            headers: std::collections::HashMap::from([(
                "server".to_string(),
                "Apache".to_string(),
            )]),
            issues: Vec::new(),
            score: 100,
            grade: crate::http::tester::SecurityGrade::A,
            hsts_analysis: None,
            hsts_preload: None,
            hpkp_analysis: None,
            cookie_analysis: Some(crate::http::headers_advanced::parse_cookies(&[
                "ROUTEID=.node1; Path=/; Secure; HttpOnly; SameSite=Lax".to_string(),
                "session=secret-value; Secure".to_string(),
            ])),
            datetime_check: None,
            banner_detection: None,
            reverse_proxy_detection: None,
            http_status_code: Some(200),
            redirect_location: None,
            redirect_chain: Vec::new(),
            observatory_tests: Vec::new(),
            server_hostname: None,
        };

        let headers = detection_headers(&result);
        assert_eq!(
            headers.get("set-cookie").map(String::as_str),
            Some("ROUTEID; session")
        );
        assert!(!headers.values().any(|value| value.contains("secret-value")));
        assert!(
            crate::fingerprint::LoadBalancerInfo::from_ja3s_and_headers(None, &headers)
                .sticky_sessions
        );
    }

    #[tokio::test]
    async fn test_capture_ja3s_continues_without_custom_database_when_raw_hello_is_not_requested() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut header = [0; 5];
            stream.read_exact(&mut header).unwrap();
            let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut client_hello).unwrap();
            stream.write_all(&server_hello_response()).unwrap();
        });

        let missing_database = std::env::temp_dir().join(format!(
            "cipherrun_missing_ja3s_fallback_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut args = ScanRequest::default();
        args.fingerprint.ja3s_database = Some(missing_database);
        let mut context = ScanContext::new(localhost_target(port), Arc::new(args), None, None);

        FingerprintPhase::new()
            .capture_ja3s(&mut context)
            .await
            .expect("JA3S capture should continue without its optional signature database");
        server
            .join()
            .expect("local ServerHello fixture should finish");

        let fingerprints = context.results.fingerprints.as_ref().unwrap();
        assert!(fingerprints.ja3s_fingerprint.is_some());
        assert!(fingerprints.ja3s_match.is_none());
        assert!(fingerprints.server_hello_raw.is_none());
        assert_eq!(context.results.scan_metadata.human_warnings.len(), 2);
    }

    #[tokio::test]
    async fn test_execute_captures_ja3s_after_smtp_starttls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"220 ready\r\n").await.unwrap();
            for expected in [b"EHLO localhost\r\n".as_slice(), b"STARTTLS\r\n"] {
                let mut command = Vec::new();
                loop {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).await.unwrap();
                    command.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
                assert_eq!(command, expected);
                if expected == b"EHLO localhost\r\n" {
                    stream
                        .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                        .await
                        .unwrap();
                } else {
                    stream.write_all(b"220 begin TLS\r\n").await.unwrap();
                }
            }

            let mut header = [0; 5];
            stream.read_exact(&mut header).await.unwrap();
            let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut client_hello).await.unwrap();
            stream.write_all(&server_hello_response()).await.unwrap();
        });

        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3s = true;
        args.fingerprint.server_hello = true;
        args.starttls.smtp = true;
        let mut context = ScanContext::new(localhost_target(port), Arc::new(args), None, None);

        FingerprintPhase::new()
            .execute(&mut context)
            .await
            .expect("JA3S should be captured after successful SMTP STARTTLS");
        server
            .await
            .expect("local SMTP STARTTLS fixture should finish");

        let fingerprints = context
            .results
            .fingerprints
            .as_ref()
            .expect("requested JA3S fingerprint should be stored");
        assert!(fingerprints.ja3s_fingerprint.is_some());
        assert!(
            fingerprints
                .server_hello_raw
                .as_ref()
                .is_some_and(|hello| !hello.is_empty())
        );
    }

    #[tokio::test]
    async fn test_execute_captures_jarm_from_local_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let probe_count = crate::fingerprint::get_probes("localhost", port)
            .expect("JARM probes should build")
            .len();
        let server = tokio::spawn(async move {
            for _ in 0..probe_count {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                stream.read_exact(&mut header).await.unwrap();
                let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
                stream.read_exact(&mut client_hello).await.unwrap();
                stream.write_all(&server_hello_response()).await.unwrap();
            }
        });

        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_jarm = true;
        let mut context = ScanContext::new(localhost_target(port), Arc::new(args), None, None);

        FingerprintPhase::new()
            .execute(&mut context)
            .await
            .expect("JARM probes should complete against a local TLS fixture");
        server.await.expect("local JARM fixture should finish");

        let jarm = context
            .results
            .fingerprints
            .as_ref()
            .and_then(|fingerprints| fingerprints.jarm_fingerprint.as_ref())
            .expect("requested JARM fingerprint should be stored");
        assert_eq!(jarm.raw_responses.len(), probe_count);
        assert!(jarm.raw_responses.iter().all(|response| response != "|||"));
    }

    /// A tarpit: accepts every connection and never answers. Returns its
    /// address and how many connections it accepted.
    async fn spawn_tarpit() -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("tarpit should bind");
        let addr = listener.local_addr().expect("tarpit addr");
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(socket);
            }
        });
        (addr, accepted, server)
    }

    fn fingerprint_context(addr: std::net::SocketAddr) -> ScanContext {
        let mut args = ScanRequest::default();
        args.fingerprint.ja3s = true;
        args.fingerprint.explicit_ja3s = true;
        args.fingerprint.jarm = true;
        args.fingerprint.explicit_jarm = true;
        ScanContext::new(
            crate::vulnerabilities::test_support::sni_capture_target(addr),
            Arc::new(args),
            None,
            None,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn jarm_stops_probing_a_target_that_went_silent() {
        // Regression: all ten probes timed out one after another (50 s
        // against a local tarpit) and the phase still succeeded.
        let (addr, accepted, server) = spawn_tarpit().await;
        let mut context = fingerprint_context(addr);

        let error = FingerprintPhase::new()
            .capture_jarm(&mut context)
            .await
            .expect_err("the recheck after two unanswered probes finds the target gone");
        server.abort();

        assert!(error.to_string().contains("stopped answering"), "{error}");
        assert!(context.target_lost());
        let connections = accepted.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            connections <= 4,
            "two probes and the recheck, not ten probes: {connections}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_ja3s_capture_of_a_silent_target_fails_the_phase() {
        let (addr, _accepted, server) = spawn_tarpit().await;
        let mut context = fingerprint_context(addr);

        let error = FingerprintPhase::new()
            .execute(&mut context)
            .await
            .expect_err("a target that went silent leaves the phase incomplete");
        server.abort();

        assert!(error.to_string().contains("stopped answering"), "{error}");
        let fingerprints = context.results.fingerprints.as_ref();
        assert!(
            fingerprints.is_none_or(|fingerprints| fingerprints.jarm_fingerprint.is_none()),
            "JARM is not probed against a target found gone"
        );
    }

    fn sni_override_context(addr: std::net::SocketAddr) -> ScanContext {
        let mut args = ScanRequest::default();
        args.tls.sni_name = Some("vhost.example.test".to_string());
        ScanContext::new(
            crate::vulnerabilities::test_support::sni_capture_target(addr),
            Arc::new(args),
            None,
            None,
        )
    }

    #[tokio::test]
    async fn test_capture_jarm_sends_sni_override() {
        let (addr, captured) = crate::vulnerabilities::test_support::spawn_sni_capture().await;
        let mut context = sni_override_context(addr);

        // The fixture answers one probe and then refuses connections, so the
        // recheck after the unanswered probes finds it gone.
        let error = FingerprintPhase::new()
            .capture_jarm(&mut context)
            .await
            .expect_err("the fixture stops answering after the first probe");
        assert!(error.to_string().contains("stopped answering"), "{error}");

        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
    }

    #[tokio::test]
    async fn test_capture_ja3s_connects_through_the_scoped_proxy() {
        use tokio::io::AsyncReadExt;

        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let request = tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut buffer = [0u8; 64];
            let read = stream.read(&mut buffer).await.unwrap();
            String::from_utf8_lossy(&buffer[..read]).into_owned()
        });
        let target = crate::utils::network::Target::with_ips(
            "example.test".to_string(),
            443,
            vec![std::net::IpAddr::from([192, 0, 2, 1])],
        )
        .unwrap();
        let mut context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);

        let phase = FingerprintPhase::new();
        let result = crate::utils::network_runtime::scope_proxy(
            Some(format!("http://{proxy_addr}")),
            phase.capture_ja3s(&mut context),
        )
        .await;

        assert!(result.is_err(), "the proxy closes without answering");
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(5), request)
                .await
                .expect("the capture must reach the proxy")
                .unwrap()
                .starts_with("CONNECT 192.0.2.1:443 HTTP/1.1")
        );
    }

    #[tokio::test]
    async fn test_capture_ja3s_sends_sni_override() {
        let (addr, captured) = crate::vulnerabilities::test_support::spawn_sni_capture().await;
        let mut context = sni_override_context(addr);

        assert!(
            FingerprintPhase::new()
                .capture_ja3s(&mut context)
                .await
                .is_err()
        );

        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
    }

    #[tokio::test]
    async fn test_execute_handles_jarm_without_resolved_ips() {
        let target = crate::utils::network::Target {
            hostname: "unresolved.example.test".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_jarm = true;
        let mut context = ScanContext::new(target, Arc::new(args), None, None);

        FingerprintPhase::new()
            .execute(&mut context)
            .await
            .expect("an unresolved JARM target should not fail the scan phase");

        assert!(context.results.fingerprints.is_none());
    }

    #[test]
    fn test_load_default_fingerprint_databases() {
        let target = localhost_target(443);
        let mut context = ScanContext::new(target, Arc::new(ScanRequest::default()), None, None);
        let phase = FingerprintPhase::new();

        assert!(phase.load_ja3_database(&mut context).is_ok());
        assert!(phase.load_ja3s_database(&mut context).is_ok());
        assert!(phase.load_jarm_database(&mut context).is_ok());
    }

    #[test]
    fn test_load_ja3_database_rejects_invalid_custom_path() {
        let target = localhost_target(443);

        let mut args = ScanRequest::default();
        args.fingerprint.ja3_database = Some(std::env::temp_dir().join(format!(
            "cipherrun_missing_ja3_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        )));

        let mut context = ScanContext::new(target, Arc::new(args), None, None);
        let err = FingerprintPhase::new()
            .load_ja3_database(&mut context)
            .expect_err("invalid custom JA3 database path should fail");

        assert!(!err.to_string().is_empty());
        assert!(context.results.scan_metadata.human_warnings.is_empty());
    }

    #[test]
    fn test_load_ja3s_database_rejects_invalid_custom_path() {
        let target = localhost_target(443);

        let mut args = ScanRequest::default();
        args.fingerprint.ja3s_database = Some(std::env::temp_dir().join(format!(
            "cipherrun_missing_ja3s_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        )));

        let mut context = ScanContext::new(target, Arc::new(args), None, None);
        let err = FingerprintPhase::new()
            .load_ja3s_database(&mut context)
            .expect_err("invalid custom JA3S database path should fail");

        assert!(!err.to_string().is_empty());
        assert!(context.results.scan_metadata.human_warnings.is_empty());
    }

    #[test]
    fn test_load_jarm_database_rejects_invalid_custom_path() {
        let target = localhost_target(443);

        let mut args = ScanRequest::default();
        args.fingerprint.jarm_database = Some(std::env::temp_dir().join(format!(
            "cipherrun_missing_jarm_{}_{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        )));

        let mut context = ScanContext::new(target, Arc::new(args), None, None);
        let err = FingerprintPhase::new()
            .load_jarm_database(&mut context)
            .expect_err("invalid custom JARM database path should fail");

        assert!(!err.to_string().is_empty());
        assert!(context.results.scan_metadata.human_warnings.is_empty());
    }

    #[cfg_attr(windows, ignore = "filesystem error text differs on Windows")]
    #[tokio::test]
    async fn test_execute_rejects_invalid_requested_custom_databases() {
        async fn assert_rejects(args: ScanRequest, expected: &str) {
            let target = localhost_target(443);
            let mut context = ScanContext::new(target, Arc::new(args), None, None);

            let err = FingerprintPhase::new()
                .execute(&mut context)
                .await
                .expect_err("invalid requested custom database should fail the phase");

            assert!(err.to_string().contains(expected), "{err}");
            assert!(context.results.scan_metadata.human_warnings.is_empty());
        }

        let missing = || {
            std::env::temp_dir().join(format!(
                "cipherrun_missing_fingerprint_{}_{}.json",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("time")
                    .as_nanos()
            ))
        };

        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3 = true;
        args.fingerprint.ja3_database = Some(missing());
        assert_rejects(args, "No such file").await;

        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_ja3s = true;
        args.fingerprint.ja3s_database = Some(missing());
        assert_rejects(args, "No such file").await;

        let mut args = ScanRequest::default();
        args.scan.scope.all = false;
        args.fingerprint.explicit_jarm = true;
        args.fingerprint.jarm_database = Some(missing());
        assert_rejects(args, "No such file").await;
    }

    /// A refusal of every capture hello is INFO `fingerprint.refused`; any
    /// other failure stays WARN `fingerprint.failed`.
    #[test]
    fn ja3s_refusals_log_at_info_and_failures_at_warn() {
        let (logs, guard) = crate::test_tracing::capture_json_logs();
        log_ja3s_failure(&crate::TlsError::ProbeFailed {
            probe: "JA3S ServerHello capture",
            target: "example.com".to_string(),
            reason: "the server refused every ClientHello".to_string(),
        });
        log_ja3s_failure(&crate::TlsError::Timeout { duration: None });
        drop(guard);
        let logged = String::from_utf8_lossy(
            &logs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned();
        let events: Vec<serde_json::Value> = logged
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2, "{logged}");
        assert_eq!(events[0]["level"], "INFO");
        assert_eq!(events[0]["fields"]["event_name"], "fingerprint.refused");
        assert_eq!(events[1]["level"], "WARN");
        assert_eq!(events[1]["fields"]["event_name"], "fingerprint.failed");
        assert_eq!(events[1]["fields"]["error_code"], "timeout");
    }
}
