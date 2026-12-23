// OpenSSL s_client integration
// Complete wrapper around OpenSSL s_client for advanced testing

use crate::Result;
use crate::security::is_private_ip;
use crate::security::{
    validate_cipher, validate_hostname, validate_port, validate_starttls_protocol,
};
use crate::utils::network::canonical_target;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use std::time::Instant;

/// OpenSSL s_client options
#[derive(Debug, Clone)]
pub struct OpenSslClientOptions {
    pub host: String,
    pub port: u16,
    pub starttls: Option<String>,
    pub xmpphost: Option<String>,
    pub servername: Option<String>,
    pub cipher: Option<String>,
    pub tls_version: Option<String>,
    pub showcerts: bool,
    pub debug: bool,
    pub state: bool,
    pub timeout: Option<Duration>,
    pub verify_locations: Option<OsString>,
    pub cert: Option<OsString>,
    pub key: Option<OsString>,
    pub pass: Option<String>,
    pub proxy: Option<String>,
    pub alpn: Option<Vec<String>>,
    pub bugs: bool,
    pub reconnect: bool,
}

impl Default for OpenSslClientOptions {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 443,
            starttls: None,
            xmpphost: None,
            servername: None,
            cipher: None,
            tls_version: None,
            showcerts: false,
            debug: false,
            state: false,
            timeout: None,
            verify_locations: None,
            cert: None,
            key: None,
            pass: None,
            proxy: None,
            alpn: None,
            bugs: false,
            reconnect: false,
        }
    }
}

/// OpenSSL s_client result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenSslClientResult {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub connection_info: Option<ConnectionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub protocol: String,
    pub cipher: String,
    pub certificate_chain: Vec<String>,
    pub verify_result: String,
    pub session_details: String,
}

/// Environment variable carrying the `--proxy` password to `s_client -proxy_pass`.
const PROXY_PASSWORD_ENV: &str = "CIPHERRUN_PROXY_PASS";

/// Environment variable carrying the `--pk` passphrase to `s_client -pass`.
const KEY_PASSWORD_ENV: &str = "CIPHERRUN_KEY_PASS";

/// OpenSSL s_client wrapper
pub struct OpenSslClient {
    openssl_path: OsString,
}

impl Default for OpenSslClient {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenSslClient {
    pub fn new() -> Self {
        Self {
            openssl_path: OsString::from("openssl"),
        }
    }

    pub fn with_path(path: impl Into<OsString>) -> Self {
        Self {
            openssl_path: path.into(),
        }
    }

    #[cfg(all(test, unix))]
    fn openssl_path(&self) -> &std::ffi::OsStr {
        &self.openssl_path
    }

    /// Run OpenSSL s_client with the given options
    pub fn run(&self, options: &OpenSslClientOptions) -> Result<OpenSslClientResult> {
        // SECURITY: Validate all inputs to prevent command injection (CWE-78)
        validate_hostname(&options.host)
            .map_err(|e| crate::error::TlsError::Other(format!("Invalid hostname: {}", e)))?;
        reject_private_or_local_host(&options.host, "hostname", true)?;

        validate_port(options.port)
            .map_err(|e| crate::error::TlsError::Other(format!("Invalid port: {}", e)))?;

        let mut cmd = Command::new(&self.openssl_path);
        cmd.arg("s_client");

        // Add host and port
        cmd.arg("-connect");
        cmd.arg(connect_authority(&options.host, options.port));

        // Add STARTTLS protocol
        if let Some(ref protocol) = options.starttls {
            // SECURITY: Validate STARTTLS protocol to prevent command injection
            validate_starttls_protocol(protocol).map_err(|e| {
                crate::error::TlsError::Other(format!("Invalid STARTTLS protocol: {}", e))
            })?;
            cmd.arg("-starttls");
            let normalized_protocol = match protocol.trim().to_ascii_lowercase().as_str() {
                "postgresql" | "psql" => "postgres".to_string(),
                other => other.to_string(),
            };
            cmd.arg(normalized_protocol);
        }

        if let Some(ref xmpphost) = options.xmpphost {
            validate_hostname(xmpphost)
                .map_err(|e| crate::error::TlsError::Other(format!("Invalid xmpphost: {}", e)))?;
            reject_private_or_local_host(xmpphost, "xmpphost", false)?;
            cmd.arg("-xmpphost");
            cmd.arg(xmpphost);
        }

        // Add SNI servername
        if let Some(ref servername) = options.servername {
            // SECURITY: Validate servername to prevent command injection
            validate_hostname(servername)
                .map_err(|e| crate::error::TlsError::Other(format!("Invalid servername: {}", e)))?;
            reject_private_or_local_host(servername, "servername", false)?;
            cmd.arg("-servername");
            cmd.arg(servername);
        }

        // Add cipher
        if let Some(ref cipher) = options.cipher {
            // SECURITY: Validate cipher string to prevent command injection
            validate_cipher(cipher)
                .map_err(|e| crate::error::TlsError::Other(format!("Invalid cipher: {}", e)))?;
            cmd.arg("-cipher");
            cmd.arg(cipher);
        }

        // Add TLS version (whitelisted to prevent argument injection)
        if let Some(ref version) = options.tls_version {
            const VALID_TLS_VERSIONS: &[&str] = &[
                "-ssl3",
                "-tls1",
                "-tls1_1",
                "-tls1_2",
                "-tls1_3",
                "-no_ssl3",
                "-no_tls1",
                "-no_tls1_1",
                "-no_tls1_2",
                "-no_tls1_3",
            ];
            if VALID_TLS_VERSIONS.contains(&version.as_str()) {
                cmd.arg(version);
            } else {
                return Err(crate::error::TlsError::Other(format!(
                    "Invalid TLS version flag: {}",
                    version
                )));
            }
        }

        // Add showcerts
        if options.showcerts {
            cmd.arg("-showcerts");
        }

        // Add debug
        if options.debug {
            cmd.arg("-debug");
        }

        // Add state
        if options.state {
            cmd.arg("-state");
        }

        // Add verify locations
        if let Some(ref locations) = options.verify_locations {
            validate_file_path_arg(locations, "-CAfile/-CApath")?;
            cmd.arg(if std::path::Path::new(locations).is_dir() {
                "-CApath"
            } else {
                "-CAfile"
            });
            cmd.arg(locations);
        }

        // Add client certificate
        if let Some(ref cert) = options.cert {
            validate_file_path_arg(cert, "-cert")?;
            cmd.arg("-cert");
            cmd.arg(cert);
        }

        // Add client key
        if let Some(ref key) = options.key {
            validate_file_path_arg(key, "-key")?;
            cmd.arg("-key");
            cmd.arg(key);
        }

        // Add passphrase through the child's environment, never its arguments
        // (visible to every local user in the process list).
        if let Some(ref pass) = options.pass {
            cmd.arg("-pass");
            cmd.arg(format!("env:{KEY_PASSWORD_ENV}"));
            cmd.env(KEY_PASSWORD_ENV, pass);
        }

        // Add proxy
        if let Some(ref proxy) = options.proxy {
            let proxy = crate::utils::proxy::ProxyConfig::parse(proxy).map_err(|e| {
                crate::error::TlsError::Other(format!("Invalid proxy configuration: {e}"))
            })?;
            if proxy.is_socks() {
                return Err(crate::error::TlsError::Other(
                    "openssl s_client supports only HTTP CONNECT proxies; skipped under a SOCKS5 proxy rather than bypassing it".to_string(),
                ));
            }
            cmd.arg("-proxy");
            cmd.arg(proxy.authority());
            if let Some(user) = &proxy.username {
                // The password goes through the child's environment, never its
                // arguments (visible to every local user in the process list).
                cmd.arg("-proxy_user");
                cmd.arg(user);
                cmd.arg("-proxy_pass");
                cmd.arg(format!("env:{PROXY_PASSWORD_ENV}"));
                cmd.env(PROXY_PASSWORD_ENV, proxy.password.as_deref().unwrap_or(""));
            }
        }

        // Add ALPN
        if let Some(ref alpn) = options.alpn {
            cmd.arg("-alpn");
            cmd.arg(alpn.join(","));
        }

        // Add bugs workaround
        if options.bugs {
            cmd.arg("-bugs");
        }

        // Add reconnect
        if options.reconnect {
            cmd.arg("-reconnect");
        }

        // Execute
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let process_started = Instant::now();
        let (output, timed_out) = if let Some(timeout) = options.timeout {
            let child = cmd.spawn()?;
            let wait_for_child = |child: &std::cell::RefCell<std::process::Child>,
                                  timeout: Duration| {
                wait_for_openssl_child_until_timeout(
                    timeout,
                    || child.borrow_mut().try_wait(),
                    || child.borrow_mut().kill(),
                    || child.borrow_mut().wait(),
                )
            };
            collect_child_output_with_timeout(child, timeout, wait_for_child)?
        } else {
            (cmd.output()?, false)
        };

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let mut stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if timed_out {
            stderr.push_str(&format!(
                "OpenSSL process timed out after {} seconds",
                options
                    .timeout
                    .expect("timeout is set on this branch")
                    .as_secs_f64()
            ));
        }
        let exit_code = output.status.code().unwrap_or(-1);
        let success = output.status.success();
        let duration_ms = u64::try_from(process_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let outcome = if timed_out {
            "timeout"
        } else if success {
            "success"
        } else {
            "nonzero_exit"
        };
        if timed_out {
            #[rustfmt::skip]
            tracing::warn!(event_name = "subprocess.openssl.s_client.completed", operation = "s_client", duration_ms, exit_code, outcome, error_code = "timeout", "OpenSSL subprocess timed out");
        } else {
            #[rustfmt::skip]
            tracing::debug!(event_name = "subprocess.openssl.s_client.completed", operation = "s_client", duration_ms, exit_code, outcome, "OpenSSL subprocess completed");
        }

        // OpenSSL may exit non-zero even after a completed handshake (e.g. server closes
        // the connection first). Parse connection info whenever stdout has content.
        let connection_info = if !stdout.is_empty() {
            Some(parse_connection_info(&stdout))
        } else {
            None
        };

        Ok(OpenSslClientResult {
            success,
            stdout,
            stderr,
            exit_code,
            connection_info,
        })
    }

    /// Get OpenSSL version
    pub fn get_version(&self) -> Result<String> {
        let process_started = Instant::now();
        let output = Command::new(&self.openssl_path).arg("version").output()?;
        let duration_ms = u64::try_from(process_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        if output.status.success() {
            #[rustfmt::skip]
            tracing::debug!(event_name = "subprocess.openssl.version.completed", operation = "version", duration_ms, outcome = "success", "OpenSSL version command completed");
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        } else {
            #[rustfmt::skip]
            tracing::debug!(event_name = "subprocess.openssl.version.completed", operation = "version", duration_ms, exit_code = output.status.code().unwrap_or(-1), outcome = "nonzero_exit", error_code = "nonzero_exit", "OpenSSL version command failed");
            Err(crate::error::TlsError::Other(
                "Failed to get OpenSSL version".to_string(),
            ))
        }
    }

    /// List local OpenSSL ciphers available on this host.
    pub fn list_local_ciphers(&self) -> Result<Vec<String>> {
        let process_started = Instant::now();
        let output = Command::new(&self.openssl_path)
            .args(["ciphers", "-v", "ALL"])
            .output()?;
        let duration_ms = u64::try_from(process_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        if !output.status.success() {
            #[rustfmt::skip]
            tracing::debug!(event_name = "subprocess.openssl.ciphers.completed", operation = "ciphers", duration_ms, exit_code = output.status.code().unwrap_or(-1), outcome = "nonzero_exit", error_code = "nonzero_exit", "OpenSSL cipher listing failed");
            return Err(crate::error::TlsError::Other(
                "Failed to list local OpenSSL ciphers".to_string(),
            ));
        }

        let ciphers = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        #[rustfmt::skip]
        tracing::debug!(event_name = "subprocess.openssl.ciphers.completed", operation = "ciphers", duration_ms, cipher_count = ciphers.len(), outcome = "success", "OpenSSL cipher listing completed");
        Ok(ciphers)
    }
}

fn read_pipe(mut pipe: impl Read) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    pipe.read_to_end(&mut output)?;
    Ok(output)
}

fn take_child_pipe<T>(pipe: Option<T>, stream: &str) -> crate::Result<T> {
    pipe.ok_or_else(|| crate::TlsError::Other(format!("OpenSSL {stream} pipe unavailable")))
}

fn join_pipe_reader<T>(
    reader: thread::JoinHandle<std::io::Result<T>>,
    stream: &str,
) -> crate::Result<T> {
    reader
        .join()
        .map_err(|_| crate::TlsError::Other(format!("OpenSSL {stream} reader failed")))?
        .map_err(Into::into)
}

fn collect_child_output_with_timeout(
    child: std::process::Child,
    timeout: Duration,
    wait_for_child: impl FnOnce(
        &std::cell::RefCell<std::process::Child>,
        Duration,
    ) -> crate::Result<(std::process::ExitStatus, bool)>,
) -> crate::Result<(std::process::Output, bool)> {
    let child = std::cell::RefCell::new(child);
    let stdout = take_child_pipe(child.borrow_mut().stdout.take(), "stdout")?;
    let stderr = take_child_pipe(child.borrow_mut().stderr.take(), "stderr")?;
    let stdout_reader = thread::spawn(move || read_pipe(stdout));
    let stderr_reader = thread::spawn(move || read_pipe(stderr));
    let (status, timed_out) = wait_for_child(&child, timeout)?;

    let stdout = join_pipe_reader(stdout_reader, "stdout")?;
    let stderr = join_pipe_reader(stderr_reader, "stderr")?;
    Ok((
        std::process::Output {
            status,
            stdout,
            stderr,
        },
        timed_out,
    ))
}

fn wait_for_child_until_timeout(
    timeout: Duration,
    mut try_wait: impl FnMut() -> std::io::Result<Option<std::process::ExitStatus>>,
    mut kill: impl FnMut() -> std::io::Result<()>,
    mut wait: impl FnMut() -> std::io::Result<std::process::ExitStatus>,
) -> std::io::Result<(std::process::ExitStatus, bool)> {
    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            match kill() {
                Ok(()) => break wait()?,
                Err(_) => match try_wait()? {
                    Some(status) => break status,
                    None => {
                        report_openssl_kill_failure();
                        break wait()?;
                    }
                },
            }
        }
        thread::sleep(Duration::from_millis(10));
    };

    Ok((status, timed_out))
}

fn wait_for_openssl_child_until_timeout(
    timeout: Duration,
    try_wait: impl FnMut() -> std::io::Result<Option<std::process::ExitStatus>>,
    kill: impl FnMut() -> std::io::Result<()>,
    wait: impl FnMut() -> std::io::Result<std::process::ExitStatus>,
) -> crate::Result<(std::process::ExitStatus, bool)> {
    Ok(wait_for_child_until_timeout(timeout, try_wait, kill, wait)?)
}

fn validate_file_path_arg(value: &std::ffi::OsStr, flag: &str) -> crate::Result<()> {
    if value.to_string_lossy().starts_with('-') {
        crate::tls_bail!(
            "Invalid value for {}: '{}' looks like a flag, not a file path",
            flag,
            value.to_string_lossy()
        );
    }
    Ok(())
}

fn report_openssl_kill_failure() {
    #[rustfmt::skip]
    tracing::warn!(event_name = "subprocess.openssl.termination.failed", operation = "kill", error_type = "process_control", error_code = "kill_failed", outcome = "waiting_for_child", "Could not stop timed-out OpenSSL subprocess");
}

fn reject_private_or_local_host(
    host: &str,
    label: &str,
    allow_ip_literals: bool,
) -> crate::Result<()> {
    let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized_host == "localhost"
        || normalized_host.ends_with(".local")
        || normalized_host.ends_with(".internal")
    {
        crate::tls_bail!("Invalid {}: private/local hosts are not allowed", label);
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !allow_ip_literals {
            crate::tls_bail!("Invalid {}: IP literals are not allowed", label);
        }
        if is_private_ip(&ip) {
            crate::tls_bail!(
                "Invalid {}: private/internal IP literals are not allowed",
                label
            );
        }
    }

    Ok(())
}

fn parse_connection_info(stdout: &str) -> ConnectionInfo {
    let mut protocol = String::new();
    let mut cipher = String::new();
    let mut verify_result = String::new();
    let mut session_details = String::new();
    let mut in_ssl_session = false;
    let mut cipher_from_session = false;

    for line in stdout.lines() {
        if line.starts_with("SSL-Session:") {
            in_ssl_session = true;
            session_details = line.trim().to_string();
        } else if line.contains("Cipher") && line.contains(":") {
            // Prefer the cipher reported inside the SSL-Session block, and within
            // it take the FIRST one: a later "Cipher  : (NONE)" line (emitted on a
            // closed/renegotiated session) must not clobber the negotiated value.
            // Outside the block, accept the first match as a fallback.
            let should_set = if in_ssl_session {
                !cipher_from_session
            } else {
                cipher.is_empty()
            };
            if should_set {
                let value = line
                    .split_once(':')
                    .map(|(_, value)| value.trim().to_string())
                    .unwrap_or_default();
                // "(NONE)" is emitted for a closed/un-negotiated session and is
                // not a real cipher, so never let it set or clobber the value.
                if !value.is_empty() && !value.eq_ignore_ascii_case("(none)") {
                    cipher = value;
                    cipher_from_session |= in_ssl_session;
                }
            }
        } else if line.contains("Protocol") && line.contains(":") {
            protocol = line
                .split_once(':')
                .map(|(_, value)| value.trim().to_string())
                .unwrap_or_default();
        } else if line.contains("Verify return code:") {
            verify_result = line.trim().to_string();
        }
    }

    ConnectionInfo {
        protocol,
        cipher,
        certificate_chain: extract_certificates(stdout),
        verify_result,
        session_details,
    }
}

fn extract_certificates(stdout: &str) -> Vec<String> {
    let mut certificates = Vec::new();
    let mut current_cert = String::new();
    let mut in_cert = false;

    for line in stdout.lines() {
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            in_cert = true;
            current_cert.clear();
            current_cert.push_str(line);
            current_cert.push('\n');
        } else if line.starts_with("-----END CERTIFICATE-----") {
            current_cert.push_str(line);
            current_cert.push('\n');
            certificates.push(current_cert.clone());
            in_cert = false;
        } else if in_cert {
            current_cert.push_str(line);
            current_cert.push('\n');
        }
    }

    certificates
}

fn connect_authority(host: &str, port: u16) -> String {
    canonical_target(host, port)
}

#[cfg(test)]
#[path = "openssl_client_coverage_tests.rs"]
mod coverage_tests;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn test_with_path_preserves_non_utf8_path() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let path = OsString::from_vec(vec![b'o', b'p', b'e', b'n', b's', b's', b'l', 0xff]);
        let client = OpenSslClient::with_path(path.clone());

        assert_eq!(
            client.openssl_path().as_bytes(),
            path.as_os_str().as_bytes()
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_file_path_arg_validation_accepts_non_utf8_path() {
        use std::os::unix::ffi::OsStringExt;

        let path = OsString::from_vec(vec![b'c', b'e', b'r', b't', 0xff]);

        validate_file_path_arg(&path, "-cert").expect("non-UTF8 path should stay valid");
        validate_file_path_arg(std::ffi::OsStr::new("-cert.pem"), "-cert")
            .expect_err("flag-like path should still be rejected");
    }

    #[test]
    fn test_extract_certificates() {
        let stdout = r#"
-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAKJ
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAKJ
-----END CERTIFICATE-----
"#;

        let certs = extract_certificates(stdout);
        assert_eq!(certs.len(), 2);
    }

    #[test]
    fn test_extract_certificates_empty() {
        let certs = extract_certificates("no certs here");
        assert!(certs.is_empty());
    }

    #[test]
    fn test_default_options() {
        let options = OpenSslClientOptions::default();
        assert_eq!(options.port, 443);
        assert!(!options.showcerts);
        assert!(!options.debug);
    }

    #[cfg(unix)]
    #[test]
    fn test_default_client_uses_openssl_executable() {
        assert_eq!(
            OpenSslClient::default().openssl_path(),
            std::ffi::OsStr::new("openssl")
        );
    }

    #[test]
    fn test_parse_connection_info() {
        let stdout = r#"
Protocol  : TLSv1.2
Cipher    : ECDHE-RSA-AES256-GCM-SHA384
Verify return code: 0 (ok)
SSL-Session:
    Session-ID: 1234
-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAKJ
-----END CERTIFICATE-----
"#;

        let info = parse_connection_info(stdout);
        assert_eq!(info.protocol, "TLSv1.2");
        assert_eq!(info.cipher, "ECDHE-RSA-AES256-GCM-SHA384");
        assert!(info.verify_result.contains("Verify return code"));
        assert_eq!(info.session_details, "SSL-Session:");
        assert_eq!(info.certificate_chain.len(), 1);
    }

    #[test]
    fn test_parse_connection_info_ignores_trailing_none_cipher() {
        // A "(NONE)" Cipher line after the negotiated one (seen on a closed or
        // renegotiated session) must not clobber the real cipher.
        let stdout = r#"
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : ECDHE-RSA-AES256-GCM-SHA384
    Session-ID: 1234
New, (NONE), Cipher is (NONE)
    Cipher    : (NONE)
"#;

        let info = parse_connection_info(stdout);
        assert_eq!(info.cipher, "ECDHE-RSA-AES256-GCM-SHA384");
    }

    #[test]
    fn test_parse_connection_info_ignores_none_as_first_session_cipher() {
        let info = parse_connection_info("SSL-Session:\n    Cipher: (NONE)\n");

        assert!(info.cipher.is_empty());
    }

    #[test]
    fn test_parse_connection_info_preserves_colons_in_values() {
        let stdout = r#"
SSL-Session:
    Protocol  : TLSv1.3:draft
    Cipher    : TLS_AES_128_GCM_SHA256:extra
"#;

        let info = parse_connection_info(stdout);
        assert_eq!(info.protocol, "TLSv1.3:draft");
        assert_eq!(info.cipher, "TLS_AES_128_GCM_SHA256:extra");
    }

    #[test]
    fn test_parse_connection_info_prefers_cipher_from_ssl_session() {
        let info = parse_connection_info(
            "Cipher outside session: fallback\nSSL-Session:\n    Cipher: negotiated\n",
        );

        assert_eq!(info.cipher, "negotiated");
    }

    #[test]
    fn test_reject_private_ip_literal_when_ip_literals_are_allowed() {
        let error = reject_private_or_local_host("127.0.0.1", "hostname", true)
            .expect_err("private IP literals must be rejected");

        assert!(error.to_string().contains("private/internal IP literals"));
    }

    #[test]
    fn test_child_pipe_helpers_report_missing_pipes_and_reader_panics() {
        assert!(
            take_child_pipe::<()>(None, "stdout")
                .expect_err("missing stdout must be reported")
                .to_string()
                .contains("stdout pipe unavailable")
        );
        assert!(take_child_pipe(Some(()), "stderr").is_ok());

        let reader = thread::spawn(|| Ok::<_, std::io::Error>(vec![1, 2, 3]));
        assert_eq!(join_pipe_reader(reader, "stdout").unwrap(), vec![1, 2, 3]);

        let reader = thread::spawn(|| -> std::io::Result<Vec<u8>> { panic!("reader panic") });
        assert!(
            join_pipe_reader(reader, "stderr")
                .expect_err("reader panic must be reported")
                .to_string()
                .contains("stderr reader failed")
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_wait_for_child_until_timeout_covers_exit_and_kill_races() {
        use std::os::unix::process::ExitStatusExt;

        use std::collections::VecDeque;

        /// Scripted child-process hooks. Every scenario goes through
        /// `run_child_script`, so all of them share one instantiation of the
        /// generic wait loop.
        struct ChildScript {
            try_wait: VecDeque<std::io::Result<Option<std::process::ExitStatus>>>,
            kill: Option<std::io::Result<()>>,
            wait: Option<std::io::Result<std::process::ExitStatus>>,
        }

        fn run_child_script(
            timeout: Duration,
            script: ChildScript,
        ) -> std::io::Result<(std::process::ExitStatus, bool)> {
            let script = std::cell::RefCell::new(script);
            wait_for_child_until_timeout(
                timeout,
                || script.borrow_mut().try_wait.pop_front().unwrap_or(Ok(None)),
                || {
                    script
                        .borrow_mut()
                        .kill
                        .take()
                        .expect("kill must only be attempted when scripted")
                },
                || {
                    script
                        .borrow_mut()
                        .wait
                        .take()
                        .expect("blocking wait must only happen when scripted")
                },
            )
        }

        let status = std::process::ExitStatus::from_raw(0);

        // Child already exited: no kill, no blocking wait.
        let (actual, timed_out) = run_child_script(
            Duration::from_secs(1),
            ChildScript {
                try_wait: VecDeque::from([Ok(Some(status))]),
                kill: None,
                wait: None,
            },
        )
        .expect("completed child status should be returned");
        assert_eq!(actual, status);
        assert!(!timed_out);

        // Child exits while polling before the deadline.
        let (actual, timed_out) = run_child_script(
            Duration::from_secs(5),
            ChildScript {
                try_wait: VecDeque::from([Ok(None), Ok(Some(status))]),
                kill: None,
                wait: None,
            },
        )
        .expect("child exiting during polling should be returned");
        assert_eq!(actual, status);
        assert!(!timed_out);

        // Deadline reached and the kill succeeds.
        let (actual, timed_out) = run_child_script(
            Duration::ZERO,
            ChildScript {
                try_wait: VecDeque::new(),
                kill: Some(Ok(())),
                wait: Some(Ok(status)),
            },
        )
        .expect("killed child should be reaped");
        assert_eq!(actual, status);
        assert!(timed_out);

        // Kill fails because the child exited in the meantime.
        let (actual, timed_out) = run_child_script(
            Duration::ZERO,
            ChildScript {
                try_wait: VecDeque::from([Ok(None), Ok(Some(status))]),
                kill: Some(Err(std::io::Error::other("already exited"))),
                wait: None,
            },
        )
        .expect("exit during kill should return process status");
        assert_eq!(actual, status);
        assert!(timed_out);

        // Kill fails and the child is still running: wait for it anyway.
        let (actual, timed_out) = run_child_script(
            Duration::ZERO,
            ChildScript {
                try_wait: VecDeque::new(),
                kill: Some(Err(std::io::Error::other("kill failed"))),
                wait: Some(Ok(status)),
            },
        )
        .expect("failed kill should still wait for the child");
        assert_eq!(actual, status);
        assert!(timed_out);

        let error = run_child_script(
            Duration::from_secs(1),
            ChildScript {
                try_wait: VecDeque::from([Err(std::io::Error::other("try_wait failed"))]),
                kill: None,
                wait: None,
            },
        )
        .expect_err("try_wait errors must propagate");
        assert_eq!(error.to_string(), "try_wait failed");

        let error = wait_for_openssl_child_until_timeout(
            Duration::from_secs(1),
            || Err(std::io::Error::other("child wait failed")),
            || panic!("wait error must return before kill"),
            || panic!("wait error must return before blocking wait"),
        )
        .expect_err("OpenSSL child wait failures must convert to application errors");
        assert!(error.to_string().contains("child wait failed"));
    }

    #[test]
    fn test_run_rejects_invalid_inputs() {
        let client = OpenSslClient::new();

        let options = OpenSslClientOptions {
            host: "bad host\n".to_string(),
            ..Default::default()
        };
        let err = client.run(&options).expect_err("should fail");
        assert!(err.to_string().contains("Invalid hostname"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            port: 0,
            ..Default::default()
        };
        let err = client.run(&options).expect_err("should fail");
        assert!(err.to_string().contains("Invalid port"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            xmpphost: Some("bad host".to_string()),
            ..Default::default()
        };
        let err = client.run(&options).expect_err("should fail");
        assert!(err.to_string().contains("Invalid xmpphost"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            servername: Some("bad host".to_string()),
            ..Default::default()
        };
        let err = client.run(&options).expect_err("should fail");
        assert!(err.to_string().contains("Invalid servername"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            cipher: Some("AES128-SHA;rm".to_string()),
            ..Default::default()
        };
        let err = client.run(&options).expect_err("should fail");
        assert!(err.to_string().contains("Invalid cipher"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            starttls: Some("invalid".to_string()),
            ..Default::default()
        };
        let err = client.run(&options).expect_err("should fail");
        assert!(err.to_string().contains("Invalid STARTTLS"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            tls_version: Some("-ssl3;rm".to_string()),
            ..Default::default()
        };
        let err = client.run(&options).expect_err("should fail");
        assert!(err.to_string().contains("Invalid TLS version flag"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            proxy: Some("http://proxy.example.com/path".to_string()),
            ..Default::default()
        };
        let err = client.run(&options).expect_err("should fail");
        assert!(err.to_string().contains("Invalid proxy"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            proxy: Some("socks5h://127.0.0.1:1080".to_string()),
            ..Default::default()
        };
        let err = client
            .run(&options)
            .expect_err("SOCKS5 must not be bypassed");
        assert!(
            err.to_string().contains("skipped under a SOCKS5 proxy"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_run_normalizes_postgresql_starttls_alias() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir should be created");
        let script = dir.path().join("openssl");
        fs::write(&script, "#!/bin/sh\nprintf '%s\\n' \"$@\"\nexit 0\n")
            .expect("script should be written");
        let mut perms = fs::metadata(&script)
            .expect("script metadata should exist")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("script should be executable");

        let client = OpenSslClient::with_path(&script);
        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            starttls: Some("SMTP".to_string()),
            ..Default::default()
        };
        let result = client.run(&options).expect("script should run");

        assert!(result.stdout.contains("-starttls\nsmtp"));
        assert!(result.success);

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            starttls: Some("postgresql".to_string()),
            ..Default::default()
        };
        let result = client.run(&options).expect("script should run");

        assert!(result.stdout.contains("-starttls\npostgres"));
        assert!(result.success);

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            starttls: Some("psql".to_string()),
            ..Default::default()
        };
        let result = client.run(&options).expect("script should run");

        assert!(result.stdout.contains("-starttls\npostgres"));
        assert!(result.success);
    }

    #[cfg(unix)]
    #[test]
    fn test_run_configures_optional_arguments_and_queries_local_openssl() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir should be created");
        let script = dir.path().join("openssl");
        fs::write(
            &script,
            "#!/bin/sh\ncase \"$1\" in\n  version) printf 'OpenSSL 3.0 fixture\\n' ;;\n  ciphers) printf 'TLS_AES_128_GCM_SHA256\\n\\n ECDHE-RSA-AES128-GCM-SHA256 \\n' ;;\n  *) printf 'arg=%s\\n' \"$@\"; printf 'keypass=%s\\n' \"$CIPHERRUN_KEY_PASS\"; printf 'Protocol  : TLSv1.3\\nCipher    : TLS_AES_128_GCM_SHA256\\n' ;;\nesac\n",
        )
        .expect("script should be written");
        let mut perms = fs::metadata(&script)
            .expect("script metadata should exist")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("script should be executable");
        let verify_path = dir.path().join("trust");
        let verify_file = dir.path().join("trust.pem");
        let cert_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client.key");
        fs::create_dir(&verify_path).expect("trust directory should be created");
        fs::write(&verify_file, "trust fixture").expect("trust file should be written");
        fs::write(&cert_path, "certificate").expect("certificate fixture should be written");
        fs::write(&key_path, "private key fixture").expect("key fixture should be written");

        let client = OpenSslClient::with_path(&script);
        assert_eq!(client.get_version().unwrap(), "OpenSSL 3.0 fixture");
        assert_eq!(
            client.list_local_ciphers().unwrap(),
            ["TLS_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256"]
        );

        let result = client
            .run(&OpenSslClientOptions {
                host: "example.com".to_string(),
                port: 8443,
                starttls: Some("smtp".to_string()),
                xmpphost: Some("xmpp.example.com".to_string()),
                servername: Some("sni.example.com".to_string()),
                cipher: Some("ECDHE-RSA-AES128-GCM-SHA256".to_string()),
                tls_version: Some("-tls1_3".to_string()),
                showcerts: true,
                debug: true,
                state: true,
                verify_locations: Some(verify_path.into_os_string()),
                cert: Some(cert_path.into_os_string()),
                key: Some(key_path.into_os_string()),
                pass: Some("fixture-passphrase".to_string()),
                proxy: Some("http://proxy.example.com:8080".to_string()),
                alpn: Some(vec!["h2".to_string(), "http/1.1".to_string()]),
                bugs: true,
                reconnect: true,
                ..Default::default()
            })
            .expect("fixture OpenSSL command should succeed");

        assert!(result.success);
        for argument in [
            "arg=-connect\narg=example.com:8443",
            "arg=-starttls\narg=smtp",
            "arg=-xmpphost\narg=xmpp.example.com",
            "arg=-servername\narg=sni.example.com",
            "arg=-cipher\narg=ECDHE-RSA-AES128-GCM-SHA256",
            "arg=-tls1_3",
            "arg=-showcerts",
            "arg=-debug",
            "arg=-state",
            "arg=-CApath",
            "arg=-cert",
            "arg=-key",
            "arg=-pass\narg=env:CIPHERRUN_KEY_PASS",
            "keypass=fixture-passphrase",
            "arg=-proxy\narg=proxy.example.com:8080",
            "arg=-alpn\narg=h2,http/1.1",
            "arg=-bugs",
            "arg=-reconnect",
        ] {
            assert!(result.stdout.contains(argument), "missing {argument}");
        }
        assert!(
            !result.stdout.contains("arg=pass:"),
            "the key passphrase must not be a command-line argument"
        );
        assert_eq!(result.connection_info.as_ref().unwrap().protocol, "TLSv1.3");

        let result = client
            .run(&OpenSslClientOptions {
                host: "example.com".to_string(),
                verify_locations: Some(verify_file.into_os_string()),
                ..Default::default()
            })
            .expect("file verify location should be accepted");
        assert!(result.stdout.contains("arg=-CAfile"));
    }

    #[cfg(unix)]
    #[test]
    fn test_local_openssl_queries_report_nonzero_exit() {
        let client = OpenSslClient::with_path("false");

        assert!(client.get_version().is_err());
        assert!(client.list_local_ciphers().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_run_logs_structured_outcome_without_target_data() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        struct Buffer(Arc<Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(Buffer(output.clone()))
            .finish();
        let client = OpenSslClient::with_path("false");
        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            ..Default::default()
        };
        let result = crate::test_tracing::with_subscriber(subscriber, || client.run(&options))
            .expect("subprocess execution should return its result");
        assert_ne!(result.exit_code, 0);

        let log = String::from_utf8(output.lock().unwrap().clone()).expect("valid JSON log");
        let event: serde_json::Value = serde_json::from_str(log.trim()).expect("structured event");
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(
            event["fields"]["event_name"],
            "subprocess.openssl.s_client.completed"
        );
        assert_eq!(event["fields"]["operation"], "s_client");
        assert_eq!(event["fields"]["outcome"], "nonzero_exit");
        assert_eq!(event["fields"]["exit_code"], result.exit_code);
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!log.contains("example.com"));
    }

    #[test]
    fn test_report_openssl_kill_failure_emits_safe_structured_warning() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        struct Buffer(Arc<Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<Mutex<Vec<u8>>>);

        impl Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(Buffer(output.clone()))
            .finish();
        crate::test_tracing::with_subscriber(subscriber, report_openssl_kill_failure);

        let log = String::from_utf8(output.lock().unwrap().clone()).expect("valid JSON log");
        let event: serde_json::Value = serde_json::from_str(log.trim()).expect("structured event");
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "subprocess.openssl.termination.failed"
        );
        assert_eq!(event["fields"]["operation"], "kill");
        assert_eq!(event["fields"]["error_code"], "kill_failed");
        assert_eq!(event["fields"]["outcome"], "waiting_for_child");
        assert!(!log.contains("example.com"));
    }

    #[cfg(unix)]
    #[test]
    fn test_run_enforces_timeout_without_passing_numeric_timeout_to_openssl() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;
        use tempfile::tempdir;

        #[derive(Clone)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        struct BufferWriter(Arc<Mutex<Vec<u8>>>);

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = BufferWriter;

            fn make_writer(&'a self) -> Self::Writer {
                BufferWriter(self.0.clone())
            }
        }

        impl std::io::Write for BufferWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dir = tempdir().expect("tempdir should be created");
        let script = dir.path().join("openssl");
        fs::write(&script, "#!/bin/sh\nprintf '%s\\n' \"$@\"\nexec sleep 2\n")
            .expect("script should be written");
        let mut perms = fs::metadata(&script)
            .expect("script metadata should exist")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).expect("script should be executable");

        let output = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(Buffer(output.clone()))
            .finish();
        let started = std::time::Instant::now();
        let result = crate::test_tracing::with_subscriber(subscriber, || {
            OpenSslClient::with_path(&script).run(&OpenSslClientOptions {
                host: "example.com".to_string(),
                timeout: Some(Duration::from_millis(50)),
                ..Default::default()
            })
        })
        .expect("script should run");

        assert!(!result.success);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(result.stderr.contains("timed out"));
        assert!(!result.stdout.contains("-timeout"));
        let log = String::from_utf8(output.lock().unwrap().clone()).expect("valid JSON log");
        let event: serde_json::Value = serde_json::from_str(log.trim()).expect("structured event");
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "subprocess.openssl.s_client.completed"
        );
        assert_eq!(event["fields"]["operation"], "s_client");
        assert_eq!(event["fields"]["outcome"], "timeout");
        assert_eq!(event["fields"]["error_code"], "timeout");
        assert!(event["fields"]["duration_ms"].is_number());
        assert!(!log.contains("example.com"));
    }

    #[test]
    fn test_run_rejects_private_or_local_targets_and_sni() {
        let client = OpenSslClient::new();

        let options = OpenSslClientOptions {
            host: "localhost".to_string(),
            ..Default::default()
        };
        let err = client
            .run(&options)
            .expect_err("localhost host should fail");
        assert!(err.to_string().contains("private/local hosts"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            servername: Some("127.0.0.1".to_string()),
            ..Default::default()
        };
        let err = client
            .run(&options)
            .expect_err("IP literal SNI should fail");
        assert!(err.to_string().contains("IP literals"));

        let options = OpenSslClientOptions {
            host: "example.com".to_string(),
            xmpphost: Some("localhost".to_string()),
            ..Default::default()
        };
        let err = client
            .run(&options)
            .expect_err("localhost xmpphost should fail");
        assert!(err.to_string().contains("private/local hosts"));
    }

    #[test]
    fn test_parse_connection_info_with_missing_fields() {
        let stdout = "Verify return code: 0 (ok)\n";
        let info = parse_connection_info(stdout);
        assert_eq!(info.protocol, "");
        assert_eq!(info.cipher, "");
        assert!(info.verify_result.contains("Verify return code"));
        assert_eq!(info.session_details, "");
        assert!(info.certificate_chain.is_empty());
    }

    #[test]
    fn test_connect_authority_brackets_ipv6() {
        assert_eq!(connect_authority("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(connect_authority("[2001:db8::1]", 443), "[2001:db8::1]:443");
    }

    /// `--ssl-native` behind an authenticated HTTP proxy must pass the proxy
    /// credentials to s_client (`-proxy_user`, password via the environment
    /// so it never appears in the process arguments); without them the proxy
    /// answers `407` and the native handshake fails.
    #[cfg(unix)]
    #[test]
    fn test_run_passes_proxy_credentials_without_exposing_the_password() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir should be created");
        let script = dir.path().join("openssl");
        fs::write(
            &script,
            "#!/bin/sh\nprintf 'arg=%s\\n' \"$@\"\nprintf 'env=%s\\n' \"$CIPHERRUN_PROXY_PASS\"\n",
        )
        .expect("script should be written");
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        let client = OpenSslClient::with_path(&script);

        let result = client
            .run(&OpenSslClientOptions {
                host: "example.com".to_string(),
                proxy: Some("http://al%20ice:s3%3Acret@proxy.example.com:8080".to_string()),
                ..Default::default()
            })
            .expect("fixture OpenSSL command should succeed");
        assert!(
            result
                .stdout
                .contains("arg=-proxy\narg=proxy.example.com:8080")
        );
        assert!(result.stdout.contains("arg=-proxy_user\narg=al ice"));
        assert!(
            result
                .stdout
                .contains("arg=-proxy_pass\narg=env:CIPHERRUN_PROXY_PASS")
        );
        assert!(result.stdout.contains("env=s3:cret"));
        assert!(!result.stdout.contains("arg=pass:"));

        let anonymous = client
            .run(&OpenSslClientOptions {
                host: "example.com".to_string(),
                proxy: Some("proxy.example.com:8080".to_string()),
                ..Default::default()
            })
            .expect("fixture OpenSSL command should succeed");
        assert!(!anonymous.stdout.contains("-proxy_user"));
        assert!(!anonymous.stdout.contains("-proxy_pass"));
    }
}
