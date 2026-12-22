// Winshock Vulnerability Test
// MS14-066, CVE-2014-6321
//
// Winshock is a memory-corruption flaw in Microsoft's Schannel (the Windows
// TLS stack). It cannot be confirmed remotely without attempting the exploit,
// so this check never reports a target as vulnerable. It rules a target out
// when the server shows it is not an affected Schannel build, and otherwise
// leaves it inconclusive for a patch-level review:
//
// * a TLS 1.3 handshake, or a negotiated suite that no affected Schannel build
//   implements (ChaCha20, Camellia, ARIA, CCM), means the TLS stack is not an
//   affected Schannel;
// * acceptance of a TLS 1.2 AES-GCM suite with RSA or DHE-RSA key exchange
//   (0x009C-0x009F), which Windows first shipped in the MS14-066 update
//   (KB2992611), means the server is either patched or not Schannel.
//
// This is the same evidence testssl.sh's `--winshock` check relies on.

use crate::Result;
use crate::constants::TLS_HANDSHAKE_TIMEOUT;
use crate::protocols::Protocol;
use crate::utils::network::Target;
use crate::vulnerabilities::cipher_probe::{CipherProbeOptions, CipherProbeStatus};
use std::net::SocketAddr;

mod result;

use result::WinshockIpVerdict;
pub use result::WinshockTestResult;

/// TLS 1.2 suites Windows first shipped with the MS14-066 update:
/// TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_GCM_SHA384,
/// TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 and TLS_DHE_RSA_WITH_AES_256_GCM_SHA384.
const MS14_066_SUITES: &[u16] = &[0x009c, 0x009d, 0x009e, 0x009f];

/// Cipher-name fragments of suites no Schannel build affected by MS14-066
/// implements.
const NON_SCHANNEL_CIPHER_MARKERS: &[&str] = &["CHACHA20", "CAMELLIA", "ARIA", "CCM"];

/// Winshock vulnerability tester
pub struct WinshockTester {
    target: Target,
    sni_hostname: Option<String>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
    test_all_ips: bool,
}

/// What a normal TLS handshake reveals about the server's TLS stack.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StackFingerprint {
    /// The handshake proved the stack is not an affected Schannel build.
    NotAffected(String),
    /// The handshake is consistent with Schannel (TLS 1.2 or older, a suite
    /// Schannel implements).
    SchannelCompatible(String),
    /// No handshake completed, so the stack could not be fingerprinted.
    HandshakeFailed,
}

impl WinshockTester {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            sni_hostname: None,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
            test_all_ips: false,
        }
    }

    /// Send this SNI name (`--sni-name`) instead of the target hostname.
    pub fn with_sni(mut self, sni_hostname: Option<String>) -> Self {
        self.sni_hostname = sni_hostname;
        self
    }

    /// Configure STARTTLS negotiation before each Winshock probe.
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

    /// Probe every resolved IP instead of only the first one.
    pub fn with_test_all_ips(mut self, test_all_ips: bool) -> Self {
        self.test_all_ips = test_all_ips;
        self
    }

    /// Test for Winshock vulnerability
    pub async fn test(&self) -> Result<WinshockTestResult> {
        let addrs = if self.test_all_ips {
            self.target.socket_addrs()
        } else {
            self.target.socket_addrs().into_iter().take(1).collect()
        };
        if addrs.is_empty() {
            return Err(crate::TlsError::NoSocketAddresses);
        }

        let mut verdicts = Vec::with_capacity(addrs.len());
        for addr in addrs {
            verdicts.push((addr.ip(), self.test_addr(addr).await?));
        }
        Ok(WinshockTestResult::from_ip_verdicts(verdicts))
    }

    async fn test_addr(&self, addr: SocketAddr) -> Result<WinshockIpVerdict> {
        let fingerprint = self.fingerprint(addr).await?;
        if let StackFingerprint::NotAffected(details) = fingerprint {
            return Ok(WinshockIpVerdict::NotVulnerable(details));
        }
        let ms14_066_suites = self.probe_ms14_066_suites(addr).await?;
        Ok(classify_ip(fingerprint, ms14_066_suites))
    }

    /// Complete a normal handshake and fingerprint the negotiated version and
    /// cipher suite.
    async fn fingerprint(&self, addr: SocketAddr) -> Result<StackFingerprint> {
        let stream = match crate::utils::network::connect_with_starttls_target(
            addr,
            TLS_HANDSHAKE_TIMEOUT,
            self.starttls,
            &self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await
        {
            Ok(stream) => stream,
            Err(error) => {
                log_fingerprint_connect_failed(&error);
                return Ok(StackFingerprint::HandshakeFailed);
            }
        };
        let std_stream =
            crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let task = crate::utils::task::spawn_blocking_with_current_span(move || {
            openssl_fingerprint(&hostname, use_sni, std_stream)
        })
        .await;
        map_fingerprint_task_result(task)
    }

    /// Probe the AES-GCM suites added by MS14-066 on this IP over TLS 1.2.
    async fn probe_ms14_066_suites(&self, addr: SocketAddr) -> Result<CipherProbeStatus> {
        let target = Target::with_ips(self.target.hostname.clone(), addr.port(), vec![addr.ip()])?;
        Ok(crate::vulnerabilities::cipher_probe::probe_any_suite(
            &target,
            MS14_066_SUITES,
            &[Protocol::TLS12],
            CipherProbeOptions {
                starttls: self.starttls,
                sni_override: self.sni_hostname.as_deref(),
                starttls_hostname: self.starttls_hostname.as_deref(),
                starttls_server_mode: self.starttls_server_mode,
                test_all_ips: false,
            },
        )
        .await)
    }
}

fn openssl_fingerprint(
    hostname: &str,
    use_sni: bool,
    stream: std::net::TcpStream,
) -> Result<StackFingerprint> {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};

    let mut builder = SslConnector::builder(SslMethod::tls())?;
    // Certificate validity is irrelevant to which version and suite the server
    // negotiates; a verifying connector would fail on bad-cert hosts.
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();
    match connector
        .configure()?
        .use_server_name_indication(use_sni)
        .connect(hostname, stream)
    {
        Ok(ssl_stream) => {
            let ssl = ssl_stream.ssl();
            let cipher = ssl
                .current_cipher()
                .map_or("unknown", |cipher| cipher.name());
            Ok(classify_negotiated(
                ssl.version2() == Some(SslVersion::TLS1_3),
                cipher,
            ))
        }
        Err(_) => {
            log_fingerprint_handshake_failed();
            Ok(StackFingerprint::HandshakeFailed)
        }
    }
}

fn log_fingerprint_connect_failed(error: &crate::TlsError) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "winshock.fingerprint.connect_failed", error_code = error.observability_code(), "Winshock fingerprint connection failed");
}

fn log_fingerprint_handshake_failed() {
    #[rustfmt::skip]
    tracing::debug!(event_name = "winshock.fingerprint.handshake_failed", error_type = "openssl::ssl::HandshakeError", "Winshock fingerprint handshake failed");
}

fn classify_negotiated(tls13: bool, cipher: &str) -> StackFingerprint {
    if tls13 {
        StackFingerprint::NotAffected(format!(
            "Not vulnerable - server negotiated TLS 1.3 ({cipher}), which no Schannel build affected by MS14-066 supports"
        ))
    } else if NON_SCHANNEL_CIPHER_MARKERS
        .iter()
        .any(|marker| cipher.contains(marker))
    {
        StackFingerprint::NotAffected(format!(
            "Not vulnerable - server negotiated {cipher}, a cipher suite no Schannel build affected by MS14-066 implements"
        ))
    } else {
        StackFingerprint::SchannelCompatible(cipher.to_string())
    }
}

fn classify_ip(
    fingerprint: StackFingerprint,
    ms14_066_suites: CipherProbeStatus,
) -> WinshockIpVerdict {
    match (fingerprint, ms14_066_suites) {
        (StackFingerprint::NotAffected(details), _) => WinshockIpVerdict::NotVulnerable(details),
        (_, CipherProbeStatus::Supported) => WinshockIpVerdict::NotVulnerable(
            "Not vulnerable - server accepts the TLS 1.2 AES-GCM cipher suites added by the MS14-066 update (patched Schannel or another TLS stack)".to_string(),
        ),
        (_, CipherProbeStatus::Inconclusive) => WinshockIpVerdict::Unknown(
            "Winshock test inconclusive - the probe for the cipher suites added by MS14-066 got no conclusive answer".to_string(),
        ),
        (StackFingerprint::SchannelCompatible(cipher), CipherProbeStatus::NotSupported) => {
            WinshockIpVerdict::Suspect(format!(
                "Winshock test inconclusive - Schannel-compatible handshake ({cipher}) without the cipher suites added by MS14-066; the Windows patch level cannot be confirmed remotely"
            ))
        }
        (StackFingerprint::HandshakeFailed, CipherProbeStatus::NotSupported) => {
            WinshockIpVerdict::Suspect(
                "Winshock test inconclusive - no TLS handshake completed to fingerprint the server and it rejected the cipher suites added by MS14-066".to_string(),
            )
        }
    }
}

fn map_fingerprint_task_result(
    result: std::result::Result<Result<StackFingerprint>, tokio::task::JoinError>,
) -> Result<StackFingerprint> {
    result.map_err(|error| {
        crate::TlsError::Other(format!("Winshock blocking task failed: {}", error))
    })?
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests;
