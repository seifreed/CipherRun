// Certificate chains a server serves per key type.
//
// A server can hold an RSA and an ECDSA (or EdDSA) certificate and pick one
// per handshake from the client's signature algorithms and, in TLS 1.2, its
// cipher suites' authentication (RFC 8446 §4.4.2.2, RFC 5246 §7.4.2). SSL
// Labs reports every chain a server serves (API v3 `certChains`), so a
// handshake offering only one key type's signature schemes and suites asks
// for that key type's certificate.

use crate::Result;
use crate::utils::network::Target;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion, StatusType};
use std::time::Duration;

/// Certificate key types a server may serve side by side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateKeyType {
    Rsa,
    Ecdsa,
    EdDsa,
}

impl CertificateKeyType {
    /// Every key type, in the order the probes run.
    pub const ALL: [CertificateKeyType; 3] = [
        CertificateKeyType::Rsa,
        CertificateKeyType::Ecdsa,
        CertificateKeyType::EdDsa,
    ];

    /// `RSA`, `ECDSA` or `EdDSA`.
    pub fn label(self) -> &'static str {
        match self {
            CertificateKeyType::Rsa => "RSA",
            CertificateKeyType::Ecdsa => "ECDSA",
            CertificateKeyType::EdDsa => "EdDSA",
        }
    }

    /// The key type of a public-key algorithm as `CertificateParser` names
    /// it (`rsaEncryption`, `rsassaPss`, `id-ecPublicKey`, `ed25519`,
    /// `ed448`); `None` for other keys (DSA, post-quantum, GOST).
    pub fn of_algorithm(algorithm: &str) -> Option<Self> {
        match algorithm {
            "rsaEncryption" | "rsassaPss" => Some(CertificateKeyType::Rsa),
            "id-ecPublicKey" => Some(CertificateKeyType::Ecdsa),
            "ed25519" | "ed448" => Some(CertificateKeyType::EdDsa),
            _ => None,
        }
    }

    /// The signature schemes that only this key type can produce.
    fn sigalgs(self) -> &'static str {
        match self {
            CertificateKeyType::Rsa => {
                "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:rsa_pkcs1_sha1"
            }
            CertificateKeyType::Ecdsa => {
                "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1"
            }
            CertificateKeyType::EdDsa => "ed25519:ed448",
        }
    }

    /// TLS 1.0-1.2 suites authenticated by this key type (EdDSA signs the
    /// ECDSA suites, RFC 8422 §5.1.1).
    fn cipher_list(self) -> &'static str {
        match self {
            CertificateKeyType::Rsa => "aRSA:@SECLEVEL=0",
            CertificateKeyType::Ecdsa | CertificateKeyType::EdDsa => "aECDSA:@SECLEVEL=0",
        }
    }
}

/// What one key-type handshake returned.
#[derive(Debug, Clone)]
pub struct KeyTypeChain {
    /// DER of every certificate the server sent, leaf first.
    pub ders: Vec<Vec<u8>>,
    /// The stapled OCSP response, when the server sent one.
    pub staple: Option<Vec<u8>>,
}

/// Connection settings of the key-type handshakes (the scan's SNI and
/// STARTTLS settings; the proxy comes from the shared connector).
#[derive(Debug, Clone)]
pub(crate) struct KeyTypeProbe {
    pub target: Target,
    /// SNI override (`--sni-name`); `None` sends the target hostname.
    pub sni: Option<String>,
    pub starttls: Option<crate::starttls::StarttlsProtocol>,
    pub starttls_hostname: Option<String>,
    pub starttls_server_mode: bool,
    pub timeout: Duration,
}

impl KeyTypeProbe {
    /// The chain the server serves to a client offering only `key_type`'s
    /// signature schemes and suites; `None` when it completes no such
    /// handshake (it holds no certificate of that type). A server that
    /// refuses the TLS 1.3 handshake is asked again over TLS 1.2: some
    /// (Imperva) serve their RSA certificate only to TLS 1.2 clients.
    pub(crate) async fn fetch(&self, key_type: CertificateKeyType) -> Result<Option<KeyTypeChain>> {
        match self.handshake(key_type, None).await? {
            Some(chain) => Ok(Some(chain)),
            None => self.handshake(key_type, Some(SslVersion::TLS1_2)).await,
        }
    }

    /// One handshake offering only `key_type`, up to `max_version` (`None`:
    /// every version OpenSSL supports). A handshake the server (or a
    /// connection limiter) reset runs again while the backend throttles this
    /// client (see `crate::utils::backend_pacer`); a reset or silence it
    /// keeps is an error, since it does not show the server lacks the key
    /// type.
    async fn handshake(
        &self,
        key_type: CertificateKeyType,
        max_version: Option<SslVersion>,
    ) -> Result<Option<KeyTypeChain>> {
        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;
        crate::utils::backend_pacer::retry_resets(
            addr,
            crate::utils::backend_pacer::error_run,
            || self.handshake_once(addr, key_type, max_version),
        )
        .await
    }

    async fn handshake_once(
        &self,
        addr: std::net::SocketAddr,
        key_type: CertificateKeyType,
        max_version: Option<SslVersion>,
    ) -> Result<Option<KeyTypeChain>> {
        let starttls_hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());
        let stream = crate::utils::network::connect_with_starttls(
            addr,
            self.timeout,
            self.starttls,
            &starttls_hostname,
            self.starttls_server_mode,
        )
        .await?;
        let std_stream = crate::utils::network::into_blocking_std_stream(stream, self.timeout)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni.as_deref(),
        );
        let timeout = self.timeout;
        let task = crate::utils::task::spawn_blocking_with_current_span(
            move || -> Result<Option<KeyTypeChain>> {
                let mut builder = SslConnector::builder(SslMethod::tls())?;
                // The chain is judged by the validator; a verifying connector
                // would stop at the certificates worth reporting.
                builder.set_verify(SslVerifyMode::NONE);
                crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
                builder.set_cipher_list(key_type.cipher_list())?;
                builder.set_sigalgs_list(key_type.sigalgs())?;
                builder.set_max_proto_version(max_version)?;
                let mut ssl = builder
                    .build()
                    .configure()?
                    .verify_hostname(false)
                    .use_server_name_indication(use_sni)
                    .into_ssl(&hostname)?;
                ssl.set_status_type(StatusType::OCSP)?;
                let stream = match ssl.connect(std_stream) {
                    Ok(stream) => stream,
                    Err(error) => {
                        if let Some(failure) = transport_failure(&error, timeout) {
                            return Err(failure);
                        }
                        #[rustfmt::skip]
                        tracing::debug!(event_name = "certificate.key_type.no_chain", key_type = key_type.label(), max_version = ?max_version, error = %error, "Server completed no handshake for this certificate key type");
                        return Ok(None);
                    }
                };
                let ders = stream.ssl().peer_cert_chain().map(chain_ders).transpose()?;
                Ok(ders.map(|ders| KeyTypeChain {
                    ders,
                    staple: stream.ssl().ocsp_status().map(<[u8]>::to_vec),
                }))
            },
        );
        task.await.map_err(task_failed)?
    }
}

/// A handshake the server reset or never answered: the transport failed,
/// which says nothing about the certificates it holds.
fn transport_failure(
    error: &openssl::ssl::HandshakeError<std::net::TcpStream>,
    timeout: Duration,
) -> Option<crate::TlsError> {
    if matches!(error, openssl::ssl::HandshakeError::WouldBlock(_)) {
        return Some(crate::TlsError::Timeout {
            duration: Some(timeout),
        });
    }
    crate::utils::backend_pacer::handshake_reset(error)
}

/// The DER encoding of each certificate of a peer chain, leaf first.
pub(crate) fn chain_ders(
    stack: &openssl::stack::StackRef<openssl::x509::X509>,
) -> std::result::Result<Vec<Vec<u8>>, openssl::error::ErrorStack> {
    stack.iter().map(openssl::x509::X509Ref::to_der).collect()
}

fn task_failed(error: tokio::task::JoinError) -> crate::TlsError {
    crate::TlsError::Other(format!("certificate key type probe task failed: {error}"))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "key_type_probe_tests.rs"]
pub(crate) mod tests;
