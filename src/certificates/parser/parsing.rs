use crate::Result;
use crate::utils::mtls::MtlsConfig;
use crate::utils::network::Target;
use std::time::Duration;
use tokio::time::timeout;
use tracing::debug;
use x509_parser::der_parser::oid::Oid;
use x509_parser::prelude::*;

use super::{CertificateChain, CertificateInfo};

/// NIST CSOR post-quantum algorithm OIDs (FIPS 203/204/205) with the names
/// OpenSSL prints, then the composite ML-DSA OIDs with their RFC names. The OID registry predates them, so without this table the
/// certificate shows `2.16.840.1.101.3.4.3.18` instead of `ML-DSA-65`. The
/// same OID names a key and the signatures it makes.
const PQC_ALGORITHM_NAMES: &[(&str, &str)] = &[
    ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
    ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
    ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
    ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s"),
    ("2.16.840.1.101.3.4.3.21", "SLH-DSA-SHA2-128f"),
    ("2.16.840.1.101.3.4.3.22", "SLH-DSA-SHA2-192s"),
    ("2.16.840.1.101.3.4.3.23", "SLH-DSA-SHA2-192f"),
    ("2.16.840.1.101.3.4.3.24", "SLH-DSA-SHA2-256s"),
    ("2.16.840.1.101.3.4.3.25", "SLH-DSA-SHA2-256f"),
    ("2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s"),
    ("2.16.840.1.101.3.4.3.27", "SLH-DSA-SHAKE-128f"),
    ("2.16.840.1.101.3.4.3.28", "SLH-DSA-SHAKE-192s"),
    ("2.16.840.1.101.3.4.3.29", "SLH-DSA-SHAKE-192f"),
    ("2.16.840.1.101.3.4.3.30", "SLH-DSA-SHAKE-256s"),
    ("2.16.840.1.101.3.4.3.31", "SLH-DSA-SHAKE-256f"),
    ("2.16.840.1.101.3.4.3.32", "HASH-ML-DSA-44-WITH-SHA512"),
    ("2.16.840.1.101.3.4.3.33", "HASH-ML-DSA-65-WITH-SHA512"),
    ("2.16.840.1.101.3.4.3.34", "HASH-ML-DSA-87-WITH-SHA512"),
    ("2.16.840.1.101.3.4.3.35", "SLH-DSA-SHA2-128s-WITH-SHA256"),
    ("2.16.840.1.101.3.4.3.36", "SLH-DSA-SHA2-128f-WITH-SHA256"),
    ("2.16.840.1.101.3.4.3.37", "SLH-DSA-SHA2-192s-WITH-SHA512"),
    ("2.16.840.1.101.3.4.3.38", "SLH-DSA-SHA2-192f-WITH-SHA512"),
    ("2.16.840.1.101.3.4.3.39", "SLH-DSA-SHA2-256s-WITH-SHA512"),
    ("2.16.840.1.101.3.4.3.40", "SLH-DSA-SHA2-256f-WITH-SHA512"),
    (
        "2.16.840.1.101.3.4.3.41",
        "SLH-DSA-SHAKE-128s-WITH-SHAKE128",
    ),
    (
        "2.16.840.1.101.3.4.3.42",
        "SLH-DSA-SHAKE-128f-WITH-SHAKE128",
    ),
    (
        "2.16.840.1.101.3.4.3.43",
        "SLH-DSA-SHAKE-192s-WITH-SHAKE256",
    ),
    (
        "2.16.840.1.101.3.4.3.44",
        "SLH-DSA-SHAKE-192f-WITH-SHAKE256",
    ),
    (
        "2.16.840.1.101.3.4.3.45",
        "SLH-DSA-SHAKE-256s-WITH-SHAKE256",
    ),
    (
        "2.16.840.1.101.3.4.3.46",
        "SLH-DSA-SHAKE-256f-WITH-SHAKE256",
    ),
    ("2.16.840.1.101.3.4.4.1", "ML-KEM-512"),
    ("2.16.840.1.101.3.4.4.2", "ML-KEM-768"),
    ("2.16.840.1.101.3.4.4.3", "ML-KEM-1024"),
    // Composite ML-DSA (RFC 10073, draft-ietf-lamps-pq-composite-sigs): the
    // names drop the draft's `id-` prefix.
    ("1.3.6.1.5.5.7.6.37", "MLDSA44-RSA2048-PSS-SHA256"),
    ("1.3.6.1.5.5.7.6.38", "MLDSA44-RSA2048-PKCS15-SHA256"),
    ("1.3.6.1.5.5.7.6.39", "MLDSA44-Ed25519-SHA512"),
    ("1.3.6.1.5.5.7.6.40", "MLDSA44-ECDSA-P256-SHA256"),
    ("1.3.6.1.5.5.7.6.41", "MLDSA65-RSA3072-PSS-SHA512"),
    ("1.3.6.1.5.5.7.6.42", "MLDSA65-RSA3072-PKCS15-SHA512"),
    ("1.3.6.1.5.5.7.6.43", "MLDSA65-RSA4096-PSS-SHA512"),
    ("1.3.6.1.5.5.7.6.44", "MLDSA65-RSA4096-PKCS15-SHA512"),
    ("1.3.6.1.5.5.7.6.45", "MLDSA65-ECDSA-P256-SHA512"),
    ("1.3.6.1.5.5.7.6.46", "MLDSA65-ECDSA-P384-SHA512"),
    ("1.3.6.1.5.5.7.6.47", "MLDSA65-ECDSA-brainpoolP256r1-SHA512"),
    ("1.3.6.1.5.5.7.6.48", "MLDSA65-Ed25519-SHA512"),
    ("1.3.6.1.5.5.7.6.49", "MLDSA87-ECDSA-P384-SHA512"),
    ("1.3.6.1.5.5.7.6.50", "MLDSA87-ECDSA-brainpoolP384r1-SHA512"),
    ("1.3.6.1.5.5.7.6.51", "MLDSA87-Ed448-SHAKE256"),
    ("1.3.6.1.5.5.7.6.52", "MLDSA87-RSA3072-PSS-SHA512"),
    ("1.3.6.1.5.5.7.6.53", "MLDSA87-RSA4096-PSS-SHA512"),
    ("1.3.6.1.5.5.7.6.54", "MLDSA87-ECDSA-P521-SHA512"),
];

/// OpenSSL's names for the classical signatures of the NIST sigAlgs arc
/// (2.16.840.1.101.3.4.3, CSOR; FIPS 186 DSA with SHA-2, and DSA, ECDSA and
/// RSA PKCS #1 v1.5 with SHA-3, RFC 5758 and RFC 9688), which the OID
/// registry does not know: a DSA-SHA256 certificate showed its signature as
/// `2.16.840.1.101.3.4.3.2`, and no `sha256` allow-list entry matched it.
const NIST_SIGNATURE_NAMES: &[(&str, &str)] = &[
    ("2.16.840.1.101.3.4.3.1", "dsa_with_SHA224"),
    ("2.16.840.1.101.3.4.3.2", "dsa_with_SHA256"),
    ("2.16.840.1.101.3.4.3.3", "dsa_with_SHA384"),
    ("2.16.840.1.101.3.4.3.4", "dsa_with_SHA512"),
    ("2.16.840.1.101.3.4.3.5", "dsa_with_SHA3-224"),
    ("2.16.840.1.101.3.4.3.6", "dsa_with_SHA3-256"),
    ("2.16.840.1.101.3.4.3.7", "dsa_with_SHA3-384"),
    ("2.16.840.1.101.3.4.3.8", "dsa_with_SHA3-512"),
    ("2.16.840.1.101.3.4.3.9", "ecdsa_with_SHA3-224"),
    ("2.16.840.1.101.3.4.3.10", "ecdsa_with_SHA3-256"),
    ("2.16.840.1.101.3.4.3.11", "ecdsa_with_SHA3-384"),
    ("2.16.840.1.101.3.4.3.12", "ecdsa_with_SHA3-512"),
    ("2.16.840.1.101.3.4.3.13", "RSA-SHA3-224"),
    ("2.16.840.1.101.3.4.3.14", "RSA-SHA3-256"),
    ("2.16.840.1.101.3.4.3.15", "RSA-SHA3-384"),
    ("2.16.840.1.101.3.4.3.16", "RSA-SHA3-512"),
];

/// Name of a NIST post-quantum algorithm OID, if it is one.
pub(super) fn pqc_algorithm_name(oid: &str) -> Option<&'static str> {
    PQC_ALGORITHM_NAMES
        .iter()
        .find(|(known, _)| *known == oid)
        .map(|(_, name)| *name)
}

fn require_peer_certificates<'a>(
    certificates: Option<&'a [rustls_pki_types::CertificateDer<'static>]>,
) -> Result<&'a [rustls_pki_types::CertificateDer<'static>]> {
    certificates
        .ok_or_else(|| crate::error::TlsError::Other("No certificates received from server".into()))
}

pub(crate) fn leaf_certificate_from_chain(chain: CertificateChain) -> Result<CertificateInfo> {
    chain
        .certificates
        .into_iter()
        .next()
        .ok_or_else(|| crate::error::TlsError::Other("No certificates in chain".into()))
}

/// Map a certificate's signature algorithm to a stable, human-readable name.
///
/// x509-parser exposes the algorithm as a numeric OID (e.g.
/// `1.2.840.10045.4.3.2`), but compliance and policy rules match against
/// algorithm names (`ecdsa-with-SHA256`, `sha256WithRSAEncryption`, ...).
/// Resolve post-quantum OIDs and then the OID short name via the registry,
/// falling back to the numeric OID for algorithms neither knows.
///
/// RSASSA-PSS carries its hash in the algorithm parameters, so its name
/// includes that hash (`rsassa-pss-sha256`): rules that allow `sha256` or deny
/// `sha1` then judge a PSS signature by the hash it actually uses.
fn signature_algorithm_name(cert: &X509Certificate) -> String {
    let oid = &cert.signature_algorithm.algorithm;
    let id = oid.to_id_string();
    if let Some(name) = pqc_algorithm_name(&id).or_else(|| {
        NIST_SIGNATURE_NAMES
            .iter()
            .find(|(known, _)| *known == id)
            .map(|(_, name)| *name)
    }) {
        return name.to_string();
    }
    if *oid == oid_registry::OID_PKCS1_RSASSAPSS {
        return rsassa_pss_signature_name(&cert.signature_algorithm);
    }
    oid_short_name(oid)
}

fn oid_short_name(oid: &Oid) -> String {
    oid2sn(oid, oid_registry())
        .map(|sn| sn.to_string())
        .unwrap_or_else(|_| oid.to_string())
}

/// `rsassa-pss-<hash>` from the RSASSA-PSS parameters (an absent hash is
/// SHA-1, RFC 4055 §3.1). Parameters that do not parse leave the hash unknown:
/// the bare `rsassa-pss` then matches no hash-based allow-list entry.
fn rsassa_pss_signature_name(algorithm: &AlgorithmIdentifier) -> String {
    use x509_parser::signature_algorithm::SignatureAlgorithm;
    match SignatureAlgorithm::try_from(algorithm) {
        Ok(SignatureAlgorithm::RSASSA_PSS(params)) => {
            format!(
                "rsassa-pss-{}",
                hash_algorithm_name(params.hash_algorithm_oid())
            )
        }
        _ => {
            log_pss_params_unparsed();
            "rsassa-pss".to_string()
        }
    }
}

fn log_pss_params_unparsed() {
    #[rustfmt::skip]
    tracing::warn!(event_name = "certificate.signature.pss_params_unparsed", error_type = "x509_parse", outcome = "hash_unknown", "RSASSA-PSS signature parameters could not be parsed; signature hash unknown");
}

/// Hash names as rules spell them (`sha1`, `sha256`, ...): the registry calls
/// SHA-1 `id-SHA1`.
fn hash_algorithm_name(oid: &Oid) -> String {
    if *oid == oid_registry::OID_HASH_SHA1 {
        return "sha1".to_string();
    }
    oid_short_name(oid)
}

/// Certificate parser
pub struct CertificateParser {
    target: Target,
    connect_timeout: Duration,
    read_timeout: Duration,
    mtls_config: Option<MtlsConfig>,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_server_mode: bool,
    starttls_hostname: Option<String>,
}

impl CertificateParser {
    /// Build the TLS server name for a target hostname.
    ///
    /// This accepts DNS names and raw IP literals. IP targets are converted to
    /// `ServerName::IpAddress`, which avoids treating them as invalid DNS
    /// names during certificate fetches.
    fn server_name_for_hostname(hostname: &str) -> Result<rustls_pki_types::ServerName<'static>> {
        crate::utils::network::server_name_for_hostname(hostname)
    }

    /// Create new certificate parser
    pub fn new(target: Target) -> Self {
        Self {
            target,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(5),
            mtls_config: None,
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
        }
    }

    /// Create new certificate parser with mTLS configuration
    pub fn with_mtls(target: Target, mtls_config: MtlsConfig) -> Self {
        Self {
            target,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(5),
            mtls_config: Some(mtls_config),
            starttls: None,
            starttls_server_mode: false,
            starttls_hostname: None,
        }
    }

    /// Configure STARTTLS negotiation before the TLS handshake.
    ///
    /// Required for plaintext-first services (SMTP/IMAP/POP3/FTP/XMPP/…) that
    /// upgrade to TLS via a STARTTLS command. Without this the rustls handshake
    /// is sent against the plaintext greeting and fails with an
    /// `InvalidContentType` record error, so no certificate chain is retrieved.
    pub fn with_starttls(
        mut self,
        protocol: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
    ) -> Self {
        self.starttls = protocol;
        self.starttls_hostname = hostname;
        self
    }

    /// Bound the TCP connect and the TLS handshake (default 10 s and 5 s).
    pub fn with_timeouts(mut self, connect_timeout: Duration, read_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.read_timeout = read_timeout;
        self
    }

    pub fn with_starttls_hostname(mut self, hostname: Option<String>) -> Self {
        self.starttls_hostname = hostname;
        self
    }

    pub fn with_starttls_server_mode(mut self, server_mode: bool) -> Self {
        self.starttls_server_mode = server_mode;
        self
    }

    fn starttls_hostname(&self) -> &str {
        self.starttls_hostname
            .as_deref()
            .unwrap_or(&self.target.hostname)
    }

    /// Get certificate chain from server
    pub async fn get_certificate_chain(&self) -> Result<CertificateChain> {
        // Use rustls to get the certificate chain
        use std::sync::Arc;
        use tokio_rustls::TlsConnector;

        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;

        // Connect TCP
        let mut stream =
            crate::utils::network::connect_with_timeout(addr, self.connect_timeout, None).await?;

        // For plaintext-first services, upgrade the connection via STARTTLS
        // before the TLS handshake; otherwise rustls speaks TLS to the
        // plaintext greeting and aborts with an InvalidContentType error.
        if let Some(starttls_proto) = self.starttls {
            let negotiator = crate::starttls::protocols::get_negotiator(
                starttls_proto,
                self.starttls_hostname().to_string(),
                self.starttls_server_mode,
            );
            crate::starttls::protocols::negotiate_starttls_paced(
                addr,
                negotiator.as_ref(),
                &mut stream,
                self.read_timeout,
            )
            .await
            .map_err(|e| crate::TlsError::StarttlsError {
                protocol: starttls_proto.to_string(),
                details: format!("STARTTLS negotiation failed before certificate fetch: {e}"),
            })?;
        }

        // Build TLS connector with or without client auth.
        //
        // Server-certificate verification is intentionally disabled here: a
        // scanner must retrieve chains from servers with expired, self-signed,
        // untrusted, or hostname-mismatched certificates (a verifying client
        // would abort the handshake and produce no report). The retrieved
        // chain is assessed separately by `certificates::validator`. The
        // post-quantum groups are offered after the classical ones: a server
        // accepting only ML-KEM768 or X25519MLKEM768 refuses a classical-only
        // hello, and its certificate would go unanalysed.
        let connector = if let Some(ref mtls_config) = self.mtls_config {
            // Use mTLS configuration
            mtls_config.build_tls_connector()?
        } else {
            TlsConnector::from(Arc::new(
                crate::utils::insecure_tls::insecure_post_quantum_client_config()?,
            ))
        };

        // Connect with TLS
        let domain = Self::server_name_for_hostname(&self.target.hostname)?;

        let tls_stream = timeout(self.read_timeout, connector.connect(domain, stream)).await??;

        // Get peer certificates
        let (_io, connection) = tls_stream.into_inner();
        let certs = require_peer_certificates(connection.peer_certificates())?;

        // Limit certificate chain size to prevent DoS and potential bypass attacks
        // A chain with >100 certs could hide a malicious cert after 99 valid ones
        const MAX_CERT_CHAIN_LENGTH: usize = 100;
        if certs.len() > MAX_CERT_CHAIN_LENGTH {
            return Err(crate::error::TlsError::CertificateError(
                crate::error::CertificateValidationError::InvalidChain {
                    reason: format!(
                        "Certificate chain too long ({} certs), maximum allowed is {}. This could indicate a malicious server attempting to bypass validation.",
                        certs.len(),
                        MAX_CERT_CHAIN_LENGTH
                    ),
                },
            ));
        }

        let certs_to_process = certs.iter();
        let mut parsed_certs = Vec::new();

        for cert_der in certs_to_process {
            let cert_info = Self::parse_certificate(cert_der)?;
            parsed_certs.push(cert_info);
        }

        // Calculate total chain size in bytes (sum of all DER-encoded certificate sizes)
        let chain_size_bytes: usize = parsed_certs.iter().map(|c| c.der_bytes.len()).sum();

        Ok(CertificateChain {
            chain_length: parsed_certs.len(),
            chain_size_bytes,
            certificates: parsed_certs,
        })
    }

    /// Parse a single certificate from DER bytes
    pub fn parse_certificate(der_bytes: &[u8]) -> Result<CertificateInfo> {
        let (rest, cert) = X509Certificate::from_der(der_bytes).map_err(|e| {
            crate::error::TlsError::ParseError {
                message: format!("Failed to parse certificate: {:?}", e),
            }
        })?;
        if !rest.is_empty() {
            return Err(crate::error::TlsError::ParseError {
                message: "Certificate DER contains trailing bytes".to_string(),
            });
        }

        // Extract Subject Alternative Names
        let mut san = Vec::new();
        if let Some(ext) = cert
            .get_extension_unique(&oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME)
            .map_err(|error| crate::CertificateValidationError::ParseError {
                details: format!("Invalid subject alternative name extension: {error}"),
            })?
        {
            match ext.parsed_extension() {
                ParsedExtension::SubjectAlternativeName(san_gen) => {
                    for name in &san_gen.general_names {
                        match name {
                            GeneralName::DNSName(dns) => {
                                san.push(super::extraction::escape_control_chars(dns));
                            }
                            GeneralName::IPAddress(ip) => {
                                let addr_str = match ip.len() {
                                    4 => std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])
                                        .to_string(),
                                    16 => {
                                        let mut arr = [0u8; 16];
                                        arr.copy_from_slice(ip);
                                        format!("{}", std::net::Ipv6Addr::from(arr))
                                    }
                                    _ => {
                                        return Err(
                                            crate::CertificateValidationError::ParseError {
                                                details: format!(
                                                    "Invalid subject alternative name extension: IP address SAN has {} bytes, expected 4 or 16",
                                                    ip.len()
                                                ),
                                            }
                                            .into(),
                                        );
                                    }
                                };
                                san.push(addr_str);
                            }
                            _ => {
                                #[rustfmt::skip]
                                debug!(event_name = "certificate.san.skipped", reason = "unsupported_name_type", "Skipping unsupported subject alternative name type");
                            }
                        }
                    }
                }
                other => {
                    return Err(crate::CertificateValidationError::ParseError {
                        details: format!("Invalid subject alternative name extension: {other:?}"),
                    }
                    .into());
                }
            }
        }

        // Extract Key Usage
        let mut key_usage = Vec::new();
        if let Some(ext) = cert
            .get_extension_unique(&oid_registry::OID_X509_EXT_KEY_USAGE)
            .map_err(|error| crate::CertificateValidationError::ParseError {
                details: format!("Invalid key usage extension: {error}"),
            })?
        {
            match ext.parsed_extension() {
                ParsedExtension::KeyUsage(ku) => {
                    // Record every RFC 5280 §4.2.1.3 bit. A list limited to a few
                    // bits reads as "no keyUsage extension" for a CA whose usage
                    // is e.g. cRLSign only, which hides that it may not sign
                    // certificates (see `key_usage_forbids_cert_signing`).
                    key_usage.extend(
                        [
                            (ku.digital_signature(), "Digital Signature"),
                            (ku.non_repudiation(), "Non Repudiation"),
                            (ku.key_encipherment(), "Key Encipherment"),
                            (ku.data_encipherment(), "Data Encipherment"),
                            (ku.key_agreement(), "Key Agreement"),
                            (ku.key_cert_sign(), "Certificate Sign"),
                            (ku.crl_sign(), "CRL Sign"),
                            (ku.encipher_only(), "Encipher Only"),
                            (ku.decipher_only(), "Decipher Only"),
                        ]
                        .into_iter()
                        .filter(|(enabled, _)| *enabled)
                        .map(|(_, usage)| usage.to_string()),
                    );
                }
                other => {
                    return Err(crate::CertificateValidationError::ParseError {
                        details: format!("Invalid key usage extension: {other:?}"),
                    }
                    .into());
                }
            }
        }

        // Extract Extended Key Usage
        let mut extended_key_usage = Vec::new();
        if let Some(ext) = cert
            .get_extension_unique(&oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE)
            .map_err(|error| crate::CertificateValidationError::ParseError {
                details: format!("Invalid extended key usage extension: {error}"),
            })?
        {
            match ext.parsed_extension() {
                ParsedExtension::ExtendedKeyUsage(eku) => {
                    // x509-parser decodes the well-known EKU purposes into dedicated
                    // boolean fields; only genuinely unrecognized OIDs land in `other`.
                    // Reading the booleans is therefore the only reliable way to report
                    // Code Signing / Email Protection / Time Stamping / OCSP Signing.
                    extended_key_usage.extend(
                        [
                            (eku.any, "Any"),
                            (eku.server_auth, "Server Authentication"),
                            (eku.client_auth, "Client Authentication"),
                            (eku.code_signing, "Code Signing"),
                            (eku.email_protection, "Email Protection"),
                            (eku.time_stamping, "Time Stamping"),
                            (eku.ocsp_signing, "OCSP Signing"),
                        ]
                        .into_iter()
                        .filter(|(enabled, _)| *enabled)
                        .map(|(_, usage)| usage.to_string()),
                    );
                    for oid in eku.other.iter() {
                        extended_key_usage.push(format!("Unknown ({})", oid));
                    }
                }
                other => {
                    return Err(crate::CertificateValidationError::ParseError {
                        details: format!("Invalid extended key usage extension: {other:?}"),
                    }
                    .into());
                }
            }
        }

        // Check if CA certificate
        let mut is_ca = false;
        for ext in cert.extensions() {
            if ext.oid.to_id_string() != "2.5.29.19" {
                continue;
            }
            match ext.parsed_extension() {
                ParsedExtension::BasicConstraints(basic_constraints) => {
                    is_ca = basic_constraints.ca;
                }
                other => {
                    return Err(crate::CertificateValidationError::ParseError {
                        details: format!("Invalid basic constraints extension: {other:?}"),
                    }
                    .into());
                }
            }
        }

        let public_key_algorithm = super::public_key::public_key_algorithm_name(cert.public_key());
        let public_key_family = super::PublicKeyFamily::of(&public_key_algorithm);
        let public_key_size = super::public_key::public_key_size(cert.public_key());

        // Check for Extended Validation (EV) certificate
        let (extended_validation, ev_oids) = super::extraction::check_extended_validation(&cert)?;

        // Calculate Pin SHA256 (HPKP) for the certificate's public key
        // Extract RSA public key exponent if the key is RSA
        let rsa_key = super::public_key::rsa_public_key(cert.public_key(), public_key_family);
        let rsa_exponent = super::extraction::extract_rsa_exponent(rsa_key.as_ref())?;

        // Calculate certificate fingerprint SHA256
        // This is the SHA256 hash of the entire DER-encoded certificate
        let fingerprint_sha256 = super::fingerprints::calculate_fingerprint_sha256(der_bytes)?;
        // This is used for HTTP Public Key Pinning per RFC 7469
        let pin_sha256 = Some(super::fingerprints::calculate_pin_sha256(
            cert.public_key(),
        )?);

        // Calculate expiry countdown
        let not_after_str = cert.validity().not_after.to_string();
        let expiry_countdown = super::fingerprints::format_expiry_countdown(&not_after_str);

        // Check for Debian weak key (CVE-2008-0166)
        let debian_weak_key = super::checks::check_debian_weak_key(rsa_key.as_ref());

        // Extract AIA URL (CA Issuers URL for intermediate cert download)
        let aia_url = super::extraction::extract_aia_url(&cert)?;

        // Check for Certificate Transparency (SCT extension)
        let certificate_transparency = super::checks::check_certificate_transparency(&cert)?;

        Ok(CertificateInfo {
            subject: super::extraction::escape_control_chars(&cert.subject().to_string()),
            issuer: super::extraction::escape_control_chars(&cert.issuer().to_string()),
            serial_number: format!("{:x}", cert.serial),
            not_before: cert.validity().not_before.to_string(),
            not_after: not_after_str,
            expiry_countdown,
            signature_algorithm: signature_algorithm_name(&cert),
            public_key_algorithm,
            public_key_size,
            rsa_exponent,
            san,
            is_ca,
            key_usage,
            extended_key_usage,
            extended_validation,
            ev_oids,
            pin_sha256,
            fingerprint_sha256,
            debian_weak_key,
            aia_url,
            certificate_transparency,
            der_bytes: der_bytes.to_vec(),
        })
    }

    /// Get leaf certificate (first in chain)
    pub async fn get_leaf_certificate(&self) -> Result<CertificateInfo> {
        leaf_certificate_from_chain(self.get_certificate_chain().await?)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::revocation::{
        cert_with_raw_extension_der, cert_with_raw_extensions_der,
    };
    use crate::utils::test_support::example_com_loopback_target;

    fn certificate_with_public_key(
        public_key: &openssl::pkey::PKey<openssl::pkey::Private>,
        signing_key: &openssl::pkey::PKey<openssl::pkey::Private>,
        digest: openssl::hash::MessageDigest,
    ) -> Vec<u8> {
        use openssl::asn1::Asn1Time;
        use openssl::x509::{X509Builder, X509NameBuilder};

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "algorithm.example.com")
            .unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(public_key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(signing_key, digest).unwrap();
        builder.build().to_der().unwrap()
    }

    async fn local_tls_parser() -> (CertificateParser, tokio::task::JoinHandle<()>) {
        use tokio::net::TcpListener;

        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = local_tls_acceptor();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await.unwrap();
        });

        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        (CertificateParser::new(target), server)
    }

    fn local_tls_acceptor() -> tokio_rustls::TlsAcceptor {
        use tokio_rustls::TlsAcceptor;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        TlsAcceptor::from(std::sync::Arc::new(config))
    }

    /// A TLS 1.3 listener whose only key exchange group is ML-KEM-768
    /// (OpenSSL `s_server -groups MLKEM768`), answering one handshake.
    async fn ml_kem_only_server(
        client_root: Option<rustls_pki_types::CertificateDer<'static>>,
    ) -> (Target, tokio::task::JoinHandle<Option<rustls::NamedGroup>>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::MLKEM768];
        let provider = std::sync::Arc::new(provider);
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap();
        let builder = if let Some(root) = client_root {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root).unwrap();
            builder.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder_with_provider(
                    std::sync::Arc::new(roots),
                    provider,
                )
                .build()
                .unwrap(),
            )
        } else {
            builder.with_no_client_auth()
        };
        let config = builder
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.ok()?;
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name())
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        (target, server)
    }

    /// Regression: the certificate fetch offered only the classical groups,
    /// so a server accepting only ML-KEM-768 refused it with
    /// handshake_failure and the certificate phase failed. The fetch now
    /// offers the post-quantum groups too, with and without mTLS.
    #[tokio::test]
    async fn fetches_the_chain_from_a_server_accepting_only_ml_kem_768() {
        let (target, server) = ml_kem_only_server(None).await;
        let chain = CertificateParser::new(target)
            .get_certificate_chain()
            .await
            .expect("the fetch should negotiate ML-KEM-768");
        assert_eq!(chain.chain_length, 1);
        assert_eq!(server.await.unwrap(), Some(rustls::NamedGroup::MLKEM768));

        let identity = rcgen::generate_simple_self_signed(vec!["client".to_string()]).unwrap();
        let (target, server) = ml_kem_only_server(Some(identity.cert.der().clone())).await;
        let config = MtlsConfig {
            cert_chain: vec![identity.cert.der().clone()],
            private_key: rustls_pki_types::PrivateKeyDer::Pkcs8(
                rustls_pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der()),
            ),
        };
        let chain = CertificateParser::with_mtls(target, config)
            .get_certificate_chain()
            .await
            .expect("the mTLS fetch should negotiate ML-KEM-768");
        assert_eq!(chain.chain_length, 1);
        assert_eq!(server.await.unwrap(), Some(rustls::NamedGroup::MLKEM768));
    }

    async fn local_smtp_starttls_parser() -> (CertificateParser, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let _ = crate::utils::rustls_provider::install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = local_tls_acceptor();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"220 localhost ESMTP ready\r\n")
                .await
                .unwrap();

            let mut command = [0; 256];
            let _ = stream.read(&mut command).await.unwrap();
            stream
                .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                .await
                .unwrap();

            let _ = stream.read(&mut command).await.unwrap();
            stream
                .write_all(b"220 Ready to start TLS\r\n")
                .await
                .unwrap();
            acceptor.accept(stream).await.unwrap();
        });

        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        (
            CertificateParser::new(target).with_starttls(
                Some(crate::starttls::StarttlsProtocol::SMTP),
                Some("localhost".to_string()),
            ),
            server,
        )
    }

    #[test]
    fn test_starttls_hostname_prefers_override() {
        let parser = CertificateParser::new(example_com_loopback_target(443))
            .with_starttls_hostname(Some("xmpp.example.com".to_string()));
        assert_eq!(parser.starttls_hostname(), "xmpp.example.com");
    }

    #[test]
    fn test_starttls_hostname_falls_back_to_target() {
        let parser = CertificateParser::new(example_com_loopback_target(443));
        assert_eq!(parser.starttls_hostname(), "example.com");
    }

    #[test]
    fn test_starttls_builder_configures_protocol_host_and_server_mode() {
        let parser = CertificateParser::new(example_com_loopback_target(443))
            .with_starttls(
                Some(crate::starttls::StarttlsProtocol::SMTP),
                Some("smtp.example.com".to_string()),
            )
            .with_starttls_server_mode(true);

        assert_eq!(
            parser.starttls,
            Some(crate::starttls::StarttlsProtocol::SMTP)
        );
        assert_eq!(parser.starttls_hostname(), "smtp.example.com");
        assert!(parser.starttls_server_mode);
    }

    #[test]
    fn test_mtls_constructor_retains_client_configuration() {
        let config = MtlsConfig {
            cert_chain: Vec::new(),
            private_key: rustls_pki_types::PrivateKeyDer::Pkcs8(
                rustls_pki_types::PrivatePkcs8KeyDer::from(vec![0]),
            ),
        };

        let parser = CertificateParser::with_mtls(example_com_loopback_target(443), config);

        assert!(parser.mtls_config.is_some());
    }

    #[test]
    fn test_missing_peer_certificates_returns_diagnostic_error() {
        let error = require_peer_certificates(None)
            .expect_err("a TLS connection without peer certificates must fail");

        assert!(
            error
                .to_string()
                .contains("No certificates received from server")
        );
    }

    #[test]
    fn test_leaf_certificate_from_chain_reports_empty_chain_and_moves_leaf() {
        let empty = CertificateChain {
            certificates: Vec::new(),
            chain_length: 0,
            chain_size_bytes: 0,
        };
        let error = leaf_certificate_from_chain(empty)
            .expect_err("empty certificate chains should not yield a leaf");
        assert!(error.to_string().contains("No certificates in chain"));

        let chain = CertificateChain {
            certificates: vec![CertificateInfo {
                subject: "CN=leaf.example".to_string(),
                ..Default::default()
            }],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        assert_eq!(
            leaf_certificate_from_chain(chain).unwrap().subject,
            "CN=leaf.example"
        );
    }

    #[tokio::test]
    async fn test_get_certificate_chain_propagates_mtls_connector_configuration_error() {
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let _ = listener
                .accept()
                .await
                .expect("test connection should arrive");
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        let config = MtlsConfig {
            cert_chain: vec![CertificateDer::from(vec![1, 2, 3])],
            private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(vec![4, 5, 6])),
        };

        let error = CertificateParser::with_mtls(target, config)
            .get_certificate_chain()
            .await
            .expect_err("invalid mTLS material should fail before the TLS handshake");
        server
            .await
            .expect("test server should accept the TCP connection");

        assert!(matches!(error, crate::TlsError::MtlsError { .. }));
    }

    #[tokio::test]
    async fn test_get_certificate_chain() {
        let (parser, server) = local_tls_parser().await;

        let chain = parser
            .get_certificate_chain()
            .await
            .expect("loopback server should provide its certificate chain");
        server.await.unwrap();

        assert!(chain.chain_length > 0);
        assert!(!chain.certificates.is_empty());

        // Verify chain_size_bytes is calculated correctly
        let expected_size: usize = chain.certificates.iter().map(|c| c.der_bytes.len()).sum();
        assert_eq!(
            chain.chain_size_bytes, expected_size,
            "Chain size should match sum of DER bytes"
        );
        assert!(
            chain.chain_size_bytes > 0,
            "Chain size should be greater than 0"
        );

        let leaf = chain.leaf().expect("Chain should have a leaf certificate");
        assert!(!leaf.subject.is_empty());
        assert!(!leaf.san.is_empty());
    }

    #[tokio::test]
    async fn test_get_certificate_chain_rejects_more_than_one_hundred_certificates() {
        use tokio::net::TcpListener;

        let _ = crate::utils::rustls_provider::install_default();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("test certificate should generate");
        let cert_der = generated.cert.der().clone();
        let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()),
        );
        let server_config = crate::utils::rustls_provider::test_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der; 101], key_der)
            .expect("server should accept the long fixture chain");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener
                .accept()
                .await
                .expect("test connection should arrive");
            acceptor
                .accept(stream)
                .await
                .expect("server should finish the oversized-chain handshake");
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();

        let error = CertificateParser::new(target)
            .get_certificate_chain()
            .await
            .expect_err("oversized certificate chains should be rejected");
        server
            .await
            .expect("test server task should complete after the handshake");
        assert!(
            error
                .to_string()
                .contains("Certificate chain too long (101 certs)")
        );
    }

    #[tokio::test]
    async fn test_get_certificate_chain_negotiates_starttls_before_tls() {
        let (parser, server) = local_smtp_starttls_parser().await;

        let chain = parser
            .get_certificate_chain()
            .await
            .expect("SMTP STARTTLS should upgrade before the TLS handshake");
        server.await.unwrap();

        assert_eq!(chain.chain_length, 1);
        assert!(
            chain
                .leaf()
                .unwrap()
                .san
                .iter()
                .any(|name| name == "localhost")
        );
    }

    #[tokio::test]
    async fn test_get_certificate_chain_reports_starttls_negotiation_failure() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"421 service unavailable\r\n")
                .await
                .unwrap();
        });
        let target = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();

        let error = CertificateParser::new(target)
            .with_starttls(
                Some(crate::starttls::StarttlsProtocol::SMTP),
                Some("localhost".to_string()),
            )
            .get_certificate_chain()
            .await
            .expect_err("a rejected SMTP greeting should fail before TLS");
        server.await.unwrap();

        assert!(
            matches!(error, crate::TlsError::StarttlsError { protocol, .. } if protocol == "SMTP")
        );
    }

    #[tokio::test]
    async fn test_get_leaf_certificate() {
        let (parser, server) = local_tls_parser().await;

        let cert = parser
            .get_leaf_certificate()
            .await
            .expect("loopback server should provide its leaf certificate");
        server.await.unwrap();

        assert!(!cert.subject.is_empty());
        assert!(!cert.issuer.is_empty());
        assert!(cert.public_key_size.is_some());
    }

    #[tokio::test]
    async fn test_pin_sha256_calculation() {
        let (parser, server) = local_tls_parser().await;

        let cert = parser
            .get_leaf_certificate()
            .await
            .expect("loopback server should provide its leaf certificate");
        server.await.unwrap();

        // Verify that pin_sha256 was calculated
        assert!(cert.pin_sha256.is_some(), "Pin SHA256 should be calculated");

        let pin = cert.pin_sha256.expect("Pin SHA256 should be present");

        // Verify it's a valid Base64 string with expected length
        // SHA256 produces 32 bytes, Base64 encoding results in 44 characters (with padding)
        assert_eq!(
            pin.len(),
            44,
            "Pin SHA256 should be 44 characters (Base64-encoded SHA256)"
        );

        // Verify it ends with '=' padding (typical for Base64)
        assert!(
            pin.ends_with('=')
                || pin
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '+' || c == '/'),
            "Pin should be valid Base64"
        );
    }

    #[test]
    fn test_parse_certificate_escapes_control_characters() {
        // CN, SAN and AIA URL carry ESC sequences (clear screen, set the
        // window title, colour); the parsed text must not carry a raw ESC.
        let der = include_bytes!("testdata/control-chars-leaf.der");
        let info = CertificateParser::parse_certificate(der).unwrap();
        assert_eq!(info.subject, "CN=evil\\1B[2Jname");
        assert_eq!(info.issuer, "CN=evil\\1B[2Jname");
        assert_eq!(info.san, ["x\\1B]0;pwned.test"]);
        // The AIA URL is also fetched for missing intermediates: it keeps
        // the form the HTTP client requests (the `\\1B` hex pair would be
        // fetched as the path `//1B[31m`).
        assert_eq!(info.aia_url.as_deref(), Some("http://ca.test/%1B[31m"));
        assert_eq!(
            url::Url::parse(info.aia_url.as_deref().unwrap())
                .unwrap()
                .as_str(),
            "http://ca.test/%1B[31m"
        );
    }

    #[test]
    fn test_parse_certificate_basic_fields() {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest as OpensslMessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::extension::SubjectAlternativeName;
        use openssl::x509::{X509Builder, X509NameBuilder};

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "example.com").unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();

        let mut san = SubjectAlternativeName::new();
        san.dns("example.com");
        san.dns("www.example.com");
        let san_ext = san.build(&builder.x509v3_context(None, None)).unwrap();
        builder.append_extension(san_ext).unwrap();

        builder.sign(&pkey, OpensslMessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let der = cert.to_der().unwrap();

        let info = CertificateParser::parse_certificate(&der).unwrap();
        assert!(info.subject.contains("CN=example.com"));
        assert!(info.issuer.contains("CN=example.com"));
        assert!(info.san.iter().any(|s| s.contains("example.com")));
        assert_eq!(info.rsa_exponent.as_deref(), Some("e 65537"));
        assert!(info.fingerprint_sha256.is_some());
    }

    #[test]
    fn test_parse_certificate_reports_ip_sans_and_usage_extensions() {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::extension::{
            BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
        };
        use openssl::x509::{X509Builder, X509NameBuilder};

        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "extensions.example.com")
            .unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();

        let mut san = SubjectAlternativeName::new();
        san.dns("extensions.example.com")
            .email("ops@example.com")
            .ip("127.0.0.1")
            .ip("2001:db8::1")
            .uri("https://extensions.example.com");
        let san = {
            let context = builder.x509v3_context(None, None);
            san.build(&context).unwrap()
        };
        builder.append_extension(san).unwrap();

        let mut usage = KeyUsage::new();
        usage.digital_signature().key_encipherment().key_cert_sign();
        builder.append_extension(usage.build().unwrap()).unwrap();

        let mut extended_usage = ExtendedKeyUsage::new();
        extended_usage
            .other("2.5.29.37.0")
            .server_auth()
            .client_auth()
            .code_signing()
            .email_protection()
            .time_stamping()
            .other("1.3.6.1.5.5.7.3.9")
            .other("1.2.3.4");
        builder
            .append_extension(extended_usage.build().unwrap())
            .unwrap();
        let mut constraints = BasicConstraints::new();
        constraints.critical().ca();
        builder
            .append_extension(constraints.build().unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();

        let info =
            CertificateParser::parse_certificate(&builder.build().to_der().unwrap()).unwrap();
        assert_eq!(
            info.san,
            ["extensions.example.com", "127.0.0.1", "2001:db8::1",]
        );
        assert_eq!(
            info.key_usage,
            ["Digital Signature", "Key Encipherment", "Certificate Sign"]
        );
        assert_eq!(
            info.extended_key_usage,
            [
                "Any",
                "Server Authentication",
                "Client Authentication",
                "Code Signing",
                "Email Protection",
                "Time Stamping",
                "OCSP Signing",
                "Unknown (1.2.3.4)",
            ]
        );
        assert!(info.is_ca);
    }

    /// A CA whose keyUsage omits keyCertSign and all of the bits the parser
    /// used to record (here cRLSign and the other rarely used bits) must not
    /// read as "no keyUsage extension", or the chain validators would let it
    /// sign certificates.
    #[test]
    fn test_parse_certificate_records_every_key_usage_bit() {
        use openssl::asn1::Asn1Time;
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::MessageDigest;
        use openssl::nid::Nid;
        use openssl::pkey::PKey;
        use openssl::x509::extension::{BasicConstraints, KeyUsage};
        use openssl::x509::{X509Builder, X509NameBuilder};

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "crl-only CA").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        let mut usage = KeyUsage::new();
        usage
            .critical()
            .non_repudiation()
            .data_encipherment()
            .key_agreement()
            .crl_sign()
            .encipher_only()
            .decipher_only();
        builder.append_extension(usage.build().unwrap()).unwrap();
        let mut constraints = BasicConstraints::new();
        constraints.critical().ca();
        builder
            .append_extension(constraints.build().unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();

        let info =
            CertificateParser::parse_certificate(&builder.build().to_der().unwrap()).unwrap();

        assert_eq!(
            info.key_usage,
            [
                "Non Repudiation",
                "Data Encipherment",
                "Key Agreement",
                "CRL Sign",
                "Encipher Only",
                "Decipher Only",
            ]
        );
        assert!(info.key_usage_forbids_cert_signing());
    }

    #[test]
    fn test_parse_certificate_rejects_trailing_der_bytes() {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest as OpensslMessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::{X509Builder, X509NameBuilder};

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "example.com").unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&pkey, OpensslMessageDigest::sha256()).unwrap();
        let mut der = builder.build().to_der().unwrap();
        der.push(0xff);

        let error = CertificateParser::parse_certificate(&der)
            .expect_err("certificate DER with trailing bytes should fail");
        assert!(error.to_string().contains("trailing bytes"));
    }

    #[test]
    fn test_parse_certificate_names_ml_dsa_key_and_signature() {
        let (_, cert) = crate::utils::test_support::ml_dsa_65_self_signed();
        let der = cert.to_der().expect("DER");

        let info = CertificateParser::parse_certificate(&der).expect("ML-DSA cert parses");

        assert_eq!(info.signature_algorithm, "ML-DSA-65");
        assert_eq!(info.public_key_algorithm, "ML-DSA-65");
    }

    #[test]
    fn pqc_algorithm_names_cover_fips_203_204_205_oids() {
        assert_eq!(
            pqc_algorithm_name("2.16.840.1.101.3.4.3.17"),
            Some("ML-DSA-44")
        );
        assert_eq!(
            pqc_algorithm_name("2.16.840.1.101.3.4.3.19"),
            Some("ML-DSA-87")
        );
        assert_eq!(
            pqc_algorithm_name("2.16.840.1.101.3.4.3.20"),
            Some("SLH-DSA-SHA2-128s")
        );
        assert_eq!(
            pqc_algorithm_name("2.16.840.1.101.3.4.3.46"),
            Some("SLH-DSA-SHAKE-256f-WITH-SHAKE256")
        );
        assert_eq!(
            pqc_algorithm_name("2.16.840.1.101.3.4.4.3"),
            Some("ML-KEM-1024")
        );
        assert_eq!(
            pqc_algorithm_name("1.3.6.1.5.5.7.6.37"),
            Some("MLDSA44-RSA2048-PSS-SHA256")
        );
        assert_eq!(
            pqc_algorithm_name("1.3.6.1.5.5.7.6.54"),
            Some("MLDSA87-ECDSA-P521-SHA512")
        );
        assert_eq!(pqc_algorithm_name("1.3.6.1.5.5.7.6.55"), None);
        assert_eq!(pqc_algorithm_name("2.16.840.1.101.3.4.3.16"), None);
        // Every name keeps the PQC readiness check recognising it.
        for (_, name) in PQC_ALGORITHM_NAMES {
            assert!(
                name.contains("ML-DSA")
                    || name.contains("SLH-DSA")
                    || name.contains("ML-KEM")
                    || name.starts_with("MLDSA"),
                "{name}"
            );
        }
    }

    #[test]
    fn test_parse_certificate_rejects_invalid_der() {
        let error = CertificateParser::parse_certificate(&[0xff, 0x00])
            .expect_err("malformed DER must not be accepted as a certificate");

        assert!(error.to_string().contains("Failed to parse certificate"));
    }

    #[test]
    fn test_parse_certificate_ec_key_reports_ec_algorithm_and_passes_strength() {
        use openssl::asn1::Asn1Time;
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::MessageDigest as OpensslMessageDigest;
        use openssl::nid::Nid;
        use openssl::pkey::PKey;
        use openssl::x509::{X509Builder, X509NameBuilder};

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "ec.example.com").unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&pkey, OpensslMessageDigest::sha256()).unwrap();
        let der = builder.build().to_der().unwrap();

        let info = CertificateParser::parse_certificate(&der).unwrap();

        // x509-parser exposes only the numeric OID; the parser must normalize
        // it to a name the key-strength logic recognizes as elliptic-curve.
        assert_eq!(info.public_key_algorithm, "id-ecPublicKey");
        assert_eq!(info.public_key_size, Some(256));

        // Signature algorithm must resolve to a name (not a numeric OID), so
        // compliance/policy rules that match on "sha256" succeed.
        assert_eq!(info.signature_algorithm, "ecdsa-with-SHA256");

        // Regression: a 256-bit EC key must not be flagged as a weak RSA key.
        let validator =
            crate::certificates::validator::CertificateValidator::new("ec.example.com".to_string());
        let mut issues = Vec::new();
        assert!(validator.check_key_strength(&info, &mut issues));
        assert!(
            issues.is_empty(),
            "strong EC key should produce no key-strength issues, got: {:?}",
            issues
        );
    }

    #[test]
    fn test_parse_certificate_ed25519_key_normalizes_algorithm_name() {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::x509::{X509Builder, X509NameBuilder};

        let key = PKey::generate_ed25519().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "ed25519.example.com")
            .unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::null()).unwrap();

        let info =
            CertificateParser::parse_certificate(&builder.build().to_der().unwrap()).unwrap();
        assert_eq!(info.public_key_algorithm, "ed25519");
        assert_eq!(info.public_key_size, Some(256));
        assert_eq!(info.rsa_exponent, None);
    }

    #[test]
    fn test_parse_certificate_ed448_key_normalizes_algorithm_name() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;

        let key = PKey::generate_ed448().unwrap();
        let der = certificate_with_public_key(&key, &key, MessageDigest::null());

        let info = CertificateParser::parse_certificate(&der).unwrap();
        assert_eq!(info.public_key_algorithm, "ed448");
    }

    /// Real openssl-issued certificates (fixtures/certificates/signature):
    /// RSASSA-PSS names carry the parameter hash, so `sha1` rules and the
    /// weak-signature check see a PSS-SHA-1 signature, EdDSA keeps its
    /// registry name and DSA-SHA256 gets OpenSSL's.
    #[test]
    fn signature_names_carry_the_rsassa_pss_hash_and_eddsa_curve() {
        for (der, expected) in [
            (
                &include_bytes!("../../../fixtures/certificates/signature/rsa-pss-sha256.der")[..],
                "rsassa-pss-sha256",
            ),
            (
                &include_bytes!("../../../fixtures/certificates/signature/rsa-pss-sha384.der")[..],
                "rsassa-pss-sha384",
            ),
            (
                &include_bytes!("../../../fixtures/certificates/signature/rsa-pss-sha1.der")[..],
                "rsassa-pss-sha1",
            ),
            (
                &include_bytes!("../../../fixtures/certificates/signature/ed25519.der")[..],
                "ed25519",
            ),
            (
                &include_bytes!("../../../fixtures/certificates/signature/ed448.der")[..],
                "ed448",
            ),
            // Regression: the OID registry does not name DSA-SHA256, so it
            // was shown as 2.16.840.1.101.3.4.3.2 and matched no `sha256`
            // allow-list entry.
            (
                &include_bytes!("../../../fixtures/certificates/signature/dsa-sha256.der")[..],
                "dsa_with_SHA256",
            ),
        ] {
            let info = CertificateParser::parse_certificate(der).unwrap();
            assert_eq!(info.signature_algorithm, expected);
            assert_eq!(
                crate::certificates::signature_algorithm::signature_algorithm_matches(
                    "sha256",
                    &info.signature_algorithm
                ),
                expected.ends_with("sha256") || expected.ends_with("SHA256"),
                "{expected}"
            );

            let validator =
                crate::certificates::validator::CertificateValidator::new(String::new());
            let mut issues = Vec::new();
            validator.check_signature_algorithm(&info, &mut issues);
            let weak = issues.iter().any(|issue| {
                issue.issue_type == crate::certificates::validator::IssueType::WeakSignature
            });
            assert_eq!(
                weak,
                expected == "rsassa-pss-sha1",
                "{expected}: {issues:?}"
            );
        }
    }

    #[test]
    fn rsassa_pss_without_parseable_parameters_has_unknown_hash() {
        #[derive(Clone)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer(Default::default());
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer.clone())
            .finish();

        let algorithm = AlgorithmIdentifier::new(oid_registry::OID_PKCS1_RSASSAPSS, None);
        let name = crate::test_tracing::with_subscriber(subscriber, || {
            rsassa_pss_signature_name(&algorithm)
        });
        assert_eq!(name, "rsassa-pss");
        let output = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "certificate.signature.pss_params_unparsed"
        );
        assert_eq!(event["fields"]["outcome"], "hash_unknown");
        assert_eq!(
            hash_algorithm_name(&oid_registry::OID_NIST_HASH_SHA512),
            "sha512"
        );
        assert_eq!(
            hash_algorithm_name(&Oid::from(&[1, 2, 3, 4]).unwrap()),
            "1.2.3.4"
        );
    }

    #[test]
    fn test_parse_certificate_dsa_key_normalizes_algorithm_name() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;

        let dsa = PKey::from_dsa(openssl::dsa::Dsa::generate(1024).unwrap()).unwrap();
        let signer = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let der = certificate_with_public_key(&dsa, &signer, MessageDigest::sha256());

        let info = CertificateParser::parse_certificate(&der).unwrap();
        assert_eq!(info.public_key_algorithm, "dsaEncryption");
        assert_eq!(info.public_key_size, Some(1024));
    }

    /// Real openssl-generated keys: RSASSA-PSS and DSA keys report their
    /// modulus/prime size like OpenSSL, EdDSA and X25519/X448 their encoded
    /// key length.
    #[test]
    fn public_key_sizes_cover_pss_dsa_eddsa_and_montgomery_keys() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;

        let pss = CertificateParser::parse_certificate(include_bytes!(
            "../../../fixtures/certificates/public-key/rsa-pss-2048.der"
        ))
        .unwrap();
        assert_eq!(pss.public_key_algorithm, "rsassaPss");
        assert_eq!(pss.public_key_size, Some(2048));
        assert_eq!(pss.rsa_exponent.as_deref(), Some("e 65537"));

        let dsa = CertificateParser::parse_certificate(include_bytes!(
            "../../../fixtures/certificates/public-key/dsa-2048.der"
        ))
        .unwrap();
        assert_eq!(dsa.public_key_algorithm, "dsaEncryption");
        assert_eq!(dsa.public_key_size, Some(2048));

        for (der, algorithm, bits) in [
            (
                &include_bytes!("../../../fixtures/certificates/signature/ed25519.der")[..],
                "ed25519",
                256,
            ),
            (
                &include_bytes!("../../../fixtures/certificates/signature/ed448.der")[..],
                "ed448",
                456,
            ),
        ] {
            let info = CertificateParser::parse_certificate(der).unwrap();
            assert_eq!(info.public_key_algorithm, algorithm);
            assert_eq!(info.public_key_size, Some(bits));
        }

        let signer = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        for (key, algorithm, bits) in [
            (PKey::generate_x25519().unwrap(), "x25519", 256),
            (PKey::generate_x448().unwrap(), "x448", 448),
        ] {
            let der = certificate_with_public_key(&key, &signer, MessageDigest::sha256());
            let info = CertificateParser::parse_certificate(&der).unwrap();
            assert_eq!(info.public_key_algorithm, algorithm);
            assert_eq!(info.public_key_size, Some(bits));
        }

        // A modulus whose length is not a whole number of bytes keeps its
        // exact bit length (x509-parser's own key_size() reports 0 for it).
        let odd = PKey::from_rsa(Rsa::generate(2047).unwrap()).unwrap();
        let der = certificate_with_public_key(&odd, &odd, MessageDigest::sha256());
        let info = CertificateParser::parse_certificate(&der).unwrap();
        assert_eq!(info.public_key_algorithm, "rsaEncryption");
        assert_eq!(info.public_key_size, Some(2047));
    }

    /// An ML-DSA-65 certificate issued by OpenSSL 3.5 parses completely:
    /// named key and signature, no size or RSA exponent, and an SPKI pin.
    #[test]
    fn parses_an_mldsa_certificate() {
        let info =
            CertificateParser::parse_certificate(include_bytes!("testdata/mldsa65-leaf.der"))
                .unwrap();
        assert_eq!(info.public_key_algorithm, "ML-DSA-65");
        assert_eq!(info.signature_algorithm, "ML-DSA-65");
        assert_eq!(info.public_key_size, None);
        assert_eq!(info.rsa_exponent, None);
        assert_eq!(
            info.pin_sha256.as_deref(),
            Some("4moxQ4npBj3p7QV5q/ZtU7oEh/uRnLdj0/JT5LVbNUI=")
        );
        assert!(info.san.contains(&"mldsa65.test".to_string()));
    }

    /// A key algorithm neither x509-parser nor OpenSSL can decode (an X25519
    /// key relabelled with the unassigned OID 1.3.101.127) used to fail the
    /// whole certificate ("Failed to extract public key"); it now parses with
    /// the OID as the algorithm and no size.
    #[test]
    fn parses_a_certificate_with_an_unknown_key_algorithm() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;

        let signer = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let key = PKey::generate_x25519().unwrap();
        let mut der = certificate_with_public_key(&key, &signer, MessageDigest::sha256());
        let x25519_oid = [0x06, 0x03, 0x2b, 0x65, 0x6e];
        let offset = der
            .windows(x25519_oid.len())
            .position(|window| window == x25519_oid)
            .unwrap();
        der[offset + 4] = 0x7f;
        assert!(
            openssl::x509::X509::from_der(&der)
                .unwrap()
                .public_key()
                .is_err()
        );

        let info = CertificateParser::parse_certificate(&der).unwrap();
        assert_eq!(info.public_key_algorithm, "1.3.101.127");
        assert_eq!(info.public_key_size, None);
        assert_eq!(info.rsa_exponent, None);
        assert_eq!(info.pin_sha256.as_ref().map(String::len), Some(44));
    }

    #[test]
    fn test_parse_certificate_unknown_signature_algorithm_falls_back_to_oid() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;

        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut der = certificate_with_public_key(&key, &key, MessageDigest::sha256());
        let known_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let unknown_oid = [0x2a, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a];
        let mut replacements = 0;
        for offset in 0..=der.len() - known_oid.len() {
            if der[offset..offset + known_oid.len()] == known_oid {
                der[offset..offset + unknown_oid.len()].copy_from_slice(&unknown_oid);
                replacements += 1;
            }
        }
        assert_eq!(
            replacements, 2,
            "both signature algorithm OIDs should change"
        );

        let info = CertificateParser::parse_certificate(&der).unwrap();
        assert_eq!(info.signature_algorithm, "1.2.3.4.5.6.7.8.9.10");
    }

    #[test]
    fn test_parse_certificate_rejects_malformed_extensions() {
        for (oid, contents, expected) in [
            (
                "2.5.29.19",
                b"\x05\x00".as_slice(),
                "Invalid basic constraints extension",
            ),
            (
                "2.5.29.17",
                b"\x05\x00".as_slice(),
                "Invalid subject alternative name extension",
            ),
            (
                "2.5.29.17",
                b"\x30\x07\x87\x05\x01\x02\x03\x04\x05".as_slice(),
                "Invalid subject alternative name extension",
            ),
            (
                "2.5.29.15",
                b"\x05\x00".as_slice(),
                "Invalid key usage extension",
            ),
            (
                "2.5.29.37",
                b"\x05\x00".as_slice(),
                "Invalid extended key usage extension",
            ),
            (
                "2.5.29.32",
                b"\x05\x00".as_slice(),
                "Invalid certificate policies extension",
            ),
            (
                "1.3.6.1.5.5.7.1.1",
                b"\x05\x00".as_slice(),
                "Authority Information Access extension",
            ),
            (
                "1.3.6.1.4.1.11129.2.4.2",
                b"\x04\x82\x00".as_slice(),
                "Malformed SCT extension",
            ),
        ] {
            let der = cert_with_raw_extension_der(oid, contents).der_bytes;
            let error = CertificateParser::parse_certificate(&der)
                .expect_err("malformed extension should fail");

            assert!(error.to_string().contains(expected));
        }
    }

    #[test]
    fn test_parse_certificate_rejects_duplicate_usage_extensions() {
        for (oid, expected) in [
            ("2.5.29.17", "Invalid subject alternative name extension"),
            ("2.5.29.15", "Invalid key usage extension"),
            ("2.5.29.37", "Invalid extended key usage extension"),
        ] {
            let der =
                cert_with_raw_extensions_der(&[(oid, b"\x05\x00"), (oid, b"\x05\x00")]).der_bytes;
            let error = CertificateParser::parse_certificate(&der)
                .expect_err("duplicate extensions should fail closed");

            assert!(error.to_string().contains(expected));
        }
    }

    #[test]
    fn test_server_name_for_ipv4_literal_uses_ip_address_variant() {
        let server_name = CertificateParser::server_name_for_hostname("93.184.216.34").unwrap();
        assert!(matches!(
            server_name,
            rustls_pki_types::ServerName::IpAddress(_)
        ));
    }

    #[test]
    fn test_server_name_for_ipv6_literal_uses_ip_address_variant() {
        let server_name = CertificateParser::server_name_for_hostname("2001:db8::1").unwrap();
        assert!(matches!(
            server_name,
            rustls_pki_types::ServerName::IpAddress(_)
        ));
    }

    #[tokio::test]
    async fn get_certificate_chain_rejects_targets_without_addresses() {
        let mut target = example_com_loopback_target(443);
        target.ip_addresses.clear();

        let error = CertificateParser::new(target)
            .get_certificate_chain()
            .await
            .expect_err("target without addresses should fail before connecting");

        assert!(matches!(error, crate::TlsError::NoSocketAddresses));
    }
}
