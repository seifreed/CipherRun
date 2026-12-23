// RFC 9345 delegated credentials.
//
// The probe offers the `delegated_credential` extension (type 34) in a
// ClientHello, captures the decrypted TLS 1.3 `Certificate` message through
// OpenSSL's message callback, and validates any credential the server attached
// to its end-entity `CertificateEntry`.

use crate::Result;
use crate::utils::network::Target;
use chrono::{DateTime, Utc};
use foreign_types_shared::ForeignType;
use openssl::hash::MessageDigest;
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Verifier};
use openssl::ssl::{ExtensionContext, SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use serde::{Deserialize, Serialize};
use std::ffi::{c_int, c_long, c_void};
use std::slice;
use std::sync::Mutex;
use std::time::Duration;

type SslMessageCallback = unsafe extern "C" fn(
    is_write: c_int,
    version: c_int,
    content_type: c_int,
    buffer: *const c_void,
    length: usize,
    ssl: *mut c_void,
    argument: *mut c_void,
);

unsafe extern "C" {
    fn SSL_set_msg_callback(ssl: *mut c_void, callback: Option<SslMessageCallback>);
    fn SSL_ctrl(ssl: *mut c_void, command: c_int, argument: c_long, pointer: *mut c_void)
    -> c_long;
}

// OpenSSL defines SSL_set_msg_callback_arg as a macro over SSL_ctrl.
const SSL_CTRL_SET_MSG_CALLBACK_ARG: c_int = 16;
const TLS_1_3_VERSION: c_int = 0x0304;
type HandshakeTranscript = Vec<(c_int, Vec<u8>)>;

/// RFC 9345 delegated credentials are offered in ClientHello extension 34 and
/// returned in the end-entity `CertificateEntry` extension 34.
pub const DELEGATED_CREDENTIAL_EXTENSION_TYPE: u16 = 34;
/// RFC 9345 DelegationUsage certificate-extension OID.
pub const DELEGATION_USAGE_OID: &str = "1.3.6.1.4.1.44363.44";
/// RFC 9345 section 4.1.3: a credential may not remain valid for more than 7 days.
pub const MAX_REMAINING_VALIDITY_SECONDS: i64 = 7 * 24 * 60 * 60;
/// Signature schemes offered for the credential key (`dc_cert_verify_algorithm`),
/// the TLS 1.3 CertificateVerify schemes Firefox offers.
pub const OFFERED_CREDENTIAL_SCHEMES: [u16; 7] =
    [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807];
const SERVER_CONTEXT: &[u8] = b"TLS, server delegated credentials";

#[derive(Default)]
struct HandshakeCapture {
    messages: Mutex<HandshakeTranscript>,
}

unsafe extern "C" fn capture_tls_message(
    is_write: c_int,
    version: c_int,
    content_type: c_int,
    buffer: *const c_void,
    length: usize,
    _ssl: *mut c_void,
    argument: *mut c_void,
) {
    if is_write != 0 || content_type != 22 || buffer.is_null() || argument.is_null() {
        return;
    }

    const MAX_CAPTURED_MESSAGE: usize = 16 * 1024 * 1024;
    if length > MAX_CAPTURED_MESSAGE {
        return;
    }
    // OpenSSL invokes this callback synchronously while processing a message;
    // copy the bytes before returning so the capture owns its transcript.
    let bytes = unsafe { slice::from_raw_parts(buffer.cast::<u8>(), length) };
    let capture = unsafe { &*(argument.cast::<HandshakeCapture>()) };
    if let Ok(mut messages) = capture.messages.lock() {
        messages.push((version, bytes.to_vec()));
    }
}

/// Verdict of the delegated-credential probe, ordered from least to most
/// noteworthy so multi-IP aggregation can keep the worst backend.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DelegatedCredentialStatus {
    /// The server answered without a delegated credential.
    NotOffered,
    /// The probe handshake failed before the server's Certificate message.
    Inconclusive,
    /// A well-formed credential whose signature scheme the verifier lacks.
    Unverified,
    /// A credential that passed every RFC 9345 client check performed here.
    Verified,
    /// A credential a conforming client must reject.
    Invalid,
}

impl DelegatedCredentialStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotOffered => "Not offered",
            Self::Inconclusive => "Inconclusive",
            Self::Unverified => "Served (signature not verified)",
            Self::Verified => "Served and valid",
            Self::Invalid => "Served but invalid",
        }
    }
}

/// RFC 9345 delegated-credential verdict for the scanned endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegatedCredentialReport {
    pub status: DelegatedCredentialStatus,
    /// The leaf certificate carries the DelegationUsage extension.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_allows_delegation: Option<bool>,
    /// The leaf certificate permits digitalSignature (no keyUsage also permits it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_digital_signature: Option<bool>,
    /// Seconds after the leaf's notBefore at which the credential expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_time_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Signature scheme of the delegated key (`dc_cert_verify_algorithm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_scheme: Option<u16>,
    /// Scheme of the leaf key's signature over the credential (`algorithm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_scheme: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_verified: Option<bool>,
    /// Reasons a conforming client rejects the credential.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<String>,
    /// Stable code of the failure behind an inconclusive verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub details: String,
}

impl DelegatedCredentialReport {
    fn without_credential(status: DelegatedCredentialStatus, details: String) -> Self {
        Self {
            status,
            certificate_allows_delegation: None,
            certificate_digital_signature: None,
            valid_time_seconds: None,
            expires_at: None,
            credential_scheme: None,
            signature_scheme: None,
            signature_verified: None,
            issues: Vec::new(),
            error_code: None,
            details,
        }
    }

    /// The probe could not reach the server's Certificate message.
    pub fn inconclusive(error_code: &str) -> Self {
        let mut report = Self::without_credential(
            DelegatedCredentialStatus::Inconclusive,
            "The delegated-credential handshake failed before the server's Certificate message"
                .to_string(),
        );
        report.error_code = Some(error_code.to_string());
        report
    }

    /// The report to keep when backends disagree: the most noteworthy status,
    /// ties keep `self`.
    pub fn worst(self, other: Self) -> Self {
        if other.status > self.status {
            other
        } else {
            self
        }
    }
}

/// Human-readable signature scheme: IANA name and code point.
pub fn scheme_label(scheme: u16) -> String {
    match crate::protocols::signatures::signature_scheme_name(scheme) {
        Some(name) => format!("{name} (0x{scheme:04x})"),
        None => format!("0x{scheme:04x}"),
    }
}

struct DelegatedCredentialFields {
    valid_time_seconds: u32,
    credential_scheme: u16,
    signature_scheme: u16,
    credential_end: usize,
    signature: Vec<u8>,
}

fn parse_delegated_credential_extension(
    extension: &[u8],
) -> std::result::Result<DelegatedCredentialFields, String> {
    if extension.len() < 15 {
        return Err("delegated credential is shorter than its fixed-width fields".to_string());
    }

    let valid_time_seconds =
        u32::from_be_bytes([extension[0], extension[1], extension[2], extension[3]]);
    if valid_time_seconds == 0 {
        return Err("delegated credential valid_time must be greater than zero".to_string());
    }

    let credential_scheme = u16::from_be_bytes([extension[4], extension[5]]);
    // RFC 9345 encodes ASN1_subjectPublicKeyInfo as opaque<1..2^24-1>,
    // therefore its vector length is three bytes, not two.
    let public_key_length = (usize::from(extension[6]) << 16)
        | (usize::from(extension[7]) << 8)
        | usize::from(extension[8]);
    if public_key_length == 0 {
        return Err("delegated credential public key must not be empty".to_string());
    }

    // Wire lengths are bounded to 24 and 16 bits, so these offsets cannot
    // overflow even on 32-bit targets.
    let public_key_end = 9 + public_key_length;
    let signature_length_start = public_key_end + 2;
    let signature_length_end = signature_length_start + 2;
    if extension.len() < signature_length_end {
        return Err("delegated credential is truncated before signature length".to_string());
    }

    let signature_scheme =
        u16::from_be_bytes([extension[public_key_end], extension[public_key_end + 1]]);
    let signature_length = usize::from(u16::from_be_bytes([
        extension[signature_length_start],
        extension[signature_length_start + 1],
    ]));
    if signature_length == 0 {
        return Err("delegated credential signature must not be empty".to_string());
    }
    let signature_end = signature_length_end + signature_length;
    if extension.len() != signature_end {
        return Err(format!(
            "delegated credential has {} trailing bytes",
            extension.len().saturating_sub(signature_end)
        ));
    }

    Ok(DelegatedCredentialFields {
        valid_time_seconds,
        credential_scheme,
        signature_scheme,
        credential_end: public_key_end,
        signature: extension[signature_length_end..signature_end].to_vec(),
    })
}

fn parse_error(message: impl Into<String>) -> crate::error::TlsError {
    crate::error::TlsError::ParseError {
        message: message.into(),
    }
}

fn read_u24(bytes: &[u8], at: usize) -> usize {
    (usize::from(bytes[at]) << 16) | (usize::from(bytes[at + 1]) << 8) | usize::from(bytes[at + 2])
}

/// Leaf certificate and its delegated credential, if any, from a TLS 1.3
/// `Certificate` handshake message.
type LeafEntry = (Vec<u8>, Option<Vec<u8>>);

fn parse_leaf_certificate_entry(message: &[u8]) -> Result<LeafEntry> {
    if message.len() < 4 || message[0] != 11 {
        return Err(parse_error("expected a TLS Certificate handshake message"));
    }
    if message.len() != read_u24(message, 1) + 4 {
        return Err(parse_error(
            "TLS Certificate handshake length does not match payload",
        ));
    }

    let body = &message[4..];
    // The handshake, certificate, and list lengths are 24-bit fields; extension
    // lengths are 16-bit. Their offsets stay below 2^25, even on 32-bit targets.
    let Some(&context_length) = body.first() else {
        return Err(parse_error(
            "TLS Certificate message is missing request context",
        ));
    };
    let list_length_start = 1 + usize::from(context_length);
    let list_start = list_length_start + 3;
    if list_start > body.len() {
        return Err(parse_error(
            "TLS Certificate message is truncated before certificate list",
        ));
    }
    if list_start + read_u24(body, list_length_start) != body.len() {
        return Err(parse_error(
            "TLS Certificate list length does not match payload",
        ));
    }

    let certificate_start = list_start + 3;
    if certificate_start > body.len() {
        return Err(parse_error("TLS Certificate list is empty"));
    }
    let certificate_end = certificate_start + read_u24(body, list_start);
    let extensions_start = certificate_end + 2;
    if extensions_start > body.len() {
        return Err(parse_error(
            "TLS Certificate entry is truncated before extensions",
        ));
    }
    let extensions_end = extensions_start
        + usize::from(u16::from_be_bytes([
            body[certificate_end],
            body[certificate_end + 1],
        ]));
    if extensions_end > body.len() {
        return Err(parse_error("TLS Certificate extensions are truncated"));
    }

    let mut credential = None;
    let mut cursor = extensions_start;
    while cursor < extensions_end {
        let data_start = cursor + 4;
        if data_start > extensions_end {
            return Err(parse_error(
                "TLS Certificate extension is truncated before its length",
            ));
        }
        let extension_type = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
        let data_end =
            data_start + usize::from(u16::from_be_bytes([body[cursor + 2], body[cursor + 3]]));
        if data_end > extensions_end {
            return Err(parse_error("TLS Certificate extension data is truncated"));
        }
        if extension_type == DELEGATED_CREDENTIAL_EXTENSION_TYPE {
            credential = Some(body[data_start..data_end].to_vec());
        }
        cursor = data_end;
    }

    Ok((
        body[certificate_start..certificate_end].to_vec(),
        credential,
    ))
}

fn digest_for_signature_scheme(scheme: u16) -> Option<MessageDigest> {
    match scheme {
        0x0401 | 0x0403 | 0x0804 | 0x0809 => Some(MessageDigest::sha256()),
        0x0501 | 0x0503 | 0x0805 | 0x080a => Some(MessageDigest::sha384()),
        0x0601 | 0x0603 | 0x0806 | 0x080b => Some(MessageDigest::sha512()),
        _ => None,
    }
}

/// Verify the leaf key's signature over the credential (RFC 9345 section 4);
/// `None` when the signature scheme is outside the verifier's support.
fn verify_credential_signature(
    certificate_der: &[u8],
    fields: &DelegatedCredentialFields,
    extension: &[u8],
) -> Result<Option<bool>> {
    let Some(digest) = digest_for_signature_scheme(fields.signature_scheme) else {
        return Ok(None);
    };
    let public_key = X509::from_der(certificate_der)?.public_key()?;
    let mut verifier = Verifier::new(digest, &public_key)?;
    if matches!(fields.signature_scheme, 0x0804..=0x080b) {
        verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
        verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
    }

    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(SERVER_CONTEXT);
    signed.push(0);
    signed.extend_from_slice(certificate_der);
    signed.extend_from_slice(&extension[..fields.credential_end]);
    signed.extend_from_slice(&fields.signature_scheme.to_be_bytes());
    verifier.update(&signed)?;
    Ok(Some(
        verifier
            .verify(&fields.signature)
            .unwrap_or_else(malformed_signature),
    ))
}

/// OpenSSL rejects a signature of the wrong shape for the leaf key (say, an
/// RSA-sized blob under ECDSA) with an error: the credential does not verify.
fn malformed_signature(error: openssl::error::ErrorStack) -> bool {
    #[rustfmt::skip]
    tracing::debug!(event_name = "certificate.delegated_credential.signature_malformed", error = %error, "Delegated-credential signature is malformed for the leaf key");
    false
}

/// Validate a server's delegated credential against its leaf certificate the
/// way an RFC 9345 client does (section 4.1.3), at `now`.
pub fn analyze_delegated_credential(
    certificate_der: &[u8],
    extension: &[u8],
    now: DateTime<Utc>,
) -> Result<DelegatedCredentialReport> {
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate_der)
        .map_err(|error| parse_error(format!("Invalid leaf certificate: {error}")))?;
    let allows_delegation = certificate
        .extensions()
        .iter()
        .any(|extension| extension.oid.to_id_string() == DELEGATION_USAGE_OID);
    // An absent keyUsage leaves the key unrestricted (RFC 5280 4.2.1.3), as NSS
    // treats it when it checks delegated credentials.
    let digital_signature = match certificate.key_usage() {
        Ok(Some(usage)) => usage.value.digital_signature(),
        Ok(None) => true,
        Err(_) => false,
    };

    let mut report = DelegatedCredentialReport::without_credential(
        DelegatedCredentialStatus::Invalid,
        String::new(),
    );
    report.certificate_allows_delegation = Some(allows_delegation);
    report.certificate_digital_signature = Some(digital_signature);
    if !allows_delegation {
        report.issues.push(format!(
            "The leaf certificate lacks the DelegationUsage extension ({DELEGATION_USAGE_OID})"
        ));
    }
    if !digital_signature {
        report
            .issues
            .push("The leaf certificate's keyUsage does not allow digitalSignature".to_string());
    }

    let fields = match parse_delegated_credential_extension(extension) {
        Ok(fields) => fields,
        Err(error) => {
            report.issues.push(error);
            report.details = "The server sent a malformed delegated credential".to_string();
            return Ok(report);
        }
    };
    report.valid_time_seconds = Some(fields.valid_time_seconds);
    report.credential_scheme = Some(fields.credential_scheme);
    report.signature_scheme = Some(fields.signature_scheme);

    let not_before = certificate.validity().not_before.timestamp();
    let expires = not_before + i64::from(fields.valid_time_seconds);
    report.expires_at = DateTime::from_timestamp(expires, 0);
    let remaining = expires - now.timestamp();
    if remaining <= 0 {
        report
            .issues
            .push("The delegated credential has expired".to_string());
    } else if remaining > MAX_REMAINING_VALIDITY_SECONDS {
        report.issues.push(format!(
            "The delegated credential remains valid for {remaining} seconds, more than the 7-day maximum"
        ));
    }
    if !OFFERED_CREDENTIAL_SCHEMES.contains(&fields.credential_scheme) {
        report.issues.push(format!(
            "The credential key scheme {} was not offered by the client",
            scheme_label(fields.credential_scheme)
        ));
    }

    report.signature_verified = verify_credential_signature(certificate_der, &fields, extension)?;
    if report.signature_verified == Some(false) {
        report.issues.push(
            "The leaf key's signature over the delegated credential does not verify".to_string(),
        );
    }

    report.status = if !report.issues.is_empty() {
        DelegatedCredentialStatus::Invalid
    } else if report.signature_verified.is_none() {
        DelegatedCredentialStatus::Unverified
    } else {
        DelegatedCredentialStatus::Verified
    };
    report.details = match report.status {
        DelegatedCredentialStatus::Unverified => format!(
            "The server sent a delegated credential signed with {}, which the verifier does not support",
            scheme_label(fields.signature_scheme)
        ),
        DelegatedCredentialStatus::Verified => format!(
            "The server sent a valid delegated credential (key scheme {})",
            scheme_label(fields.credential_scheme)
        ),
        _ => "The server sent a delegated credential a conforming client rejects".to_string(),
    };
    Ok(report)
}

/// Verdict for a finished or failed probe handshake from its captured
/// transcript: the TLS 1.3 Certificate message decides; without one, a
/// completed handshake negotiated an older protocol.
fn classify_transcript(
    transcript: &[(c_int, Vec<u8>)],
    handshake: std::result::Result<String, &'static str>,
    now: DateTime<Utc>,
) -> DelegatedCredentialReport {
    let certificate_message = transcript
        .iter()
        .find(|(version, message)| *version == TLS_1_3_VERSION && message.first() == Some(&11));
    if let Some((_, message)) = certificate_message {
        let analysis = parse_leaf_certificate_entry(message).and_then(|(leaf, credential)| {
            credential
                .map(|credential| analyze_delegated_credential(&leaf, &credential, now))
                .transpose()
        });
        return match analysis {
            Ok(Some(report)) => report,
            Ok(None) => DelegatedCredentialReport::without_credential(
                DelegatedCredentialStatus::NotOffered,
                "The server sent its TLS 1.3 certificate without a delegated credential"
                    .to_string(),
            ),
            Err(error) => DelegatedCredentialReport::inconclusive(error.observability_code()),
        };
    }
    match handshake {
        Ok(version) => DelegatedCredentialReport::without_credential(
            DelegatedCredentialStatus::NotOffered,
            format!("The server negotiated {version}; delegated credentials need TLS 1.3"),
        ),
        Err(error_code) => DelegatedCredentialReport::inconclusive(error_code),
    }
}

/// Connection settings of the delegated-credential probe.
#[derive(Debug, Clone)]
pub struct DelegatedCredentialProbe {
    pub target: Target,
    /// SNI override (`--sni-name`); `None` sends the target hostname.
    pub sni: Option<String>,
    pub starttls: Option<crate::starttls::StarttlsProtocol>,
    pub starttls_hostname: Option<String>,
    pub starttls_server_mode: bool,
    pub timeout: Duration,
}

fn build_probe_connector() -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    // The credential is judged on its own; certificate trust is assessed by the
    // certificate validator, and a verifying connector would stop at bad certs.
    builder.set_verify(SslVerifyMode::NONE);
    // A legacy-only server negotiates below TLS 1.3 and so offers no credential;
    // OpenSSL's default policy would refuse it locally and leave that unknown.
    crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
    let mut offered = Vec::with_capacity(2 + 2 * OFFERED_CREDENTIAL_SCHEMES.len());
    offered.extend_from_slice(&((2 * OFFERED_CREDENTIAL_SCHEMES.len()) as u16).to_be_bytes());
    for scheme in OFFERED_CREDENTIAL_SCHEMES {
        offered.extend_from_slice(&scheme.to_be_bytes());
    }
    let registered = builder.add_custom_ext(
        DELEGATED_CREDENTIAL_EXTENSION_TYPE,
        ExtensionContext::CLIENT_HELLO | ExtensionContext::TLS1_3_CERTIFICATE,
        move |_, context, _| {
            Ok(context
                .contains(ExtensionContext::CLIENT_HELLO)
                .then(|| offered.clone()))
        },
        // The credential is read from the captured Certificate message.
        |_, _, _, _| Ok(()),
    );
    registered?;
    Ok(builder.build())
}

impl DelegatedCredentialProbe {
    /// Offer delegated credentials in one handshake and judge what the server
    /// returns. Failures become an inconclusive verdict, never an error.
    pub async fn run(&self) -> DelegatedCredentialReport {
        let started = std::time::Instant::now();
        let report = match self.handshake().await {
            Ok(report) => report,
            Err(error) => DelegatedCredentialReport::inconclusive(error.observability_code()),
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        #[rustfmt::skip]
        tracing::debug!(event_name = "certificate.delegated_credential.probe", operation = "delegated_credential_probe", status = ?report.status, error_code = report.error_code.as_deref().unwrap_or(""), duration_ms, "Delegated-credential probe finished");
        report
    }

    async fn handshake(&self) -> Result<DelegatedCredentialReport> {
        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;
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
        let task = crate::utils::task::spawn_blocking_with_current_span(
            move || -> Result<DelegatedCredentialReport> {
                let config = build_probe_connector()?.configure()?;
                let ssl = config
                    .use_server_name_indication(use_sni)
                    .into_ssl(&hostname)?;
                let capture = Box::new(HandshakeCapture::default());
                let capture_ptr = Box::into_raw(capture);
                unsafe {
                    let ssl_ptr = ssl.as_ptr().cast::<c_void>();
                    SSL_set_msg_callback(ssl_ptr, Some(capture_tls_message));
                    SSL_ctrl(
                        ssl_ptr,
                        SSL_CTRL_SET_MSG_CALLBACK_ARG,
                        0,
                        capture_ptr.cast::<c_void>(),
                    );
                }
                // A server that signs CertificateVerify with the credential key
                // fails OpenSSL's check against the leaf key, so the handshake
                // outcome only matters when no Certificate message was seen.
                let handshake = ssl
                    .connect(std_stream)
                    .map(|stream| stream.ssl().version_str().to_string())
                    .map_err(|error| crate::TlsError::from(error).observability_code());
                // The stream (or the failed handshake owning it) is dropped above,
                // so OpenSSL no longer references the capture.
                let capture = unsafe { Box::from_raw(capture_ptr) };
                // The callback never panics while holding the lock; a poisoned
                // mutex still holds every message captured.
                let transcript = capture
                    .messages
                    .into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Ok(classify_transcript(&transcript, handshake, Utc::now()))
            },
        );
        task.await.map_err(task_failed)?
    }
}

fn task_failed(error: tokio::task::JoinError) -> crate::TlsError {
    crate::TlsError::Other(format!("delegated credential task failed: {error}"))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "delegated_credentials_tests.rs"]
mod tests;
