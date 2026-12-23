//! OpenSSL fallback of the header requests, for servers rustls cannot reach.
//!
//! rustls offers only AEAD suites with ECDHE key exchange, so a TLS 1.2
//! server limited to CBC suites (`ECDHE-RSA-AES128-SHA`, `AES128-SHA`) or to
//! static-RSA GCM suites fails the handshake, although Chrome and Firefox
//! still negotiate those suites and Mozilla HTTP Observatory and
//! securityheaders.com grade such sites. When the rustls handshake fails, the
//! request is sent again through OpenSSL offering what current browsers offer:
//! TLS 1.2 or 1.3, the browsers' TLS 1.2 suites (no RC4, 3DES, DHE, export
//! or TLS 1.0/1.1, which no current browser accepts), and Chrome's signature
//! algorithms and key exchange groups (no SHA-1 signatures, no P-521, X448
//! or finite-field groups), so a site no browser can open still has no
//! header grade whatever the OpenSSL build or its security level.
//!
//! The connection is opened like the rustls request it repeats (directly to
//! the checked address, or through the HTTP CONNECT or SOCKS5 tunnel to the
//! same host), the same request head is sent, and the response is read under
//! the same caps (64 KiB head, [`MAX_BODY`] body, the request timeout).

use super::proxy_tunnel::{parse_head, serialize_request};
use super::tester::MAX_BODY;
use crate::Result;
use crate::error::TlsError;
use crate::utils::proxy::{ProxyConfig, connect_via_proxy};
use openssl::ssl::{HandshakeError, SslConnector, SslMethod, SslVerifyMode, SslVersion};
use reqwest::StatusCode;
use reqwest::header::HeaderMap;
use rustls::client::danger::ServerCertVerifier;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::io::{BufRead, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// TLS 1.2 suites Chrome offers, in its order: ECDHE AEAD suites, ECDHE
/// AES-CBC-SHA, then static-RSA AES-GCM and AES-CBC-SHA. Firefox offers the
/// same set (it also lacks DHE and 3DES since Firefox 78 and 93).
pub(super) const BROWSER_TLS12_CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:\
ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-SHA:\
ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:\
AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

/// Signature algorithms Chrome offers in TLS 1.2 and 1.3, in its order
/// (BoringSSL `kVerifySignatureAlgorithms` as Chrome configures it). Chrome
/// 117 stopped accepting SHA-1 server signatures in TLS 1.2 (RFC 9155
/// deprecates them), and it offers neither ecdsa_secp521r1_sha512, EdDSA
/// nor SHA-224, so a server that can sign only with those fails in Chrome.
pub(super) const BROWSER_SIGNATURE_ALGORITHMS: &str = "ecdsa_secp256r1_sha256:\
rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:\
rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512";

/// Key exchange groups Chrome offers, in its order, with key shares for
/// X25519MLKEM768 and X25519 (Chrome 131+).
const BROWSER_GROUPS: &str = "*X25519MLKEM768:*X25519:P-256:P-384";

/// Chrome's classical groups, for an OpenSSL older than 3.5 (no ML-KEM).
/// No server supports only X25519MLKEM768, so the result is the same.
const BROWSER_CLASSICAL_GROUPS: &str = "X25519:P-256:P-384";

/// The groups to offer: Chrome's, as far as this OpenSSL implements them.
fn browser_groups() -> &'static str {
    let has_ml_kem = openssl::version::number() >= 0x3050_0000;
    [BROWSER_CLASSICAL_GROUPS, BROWSER_GROUPS][usize::from(has_ml_kem)]
}

/// Upper bound on the response head, as in the proxy tunnel.
const MAX_RESPONSE_HEAD: usize = 64 * 1024;

/// Where the fallback connection goes.
pub(super) enum Connect<'a> {
    /// Straight to this address.
    Direct(SocketAddr),
    /// Through the proxy, to `host` (an address, or a name the proxy resolves).
    Proxy {
        proxy: &'a ProxyConfig,
        host: &'a str,
    },
}

/// One header request repeated through OpenSSL.
pub(super) struct LegacyRequest<'a> {
    pub connect: Connect<'a>,
    pub port: u16,
    /// TLS SNI (none for an IP address) and the name the certificate is
    /// verified against.
    pub server_name: &'a str,
    pub method: &'a reqwest::Method,
    /// Path and query of the request line (percent-encoded).
    pub path: &'a str,
    /// Complete request headers, `Host` included.
    pub headers: HeaderMap,
    /// `--mtls` identity (PEM chain and key) presented to the server.
    pub identity_pem: Option<&'a [u8]>,
    /// Verifies the server certificate like the rustls request did; `None`
    /// accepts any certificate.
    pub verifier: Option<Arc<dyn ServerCertVerifier>>,
    /// Read the body (up to [`MAX_BODY`]) as the rustls request did.
    pub read_body: bool,
    pub timeout: Duration,
}

/// Status, headers and (when requested) body of the final response.
pub(super) struct LegacyResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Option<String>,
}

/// Open the connection and run the request through OpenSSL, within the
/// request timeout.
pub(super) async fn fetch(request: LegacyRequest<'_>) -> Result<LegacyResponse> {
    let timeout = request.timeout;
    tokio::time::timeout(timeout, fetch_within_timeout(request))
        .await
        .map_err(|_| timed_out(timeout))?
}

/// The error for a request that ran out of time, whichever clock noticed:
/// the outer deadline or a socket read/write timeout inside OpenSSL.
fn timed_out(timeout: Duration) -> TlsError {
    TlsError::Other(format!("timed out after {timeout:?}"))
}

/// A blocking socket call that hit its `SO_RCVTIMEO`/`SO_SNDTIMEO`
/// (`EAGAIN` on Unix, `WSAETIMEDOUT` on Windows).
fn is_socket_timeout(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// A failed OpenSSL handshake: a socket timeout is the request timing out,
/// anything else a handshake failure.
fn handshake_error(error: HandshakeError<std::net::TcpStream>, timeout: Duration) -> TlsError {
    let socket_timeout = match &error {
        HandshakeError::Failure(mid) | HandshakeError::WouldBlock(mid) => {
            mid.error().io_error().is_some_and(is_socket_timeout)
        }
        HandshakeError::SetupFailure(_) => false,
    };
    if socket_timeout {
        return timed_out(timeout);
    }
    TlsError::InvalidHandshake {
        details: format!("OpenSSL handshake failed: {error}"),
    }
}

async fn fetch_within_timeout(request: LegacyRequest<'_>) -> Result<LegacyResponse> {
    let stream = match request.connect {
        Connect::Direct(address) => {
            crate::utils::network::connect_with_timeout(address, request.timeout, None).await?
        }
        Connect::Proxy { proxy, host } => {
            connect_via_proxy(proxy, host, request.port, request.timeout).await?
        }
    };
    let stream = crate::utils::network::into_blocking_std_stream(stream, request.timeout)?;
    let exchange = Exchange {
        server_name: request.server_name.to_string(),
        bytes: serialize_request(request.method, request.path, &request.headers),
        identity_pem: request.identity_pem.map(<[u8]>::to_vec),
        verifier: request.verifier,
        read_body: request.read_body && request.method != reqwest::Method::HEAD,
        timeout: request.timeout,
    };
    crate::utils::task::await_blocking_task(
        crate::utils::task::spawn_blocking_with_current_span(move || exchange.run(stream)),
        "HTTP header request through OpenSSL failed",
    )
    .await
}

/// The blocking part: handshake, request, response.
struct Exchange {
    server_name: String,
    bytes: Vec<u8>,
    identity_pem: Option<Vec<u8>>,
    verifier: Option<Arc<dyn ServerCertVerifier>>,
    read_body: bool,
    /// The socket timeout, reported when a read or write hits it.
    timeout: Duration,
}

impl Exchange {
    /// The socket timeouts equal the request timeout, so one can expire just
    /// before the outer deadline does; it is reported as the same timeout.
    fn run(self, stream: std::net::TcpStream) -> Result<LegacyResponse> {
        let timeout = self.timeout;
        self.exchange(stream).map_err(|error| match error {
            TlsError::IoError { source } if is_socket_timeout(&source) => timed_out(timeout),
            error => error,
        })
    }

    fn exchange(self, stream: std::net::TcpStream) -> Result<LegacyResponse> {
        let (hostname, use_sni) =
            crate::utils::network::openssl_hostname_and_sni(&self.server_name, None);
        // A per-connection setup failure is a handshake failure, as
        // `SslConnector::connect` reports it.
        let mut tls = browser_connector(self.identity_pem.as_deref())?
            .configure()
            .map_err(HandshakeError::from)
            .and_then(|config| {
                config
                    .use_server_name_indication(use_sni)
                    .verify_hostname(false)
                    .connect(&hostname, stream)
            })
            .map_err(|error| handshake_error(error, self.timeout))?;
        if let Some(verifier) = &self.verifier {
            verify_peer(verifier.as_ref(), tls.ssl(), &self.server_name)?;
        }
        #[rustfmt::skip]
        tracing::debug!(event_name = "http.headers.openssl.handshake", protocol = tls.ssl().version_str(), cipher = tls.ssl().current_cipher().map(|cipher| cipher.name()), "HTTP header request handshake completed through OpenSSL");
        tls.write_all(&self.bytes)?;
        read_response(&mut tls, self.read_body)
    }
}

/// An OpenSSL client offering what current browsers offer (see
/// [`BROWSER_TLS12_CIPHERS`], [`BROWSER_SIGNATURE_ALGORITHMS`] and
/// [`BROWSER_GROUPS`]), HTTP/1.1 only, accepting any certificate
/// (checked afterwards when a verifier is set), presenting `identity_pem`.
fn browser_connector(identity_pem: Option<&[u8]>) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_cipher_list(BROWSER_TLS12_CIPHERS)?;
    builder.set_sigalgs_list(BROWSER_SIGNATURE_ALGORITHMS)?;
    builder.set_groups_list(browser_groups())?;
    builder.set_alpn_protos(b"\x08http/1.1")?;
    if let Some(pem) = identity_pem {
        let mut chain = openssl::x509::X509::stack_from_pem(pem)?.into_iter();
        let leaf = chain.next().ok_or_else(|| TlsError::MtlsError {
            message: "Invalid client identity for the HTTP header request: no certificate"
                .to_string(),
        })?;
        builder.set_certificate(&leaf)?;
        for intermediate in chain {
            builder.add_extra_chain_cert(intermediate)?;
        }
        let key = openssl::pkey::PKey::private_key_from_pem(pem)?;
        builder.set_private_key(&key)?;
    }
    Ok(builder.build())
}

/// Check the server's chain with the verifier the rustls request used; a
/// rejection is a certificate error, as a rustls rejection is.
fn verify_peer(
    verifier: &dyn ServerCertVerifier,
    ssl: &openssl::ssl::SslRef,
    server_name: &str,
) -> Result<()> {
    let chain = peer_chain_der(ssl)?;
    let invalid = |reason: String| -> TlsError {
        crate::error::CertificateValidationError::InvalidChain { reason }.into()
    };
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or_else(|| invalid("the server sent no certificate".to_string()))?;
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|error| invalid(format!("invalid server name: {error}")))?;
    verifier
        .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
        .map_err(|error| invalid(error.to_string()))?;
    Ok(())
}

/// The peer's chain in DER, leaf first, for the rustls verifier.
fn peer_chain_der(
    ssl: &openssl::ssl::SslRef,
) -> std::result::Result<Vec<CertificateDer<'static>>, openssl::error::ErrorStack> {
    ssl.peer_cert_chain()
        .into_iter()
        .flatten()
        .map(|cert| cert.to_der().map(CertificateDer::from))
        .collect()
}

/// Read response heads until a final one (1xx heads other than 101 are
/// skipped, as hyper does), then its body when `read_body` is set.
fn read_response(reader: &mut dyn Read, read_body: bool) -> Result<LegacyResponse> {
    let mut buffer = Vec::new();
    loop {
        let (head_end, consumed) = read_until_head_end(reader, &mut buffer)?;
        let (status, headers) = parse_head(&buffer[..head_end])?;
        buffer.drain(..consumed);
        if status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS {
            continue;
        }
        let body = read_body.then(|| {
            let mut rest = std::io::BufReader::new((&buffer[..]).chain(reader));
            read_body_text(&mut rest, status, &headers)
        });
        return Ok(LegacyResponse {
            status,
            headers,
            body,
        });
    }
}

fn read_until_head_end(reader: &mut dyn Read, buffer: &mut Vec<u8>) -> Result<(usize, usize)> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = super::proxy_tunnel::find_head_end(buffer) {
            return Ok(end);
        }
        if buffer.len() > MAX_RESPONSE_HEAD {
            return Err(head_error("response headers exceed 64 KiB"));
        }
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Err(head_error(
                "connection closed before the response headers ended",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn head_error(message: &str) -> TlsError {
    TlsError::ParseError {
        message: format!("Invalid HTTP response: {message}"),
    }
}

/// Up to [`MAX_BODY`] bytes of the body as text, framed as RFC 9112 §6.3
/// says (chunked, `Content-Length`, or until the server closes); a body cut
/// at the cap or by a read error is kept as far as it was read, as the
/// rustls request keeps it.
fn read_body_text(reader: &mut dyn BufRead, status: StatusCode, headers: &HeaderMap) -> String {
    let mut body = Vec::new();
    let read = if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        Ok(())
    } else if is_chunked(headers) {
        read_chunked(reader, &mut body)
    } else {
        let limit = content_length(headers).unwrap_or(u64::MAX);
        reader
            .take(limit.min(MAX_BODY as u64 + 1))
            .read_to_end(&mut body)
            .map(drop)
    };
    if let Err(error) = read {
        #[rustfmt::skip]
        tracing::warn!(event_name = "http.headers.body.read_failed", error = %error, bytes = body.len(), "Response body read failed; Observatory HTML tests read what arrived");
    }
    if body.len() > MAX_BODY {
        body.truncate(MAX_BODY);
        #[rustfmt::skip]
        tracing::warn!(event_name = "http.headers.body.truncated", max_bytes = MAX_BODY, "Response body exceeds the cap; Observatory HTML tests read only its start");
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// Whether the final transfer coding is `chunked` (RFC 9112 §6.3 rule 4).
fn is_chunked(headers: &HeaderMap) -> bool {
    let codings = headers
        .get_all(reqwest::header::TRANSFER_ENCODING)
        .iter()
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .collect::<Vec<_>>()
        .join(",");
    codings
        .rsplit(',')
        .next()
        .is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"))
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    let value = headers.get(reqwest::header::CONTENT_LENGTH)?;
    value.to_str().ok()?.trim().parse().ok()
}

/// Longest chunk-size line (size and chunk extensions) or chunk terminator
/// line read, as hyper limits chunk extensions to 16 KiB: the server sends
/// these lines, so an unbounded `read_line` let it fill memory within the
/// request timeout with a line that never ends.
const MAX_CHUNK_LINE: u64 = 16 * 1024;

/// Read one line of chunk framing, at most [`MAX_CHUNK_LINE`] bytes.
fn read_chunk_line(reader: &mut dyn BufRead, line: &mut String) -> std::io::Result<usize> {
    let read = reader.take(MAX_CHUNK_LINE).read_line(line)?;
    if read as u64 == MAX_CHUNK_LINE && !line.ends_with('\n') {
        return Err(std::io::Error::other(format!(
            "chunk line exceeds {MAX_CHUNK_LINE} bytes"
        )));
    }
    Ok(read)
}

/// Decode a chunked body (RFC 9112 §7.1) into `body`, stopping once it holds
/// more than [`MAX_BODY`] bytes.
fn read_chunked(reader: &mut dyn BufRead, body: &mut Vec<u8>) -> std::io::Result<()> {
    loop {
        let mut line = String::new();
        if read_chunk_line(reader, &mut line)? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let size = line.split(';').next().unwrap_or_default().trim();
        let size = u64::from_str_radix(size, 16)
            .map_err(|_| std::io::Error::other(format!("invalid chunk size {size:?}")))?;
        if size == 0 {
            return Ok(());
        }
        let wanted = size.min((MAX_BODY + 1 - body.len()) as u64);
        let read = reader.take(wanted).read_to_end(body)?;
        if body.len() > MAX_BODY {
            return Ok(());
        }
        if (read as u64) < size {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let mut crlf = String::new();
        read_chunk_line(reader, &mut crlf)?;
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "legacy_tls_tests.rs"]
mod tests;
