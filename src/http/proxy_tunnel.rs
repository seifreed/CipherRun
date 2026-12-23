//! HTTP request through a proxy tunnel (HTTP CONNECT or SOCKS5) opened to a
//! chosen address, whose TLS SNI and `Host` name the site.
//!
//! reqwest asks a proxy for the URL host, so it cannot reach the scanned (or
//! `--ip` pinned) address while sending the hostname or an `--sni-name`
//! override as SNI and `Host`. This module opens the tunnel to the address
//! itself (the same plumbing the TLS probes use), runs TLS over it when the
//! request has a TLS config (plain HTTP otherwise, for the `redirection`
//! route), sends one HTTP/1.1 request (`GET`, or the `OPTIONS` CORS preflight)
//! and reads only the response head.

use crate::Result;
use crate::certificates::parser::extraction::escape_control_chars;
use crate::error::TlsError;
use crate::utils::network::server_name_for_hostname;
use crate::utils::proxy::{ProxyConfig, connect_via_proxy};
use reqwest::StatusCode;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

/// Upper bound on the response head (status line + headers) read from the server.
const MAX_RESPONSE_HEAD: usize = 64 * 1024;
const TUNNEL_EVENT: &str = "http.headers.proxy_tunnel.opened";

/// One header request through a CONNECT tunnel.
pub(super) struct TunnelRequest<'a> {
    pub proxy: &'a ProxyConfig,
    /// Host (normally the scanned IP) placed in the `CONNECT` line.
    pub connect_host: &'a str,
    pub port: u16,
    /// TLS SNI (the `--sni-name` override or the hostname).
    pub server_name: &'a str,
    /// Request method (`GET`, or `OPTIONS` for the CORS preflight).
    pub method: &'a reqwest::Method,
    /// Path and query of the request line (percent-encoded).
    pub path: &'a str,
    /// Complete request headers, `Host` included.
    pub headers: HeaderMap,
    /// TLS client config; `None` sends the request in plain HTTP.
    pub tls: Option<ClientConfig>,
    pub connect_timeout: Duration,
}

/// Open the tunnel, handshake with `server_name` as SNI when the request has
/// a TLS config, send the request and return the final (non-informational)
/// status and response headers.
pub(super) async fn fetch(request: TunnelRequest<'_>) -> Result<(StatusCode, HeaderMap)> {
    let server_name = match &request.tls {
        Some(_) => Some(server_name_for_hostname(request.server_name)?),
        None => None,
    };
    let mut stream = connect_via_proxy(
        request.proxy,
        request.connect_host,
        request.port,
        request.connect_timeout,
    )
    .await?;
    #[rustfmt::skip]
    tracing::debug!(event_name = TUNNEL_EVENT, connect_host = request.connect_host, port = request.port, sni = request.server_name, tls = server_name.is_some(), "Proxy tunnel opened for the HTTP request");
    let bytes = serialize_request(request.method, request.path, &request.headers);
    let (Some(config), Some(server_name)) = (request.tls, server_name) else {
        stream.write_all(&bytes).await?;
        return read_response_head(&mut stream).await;
    };
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await?;
    tls.write_all(&bytes).await?;
    read_response_head(&mut tls).await
}

/// No-verify rustls config (like reqwest's `danger_accept_invalid_certs`),
/// presenting the `--mtls` identity when one is configured, HTTP/1.1 only.
pub(super) fn client_config(identity_pem: Option<&[u8]>) -> Result<ClientConfig> {
    let mut config = insecure_config(identity_pem)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// The scanner's no-verify rustls config, which unlike reqwest's
/// `danger_accept_invalid_certs` also offers ML-DSA signature schemes,
/// presenting the `--mtls` identity when one is configured.
pub(super) fn insecure_config(identity_pem: Option<&[u8]>) -> Result<ClientConfig> {
    Ok(match identity_pem {
        None => crate::utils::insecure_tls::insecure_client_config(),
        Some(pem) => {
            let chain = CertificateDer::pem_slice_iter(pem)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(identity_error)?;
            let key = PrivateKeyDer::from_pem_slice(pem).map_err(identity_error)?;
            crate::utils::insecure_tls::insecure_client_config_with_client_auth(chain, key)
                .map_err(identity_error)?
        }
    })
}

fn identity_error(error: impl std::fmt::Display) -> TlsError {
    TlsError::MtlsError {
        message: format!("Invalid client identity for the HTTP header request: {error}"),
    }
}

/// `<method> <path>` request bytes; `Connection: close` unless the headers
/// set it.
pub(super) fn serialize_request(
    method: &reqwest::Method,
    path: &str,
    headers: &HeaderMap,
) -> Vec<u8> {
    let mut bytes = format!("{method} {path} HTTP/1.1\r\n").into_bytes();
    for (name, value) in headers {
        bytes.extend_from_slice(name.as_str().as_bytes());
        bytes.extend_from_slice(b": ");
        bytes.extend_from_slice(value.as_bytes());
        bytes.extend_from_slice(b"\r\n");
    }
    if !headers.contains_key(reqwest::header::CONNECTION) {
        bytes.extend_from_slice(b"connection: close\r\n");
    }
    bytes.extend_from_slice(b"\r\n");
    bytes
}

/// Read response heads until a final one, skipping 1xx informational heads
/// (e.g. `103 Early Hints`) as hyper does. Never reads the body.
async fn read_response_head<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(StatusCode, HeaderMap)> {
    let mut buffer = Vec::new();
    loop {
        let (head_end, consumed) = read_until_head_end(reader, &mut buffer).await?;
        let (status, headers) = parse_head(&buffer[..head_end])?;
        buffer.drain(..consumed);
        if !is_skipped_informational(status) {
            return Ok((status, headers));
        }
    }
}

fn is_skipped_informational(status: StatusCode) -> bool {
    status.is_informational() && status != StatusCode::SWITCHING_PROTOCOLS
}

/// Fill `buffer` until it holds the blank line ending a head (CRLF or bare LF
/// line endings, as httparse accepts). Returns the head length (without its
/// final line break) and the bytes the head and blank line occupy.
async fn read_until_head_end<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> Result<(usize, usize)> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find_head_end(buffer) {
            return Ok(end);
        }
        if buffer.len() > MAX_RESPONSE_HEAD {
            return Err(head_error("response headers exceed 64 KiB"));
        }
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Err(head_error(
                "connection closed before the response headers ended",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// `(head length, consumed bytes)` of the first `\n\n` or `\n\r\n` in `buffer`.
pub(super) fn find_head_end(buffer: &[u8]) -> Option<(usize, usize)> {
    buffer.iter().enumerate().find_map(|(index, byte)| {
        let rest = &buffer[index + 1..];
        match (*byte, rest) {
            (b'\n', [b'\n', ..]) => Some((index, index + 2)),
            (b'\n', [b'\r', b'\n', ..]) => Some((index, index + 3)),
            _ => None,
        }
    })
}

/// Parse a status line and header lines (without the final blank line).
pub(super) fn parse_head(head: &[u8]) -> Result<(StatusCode, HeaderMap)> {
    let mut lines = head.split(|byte| *byte == b'\n').map(trim_cr);
    let status = parse_status_line(lines.next().unwrap_or_default())?;
    let mut headers = HeaderMap::new();
    for line in lines {
        let (name, value) = parse_header_line(line)?;
        headers.append(name, value);
    }
    Ok((status, headers))
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn parse_status_line(line: &[u8]) -> Result<StatusCode> {
    // Quoted in errors the terminal prints: no raw escape sequences.
    let line = escape_control_chars(&String::from_utf8_lossy(line));
    let mut parts = line.split(' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(head_error(format!("invalid status line: {}", line.trim())));
    }
    code.parse::<u16>()
        .ok()
        .and_then(|code| StatusCode::from_u16(code).ok())
        .ok_or_else(|| head_error(format!("invalid status code in: {}", line.trim())))
}

fn parse_header_line(line: &[u8]) -> Result<(HeaderName, HeaderValue)> {
    let colon = line
        .iter()
        .position(|byte| *byte == b':')
        .ok_or_else(|| head_error("header line without ':'"))?;
    let name = HeaderName::from_bytes(&line[..colon])
        .map_err(|error| head_error(format!("invalid header name: {error}")))?;
    let value = HeaderValue::from_bytes(line[colon + 1..].trim_ascii())
        .map_err(|error| head_error(format!("invalid value for header {name}: {error}")))?;
    Ok((name, value))
}

fn head_error(message: impl std::fmt::Display) -> TlsError {
    TlsError::ParseError {
        message: format!("Invalid HTTP response: {message}"),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn skips_informational_heads_and_keeps_the_final_one() {
        let mut response: &[u8] = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 301 Moved Permanently\r\nLocation: https://example.test/\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nbody";
        let (status, headers) = read_response_head(&mut response).await.unwrap();
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
        assert_eq!(headers["location"], "https://example.test/");
        assert_eq!(headers.get_all("set-cookie").iter().count(), 2);
        assert!(!headers.contains_key("link"));
    }

    #[tokio::test]
    async fn accepts_bare_lf_line_endings() {
        let mut response: &[u8] = b"HTTP/1.1 100 Continue\n\nHTTP/1.1 200 OK\nServer: lf\n\nbody";
        let (status, headers) = read_response_head(&mut response).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["server"], "lf");
    }

    #[tokio::test]
    async fn switching_protocols_is_a_final_head() {
        let mut response: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
        let (status, _) = read_response_head(&mut response).await.unwrap();
        assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS);
    }

    #[tokio::test]
    async fn reads_a_head_split_across_reads() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            server
                .write_all(b"HTTP/1.1 200 OK\r\nServer: a")
                .await
                .unwrap();
            tokio::task::yield_now().await;
            server.write_all(b"\r\n\r\n").await.unwrap();
        });
        let (status, headers) = read_response_head(&mut client).await.unwrap();
        writer.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["server"], "a");
    }

    #[tokio::test]
    async fn rejects_truncated_and_oversized_heads() {
        let mut truncated: &[u8] = b"HTTP/1.1 200 OK\r\nServer: a\r\n";
        let error = read_response_head(&mut truncated).await.unwrap_err();
        assert!(error.to_string().contains("connection closed"), "{error}");

        let oversized = [b"HTTP/1.1 200 OK\r\nX: ".as_slice(), &[b'a'; 70 * 1024]].concat();
        let error = read_response_head(&mut oversized.as_slice())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exceed 64 KiB"), "{error}");
    }

    #[test]
    fn rejects_malformed_heads() {
        for (head, expected) in [
            (b"SIP/2.0 200 OK".as_slice(), "invalid status line"),
            (b"".as_slice(), "invalid status line"),
            (b"HTTP/1.1 abc OK", "invalid status code"),
            (b"HTTP/1.1 1000 Nope", "invalid status code"),
            (b"HTTP/1.1 200 OK\r\nno colon here", "without ':'"),
            (b"HTTP/1.1 200 OK\r\nbad name: x", "invalid header name"),
            (
                b"HTTP/1.1 200 OK\r\nX: a\x01b",
                "invalid value for header x",
            ),
        ] {
            let error = parse_head(head).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn malformed_status_line_is_quoted_without_raw_control_characters() {
        let error = parse_head(b"\x1b[2J\x1b]0;pwned\x07 200 OK")
            .unwrap_err()
            .to_string();
        assert!(
            error.ends_with("invalid status line: \\1B[2J\\1B]0;pwned\\07 200 OK"),
            "{error}"
        );
    }

    #[test]
    fn parses_lf_only_lines_and_obs_text_values() {
        let (status, headers) = parse_head(b"HTTP/1.0 204 No Content\nServer: \xff").unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(headers["server"].to_str().is_err());
    }

    #[test]
    fn serializes_headers_and_adds_connection_close_only_when_absent() {
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("vhost.test"));
        let request =
            String::from_utf8(serialize_request(&reqwest::Method::GET, "/", &headers)).unwrap();
        assert_eq!(
            request,
            "GET / HTTP/1.1\r\nhost: vhost.test\r\nconnection: close\r\n\r\n"
        );

        headers.insert("connection", HeaderValue::from_static("keep-alive"));
        let request =
            String::from_utf8(serialize_request(&reqwest::Method::OPTIONS, "/", &headers)).unwrap();
        assert!(request.starts_with("OPTIONS / HTTP/1.1\r\n"), "{request}");
        assert!(!request.contains("close"), "{request}");
    }

    #[test]
    fn client_config_offers_http1_and_loads_the_identity() {
        let config = client_config(None).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(!config.client_auth_cert_resolver.has_certs());

        let cert = rcgen::generate_simple_self_signed(vec!["client.test".to_string()]).unwrap();
        let identity = format!("{}{}", cert.cert.pem(), cert.signing_key.serialize_pem());
        let config = client_config(Some(identity.as_bytes())).unwrap();
        assert!(config.client_auth_cert_resolver.has_certs());

        for invalid in [
            b"no pem here".as_slice(),
            cert.cert.pem().as_bytes(),
            b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        ] {
            let error = client_config(Some(invalid)).unwrap_err().to_string();
            assert!(error.contains("Invalid client identity"), "{error}");
        }
    }
}
