// ServerHello network capture module
//
// This module captures ServerHello messages from live TLS connections
// for JA3S fingerprinting

use crate::Result;
use crate::error::TlsError;
use crate::fingerprint::server_hello::ServerHelloCapture;
use crate::utils::network::Target;
use crate::utils::parse_length as length;
use std::future::Future;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

fn map_capture_io<T>(result: io::Result<T>) -> Result<T> {
    result.map_err(|source| TlsError::IoError { source })
}

async fn capture_with_timeout<T, F>(duration: Duration, future: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    match timeout(duration, future).await {
        Ok(result) => result,
        Err(_) => Err(TlsError::Timeout {
            duration: Some(duration),
        }),
    }
}

/// Capture ServerHello from a TLS connection
pub struct ServerHelloNetworkCapture {
    target: Target,
    timeout: Duration,
    starttls: Option<crate::starttls::StarttlsProtocol>,
    starttls_hostname: Option<String>,
    starttls_server_mode: bool,
    sni_override: Option<String>,
}

impl ServerHelloNetworkCapture {
    /// Create a new ServerHello capture
    pub fn new(target: Target) -> Self {
        Self {
            target,
            timeout: crate::constants::DEFAULT_CONNECT_TIMEOUT,
            starttls: None,
            starttls_hostname: None,
            starttls_server_mode: false,
            sni_override: None,
        }
    }

    /// Send this name as SNI (`--sni-name`); it wins over the STARTTLS host.
    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        self.sni_override = sni;
        self
    }

    /// Set connection timeout
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_starttls(
        mut self,
        starttls: Option<crate::starttls::StarttlsProtocol>,
        hostname: Option<String>,
    ) -> Self {
        self.starttls = starttls;
        self.starttls_hostname = hostname;
        self
    }

    pub fn with_starttls_server_mode(mut self, server_mode: bool) -> Self {
        self.starttls_server_mode = server_mode;
        self
    }

    /// Capture the ServerHello over a fresh connection (through `--proxy`
    /// when one is scoped, and after STARTTLS when configured).
    ///
    /// The first hello offers TLS 1.3 and 1.2 with modern suites. A server
    /// that refuses it (an alert, or a close before any reply: a TLS 1.0-only,
    /// 3DES-only or DHE-only server) is asked again with a TLS 1.2-and-older
    /// hello offering legacy suites, since JA3S fingerprints the server's
    /// answer to whichever hello it accepts. A server refusing both is a
    /// `ProbeFailed` naming the refusal, not a parse error.
    pub async fn capture_async(&self) -> Result<ServerHelloCapture> {
        let refusal = match self.capture_with_hello(HelloKind::Modern).await? {
            Reply::Record(record) => return ServerHelloCapture::parse(&record),
            Reply::Refused(refusal) => refusal,
        };
        log_legacy_retry(&refusal);
        match self.capture_with_hello(HelloKind::Legacy).await? {
            Reply::Record(record) => ServerHelloCapture::parse(&record),
            Reply::Refused(legacy) => Err(TlsError::ProbeFailed {
                probe: "JA3S ServerHello capture",
                target: self.target.hostname.clone(),
                reason: format!("the server refused both ClientHellos ({refusal}; {legacy})"),
            }),
        }
    }

    /// Send one hello over a fresh connection and read the first record.
    async fn capture_with_hello(&self, kind: HelloKind) -> Result<Reply> {
        let ip = self
            .target
            .ip_addresses
            .first()
            .ok_or_else(|| TlsError::ParseError {
                message: format!(
                    "No IP addresses resolved for target {}",
                    self.target.hostname
                ),
            })?;

        let socket_addr = std::net::SocketAddr::new(*ip, self.target.port);
        let mut stream = if let Some(starttls) = self.starttls {
            crate::utils::network::connect_with_starttls(
                socket_addr,
                self.timeout,
                Some(starttls),
                self.starttls_hostname
                    .as_deref()
                    .unwrap_or(self.target.hostname.as_str()),
                self.starttls_server_mode,
            )
            .await?
        } else {
            capture_with_timeout(
                self.timeout,
                crate::utils::network::connect_with_timeout(socket_addr, self.timeout, None),
            )
            .await?
        };

        map_capture_io(stream.set_nodelay(true))?;

        let client_hello = self.build_client_hello_of(kind)?;
        capture_with_timeout(self.timeout, async {
            map_capture_io(stream.write_all(&client_hello).await)
        })
        .await?;

        let mut header = [0u8; 5];
        let header_read = capture_with_timeout(self.timeout, async {
            Ok(stream.read_exact(&mut header).await.map(drop))
        })
        .await?;
        if let Some(refusal) = classify_header_read(header_read)? {
            return Ok(Reply::Refused(refusal));
        }

        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if record_len > 16384 {
            return Err(TlsError::ParseError {
                message: format!("TLS record too large: {} bytes", record_len),
            });
        }

        let mut payload = vec![0u8; record_len];
        capture_with_timeout(self.timeout, async {
            stream
                .read_exact(&mut payload)
                .await
                .map_err(|source| TlsError::IoError { source })
        })
        .await?;

        if header[0] == crate::constants::CONTENT_TYPE_ALERT
            && let [_, description] = payload[..]
        {
            return Ok(Reply::Refused(Refusal::Alert(description)));
        }

        let mut buffer = Vec::with_capacity(5 + record_len);
        buffer.extend_from_slice(&header);
        buffer.extend_from_slice(&payload);
        Ok(Reply::Record(buffer))
    }

    /// Build the ClientHello of `kind`: TLS 1.3 and 1.2 with modern suites,
    /// or TLS 1.2 and older with legacy suites besides them.
    fn build_client_hello_of(&self, kind: HelloKind) -> Result<Vec<u8>> {
        let mut client_hello = Vec::new();

        // TLS Record Layer
        client_hello.push(0x16); // ContentType: Handshake
        client_hello.extend_from_slice(&[0x03, 0x01]); // Legacy version: TLS 1.0 for compatibility

        // We'll calculate and update the length later
        let length_pos = client_hello.len();
        client_hello.extend_from_slice(&[0x00, 0x00]); // Placeholder for length

        // Handshake Protocol
        client_hello.push(0x01); // HandshakeType: ClientHello

        // Placeholder for handshake length (3 bytes)
        let handshake_length_pos = client_hello.len();
        client_hello.extend_from_slice(&[0x00, 0x00, 0x00]);

        // ClientHello
        client_hello.extend_from_slice(&[0x03, 0x03]); // Legacy version: TLS 1.2

        // Random (32 bytes) - use cryptographically secure random
        // TLS 1.3 requires random bytes for security
        use rand::Rng;
        let mut random = [0u8; 32];
        rand::rng().fill_bytes(&mut random);
        client_hello.extend_from_slice(&random);

        // Session ID (empty for initial handshake)
        client_hello.push(0x00);

        // Cipher Suites - include TLS 1.3 and TLS 1.2 ciphers
        let mut cipher_suites = vec![
            // TLS 1.3 ciphers
            0x13, 0x01, // TLS_AES_128_GCM_SHA256
            0x13, 0x02, // TLS_AES_256_GCM_SHA384
            0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
            // TLS 1.2 ciphers
            0xC0, 0x2F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xC0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xC0, 0x2B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC0, 0x2C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xCC, 0xA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xCC, 0xA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            0xC0, 0x27, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
            0xC0, 0x28, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
        ];
        if kind == HelloKind::Legacy {
            cipher_suites.drain(..6);
            cipher_suites.extend(
                LEGACY_CIPHER_SUITES
                    .iter()
                    .flat_map(|suite| suite.to_be_bytes()),
            );
        }
        let cipher_suites_len = length::u16_len(cipher_suites.len(), "cipher suites")?;
        client_hello.extend_from_slice(&cipher_suites_len.to_be_bytes());
        client_hello.extend_from_slice(&cipher_suites);

        // Compression Methods
        client_hello.push(0x01); // Length: 1
        client_hello.push(0x00); // No compression

        // Extensions
        let extensions_start = client_hello.len();
        client_hello.extend_from_slice(&[0x00, 0x00]); // Placeholder for extensions length
        Self::build_extensions(
            &mut client_hello,
            kind,
            crate::utils::network::sni_hostname_for_target(
                &self.target.hostname,
                self.sni_override
                    .as_deref()
                    .or(self.starttls_hostname.as_deref()),
            )
            .as_deref(),
        )?;

        // Update extensions length
        let extensions_len =
            length::u16_len(client_hello.len() - extensions_start - 2, "extensions")?;
        client_hello[extensions_start..extensions_start + 2]
            .copy_from_slice(&extensions_len.to_be_bytes());

        // Update handshake length (3 bytes, big-endian, excludes handshake header)
        let handshake_body_len = length::u24_len(
            client_hello.len() - handshake_length_pos - 3,
            "handshake body",
        )?;
        client_hello[handshake_length_pos..handshake_length_pos + 3]
            .copy_from_slice(&handshake_body_len);

        // Update record length
        let record_len = length::u16_len(client_hello.len() - length_pos - 2, "TLS record")?;
        client_hello[length_pos..length_pos + 2].copy_from_slice(&record_len.to_be_bytes());

        Ok(client_hello)
    }

    /// Append all TLS extensions to the ClientHello buffer.
    fn build_extensions(
        client_hello: &mut Vec<u8>,
        kind: HelloKind,
        hostname: Option<&str>,
    ) -> Result<()> {
        use rand::Rng;

        if let Some(hostname) = hostname {
            // SNI
            let sni_extension = Self::build_sni_extension(hostname.as_bytes())?;
            client_hello.extend_from_slice(&sni_extension);
        }

        // supported_groups
        client_hello.extend_from_slice(&[
            0x00, 0x0A, // Extension type
            0x00, 0x0C, // Extension length: 12
            0x00, 0x0A, // Groups length: 10
            0x00, 0x1D, // x25519
            0x00, 0x17, // secp256r1
            0x00, 0x18, // secp384r1
            0x00, 0x19, // secp521r1
            0x00, 0x1E, // x448
        ]);

        // signature_algorithms
        client_hello.extend_from_slice(&[
            0x00, 0x0D, // Extension type
            0x00, 0x1A, // Extension length: 26
            0x00, 0x18, // Algorithms length: 24
            0x04, 0x03, // ecdsa_secp256r1_sha256
            0x05, 0x03, // ecdsa_secp384r1_sha384
            0x06, 0x03, // ecdsa_secp521r1_sha512
            0x08, 0x04, // rsa_pss_rsae_sha256
            0x08, 0x05, // rsa_pss_rsae_sha384
            0x08, 0x06, // rsa_pss_rsae_sha512
            0x04, 0x01, // rsa_pkcs1_sha256
            0x05, 0x01, // rsa_pkcs1_sha384
            0x06, 0x01, // rsa_pkcs1_sha512
            // ML-DSA-44/65/87 last: an ML-DSA-only TLS 1.3 server aborts
            // without them, and a classical server never picks them.
            0x09, 0x04, 0x09, 0x05, 0x09, 0x06,
        ]);

        // ec_point_formats
        client_hello.extend_from_slice(&[
            0x00, 0x0B, // Extension type
            0x00, 0x02, // Extension length: 2
            0x01, // Formats length: 1
            0x00, // uncompressed
        ]);

        // extended_master_secret
        client_hello.extend_from_slice(&[
            0x00, 0x17, // Extension type
            0x00, 0x00, // Extension length: 0
        ]);

        // The legacy hello offers TLS 1.2 and older through client_version
        // alone: a supported_versions list without TLS 1.0/1.1 makes a
        // TLS 1.0-only OpenSSL server refuse it.
        if kind == HelloKind::Legacy {
            return Ok(());
        }

        // supported_versions (TLS 1.3)
        client_hello.extend_from_slice(&[
            0x00, 0x2B, // Extension type
            0x00, 0x05, // Extension length: 5
            0x04, // Versions length: 4
            0x03, 0x04, // TLS 1.3
            0x03, 0x03, // TLS 1.2
        ]);

        // key_share (TLS 1.3) — x25519 with 32 random bytes
        client_hello.extend_from_slice(&[
            0x00, 0x33, // Extension type
            0x00, 0x26, // Extension length: 38
            0x00, 0x24, // Client shares length: 36
            0x00, 0x1D, // Group: x25519
            0x00, 0x20, // Key exchange length: 32
        ]);
        let mut key_share = [0u8; 32];
        rand::rng().fill_bytes(&mut key_share);
        client_hello.extend_from_slice(&key_share);

        // psk_key_exchange_modes (TLS 1.3)
        client_hello.extend_from_slice(&[
            0x00, 0x2D, // Extension type
            0x00, 0x02, // Extension length: 2
            0x01, // Modes length: 1
            0x01, // psk_dhe_ke
        ]);

        Ok(())
    }

    /// Build SNI extension
    fn build_sni_extension(server_name: &[u8]) -> Result<Vec<u8>> {
        crate::protocols::tls_vector::sni_extension(server_name)
    }
}

/// Which ClientHello a capture attempt sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelloKind {
    /// TLS 1.3 and 1.2, AEAD and ECDHE-CBC-SHA2 suites.
    Modern,
    /// TLS 1.2 and older, adding CBC, DHE, static RSA, 3DES, RC4, NULL and
    /// anonymous suites.
    Legacy,
}

/// Suites the legacy hello offers after the TLS 1.2 ones of the modern
/// hello: ECDHE/DHE/RSA CBC, 3DES and RC4, then NULL and anonymous.
const LEGACY_CIPHER_SUITES: [u16; 34] = [
    0xc009, 0xc013, 0xc00a, 0xc014, 0xc023, 0xc024, 0x009e, 0x009f, 0x0033, 0x0039, 0x0067, 0x006b,
    0x0032, 0x0038, 0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d, 0xc008, 0xc012, 0x0016, 0x000a,
    0xc007, 0xc011, 0x0005, 0x0004, 0xc006, 0xc010, 0x003b, 0x0002, 0xc018, 0x0034,
];

/// The server's reply to one hello.
enum Reply {
    /// The first record, ServerHello or not (parsed by the caller).
    Record(Vec<u8>),
    /// The server refused the hello.
    Refused(Refusal),
}

/// How a server refused a hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// A plaintext alert with this description.
    Alert(u8),
    /// The connection closed (or was reset) before any reply.
    Closed,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Alert(description) => write!(
                f,
                "alert {} ({description})",
                ServerHelloCapture::get_alert_description(*description)
            ),
            Self::Closed => f.write_str("connection closed without a reply"),
        }
    }
}

/// The outcome of reading the first record header: a close or reset before
/// it is a refusal, any other error a failure.
fn classify_header_read(read: io::Result<()>) -> Result<Option<Refusal>> {
    match read {
        Ok(()) => Ok(None),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(Some(Refusal::Closed))
        }
        Err(source) => Err(TlsError::IoError { source }),
    }
}

fn log_legacy_retry(refusal: &Refusal) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "fingerprint.ja3s.legacy_retry", refusal = %refusal, "Server refused the JA3S ClientHello; retrying with legacy suites and protocol versions");
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::test_support::example_com_target;
    use std::io;

    const VALID_SERVER_HELLO: &[u8] = &[
        0x16, 0x03, 0x03, 0x00, 0x2c, // TLS record header
        0x02, 0x00, 0x00, 0x28, // ServerHello handshake header
        0x03, 0x03, // TLS 1.2
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // random (first half)
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,    // random (second half)
        0x00, // empty session ID
        0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x00, // no compression
        0x00, 0x00, // no extensions
    ];

    fn target_for_local_port(port: u16) -> Target {
        Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap()
    }

    async fn capture_with_local_async_server(
        response: &'static [u8],
    ) -> (ServerHelloNetworkCapture, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).await.unwrap();
            let mut client_hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut client_hello).await.unwrap();
            stream.write_all(response).await.unwrap();
        });

        (
            ServerHelloNetworkCapture::new(target_for_local_port(port))
                .with_timeout(Duration::from_secs(2)),
            server,
        )
    }

    #[test]
    fn test_build_client_hello() {
        let capture = ServerHelloNetworkCapture::new(example_com_target());
        let client_hello = capture
            .build_client_hello_of(HelloKind::Modern)
            .expect("ClientHello should build");

        // Should be a valid TLS record
        assert_eq!(client_hello[0], 0x16); // Handshake
        assert_eq!(client_hello[1], 0x03); // Version major
        assert_eq!(client_hello[2], 0x01); // Legacy record version (TLS 1.0) for compatibility

        // Should have reasonable length
        assert!(client_hello.len() > 50);
        assert!(client_hello.len() < 1024);
    }

    #[tokio::test]
    async fn capture_reaches_an_ml_dsa_only_tls13_server() {
        let addr = crate::utils::test_support::spawn_ml_dsa_tls13_server(1);
        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target should build");

        let capture = ServerHelloNetworkCapture::new(target)
            .with_timeout(Duration::from_secs(2))
            .capture_async()
            .await
            .expect("an ML-DSA-only server must answer with a ServerHello");

        assert_eq!(capture.cipher_suite >> 8, 0x13);
    }

    #[test]
    fn test_build_client_hello_uses_starttls_hostname_override() {
        let capture = ServerHelloNetworkCapture::new(example_com_target()).with_starttls(
            Some(crate::starttls::StarttlsProtocol::XMPP),
            Some("xmpp.example.net".to_string()),
        );
        let client_hello = capture
            .build_client_hello_of(HelloKind::Modern)
            .expect("ClientHello should build");

        assert!(
            client_hello
                .windows(b"xmpp.example.net".len())
                .any(|window| window == b"xmpp.example.net")
        );
        assert!(
            !client_hello
                .windows(b"example.com".len())
                .any(|window| window == b"example.com")
        );
    }

    #[test]
    fn test_build_client_hello_omits_sni_for_ip_targets() {
        let target = Target::with_ips(
            "93.184.216.34".to_string(),
            443,
            vec!["93.184.216.34".parse().unwrap()],
        )
        .unwrap();

        let capture = ServerHelloNetworkCapture::new(target);
        let client_hello = capture
            .build_client_hello_of(HelloKind::Modern)
            .expect("ClientHello should build");

        assert!(
            !client_hello
                .windows(b"93.184.216.34".len())
                .any(|window| window == b"93.184.216.34")
        );
    }

    #[test]
    fn test_build_sni_extension() {
        let server_name = b"example.com";
        let extension =
            ServerHelloNetworkCapture::build_sni_extension(server_name).expect("SNI should build");

        // Extension type should be 0x0000
        assert_eq!(extension[0], 0x00);
        assert_eq!(extension[1], 0x00);

        // Should contain the server name
        assert!(
            extension
                .windows(server_name.len())
                .any(|window| window == server_name)
        );
    }

    #[test]
    fn async_capture_maps_socket_errors_to_tls_io_errors() {
        let error = map_capture_io::<()>(Err(io::Error::other("socket configuration failed")))
            .expect_err("socket errors should become TLS I/O errors");
        assert!(matches!(error, TlsError::IoError { .. }));
    }

    #[tokio::test]
    async fn async_capture_timeout_helper_returns_typed_timeout() {
        let error = capture_with_timeout(
            Duration::from_millis(1),
            std::future::pending::<Result<()>>(),
        )
        .await
        .expect_err("pending operation should time out");
        assert!(matches!(error, TlsError::Timeout { .. }));
    }

    /// Serves one connection per response, answering each ClientHello with
    /// its response (`None`: close without a reply); returns the hellos.
    async fn capture_with_scripted_server(
        responses: Vec<Option<&'static [u8]>>,
    ) -> (
        ServerHelloNetworkCapture,
        tokio::task::JoinHandle<Vec<Vec<u8>>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut hellos = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0u8; 5];
                stream.read_exact(&mut header).await.unwrap();
                let mut hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
                stream.read_exact(&mut hello).await.unwrap();
                hellos.push(hello);
                if let Some(response) = response {
                    stream.write_all(response).await.unwrap();
                }
            }
            hellos
        });
        (
            ServerHelloNetworkCapture::new(target_for_local_port(port))
                .with_timeout(Duration::from_secs(2)),
            server,
        )
    }

    const HANDSHAKE_FAILURE: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

    /// Offered cipher suites of a ClientHello handshake body.
    fn offered_suites(hello: &[u8]) -> Vec<u16> {
        let session_len = usize::from(hello[34]);
        let start = 35 + session_len;
        let len = usize::from(u16::from_be_bytes([hello[start], hello[start + 1]]));
        hello[start + 2..start + 2 + len]
            .chunks(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect()
    }

    /// Regression: a server refusing the TLS 1.3/AEAD hello (TLS 1.0-only,
    /// 3DES-only, DHE-only) left JA3S null with a WARN parse_error. The
    /// capture now asks again with legacy suites and protocol versions.
    #[tokio::test]
    async fn refused_modern_hello_is_retried_with_legacy_suites() {
        let (capture, server) =
            capture_with_scripted_server(vec![Some(HANDSHAKE_FAILURE), Some(VALID_SERVER_HELLO)])
                .await;
        let hello = capture.capture_async().await.unwrap();
        let hellos = server.await.unwrap();

        assert_eq!(hello.cipher_suite, 0x002f);
        let modern = offered_suites(&hellos[0][4..]);
        let legacy = offered_suites(&hellos[1][4..]);
        assert!(modern.contains(&0x1301) && !modern.contains(&0x000a));
        assert!(!legacy.contains(&0x1301), "{legacy:04x?}");
        for suite in [0x000a, 0x0033, 0x0005, 0x0002, 0xc018, 0xc02f] {
            assert!(legacy.contains(&suite), "{suite:04x} missing");
        }
        // No supported_versions: TLS 1.0-only servers refuse a list without 1.0.
        assert!(!hellos[1].windows(2).any(|window| window == [0x00, 0x2b]));
    }

    #[tokio::test]
    async fn close_before_reply_is_retried_and_reported_as_refusal() {
        let (capture, server) =
            capture_with_scripted_server(vec![None, Some(HANDSHAKE_FAILURE)]).await;
        let error = capture.capture_async().await.unwrap_err();
        server.await.unwrap();

        let TlsError::ProbeFailed { reason, .. } = &error else {
            panic!("{error:?}");
        };
        assert!(
            reason.contains("connection closed without a reply"),
            "{reason}"
        );
        assert!(reason.contains("alert handshake_failure (40)"), "{reason}");
        assert_eq!(error.observability_code(), "probe_failed");
    }

    #[tokio::test]
    async fn capture_reaches_a_tls10_cbc_only_server() {
        for (version, cipher) in [
            (openssl::ssl::SslVersion::TLS1, "ECDHE-ECDSA-AES128-SHA"),
            (openssl::ssl::SslVersion::TLS1_2, "ECDHE-ECDSA-NULL-SHA"),
        ] {
            let acceptor =
                crate::vulnerabilities::test_support::legacy_cipher_acceptor(version, cipher);
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                for socket in listener.incoming().take(2).flatten() {
                    drop(acceptor.accept(socket));
                }
            });
            let hello = ServerHelloNetworkCapture::new(target_for_local_port(port))
                .with_timeout(Duration::from_secs(2))
                .capture_async()
                .await
                .unwrap_or_else(|error| panic!("{cipher}: {error}"));
            assert!([0xc009, 0xc006].contains(&hello.cipher_suite), "{cipher}");
        }
    }

    #[test]
    fn unexpected_read_errors_are_not_refusals() {
        assert_eq!(
            classify_header_read(Err(io::Error::from(io::ErrorKind::ConnectionReset))).unwrap(),
            Some(Refusal::Closed)
        );
        assert!(matches!(
            classify_header_read(Err(io::Error::from(io::ErrorKind::PermissionDenied))),
            Err(TlsError::IoError { .. })
        ));
    }

    #[tokio::test]
    async fn capture_async_parses_server_hello_from_local_server() {
        let (capture, server) = capture_with_local_async_server(VALID_SERVER_HELLO).await;
        let hello = capture
            .capture_async()
            .await
            .expect("ServerHello should parse");
        server.await.unwrap();

        assert_eq!(hello.cipher_suite, 0x002f);
    }

    #[tokio::test]
    async fn capture_rejects_targets_without_resolved_addresses() {
        let capture = ServerHelloNetworkCapture::new(Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        });

        assert!(
            capture
                .capture_async()
                .await
                .unwrap_err()
                .to_string()
                .contains("No IP addresses")
        );
    }

    #[tokio::test]
    async fn capture_async_rejects_oversized_tls_record_before_reading_payload() {
        let (capture, server) =
            capture_with_local_async_server(&[0x16, 0x03, 0x03, 0x40, 0x01]).await;
        let error = capture.capture_async().await.unwrap_err();
        server.await.unwrap();

        assert!(
            error
                .to_string()
                .contains("TLS record too large: 16385 bytes")
        );
    }

    #[tokio::test]
    async fn capture_async_reports_truncated_record_header_and_payload() {
        for response in [&[0x16, 0x03][..], &[0x16, 0x03, 0x03, 0, 2, 0xaa][..]] {
            let (capture, server) = capture_with_local_async_server(response).await;
            assert!(capture.capture_async().await.is_err());
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn capture_async_times_out_waiting_for_record_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).await.unwrap();
            let mut client_hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut client_hello).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let capture = ServerHelloNetworkCapture::new(target_for_local_port(port))
            .with_timeout(Duration::from_millis(20));

        let error = capture
            .capture_async()
            .await
            .expect_err("silent peer should time out while reading the record header");
        server.await.unwrap();
        assert!(matches!(error, TlsError::Timeout { .. }));
    }

    #[tokio::test]
    async fn capture_async_times_out_waiting_for_record_payload() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).await.unwrap();
            let mut client_hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut client_hello).await.unwrap();
            stream
                .write_all(&[0x16, 0x03, 0x03, 0x00, 0x05, 0xaa])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let capture = ServerHelloNetworkCapture::new(target_for_local_port(port))
            .with_timeout(Duration::from_millis(20));

        let error = capture
            .capture_async()
            .await
            .expect_err("partial record payload should time out");
        server.await.unwrap();
        assert!(matches!(error, TlsError::Timeout { .. }));
    }

    #[tokio::test]
    async fn capture_async_propagates_connection_refusal() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let capture = ServerHelloNetworkCapture::new(target_for_local_port(port))
            .with_timeout(Duration::from_secs(1));

        assert!(capture.capture_async().await.is_err());
    }
}
