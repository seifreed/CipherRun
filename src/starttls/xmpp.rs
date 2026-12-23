// XMPP STARTTLS Negotiator

use super::protocols::{StarttlsNegotiator, StarttlsProtocol};
use crate::Result;
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

/// XMPP STARTTLS negotiator
pub struct XmppNegotiator {
    hostname: String,
    server_mode: bool,
}

const MAX_XMPP_RESPONSE_LEN: usize = 65536;

impl XmppNegotiator {
    pub fn new(hostname: String, server_mode: bool) -> Self {
        Self {
            hostname,
            server_mode,
        }
    }

    fn stream_namespace(&self) -> &'static str {
        if self.server_mode {
            "jabber:server"
        } else {
            "jabber:client"
        }
    }

    fn stream_header(&self) -> String {
        let safe_hostname = self
            .hostname
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('\'', "&apos;")
            .replace('"', "&quot;");
        format!(
            "<?xml version='1.0'?><stream:stream to='{}' xmlns='{}' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>",
            safe_hostname,
            self.stream_namespace()
        )
    }

    /// Whether `response` holds a start tag whose local name is `tag`, with
    /// or without a namespace prefix (`<starttls`, `<tls:starttls`).
    fn contains_xml_start_tag(response: &str, tag: &str) -> bool {
        Self::xml_start_tags(response).any(|(_, qname)| Self::local_name(qname) == tag)
    }

    /// Start tags outside comments, as `(index of '<', qualified name)`.
    /// A name cut off at the end of the buffer is still reported.
    fn xml_start_tags(response: &str) -> impl Iterator<Item = (usize, &str)> {
        response
            .match_indices('<')
            .filter_map(move |(tag_start, _)| {
                let rest = &response[tag_start + 1..];
                let name_len = rest
                    .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
                    .unwrap_or(rest.len());
                let qname = &rest[..name_len];
                let is_element = qname
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || c == '_');
                (is_element && !Self::is_inside_xml_comment(response, tag_start))
                    .then_some((tag_start, qname))
            })
    }

    fn local_name(qname: &str) -> &str {
        qname.rsplit_once(':').map_or(qname, |(_, local)| local)
    }

    /// Length of a start tag's remainder up to and including its closing
    /// `>`, skipping `>` inside quoted attribute values. `None` while the tag
    /// is still incomplete.
    fn start_tag_remainder_len(rest: &str) -> Option<usize> {
        let mut quote = None;
        for (index, c) in rest.char_indices() {
            match quote {
                Some(open) if c == open => quote = None,
                Some(_) => {}
                None if c == '"' || c == '\'' => quote = Some(c),
                None if c == '>' => return Some(index + 1),
                None => {}
            }
        }
        None
    }

    /// Whether `response` holds a complete `<stream:features>` element (any
    /// prefix, or the default namespace): either self-closing, such as an
    /// empty `<stream:features/>`, or closed by its matching end tag.
    fn stream_features_complete(response: &str) -> bool {
        let Some((tag_start, qname)) =
            Self::xml_start_tags(response).find(|(_, qname)| Self::local_name(qname) == "features")
        else {
            return false;
        };
        let name_end = tag_start + 1 + qname.len();
        let Some(remainder) = Self::start_tag_remainder_len(&response[name_end..]) else {
            return false;
        };
        let after_start_tag = name_end + remainder;
        response[..after_start_tag].ends_with("/>")
            || Self::contains_xml_end_tag(&response[after_start_tag..], qname)
    }

    fn contains_xml_end_tag(response: &str, tag: &str) -> bool {
        let needle = format!("</{tag}>");
        response
            .match_indices(&needle)
            .any(|(tag_start, _)| !Self::is_inside_xml_comment(response, tag_start))
    }

    fn is_inside_xml_comment(response: &str, index: usize) -> bool {
        let before = &response[..index];
        let Some(open) = before.rfind("<!--") else {
            return false;
        };

        match before.rfind("-->") {
            Some(close) => close < open,
            None => true,
        }
    }

    /// The server's `<stream:error>` (RFC 6120 section 4.9), named by its
    /// defined condition such as `host-unknown`, once it is complete or the
    /// server has closed the stream. Without this the error was reported only
    /// as "Connection closed while reading".
    fn stream_error(response: &str, closed: bool) -> Option<crate::error::TlsError> {
        let mut tags = Self::xml_start_tags(response)
            .skip_while(|(_, qname)| Self::local_name(qname) != "error");
        let (_, qname) = tags.next()?;
        if !closed && !Self::contains_xml_end_tag(response, qname) {
            return None;
        }
        let condition = tags
            .next()
            .map_or("unspecified", |(_, condition)| Self::local_name(condition));
        let hint = if condition == "host-unknown" {
            ": the server does not serve the domain sent in the stream header (set it with --xmpphost)"
        } else {
            ""
        };
        Some(crate::error::TlsError::StarttlsError {
            protocol: "XMPP".to_string(),
            details: format!(
                "Server sent stream error <{}/>{hint}",
                super::response::reply_for_display(condition)
            ),
        })
    }

    /// The error for a stream the server closed: its stream error if it sent
    /// one, else a plain connection-closed error.
    fn closed_error(accumulated: &[u8]) -> crate::error::TlsError {
        Self::stream_error(&String::from_utf8_lossy(accumulated), true).unwrap_or_else(|| {
            crate::error::TlsError::ConnectionClosed {
                details: "Connection closed while reading".to_string(),
            }
        })
    }

    fn decode_utf8_response(bytes: &[u8]) -> Result<Option<&str>> {
        match std::str::from_utf8(bytes) {
            Ok(response) => Ok(Some(response)),
            Err(error) if error.error_len().is_none() => Ok(None),
            Err(error) => Err(crate::error::TlsError::ParseError {
                message: format!("XMPP STARTTLS response is not valid UTF-8: {error}"),
            }),
        }
    }

    /// Read until the server's stream features element is complete.
    async fn read_stream_features<S>(stream: &mut S) -> Result<String>
    where
        S: AsyncRead + Unpin,
    {
        let mut buffer = vec![0u8; 4096];
        let mut accumulated = Vec::new();

        loop {
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                return Err(Self::closed_error(&accumulated));
            }

            let bytes = &buffer[..n];
            accumulated.extend_from_slice(bytes);
            if accumulated.len() > MAX_XMPP_RESPONSE_LEN {
                return Err(crate::error::TlsError::Other(
                    "Response too large".to_string(),
                ));
            }

            let Some(response) = Self::decode_utf8_response(&accumulated)? else {
                continue;
            };

            if let Some(error) = Self::stream_error(response, false) {
                return Err(error);
            }
            if Self::stream_features_complete(response) {
                return Ok(response.to_string());
            }
        }
    }

    /// Read the STARTTLS response until we see either `<proceed` or `<failure`.
    async fn read_until_starttls_response<S>(stream: &mut S) -> Result<String>
    where
        S: AsyncRead + Unpin,
    {
        let mut buffer = vec![0u8; 4096];
        let mut accumulated = Vec::new();

        loop {
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                return Err(Self::closed_error(&accumulated));
            }

            let bytes = &buffer[..n];
            accumulated.extend_from_slice(bytes);
            if accumulated.len() > MAX_XMPP_RESPONSE_LEN {
                return Err(crate::error::TlsError::Other(
                    "Response too large".to_string(),
                ));
            }

            let Some(response) = Self::decode_utf8_response(&accumulated)? else {
                continue;
            };

            if let Some(error) = Self::stream_error(response, false) {
                return Err(error);
            }
            if Self::contains_xml_start_tag(response, "proceed")
                || Self::contains_xml_start_tag(response, "failure")
            {
                return Ok(response.to_string());
            }
        }
    }
}

#[async_trait]
impl StarttlsNegotiator for XmppNegotiator {
    async fn negotiate_starttls(&self, stream: &mut tokio::net::TcpStream) -> Result<()> {
        // 1. Send XMPP stream header
        stream.write_all(self.stream_header().as_bytes()).await?;
        stream.flush().await?;

        // 2. Read server stream features
        let response = Self::read_stream_features(stream).await?;

        // Check if STARTTLS is offered
        if !Self::contains_xml_start_tag(&response, "starttls") {
            return Err(crate::error::TlsError::StarttlsError {
                protocol: "XMPP".to_string(),
                details: "Server does not offer STARTTLS".to_string(),
            });
        }

        // 3. Send STARTTLS request
        let starttls_request = "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>";
        stream.write_all(starttls_request.as_bytes()).await?;
        stream.flush().await?;

        // 4. Read STARTTLS response
        let response = Self::read_until_starttls_response(stream).await?;

        if Self::contains_xml_start_tag(&response, "proceed") {
            // STARTTLS negotiation successful
            Ok(())
        } else if Self::contains_xml_start_tag(&response, "failure") {
            Err(crate::error::TlsError::StarttlsError {
                protocol: "XMPP".to_string(),
                details: "Server sent <failure/>".to_string(),
            })
        } else {
            Err(crate::error::TlsError::UnexpectedResponse {
                details: "XMPP STARTTLS: unexpected response".to_string(),
            })
        }
    }

    fn protocol(&self) -> StarttlsProtocol {
        StarttlsProtocol::XMPP
    }

    fn expected_greeting(&self) -> Option<&str> {
        Some("<?xml")
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;

    const XMPP_STARTTLS_FEATURES: &[u8] =
        b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>";

    struct OneByteReader {
        data: Vec<u8>,
        offset: usize,
    }

    impl OneByteReader {
        fn new(data: &[u8]) -> Self {
            Self {
                data: data.to_vec(),
                offset: 0,
            }
        }
    }

    impl AsyncRead for OneByteReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.offset >= self.data.len() || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&self.data[self.offset..self.offset + 1]);
            self.offset += 1;
            Poll::Ready(Ok(()))
        }
    }

    struct FailingReader;

    impl AsyncRead for FailingReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::other("fixture read failure")))
        }
    }

    async fn spawn_xmpp_starttls_server(
        starttls_response: &'static [u8],
    ) -> (std::net::SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0u8; 2048];
            let _ = stream.read(&mut buffer).await.unwrap();
            stream.write_all(XMPP_STARTTLS_FEATURES).await.unwrap();

            let _ = stream.read(&mut buffer).await.unwrap();
            stream.write_all(starttls_response).await.unwrap();
        });

        (addr, server)
    }

    async fn negotiate_xmpp_response(starttls_response: &'static [u8]) -> Result<()> {
        let (addr, server) = spawn_xmpp_starttls_server(starttls_response).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let result = XmppNegotiator::new("example.com".to_string(), false)
            .negotiate_starttls(&mut client)
            .await;
        server.await.unwrap();
        result
    }

    #[test]
    fn test_xmpp_negotiator_creation() {
        let negotiator = XmppNegotiator::new("example.com".to_string(), false);
        assert_eq!(negotiator.protocol(), StarttlsProtocol::XMPP);
        assert_eq!(negotiator.expected_greeting(), Some("<?xml"));
    }

    #[test]
    fn test_xmpp_server_mode_uses_server_namespace() {
        let negotiator = XmppNegotiator::new("example.com".to_string(), true);
        assert!(negotiator.stream_header().contains("xmlns='jabber:server'"));
    }

    #[test]
    fn test_contains_xml_start_tag_ignores_comments_and_prefixes() {
        assert!(XmppNegotiator::contains_xml_start_tag(
            "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>",
            "starttls"
        ));
        assert!(!XmppNegotiator::contains_xml_start_tag(
            "<stream:features><!-- <starttls/> --></stream:features>",
            "starttls"
        ));
        assert!(!XmppNegotiator::contains_xml_start_tag(
            "<stream:features><starttls-required/></stream:features>",
            "starttls"
        ));
    }

    #[tokio::test]
    async fn test_read_stream_features_success() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            server
                .write_all(b"<stream:features><starttls/></stream:features>")
                .await
                .unwrap();
        });

        let result = XmppNegotiator::read_stream_features(&mut client)
            .await
            .unwrap();
        assert!(result.contains("</stream:features>"));

        writer.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_stream_features_accepts_a_start_tag_match() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            server.write_all(b"<stream:features/>").await.unwrap();
        });

        let result = XmppNegotiator::read_stream_features(&mut client)
            .await
            .unwrap();
        assert_eq!(result, "<stream:features/>");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_stream_features_waits_for_a_split_start_tag_match() {
        let mut reader = OneByteReader::new(b"<stream:features/>");

        let response = XmppNegotiator::read_stream_features(&mut reader)
            .await
            .expect("the reader should wait until the full start tag is present");

        assert_eq!(response, "<stream:features/>");
    }

    #[tokio::test]
    async fn test_read_stream_features_ignores_tag_inside_comment() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            server
                .write_all(b"<stream:features><!-- </stream:features> -->")
                .await
                .unwrap();
            server
                .write_all(b"<starttls/></stream:features>")
                .await
                .unwrap();
        });

        let result = XmppNegotiator::read_stream_features(&mut client)
            .await
            .unwrap();
        assert!(result.contains("<starttls/>"));

        writer.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_stream_features_connection_closed() {
        let (mut client, server) = tokio::io::duplex(16);
        drop(server);

        let err = XmppNegotiator::read_stream_features(&mut client)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("Connection closed"));
    }

    const HOST_UNKNOWN: &[u8] = b"<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:error><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>";

    #[tokio::test]
    async fn stream_errors_are_reported_by_their_condition() {
        // A complete stream error is reported at once, while the server may
        // still hold the connection open.
        let (mut client, mut server) = tokio::io::duplex(1024);
        server.write_all(HOST_UNKNOWN).await.unwrap();
        let err = XmppNegotiator::read_stream_features(&mut client)
            .await
            .expect_err("a stream error must fail the negotiation")
            .to_string();
        assert!(err.contains("stream error <host-unknown/>"), "{err}");
        assert!(err.contains("--xmpphost"), "{err}");
        drop(server);

        // Cut off by the server closing the connection, without the hint for
        // other conditions.
        let mut closed = std::io::Cursor::new(
            b"<stream:stream><stream:error><policy-violation/><text>no".to_vec(),
        );
        let err = XmppNegotiator::read_until_starttls_response(&mut closed)
            .await
            .expect_err("a stream error must fail the negotiation")
            .to_string();
        assert!(err.contains("stream error <policy-violation/>"), "{err}");
        assert!(!err.contains("--xmpphost"), "{err}");

        // No condition element at all.
        let mut bare = std::io::Cursor::new(b"<stream:error>".to_vec());
        let err = XmppNegotiator::read_stream_features(&mut bare)
            .await
            .expect_err("a stream error must fail the negotiation")
            .to_string();
        assert!(err.contains("stream error <unspecified/>"), "{err}");

        // A stream error in reply to <starttls/>.
        let mut reply =
            std::io::Cursor::new(b"<stream:error><undefined-condition/></stream:error>".to_vec());
        let err = XmppNegotiator::read_until_starttls_response(&mut reply)
            .await
            .expect_err("a stream error must fail the negotiation")
            .to_string();
        assert!(err.contains("<undefined-condition/>"), "{err}");
    }

    #[tokio::test]
    async fn test_read_stream_features_rejects_invalid_utf8() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            server.write_all(b"<stream:features>\xff").await.unwrap();
        });

        let err = XmppNegotiator::read_stream_features(&mut client)
            .await
            .unwrap_err();

        assert!(format!("{err}").contains("not valid UTF-8"));
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_errors_propagate_from_both_response_readers() {
        let mut tag_reader = FailingReader;
        let tag_error = XmppNegotiator::read_stream_features(&mut tag_reader)
            .await
            .expect_err("read errors should propagate while looking for an XML tag");
        assert!(tag_error.to_string().contains("fixture read failure"));

        let mut starttls_reader = FailingReader;
        let starttls_error = XmppNegotiator::read_until_starttls_response(&mut starttls_reader)
            .await
            .expect_err("read errors should propagate while waiting for STARTTLS");
        assert!(starttls_error.to_string().contains("fixture read failure"));
    }

    #[tokio::test]
    async fn test_read_stream_features_accepts_split_utf8_character() {
        let mut client = OneByteReader::new(b"<stream:features>\xc3\xa9</stream:features>");

        let response = XmppNegotiator::read_stream_features(&mut client)
            .await
            .expect("split UTF-8 should decode after the next read");

        assert!(response.contains("\u{00e9}</stream:features>"));
    }

    #[tokio::test]
    async fn test_read_stream_features_too_large() {
        let (mut client, mut server) = tokio::io::duplex(65536);
        let writer = tokio::spawn(async move {
            let payload = vec![b'a'; 70000];
            let _ = server.write_all(&payload).await;
        });

        let err = XmppNegotiator::read_stream_features(&mut client)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("Response too large"));

        writer.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_stream_features_rejects_oversized_response_before_valid_tag() {
        let mut payload = vec![b'a'; MAX_XMPP_RESPONSE_LEN + 1];
        payload.extend_from_slice(b"</stream:features>");
        let mut client = std::io::Cursor::new(payload);

        let err = XmppNegotiator::read_stream_features(&mut client)
            .await
            .unwrap_err();

        assert!(format!("{err}").contains("Response too large"));
    }

    #[tokio::test]
    async fn test_read_until_starttls_response_rejects_oversized_response_before_proceed() {
        let mut payload = vec![b'a'; MAX_XMPP_RESPONSE_LEN + 1];
        payload.extend_from_slice(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
        let mut client = std::io::Cursor::new(payload);

        let err = XmppNegotiator::read_until_starttls_response(&mut client)
            .await
            .unwrap_err();

        assert!(format!("{err}").contains("Response too large"));
    }

    #[tokio::test]
    async fn test_read_until_starttls_response_from_buffered_reader_outcomes() {
        // Exercise every exit of the STARTTLS reader through one reader type.
        let mut proceed =
            std::io::Cursor::new(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>".to_vec());
        let response = XmppNegotiator::read_until_starttls_response(&mut proceed)
            .await
            .expect("proceed should be returned");
        assert!(response.starts_with("<proceed"));

        let mut closed = std::io::Cursor::new(Vec::new());
        let err = XmppNegotiator::read_until_starttls_response(&mut closed)
            .await
            .expect_err("EOF before a STARTTLS answer must fail");
        assert!(matches!(
            err,
            crate::error::TlsError::ConnectionClosed { .. }
        ));

        // A truncated multi-byte character is buffered until more data arrives;
        // EOF before it completes must still be reported as a closed connection.
        let mut truncated = std::io::Cursor::new(vec![0xc3]);
        let err = XmppNegotiator::read_until_starttls_response(&mut truncated)
            .await
            .expect_err("EOF inside a UTF-8 sequence must fail");
        assert!(matches!(
            err,
            crate::error::TlsError::ConnectionClosed { .. }
        ));
    }

    #[tokio::test]
    async fn test_read_stream_features_handles_single_byte_stream_delivery() {
        // A one-byte duplex buffer forces one read per byte, so the reader
        // sees both an incomplete UTF-8 prefix and non-matching partial data.
        let (mut client, mut server) = tokio::io::duplex(1);
        let writer = tokio::spawn(async move {
            server
                .write_all("\u{00e9}<stream:features/>".as_bytes())
                .await
                .expect("fixture write");
        });

        let response = XmppNegotiator::read_stream_features(&mut client)
            .await
            .expect("start tag should be found after byte-wise delivery");
        assert_eq!(response, "\u{00e9}<stream:features/>");

        writer.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_until_starttls_response_accepts_split_utf8_before_proceed() {
        let mut client = OneByteReader::new("é<proceed/>".as_bytes());

        let response = XmppNegotiator::read_until_starttls_response(&mut client)
            .await
            .expect("a split UTF-8 prefix should decode after the next read");

        assert_eq!(response, "é<proceed");
    }

    #[tokio::test]
    async fn test_read_until_starttls_response_connection_closed() {
        let (mut client, server) = tokio::io::duplex(16);
        drop(server);

        let err = XmppNegotiator::read_until_starttls_response(&mut client)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("Connection closed"));
    }

    #[tokio::test]
    async fn test_read_until_starttls_response_rejects_invalid_utf8() {
        let mut client = OneByteReader::new(b"\xff");

        let err = XmppNegotiator::read_until_starttls_response(&mut client)
            .await
            .expect_err("invalid UTF-8 should fail before accepting a STARTTLS response");

        assert!(format!("{err}").contains("not valid UTF-8"));
    }

    #[tokio::test]
    async fn test_xmpp_negotiate_starttls_success() {
        let result =
            negotiate_xmpp_response(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>").await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_xmpp_negotiate_starttls_failure_response() {
        let result =
            negotiate_xmpp_response(b"<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_xmpp_negotiate_starttls_ignores_unrelated_self_closing_tags() {
        let result = negotiate_xmpp_response(
            b"<stream:error/><proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
        )
        .await;
        assert!(result.is_ok());
    }

    #[test]
    fn test_stream_features_complete_variants() {
        let complete = [
            "<stream:features/>",
            "<stream:features />",
            "<stream:features></stream:features>",
            "<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams'><stream:features/>",
            "<features xmlns='http://etherx.jabber.org/streams'/>",
            "<str:features><tls:starttls xmlns:tls='urn:ietf:params:xml:ns:xmpp-tls'/></str:features>",
            "<stream:features a='x>y'/>",
            "<stream:features a=\"/>\"></stream:features>",
        ];
        for response in complete {
            assert!(
                XmppNegotiator::stream_features_complete(response),
                "{response} should be complete"
            );
        }
        let incomplete = [
            "",
            "<stream:stream>",
            "<stream:features",
            "<stream:features a='/>",
            "<stream:features>",
            "<stream:features><starttls/>",
            "<stream:features></str:features>",
            "<stream:features><!-- </stream:features> -->",
            "<!-- <stream:features/> -->",
            "<stream:features-extra/>",
        ];
        for response in incomplete {
            assert!(
                !XmppNegotiator::stream_features_complete(response),
                "{response} should be incomplete"
            );
        }
    }

    #[test]
    fn test_contains_xml_start_tag_accepts_namespace_prefix() {
        assert!(XmppNegotiator::contains_xml_start_tag(
            "<tls:starttls xmlns:tls='urn:ietf:params:xml:ns:xmpp-tls'/>",
            "starttls"
        ));
        assert!(!XmppNegotiator::contains_xml_start_tag(
            "</starttls><?starttls?>",
            "starttls"
        ));
    }

    async fn negotiate_xmpp_features(features: &'static [u8]) -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buffer = vec![0u8; 2048];
            let _ = stream.read(&mut buffer).await.unwrap();
            stream.write_all(features).await.unwrap();
            // Keep the stream open, as a real server does, so a negotiator
            // still waiting for more features would hit the timeout below.
            let _ = stream.read(&mut buffer).await;
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            XmppNegotiator::new("example.com".to_string(), false).negotiate_starttls(&mut client),
        )
        .await
        .expect("features without STARTTLS must be reported without waiting for a timeout");
        drop(client);
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn test_xmpp_reports_missing_starttls_for_empty_features() {
        for features in [
            &b"<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features/>"[..],
            b"<stream:stream><stream:features></stream:features>",
            b"<stream:stream><features xmlns='http://etherx.jabber.org/streams'/>",
        ] {
            let error = negotiate_xmpp_features(features)
                .await
                .expect_err("features without starttls must fail");
            assert!(
                error.to_string().contains("does not offer STARTTLS"),
                "got: {error}"
            );
        }
    }
}
