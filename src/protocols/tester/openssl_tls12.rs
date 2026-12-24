use super::ProtocolProbeOutcome;

pub(super) fn classify_handshake_error(
    error: &openssl::ssl::HandshakeError<std::net::TcpStream>,
) -> ProtocolProbeOutcome {
    use openssl::ssl::HandshakeError;

    match error {
        HandshakeError::SetupFailure(_) | HandshakeError::WouldBlock(_) => {
            ProtocolProbeOutcome::Inconclusive
        }
        // The server answered with a TLS 1.2 ServerHello (the probe offers
        // TLS 1.2 only, so a session cipher means one was accepted) and the
        // handshake failed later: a server that demands a client certificate
        // (OpenLDAP's TLSVerifyClient demand) still speaks TLS 1.2.
        HandshakeError::Failure(stream) if stream.ssl().current_cipher().is_some() => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "protocol.probe.tls12_failed_after_server_hello", protocol = "TLS 1.2", outcome = "supported", "TLS 1.2 handshake failed after the server's ServerHello");
            ProtocolProbeOutcome::Supported
        }
        HandshakeError::Failure(stream)
            if stream
                .error()
                .io_error()
                .is_some_and(super::is_handshake_refusal) =>
        {
            ProtocolProbeOutcome::Reset
        }
        HandshakeError::Failure(stream) => {
            classify_failure(stream.error().code(), &stream.error().to_string())
        }
    }
}

fn classify_failure(code: openssl::ssl::ErrorCode, details: &str) -> ProtocolProbeOutcome {
    use openssl::ssl::ErrorCode;

    match code {
        ErrorCode::SYSCALL
        | ErrorCode::ZERO_RETURN
        | ErrorCode::WANT_READ
        | ErrorCode::WANT_WRITE => ProtocolProbeOutcome::Inconclusive,
        _ if crate::utils::network::is_transport_anomaly_error(details) => {
            ProtocolProbeOutcome::Inconclusive
        }
        _ => ProtocolProbeOutcome::NotSupported,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{ProtocolProbeOutcome as Outcome, classify_failure, classify_handshake_error};
    use openssl::ssl::{ErrorCode, HandshakeError, SslConnector, SslMethod};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    fn handshake_error_from_alert() -> HandshakeError<TcpStream> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut header = [0; 5];
            stream.read_exact(&mut header).unwrap();
            let mut client_hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut client_hello).unwrap();
            stream.write_all(&[21, 3, 3, 0, 2, 2, 70]).unwrap();
        });
        let stream = TcpStream::connect(addr).unwrap();
        let connector = SslConnector::builder(SslMethod::tls()).unwrap().build();
        let error = connector
            .configure()
            .unwrap()
            .connect("localhost", stream)
            .unwrap_err();
        server.join().unwrap();
        error
    }

    /// A server that demands a client certificate sends its ServerHello and
    /// then fails the handshake: TLS 1.2 is still supported.
    #[test]
    fn a_handshake_failing_after_the_server_hello_is_supported() {
        use openssl::pkey::PKey;
        use openssl::ssl::{SslAcceptor, SslVerifyMode, SslVersion};
        use openssl::x509::X509;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acceptor
                .set_private_key(
                    &PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap(),
                )
                .unwrap();
            acceptor
                .set_certificate(&X509::from_der(cert.der()).unwrap())
                .unwrap();
            acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
            let acceptor = acceptor.build();
            let (stream, _) = listener.accept().unwrap();
            assert!(acceptor.accept(stream).is_err(), "no client certificate");
        });
        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        builder.set_verify(openssl::ssl::SslVerifyMode::NONE);
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        let error = builder
            .build()
            .configure()
            .unwrap()
            .connect("localhost", TcpStream::connect(addr).unwrap())
            .unwrap_err();
        server.join().unwrap();
        assert_eq!(classify_handshake_error(&error), Outcome::Supported);
    }

    #[test]
    fn setup_failures_are_inconclusive() {
        let error = HandshakeError::<TcpStream>::SetupFailure(openssl::error::ErrorStack::get());

        assert_eq!(classify_handshake_error(&error), Outcome::Inconclusive);
    }

    #[test]
    fn classifies_server_protocol_alerts() {
        let error = handshake_error_from_alert();

        assert!(matches!(&error, HandshakeError::Failure(_)));
        assert_eq!(classify_handshake_error(&error), Outcome::NotSupported);
    }

    #[test]
    fn retryable_openssl_codes_are_inconclusive() {
        for code in [
            ErrorCode::SYSCALL,
            ErrorCode::ZERO_RETURN,
            ErrorCode::WANT_READ,
            ErrorCode::WANT_WRITE,
        ] {
            assert_eq!(classify_failure(code, ""), Outcome::Inconclusive);
        }
    }

    #[test]
    fn transport_anomalies_are_inconclusive() {
        assert_eq!(
            classify_failure(ErrorCode::SSL, "unexpected eof while reading"),
            Outcome::Inconclusive
        );
    }

    #[test]
    fn protocol_alerts_are_not_supported() {
        assert_eq!(
            classify_failure(ErrorCode::SSL, "tlsv1 alert protocol version"),
            Outcome::NotSupported
        );
    }

    /// A handshake the server reset is handed to the probe's reset
    /// handling, not classified by its OpenSSL code.
    #[test]
    fn a_reset_handshake_is_a_reset() {
        let stream = crate::utils::test_support::connection_reset_after(&[]);
        let connector = SslConnector::builder(SslMethod::tls()).unwrap().build();
        let error = connector
            .configure()
            .unwrap()
            .connect("localhost", stream)
            .unwrap_err();
        assert_eq!(classify_handshake_error(&error), Outcome::Reset);
    }
}
