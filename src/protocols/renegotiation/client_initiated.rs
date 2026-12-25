//! Client-initiated renegotiation attempt over a real OpenSSL TLS 1.2 session.
//!
//! The attempt asks the server for a fresh handshake inside the established
//! channel (`SSL_renegotiate` + `SSL_do_handshake`). Against a server without
//! RFC 5746 support it runs with legacy renegotiation allowed, so a completed
//! handshake proves the server performs insecure renegotiation
//! (CVE-2009-3555). Against an RFC 5746 server it measures whether
//! client-initiated renegotiation is accepted at all (CVE-2011-1473).

use foreign_types_shared::ForeignTypeRef;
use openssl::ssl::{
    ErrorCode, SslConnector, SslMethod, SslOptions, SslStream, SslVerifyMode, SslVersion,
};
use std::net::TcpStream;
use std::os::raw::c_int;

/// How many renegotiations are requested on one connection, to tell an
/// unlimited server from one that rate-limits after the first.
pub const RENEGOTIATION_ATTEMPTS: u8 = 3;

unsafe extern "C" {
    fn SSL_renegotiate(ssl: *mut openssl_sys::SSL) -> c_int;
}

/// Outcome of asking the server to renegotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenegotiationAttempt {
    /// The server completed this many renegotiations before stopping.
    Accepted(u8),
    /// The server answered with an alert or closed the connection.
    Refused,
    /// The server kept the connection open but never answered the request.
    Ignored,
    /// No TLS 1.2 session could be set up, so nothing was learned.
    Inconclusive,
}

/// How one renegotiation attempt ended: an outcome, or a reset whose
/// meaning depends on whether the backend throttles this client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AttemptRun {
    Done(RenegotiationAttempt),
    /// The TLS 1.2 handshake was reset: nothing was learned.
    HandshakeReset,
    /// The connection was reset on the first renegotiation request.
    RenegotiationReset,
}

enum Step {
    Done,
    Refused,
    Reset,
    Ignored,
    LocalRefusal,
}

/// Set up a TLS 1.2 session on `stream` and request renegotiations.
pub(super) fn attempt(
    stream: TcpStream,
    hostname: &str,
    use_sni: bool,
    allow_legacy: bool,
) -> crate::Result<AttemptRun> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_verify(SslVerifyMode::NONE);
    // Offer every suite at security level 0: a server with only legacy suites or
    // a 1024-bit DH group still renegotiates, and OpenSSL's default policy
    // would otherwise abort the handshake locally and leave it untested.
    crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;
    if allow_legacy {
        builder.set_options(
            SslOptions::ALLOW_UNSAFE_LEGACY_RENEGOTIATION
                // OpenSSL 3 refuses servers without RFC 5746 unless this is set.
                | SslOptions::from_bits_retain(openssl_sys::SSL_OP_LEGACY_SERVER_CONNECT),
        );
    }
    let connector = builder.build();
    match connector
        .configure()?
        .use_server_name_indication(use_sni)
        .connect(hostname, stream)
    {
        Ok(mut tls) => Ok(renegotiate_repeatedly(&mut tls)),
        Err(err) if crate::utils::backend_pacer::handshake_reset(&err).is_some() => {
            Ok(AttemptRun::HandshakeReset)
        }
        Err(err) => {
            tracing::warn!(event_name = "protocol.renegotiation.handshake_failed", outcome = "inconclusive", error = %err, "TLS 1.2 handshake for the renegotiation attempt failed");
            Ok(AttemptRun::Done(RenegotiationAttempt::Inconclusive))
        }
    }
}

fn renegotiate_repeatedly(tls: &mut SslStream<TcpStream>) -> AttemptRun {
    let mut accepted = 0;
    for _ in 0..RENEGOTIATION_ATTEMPTS {
        match renegotiate_once(tls) {
            Step::Done => accepted += 1,
            Step::Reset if accepted == 0 => return AttemptRun::RenegotiationReset,
            step => return AttemptRun::Done(classify(accepted, step)),
        }
    }
    AttemptRun::Done(RenegotiationAttempt::Accepted(accepted))
}

fn classify(accepted: u8, step: Step) -> RenegotiationAttempt {
    if accepted > 0 {
        return RenegotiationAttempt::Accepted(accepted);
    }
    match step {
        Step::Refused | Step::Reset => RenegotiationAttempt::Refused,
        Step::Ignored => RenegotiationAttempt::Ignored,
        Step::Done | Step::LocalRefusal => RenegotiationAttempt::Inconclusive,
    }
}

fn renegotiate_once(tls: &mut SslStream<TcpStream>) -> Step {
    let ssl = tls.ssl().as_ptr();
    // SAFETY: `ssl` is the live SSL owned by `tls` for the whole call.
    if unsafe { SSL_renegotiate(ssl) } != 1 {
        #[rustfmt::skip]
        tracing::warn!(event_name = "protocol.renegotiation.local_refusal", outcome = "inconclusive", "Local OpenSSL refused to start a renegotiation");
        return Step::LocalRefusal;
    }
    match tls.do_handshake() {
        Ok(()) => Step::Done,
        Err(err) => {
            let timed_out = err.code() == ErrorCode::WANT_READ
                || err.io_error().is_some_and(|io| {
                    matches!(
                        io.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    )
                });
            tracing::debug!(event_name = "protocol.renegotiation.not_performed", timed_out, error = %err, "Server did not perform the requested renegotiation");
            if timed_out {
                Step::Ignored
            } else if crate::utils::backend_pacer::openssl_reset(&err).is_some() {
                Step::Reset
            } else {
                Step::Refused
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::time::Duration;

    /// OpenSSL 3 servers refuse client-initiated renegotiation unless this
    /// option (SSL_OP_ALLOW_CLIENT_RENEGOTIATION) is set.
    const ALLOW_CLIENT_RENEGOTIATION: u64 = 0x0000_0100;

    fn spawn_server(allow_client_renegotiation: bool) -> std::net::SocketAddr {
        let acceptor = crate::vulnerabilities::test_support::tls12_acceptor(false);
        if allow_client_renegotiation {
            // SAFETY: the context is owned by `acceptor` and not yet shared.
            unsafe {
                openssl_sys::SSL_CTX_set_options(
                    acceptor.context().as_ptr(),
                    ALLOW_CLIENT_RENEGOTIATION,
                );
            }
        }
        let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            if let Ok(mut tls) = ssl.accept(socket) {
                let mut buf = [0u8; 64];
                while matches!(tls.read(&mut buf), Ok(n) if n > 0) {}
            }
        });
        addr
    }

    fn client(addr: std::net::SocketAddr) -> TcpStream {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    }

    #[test]
    fn server_allowing_client_renegotiation_is_accepted_every_time() {
        let addr = spawn_server(true);
        let outcome = attempt(client(addr), "localhost", true, false).unwrap();
        assert_eq!(
            outcome,
            AttemptRun::Done(RenegotiationAttempt::Accepted(RENEGOTIATION_ATTEMPTS))
        );
    }

    #[test]
    fn legacy_cipher_only_server_is_still_tested() {
        let acceptor = crate::vulnerabilities::test_support::legacy_cipher_acceptor(
            SslVersion::TLS1_2,
            "AECDH-AES128-SHA",
        );
        // SAFETY: the context is owned by `acceptor` and not yet shared.
        unsafe {
            openssl_sys::SSL_CTX_set_options(
                acceptor.context().as_ptr(),
                ALLOW_CLIENT_RENEGOTIATION,
            );
        }
        let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            if let Ok(mut tls) = ssl.accept(socket) {
                let mut buf = [0u8; 64];
                while matches!(tls.read(&mut buf), Ok(n) if n > 0) {}
            }
        });
        let outcome = attempt(client(addr), "localhost", true, false).unwrap();
        assert_eq!(
            outcome,
            AttemptRun::Done(RenegotiationAttempt::Accepted(RENEGOTIATION_ATTEMPTS))
        );
    }

    #[test]
    fn server_refusing_client_renegotiation_is_refused() {
        let addr = spawn_server(false);
        let outcome = attempt(client(addr), "localhost", true, true).unwrap();
        assert_eq!(outcome, AttemptRun::Done(RenegotiationAttempt::Refused));
    }

    #[test]
    fn silent_server_after_handshake_is_ignored() {
        let acceptor = crate::vulnerabilities::test_support::tls12_acceptor(false);
        let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let tls = ssl.accept(socket);
            done_rx.recv().unwrap();
            drop(tls);
        });
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let outcome = attempt(stream, "localhost", true, false).unwrap();
        done_tx.send(()).unwrap();
        assert_eq!(outcome, AttemptRun::Done(RenegotiationAttempt::Ignored));
    }

    #[test]
    fn server_resetting_the_renegotiation_is_a_renegotiation_reset() {
        let acceptor = crate::vulnerabilities::test_support::tls12_acceptor(false);
        let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut tls = ssl.accept(socket).unwrap();
            // Wait for the renegotiation ClientHello, then abort with a RST.
            let mut buf = [0u8; 1];
            tls.get_mut().read_exact(&mut buf).unwrap();
            socket2::SockRef::from(tls.get_ref())
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        });
        // The tester reads it as a refusal unless the backend throttles.
        let outcome = attempt(client(addr), "localhost", true, false).unwrap();
        assert_eq!(outcome, AttemptRun::RenegotiationReset);
    }

    #[test]
    fn failed_handshake_is_inconclusive() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // A reply that is not TLS fails the handshake (a bare close could
        // reach the client as a reset, which the tester handles apart).
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut hello = [0u8; 4096];
            let _ = socket.read(&mut hello);
            std::io::Write::write_all(&mut socket, b"HTTP/1.1 400 Bad Request\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(200));
        });
        let outcome = attempt(client(addr), "localhost", false, false).unwrap();
        assert_eq!(
            outcome,
            AttemptRun::Done(RenegotiationAttempt::Inconclusive)
        );
    }

    #[test]
    fn local_openssl_refusal_is_inconclusive() {
        let addr = spawn_server(true);
        let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        builder.set_options(SslOptions::NO_RENEGOTIATION);
        let mut tls = builder.build().connect("localhost", client(addr)).unwrap();
        assert_eq!(
            renegotiate_repeatedly(&mut tls),
            AttemptRun::Done(RenegotiationAttempt::Inconclusive)
        );
    }

    #[test]
    fn partial_acceptance_counts_and_local_refusal_is_inconclusive() {
        assert_eq!(
            classify(1, Step::Refused),
            RenegotiationAttempt::Accepted(1)
        );
        assert_eq!(
            classify(0, Step::LocalRefusal),
            RenegotiationAttempt::Inconclusive
        );
        assert_eq!(classify(0, Step::Done), RenegotiationAttempt::Inconclusive);
    }
}
