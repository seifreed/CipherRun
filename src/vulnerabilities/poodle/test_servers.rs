// In-process TLS servers for the POODLE probe tests.

use openssl::asn1::Asn1Time;
use openssl::dh::Dh;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslMethod, SslOptions, SslVerifyMode, SslVersion};
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc;
use std::time::Duration;

/// `SSL_OP_NO_EXTENDED_MASTER_SECRET`.
const NO_EXTENDED_MASTER_SECRET: u64 = 1;

/// What the in-process server does after the handshake.
#[derive(Clone, Copy)]
pub(super) enum AfterHandshake {
    /// Read records until an error, then drop the connection.
    ReadThenClose,
    /// Keep the connection open without reading for this long.
    Hold(Duration),
}

/// Serve `connections` TLS connections on a loopback port; whatever the
/// server application reads is sent to the returned channel.
pub(super) fn spawn_server(
    acceptor: SslAcceptor,
    connections: usize,
    after: AfterHandshake,
) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..connections {
            let (socket, _) = listener.accept().unwrap();
            let Ok(mut tls) = acceptor.accept(socket) else {
                continue;
            };
            match after {
                AfterHandshake::ReadThenClose => {
                    let mut buf = [0u8; 512];
                    while let Ok(n) = tls.ssl_read(&mut buf) {
                        let _ = sender.send(buf[..n].to_vec());
                    }
                }
                AfterHandshake::Hold(duration) => std::thread::sleep(duration),
            }
        }
    });
    (addr, receiver)
}

/// A fresh self-signed RSA-2048 key and certificate.
pub(super) fn rsa_identity() -> (PKey<Private>, X509) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut cert = X509Builder::new().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    (key, cert.build())
}

/// Options of an in-process RSA server.
#[derive(Clone, Copy)]
pub(super) struct RsaServer<'a> {
    pub(super) version: SslVersion,
    pub(super) ciphers: &'a str,
    pub(super) groups: &'a str,
    pub(super) extended_master_secret: bool,
    pub(super) request_certificate: bool,
}

impl<'a> RsaServer<'a> {
    pub(super) fn new(version: SslVersion, ciphers: &'a str) -> Self {
        Self {
            version,
            ciphers,
            groups: "X25519:P-256:P-384",
            extended_master_secret: true,
            request_certificate: false,
        }
    }

    /// An acceptor for exactly `version`, with an RSA certificate, the
    /// RFC 7919 ffdhe2048 group for DHE and security level 0.
    pub(super) fn acceptor(self) -> SslAcceptor {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        let (key, cert) = rsa_identity();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_security_level(0);
        acceptor.clear_options(SslOptions::NO_TLSV1 | SslOptions::NO_TLSV1_1);
        acceptor.set_min_proto_version(Some(self.version)).unwrap();
        acceptor.set_max_proto_version(Some(self.version)).unwrap();
        acceptor.set_cipher_list(self.ciphers).unwrap();
        acceptor.set_groups_list(self.groups).unwrap();
        acceptor.set_tmp_dh(&Dh::get_2048_256().unwrap()).unwrap();
        acceptor.set_options(SslOptions::NO_TICKET);
        if !self.extended_master_secret {
            acceptor.set_options(SslOptions::from_bits_retain(NO_EXTENDED_MASTER_SECRET));
        }
        if self.request_certificate {
            acceptor.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
        }
        acceptor.build()
    }
}
