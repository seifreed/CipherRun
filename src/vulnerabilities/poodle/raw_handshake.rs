// Raw TLS 1.0-1.2 client handshake of the POODLE padding-oracle probes
//
// The probes complete the handshake themselves instead of through OpenSSL's
// TLS stack, so they can negotiate every CBC suite of cbc_suites.rs (the
// vendored OpenSSL TLS stack has no 3DES, Camellia or SEED suites, and no
// OpenSSL has the ARIA-CBC ones) and own the record layer, TLS 1.0's chained IVs included. Supported key
// exchanges: RSA, DHE and ECDHE (X25519, P-256, P-384). The client offers
// extended_master_secret (RFC 7627) but never encrypt_then_mac (RFC 7366),
// which would hide any padding oracle. The server's signature and
// certificate are not verified: the probe only needs the session keys, and
// it checks them by decrypting the server's Finished message.

use crate::Result;
use crate::constants::{
    CONTENT_TYPE_ALERT, CONTENT_TYPE_CHANGE_CIPHER_SPEC, CONTENT_TYPE_HANDSHAKE,
    HANDSHAKE_TYPE_CERTIFICATE, HANDSHAKE_TYPE_CERTIFICATE_REQUEST,
    HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE, HANDSHAKE_TYPE_FINISHED, HANDSHAKE_TYPE_SERVER_HELLO,
    HANDSHAKE_TYPE_SERVER_HELLO_DONE, HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE,
};
use crate::protocols::handshake::ClientHelloBuilder;
use crate::protocols::{Extension, Protocol};
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::derive::Deriver;
use openssl::dh::Dh;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::hash::{MessageDigest, hash};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::rsa::Padding;
use openssl::x509::X509;
use std::io::{Read, Write};
use std::net::TcpStream;

use super::cbc_suites::{CbcProtocol, CbcSuite, KeyExchange};
use super::record_layer::{SessionKeys, prf, tls12_prf};

const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const EXTENSION_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXTENSION_RENEGOTIATION_INFO: u16 = 0xff01;
/// RSA, ECDSA, RSA-PSS and DSA with SHA-1/SHA-256/SHA-384/SHA-512.
const SIGNATURE_ALGORITHMS: &[(u8, u8)] = &[
    (4, 3),
    (5, 3),
    (6, 3),
    (8, 4),
    (8, 5),
    (8, 6),
    (4, 1),
    (5, 1),
    (6, 1),
    (2, 3),
    (2, 1),
    (2, 2),
    (4, 2),
];
/// Upper bound on buffered server handshake bytes.
const MAX_FLIGHT: usize = 256 * 1024;

fn malformed(what: &str) -> crate::TlsError {
    crate::TlsError::Other(format!("CBC probe handshake: malformed {what}"))
}

fn aborted() -> crate::TlsError {
    crate::TlsError::Other(
        "CBC probe handshake: the server aborted the handshake after ServerHello".to_string(),
    )
}

/// Cursor over a handshake message body.
struct Reader<'a> {
    data: &'a [u8],
    what: &'static str,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], what: &'static str) -> Self {
        Self { data, what }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if len > self.data.len() {
            return Err(malformed(self.what));
        }
        let (head, rest) = self.data.split_at(len);
        self.data = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn vec8(&mut self) -> Result<&'a [u8]> {
        let len = self.u8()?;
        self.take(len.into())
    }

    fn vec16(&mut self) -> Result<&'a [u8]> {
        let len = self.u16()?;
        self.take(len.into())
    }

    fn vec24(&mut self) -> Result<&'a [u8]> {
        let len = self.take(3)?;
        self.take(u32::from_be_bytes([0, len[0], len[1], len[2]]) as usize)
    }
}

fn vector8(data: &[u8]) -> Vec<u8> {
    [&[data.len() as u8], data].concat()
}

fn vector16(data: &[u8]) -> Vec<u8> {
    [&(data.len() as u16).to_be_bytes()[..], data].concat()
}

fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u32).to_be_bytes();
    [&[kind, len[1], len[2], len[3]], body].concat()
}

fn record(content_type: u8, protocol: CbcProtocol, fragment: &[u8]) -> Vec<u8> {
    let version = protocol.version();
    [
        &[content_type, version[0], version[1]],
        &vector16(fragment)[..],
    ]
    .concat()
}

/// Read one record; `None` on a clean close before its first byte.
fn read_record(stream: &mut TcpStream) -> Result<Option<(u8, Vec<u8>)>> {
    let timeout = stream.read_timeout().ok().flatten();
    let read_error = |error| read_error(error, timeout);
    let mut header = [0u8; 5];
    if stream.read(&mut header[..1]).map_err(read_error)? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut header[1..]).map_err(read_error)?;
    let mut fragment = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
    stream.read_exact(&mut fragment).map_err(read_error)?;
    Ok(Some((header[0], fragment)))
}

/// The socket's read timeout surfaces as `WouldBlock` (EAGAIN, "Resource
/// temporarily unavailable") or `TimedOut`: the server did not answer in
/// time, which the verdict details must say.
fn read_error(error: std::io::Error, timeout: Option<std::time::Duration>) -> crate::TlsError {
    match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            crate::TlsError::Timeout { duration: timeout }
        }
        _ => error.into(),
    }
}

/// Handshake messages read so far and the transcript they belong to.
#[derive(Default)]
struct Flight {
    pending: Vec<u8>,
    transcript: Vec<u8>,
}

impl Flight {
    /// The next server handshake message (type and body); `None` when the
    /// server sent an alert or closed the connection instead.
    fn next_message(&mut self, stream: &mut TcpStream) -> Result<Option<(u8, Vec<u8>)>> {
        loop {
            if let Some(len) = self.complete_message_len() {
                let message: Vec<u8> = self.pending.drain(..len).collect();
                self.transcript.extend(&message);
                return Ok(Some((message[0], message[4..].to_vec())));
            }
            match read_record(stream)? {
                Some((CONTENT_TYPE_HANDSHAKE, fragment))
                    if self.pending.len() + fragment.len() <= MAX_FLIGHT =>
                {
                    self.pending.extend(fragment);
                }
                // A warning alert (unrecognized_name for the SNI) does not
                // end the handshake.
                Some((CONTENT_TYPE_ALERT, fragment))
                    if crate::protocols::tls_record::is_non_closing_warning(&fragment) => {}
                None | Some((CONTENT_TYPE_ALERT, _)) => return Ok(None),
                Some(_) => return Err(malformed("server handshake flight")),
            }
        }
    }

    /// Length of the first buffered message, once it is complete.
    fn complete_message_len(&self) -> Option<usize> {
        let header = self.pending.get(..4)?;
        let len = 4 + u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
        (self.pending.len() >= len).then_some(len)
    }
}

/// What the ServerHello settled.
struct Hello {
    suite: &'static CbcSuite,
    server_random: Vec<u8>,
    extended_master_secret: bool,
}

/// Send a ClientHello offering `offered` over `protocol` and read the
/// ServerHello. `None`: the server refused (an alert, a clean close, or
/// another protocol version).
fn hello(
    stream: &mut TcpStream,
    flight: &mut Flight,
    sni: Option<&str>,
    protocol: CbcProtocol,
    offered: &[&'static CbcSuite],
) -> Result<Option<Hello>> {
    let client_hello = client_hello(sni, protocol, offered)?;
    stream.write_all(&client_hello)?;
    flight.transcript.extend(&client_hello[5..]);
    let Some((kind, body)) = flight.next_message(stream)? else {
        return Ok(None);
    };
    if kind != HANDSHAKE_TYPE_SERVER_HELLO {
        return Err(malformed("ServerHello"));
    }
    let mut reader = Reader::new(&body, "ServerHello");
    let version = reader.u16()?;
    let server_random = reader.take(32)?.to_vec();
    reader.vec8()?;
    let cipher = reader.u16()?;
    reader.u8()?;
    let mut extended_master_secret = false;
    let mut extensions = Reader::new(
        if reader.data.is_empty() {
            &[]
        } else {
            reader.vec16()?
        },
        "ServerHello extensions",
    );
    while !extensions.data.is_empty() {
        extended_master_secret |= extensions.u16()? == EXTENSION_EXTENDED_MASTER_SECRET;
        extensions.vec16()?;
    }
    if version != protocol.wire_version() {
        return Ok(None);
    }
    let suite = offered
        .iter()
        .find(|suite| suite.id == cipher)
        .ok_or_else(|| {
            crate::TlsError::Other(format!(
                "CBC probe handshake: the server chose suite 0x{cipher:04x}, which was not offered"
            ))
        })?;
    Ok(Some(Hello {
        suite,
        server_random,
        extended_master_secret,
    }))
}

fn client_hello(
    sni: Option<&str>,
    protocol: CbcProtocol,
    offered: &[&'static CbcSuite],
) -> Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(match protocol {
        CbcProtocol::Tls10 => Protocol::TLS10,
        CbcProtocol::Tls11 => Protocol::TLS11,
        CbcProtocol::Tls12 => Protocol::TLS12,
    });
    builder.add_ciphers(&offered.iter().map(|suite| suite.id).collect::<Vec<_>>());
    if let Some(sni) = sni {
        builder.add_sni(sni)?;
    }
    builder
        .add_supported_groups(&[X25519, SECP256R1, SECP384R1])?
        .add_ec_point_formats()
        .add_extended_master_secret()
        .add_extension(Extension::new(EXTENSION_RENEGOTIATION_INFO, vec![0]));
    if protocol == CbcProtocol::Tls12 {
        builder.add_signature_algorithms(SIGNATURE_ALGORITHMS)?;
    }
    builder.build()
}

/// Send a ClientHello and return the suite the server picked; `None` when
/// it refused every offered suite over `protocol`.
pub(super) fn negotiate(
    stream: &mut TcpStream,
    sni: Option<&str>,
    protocol: CbcProtocol,
    offered: &[&'static CbcSuite],
) -> Result<Option<&'static CbcSuite>> {
    Ok(hello(stream, &mut Flight::default(), sni, protocol, offered)?.map(|hello| hello.suite))
}

/// Complete a full handshake with one of `offered` over `protocol` and
/// return the session's record state, ready for the record with sequence
/// number 1. `None` when the server refused every offered suite.
pub(super) fn establish(
    stream: &mut TcpStream,
    sni: Option<&str>,
    protocol: CbcProtocol,
    offered: &[&'static CbcSuite],
) -> Result<Option<SessionKeys>> {
    let mut flight = Flight::default();
    let Some(hello) = hello(stream, &mut flight, sni, protocol, offered)? else {
        return Ok(None);
    };
    let client_random = flight.transcript[6..38].to_vec();
    let (mut certificate, mut server_key_exchange, mut certificate_requested) = (None, None, false);
    loop {
        let (kind, body) = flight.next_message(stream)?.ok_or_else(aborted)?;
        match kind {
            HANDSHAKE_TYPE_CERTIFICATE => certificate = Some(body),
            HANDSHAKE_TYPE_SERVER_KEY_EXCHANGE => server_key_exchange = Some(body),
            HANDSHAKE_TYPE_CERTIFICATE_REQUEST => certificate_requested = true,
            HANDSHAKE_TYPE_SERVER_HELLO_DONE => break,
            _ => {}
        }
    }
    let (premaster, exchange) = match hello.suite.kx {
        KeyExchange::Rsa => rsa_exchange(protocol, certificate.as_deref())?,
        KeyExchange::Dhe => dhe_exchange(server_key_exchange.as_deref())?,
        KeyExchange::Ecdhe => ecdhe_exchange(server_key_exchange.as_deref())?,
    };
    // An empty Certificate answers a CertificateRequest (RFC 5246 §7.4.6).
    let mut messages = match certificate_requested {
        true => handshake_message(HANDSHAKE_TYPE_CERTIFICATE, &[0, 0, 0]),
        false => Vec::new(),
    };
    messages.extend(handshake_message(
        HANDSHAKE_TYPE_CLIENT_KEY_EXCHANGE,
        &exchange,
    ));
    flight.transcript.extend(&messages);

    let digest = tls12_prf(protocol, hello.suite);
    // RFC 7627 §4: the extended master secret is keyed to the session hash.
    let (label, seed): (&[u8], Vec<u8>) = match hello.extended_master_secret {
        true => (
            b"extended master secret",
            transcript_hash(digest, &flight.transcript)?,
        ),
        false => (
            b"master secret",
            [&client_random[..], &hello.server_random].concat(),
        ),
    };
    let master = prf(digest, &premaster, label, &seed, 48)?;
    let mut keys = SessionKeys::derive(
        protocol,
        hello.suite,
        &master,
        &[&hello.server_random[..], &client_random].concat(),
    )?;
    let finished_hash = transcript_hash(digest, &flight.transcript)?;
    let verify_data = prf(digest, &master, b"client finished", &finished_hash, 12)?;
    let finished = handshake_message(HANDSHAKE_TYPE_FINISHED, &verify_data);
    let mut flight_out = record(CONTENT_TYPE_HANDSHAKE, protocol, &messages);
    flight_out.extend(record(CONTENT_TYPE_CHANGE_CIPHER_SPEC, protocol, &[1]));
    let plaintext = keys.protect(0, CONTENT_TYPE_HANDSHAKE, &finished)?;
    flight_out.extend(keys.seal(CONTENT_TYPE_HANDSHAKE, &plaintext)?);
    stream.write_all(&flight_out)?;
    server_finished(stream, &mut keys)?;
    Ok(Some(keys))
}

/// Read the server's ChangeCipherSpec and Finished, and check that the
/// Finished message decrypts with the derived server keys.
fn server_finished(stream: &mut TcpStream, keys: &mut SessionKeys) -> Result<()> {
    let mut changed = false;
    loop {
        match read_record(stream)? {
            Some((CONTENT_TYPE_CHANGE_CIPHER_SPEC, _)) => changed = true,
            Some((CONTENT_TYPE_HANDSHAKE, fragment)) if changed => {
                return match keys.open_server(&fragment)? {
                    Some(plaintext) if plaintext.starts_with(&[HANDSHAKE_TYPE_FINISHED, 0, 0, 12]) => {
                        Ok(())
                    }
                    _ => Err(crate::TlsError::Other(
                        "CBC probe handshake: the server Finished message did not decrypt with the derived keys".to_string(),
                    )),
                };
            }
            // A NewSessionTicket before the server's ChangeCipherSpec.
            Some((CONTENT_TYPE_HANDSHAKE, _)) => {}
            Some((CONTENT_TYPE_ALERT, fragment)) => {
                let description = keys.alert_description(&fragment)?;
                return Err(crate::TlsError::Other(format!(
                    "CBC probe handshake: the server rejected the client Finished (alert {description:?})"
                )));
            }
            _ => return Err(aborted()),
        }
    }
}

/// Handshake hash for the Finished message and the extended master secret:
/// the PRF hash for TLS 1.2, MD5 followed by SHA-1 before it.
fn transcript_hash(tls12_digest: Option<MessageDigest>, transcript: &[u8]) -> Result<Vec<u8>> {
    Ok(match tls12_digest {
        Some(digest) => hash(digest, transcript)?.to_vec(),
        None => [
            &hash(MessageDigest::md5(), transcript)?[..],
            &hash(MessageDigest::sha1(), transcript)?[..],
        ]
        .concat(),
    })
}

/// RSA key transport: a random premaster secret (offered version first)
/// encrypted to the server certificate's key. Returns the premaster secret
/// and the ClientKeyExchange body.
fn rsa_exchange(protocol: CbcProtocol, certificate: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut certificates = Reader::new(
        certificate.ok_or_else(|| malformed("Certificate"))?,
        "Certificate",
    );
    let mut list = Reader::new(certificates.vec24()?, "Certificate");
    let rsa = X509::from_der(list.vec24()?)?.public_key()?.rsa()?;
    let mut premaster = protocol.version().to_vec();
    premaster.resize(48, 0);
    openssl::rand::rand_bytes(&mut premaster[2..])?;
    let mut encrypted = vec![0u8; rsa.size() as usize];
    let len = rsa.public_encrypt(&premaster, &mut encrypted, Padding::PKCS1)?;
    encrypted.truncate(len);
    Ok((premaster, vector16(&encrypted)))
}

/// Finite-field Diffie-Hellman with the server's group (RFC 5246 §7.4.3).
fn dhe_exchange(server_key_exchange: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut reader = Reader::new(
        server_key_exchange.ok_or_else(|| malformed("ServerKeyExchange"))?,
        "DHE ServerKeyExchange",
    );
    let p = BigNum::from_slice(reader.vec16()?)?;
    let g = BigNum::from_slice(reader.vec16()?)?;
    let server_public = BigNum::from_slice(reader.vec16()?)?;
    let dh = Dh::from_pqg(p, None, g)?.generate_key()?;
    let premaster = dh_premaster(dh.prime_p(), dh.private_key(), &server_public)?;
    Ok((premaster, vector16(&dh.public_key().to_vec())))
}

/// The DHE premaster secret: Z = Ys^x mod p with its leading zero bytes
/// stripped (RFC 5246 §8.1.2). `Dh::compute_key` cannot be used: it returns a
/// `DH_size` buffer whatever length OpenSSL wrote, so a Z with a leading zero
/// byte (1 handshake in 256) came out shifted and the Finished failed.
fn dh_premaster(p: &BigNumRef, private: &BigNumRef, server_public: &BigNumRef) -> Result<Vec<u8>> {
    // RFC 7919 §5.1 / SP 800-56A: the peer value must lie in [2, p-2].
    let mut highest = p.to_owned()?;
    highest.sub_word(1)?;
    if server_public <= BigNum::from_u32(1)?.as_ref() || server_public >= highest.as_ref() {
        return Err(malformed("DHE ServerKeyExchange public value"));
    }
    let mut shared = BigNum::new()?;
    let mut context = BigNumContext::new()?;
    shared.mod_exp(server_public, private, p, &mut context)?;
    Ok(shared.to_vec())
}

/// Elliptic-curve Diffie-Hellman on the server's named group (RFC 8422).
fn ecdhe_exchange(server_key_exchange: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut reader = Reader::new(
        server_key_exchange.ok_or_else(|| malformed("ServerKeyExchange"))?,
        "ECDHE ServerKeyExchange",
    );
    // curve_type 3: named_curve.
    if reader.u8()? != 3 {
        return Err(malformed("ECDHE ServerKeyExchange"));
    }
    let group = reader.u16()?;
    let point = reader.vec8()?;
    let (private, public, peer) = match group {
        X25519 => {
            let private = PKey::generate_x25519()?;
            let public = private.raw_public_key()?;
            let peer = PKey::public_key_from_raw_bytes(point, Id::X25519)?;
            (private, public, peer)
        }
        SECP256R1 => nist_curve_keys(Nid::X9_62_PRIME256V1, point)?,
        SECP384R1 => nist_curve_keys(Nid::SECP384R1, point)?,
        other => {
            return Err(crate::TlsError::Other(format!(
                "CBC probe handshake: the server chose ECDHE group 0x{other:04x}, which was not offered"
            )));
        }
    };
    let mut deriver = Deriver::new(&private)?;
    deriver.set_peer(&peer)?;
    Ok((deriver.derive_to_vec()?, vector8(&public)))
}

/// A fresh key on `curve`, its uncompressed public point, and the server's
/// public key from `point`.
fn nist_curve_keys(curve: Nid, point: &[u8]) -> Result<(PKey<Private>, Vec<u8>, PKey<Public>)> {
    let group = EcGroup::from_curve_name(curve)?;
    let mut context = BigNumContext::new()?;
    let peer = EcPoint::from_bytes(&group, point, &mut context)?;
    let peer = PKey::from_ec_key(EcKey::from_public_key(&group, &peer)?)?;
    let private = EcKey::generate(&group)?;
    let public =
        private
            .public_key()
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)?;
    Ok((PKey::from_ec_key(private)?, public, peer))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "raw_handshake_tests.rs"]
mod tests;
