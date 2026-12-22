// OpenSSL 0-Length padding oracle probe (CVE-2019-1559)
//
// OpenSSL 1.0.2 before 1.0.2r did not enter its error state after sending a
// fatal alert (fix: commit e9bbefbf "Go into the error state if a fatal alert
// is sent or received"). An application that still calls SSL_shutdown() twice
// after a protocol error then reads on: when the rejected record decrypted to
// zero bytes of data (valid padding, MAC present but wrong), no plaintext is
// left over and the second SSL_shutdown() waits for the next record, keeping
// the TCP connection open; with invalid padding the leftover bytes are
// processed at once and the connection is closed. RUB-NDS found this in the
// wild ("hosts do not immediately close the TCP connection, regardless of the
// validity of the MAC", github.com/RUB-NDS/TLS-Padding-Oracles; Merget et al.,
// "Scalable Scanning and Automatic Classification of TLS Padding Oracle
// Vulnerabilities", USENIX Security 2019). Only non-stitched CBC suites are
// affected: AES-SHA1/SHA256 run stitched with AES-NI, SHA384 suites never do.
//
// The probe completes a real TLS 1.1/1.2 handshake with an AES-CBC suite,
// derives the client write key from the master secret (RFC 5246 §6.3,
// RFC 4346 §6.3), writes one encrypted application_data record whose
// plaintext is only a wrong MAC plus padding (valid or invalid), and records
// whether the server alerted and whether it closed the connection.

use crate::Result;
use crate::constants::{CONTENT_TYPE_ALERT, CONTENT_TYPE_APPLICATION_DATA, TLS_HANDSHAKE_TIMEOUT};
use crate::utils::network::Target;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::ssl::{
    HandshakeError, SslConnector, SslMethod, SslOptions, SslRef, SslVerifyMode, SslVersion,
};
use openssl::symm::{Cipher, Crypter, Mode};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::time::{Duration, Instant};

use super::network_probes::ProbeOptions;

/// `SSL_OP_NO_ENCRYPT_THEN_MAC` (ssl.h `SSL_OP_BIT(19)`), not exported by the
/// openssl crate. Encrypt-then-MAC (RFC 7366) changes the record layout and is
/// never negotiated by the affected OpenSSL 1.0.2 releases.
const SSL_OP_NO_ENCRYPT_THEN_MAC: u64 = 1 << 19;

/// AES-CBC suites whose MAC is SHA-384: never stitched, so the oracle shows
/// even on servers with AES-NI.
const SHA384_CBC_SUITES: &str =
    "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:DHE-RSA-AES256-SHA256:AES256-SHA256";
/// Every AES-CBC suite the probe can build records for.
const AES_CBC_SUITES: &str = "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA256:DHE-RSA-AES256-SHA256:DHE-RSA-AES128-SHA:DHE-RSA-AES256-SHA:AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA";

/// How long the probe waits for the server to close after the crafted record.
pub(super) const CLOSE_WINDOW: Duration = Duration::from_secs(3);

/// Which AES-CBC suites the handshake offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZeroLengthSuites {
    /// SHA-384 (and SHA-256 without a stitched implementation) suites first.
    Sha384,
    /// Any AES-CBC suite.
    AnyAesCbc,
}

impl ZeroLengthSuites {
    fn cipher_list(self) -> &'static str {
        match self {
            Self::Sha384 => SHA384_CBC_SUITES,
            Self::AnyAesCbc => AES_CBC_SUITES,
        }
    }
}

/// How the server reacted to one crafted record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZeroLengthReaction {
    /// An alert record came back.
    pub alerted: bool,
    /// The connection was closed (EOF or reset) within the observation window.
    pub closed: bool,
}

/// Record parameters of a negotiated AES-CBC suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CbcSuite {
    key_len: usize,
    mac_len: usize,
    prf_sha384: bool,
}

/// Parse the IANA name of an AES-CBC suite (`TLS_..._WITH_AES_128_CBC_SHA`).
fn cbc_suite(standard_name: &str) -> Option<CbcSuite> {
    let (_, bulk) = standard_name.split_once("_WITH_")?;
    let (key_len, mac) = if let Some(mac) = bulk.strip_prefix("AES_128_CBC_") {
        (16, mac)
    } else {
        (32, bulk.strip_prefix("AES_256_CBC_")?)
    };
    let (mac_len, prf_sha384) = match mac {
        "SHA" => (20, false),
        "SHA256" => (32, false),
        "SHA384" => (48, true),
        _ => return None,
    };
    Some(CbcSuite {
        key_len,
        mac_len,
        prf_sha384,
    })
}

/// `P_hash` from RFC 5246 §5.
fn p_hash(digest: MessageDigest, secret: &[u8], seed: &[u8], len: usize) -> Result<Vec<u8>> {
    let key = PKey::hmac(secret)?;
    let hmac = |parts: &[&[u8]]| -> Result<Vec<u8>> {
        let mut signer = Signer::new(digest, &key)?;
        for part in parts {
            signer.update(part)?;
        }
        Ok(signer.sign_to_vec()?)
    };
    let mut out = Vec::with_capacity(len);
    let mut a = hmac(&[seed])?;
    while out.len() < len {
        out.extend(hmac(&[&a, seed])?);
        a = hmac(&[&a])?;
    }
    out.truncate(len);
    Ok(out)
}

/// TLS PRF: SHA-256/SHA-384 `P_hash` for TLS 1.2 (RFC 5246 §5), the
/// MD5 xor SHA-1 split for TLS 1.0/1.1 (RFC 4346 §5).
fn prf(
    tls12_digest: Option<MessageDigest>,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let label_seed = [label, seed].concat();
    if let Some(digest) = tls12_digest {
        return p_hash(digest, secret, &label_seed, len);
    }
    let half = secret.len().div_ceil(2);
    let md5 = p_hash(MessageDigest::md5(), &secret[..half], &label_seed, len)?;
    let sha1 = p_hash(
        MessageDigest::sha1(),
        &secret[secret.len() - half..],
        &label_seed,
        len,
    )?;
    Ok(md5.iter().zip(sha1).map(|(x, y)| x ^ y).collect())
}

/// Plaintext of the crafted record: zero bytes of data, a wrong MAC and
/// padding that is either valid or wrong in its first byte.
fn zero_length_plaintext(mac_len: usize, valid_padding: bool) -> Vec<u8> {
    let pad_total = 16 - mac_len % 16;
    let pad_byte = (pad_total - 1) as u8;
    let mut plaintext = vec![0xA5; mac_len];
    plaintext.extend(std::iter::repeat_n(pad_byte, pad_total));
    if !valid_padding {
        plaintext[mac_len] ^= 0xFF;
    }
    plaintext
}

/// Encrypt `plaintext` into a TLS 1.1/1.2 application_data record with an
/// explicit IV.
fn encrypt_record(
    key: &[u8],
    explicit_iv: &[u8; 16],
    record_version: [u8; 2],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = if key.len() == 16 {
        Cipher::aes_128_cbc()
    } else {
        Cipher::aes_256_cbc()
    };
    let mut crypter = Crypter::new(cipher, Mode::Encrypt, key, Some(explicit_iv))?;
    crypter.pad(false);
    let mut ciphertext = vec![0u8; plaintext.len() + 16];
    let mut written = crypter.update(plaintext, &mut ciphertext)?;
    written += crypter.finalize(&mut ciphertext[written..])?;
    ciphertext.truncate(written);

    let fragment_len = (explicit_iv.len() + ciphertext.len()) as u16;
    let mut record = vec![
        CONTENT_TYPE_APPLICATION_DATA,
        record_version[0],
        record_version[1],
    ];
    record.extend(fragment_len.to_be_bytes());
    record.extend(explicit_iv);
    record.extend(ciphertext);
    Ok(record)
}

/// Negotiated session secrets the crafted record is built from.
struct SessionKeys<'a> {
    tls12: bool,
    standard_name: Option<&'a str>,
    master: &'a [u8],
    /// server_random followed by client_random (the key expansion seed).
    randoms: &'a [u8; 64],
}

/// Read the negotiated version, suite, master secret and randoms from `ssl`
/// and build the crafted record.
fn crafted_record(ssl: &SslRef, valid_padding: bool) -> Result<Vec<u8>> {
    let mut master = [0u8; 48];
    let master_len = ssl
        .session()
        .map_or(0, |session| session.master_key(&mut master));
    let mut randoms = [0u8; 64];
    ssl.server_random(&mut randoms[..32]);
    ssl.client_random(&mut randoms[32..]);
    // The connector only allows TLS 1.1 and 1.2.
    let keys = SessionKeys {
        tls12: ssl.version2() == Some(SslVersion::TLS1_2),
        standard_name: ssl
            .current_cipher()
            .and_then(|cipher| cipher.standard_name()),
        master: &master[..master_len],
        randoms: &randoms,
    };
    build_crafted_record(&keys, valid_padding)
}

/// Derive the client write key (RFC 5246 §6.3 key block) and encrypt the
/// zero-length plaintext with a random explicit IV.
fn build_crafted_record(keys: &SessionKeys<'_>, valid_padding: bool) -> Result<Vec<u8>> {
    let name = keys.standard_name.unwrap_or("none");
    let suite = cbc_suite(name).ok_or_else(|| {
        crate::TlsError::Other(format!("zero-length probe: no AES-CBC suite ({name})"))
    })?;
    if keys.master.is_empty() {
        return Err(crate::TlsError::Other(
            "zero-length probe: no master secret".to_string(),
        ));
    }
    let digest = keys.tls12.then(|| match suite.prf_sha384 {
        true => MessageDigest::sha384(),
        false => MessageDigest::sha256(),
    });
    // key_block = client MAC key, server MAC key, client key, server key, IVs.
    let key_offset = 2 * suite.mac_len;
    let key_len = key_offset + suite.key_len;
    let key_block = prf(digest, keys.master, b"key expansion", keys.randoms, key_len)?;
    let mut explicit_iv = [0u8; 16];
    openssl::rand::rand_bytes(&mut explicit_iv)?;
    let record_version = if keys.tls12 { [3, 3] } else { [3, 2] };
    let plaintext = zero_length_plaintext(suite.mac_len, valid_padding);
    encrypt_record(
        &key_block[key_offset..],
        &explicit_iv,
        record_version,
        &plaintext,
    )
}

/// Read until the server closes or `window` elapses.
fn observe_reaction(stream: &mut StdTcpStream, window: Duration) -> Result<ZeroLengthReaction> {
    let deadline = Instant::now() + window;
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    let closed = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break false;
        }
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut buf) {
            Ok(0) => break true,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            // A read timeout means the connection stayed open; any other
            // error (reset, abort) means the server tore it down.
            Err(error) => {
                break !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
            }
        }
    };
    Ok(ZeroLengthReaction {
        alerted: contains_alert_record(&received),
        closed,
    })
}

/// Whether `bytes` (a sequence of TLS records) holds an alert record. Alerts
/// are encrypted after the handshake, so only the record type is visible.
fn contains_alert_record(bytes: &[u8]) -> bool {
    let mut rest = bytes;
    while let [content_type, _, _, len_hi, len_lo, tail @ ..] = rest {
        if *content_type == CONTENT_TYPE_ALERT {
            return true;
        }
        let len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        rest = tail.get(len..).unwrap_or_default();
    }
    false
}

/// Handshake with `suites`, send one crafted record and observe the reaction.
/// `Ok(None)`: the server negotiated none of the offered suites.
fn probe_blocking(
    stream: StdTcpStream,
    hostname: &str,
    use_sni: bool,
    suites: ZeroLengthSuites,
    valid_padding: bool,
    window: Duration,
) -> Result<Option<ZeroLengthReaction>> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    // Certificate validity is assessed elsewhere; a verifying connector would
    // fail on bad-cert hosts before the probe runs.
    builder.set_verify(SslVerifyMode::NONE);
    builder.set_security_level(0);
    builder.set_min_proto_version(Some(SslVersion::TLS1_1))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_cipher_list(suites.cipher_list())?;
    builder.set_options(SslOptions::from_bits_retain(SSL_OP_NO_ENCRYPT_THEN_MAC));
    let connector = builder.build();
    let mut tls = match connector
        .configure()?
        .use_server_name_indication(use_sni)
        .connect(hostname, stream)
    {
        Ok(tls) => tls,
        Err(HandshakeError::Failure(failed))
            if failed.error().code() == openssl::ssl::ErrorCode::SSL =>
        {
            log_no_usable_suite(suites, failed.error());
            return Ok(None);
        }
        Err(error) => {
            return Err(crate::TlsError::Other(format!(
                "zero-length probe handshake failed: {error}"
            )));
        }
    };
    let record = crafted_record(tls.ssl(), valid_padding)?;
    let socket = tls.get_mut();
    socket.write_all(&record)?;
    observe_reaction(socket, window).map(Some)
}

/// Run one zero-length record probe against `target`.
pub(super) async fn zero_length_record_reaction(
    target: &Target,
    valid_padding: bool,
    suites: ZeroLengthSuites,
    options: ProbeOptions<'_>,
    window: Duration,
) -> Result<Option<ZeroLengthReaction>> {
    let addr = target
        .socket_addrs()
        .first()
        .copied()
        .ok_or(crate::TlsError::NoSocketAddresses)?;
    let starttls_host = options
        .starttls_hostname
        .unwrap_or(target.hostname.as_str());
    let stream = crate::utils::network::connect_with_starttls(
        addr,
        TLS_HANDSHAKE_TIMEOUT,
        options.starttls,
        starttls_host,
        options.starttls_server_mode,
    )
    .await?;
    let stream = crate::utils::network::into_blocking_std_stream(stream, TLS_HANDSHAKE_TIMEOUT)?;
    let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
        &target.hostname,
        options.sni_hostname.or(options.starttls_hostname),
    );
    crate::utils::task::spawn_blocking_with_current_span(move || {
        probe_blocking(stream, &hostname, use_sni, suites, valid_padding, window)
    })
    .await?
}

fn log_no_usable_suite(suites: ZeroLengthSuites, error: &openssl::ssl::Error) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.poodle.openssl_0length.no_usable_suite", ?suites, error_code = error.code().as_raw(), "OpenSSL 0-Length handshake found no usable AES-CBC suite");
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "zero_length_tests.rs"]
mod tests;
