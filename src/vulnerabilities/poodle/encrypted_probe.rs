// Encrypted CBC record probe shared by the POODLE padding-oracle checks
//
// A padding oracle only shows on records the server actually decrypts, so
// every oracle check (Zombie POODLE, GOLDENDOODLE, Sleeping POODLE and the
// OpenSSL 0-Length check, see `record_builder.rs` for the record vectors)
// completes a real TLS 1.1/1.2 handshake with an AES-CBC suite through
// OpenSSL, derives the session keys from the master secret and randoms with
// the TLS PRF (RFC 5246 §6.3, RFC 4346 §6.3), writes one crafted encrypted
// application_data record directly to the socket and records how the server
// reacts: which alert it sends (decrypted with the server write key), whether
// it sends application data, whether it closes the connection, and how long
// the first reaction took.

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
use super::record_builder::{CraftedRecord, application_request, crafted_plaintext};

/// `SSL_OP_NO_ENCRYPT_THEN_MAC` (ssl.h `SSL_OP_BIT(19)`), not exported by the
/// openssl crate. Encrypt-then-MAC (RFC 7366) changes the record layout: the
/// padding is checked only after the MAC, so no padding oracle can show.
const SSL_OP_NO_ENCRYPT_THEN_MAC: u64 = 1 << 19;

/// AES-CBC suites whose MAC is SHA-384: never stitched, so the 0-Length
/// oracle shows even on servers with AES-NI.
const SHA384_CBC_SUITES: &str =
    "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:DHE-RSA-AES256-SHA256:AES256-SHA256";
/// Every AES-CBC suite the probe can build records for.
const AES_CBC_SUITES: &str = "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA256:DHE-RSA-AES256-SHA256:DHE-RSA-AES128-SHA:DHE-RSA-AES256-SHA:AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA";

/// How long the probe waits for the server to react to the crafted record.
pub(super) const OBSERVE_WINDOW: Duration = Duration::from_secs(3);

/// Which AES-CBC suites the handshake offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CbcSuites {
    /// SHA-384 (and SHA-256 without a stitched implementation) suites first.
    Sha384,
    /// Any AES-CBC suite.
    AnyAesCbc,
}

impl CbcSuites {
    pub(super) fn cipher_list(self) -> &'static str {
        match self {
            Self::Sha384 => SHA384_CBC_SUITES,
            Self::AnyAesCbc => AES_CBC_SUITES,
        }
    }
}

/// How the server reacted to one crafted record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordReaction {
    /// An alert record came back.
    pub alerted: bool,
    /// The first alert's description, decrypted with the server write key;
    /// `None` without an alert or when the alert could not be decrypted.
    pub alert_description: Option<u8>,
    /// Application data came back (the server accepted the record).
    pub app_data: bool,
    /// The connection was closed (EOF or reset) within the observation window.
    pub closed: bool,
}

/// A reaction and the time from writing the record to the server's first
/// reaction (the whole window when it stayed silent).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct RecordObservation {
    pub reaction: RecordReaction,
    pub response_ms: f64,
}

/// Record parameters of a negotiated AES-CBC suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CbcSuite {
    pub(super) key_len: usize,
    pub(super) mac_len: usize,
    pub(super) prf_sha384: bool,
}

impl CbcSuite {
    fn mac_digest(self) -> MessageDigest {
        match self.mac_len {
            20 => MessageDigest::sha1(),
            32 => MessageDigest::sha256(),
            _ => MessageDigest::sha384(),
        }
    }
}

/// Parse the IANA name of an AES-CBC suite (`TLS_..._WITH_AES_128_CBC_SHA`).
pub(super) fn cbc_suite(standard_name: &str) -> Option<CbcSuite> {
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

/// HMAC of `parts` under `key`.
fn hmac(digest: MessageDigest, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
    let key = PKey::hmac(key)?;
    let mut signer = Signer::new(digest, &key)?;
    for part in parts {
        signer.update(part)?;
    }
    Ok(signer.sign_to_vec()?)
}

/// `P_hash` from RFC 5246 §5.
fn p_hash(digest: MessageDigest, secret: &[u8], seed: &[u8], len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut a = hmac(digest, secret, &[seed])?;
    while out.len() < len {
        out.extend(hmac(digest, secret, &[&a, seed])?);
        a = hmac(digest, secret, &[&a])?;
    }
    out.truncate(len);
    Ok(out)
}

/// TLS PRF: SHA-256/SHA-384 `P_hash` for TLS 1.2 (RFC 5246 §5), the
/// MD5 xor SHA-1 split for TLS 1.0/1.1 (RFC 4346 §5).
pub(super) fn prf(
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

/// Negotiated session secrets the keys are derived from.
pub(super) struct SessionSecrets<'a> {
    pub(super) tls12: bool,
    pub(super) standard_name: Option<&'a str>,
    pub(super) master: &'a [u8],
    /// server_random followed by client_random (the key expansion seed).
    pub(super) randoms: &'a [u8; 64],
}

/// Client and server record keys of one session (RFC 5246 §6.3 key block).
#[derive(Debug)]
pub(super) struct SessionKeys {
    pub(super) tls12: bool,
    pub(super) suite: CbcSuite,
    pub(super) client_mac_key: Vec<u8>,
    pub(super) client_key: Vec<u8>,
    pub(super) server_key: Vec<u8>,
}

impl SessionKeys {
    /// Derive the key block: client MAC key, server MAC key, client key,
    /// server key (TLS 1.1/1.2 IVs are explicit).
    pub(super) fn derive(secrets: &SessionSecrets<'_>) -> Result<Self> {
        let name = secrets.standard_name.unwrap_or("none");
        let suite = cbc_suite(name).ok_or_else(|| {
            crate::TlsError::Other(format!("crafted-record probe: no AES-CBC suite ({name})"))
        })?;
        if secrets.master.is_empty() {
            return Err(crate::TlsError::Other(
                "crafted-record probe: no master secret".to_string(),
            ));
        }
        let digest = secrets.tls12.then(|| match suite.prf_sha384 {
            true => MessageDigest::sha384(),
            false => MessageDigest::sha256(),
        });
        let (mac, key) = (suite.mac_len, suite.key_len);
        let block = prf(
            digest,
            secrets.master,
            b"key expansion",
            secrets.randoms,
            2 * (mac + key),
        )?;
        Ok(Self {
            tls12: secrets.tls12,
            suite,
            client_mac_key: block[..mac].to_vec(),
            client_key: block[2 * mac..2 * mac + key].to_vec(),
            server_key: block[2 * mac + key..].to_vec(),
        })
    }

    fn record_version(&self) -> [u8; 2] {
        if self.tls12 { [3, 3] } else { [3, 2] }
    }

    /// MAC of an application_data record carrying `data`. Its sequence
    /// number is 1: the client Finished message was record 0 under the new
    /// keys (RFC 5246 §6.2.3.1).
    pub(super) fn record_mac(&self, data: &[u8]) -> Result<Vec<u8>> {
        let version = self.record_version();
        let length = (data.len() as u16).to_be_bytes();
        let header = [
            CONTENT_TYPE_APPLICATION_DATA,
            version[0],
            version[1],
            length[0],
            length[1],
        ];
        hmac(
            self.suite.mac_digest(),
            &self.client_mac_key,
            &[&1u64.to_be_bytes(), &header, data],
        )
    }

    /// Encrypt a block-aligned `plaintext` into an application_data record
    /// with a random explicit IV.
    pub(super) fn encrypt_record(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut explicit_iv = [0u8; 16];
        openssl::rand::rand_bytes(&mut explicit_iv)?;
        let ciphertext = aes_cbc(Mode::Encrypt, &self.client_key, &explicit_iv, plaintext)?;
        let fragment_len = (explicit_iv.len() + ciphertext.len()) as u16;
        let version = self.record_version();
        let mut record = vec![CONTENT_TYPE_APPLICATION_DATA, version[0], version[1]];
        record.extend(fragment_len.to_be_bytes());
        record.extend(explicit_iv);
        record.extend(ciphertext);
        Ok(record)
    }

    /// Description of an alert record fragment: decrypted with the server
    /// write key, or read directly from a 2-byte plaintext alert.
    /// `None`: the fragment is neither (truncated or not block-aligned).
    pub(super) fn alert_description(&self, fragment: &[u8]) -> Result<Option<u8>> {
        if let [_, description] = fragment {
            return Ok(Some(*description));
        }
        if fragment.len() < 32 || !fragment.len().is_multiple_of(16) {
            return Ok(None);
        }
        let (iv, ciphertext) = fragment.split_at(16);
        let plaintext = aes_cbc(Mode::Decrypt, &self.server_key, iv, ciphertext)?;
        Ok(Some(plaintext[1]))
    }
}

/// AES-CBC without padding (TLS pads the records itself).
fn aes_cbc(mode: Mode, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>> {
    let cipher = if key.len() == 16 {
        Cipher::aes_128_cbc()
    } else {
        Cipher::aes_256_cbc()
    };
    let mut crypter = Crypter::new(cipher, mode, key, Some(iv))?;
    crypter.pad(false);
    let mut output = vec![0u8; input.len() + 16];
    let mut written = crypter.update(input, &mut output)?;
    written += crypter.finalize(&mut output[written..])?;
    output.truncate(written);
    Ok(output)
}

/// Read the negotiated version, suite, master secret and randoms from `ssl`
/// and derive the session keys.
fn session_keys(ssl: &SslRef) -> Result<SessionKeys> {
    let mut master = [0u8; 48];
    let master_len = ssl
        .session()
        .map_or(0, |session| session.master_key(&mut master));
    let mut randoms = [0u8; 64];
    ssl.server_random(&mut randoms[..32]);
    ssl.client_random(&mut randoms[32..]);
    // The connector only allows TLS 1.1 and 1.2.
    SessionKeys::derive(&SessionSecrets {
        tls12: ssl.version2() == Some(SslVersion::TLS1_2),
        standard_name: ssl
            .current_cipher()
            .and_then(|cipher| cipher.standard_name()),
        master: &master[..master_len],
        randoms: &randoms,
    })
}

/// Read until the server closes or `window` elapses.
fn observe_reaction(
    stream: &mut StdTcpStream,
    window: Duration,
    keys: &SessionKeys,
) -> Result<RecordObservation> {
    let start = Instant::now();
    let deadline = start + window;
    let mut first_reaction = None;
    let mut received = Vec::new();
    let mut buf = [0u8; 4096];
    let closed = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break false;
        }
        stream.set_read_timeout(Some(remaining))?;
        let read = stream.read(&mut buf);
        // A read timeout means the connection stayed open; any other error
        // (reset, abort) means the server tore it down.
        let timed_out = matches!(&read, Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut));
        if !timed_out {
            first_reaction.get_or_insert_with(|| start.elapsed());
        }
        match read {
            Ok(0) => break true,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(_) => break !timed_out,
        }
    };
    let mut reaction = classify_records(&received, keys)?;
    reaction.closed = closed;
    Ok(RecordObservation {
        reaction,
        response_ms: first_reaction.unwrap_or(window).as_secs_f64() * 1000.0,
    })
}

/// Classify the records the server sent (alerts are encrypted after the
/// handshake, so their description needs the server write key).
fn classify_records(bytes: &[u8], keys: &SessionKeys) -> Result<RecordReaction> {
    let mut reaction = RecordReaction {
        alerted: false,
        alert_description: None,
        app_data: false,
        closed: false,
    };
    let mut rest = bytes;
    while let [content_type, _, _, len_hi, len_lo, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*len_hi, *len_lo]));
        let fragment = tail.get(..len).unwrap_or(tail);
        match *content_type {
            CONTENT_TYPE_ALERT if !reaction.alerted => {
                reaction.alerted = true;
                reaction.alert_description = keys.alert_description(fragment)?;
            }
            CONTENT_TYPE_APPLICATION_DATA => reaction.app_data = true,
            _ => {}
        }
        rest = tail.get(len..).unwrap_or_default();
    }
    Ok(reaction)
}

/// Handshake with `suites`, send one crafted record and observe the reaction.
/// `Ok(None)`: the server negotiated none of the offered suites.
fn probe_blocking(
    stream: StdTcpStream,
    hostname: &str,
    use_sni: bool,
    suites: CbcSuites,
    record: CraftedRecord,
    starttls: bool,
    window: Duration,
) -> Result<Option<RecordObservation>> {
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
        // A handshake alert, or a server that closes the connection during
        // the handshake, refuses the offered suites.
        Err(HandshakeError::Failure(failed)) if handshake_refused(failed.error()) => {
            log_no_usable_suite(suites, failed.error());
            return Ok(None);
        }
        Err(error) => {
            return Err(crate::TlsError::Other(format!(
                "crafted-record probe handshake failed: {error}"
            )));
        }
    };
    let keys = session_keys(tls.ssl())?;
    let request = application_request(hostname, starttls, keys.suite.mac_len);
    let plaintext = crafted_plaintext(record, &keys, &request)?;
    let bytes = keys.encrypt_record(&plaintext)?;
    let socket = tls.get_mut();
    socket.write_all(&bytes)?;
    observe_reaction(socket, window, &keys).map(Some)
}

/// Send one crafted encrypted record to `target` and observe the reaction.
/// `Ok(None)`: none of `suites` could be negotiated over TLS 1.1/1.2.
pub(super) async fn crafted_record_reaction(
    target: &Target,
    record: CraftedRecord,
    suites: CbcSuites,
    options: ProbeOptions<'_>,
    window: Duration,
) -> Result<Option<RecordObservation>> {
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
    let starttls = options.starttls.is_some();
    crate::utils::task::spawn_blocking_with_current_span(move || {
        probe_blocking(stream, &hostname, use_sni, suites, record, starttls, window)
    })
    .await?
}

/// Whether a failed handshake means the server refused the offered suites:
/// an alert (or other TLS-level failure) or a clean close. A reset or timeout
/// is a transport failure.
fn handshake_refused(error: &openssl::ssl::Error) -> bool {
    let code = error.code();
    code == openssl::ssl::ErrorCode::SSL
        || (code == openssl::ssl::ErrorCode::SYSCALL && error.io_error().is_none())
}

fn log_no_usable_suite(suites: CbcSuites, error: &openssl::ssl::Error) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "vulnerability.poodle.crafted_record.no_usable_suite", ?suites, error_code = error.code().as_raw(), "POODLE crafted-record handshake found no usable AES-CBC suite");
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "encrypted_probe_tests.rs"]
mod tests;
