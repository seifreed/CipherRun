// TLS 1.0-1.2 CBC record layer of the POODLE padding-oracle probes
//
// Keys come from the TLS PRF (RFC 5246 §5 and §6.3, RFC 4346 §5 and §6.3,
// RFC 2246 §6.3). Records are MAC-then-encrypt (RFC 5246 §6.2.3.2): TLS
// 1.1/1.2 records carry an explicit random IV; TLS 1.0 records chain the IV,
// each record's IV being the last ciphertext block of the previous record in
// the same direction (the first being client_write_IV / server_write_IV).

use crate::Result;
use crate::constants::CONTENT_TYPE_APPLICATION_DATA;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Crypter, Mode};

use super::block_ciphers;
use super::cbc_suites::{BlockCipher, CbcProtocol, CbcSuite};

/// HMAC of `parts` under `key`.
pub(super) fn hmac(digest: MessageDigest, key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>> {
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

/// CBC encryption or decryption without padding (TLS pads records itself):
/// AES and 3DES through OpenSSL, Camellia, ARIA and SEED in Rust.
pub(super) fn cbc(
    cipher: BlockCipher,
    mode: Mode,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
) -> Result<Vec<u8>> {
    let Some(openssl) = cipher.openssl() else {
        return block_ciphers::cbc(cipher, mode, key, iv, input);
    };
    let mut crypter = Crypter::new(openssl, mode, key, Some(iv))?;
    crypter.pad(false);
    let mut output = vec![0u8; input.len() + openssl.block_size()];
    let mut written = crypter.update(input, &mut output)?;
    written += crypter.finalize(&mut output[written..])?;
    output.truncate(written);
    Ok(output)
}

/// Client and server record state of one session.
#[derive(Debug)]
pub(super) struct SessionKeys {
    pub(super) protocol: CbcProtocol,
    pub(super) suite: &'static CbcSuite,
    pub(super) client_mac_key: Vec<u8>,
    pub(super) client_key: Vec<u8>,
    pub(super) server_key: Vec<u8>,
    /// TLS 1.0: IV of the next client record.
    pub(super) client_iv: Vec<u8>,
    /// TLS 1.0: IV of the next server record.
    pub(super) server_iv: Vec<u8>,
}

impl SessionKeys {
    /// Slice the key block (RFC 5246 §6.3): client MAC key, server MAC key,
    /// client key, server key and, for TLS 1.0, client and server IVs.
    pub(super) fn derive(
        protocol: CbcProtocol,
        suite: &'static CbcSuite,
        master: &[u8],
        server_client_randoms: &[u8],
    ) -> Result<Self> {
        let (mac, key) = (suite.mac.len(), suite.cipher.key_len());
        let iv = match protocol.implicit_iv() {
            true => suite.cipher.block_len(),
            false => 0,
        };
        let block = prf(
            tls12_prf(protocol, suite),
            master,
            b"key expansion",
            server_client_randoms,
            2 * (mac + key + iv),
        )?;
        let keys = 2 * (mac + key);
        Ok(Self {
            protocol,
            suite,
            client_mac_key: block[..mac].to_vec(),
            client_key: block[2 * mac..2 * mac + key].to_vec(),
            server_key: block[2 * mac + key..keys].to_vec(),
            client_iv: block[keys..keys + iv].to_vec(),
            server_iv: block[keys + iv..].to_vec(),
        })
    }

    pub(super) fn block_len(&self) -> usize {
        self.suite.cipher.block_len()
    }

    /// MAC of a client record (RFC 5246 §6.2.3.1).
    pub(super) fn mac(&self, seq: u64, content_type: u8, data: &[u8]) -> Result<Vec<u8>> {
        let version = self.protocol.version();
        let length = (data.len() as u16).to_be_bytes();
        let header = [content_type, version[0], version[1], length[0], length[1]];
        hmac(
            self.suite.mac.digest(),
            &self.client_mac_key,
            &[&seq.to_be_bytes(), &header, data],
        )
    }

    /// MAC of an application_data record carrying `data`. Its sequence
    /// number is 1: the client Finished message was record 0 under the new
    /// keys.
    pub(super) fn record_mac(&self, data: &[u8]) -> Result<Vec<u8>> {
        self.mac(1, CONTENT_TYPE_APPLICATION_DATA, data)
    }

    /// Encrypt a block-aligned `plaintext` (data, MAC and padding) into a
    /// record: TLS 1.0 continues the CBC chain, TLS 1.1/1.2 prefix a random
    /// explicit IV.
    pub(super) fn seal(&mut self, content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut fragment = Vec::with_capacity(plaintext.len() + self.block_len());
        if !self.protocol.implicit_iv() {
            self.client_iv = vec![0u8; self.block_len()];
            openssl::rand::rand_bytes(&mut self.client_iv)?;
            fragment.extend(&self.client_iv);
        }
        let ciphertext = cbc(
            self.suite.cipher,
            Mode::Encrypt,
            &self.client_key,
            &self.client_iv,
            plaintext,
        )?;
        self.client_iv = ciphertext[ciphertext.len() - self.block_len()..].to_vec();
        fragment.extend(ciphertext);
        let version = self.protocol.version();
        let mut record = vec![content_type, version[0], version[1]];
        record.extend((fragment.len() as u16).to_be_bytes());
        record.extend(fragment);
        Ok(record)
    }

    /// Encrypt a crafted application_data record.
    pub(super) fn encrypt_record(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal(CONTENT_TYPE_APPLICATION_DATA, plaintext)
    }

    /// `data`, its MAC (sequence number `seq`) and valid TLS padding.
    pub(super) fn protect(&self, seq: u64, content_type: u8, data: &[u8]) -> Result<Vec<u8>> {
        let mut plaintext = [data, &self.mac(seq, content_type, data)?].concat();
        let pad = self.block_len() - plaintext.len() % self.block_len();
        plaintext.extend(std::iter::repeat_n((pad - 1) as u8, pad));
        Ok(plaintext)
    }

    /// Decrypt a server record fragment with the server write key; `None`
    /// when it is truncated or not block-aligned.
    pub(super) fn open_server(&mut self, fragment: &[u8]) -> Result<Option<Vec<u8>>> {
        let block = self.block_len();
        let explicit = match self.protocol.implicit_iv() {
            true => 0,
            false => block,
        };
        if fragment.len() < explicit + block || !fragment.len().is_multiple_of(block) {
            return Ok(None);
        }
        if explicit > 0 {
            self.server_iv = fragment[..explicit].to_vec();
        }
        let ciphertext = &fragment[explicit..];
        let plaintext = cbc(
            self.suite.cipher,
            Mode::Decrypt,
            &self.server_key,
            &self.server_iv,
            ciphertext,
        )?;
        self.server_iv = ciphertext[ciphertext.len() - block..].to_vec();
        Ok(Some(plaintext))
    }

    /// Description of an alert record fragment: decrypted with the server
    /// write key, or read directly from a 2-byte plaintext alert.
    /// `None`: the fragment is neither (truncated or not block-aligned).
    pub(super) fn alert_description(&mut self, fragment: &[u8]) -> Result<Option<u8>> {
        if let [_, description] = fragment {
            return Ok(Some(*description));
        }
        Ok(self.open_server(fragment)?.map(|plaintext| plaintext[1]))
    }
}

/// The TLS 1.2 PRF hash of `suite`; `None` (MD5/SHA-1) before TLS 1.2.
pub(super) fn tls12_prf(protocol: CbcProtocol, suite: &CbcSuite) -> Option<MessageDigest> {
    (protocol == CbcProtocol::Tls12).then(|| suite.prf_digest())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "record_layer_tests.rs"]
mod tests;
