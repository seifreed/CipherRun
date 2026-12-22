// Camellia, ARIA and SEED in CBC mode for the POODLE-family record layer
//
// The linked OpenSSL decides which block ciphers its EVP layer has: the
// default vendored build lacks Camellia and SEED, and no OpenSSL implements
// the ARIA-CBC TLS suites. The probes encrypt these ciphers here instead, so
// servers whose CBC suites are only Camellia, ARIA or SEED can be tested on
// any build. Camellia and ARIA come from RustCrypto; SEED is seed.rs.

use super::cbc_suites::BlockCipher;
use super::seed::Seed;
use crate::Result;
use aria::{Aria128, Aria256};
use camellia::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, InvalidLength, KeyInit};
use camellia::{Camellia128, Camellia256};
use openssl::symm::Mode;

/// Block length of every cipher here.
const BLOCK: usize = 16;

/// A keyed block cipher.
enum Engine {
    Camellia128(Camellia128),
    Camellia256(Camellia256),
    Aria128(Aria128),
    Aria256(Aria256),
    Seed(Seed),
}

impl Engine {
    fn new(cipher: BlockCipher, key: &[u8]) -> Result<Self> {
        let invalid = |_: InvalidLength| {
            crate::TlsError::Other(format!("{cipher:?}: invalid key length {}", key.len()))
        };
        Ok(match cipher {
            BlockCipher::Camellia128 => {
                Self::Camellia128(Camellia128::new_from_slice(key).map_err(invalid)?)
            }
            BlockCipher::Camellia256 => {
                Self::Camellia256(Camellia256::new_from_slice(key).map_err(invalid)?)
            }
            BlockCipher::Aria128 => Self::Aria128(Aria128::new_from_slice(key).map_err(invalid)?),
            BlockCipher::Aria256 => Self::Aria256(Aria256::new_from_slice(key).map_err(invalid)?),
            BlockCipher::Seed => Self::Seed(Seed::new(
                &key.try_into().map_err(|_| invalid(InvalidLength))?,
            )),
            BlockCipher::Aes128 | BlockCipher::Aes256 | BlockCipher::TripleDes => {
                return Err(crate::TlsError::Other(format!(
                    "{cipher:?}-CBC is encrypted by OpenSSL"
                )));
            }
        })
    }

    fn process(&self, mode: Mode, block: &mut [u8; BLOCK]) {
        let mut array = Array::from(*block);
        match (self, mode) {
            (Self::Camellia128(c), Mode::Encrypt) => c.encrypt_block(&mut array),
            (Self::Camellia128(c), Mode::Decrypt) => c.decrypt_block(&mut array),
            (Self::Camellia256(c), Mode::Encrypt) => c.encrypt_block(&mut array),
            (Self::Camellia256(c), Mode::Decrypt) => c.decrypt_block(&mut array),
            (Self::Aria128(c), Mode::Encrypt) => c.encrypt_block(&mut array),
            (Self::Aria128(c), Mode::Decrypt) => c.decrypt_block(&mut array),
            (Self::Aria256(c), Mode::Encrypt) => c.encrypt_block(&mut array),
            (Self::Aria256(c), Mode::Decrypt) => c.decrypt_block(&mut array),
            (Self::Seed(c), Mode::Encrypt) => c.encrypt_block(&mut array.0),
            (Self::Seed(c), Mode::Decrypt) => c.decrypt_block(&mut array.0),
        }
        *block = array.0;
    }
}

/// CBC encryption or decryption without padding of whole 16-byte blocks.
pub(super) fn cbc(
    cipher: BlockCipher,
    mode: Mode,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
) -> Result<Vec<u8>> {
    let engine = Engine::new(cipher, key)?;
    let mut chain: [u8; BLOCK] = iv.try_into().map_err(|_| {
        crate::TlsError::Other(format!("{cipher:?}-CBC: invalid IV length {}", iv.len()))
    })?;
    if !input.len().is_multiple_of(BLOCK) {
        return Err(crate::TlsError::Other(format!(
            "{cipher:?}-CBC: input of {} bytes is not whole blocks",
            input.len()
        )));
    }
    let mut output = Vec::with_capacity(input.len());
    for chunk in input.as_chunks::<BLOCK>().0 {
        let mut block = *chunk;
        match mode {
            Mode::Encrypt => {
                block
                    .iter_mut()
                    .zip(chain)
                    .for_each(|(byte, prev)| *byte ^= prev);
                engine.process(mode, &mut block);
                chain = block;
            }
            Mode::Decrypt => {
                let ciphertext = block;
                engine.process(mode, &mut block);
                block
                    .iter_mut()
                    .zip(chain)
                    .for_each(|(byte, prev)| *byte ^= prev);
                chain = ciphertext;
            }
        }
        output.extend_from_slice(&block);
    }
    Ok(output)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "block_ciphers_tests.rs"]
mod tests;
