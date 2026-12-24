// Debian Weak Keys Detection (CVE-2008-0166)
// GPL-3.0 License - Marc Rivero López (@seifreed)
//
// Debian's OpenSSL 0.9.8c-1 to 0.9.8g-9 (September 2006 to May 2008) seeded
// its random number generator from the process ID alone, so for each key size
// only 32768 keys per architecture and RNG state could ever be generated.
// SSL Labs scores such a key 0 in key exchange (grade F).
//
// The embedded table (`data/debian_blacklist.bin`, built by
// `scripts/gen_debian_blacklist.sh`) holds every RSA key of 512, 1024, 2048
// and 4096 bits listed by Debian's openssl-blacklist and
// openssl-blacklist-extra 0.5-3 packages, the lists `openssl-vulnkey` checks.
// A key is identified as `openssl-vulnkey` does it: the SHA-1 of the line
// `Modulus=<uppercase hex>\n` that `openssl rsa -noout -modulus` prints, of
// which Debian keeps the last 80 bits. The table keeps the first 48 of those
// 80 bits so it fits in the crates.io package; a random key matches by
// chance with probability 1179648 / 2^48 (about 4e-9).
//
// Debian published no openssl-generated weak-key list for other key types
// (openssh-blacklist lists ssh-keygen keys, which consume the PRNG
// differently), so only RSA moduli are checked.
//
// REFERENCES:
// - CVE-2008-0166: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2008-0166
// - Debian Security Advisory: https://www.debian.org/security/2008/dsa-1571

use openssl::x509::X509;
use std::borrow::Cow;
use std::sync::LazyLock;

/// Number of buckets: one per value of a key's first 16 bits.
const BUCKETS: usize = 1 << 16;
/// Size of the table header: one big-endian u16 count per bucket.
const HEADER_LEN: usize = BUCKETS * 2;

const EMBEDDED: &[u8] = include_bytes!("../../data/debian_blacklist.bin");
const _: () = assert!(
    table_is_well_formed(EMBEDDED),
    "data/debian_blacklist.bin is malformed or empty"
);
/// The last 32 bits of every embedded key, bucket after bucket.
static EMBEDDED_ENTRIES: &[[u8; 4]] = EMBEDDED.split_at(HEADER_LEN).1.as_chunks::<4>().0;
/// Index of each bucket's first entry, plus the total.
static EMBEDDED_OFFSETS: LazyLock<Vec<u32>> = LazyLock::new(|| {
    let counts = EMBEDDED.split_at(HEADER_LEN).0.as_chunks::<2>().0;
    offsets_from_counts(
        &counts
            .iter()
            .map(|count| u32::from(u16::from_be_bytes(*count)))
            .collect::<Vec<_>>(),
    )
});
static EMBEDDED_DETECTOR: LazyLock<DebianKeyDetector> = LazyLock::new(DebianKeyDetector::new);

/// Whether `raw` is a non-empty table: the bucket counts are followed by
/// exactly as many 4-byte entries as they add up to. Checked at compile time
/// for the embedded table.
const fn table_is_well_formed(raw: &[u8]) -> bool {
    if raw.len() < HEADER_LEN {
        return false;
    }
    let mut total = 0;
    let mut bucket = 0;
    while bucket < BUCKETS {
        total += u16::from_be_bytes([raw[2 * bucket], raw[2 * bucket + 1]]) as usize;
        bucket += 1;
    }
    total > 0 && raw.len() == HEADER_LEN + total * 4
}

fn offsets_from_counts(counts: &[u32]) -> Vec<u32> {
    let mut offsets = Vec::with_capacity(counts.len() + 1);
    let mut total = 0;
    offsets.push(total);
    for count in counts {
        total += count;
        offsets.push(total);
    }
    offsets
}

/// The 48-bit key the table stores for an RSA modulus (big-endian bytes,
/// leading zero bytes allowed): bytes 10 to 15 of the SHA-1 of
/// `Modulus=<uppercase hex>\n`, the first 48 of the 80 bits Debian's
/// blacklists keep.
pub fn modulus_fingerprint(modulus: &[u8]) -> [u8; 6] {
    let start = modulus
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(modulus.len());
    // OpenSSL's BN_bn2hex: two uppercase digits per byte, no leading zero bytes.
    let hex: String = modulus[start..]
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    let digest = openssl::sha::sha1(format!("Modulus={hex}\n").as_bytes());
    let mut key = [0u8; 6];
    key.copy_from_slice(&digest[10..16]);
    key
}

/// Debian weak key detector: looks RSA moduli up in a table of
/// [`modulus_fingerprint`]s.
pub struct DebianKeyDetector {
    offsets: Cow<'static, [u32]>,
    entries: Cow<'static, [[u8; 4]]>,
}

impl DebianKeyDetector {
    /// A detector over the embedded Debian openssl-blacklist table.
    pub fn new() -> Self {
        Self {
            offsets: Cow::Borrowed(EMBEDDED_OFFSETS.as_slice()),
            entries: Cow::Borrowed(EMBEDDED_ENTRIES),
        }
    }

    /// The shared detector over the embedded table.
    pub fn embedded() -> &'static Self {
        &EMBEDDED_DETECTOR
    }

    /// A detector over custom [`modulus_fingerprint`]s.
    pub fn with_fingerprints(mut fingerprints: Vec<[u8; 6]>) -> Self {
        fingerprints.sort_unstable();
        fingerprints.dedup();
        let mut counts = vec![0; BUCKETS];
        for key in &fingerprints {
            counts[usize::from(u16::from_be_bytes([key[0], key[1]]))] += 1;
        }
        let offsets = offsets_from_counts(&counts);
        let entries = fingerprints
            .iter()
            .map(|key| [key[2], key[3], key[4], key[5]])
            .collect::<Vec<_>>();
        Self {
            offsets: Cow::Owned(offsets),
            entries: Cow::Owned(entries),
        }
    }

    /// Whether the RSA modulus (big-endian bytes) is a known Debian weak key.
    pub fn is_weak_modulus(&self, modulus: &[u8]) -> bool {
        let key = modulus_fingerprint(modulus);
        let bucket = usize::from(u16::from_be_bytes([key[0], key[1]]));
        let range = self.offsets[bucket] as usize..self.offsets[bucket + 1] as usize;
        self.entries[range]
            .binary_search(&[key[2], key[3], key[4], key[5]])
            .is_ok()
    }

    /// Number of keys in the table.
    pub fn blacklist_size(&self) -> usize {
        self.entries.len()
    }
}

impl Default for DebianKeyDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether a certificate's RSA key is a known Debian weak key (CVE-2008-0166).
///
/// * `Ok(true)` - The certificate's RSA modulus is listed
/// * `Ok(false)` - It is not listed, or the key is not an RSA key
/// * `Err(_)` - The public key could not be read
///
/// ```no_run
/// use openssl::x509::X509;
/// use cipherrun::vulnerabilities::debian_keys::is_debian_weak_key;
///
/// # fn example(cert_der: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
/// let cert = X509::from_der(cert_der)?;
/// if is_debian_weak_key(&cert)? {
///     println!("WARNING: Certificate uses Debian weak key (CVE-2008-0166)");
/// }
/// # Ok(())
/// # }
/// ```
pub fn is_debian_weak_key(cert: &X509) -> Result<bool, String> {
    let public_key = cert
        .public_key()
        .map_err(|error| format!("Failed to extract public key: {error}"))?;
    Ok(public_key
        .rsa()
        .is_ok_and(|rsa| DebianKeyDetector::embedded().is_weak_modulus(&rsa.n().to_vec())))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;

    /// Debian openssl-blacklist 0.5-3 examples/bad_x509.pem: a 2048-bit
    /// certificate whose key `openssl-vulnkey` reports as compromised.
    const BAD_X509: &[u8] = include_bytes!("testdata/debian/bad_x509.pem");
    /// examples/good_x509.pem: the same certificate with a sound key.
    const GOOD_X509: &[u8] = include_bytes!("testdata/debian/good_x509.pem");
    /// examples/bad_rsa_4096.pem: a weak 4096-bit private key.
    const BAD_RSA_4096: &[u8] = include_bytes!("testdata/debian/bad_rsa_4096.pem");

    fn modulus_of_cert(pem: &[u8]) -> Vec<u8> {
        X509::from_pem(pem)
            .expect("fixture certificate")
            .public_key()
            .expect("fixture key")
            .rsa()
            .expect("RSA key")
            .n()
            .to_vec()
    }

    #[test]
    fn fingerprint_hashes_the_openssl_modulus_line() {
        // `openssl x509 -noout -modulus -in bad_x509.pem | sha1sum` is
        // 24a319be7f63b8b46e9cd10d992069d592fe1766; Debian lists its last 80
        // bits, d10d992069d592fe1766, of which the table keeps d10d992069d5.
        let modulus = modulus_of_cert(BAD_X509);
        let expected = [0xd1, 0x0d, 0x99, 0x20, 0x69, 0xd5];
        assert_eq!(modulus_fingerprint(&modulus), expected);
        // A DER INTEGER's leading zero byte is not part of OpenSSL's hex.
        let mut padded = vec![0];
        padded.extend_from_slice(&modulus);
        assert_eq!(modulus_fingerprint(&padded), expected);
        // A zero modulus hashes "Modulus=\n" instead of panicking.
        assert_eq!(
            modulus_fingerprint(&[0, 0]),
            modulus_fingerprint(&[]),
            "only leading zero bytes"
        );
    }

    #[test]
    fn embedded_table_lists_the_debian_example_keys() {
        let detector = DebianKeyDetector::embedded();
        assert_eq!(detector.blacklist_size(), 4 * 294_912);
        assert!(detector.is_weak_modulus(&modulus_of_cert(BAD_X509)));
        let weak_4096 = Rsa::private_key_from_pem(BAD_RSA_4096).expect("fixture key");
        assert!(detector.is_weak_modulus(&weak_4096.n().to_vec()));
        assert!(!detector.is_weak_modulus(&modulus_of_cert(GOOD_X509)));
        let fresh = Rsa::generate(2048).expect("RSA key");
        assert!(!detector.is_weak_modulus(&fresh.n().to_vec()));
    }

    #[test]
    fn embedded_table_buckets_are_sorted_and_unique() {
        let offsets = &*EMBEDDED_OFFSETS;
        assert_eq!(offsets.len(), BUCKETS + 1);
        assert_eq!(offsets[BUCKETS] as usize, EMBEDDED_ENTRIES.len());
        for bucket in 0..BUCKETS {
            let entries = &EMBEDDED_ENTRIES[offsets[bucket] as usize..offsets[bucket + 1] as usize];
            assert!(entries.windows(2).all(|pair| pair[0] < pair[1]));
        }
        assert_eq!(DebianKeyDetector::default().blacklist_size(), 1_179_648);
    }

    #[test]
    fn table_validation_rejects_short_empty_and_mismatched_tables() {
        assert!(table_is_well_formed(EMBEDDED));
        assert!(!table_is_well_formed(&[0; HEADER_LEN - 1]));
        assert!(!table_is_well_formed(&[0; HEADER_LEN]));
        let mut one = vec![0; HEADER_LEN];
        one[1] = 1;
        assert!(!table_is_well_formed(&one));
        one.extend_from_slice(&[1, 2, 3, 4]);
        assert!(table_is_well_formed(&one));
    }

    #[test]
    fn custom_fingerprints_are_looked_up_per_bucket() {
        let weak = Rsa::generate(1024).expect("RSA key").n().to_vec();
        let other = Rsa::generate(1024).expect("RSA key").n().to_vec();
        let key = modulus_fingerprint(&weak);
        let detector = DebianKeyDetector::with_fingerprints(vec![key, key, [0xff; 6]]);
        assert_eq!(detector.blacklist_size(), 2);
        assert!(detector.is_weak_modulus(&weak));
        assert!(!detector.is_weak_modulus(&other));
        assert!(!DebianKeyDetector::with_fingerprints(Vec::new()).is_weak_modulus(&weak));
    }

    #[test]
    fn certificates_are_checked_by_their_rsa_modulus() {
        let bad = X509::from_pem(BAD_X509).expect("fixture certificate");
        assert!(is_debian_weak_key(&bad).expect("RSA key"));
        let good = X509::from_pem(GOOD_X509).expect("fixture certificate");
        assert!(!is_debian_weak_key(&good).expect("RSA key"));

        // A non-RSA key is not listed.
        let ec = openssl::ec::EcKey::generate(
            &openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
                .expect("P-256"),
        )
        .expect("EC key");
        let ec = PKey::from_ec_key(ec).expect("EC pkey");
        let mut builder = X509::builder().expect("X509 builder");
        builder.set_pubkey(&ec).expect("public key");
        builder
            .sign(&ec, openssl::hash::MessageDigest::sha256())
            .expect("sign");
        assert!(!is_debian_weak_key(&builder.build()).expect("EC key"));
    }

    #[test]
    fn certificate_without_public_key_returns_diagnostic_error() {
        let cert = X509::builder()
            .expect("X509 builder should initialize")
            .build();
        let error = is_debian_weak_key(&cert)
            .expect_err("certificate without a public key should be rejected");
        assert!(error.contains("Failed to extract public key"));
    }
}
