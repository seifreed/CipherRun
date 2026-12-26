// ML-DSA certificate-chain size projection
//
// Projects how large the server's TLS authentication data (certificate chain +
// CertificateVerify signature) would become if every classical key and
// signature in the chain the server actually sent were replaced by ML-DSA
// (FIPS 204) at the matching NIST security category. Pure computation over the
// DER bytes CipherRun already retrieved: no network access.
//
// Security-level mapping (NIST PQC security categories, FIPS 204 §4 Table 1;
// classical strengths from NIST SP 800-57 Part 1 Rev. 5 Table 2):
//   RSA < 3072, ECDSA P-256, Ed25519, DSA  (<=128-bit) -> ML-DSA-44 (category 2)
//   RSA 3072..7679, ECDSA P-384            (<=192-bit) -> ML-DSA-65 (category 3)
//   RSA >= 7680, ECDSA P-521, Ed448        (> 192-bit) -> ML-DSA-87 (category 5)
//   unrecognised classical key                         -> ML-DSA-65 (assumed)
//
// Each certificate's SubjectPublicKeyInfo is replaced by an ML-DSA SPKI
// (RFC 9881: AlgorithmIdentifier with absent parameters + BIT STRING public
// key), both signature AlgorithmIdentifiers by the ML-DSA one, and the
// signature BIT STRING by an ML-DSA signature at the *issuer's* level (the
// issuer signs the certificate). Each SCT embedded in a certificate
// (RFC 6962 §3.3) carries a CT log signature that must become post-quantum
// too; it is replaced by an ML-DSA-44 signature, the category of today's
// P-256 and RSA-2048 log keys. DER length prefixes are recomputed.

use crate::certificates::parser::{CertificateChain, CertificateInfo};
use serde::{Deserialize, Serialize};

/// TCP initial congestion window: 10 segments x 1460 B (RFC 6928).
pub const TCP_INITCWND_BYTES: usize = 14_600;
/// QUIC anti-amplification limit: 3 x the client's 1200-byte Initial (RFC 9000 §8.1).
pub const QUIC_AMPLIFICATION_LIMIT_BYTES: usize = 3_600;

const ML_DSA_44_OID: &str = "2.16.840.1.101.3.4.3.17";
const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";
const ML_DSA_87_OID: &str = "2.16.840.1.101.3.4.3.19";
/// NIST signature-algorithm arc (CSOR) holding the ML-DSA and SLH-DSA OIDs.
const NIST_SIGNATURE_ARC: &str = "2.16.840.1.101.3.4.3.";
/// IETF LAMPS composite ML-DSA signature OIDs (draft-ietf-lamps-pq-composite-sigs).
const COMPOSITE_PKIX_PREFIX: &str = "1.3.6.1.5.5.7.6.";
/// Earlier composite drafts used an Entrust arc.
const COMPOSITE_ENTRUST_PREFIX: &str = "2.16.840.1.114027.80.8.1.";
/// DER size of an ML-DSA AlgorithmIdentifier: SEQUENCE { OID (9 content bytes) }.
const ML_DSA_ALG_ID_BYTES: usize = 13;

/// ML-DSA parameter set (FIPS 204).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MlDsaLevel {
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl MlDsaLevel {
    pub fn name(self) -> &'static str {
        match self {
            MlDsaLevel::MlDsa44 => "ML-DSA-44",
            MlDsaLevel::MlDsa65 => "ML-DSA-65",
            MlDsaLevel::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Public key size in bytes (FIPS 204 Table 2).
    pub fn public_key_bytes(self) -> usize {
        match self {
            MlDsaLevel::MlDsa44 => 1312,
            MlDsaLevel::MlDsa65 => 1952,
            MlDsaLevel::MlDsa87 => 2592,
        }
    }

    /// Signature size in bytes (FIPS 204 Table 2).
    pub fn signature_bytes(self) -> usize {
        match self {
            MlDsaLevel::MlDsa44 => 2420,
            MlDsaLevel::MlDsa65 => 3309,
            MlDsaLevel::MlDsa87 => 4627,
        }
    }

    /// NIST PQC security category.
    pub fn nist_category(self) -> u8 {
        match self {
            MlDsaLevel::MlDsa44 => 2,
            MlDsaLevel::MlDsa65 => 3,
            MlDsaLevel::MlDsa87 => 5,
        }
    }

    /// Level of an ML-DSA algorithm given as its OID or as the name the
    /// certificate parser reports (`ML-DSA-65`).
    fn from_algorithm(algorithm: &str) -> Option<Self> {
        match algorithm {
            ML_DSA_44_OID | "ML-DSA-44" => Some(MlDsaLevel::MlDsa44),
            ML_DSA_65_OID | "ML-DSA-65" => Some(MlDsaLevel::MlDsa65),
            ML_DSA_87_OID | "ML-DSA-87" => Some(MlDsaLevel::MlDsa87),
            _ => None,
        }
    }

    fn for_rsa_bits(bits: usize) -> Self {
        match bits {
            0..3072 => MlDsaLevel::MlDsa44,
            3072..7680 => MlDsaLevel::MlDsa65,
            _ => MlDsaLevel::MlDsa87,
        }
    }

    fn for_ec_bits(bits: usize) -> Self {
        match bits {
            0..=256 => MlDsaLevel::MlDsa44,
            257..=384 => MlDsaLevel::MlDsa65,
            _ => MlDsaLevel::MlDsa87,
        }
    }
}

/// Classified public key of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyClass {
    Rsa(usize),
    Ec(usize),
    Ed25519,
    Ed448,
    Dsa,
    MlDsa(MlDsaLevel),
    /// SLH-DSA (FIPS 205): the ML-DSA level of its security category and its
    /// signature size in bytes.
    SlhDsa(MlDsaLevel, usize),
    Composite,
    Unknown,
}

impl KeyClass {
    fn of(cert: &CertificateInfo) -> Self {
        let alg = cert.public_key_algorithm.as_str();
        let size = cert.public_key_size.unwrap_or(0);
        match alg {
            "rsaEncryption" | "rsassaPss" => KeyClass::Rsa(size),
            "id-ecPublicKey" => KeyClass::Ec(size),
            "ed25519" => KeyClass::Ed25519,
            "ed448" => KeyClass::Ed448,
            "dsaEncryption" => KeyClass::Dsa,
            _ if is_composite_oid(alg) || composite_level(alg).is_some() => KeyClass::Composite,
            _ if let Some((level, signature)) = slh_dsa_parameters(alg) => {
                KeyClass::SlhDsa(level, signature)
            }
            _ => MlDsaLevel::from_algorithm(alg).map_or(KeyClass::Unknown, KeyClass::MlDsa),
        }
    }

    fn is_pqc(self) -> bool {
        matches!(
            self,
            KeyClass::MlDsa(_) | KeyClass::SlhDsa(..) | KeyClass::Composite
        )
    }

    /// Target ML-DSA level and whether the mapping was assumed.
    fn target(self) -> (MlDsaLevel, bool) {
        match self {
            KeyClass::Rsa(bits) => (MlDsaLevel::for_rsa_bits(bits), false),
            KeyClass::Ec(bits) => (MlDsaLevel::for_ec_bits(bits), false),
            KeyClass::Ed25519 | KeyClass::Dsa => (MlDsaLevel::MlDsa44, false),
            KeyClass::Ed448 => (MlDsaLevel::MlDsa87, false),
            KeyClass::MlDsa(level) | KeyClass::SlhDsa(level, _) => (level, false),
            KeyClass::Composite | KeyClass::Unknown => (MlDsaLevel::MlDsa65, true),
        }
    }

    /// Maximum size of a signature made with this key (the CertificateVerify payload).
    fn signature_bytes(self) -> Option<usize> {
        match self {
            KeyClass::Rsa(bits) => Some(bits.div_ceil(8)),
            KeyClass::Ec(bits) => Some(ecdsa_max_signature_bytes(bits)),
            KeyClass::Ed25519 => Some(64),
            KeyClass::Ed448 => Some(114),
            KeyClass::Dsa => Some(64),
            KeyClass::MlDsa(level) => Some(level.signature_bytes()),
            KeyClass::SlhDsa(_, signature) => Some(signature),
            KeyClass::Composite | KeyClass::Unknown => None,
        }
    }

    fn label(self, cert: &CertificateInfo) -> String {
        match self {
            KeyClass::Rsa(bits) => format!("RSA-{bits}"),
            KeyClass::Ec(bits) => format!("ECDSA P-{bits}"),
            KeyClass::Ed25519 => "Ed25519".to_string(),
            KeyClass::Ed448 => "Ed448".to_string(),
            KeyClass::Dsa => "DSA".to_string(),
            KeyClass::MlDsa(level) => level.name().to_string(),
            KeyClass::SlhDsa(..) => cert.public_key_algorithm.clone(),
            KeyClass::Composite => format!("composite ML-DSA ({})", cert.public_key_algorithm),
            KeyClass::Unknown => format!("unknown ({})", cert.public_key_algorithm),
        }
    }
}

/// Security category (as the ML-DSA level of the same category) and signature
/// size of an SLH-DSA parameter set the parser named (`SLH-DSA-SHA2-128s`),
/// from FIPS 205 Table 2.
fn slh_dsa_parameters(algorithm: &str) -> Option<(MlDsaLevel, usize)> {
    let set = algorithm
        .strip_prefix("SLH-DSA-SHA2-")
        .or_else(|| algorithm.strip_prefix("SLH-DSA-SHAKE-"))?;
    match set {
        "128s" => Some((MlDsaLevel::MlDsa44, 7856)),
        "128f" => Some((MlDsaLevel::MlDsa44, 17088)),
        "192s" => Some((MlDsaLevel::MlDsa65, 16224)),
        "192f" => Some((MlDsaLevel::MlDsa65, 35664)),
        "256s" => Some((MlDsaLevel::MlDsa87, 29792)),
        "256f" => Some((MlDsaLevel::MlDsa87, 49856)),
        _ => None,
    }
}

/// ML-DSA level of a composite algorithm the parser named
/// (`MLDSA65-ECDSA-P256-SHA512`, RFC 10073).
fn composite_level(algorithm: &str) -> Option<MlDsaLevel> {
    match algorithm.split('-').next() {
        Some("MLDSA44") => Some(MlDsaLevel::MlDsa44),
        Some("MLDSA65") => Some(MlDsaLevel::MlDsa65),
        Some("MLDSA87") => Some(MlDsaLevel::MlDsa87),
        _ => None,
    }
}

fn is_composite_oid(oid: &str) -> bool {
    oid.starts_with(COMPOSITE_PKIX_PREFIX) || oid.starts_with(COMPOSITE_ENTRUST_PREFIX)
}

/// True for a post-quantum signature algorithm OID: ML-DSA (FIPS 204),
/// SLH-DSA (FIPS 205) and their pre-hash variants (NIST arcs 17 to 46; the
/// lower arcs of `2.16.840.1.101.3.4.3` are classical DSA/ECDSA/RSA), and
/// composite ML-DSA. The parser names the NIST ones; composite keys and
/// stored results keep the numeric OID.
pub(crate) fn is_pqc_signature_oid(oid: &str) -> bool {
    let nist_arc = oid
        .strip_prefix(NIST_SIGNATURE_ARC)
        .and_then(|arc| arc.parse::<u32>().ok());
    is_composite_oid(oid) || nist_arc.is_some_and(|arc| (17..=46).contains(&arc))
}

/// Maximum DER-encoded ECDSA signature size for the curve size.
fn ecdsa_max_signature_bytes(bits: usize) -> usize {
    match bits {
        0..=256 => 72,
        257..=384 => 104,
        _ => 139,
    }
}

/// Infer the issuer's ML-DSA level from the certificate's own signature when
/// the issuer certificate was not sent (e.g. the root).
fn level_from_signature(signature_algorithm: &str, signature_len: usize) -> MlDsaLevel {
    let lower = signature_algorithm.to_ascii_lowercase();
    if let Some(level) = MlDsaLevel::from_algorithm(signature_algorithm)
        .or_else(|| composite_level(signature_algorithm))
    {
        level
    } else if lower.contains("ecdsa") {
        MlDsaLevel::for_ec_bits(match signature_len {
            0..=72 => 256,
            73..=104 => 384,
            _ => 521,
        })
    } else if lower.contains("rsa") {
        MlDsaLevel::for_rsa_bits(signature_len * 8)
    } else if lower.contains("ed448") {
        MlDsaLevel::MlDsa87
    } else if lower.contains("ed25519") {
        MlDsaLevel::MlDsa44
    } else {
        MlDsaLevel::MlDsa65
    }
}

/// Size in bytes of the DER length field for a content of `len` bytes.
fn der_length_bytes(len: usize) -> usize {
    match len {
        0..0x80 => 1,
        0x80..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xff_ffff => 4,
        _ => 5,
    }
}

/// Total size of a DER TLV whose content is `len` bytes (single-byte tag).
fn der_tlv_bytes(len: usize) -> usize {
    1 + der_length_bytes(len) + len
}

/// One DER element: tag, start offset of the content, content length, total length.
#[derive(Debug, Clone, Copy)]
struct Tlv {
    tag: u8,
    content_start: usize,
    content_len: usize,
    total_len: usize,
}

fn read_tlv(buf: &[u8], pos: usize) -> Option<Tlv> {
    let tag = *buf.get(pos)?;
    let first = *buf.get(pos + 1)?;
    let (header, content_len) = if first < 0x80 {
        (2, usize::from(first))
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = buf.get(pos + 2..pos + 2 + n)?;
        let len = bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (2 + n, len)
    };
    let total_len = header + content_len;
    (pos + total_len <= buf.len()).then_some(Tlv {
        tag,
        content_start: pos + header,
        content_len,
        total_len,
    })
}

fn children(buf: &[u8], parent: Tlv) -> Option<Vec<Tlv>> {
    let end = parent.content_start + parent.content_len;
    let mut pos = parent.content_start;
    let mut out = Vec::new();
    while pos < end {
        let tlv = read_tlv(&buf[..end], pos)?;
        pos += tlv.total_len;
        out.push(tlv);
    }
    Some(out)
}

/// The parts of a certificate the projection replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CertLayout {
    tbs_content_len: usize,
    spki_len: usize,
    tbs_signature_alg_len: usize,
    signature_value_len: usize,
    /// Bytes the TBSCertificate grows by once every embedded SCT signature
    /// is an ML-DSA-44 one.
    sct_growth: usize,
}

/// DER content of the embedded SCT list OID 1.3.6.1.4.1.11129.2.4.2.
const EMBEDDED_SCT_OID_DER: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];

/// Growth of the TBSCertificate when the signatures of its embedded SCTs
/// become ML-DSA-44 signatures; 0 without an SCT extension, `None` when the
/// extension is malformed.
fn sct_growth(der: &[u8], tbs_fields: &[Tlv]) -> Option<usize> {
    let Some(explicit) = tbs_fields.iter().find(|field| field.tag == 0xa3) else {
        return Some(0);
    };
    let extensions = *children(der, *explicit)?.first()?;
    for extension in children(der, extensions)? {
        let parts = children(der, extension)?;
        let (oid, value) = (parts.first()?, parts.last()?);
        if der.get(oid.content_start..oid.content_start + oid.content_len)
            != Some(&EMBEDDED_SCT_OID_DER[..])
        {
            continue;
        }
        let inner = read_tlv(der, value.content_start).filter(|t| t.tag == 0x04)?;
        let list = &der[inner.content_start..inner.content_start + inner.content_len];
        let mut growth = sct_signature_growth(list)?;
        // Inner and outer OCTET STRING, Extension, Extensions and [3].
        for content_len in [
            inner.content_len,
            value.content_len,
            extension.content_len,
            extensions.content_len,
            explicit.content_len,
        ] {
            growth += der_length_bytes(content_len + growth) - der_length_bytes(content_len);
        }
        return Some(growth);
    }
    Some(0)
}

/// Bytes a SignedCertificateTimestampList grows by when every SCT signature
/// is an ML-DSA-44 one (RFC 6962 §3.2 SCT v1 layout).
fn sct_signature_growth(list: &[u8]) -> Option<usize> {
    let total = usize::from(u16::from_be_bytes([*list.first()?, *list.get(1)?]));
    let entries = list.get(2..2 + total)?;
    let mut pos = 0;
    let mut growth = 0;
    while pos < entries.len() {
        let len = usize::from(u16::from_be_bytes([
            *entries.get(pos)?,
            *entries.get(pos + 1)?,
        ]));
        let sct = entries.get(pos + 2..pos + 2 + len)?;
        // version (1), log_id (32), timestamp (8), then extensions<0..2^16-1>.
        let extensions_len = usize::from(u16::from_be_bytes([*sct.get(41)?, *sct.get(42)?]));
        // hash and signature algorithm (2), then signature<0..2^16-1>.
        let signature_at = 43 + extensions_len + 2;
        let signature_len = usize::from(u16::from_be_bytes([
            *sct.get(signature_at)?,
            *sct.get(signature_at + 1)?,
        ]));
        growth += MlDsaLevel::MlDsa44
            .signature_bytes()
            .saturating_sub(signature_len);
        pos += 2 + len;
    }
    Some(growth)
}

fn parse_layout(der: &[u8]) -> Option<CertLayout> {
    let outer = read_tlv(der, 0).filter(|t| t.tag == 0x30)?;
    let top = children(der, outer)?;
    let [tbs, _sig_alg, sig_value] = top.as_slice() else {
        return None;
    };
    let fields = children(der, *tbs)?;
    let offset = usize::from(fields.first()?.tag == 0xA0);
    let tbs_sig_alg = fields.get(1 + offset)?;
    let spki = fields.get(5 + offset)?;
    Some(CertLayout {
        tbs_content_len: tbs.content_len,
        spki_len: spki.total_len,
        tbs_signature_alg_len: tbs_sig_alg.total_len,
        // BIT STRING content starts with the unused-bits byte.
        signature_value_len: sig_value.content_len.saturating_sub(1),
        sct_growth: sct_growth(der, &fields)?,
    })
}

/// DER size of an ML-DSA SubjectPublicKeyInfo.
fn ml_dsa_spki_bytes(level: MlDsaLevel) -> usize {
    der_tlv_bytes(ML_DSA_ALG_ID_BYTES + der_tlv_bytes(level.public_key_bytes() + 1))
}

/// Projected DER size of a certificate with an ML-DSA key and an ML-DSA signature.
fn projected_der_bytes(layout: CertLayout, key: MlDsaLevel, signer: MlDsaLevel) -> usize {
    let tbs_content = layout.tbs_content_len - layout.spki_len - layout.tbs_signature_alg_len
        + ml_dsa_spki_bytes(key)
        + ML_DSA_ALG_ID_BYTES
        + layout.sct_growth;
    let outer_content = der_tlv_bytes(tbs_content)
        + ML_DSA_ALG_ID_BYTES
        + der_tlv_bytes(signer.signature_bytes() + 1);
    der_tlv_bytes(outer_content)
}

/// TLS 1.3 Certificate handshake message size (RFC 8446 §4.4.2): handshake
/// header (4) + empty request context (1) + list length (3) + per entry
/// cert_data length (3) + DER + empty extensions (2).
fn tls13_certificate_message_bytes(der_sizes: &[usize]) -> usize {
    8 + der_sizes.iter().map(|size| 3 + size + 2).sum::<usize>()
}

/// TLS 1.3 CertificateVerify message size (RFC 8446 §4.4.3): handshake header
/// (4) + signature scheme (2) + signature length (2) + signature.
fn certificate_verify_message_bytes(signature: Option<usize>) -> usize {
    signature.map_or(0, |sig| 8 + sig)
}

/// Projection for one certificate of the chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MlDsaCertificateProjection {
    pub subject: String,
    /// Current public key, e.g. "RSA-2048", "ECDSA P-256".
    pub current_key: String,
    /// ML-DSA parameter set that replaces the key.
    pub projected_key: MlDsaLevel,
    /// ML-DSA parameter set of the signature (the issuer's level).
    pub projected_signature: MlDsaLevel,
    /// True when the key could not be classified and ML-DSA-65 was assumed.
    pub level_assumed: bool,
    /// True when the certificate already carries an ML-DSA or composite key.
    pub already_pqc: bool,
    pub current_der_bytes: usize,
    pub projected_der_bytes: usize,
}

/// A size threshold the authentication data is compared against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeThreshold {
    pub name: String,
    pub limit_bytes: usize,
    pub reference: String,
    pub current_exceeds: bool,
    pub projected_exceeds: bool,
}

/// ML-DSA certificate-chain size projection for the chain the server sent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MlDsaChainProjection {
    pub certificates: Vec<MlDsaCertificateProjection>,
    /// Sum of the DER certificates as sent.
    pub current_chain_bytes: usize,
    /// Sum of the projected ML-DSA DER certificates.
    pub projected_chain_bytes: usize,
    pub chain_increase_percent: f64,
    /// Current leaf signature size carried in CertificateVerify (None if unknown).
    pub current_certificate_verify_signature_bytes: Option<usize>,
    pub projected_certificate_verify_signature_bytes: usize,
    /// TLS 1.3 Certificate + CertificateVerify handshake message bytes.
    pub current_auth_bytes: usize,
    pub projected_auth_bytes: usize,
    pub auth_increase_percent: f64,
    /// True when the leaf certificate already uses ML-DSA or a composite key.
    pub leaf_already_pqc: bool,
    pub thresholds: Vec<SizeThreshold>,
}

impl MlDsaChainProjection {
    /// Project the chain; None when the chain is empty or a certificate's DER
    /// cannot be parsed.
    pub fn from_chain(chain: &CertificateChain) -> Option<Self> {
        let leaf = chain.leaf()?;
        let mut certificates = Vec::with_capacity(chain.certificates.len());
        for cert in &chain.certificates {
            certificates.push(project_certificate(chain, cert)?);
        }

        let current_sizes: Vec<usize> = certificates.iter().map(|c| c.current_der_bytes).collect();
        let projected_sizes: Vec<usize> =
            certificates.iter().map(|c| c.projected_der_bytes).collect();
        let current_chain_bytes = current_sizes.iter().sum();
        let projected_chain_bytes = projected_sizes.iter().sum();

        let leaf_class = KeyClass::of(leaf);
        let current_cv = leaf_class.signature_bytes();
        let projected_cv = certificates[0].projected_key.signature_bytes();
        let projected_cv = if leaf_class.is_pqc() {
            current_cv.unwrap_or(projected_cv)
        } else {
            projected_cv
        };

        let current_auth_bytes = tls13_certificate_message_bytes(&current_sizes)
            + certificate_verify_message_bytes(current_cv);
        let projected_auth_bytes = tls13_certificate_message_bytes(&projected_sizes)
            + certificate_verify_message_bytes(Some(projected_cv));

        let thresholds = vec![
            threshold(
                "TCP initial congestion window",
                TCP_INITCWND_BYTES,
                "RFC 6928, 10 x 1460 B",
                current_auth_bytes,
                projected_auth_bytes,
            ),
            threshold(
                "QUIC anti-amplification limit",
                QUIC_AMPLIFICATION_LIMIT_BYTES,
                "RFC 9000 §8.1, 3 x 1200 B Initial",
                current_auth_bytes,
                projected_auth_bytes,
            ),
        ];

        Some(Self {
            certificates,
            current_chain_bytes,
            projected_chain_bytes,
            chain_increase_percent: increase_percent(current_chain_bytes, projected_chain_bytes),
            current_certificate_verify_signature_bytes: current_cv,
            projected_certificate_verify_signature_bytes: projected_cv,
            current_auth_bytes,
            projected_auth_bytes,
            auth_increase_percent: increase_percent(current_auth_bytes, projected_auth_bytes),
            leaf_already_pqc: leaf_class.is_pqc(),
            thresholds,
        })
    }

    /// Thresholds the projection crosses that the current chain does not.
    pub fn newly_crossed(&self) -> impl Iterator<Item = &SizeThreshold> {
        self.thresholds
            .iter()
            .filter(|t| t.projected_exceeds && !t.current_exceeds)
    }

    /// Factual recommendations derived from the projection.
    pub fn recommendations(&self, chain: &CertificateChain) -> Vec<String> {
        let mut out = Vec::new();
        let crossed: Vec<String> = self
            .thresholds
            .iter()
            .filter(|t| t.projected_exceeds)
            .map(|t| format!("{} ({} B, {})", t.name, t.limit_bytes, t.reference))
            .collect();
        if crossed.is_empty() {
            return out;
        }
        if self.projected_auth_bytes == self.current_auth_bytes {
            // Every certificate already carries a post-quantum key: nothing grows.
            out.push(format!(
                "Post-quantum authentication size: certificate chain + CertificateVerify already take {} B, exceeding the {}.",
                self.current_auth_bytes,
                crossed.join(" and the ")
            ));
        } else {
            out.push(format!(
                "ML-DSA chain projection: certificate chain + CertificateVerify would grow from {} B to {} B (+{:.0}%), exceeding the {}.",
                self.current_auth_bytes,
                self.projected_auth_bytes,
                self.auth_increase_percent,
                crossed.join(" and the ")
            ));
        }
        if chain.certificates.len() > 1 && chain.is_complete() {
            let root = self
                .certificates
                .last()
                .map_or(0, |c| c.projected_der_bytes);
            out.push(format!(
                "Stop sending the self-signed root certificate ({root} B once projected to ML-DSA): clients already hold it in their trust store."
            ));
        }
        let intermediates = chain.intermediates();
        if intermediates.len() > 1 {
            out.push(format!(
                "The chain carries {} intermediates; drop cross-signed or unneeded intermediates, since each costs several KB with ML-DSA.",
                intermediates.len()
            ));
        }
        out.push(
            "Certificate compression (RFC 8879) does not shrink ML-DSA keys or signatures; Merkle Tree Certificates and KEMTLS (IETF drafts/research) aim to cut post-quantum authentication bytes.".to_string(),
        );
        out
    }
}

fn threshold(
    name: &str,
    limit: usize,
    reference: &str,
    current: usize,
    projected: usize,
) -> SizeThreshold {
    SizeThreshold {
        name: name.to_string(),
        limit_bytes: limit,
        reference: reference.to_string(),
        current_exceeds: current > limit,
        projected_exceeds: projected > limit,
    }
}

fn increase_percent(current: usize, projected: usize) -> f64 {
    if current == 0 {
        return 0.0;
    }
    let pct = (projected as f64 - current as f64) * 100.0 / current as f64;
    (pct * 10.0).round() / 10.0
}

/// ML-DSA level of the key that signed `cert`: the issuer's key when the
/// issuer is in the chain (or the certificate is self-signed), otherwise
/// inferred from the signature itself.
fn signer_level(
    chain: &CertificateChain,
    cert: &CertificateInfo,
    layout: CertLayout,
) -> MlDsaLevel {
    let issuer = if cert.subject == cert.issuer {
        Some(cert)
    } else {
        chain
            .certificates
            .iter()
            .find(|candidate| candidate.subject == cert.issuer)
    };
    match issuer.map(KeyClass::of) {
        Some(class) if class != KeyClass::Unknown => class.target().0,
        _ => level_from_signature(&cert.signature_algorithm, layout.signature_value_len),
    }
}

fn project_certificate(
    chain: &CertificateChain,
    cert: &CertificateInfo,
) -> Option<MlDsaCertificateProjection> {
    let Some(layout) = parse_layout(&cert.der_bytes) else {
        #[rustfmt::skip]
        tracing::debug!(event = "pqc.chain_projection.der_unparsable", der_bytes = cert.der_bytes.len(), "certificate DER could not be parsed; skipping ML-DSA chain projection");
        return None;
    };
    let class = KeyClass::of(cert);
    let (key_level, level_assumed) = class.target();
    let signature_level = signer_level(chain, cert, layout);
    let current = cert.der_bytes.len();
    let projected = if class.is_pqc() {
        current
    } else {
        projected_der_bytes(layout, key_level, signature_level)
    };
    Some(MlDsaCertificateProjection {
        subject: cert.subject.clone(),
        current_key: class.label(cert),
        projected_key: key_level,
        projected_signature: signature_level,
        level_assumed,
        already_pqc: class.is_pqc(),
        current_der_bytes: current,
        projected_der_bytes: projected,
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::parser::CertificateParser;
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::rsa::Rsa;
    use openssl::x509::extension::BasicConstraints;
    use openssl::x509::{X509Builder, X509NameBuilder};

    fn rsa(bits: u32) -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap()
    }

    fn ec(nid: Nid) -> PKey<Private> {
        PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(nid).unwrap()).unwrap())
            .unwrap()
    }

    fn cert_der(
        subject: &str,
        issuer: &str,
        key: &PKey<Private>,
        signer: &PKey<Private>,
        ca: bool,
    ) -> Vec<u8> {
        let name = |cn: &str| {
            let mut n = X509NameBuilder::new().unwrap();
            n.append_entry_by_text("CN", cn).unwrap();
            n.build()
        };
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name(subject)).unwrap();
        b.set_issuer_name(&name(issuer)).unwrap();
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        if ca {
            b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
        }
        b.sign(signer, MessageDigest::sha256()).unwrap();
        b.build().to_der().unwrap()
    }

    fn chain_of(ders: Vec<Vec<u8>>) -> CertificateChain {
        let certificates: Vec<CertificateInfo> = ders
            .iter()
            .map(|d| CertificateParser::parse_certificate(d).unwrap())
            .collect();
        CertificateChain {
            chain_length: certificates.len(),
            chain_size_bytes: certificates.iter().map(|c| c.der_bytes.len()).sum(),
            certificates,
        }
    }

    /// Leaf <- intermediate (not sent root) chain with the given key types.
    fn two_cert_chain(leaf_key: &PKey<Private>, ca_key: &PKey<Private>) -> CertificateChain {
        let root = rsa(2048);
        chain_of(vec![
            cert_der("leaf.example", "Intermediate CA", leaf_key, ca_key, false),
            cert_der("Intermediate CA", "Root CA", ca_key, &root, true),
        ])
    }

    /// Leaf signed by `signer` carrying `scts` (SCT bodies) in its SCT list
    /// extension, or `raw_extension` as the extension value when given.
    fn leaf_with_scts(
        key: &PKey<Private>,
        signer: &PKey<Private>,
        scts: &[Vec<u8>],
        raw_extension: Option<Vec<u8>>,
    ) -> Vec<u8> {
        use crate::certificates::ct::tests::{sct_list, tlv};
        use openssl::asn1::{Asn1Object, Asn1OctetString};
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "leaf.example").unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        let value = raw_extension.unwrap_or_else(|| tlv(0x04, &sct_list(scts)));
        b.append_extension(
            openssl::x509::X509Extension::new_from_der(
                &Asn1Object::from_str("1.3.6.1.4.1.11129.2.4.2").unwrap(),
                false,
                &Asn1OctetString::new_from_bytes(&value).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        b.sign(signer, MessageDigest::sha256()).unwrap();
        b.build().to_der().unwrap()
    }

    /// Regression: the projection kept embedded SCT signatures classical,
    /// so a leaf with two SCTs was undercounted by about 4.8 kB (almond.org
    /// counts "2 certificate-transparency proofs").
    #[test]
    fn embedded_sct_signatures_are_projected_to_ml_dsa_44() {
        use crate::certificates::ct::tests::sct;
        let key = ec(Nid::X9_62_PRIME256V1);
        let signer = ec(Nid::X9_62_PRIME256V1);
        let project = |der: Vec<u8>| {
            MlDsaChainProjection::from_chain(&chain_of(vec![der])).expect("projection")
        };
        let none = project(leaf_with_scts(&key, &signer, &[], None));
        let two = project(leaf_with_scts(&key, &signer, &[sct(1), sct(2)], None));
        let added_now = two.current_chain_bytes - none.current_chain_bytes;
        let added_projected = two.projected_chain_bytes - none.projected_chain_bytes;
        // Each SCT's empty signature becomes a 2420-byte ML-DSA-44 one; the
        // nested DER lengths grow by a few bytes.
        let growth = added_projected - added_now;
        assert!(
            (2 * 2420..2 * 2420 + 12).contains(&growth),
            "growth {growth}"
        );
        // An SCT list that cannot be read makes the layout unparsable (the
        // certificate parser rejects such a certificate before this).
        let malformed = leaf_with_scts(&key, &signer, &[], Some(tlv_bytes(&[0x00, 0x09, 0x00])));
        assert_eq!(parse_layout(&malformed), None);
    }

    fn tlv_bytes(content: &[u8]) -> Vec<u8> {
        crate::certificates::ct::tests::tlv(0x04, content)
    }

    #[test]
    fn sct_signature_growth_reads_extensions_and_signature_lengths() {
        let mut sct = vec![0u8; 41];
        sct.extend_from_slice(&[0x00, 0x02, 0xaa, 0xbb]); // two bytes of extensions
        sct.extend_from_slice(&[0x04, 0x03, 0x00, 0x48]);
        sct.extend_from_slice(&[0u8; 0x48]);
        let mut list = ((sct.len() + 2) as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&(sct.len() as u16).to_be_bytes());
        list.extend_from_slice(&sct);
        assert_eq!(sct_signature_growth(&list), Some(2420 - 0x48));
        assert_eq!(sct_signature_growth(&list[..list.len() - 1]), None);
        assert_eq!(sct_signature_growth(&[0x00]), None);
    }

    #[test]
    fn level_constants_match_fips_204() {
        let l = [
            MlDsaLevel::MlDsa44,
            MlDsaLevel::MlDsa65,
            MlDsaLevel::MlDsa87,
        ];
        let pk: Vec<_> = l.iter().map(|x| x.public_key_bytes()).collect();
        let sig: Vec<_> = l.iter().map(|x| x.signature_bytes()).collect();
        let cat: Vec<_> = l.iter().map(|x| x.nist_category()).collect();
        let names: Vec<_> = l.iter().map(|x| x.name()).collect();
        assert_eq!(pk, [1312, 1952, 2592]);
        assert_eq!(sig, [2420, 3309, 4627]);
        assert_eq!(cat, [2, 3, 5]);
        assert_eq!(names, ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
        // RFC 9881 ML-DSA-44 SubjectPublicKeyInfo is 1334 bytes.
        assert_eq!(ml_dsa_spki_bytes(MlDsaLevel::MlDsa44), 1334);
        assert_eq!(
            serde_json::to_string(&MlDsaLevel::MlDsa65).unwrap(),
            "\"ML-DSA-65\""
        );
    }

    #[test]
    fn security_level_mapping_follows_nist_categories() {
        use MlDsaLevel::*;
        assert_eq!(KeyClass::Rsa(2048).target(), (MlDsa44, false));
        assert_eq!(KeyClass::Rsa(3072).target(), (MlDsa65, false));
        assert_eq!(KeyClass::Rsa(4096).target(), (MlDsa65, false));
        assert_eq!(KeyClass::Rsa(7680).target(), (MlDsa87, false));
        assert_eq!(KeyClass::Ec(256).target(), (MlDsa44, false));
        assert_eq!(KeyClass::Ec(384).target(), (MlDsa65, false));
        assert_eq!(KeyClass::Ec(521).target(), (MlDsa87, false));
        assert_eq!(KeyClass::Ed25519.target(), (MlDsa44, false));
        assert_eq!(KeyClass::Dsa.target(), (MlDsa44, false));
        assert_eq!(KeyClass::Ed448.target(), (MlDsa87, false));
        assert_eq!(KeyClass::MlDsa(MlDsa87).target(), (MlDsa87, false));
        assert_eq!(KeyClass::Composite.target(), (MlDsa65, true));
        assert_eq!(KeyClass::Unknown.target(), (MlDsa65, true));
    }

    #[test]
    fn key_classification_signature_sizes_and_labels() {
        let info = |alg: &str, size: Option<usize>| CertificateInfo {
            public_key_algorithm: alg.to_string(),
            public_key_size: size,
            ..Default::default()
        };
        let cases = [
            (info("rsaEncryption", Some(2048)), "RSA-2048", Some(256)),
            (info("rsassaPss", Some(3072)), "RSA-3072", Some(384)),
            (info("id-ecPublicKey", Some(256)), "ECDSA P-256", Some(72)),
            (info("id-ecPublicKey", Some(384)), "ECDSA P-384", Some(104)),
            (info("id-ecPublicKey", Some(521)), "ECDSA P-521", Some(139)),
            (info("ed25519", None), "Ed25519", Some(64)),
            (info("ed448", None), "Ed448", Some(114)),
            (info("dsaEncryption", None), "DSA", Some(64)),
            (info(ML_DSA_44_OID, None), "ML-DSA-44", Some(2420)),
            (info(ML_DSA_65_OID, None), "ML-DSA-65", Some(3309)),
            (info(ML_DSA_87_OID, None), "ML-DSA-87", Some(4627)),
            // The certificate parser reports ML-DSA keys by name.
            (info("ML-DSA-44", None), "ML-DSA-44", Some(2420)),
            (info("ML-DSA-65", None), "ML-DSA-65", Some(3309)),
            (info("ML-DSA-87", None), "ML-DSA-87", Some(4627)),
            (
                info("1.3.6.1.5.5.7.6.40", None),
                "composite ML-DSA (1.3.6.1.5.5.7.6.40)",
                None,
            ),
            (
                info("2.16.840.1.114027.80.8.1.4", None),
                "composite ML-DSA (2.16.840.1.114027.80.8.1.4)",
                None,
            ),
            // ... and composite keys by their RFC 10073 name.
            (
                info("MLDSA65-ECDSA-P256-SHA512", None),
                "composite ML-DSA (MLDSA65-ECDSA-P256-SHA512)",
                None,
            ),
            (info("1.2.3.4", None), "unknown (1.2.3.4)", None),
        ];
        for (cert, label, sig) in cases {
            let class = KeyClass::of(&cert);
            assert_eq!(class.label(&cert), label);
            assert_eq!(class.signature_bytes(), sig, "{label}");
        }
    }

    #[test]
    fn signature_inference_covers_every_algorithm_family() {
        use MlDsaLevel::*;
        assert_eq!(level_from_signature(ML_DSA_87_OID, 4627), MlDsa87);
        assert_eq!(level_from_signature("ML-DSA-44", 2420), MlDsa44);
        assert_eq!(level_from_signature("ML-DSA-87", 4627), MlDsa87);
        // Composite names carry their ML-DSA level, whatever the classical half.
        assert_eq!(
            level_from_signature("MLDSA44-ECDSA-P256-SHA256", 2500),
            MlDsa44
        );
        assert_eq!(
            level_from_signature("MLDSA65-RSA4096-PSS-SHA512", 3800),
            MlDsa65
        );
        assert_eq!(
            level_from_signature("MLDSA87-Ed448-SHAKE256", 4800),
            MlDsa87
        );
        assert_eq!(level_from_signature("ecdsa-with-SHA256", 71), MlDsa44);
        assert_eq!(level_from_signature("ecdsa-with-SHA384", 103), MlDsa65);
        assert_eq!(level_from_signature("ecdsa-with-SHA512", 139), MlDsa87);
        assert_eq!(
            level_from_signature("sha256WithRSAEncryption", 256),
            MlDsa44
        );
        assert_eq!(
            level_from_signature("sha384WithRSAEncryption", 512),
            MlDsa65
        );
        assert_eq!(level_from_signature("ED448", 114), MlDsa87);
        assert_eq!(level_from_signature("ED25519", 64), MlDsa44);
        assert_eq!(level_from_signature("1.9.9", 10), MlDsa65);
    }

    #[test]
    fn der_length_helpers_cover_every_length_form() {
        assert_eq!(der_length_bytes(0x7f), 1);
        assert_eq!(der_length_bytes(0x80), 2);
        assert_eq!(der_length_bytes(0x100), 3);
        assert_eq!(der_length_bytes(0x1_0000), 4);
        assert_eq!(der_length_bytes(0x100_0000), 5);
        assert_eq!(der_tlv_bytes(1313), 1317);
    }

    #[test]
    fn malformed_der_is_rejected() {
        assert!(parse_layout(&[]).is_none());
        assert!(parse_layout(&[0x31, 0x00]).is_none(), "not a SEQUENCE");
        assert!(parse_layout(&[0x30, 0x80]).is_none(), "indefinite length");
        assert!(
            parse_layout(&[0x30, 0x85, 0, 0, 0, 0, 1]).is_none(),
            "length too long"
        );
        assert!(parse_layout(&[0x30, 0x05, 0x02]).is_none(), "truncated");
        assert!(
            parse_layout(&[0x30, 0x02, 0x02, 0x00]).is_none(),
            "one child"
        );
        // Three children whose first (tbs) has no fields.
        assert!(
            parse_layout(&[0x30, 0x06, 0x30, 0x00, 0x30, 0x00, 0x03, 0x00]).is_none(),
            "empty tbs"
        );
        // Child extends beyond its parent.
        assert!(parse_layout(&[0x30, 0x03, 0x30, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00]).is_none());
        // Multi-byte length form parses.
        let tlv = read_tlv(&[0x04, 0x81, 0x01, 0xAA], 0).unwrap();
        assert_eq!((tlv.tag, tlv.content_len, tlv.total_len), (0x04, 1, 4));
    }

    #[test]
    fn unparsable_der_skips_projection_and_logs() {
        #[derive(Clone)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = Capture(logs.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let chain = CertificateChain {
            certificates: vec![CertificateInfo::default()],
            chain_length: 1,
            chain_size_bytes: 0,
        };
        let projection = crate::test_tracing::with_subscriber(subscriber, || {
            MlDsaChainProjection::from_chain(&chain)
        });
        assert!(projection.is_none());
        let text = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("pqc.chain_projection.der_unparsable"),
            "{text}"
        );
        let empty = CertificateChain {
            certificates: vec![],
            chain_length: 0,
            chain_size_bytes: 0,
        };
        assert!(MlDsaChainProjection::from_chain(&empty).is_none());
    }

    /// Recompute the projection by actually splicing ML-DSA-sized fields into
    /// the DER and re-encoding, to validate the arithmetic path.
    fn spliced_size(der: &[u8], key: MlDsaLevel, signer: MlDsaLevel) -> usize {
        fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 0x80 {
                out.push(len as u8);
            } else {
                let bytes: Vec<u8> = len
                    .to_be_bytes()
                    .into_iter()
                    .skip_while(|b| *b == 0)
                    .collect();
                out.push(0x80 | bytes.len() as u8);
                out.extend(bytes);
            }
            out.extend_from_slice(content);
            out
        }
        let alg = encode(0x30, &encode(0x06, &[0u8; 9]));
        let outer = read_tlv(der, 0).unwrap();
        let top = children(der, outer).unwrap();
        let fields = children(der, top[0]).unwrap();
        let off = usize::from(fields[0].tag == 0xA0);
        let mut tbs = Vec::new();
        for (i, f) in fields.iter().enumerate() {
            if i == 1 + off {
                tbs.extend(&alg);
            } else if i == 5 + off {
                let mut spki = alg.clone();
                spki.extend(encode(0x03, &vec![0u8; key.public_key_bytes() + 1]));
                tbs.extend(encode(0x30, &spki));
            } else {
                let start = f.content_start - (f.total_len - f.content_len);
                tbs.extend(&der[start..start + f.total_len]);
            }
        }
        let mut cert = encode(0x30, &tbs);
        cert.extend(&alg);
        cert.extend(encode(0x03, &vec![0u8; signer.signature_bytes() + 1]));
        encode(0x30, &cert).len()
    }

    #[test]
    fn rsa_2048_chain_projects_to_ml_dsa_44() {
        let leaf_key = rsa(2048);
        let ca_key = rsa(2048);
        let chain = two_cert_chain(&leaf_key, &ca_key);
        let p = MlDsaChainProjection::from_chain(&chain).unwrap();
        assert_eq!(p.certificates.len(), 2);
        for (c, info) in p.certificates.iter().zip(&chain.certificates) {
            assert_eq!(c.current_key, "RSA-2048");
            assert_eq!(c.projected_key, MlDsaLevel::MlDsa44);
            assert_eq!(c.projected_signature, MlDsaLevel::MlDsa44);
            assert!(!c.already_pqc && !c.level_assumed);
            assert_eq!(
                c.projected_der_bytes,
                spliced_size(&info.der_bytes, MlDsaLevel::MlDsa44, MlDsaLevel::MlDsa44)
            );
        }
        assert_eq!(p.current_chain_bytes, chain.chain_size_bytes);
        assert_eq!(p.current_certificate_verify_signature_bytes, Some(256));
        assert_eq!(p.projected_certificate_verify_signature_bytes, 2420);
        assert!(!p.leaf_already_pqc);
        assert!(p.projected_chain_bytes > p.current_chain_bytes * 3);
        assert_eq!(
            p.current_auth_bytes,
            8 + chain.chain_size_bytes + 2 * 5 + 8 + 256
        );
        let quic = &p.thresholds[1];
        assert_eq!(quic.limit_bytes, QUIC_AMPLIFICATION_LIMIT_BYTES);
        assert!(!quic.current_exceeds && quic.projected_exceeds);
        assert!(!p.thresholds[0].projected_exceeds);
        assert_eq!(p.newly_crossed().count(), 1);
        let recs = p.recommendations(&chain);
        assert!(
            recs[0].contains("QUIC anti-amplification limit"),
            "{recs:?}"
        );
        assert!(recs.iter().any(|r| r.contains("Merkle Tree Certificates")));
        assert!(p.auth_increase_percent > 100.0);
    }

    #[test]
    fn p256_chain_uses_ml_dsa_44_and_inferred_root_signature() {
        let leaf_key = ec(Nid::X9_62_PRIME256V1);
        let ca_key = ec(Nid::X9_62_PRIME256V1);
        let chain = two_cert_chain(&leaf_key, &ca_key);
        let p = MlDsaChainProjection::from_chain(&chain).unwrap();
        assert_eq!(p.certificates[0].current_key, "ECDSA P-256");
        assert_eq!(p.certificates[0].projected_key, MlDsaLevel::MlDsa44);
        // Intermediate was signed by the (unsent) RSA-2048 root: inferred from the signature.
        assert_eq!(p.certificates[1].projected_signature, MlDsaLevel::MlDsa44);
        assert_eq!(p.current_certificate_verify_signature_bytes, Some(72));
        assert!(p.chain_increase_percent > 500.0);
    }

    #[test]
    fn p384_chain_uses_ml_dsa_65() {
        let leaf_key = ec(Nid::SECP384R1);
        let ca_key = ec(Nid::SECP384R1);
        let chain = two_cert_chain(&leaf_key, &ca_key);
        let p = MlDsaChainProjection::from_chain(&chain).unwrap();
        assert_eq!(p.certificates[0].projected_key, MlDsaLevel::MlDsa65);
        assert_eq!(p.certificates[0].projected_signature, MlDsaLevel::MlDsa65);
        assert_eq!(p.projected_certificate_verify_signature_bytes, 3309);
        assert_eq!(
            p.certificates[0].projected_der_bytes,
            spliced_size(
                &chain.certificates[0].der_bytes,
                MlDsaLevel::MlDsa65,
                MlDsaLevel::MlDsa65
            )
        );
    }

    #[test]
    fn mixed_chain_with_root_and_cross_sign_triggers_trimming_advice() {
        let leaf_key = ec(Nid::X9_62_PRIME256V1);
        let int_key = rsa(2048);
        let cross_key = ec(Nid::SECP384R1);
        let root_key = ec(Nid::SECP521R1);
        let chain = chain_of(vec![
            cert_der("leaf.example", "Issuing CA", &leaf_key, &int_key, false),
            cert_der("Issuing CA", "Cross CA", &int_key, &cross_key, true),
            cert_der("Cross CA", "Root CA", &cross_key, &root_key, true),
            cert_der("Root CA", "Root CA", &root_key, &root_key, true),
        ]);
        let p = MlDsaChainProjection::from_chain(&chain).unwrap();
        let keys: Vec<_> = p.certificates.iter().map(|c| c.projected_key).collect();
        let sigs: Vec<_> = p
            .certificates
            .iter()
            .map(|c| c.projected_signature)
            .collect();
        use MlDsaLevel::*;
        assert_eq!(keys, [MlDsa44, MlDsa44, MlDsa65, MlDsa87]);
        // Each signature is at the issuer's level; the root is self-signed.
        assert_eq!(sigs, [MlDsa44, MlDsa65, MlDsa87, MlDsa87]);
        assert!(p.thresholds.iter().all(|t| t.projected_exceeds));
        let recs = p.recommendations(&chain);
        assert!(
            recs[0].contains("TCP initial congestion window"),
            "{recs:?}"
        );
        assert!(recs[0].contains("and the QUIC"), "{recs:?}");
        assert!(recs.iter().any(|r| r.contains("self-signed root")));
        assert!(recs.iter().any(|r| r.contains("2 intermediates")));

        // The readiness assessment carries the projection and its advice.
        let assessment = crate::pqc::PqcReadinessScorer::assess(None, Some(&chain), &[]);
        assert!(assessment.chain_size_projection.is_some());
        assert!(
            assessment
                .recommendations
                .iter()
                .any(|r| r.contains("self-signed root"))
        );
    }

    #[test]
    fn already_ml_dsa_leaf_is_kept_and_reported() {
        let leaf_key = ec(Nid::X9_62_PRIME256V1);
        let ca_key = ec(Nid::X9_62_PRIME256V1);
        let mut chain = two_cert_chain(&leaf_key, &ca_key);
        chain.certificates[0].public_key_algorithm = ML_DSA_65_OID.to_string();
        let p = MlDsaChainProjection::from_chain(&chain).unwrap();
        assert!(p.leaf_already_pqc);
        assert!(p.certificates[0].already_pqc);
        assert_eq!(
            p.certificates[0].projected_der_bytes,
            p.certificates[0].current_der_bytes
        );
        assert_eq!(p.projected_certificate_verify_signature_bytes, 3309);

        // SLH-DSA leaf (FIPS 205): already post-quantum, and its own
        // signature is the CertificateVerify the server sends.
        for (algorithm, signature) in [
            ("SLH-DSA-SHA2-128s", 7856),
            ("SLH-DSA-SHAKE-128f", 17088),
            ("SLH-DSA-SHA2-192s", 16224),
            ("SLH-DSA-SHAKE-192f", 35664),
            ("SLH-DSA-SHAKE-256s", 29792),
            ("SLH-DSA-SHA2-256f", 49856),
        ] {
            chain.certificates[0].public_key_algorithm = algorithm.to_string();
            let p = MlDsaChainProjection::from_chain(&chain).unwrap();
            assert!(p.leaf_already_pqc, "{algorithm}");
            assert!(p.certificates[0].already_pqc, "{algorithm}");
            assert_eq!(
                p.current_certificate_verify_signature_bytes,
                Some(signature)
            );
        }
        // An unknown SLH-DSA parameter set is no recognised key.
        chain.certificates[0].public_key_algorithm = "SLH-DSA-SHA2-512s".to_string();
        assert!(
            !MlDsaChainProjection::from_chain(&chain)
                .unwrap()
                .leaf_already_pqc
        );

        // Composite leaf: current CertificateVerify size unknown, projection
        // falls back to the assumed ML-DSA-65 signature size.
        chain.certificates[0].public_key_algorithm = "1.3.6.1.5.5.7.6.40".to_string();
        let p = MlDsaChainProjection::from_chain(&chain).unwrap();
        assert!(p.leaf_already_pqc);
        assert_eq!(p.current_certificate_verify_signature_bytes, None);
        assert_eq!(p.projected_certificate_verify_signature_bytes, 3309);
    }

    #[test]
    fn fully_post_quantum_chain_is_not_described_as_growing() {
        let leaf_key = ec(Nid::X9_62_PRIME256V1);
        let ca_key = ec(Nid::X9_62_PRIME256V1);
        let mut chain = two_cert_chain(&leaf_key, &ca_key);
        for cert in &mut chain.certificates {
            cert.public_key_algorithm = ML_DSA_65_OID.to_string();
        }
        let p = MlDsaChainProjection::from_chain(&chain).unwrap();
        assert_eq!(p.projected_auth_bytes, p.current_auth_bytes);
        let recs = p.recommendations(&chain);
        assert!(
            recs[0].starts_with("Post-quantum authentication size:"),
            "{recs:?}"
        );
        assert!(
            recs[0].contains("QUIC anti-amplification limit"),
            "{recs:?}"
        );
        assert!(!recs.iter().any(|r| r.contains("would grow")), "{recs:?}");
    }

    #[test]
    fn unknown_issuer_key_falls_back_to_signature_and_small_chain_has_no_advice() {
        let leaf_key = ec(Nid::X9_62_PRIME256V1);
        let ca_key = ec(Nid::X9_62_PRIME256V1);
        let mut chain = two_cert_chain(&leaf_key, &ca_key);
        chain.certificates[1].public_key_algorithm = "1.2.3.4".to_string();
        let p = MlDsaChainProjection::from_chain(&chain).unwrap();
        assert!(p.certificates[1].level_assumed);
        assert_eq!(p.certificates[0].projected_signature, MlDsaLevel::MlDsa44);
        assert!(p.recommendations(&chain).len() >= 2);

        // A projection that crosses no threshold yields no advice.
        let quiet = MlDsaChainProjection {
            thresholds: vec![threshold("x", 10, "y", 1, 2)],
            ..p
        };
        assert!(quiet.recommendations(&chain).is_empty());
        assert_eq!(increase_percent(0, 10), 0.0);
        assert_eq!(certificate_verify_message_bytes(None), 0);
    }
}
