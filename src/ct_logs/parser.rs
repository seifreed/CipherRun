// CT Log Entry Parser
//
// Parses CT log entries (Merkle Tree Leaf format) and extracts certificates

use super::Result;
use super::client::CtLogEntryResponse;
use crate::certificates::parser::extraction::escape_control_chars;
use crate::error::TlsError;
use crate::utils::result_byte_parse::{self, read_u8_at, read_u16_at, read_u64_at};
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::*;

/// Certificate type in CT log
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertType {
    /// Precertificate (embedded in TLS extension)
    PreCertificate,
    /// X.509 certificate
    X509Certificate,
}

/// Parsed certificate information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    /// DER-encoded certificate
    pub der: Vec<u8>,
    /// Subject Common Name (CN)
    pub subject_cn: Option<String>,
    /// Subject Alternative Names (DNS names)
    pub subject_an: Vec<String>,
    /// Subject Alternative Name IP addresses (iPAddress entries), in
    /// canonical text form (IPv6 compressed per RFC 5952)
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    /// Issuer Common Name
    pub issuer_cn: Option<String>,
    /// Not before timestamp
    pub not_before: DateTime<Utc>,
    /// Not after timestamp
    pub not_after: DateTime<Utc>,
    /// Serial number (hex)
    pub serial: String,
}

/// Parsed CT log entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtLogEntry {
    /// Log source ID
    pub log_source: String,
    /// Entry index in log
    pub index: u64,
    /// Timestamp from Merkle Tree Leaf
    pub timestamp: DateTime<Utc>,
    /// Certificate type
    pub cert_type: CertType,
    /// Parsed certificate
    pub certificate: Certificate,
}

/// CT Log Parser
pub struct Parser {
    log_source_id: String,
}

fn datetime_from_unix(timestamp_secs: i64, nanos: u32, field: &str) -> Result<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp(timestamp_secs, nanos).ok_or_else(|| TlsError::ParseError {
        message: format!("Invalid {field} timestamp: {timestamp_secs}.{nanos:09}"),
    })
}

fn datetime_from_millis(timestamp_ms: u64, field: &str) -> Result<DateTime<Utc>> {
    let secs = timestamp_ms / 1000;
    // Dividing u64 milliseconds by 1000 always fits in i64; the remainder is below 1000.
    datetime_from_unix(
        secs as i64,
        ((timestamp_ms % 1000) * 1_000_000) as u32,
        field,
    )
}

/// Render an iPAddress SAN (RFC 5280 §4.2.1.6: 4 octets for IPv4, 16 for
/// IPv6) in canonical text form; any other length is a malformed SAN.
fn ip_from_san_octets(octets: &[u8]) -> Result<String> {
    if let Ok(v4) = <[u8; 4]>::try_from(octets) {
        return Ok(std::net::IpAddr::from(v4).to_string());
    }
    if let Ok(v6) = <[u8; 16]>::try_from(octets) {
        return Ok(std::net::IpAddr::from(v6).to_string());
    }
    Err(TlsError::ParseError {
        message: format!(
            "Failed to parse subject alternative name: IP address SAN has {} bytes, expected 4 or 16",
            octets.len()
        ),
    })
}

fn read_u24_at(data: &[u8], offset: usize, context: &str) -> Result<u32> {
    Ok(result_byte_parse::read_u24_at(data, offset, context)? as u32)
}

impl Parser {
    /// Create a new parser for a specific log source
    pub fn new(log_source_id: String) -> Self {
        Self { log_source_id }
    }

    /// Parse a CT log entry response
    pub fn parse_entry(&self, entry: &CtLogEntryResponse, index: u64) -> Result<CtLogEntry> {
        // Decode base64 leaf_input
        let leaf_bytes = base64::engine::general_purpose::STANDARD
            .decode(&entry.leaf_input)
            .map_err(|e| TlsError::ParseError {
                message: format!("Failed to decode leaf_input: {}", e),
            })?;

        if leaf_bytes.len() < 15 {
            return Err(TlsError::ParseError {
                message: format!("Leaf input too short: {} bytes", leaf_bytes.len()),
            });
        }

        // Parse Merkle Tree Leaf structure (RFC 6962)
        // Byte 0: Version (should be 0)
        // Byte 1: MerkleLeafType (should be 0 for timestamped_entry)
        // Bytes 2-9: Timestamp (milliseconds since epoch)
        // Bytes 10-11: LogEntryType (0 = X509, 1 = PreCert)
        // Rest: Certificate data

        let version = read_u8_at(&leaf_bytes, 0, "CT leaf version")?;
        if version != 0 {
            return Err(TlsError::ParseError {
                message: format!("Unsupported CT version: {}", version),
            });
        }

        let leaf_type = read_u8_at(&leaf_bytes, 1, "CT leaf type")?;
        if leaf_type != 0 {
            return Err(TlsError::ParseError {
                message: format!("Unsupported leaf type: {}", leaf_type),
            });
        }

        // Parse timestamp (8 bytes, big-endian)
        let timestamp_ms = read_u64_at(&leaf_bytes, 2, "CT leaf timestamp")?;

        let timestamp = datetime_from_millis(timestamp_ms, "CT leaf")?;

        // Parse log entry type
        let entry_type = read_u16_at(&leaf_bytes, 10, "CT leaf entry type")?;
        let cert_type = match entry_type {
            0 => CertType::X509Certificate,
            1 => CertType::PreCertificate,
            _ => {
                return Err(TlsError::ParseError {
                    message: format!("Unknown entry type: {}", entry_type),
                });
            }
        };

        // Extract certificate DER.
        // RFC 6962 TimestampedEntry layout after the entry_type (bytes 10-11):
        //   X.509:   3-byte length at bytes 12-14, DER starts at byte 15
        //   PreCert: 32-byte issuer_key_hash at bytes 12-43,
        //            then 3-byte TBS length at bytes 44-46, TBS starts at byte 47
        let (cert_len, cert_start) = match cert_type {
            CertType::X509Certificate => {
                let len = read_u24_at(&leaf_bytes, 12, "X.509 certificate length")?;
                (len, 15usize)
            }
            CertType::PreCertificate => {
                if leaf_bytes.len() < 47 {
                    return Err(TlsError::ParseError {
                        message:
                            "Leaf too short for PreCertificate (need issuer_key_hash + length)"
                                .to_string(),
                    });
                }
                let len = read_u24_at(&leaf_bytes, 44, "PreCertificate TBS length")?;
                (len, 47usize)
            }
        };
        // The wire length is 24-bit and every supported target has a 64-bit usize.
        let cert_end = cert_start + cert_len as usize;

        if cert_end > leaf_bytes.len() {
            return Err(TlsError::ParseError {
                message: format!(
                    "Certificate length {} exceeds leaf size {}",
                    cert_len,
                    leaf_bytes.len()
                ),
            });
        }
        // RFC 6962 TimestampedEntry ends with `CtExtensions extensions`
        // (opaque <0..2^16-1>): a 2-byte length followed by that many bytes,
        // present on every real log entry (usually empty: 0x0000).
        let extensions_len =
            usize::from(read_u16_at(&leaf_bytes, cert_end, "CT extensions length")?);
        if cert_end + 2 + extensions_len != leaf_bytes.len() {
            return Err(TlsError::ParseError {
                message: "CT leaf contains trailing bytes after certificate".to_string(),
            });
        }

        let cert_der = leaf_bytes[cert_start..cert_end].to_vec();

        // Parse certificate to extract metadata
        let certificate = self.parse_certificate(&cert_der, cert_type)?;

        Ok(CtLogEntry {
            log_source: self.log_source_id.clone(),
            index,
            timestamp,
            cert_type,
            certificate,
        })
    }

    /// Parse a DER-encoded CT log entry certificate to extract metadata.
    ///
    /// X.509 entries carry a full `Certificate`, but RFC 6962 precertificate
    /// leaves carry a bare `TBSCertificate` (the to-be-signed cert with the CT
    /// poison extension), not wrapped in the outer `Certificate` SEQUENCE. The
    /// full-certificate parser rejects that, which previously caused every
    /// precert entry — the dominant entry type in modern CT logs — to be
    /// silently dropped. Parse each form with the matching decoder.
    fn parse_certificate(&self, der: &[u8], cert_type: CertType) -> Result<Certificate> {
        match cert_type {
            CertType::X509Certificate => {
                let (rest, cert) =
                    X509Certificate::from_der(der).map_err(|e| TlsError::ParseError {
                        message: format!("Failed to parse X.509 certificate: {}", e),
                    })?;
                if !rest.is_empty() {
                    return Err(TlsError::ParseError {
                        message: "X.509 certificate contains trailing bytes".to_string(),
                    });
                }
                Self::metadata_from_tbs(&cert.tbs_certificate, der)
            }
            CertType::PreCertificate => {
                let (rest, tbs) =
                    TbsCertificate::from_der(der).map_err(|e| TlsError::ParseError {
                        message: format!("Failed to parse precertificate TBS: {}", e),
                    })?;
                if !rest.is_empty() {
                    return Err(TlsError::ParseError {
                        message: "PreCertificate TBS contains trailing bytes".to_string(),
                    });
                }
                Self::metadata_from_tbs(&tbs, der)
            }
        }
    }

    /// Extract certificate metadata from a parsed `TBSCertificate`.
    fn metadata_from_tbs(tbs: &TbsCertificate, der: &[u8]) -> Result<Certificate> {
        // Extract subject CN
        let subject_cn = tbs
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(escape_control_chars);

        // Extract Subject Alternative Names: dNSName and iPAddress entries
        let mut subject_an = Vec::new();
        let mut ip_addresses = Vec::new();
        if let Some(san_ext) = tbs
            .subject_alternative_name()
            .map_err(|e| TlsError::ParseError {
                message: format!("Failed to parse subject alternative name: {}", e),
            })?
        {
            for name in &san_ext.value.general_names {
                match name {
                    GeneralName::DNSName(dns) => subject_an.push(escape_control_chars(dns)),
                    GeneralName::IPAddress(octets) => {
                        ip_addresses.push(escape_control_chars(&ip_from_san_octets(octets)?))
                    }
                    _ => {}
                }
            }
        }

        // Extract issuer CN
        let issuer_cn = tbs
            .issuer()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(escape_control_chars);

        // Extract validity period
        let not_before = datetime_from_unix(
            tbs.validity().not_before.timestamp(),
            0,
            "certificate notBefore",
        )?;

        let not_after = datetime_from_unix(
            tbs.validity().not_after.timestamp(),
            0,
            "certificate notAfter",
        )?;

        // Extract serial number
        let serial = tbs.serial.to_str_radix(16).to_uppercase();

        Ok(Certificate {
            der: der.to_vec(),
            subject_cn,
            subject_an,
            ip_addresses,
            issuer_cn,
            not_before,
            not_after,
            serial,
        })
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::{
        X509Builder, X509Extension, X509NameBuilder, extension::SubjectAlternativeName,
    };

    #[test]
    fn test_parser_creation() {
        let parser = Parser::new("test-log".to_string());
        assert_eq!(parser.log_source_id, "test-log");
    }

    #[test]
    fn test_cert_type_serialization() {
        let cert_type = CertType::X509Certificate;
        let json = serde_json::to_string(&cert_type).expect("test assertion should succeed");
        assert!(json.contains("X509Certificate"));

        let precert_type = CertType::PreCertificate;
        let json2 = serde_json::to_string(&precert_type).expect("test assertion should succeed");
        assert!(json2.contains("PreCertificate"));
    }

    fn build_leaf_input(cert_der: &[u8]) -> String {
        build_leaf_input_with_timestamp(0, cert_der)
    }

    fn entry(leaf_input: String) -> CtLogEntryResponse {
        CtLogEntryResponse {
            leaf_input,
            extra_data: String::new(),
        }
    }

    fn assert_parse_entry_error(entry: &CtLogEntryResponse, expected: &str) {
        let parser = Parser::new("test-log".to_string());
        let err = parser.parse_entry(entry, 7).unwrap_err();
        assert!(format!("{err}").contains(expected));
    }

    fn append_u24_len(out: &mut Vec<u8>, len: usize) {
        let len = len as u32;
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }

    fn build_leaf_input_with_timestamp(timestamp_ms: u64, cert_der: &[u8]) -> String {
        let mut leaf = Vec::new();
        leaf.push(0u8); // version
        leaf.push(0u8); // leaf type
        leaf.extend_from_slice(&timestamp_ms.to_be_bytes());
        leaf.extend_from_slice(&0u16.to_be_bytes()); // entry type X509

        append_u24_len(&mut leaf, cert_der.len());
        leaf.extend_from_slice(cert_der);
        leaf.extend_from_slice(&0u16.to_be_bytes()); // empty CtExtensions

        base64::engine::general_purpose::STANDARD.encode(leaf)
    }

    fn cert_with_raw_extension_der(oid: &str, contents: &[u8]) -> Vec<u8> {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "malformed-extension.example.com")
            .unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();

        let oid = Asn1Object::from_str(oid).unwrap();
        let contents = Asn1OctetString::new_from_bytes(contents).unwrap();
        let extension = X509Extension::new_from_der(&oid, false, &contents).unwrap();
        builder.append_extension(extension).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();

        builder.build().to_der().unwrap()
    }

    #[test]
    fn test_parse_entry_rejects_invalid_ct_timestamp() {
        let entry = entry(build_leaf_input_with_timestamp(u64::MAX, &[]));

        assert_parse_entry_error(&entry, "Invalid CT leaf timestamp");
    }

    #[test]
    fn test_certificate_timestamp_helper_rejects_out_of_range_values() {
        let err = datetime_from_unix(i64::MAX, 0, "certificate notAfter").unwrap_err();
        assert!(format!("{err}").contains("Invalid certificate notAfter timestamp"));
    }

    #[test]
    fn test_parse_entry_success() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "example.com").unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("www.example.com")
            .ip("127.0.0.1")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_der = cert.to_der().unwrap();

        let entry = entry(build_leaf_input(&cert_der));

        let parser = Parser::new("test-log".to_string());
        let parsed = parser.parse_entry(&entry, 42).unwrap();

        assert_eq!(parsed.index, 42);
        assert_eq!(parsed.cert_type, CertType::X509Certificate);
        assert!(parsed.certificate.subject_cn.is_some());
        assert_eq!(parsed.certificate.subject_an, ["www.example.com"]);
        assert_eq!(parsed.certificate.ip_addresses, ["127.0.0.1"]);
        assert_eq!(parsed.certificate.der, cert_der);
    }

    #[test]
    fn test_parse_entry_reports_ip_address_sans_in_canonical_form() {
        // Let's Encrypt issues IP-address certificates with no subject CN and
        // only iPAddress SANs; the entry must still carry their identity.
        let mut params = rcgen::CertificateParams::new(vec![
            "198.51.100.7".to_string(),
            "2001:0db8:0000:0000:0000:0000:0000:0001".to_string(),
            "dual.example.com".to_string(),
        ])
        .unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert_der = params.self_signed(&key).unwrap().der().to_vec();

        let parser = Parser::new("test-log".to_string());
        let parsed = parser
            .parse_entry(&entry(build_leaf_input(&cert_der)), 3)
            .unwrap();

        assert_eq!(parsed.certificate.subject_cn, None);
        assert_eq!(parsed.certificate.subject_an, ["dual.example.com"]);
        assert_eq!(
            parsed.certificate.ip_addresses,
            ["198.51.100.7", "2001:db8::1"]
        );
    }

    #[test]
    fn test_parse_entry_skips_san_entries_that_name_no_host() {
        // rfc822Name and URI SANs name no TLS server identity, so they are
        // neither reported as hostnames nor as IP addresses.
        let mut params =
            rcgen::CertificateParams::new(vec!["mail.example.com".to_string()]).unwrap();
        params.subject_alt_names.push(rcgen::SanType::Rfc822Name(
            "admin@example.com".try_into().unwrap(),
        ));
        params.subject_alt_names.push(rcgen::SanType::URI(
            "https://example.com/".try_into().unwrap(),
        ));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert_der = params.self_signed(&key).unwrap().der().to_vec();

        let parsed = Parser::new("test-log".to_string())
            .parse_entry(&entry(build_leaf_input(&cert_der)), 4)
            .unwrap();

        assert_eq!(parsed.certificate.subject_an, ["mail.example.com"]);
        assert!(parsed.certificate.ip_addresses.is_empty());
    }

    #[test]
    fn test_parse_entry_rejects_ip_address_san_of_wrong_length() {
        // SEQUENCE { [7] 8 octets }: an iPAddress SAN must hold 4 or 16 octets.
        let cert_der = cert_with_raw_extension_der(
            "2.5.29.17",
            b"\x30\x0a\x87\x08\xc6\x33\x64\x07\xff\xff\xff\x00",
        );
        let entry = entry(build_leaf_input(&cert_der));

        assert_parse_entry_error(&entry, "IP address SAN has 8 bytes, expected 4 or 16");
    }

    #[test]
    fn test_parse_entry_escapes_control_characters_in_names() {
        // Anyone can submit a chain to a CT log; the names of a logged
        // certificate are printed by `--ct-logs` and must not carry raw
        // terminal escape sequences.
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "evil\u{1b}[2Jname")
            .unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("x\u{1b}]0;pwned.test")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert_der = builder.build().to_der().unwrap();

        let parser = Parser::new("test-log".to_string());
        let parsed = parser
            .parse_entry(&entry(build_leaf_input(&cert_der)), 1)
            .unwrap();

        assert_eq!(
            parsed.certificate.subject_cn.as_deref(),
            Some("evil\\1B[2Jname")
        );
        assert_eq!(
            parsed.certificate.issuer_cn.as_deref(),
            Some("evil\\1B[2Jname")
        );
        assert_eq!(parsed.certificate.subject_an, ["x\\1B]0;pwned.test"]);
    }

    /// Returns (content_start_index, content_length) for the DER length field
    /// beginning at `len_pos`.
    fn der_len(der: &[u8], len_pos: usize) -> (usize, usize) {
        let first = der[len_pos] as usize;
        if first < 0x80 {
            (len_pos + 1, first)
        } else {
            let num_bytes = first & 0x7f;
            let mut len = 0usize;
            for i in 0..num_bytes {
                len = (len << 8) | der[len_pos + 1 + i] as usize;
            }
            (len_pos + 1 + num_bytes, len)
        }
    }

    /// Extract the raw DER of the tbsCertificate (first element of the
    /// Certificate SEQUENCE), mirroring what a CT precert leaf carries.
    fn tbs_der_from_cert(cert_der: &[u8]) -> Vec<u8> {
        assert_eq!(cert_der[0], 0x30, "certificate must be a SEQUENCE");
        let (outer_content_start, _) = der_len(cert_der, 1);
        let tbs_start = outer_content_start;
        assert_eq!(
            cert_der[tbs_start], 0x30,
            "tbsCertificate must be a SEQUENCE"
        );
        let (tbs_content_start, tbs_len) = der_len(cert_der, tbs_start + 1);
        cert_der[tbs_start..tbs_content_start + tbs_len].to_vec()
    }

    fn build_precert_leaf_input(tbs_der: &[u8]) -> String {
        let mut leaf = Vec::new();
        leaf.push(0u8); // version
        leaf.push(0u8); // leaf type (timestamped entry)
        leaf.extend_from_slice(&0u64.to_be_bytes()); // timestamp ms
        leaf.extend_from_slice(&1u16.to_be_bytes()); // entry type: precert = 1
        leaf.extend_from_slice(&[0u8; 32]); // issuer_key_hash

        append_u24_len(&mut leaf, tbs_der.len());
        leaf.extend_from_slice(tbs_der);
        leaf.extend_from_slice(&0u16.to_be_bytes()); // empty CtExtensions

        base64::engine::general_purpose::STANDARD.encode(leaf)
    }

    #[test]
    fn test_parse_entry_precertificate_extracts_metadata() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "precert.example.com")
            .unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_der = cert.to_der().unwrap();
        let tbs_der = tbs_der_from_cert(&cert_der);

        let entry = entry(build_precert_leaf_input(&tbs_der));

        let parser = Parser::new("test-log".to_string());
        let parsed = parser.parse_entry(&entry, 7).unwrap();

        assert_eq!(parsed.cert_type, CertType::PreCertificate);
        assert_eq!(
            parsed.certificate.subject_cn.as_deref(),
            Some("precert.example.com")
        );
    }

    #[test]
    fn test_parse_entry_precertificate_rejects_malformed_san() {
        let cert_der = cert_with_raw_extension_der("2.5.29.17", b"\x05\x00");
        let tbs_der = tbs_der_from_cert(&cert_der);
        let entry = entry(build_precert_leaf_input(&tbs_der));

        assert_parse_entry_error(&entry, "Failed to parse subject alternative name");
    }

    #[test]
    fn test_parse_entry_rejects_x509_der_trailing_bytes() {
        let mut cert_der = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        cert_der.push(0xff);
        let entry = entry(build_leaf_input(&cert_der));

        assert_parse_entry_error(&entry, "trailing bytes");
    }

    #[test]
    fn test_parse_entry_rejects_precertificate_tbs_trailing_bytes() {
        let cert_der = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        let mut tbs_der = tbs_der_from_cert(&cert_der);
        tbs_der.push(0xff);
        let entry = entry(build_precert_leaf_input(&tbs_der));

        assert_parse_entry_error(&entry, "trailing bytes");
    }

    #[test]
    fn test_parse_entry_rejects_malformed_x509_and_precertificate_der() {
        let x509_entry = entry(build_leaf_input(&[0xff]));
        assert_parse_entry_error(&x509_entry, "Failed to parse X.509 certificate");

        let precert_entry = entry(build_precert_leaf_input(&[0xff]));
        assert_parse_entry_error(&precert_entry, "Failed to parse precertificate TBS");
    }

    #[test]
    fn test_parse_entry_invalid_version() {
        let mut leaf = vec![1u8, 0u8];
        leaf.extend_from_slice(&0u64.to_be_bytes());
        leaf.extend_from_slice(&0u16.to_be_bytes());
        leaf.extend_from_slice(&[0, 0, 0]);
        let entry = entry(base64::engine::general_purpose::STANDARD.encode(leaf));

        let parser = Parser::new("test-log".to_string());
        assert!(parser.parse_entry(&entry, 0).is_err());
    }

    #[test]
    fn test_parse_entry_rejects_short_leaf_and_unsupported_leaf_type() {
        let short_leaf = entry(base64::engine::general_purpose::STANDARD.encode([0u8; 14]));
        assert_parse_entry_error(&short_leaf, "Leaf input too short");

        let mut leaf = vec![0u8, 1];
        leaf.extend_from_slice(&0u64.to_be_bytes());
        leaf.extend_from_slice(&0u16.to_be_bytes());
        leaf.extend_from_slice(&[0, 0, 0]);
        let unsupported_leaf = entry(base64::engine::general_purpose::STANDARD.encode(leaf));
        assert_parse_entry_error(&unsupported_leaf, "Unsupported leaf type: 1");
    }

    #[test]
    fn test_parse_entry_rejects_unknown_entry_type() {
        let mut leaf = base64::engine::general_purpose::STANDARD
            .decode(build_leaf_input(&[]))
            .unwrap();
        leaf[10..12].copy_from_slice(&2u16.to_be_bytes());
        let entry = entry(base64::engine::general_purpose::STANDARD.encode(leaf));

        assert_parse_entry_error(&entry, "Unknown entry type: 2");
    }

    #[test]
    fn test_parse_entry_rejects_short_precertificate_leaf() {
        let mut leaf = vec![0u8, 0u8];
        leaf.extend_from_slice(&0u64.to_be_bytes());
        leaf.extend_from_slice(&1u16.to_be_bytes());
        leaf.extend_from_slice(&[0; 31]);
        let entry = entry(base64::engine::general_purpose::STANDARD.encode(leaf));

        assert_parse_entry_error(&entry, "Leaf too short for PreCertificate");
    }

    #[test]
    fn test_parse_entry_length_exceeds() {
        let mut leaf = vec![0u8, 0u8];
        leaf.extend_from_slice(&0u64.to_be_bytes());
        leaf.extend_from_slice(&0u16.to_be_bytes());
        leaf.extend_from_slice(&[0x00, 0x00, 0x10]); // length 16
        leaf.extend_from_slice(&[0x01, 0x02, 0x03]); // only 3 bytes present
        let entry = entry(base64::engine::general_purpose::STANDARD.encode(leaf));

        let parser = Parser::new("test-log".to_string());
        assert!(parser.parse_entry(&entry, 0).is_err());
    }

    #[test]
    fn test_parse_entry_rejects_trailing_leaf_bytes() {
        let mut leaf = vec![0u8, 0u8];
        leaf.extend_from_slice(&0u64.to_be_bytes());
        leaf.extend_from_slice(&0u16.to_be_bytes());
        leaf.extend_from_slice(&[0x00, 0x00, 0x01]); // length 1
        leaf.push(0x30); // declared certificate byte
        leaf.extend_from_slice(&0u16.to_be_bytes()); // empty CtExtensions
        leaf.push(0xff); // trailing byte outside the declared extensions
        let entry = entry(base64::engine::general_purpose::STANDARD.encode(leaf));

        assert_parse_entry_error(&entry, "trailing bytes");
    }

    #[test]
    fn test_parse_entry_requires_ct_extensions_field() {
        let mut leaf = vec![0u8, 0u8];
        leaf.extend_from_slice(&0u64.to_be_bytes());
        leaf.extend_from_slice(&0u16.to_be_bytes());
        leaf.extend_from_slice(&[0x00, 0x00, 0x01]); // length 1
        leaf.push(0x30); // declared certificate byte, no CtExtensions length
        let entry = entry(base64::engine::general_purpose::STANDARD.encode(leaf));

        assert_parse_entry_error(&entry, "CT extensions length");
    }

    #[test]
    fn test_parse_entry_accepts_x509_leaf_with_ct_extensions() {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "extensions.example.com")
            .unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert_der = builder.build().to_der().unwrap();

        let mut leaf = vec![0u8, 0u8];
        leaf.extend_from_slice(&0u64.to_be_bytes());
        leaf.extend_from_slice(&0u16.to_be_bytes());
        append_u24_len(&mut leaf, cert_der.len());
        leaf.extend_from_slice(&cert_der);
        leaf.extend_from_slice(&3u16.to_be_bytes()); // non-empty CtExtensions
        leaf.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        let entry = entry(base64::engine::general_purpose::STANDARD.encode(leaf));

        let parsed = Parser::new("test-log".to_string())
            .parse_entry(&entry, 1)
            .expect("leaf with CT extensions should parse");
        assert_eq!(
            parsed.certificate.subject_cn.as_deref(),
            Some("extensions.example.com")
        );
    }

    #[test]
    fn test_parse_entry_invalid_base64() {
        let entry = entry("not-base64!!".to_string());

        let parser = Parser::new("test-log".to_string());
        assert!(parser.parse_entry(&entry, 0).is_err());
    }
}
