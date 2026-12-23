use super::{CertificateRequestScan, ClientCA, ClientCAsTester};
use crate::certificates::parser::extraction::escape_control_chars;
use crate::utils::result_byte_parse as parse_bytes;

/// ServerHello version of TLS 1.2, the first with signature algorithms in
/// its CertificateRequest.
const TLS12_VERSION: u16 = 0x0303;

impl ClientCAsTester {
    #[cfg(test)]
    pub(super) fn find_certificate_request(
        &self,
        data: &[u8],
    ) -> crate::Result<Option<Vec<ClientCA>>> {
        self.scan_certificate_request(data).map(|scan| match scan {
            CertificateRequestScan::Requested(cas) => Some(cas),
            _ => None,
        })
    }

    /// Classify the server's plaintext TLS 1.2 flight: a CertificateRequest,
    /// a ServerHelloDone without one (the server does not ask), or neither
    /// yet (an alert, a TLS 1.3 encrypted flight or a short read).
    pub(super) fn scan_certificate_request(
        &self,
        data: &[u8],
    ) -> crate::Result<CertificateRequestScan> {
        let mut cert_request = None;
        let mut server_hello_done = false;
        let mut pos = 0usize;
        let mut handshake_bytes = Vec::new();

        while data.len() - pos >= 5 {
            let record_type = parse_bytes::read_u8_at(data, pos, "TLS record type")?;
            let record_len_offset = pos + 3;
            let record_len =
                parse_bytes::read_u16_at(data, record_len_offset, "TLS record length")? as usize;
            pos += 5;
            if record_len > data.len() - pos {
                return Err(crate::TlsError::ParseError {
                    message: "TLS record length exceeds available data".to_string(),
                });
            }
            let record_end = pos + record_len;

            if record_type != 0x16 {
                // Skip non-handshake records by reading the full record header + length
                pos = record_end;
                continue;
            }

            handshake_bytes.extend_from_slice(parse_bytes::slice_range(
                data,
                pos,
                record_len,
                "TLS handshake record",
            )?);
            pos = record_end;
        }
        if pos != data.len() {
            return Err(crate::TlsError::ParseError {
                message: "TLS record header truncated".to_string(),
            });
        }

        let mut msg_pos = 0usize;
        let mut signature_algorithms = true;
        while handshake_bytes.len() - msg_pos >= 4 {
            let msg_type =
                parse_bytes::read_u8_at(&handshake_bytes, msg_pos, "Handshake message type")?;
            let msg_len_offset = msg_pos + 1;
            let msg_len = parse_bytes::read_u24_at(
                &handshake_bytes,
                msg_len_offset,
                "Handshake message length",
            )?;
            let msg_body_start = msg_pos + 4;
            if msg_len > handshake_bytes.len() - msg_body_start {
                return Err(crate::TlsError::ParseError {
                    message: "Handshake message length exceeds available data".to_string(),
                });
            }
            let msg_end = msg_body_start + msg_len;

            if msg_type == 2 {
                // TLS 1.0/1.1 CertificateRequests have no signature algorithms
                // (RFC 4346 §7.4.4); the ServerHello says which one follows.
                signature_algorithms = parse_bytes::read_u16_at(
                    &handshake_bytes,
                    msg_body_start,
                    "ServerHello version",
                )? >= TLS12_VERSION;
            }
            if msg_type == 13 {
                cert_request = Some(self.parse_ca_list(
                    parse_bytes::slice_range(
                        &handshake_bytes,
                        msg_pos,
                        4 + msg_len,
                        "CertificateRequest message",
                    )?,
                    signature_algorithms,
                )?);
                break;
            }
            server_hello_done |= msg_type == 14;

            msg_pos = msg_end;
        }
        if cert_request.is_none() && msg_pos != handshake_bytes.len() {
            return Err(crate::TlsError::ParseError {
                message: "Handshake message header truncated".to_string(),
            });
        }

        Ok(match cert_request {
            Some(cas) => CertificateRequestScan::Requested(cas),
            None if server_hello_done => CertificateRequestScan::NotRequested,
            None => CertificateRequestScan::Incomplete,
        })
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    #[cfg(test)]
    pub(super) fn parse_certificate_request(&self, data: &[u8]) -> Vec<ClientCA> {
        self.find_certificate_request(data)
            .expect("certificate request should parse")
            .unwrap_or_default()
    }

    /// CAs of a CertificateRequest message; `signature_algorithms` is false
    /// for TLS 1.0/1.1, whose request has no signature algorithms field.
    pub(super) fn parse_ca_list(
        &self,
        data: &[u8],
        signature_algorithms: bool,
    ) -> crate::Result<Vec<ClientCA>> {
        // A CertificateRequest with empty certificate types, signature
        // algorithms (TLS 1.2), and CA list is nine bytes (seven before TLS
        // 1.2) including its handshake header.
        let minimum = if signature_algorithms { 9 } else { 7 };
        if data.len() < minimum {
            return Err(crate::TlsError::ParseError {
                message: "CertificateRequest too short".to_string(),
            });
        }

        let mut pos = 4;
        let cert_types_len =
            parse_bytes::read_u8_at(data, pos, "CertificateRequest certificate types")? as usize;
        pos += 1;
        if cert_types_len > data.len() - pos {
            return Err(crate::TlsError::ParseError {
                message: "CertificateRequest certificate types length exceeds message".to_string(),
            });
        }
        let cert_types_end = pos + cert_types_len;
        pos = cert_types_end;

        if signature_algorithms {
            if data.len() - pos < 2 {
                return Err(crate::TlsError::ParseError {
                    message: "CertificateRequest truncated before signature algorithms".to_string(),
                });
            }
            let sig_algs_len = parse_bytes::read_u16_at(
                data,
                pos,
                "CertificateRequest signature algorithms length",
            )? as usize;
            pos += 2;
            if sig_algs_len > data.len() - pos {
                return Err(crate::TlsError::ParseError {
                    message: "CertificateRequest signature algorithms length exceeds message"
                        .to_string(),
                });
            }
            let sig_algs_end = pos + sig_algs_len;
            pos = sig_algs_end;
        }

        if data.len() - pos < 2 {
            return Err(crate::TlsError::ParseError {
                message: "CertificateRequest truncated before CA list".to_string(),
            });
        }

        let ca_list_len =
            parse_bytes::read_u16_at(data, pos, "CertificateRequest CA list length")? as usize;
        pos += 2;

        if ca_list_len > data.len() - pos {
            return Err(crate::TlsError::ParseError {
                message: "CertificateRequest CA list length exceeds message".to_string(),
            });
        }
        let ca_list_end = pos + ca_list_len;
        if ca_list_end != data.len() {
            return Err(crate::TlsError::ParseError {
                message: "CertificateRequest contains trailing bytes after CA list".to_string(),
            });
        }

        let mut cas = Vec::new();
        let ca_data =
            parse_bytes::slice_range(data, pos, ca_list_len, "CertificateRequest CA list")?;
        let mut ca_pos = 0usize;

        while ca_data.len() - ca_pos >= 2 {
            let dn_len =
                parse_bytes::read_u16_at(ca_data, ca_pos, "CertificateRequest CA DN length")?
                    as usize;
            let dn_len_end = ca_pos + 2;
            ca_pos = dn_len_end;

            if dn_len > ca_data.len() - ca_pos {
                return Err(crate::TlsError::ParseError {
                    message: "CertificateRequest CA distinguished name length exceeds list"
                        .to_string(),
                });
            }
            let dn_end = ca_pos + dn_len;

            let dn_data =
                parse_bytes::slice_range(ca_data, ca_pos, dn_len, "CertificateRequest CA DN")?;
            cas.push(self.client_ca_from_der(dn_data)?);

            ca_pos = dn_end;
        }

        if ca_pos != ca_data.len() {
            return Err(crate::TlsError::ParseError {
                message: "CertificateRequest CA list contains trailing bytes".to_string(),
            });
        }

        Ok(cas)
    }

    /// One CA entry from a DER-encoded distinguished name.
    pub(super) fn client_ca_from_der(&self, dn_data: &[u8]) -> crate::Result<ClientCA> {
        let (common_name, organization) = self.extract_dn_fields(dn_data)?;
        Ok(ClientCA {
            distinguished_name: distinguished_name_string(dn_data),
            common_name,
            organization,
        })
    }

    pub(super) fn extract_dn_fields(
        &self,
        dn_data: &[u8],
    ) -> crate::Result<(Option<String>, Option<String>)> {
        let mut cn = None;
        let mut org = None;

        if dn_data.len() < 7 {
            return Ok((cn, org));
        }

        for i in 0..=dn_data.len() - 7 {
            let oid_mid = i + 3;
            let oid_end = i + 6;
            let oid_prefix = dn_data.get(i..oid_mid);
            let oid_type = dn_data.get(oid_mid..oid_end);

            if dn_data
                .get(i..)
                .is_some_and(|remaining| remaining.len() >= 7)
                && oid_prefix == Some(&[0x06, 0x03, 0x55])
                && (oid_type == Some(&[0x04, 0x03, 0x0c]) || oid_type == Some(&[0x04, 0x03, 0x13]))
            {
                let value = Self::read_dn_string_value(dn_data, oid_end)?;
                cn = Some(escape_control_chars(value));
            }

            if dn_data
                .get(i..)
                .is_some_and(|remaining| remaining.len() >= 7)
                && oid_prefix == Some(&[0x06, 0x03, 0x55])
                && (oid_type == Some(&[0x04, 0x0a, 0x0c]) || oid_type == Some(&[0x04, 0x0a, 0x13]))
            {
                let value = Self::read_dn_string_value(dn_data, oid_end)?;
                org = Some(escape_control_chars(value));
            }
        }

        Ok((cn, org))
    }

    fn read_dn_string_value(data: &[u8], len_offset: usize) -> crate::Result<&str> {
        let (len, value_start) = Self::read_der_length(data, len_offset)?;
        let value_bytes =
            parse_bytes::slice_range(data, value_start, len, "CertificateRequest DN value")?;
        std::str::from_utf8(value_bytes).map_err(|error| crate::TlsError::ParseError {
            message: format!("Invalid certificate request DN UTF-8: {error}"),
        })
    }

    fn read_der_length(data: &[u8], offset: usize) -> crate::Result<(usize, usize)> {
        let first = parse_bytes::read_u8_at(data, offset, "CertificateRequest DN value length")?;
        let value_start = offset + 1;

        if first & 0x80 == 0 {
            return Ok((first as usize, value_start));
        }

        let len_len = (first & 0x7f) as usize;
        if len_len == 0 {
            return Err(crate::TlsError::ParseError {
                message: "CertificateRequest DN indefinite length is not valid DER".to_string(),
            });
        }
        if len_len > data.len() - value_start {
            return Err(crate::TlsError::ParseError {
                message: "CertificateRequest DN value length truncated".to_string(),
            });
        }
        let len_end = value_start + len_len;
        let len_bytes = &data[value_start..len_end];

        let mut len = 0usize;
        for byte in len_bytes {
            len = len
                .checked_mul(256)
                .and_then(|value| value.checked_add(*byte as usize))
                .ok_or_else(|| crate::TlsError::ParseError {
                    message: "CertificateRequest DN value length overflow".to_string(),
                })?;
        }

        Ok((len, len_end))
    }
}

/// RFC 4514 short names of the attribute types it lists; other types are
/// written as dotted OIDs.
const RFC4514_SHORT_NAMES: [(&str, &str); 9] = [
    ("2.5.4.3", "CN"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.6", "C"),
    ("2.5.4.9", "STREET"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("0.9.2342.19200300.100.1.1", "UID"),
];

/// A CA name from a CertificateRequest (an X.501 Name in DER) as an RFC 4514
/// string, e.g. `CN=Example CA,O=Example`; the DER in hex when it does not
/// decode as a Name.
pub(super) fn distinguished_name_string(dn: &[u8]) -> String {
    rfc4514_name(dn).unwrap_or_else(|reason| {
        log_undecodable_dn(dn.len(), &reason);
        hex::encode(dn)
    })
}

#[rustfmt::skip]
fn log_undecodable_dn(der_len: usize, reason: &str) {
    tracing::warn!(event_name = "client_cas.dn.undecodable", der_len, reason, "Client CA name is not a valid X.501 Name; reporting its DER in hex");
}

/// RFC 4514 §2: RDNs from last to first, joined with `,`; attributes of a
/// multi-valued RDN joined with `+`; values that are not strings as `#` and
/// the hex of their DER.
fn rfc4514_name(dn: &[u8]) -> Result<String, String> {
    use x509_parser::asn1_rs::ToDer;
    use x509_parser::prelude::FromDer;
    let (rest, name) =
        x509_parser::x509::X509Name::from_der(dn).map_err(|error| error.to_string())?;
    if !rest.is_empty() {
        return Err(format!("{} trailing bytes", rest.len()));
    }
    let mut rdns = Vec::new();
    for rdn in name.iter() {
        let mut attributes = Vec::new();
        for attribute in rdn.iter() {
            let oid = attribute.attr_type().to_id_string();
            let short = RFC4514_SHORT_NAMES.iter().find(|(id, _)| *id == oid);
            let key = short.map_or(oid.clone(), |(_, name)| name.to_string());
            let value = match attribute.as_str() {
                Ok(text) => escape_rfc4514_value(text),
                Err(_) => {
                    let der = attribute.attr_value().to_der_vec();
                    format!(
                        "#{}",
                        hex::encode(der.as_deref().map_err(ToString::to_string)?)
                    )
                }
            };
            attributes.push(format!("{key}={value}"));
        }
        rdns.push(attributes.join("+"));
    }
    rdns.reverse();
    Ok(rdns.join(","))
}

/// RFC 4514 §2.4 escaping of an attribute value string.
fn escape_rfc4514_value(value: &str) -> String {
    let last = value.chars().count().saturating_sub(1);
    let mut out = String::with_capacity(value.len());
    for (index, c) in value.chars().enumerate() {
        match c {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            // NUL and every other control character as hex pairs, so a
            // server-chosen name cannot drive the terminal it is printed on.
            c if c.is_control() => out.push_str(&escape_control_chars(&c.to_string())),
            ' ' if index == 0 || index == last => out.push_str("\\ "),
            '#' if index == 0 => out.push_str("\\#"),
            _ => out.push(c),
        }
    }
    out
}
