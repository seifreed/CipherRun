use super::{HandshakeParseResult, PreHandshakeScanner};
use crate::Result;
use crate::certificates::parser::CertificateInfo;
use crate::error::TlsError;
use crate::utils::result_byte_parse as parse_bytes;
use tracing::trace;

impl PreHandshakeScanner {
    pub(super) fn parse_handshake_response(&self, data: &[u8]) -> Result<HandshakeParseResult> {
        let mut offset = 0usize;
        let mut certificate_data = None;
        let mut server_hello_data = None;
        let mut protocol_version = None;
        let mut cipher_suite = None;
        let mut compression_method = None;

        while offset < data.len() {
            let header_end = offset.checked_add(5).ok_or_else(|| TlsError::ParseError {
                message: "TLS record header length overflow".to_string(),
            })?;
            if header_end > data.len() {
                return Err(TlsError::ParseError {
                    message: "TLS record header truncated".to_string(),
                });
            }

            let content_type = parse_bytes::read_u8_at(data, offset, "TLS record type")?;
            let record_len_offset = offset.checked_add(3).ok_or_else(|| TlsError::ParseError {
                message: "TLS record length offset overflow".to_string(),
            })?;
            let record_length =
                parse_bytes::read_u16_at(data, record_len_offset, "TLS record length")? as usize;
            offset = header_end;

            let record_end =
                offset
                    .checked_add(record_length)
                    .ok_or_else(|| TlsError::ParseError {
                        message: "TLS record length overflow".to_string(),
                    })?;
            if record_end > data.len() {
                return Err(TlsError::ParseError {
                    message: "TLS record length exceeds available data".to_string(),
                });
            }

            if content_type != 0x16 {
                offset += record_length;
                continue;
            }

            while offset < record_end {
                let handshake_body_start =
                    offset.checked_add(4).ok_or_else(|| TlsError::ParseError {
                        message: "Handshake header length overflow".to_string(),
                    })?;
                if handshake_body_start > record_end {
                    return Err(TlsError::ParseError {
                        message: "Handshake header truncated".to_string(),
                    });
                }

                let handshake_type = parse_bytes::read_u8_at(data, offset, "Handshake type")?;
                let handshake_len_offset =
                    offset.checked_add(1).ok_or_else(|| TlsError::ParseError {
                        message: "Handshake length offset overflow".to_string(),
                    })?;
                let handshake_length =
                    parse_bytes::read_u24_at(data, handshake_len_offset, "Handshake length")?;

                offset = handshake_body_start;
                let handshake_end =
                    offset
                        .checked_add(handshake_length)
                        .ok_or_else(|| TlsError::ParseError {
                            message: "Handshake length overflow".to_string(),
                        })?;
                if handshake_end > record_end {
                    return Err(TlsError::ParseError {
                        message: "Handshake length exceeds available data".to_string(),
                    });
                }

                match handshake_type {
                    0x02 => {
                        if handshake_length >= 38 {
                            let version =
                                parse_bytes::read_u16_at(data, offset, "ServerHello version")?;
                            // Map two-byte version field to canonical name. Arithmetic
                            // on `version_maj - 2` panics on SSLv2 (0x02) and produces
                            // nonsense for non-standard bytes; a match over the u16
                            // covers all real TLS versions safely.
                            protocol_version = Some(match version {
                                0x0002 => "SSL 2.0".to_string(),
                                0x0300 => "SSL 3.0".to_string(),
                                0x0301 => "TLS 1.0".to_string(),
                                0x0302 => "TLS 1.1".to_string(),
                                0x0303 => "TLS 1.2".to_string(),
                                0x0304 => "TLS 1.3".to_string(),
                                v => format!("Unknown (0x{:04x})", v),
                            });

                            // ServerHello body: version(2) + random(32) + sid_len(1) +
                            // session_id(sid_len) + cipher(2) + compression(1).
                            // Cipher lives at `offset + 35 + session_id_len`, not the
                            // fixed `offset + 34` (which skips the sid_len byte).
                            let sid_len_at =
                                offset.checked_add(34).ok_or_else(|| TlsError::ParseError {
                                    message: "ServerHello session ID offset overflow".to_string(),
                                })?;
                            if sid_len_at >= handshake_end {
                                return Err(TlsError::ParseError {
                                    message: "ServerHello truncated before session_id_len"
                                        .to_string(),
                                });
                            }
                            let session_id_len = parse_bytes::read_u8_at(
                                data,
                                sid_len_at,
                                "ServerHello session ID",
                            )? as usize;
                            let cipher_offset = offset
                                .checked_add(35)
                                .and_then(|base| base.checked_add(session_id_len))
                                .ok_or_else(|| TlsError::ParseError {
                                    message: "ServerHello cipher offset overflow".to_string(),
                                })?;
                            let cipher_end = cipher_offset.checked_add(2).ok_or_else(|| {
                                TlsError::ParseError {
                                    message: "ServerHello cipher length overflow".to_string(),
                                }
                            })?;
                            if cipher_end > handshake_end {
                                return Err(TlsError::ParseError {
                                    message: "ServerHello session ID extends beyond handshake"
                                        .to_string(),
                                });
                            }
                            let cipher = parse_bytes::read_u16_at(
                                data,
                                cipher_offset,
                                "ServerHello cipher",
                            )?;
                            cipher_suite = Some(format!("0x{:04x}", cipher));

                            let compression_offset =
                                cipher_offset.checked_add(2).ok_or_else(|| {
                                    TlsError::ParseError {
                                        message: "ServerHello compression offset overflow"
                                            .to_string(),
                                    }
                                })?;
                            if compression_offset >= handshake_end {
                                return Err(TlsError::ParseError {
                                    message: "ServerHello truncated before compression".to_string(),
                                });
                            }
                            compression_method = Some(parse_bytes::read_u8_at(
                                data,
                                compression_offset,
                                "ServerHello compression",
                            )?);

                            server_hello_data = Some(
                                parse_bytes::slice_range(
                                    data,
                                    offset,
                                    handshake_length,
                                    "ServerHello body",
                                )?
                                .to_vec(),
                            );
                        }
                    }
                    0x0b => {
                        if handshake_length >= 3 {
                            let certs_length =
                                parse_bytes::read_u24_at(data, offset, "Certificate list length")?;

                            // Prevent integer overflow/wraparound on malicious input
                            if certs_length > handshake_end - offset - 3 {
                                return Err(TlsError::ParseError {
                                    message: "Certificate list length exceeds available data"
                                        .to_string(),
                                });
                            }

                            let certs_start =
                                offset.checked_add(3).ok_or_else(|| TlsError::ParseError {
                                    message: "Certificate list offset overflow".to_string(),
                                })?;
                            let mut cert_offset = certs_start;
                            let certs_end =
                                certs_start.checked_add(certs_length).ok_or_else(|| {
                                    TlsError::ParseError {
                                        message: "Certificate list length overflow".to_string(),
                                    }
                                })?;

                            if certs_end != handshake_end {
                                return Err(TlsError::ParseError {
                                    message: "Certificate message contains trailing bytes"
                                        .to_string(),
                                });
                            }

                            let mut parse_leaf = certificate_data.is_none();
                            while cert_offset < certs_end {
                                if cert_offset.checked_add(3).is_none_or(|end| end > certs_end) {
                                    return Err(TlsError::ParseError {
                                        message: "Certificate entry header truncated".to_string(),
                                    });
                                }
                                let cert_length = parse_bytes::read_u24_at(
                                    data,
                                    cert_offset,
                                    "Certificate length",
                                )?;
                                cert_offset = cert_offset.checked_add(3).ok_or_else(|| {
                                    TlsError::ParseError {
                                        message: "Certificate offset overflow".to_string(),
                                    }
                                })?;

                                let cert_end =
                                    cert_offset.checked_add(cert_length).ok_or_else(|| {
                                        TlsError::ParseError {
                                            message: "Certificate length overflow".to_string(),
                                        }
                                    })?;
                                if cert_end > certs_end {
                                    return Err(TlsError::ParseError {
                                        message: "Certificate length exceeds list".to_string(),
                                    });
                                }
                                let cert_der = parse_bytes::slice_range(
                                    data,
                                    cert_offset,
                                    cert_length,
                                    "Certificate DER",
                                )?;
                                if parse_leaf {
                                    certificate_data = Some(self.parse_certificate(cert_der)?);
                                    parse_leaf = false;
                                }
                                cert_offset = cert_end;
                            }
                        }
                    }
                    _ => {
                        trace!(
                            event_name = "protocol.handshake.message.skipped",
                            handshake_type,
                            reason = "unhandled_message_type",
                            "Skipping unhandled handshake message"
                        );
                    }
                }

                offset = handshake_end;
            }
        }

        Ok(HandshakeParseResult {
            certificate_data,
            server_hello_data,
            protocol_version,
            cipher_suite,
            compression_method,
        })
    }

    fn parse_certificate(&self, der: &[u8]) -> Result<CertificateInfo> {
        use x509_parser::prelude::*;

        let (rest, cert) = X509Certificate::from_der(der).map_err(|e| TlsError::ParseError {
            message: format!("Failed to parse certificate: {:?}", e),
        })?;
        if !rest.is_empty() {
            return Err(TlsError::ParseError {
                message: "Certificate DER contains trailing bytes".to_string(),
            });
        }

        let subject = cert.subject().to_string();
        let issuer = cert.issuer().to_string();
        let not_before = cert
            .validity()
            .not_before
            .to_rfc2822()
            .unwrap_or_else(|e| e);
        let not_after = cert.validity().not_after.to_rfc2822().unwrap_or_else(|e| e);
        let serial_number = cert.serial.to_string();

        let mut san = Vec::new();
        if let Some(san_ext) =
            cert.subject_alternative_name()
                .map_err(|e| TlsError::ParseError {
                    message: format!("Failed to parse subject alternative name: {:?}", e),
                })?
        {
            for name in &san_ext.value.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(dns) = name {
                    san.push(dns.to_string());
                }
            }
        }

        let signature_algorithm = format!("{}", cert.signature_algorithm.algorithm);
        let public_key_algorithm = format!("{}", cert.public_key().algorithm.algorithm);
        let public_key_size = cert
            .public_key()
            .parsed()
            .map(|pk| match pk {
                x509_parser::public_key::PublicKey::RSA(rsa) => Some(rsa.key_size()),
                _ => None,
            })
            .ok()
            .flatten();

        Ok(CertificateInfo {
            subject,
            issuer,
            not_before,
            not_after,
            serial_number,
            san,
            signature_algorithm,
            public_key_algorithm,
            public_key_size,
            ..Default::default()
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
    use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};

    fn test_scanner() -> PreHandshakeScanner {
        PreHandshakeScanner::new(
            crate::utils::network::Target::with_ips(
                "localhost".to_string(),
                443,
                vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            )
            .unwrap(),
        )
    }

    fn handshake_record(handshake_type: u8, body: &[u8]) -> Vec<u8> {
        let handshake_len = body.len() as u32;
        let record_len = (4 + body.len()) as u16;
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&record_len.to_be_bytes());
        record.push(handshake_type);
        record.push(((handshake_len >> 16) & 0xff) as u8);
        record.push(((handshake_len >> 8) & 0xff) as u8);
        record.push((handshake_len & 0xff) as u8);
        record.extend_from_slice(body);
        record
    }

    fn server_hello_body(version: u16) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend([0xA5; 32]);
        body.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]);
        body
    }

    fn certificate_message(certificates: &[&[u8]]) -> Vec<u8> {
        let mut entries = Vec::new();
        for certificate in certificates {
            let length = certificate.len() as u32;
            entries.extend_from_slice(&[
                ((length >> 16) & 0xff) as u8,
                ((length >> 8) & 0xff) as u8,
                (length & 0xff) as u8,
            ]);
            entries.extend_from_slice(certificate);
        }
        let list_length = entries.len() as u32;
        let mut body = vec![
            ((list_length >> 16) & 0xff) as u8,
            ((list_length >> 8) & 0xff) as u8,
            (list_length & 0xff) as u8,
        ];
        body.extend(entries);
        handshake_record(0x0b, &body)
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
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        let oid = Asn1Object::from_str(oid).unwrap();
        let contents = Asn1OctetString::new_from_bytes(contents).unwrap();
        let extension = X509Extension::new_from_der(&oid, false, &contents).unwrap();
        builder.append_extension(extension).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();

        builder.build().to_der().unwrap()
    }

    fn assert_handshake_error(record: &[u8], expected: &str) {
        let scanner = test_scanner();
        let error = match scanner.parse_handshake_response(record) {
            Ok(_) => panic!("handshake parse should fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains(expected));
    }

    #[test]
    fn test_parse_handshake_extracts_server_hello_fields_for_known_and_unknown_versions() {
        let scanner = test_scanner();

        for (version, expected) in [
            (0x0002, "SSL 2.0"),
            (0x0300, "SSL 3.0"),
            (0x0301, "TLS 1.0"),
            (0x0302, "TLS 1.1"),
            (0x0303, "TLS 1.2"),
            (0x0304, "TLS 1.3"),
            (0x7f7f, "Unknown (0x7f7f)"),
        ] {
            let body = server_hello_body(version);
            let parsed = scanner
                .parse_handshake_response(&handshake_record(0x02, &body))
                .unwrap();

            assert_eq!(parsed.protocol_version.as_deref(), Some(expected));
            assert_eq!(parsed.cipher_suite.as_deref(), Some("0x1301"));
            assert_eq!(parsed.compression_method, Some(0));
            assert_eq!(parsed.server_hello_data.as_deref(), Some(body.as_slice()));
        }
    }

    #[test]
    fn test_parse_handshake_skips_non_handshake_records_and_unknown_messages() {
        let scanner = test_scanner();
        let non_handshake_record = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
        let unknown_handshake = handshake_record(0xff, &[]);

        let parsed = scanner
            .parse_handshake_response(
                &[non_handshake_record.as_slice(), &unknown_handshake].concat(),
            )
            .unwrap();

        assert!(parsed.certificate_data.is_none());
        assert!(parsed.server_hello_data.is_none());
        assert!(parsed.protocol_version.is_none());
        assert!(parsed.cipher_suite.is_none());
        assert!(parsed.compression_method.is_none());
    }

    #[test]
    fn test_parse_handshake_extracts_leaf_certificate_and_skips_later_entries() {
        let scanner = test_scanner();
        let leaf = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        let invalid_intermediate = [0xff, 0x00, 0x01];

        let parsed = scanner
            .parse_handshake_response(&certificate_message(&[&leaf, &invalid_intermediate]))
            .unwrap();
        let certificate = parsed.certificate_data.unwrap();

        assert!(
            certificate
                .subject
                .contains("malformed-extension.example.com")
        );
        assert!(certificate.public_key_size.is_some());
    }

    #[test]
    fn test_parse_handshake_ignores_short_certificate_messages() {
        let parsed = test_scanner()
            .parse_handshake_response(&handshake_record(0x0b, &[0x00, 0x00]))
            .unwrap();

        assert!(parsed.certificate_data.is_none());
    }

    #[test]
    fn test_parse_handshake_uses_first_certificate_across_messages() {
        let leaf = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        let invalid_later_certificate = [0xff, 0x00, 0x01];
        let records = [
            certificate_message(&[&leaf]),
            certificate_message(&[&invalid_later_certificate]),
        ]
        .concat();

        let parsed = test_scanner().parse_handshake_response(&records).unwrap();

        assert!(
            parsed
                .certificate_data
                .unwrap()
                .subject
                .contains("malformed-extension.example.com")
        );
    }

    #[test]
    fn test_parse_handshake_rejects_truncated_headers_and_server_hello_session_ids() {
        assert_handshake_error(
            &[0x16, 0x03, 0x03, 0x00, 0x01, 0x02],
            "Handshake header truncated",
        );

        let short_server_hello = handshake_record(0x02, &server_hello_body(0x0304)[..37]);
        let parsed = test_scanner()
            .parse_handshake_response(&short_server_hello)
            .unwrap();
        assert!(parsed.protocol_version.is_none());

        let mut invalid_session_id = server_hello_body(0x0304);
        invalid_session_id[34] = u8::MAX;
        assert_handshake_error(
            &handshake_record(0x02, &invalid_session_id),
            "ServerHello session ID extends beyond handshake",
        );
    }

    #[test]
    fn test_parse_handshake_rejects_truncated_certificate_entry_header() {
        assert_handshake_error(
            &handshake_record(0x0b, &[0x00, 0x00, 0x02, 0x00, 0x00]),
            "Certificate entry header truncated",
        );
    }

    #[test]
    fn test_parse_certificate_rejects_malformed_san() {
        let scanner = test_scanner();
        let der = cert_with_raw_extension_der("2.5.29.17", b"\x05\x00");

        let error = scanner
            .parse_certificate(&der)
            .expect_err("malformed SAN should fail");

        assert!(
            error
                .to_string()
                .contains("Failed to parse subject alternative name")
        );
    }

    #[test]
    fn test_parse_certificate_collects_dns_sans_and_ignores_ip_sans() {
        let der = cert_with_raw_extension_der(
            "2.5.29.17",
            &[
                0x30, 0x13, 0x82, 0x0b, b'f', b'o', b'o', b'.', b'e', b'x', b'a', b'm', b'p', b'l',
                b'e', 0x87, 0x04, 127, 0, 0, 1,
            ],
        );

        let certificate = test_scanner().parse_certificate(&der).unwrap();

        assert_eq!(certificate.san, vec!["foo.example"]);
    }

    #[test]
    fn test_parse_handshake_rejects_certificate_list_beyond_message() {
        let record = handshake_record(0x0b, &[0x00, 0x00, 0x01]);

        assert_handshake_error(&record, "Certificate list length exceeds available data");
    }

    #[test]
    fn test_parse_handshake_rejects_truncated_certificate_entry() {
        let record = handshake_record(0x0b, &[0x00, 0x00, 0x05, 0x00, 0x00, 0x04, 0x00, 0x00]);

        assert_handshake_error(&record, "Certificate length exceeds list");
    }

    #[test]
    fn test_parse_handshake_rejects_certificate_trailing_bytes() {
        let record = handshake_record(0x0b, &[0x00, 0x00, 0x00, 0xff]);

        assert_handshake_error(&record, "Certificate message contains trailing bytes");
    }

    #[test]
    fn test_parse_handshake_rejects_trailing_bytes_after_first_certificate() {
        let cert = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        let cert_len = cert.len() as u32;
        let list_len = cert.len() as u32 + 4;
        let mut body = Vec::new();
        body.extend_from_slice(&[
            ((list_len >> 16) & 0xff) as u8,
            ((list_len >> 8) & 0xff) as u8,
            (list_len & 0xff) as u8,
            ((cert_len >> 16) & 0xff) as u8,
            ((cert_len >> 8) & 0xff) as u8,
            (cert_len & 0xff) as u8,
        ]);
        body.extend_from_slice(&cert);
        body.push(0xff);
        let record = handshake_record(0x0b, &body);

        assert_handshake_error(&record, "Certificate entry header truncated");
    }

    #[test]
    fn test_parse_handshake_rejects_certificate_der_trailing_bytes() {
        let mut cert = cert_with_raw_extension_der("1.2.3.4", b"\x05\x00");
        cert.push(0xff);
        let cert_len = cert.len() as u32;
        let list_len = cert.len() as u32 + 3;
        let mut body = Vec::new();
        body.extend_from_slice(&[
            ((list_len >> 16) & 0xff) as u8,
            ((list_len >> 8) & 0xff) as u8,
            (list_len & 0xff) as u8,
            ((cert_len >> 16) & 0xff) as u8,
            ((cert_len >> 8) & 0xff) as u8,
            (cert_len & 0xff) as u8,
        ]);
        body.extend_from_slice(&cert);
        let record = handshake_record(0x0b, &body);

        assert_handshake_error(&record, "trailing bytes");
    }
}
