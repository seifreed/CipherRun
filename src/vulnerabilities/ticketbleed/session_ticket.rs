use crate::Result;
use crate::utils::byte_parse::{read_u16_at, read_u24_at};

// Slice lengths are at most isize::MAX and wire lengths are at most 24 bits.
pub(super) fn extract(response: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut offset = 0usize;
    while offset + 5 <= response.len() {
        let header_end = offset + 5;
        let header = <&[u8; 5]>::try_from(&response[offset..header_end])
            .expect("record header bounds are checked by the loop");
        let [content_type, _, _, len_high, len_low] = *header;
        let record_len = u16::from_be_bytes([len_high, len_low]) as usize;
        let record_end = header_end + record_len;
        if record_end > response.len() {
            return Err(crate::TlsError::ParseError {
                message: "Ticketbleed ticket TLS record length exceeds available data".to_string(),
            });
        }
        if content_type == 0x16 {
            let mut hs_start = header_end;
            while hs_start + 4 <= record_end {
                let hs_body_start = hs_start + 4;
                let hs_len_offset = hs_start + 1;
                let hs_len = read_u24_at(response, hs_len_offset)
                    .expect("handshake header bounds are checked by the loop");
                let hs_end = hs_body_start + hs_len;
                if hs_end > record_end {
                    return Err(crate::TlsError::ParseError {
                        message: "Ticketbleed ticket handshake length exceeds record".to_string(),
                    });
                }
                if response.get(hs_start) != Some(&0x04) {
                    hs_start = hs_end;
                    continue;
                }

                let ticket_len_offset = hs_body_start + 4;
                let ticket_len_end = ticket_len_offset + 2;
                if ticket_len_end > hs_end {
                    return Err(crate::TlsError::ParseError {
                        message: "Ticketbleed ticket length truncated".to_string(),
                    });
                }
                let ticket_len = usize::from(
                    read_u16_at(response, ticket_len_offset)
                        .expect("ticket length bounds are checked above"),
                );

                let ticket_start = ticket_len_end;
                let ticket_end = ticket_start + ticket_len;
                if ticket_len == 0 {
                    return Ok(None);
                }
                if ticket_end > hs_end || ticket_end > record_end {
                    return Err(crate::TlsError::ParseError {
                        message: "Ticketbleed ticket data exceeds handshake".to_string(),
                    });
                }
                return Ok(Some(response[ticket_start..ticket_end].to_vec()));
            }
            if hs_start != record_end {
                return Err(crate::TlsError::ParseError {
                    message: "Ticketbleed ticket handshake header truncated".to_string(),
                });
            }
        }
        offset = record_end;
    }
    if offset != response.len() {
        if offset == 0 && response.first() != Some(&0x16) {
            return Ok(None);
        }
        return Err(crate::TlsError::ParseError {
            message: "Ticketbleed ticket TLS record header truncated".to_string(),
        });
    }
    Ok(None)
}

pub(super) fn is_present(response: &[u8]) -> Result<bool> {
    let mut offset = 0usize;
    while offset + 5 <= response.len() {
        let header_end = offset + 5;
        let header = <&[u8; 5]>::try_from(&response[offset..header_end])
            .expect("record header bounds are checked by the loop");
        let [content_type, _, _, len_high, len_low] = *header;
        let record_len = u16::from_be_bytes([len_high, len_low]) as usize;
        let record_end = header_end + record_len;
        if record_end > response.len() {
            return Err(crate::TlsError::ParseError {
                message: "Ticketbleed TLS record length exceeds available data".to_string(),
            });
        }
        if content_type == 0x16 {
            let mut hs_start = header_end;
            while hs_start + 4 <= record_end {
                let hs_body_start = hs_start + 4;
                let hs_len_offset = hs_start + 1;
                let hs_len = read_u24_at(response, hs_len_offset)
                    .expect("handshake header bounds are checked by the loop");
                let hs_end = hs_body_start + hs_len;
                if hs_end > record_end {
                    return Err(crate::TlsError::ParseError {
                        message: "Ticketbleed handshake length exceeds record".to_string(),
                    });
                }
                if response.get(hs_start) == Some(&0x04) {
                    return Ok(true);
                }
                hs_start = hs_end;
            }
            if hs_start != record_end {
                return Err(crate::TlsError::ParseError {
                    message: "Ticketbleed NewSessionTicket header truncated".to_string(),
                });
            }
        }
        offset = record_end;
    }
    if offset != response.len() {
        if offset == 0 && response.first() != Some(&0x16) {
            return Err(crate::TlsError::ParseError {
                message: "Ticketbleed response is not a handshake record".to_string(),
            });
        }
        return Err(crate::TlsError::ParseError {
            message: "Ticketbleed TLS record header truncated".to_string(),
        });
    }
    Ok(false)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![kind, 0x03, 0x03];
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = body.len();
        let mut bytes = vec![
            kind,
            (length >> 16) as u8,
            (length >> 8) as u8,
            length as u8,
        ];
        bytes.extend_from_slice(body);
        bytes
    }

    fn ticket(ticket: &[u8]) -> Vec<u8> {
        let mut body = vec![0, 0, 0, 0];
        body.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        body.extend_from_slice(ticket);
        record(0x16, &message(0x04, &body))
    }

    #[test]
    fn detects_empty_and_nonempty_new_session_tickets() {
        assert!(is_present(&ticket(&[])).unwrap());
        assert_eq!(extract(&ticket(&[])).unwrap(), None);
        assert!(is_present(&ticket(b"ticket-data")).unwrap());
        assert_eq!(
            extract(&ticket(b"ticket-data")).unwrap(),
            Some(b"ticket-data".to_vec())
        );
    }

    #[test]
    fn skips_unrelated_records_and_handshake_messages() {
        assert_eq!(extract(&record(0x15, &[])).unwrap(), None);
        assert!(!is_present(&record(0x15, &[])).unwrap());

        let response = record(0x16, &message(0x02, &[0; 3]));
        assert_eq!(extract(&response).unwrap(), None);
        assert!(!is_present(&response).unwrap());
    }

    #[test]
    fn scans_multiple_handshake_messages_and_tls_records_for_tickets() {
        let mut handshakes = message(0x02, &[0; 3]);
        handshakes.extend_from_slice(&message(0x04, &[0, 0, 0, 0, 0, 2, 0xaa, 0xbb]));
        let mut response = record(0x15, &[1, 2]);
        response.extend_from_slice(&record(0x16, &handshakes));

        assert!(is_present(&response).unwrap());
        assert_eq!(extract(&response).unwrap(), Some(vec![0xaa, 0xbb]));
    }

    #[test]
    fn handles_empty_and_non_handshake_responses_consistently() {
        assert_eq!(extract(&[]).unwrap(), None);
        assert!(!is_present(&[]).unwrap());

        let non_handshake_prefix = [0x15, 0x03];
        assert_eq!(extract(&non_handshake_prefix).unwrap(), None);
        assert!(is_present(&non_handshake_prefix).is_err());
    }

    #[test]
    fn rejects_record_lengths_that_exceed_available_bytes() {
        let truncated_record = [0x16, 0x03, 0x03, 0x00, 0x02, 0x16];

        assert!(extract(&truncated_record).is_err());
        assert!(is_present(&truncated_record).is_err());
    }

    #[test]
    fn handles_empty_handshake_records_and_trailing_partial_headers() {
        let empty_handshake_record = record(0x16, &[]);
        assert_eq!(extract(&empty_handshake_record).unwrap(), None);
        assert!(!is_present(&empty_handshake_record).unwrap());

        let partial_next_record = [0x15, 0x03, 0x03, 0x00, 0x00, 0x16];
        assert!(extract(&partial_next_record).is_err());
        assert!(is_present(&partial_next_record).is_err());
    }

    #[test]
    fn rejects_truncated_record_and_handshake_lengths() {
        assert!(extract(&[0x16, 0x03]).is_err());
        assert!(is_present(&[0x16, 0x03]).is_err());

        let truncated_header = record(0x16, &[0x04, 0]);
        assert!(extract(&truncated_header).is_err());
        assert!(is_present(&truncated_header).is_err());

        let invalid_length = record(0x16, &[0x04, 0, 0, 5, 0]);
        assert!(extract(&invalid_length).is_err());
        assert!(is_present(&invalid_length).is_err());
    }

    #[test]
    fn rejects_handshake_bodies_that_exceed_the_containing_record() {
        let oversized_handshake = record(0x16, &[0x04, 0x00, 0x00, 0x01]);

        let extract_error = extract(&oversized_handshake)
            .expect_err("handshake body cannot extend beyond its TLS record");
        assert!(
            extract_error
                .to_string()
                .contains("handshake length exceeds record")
        );

        let presence_error = is_present(&oversized_handshake)
            .expect_err("ticket presence checks must enforce the record boundary");
        assert!(
            presence_error
                .to_string()
                .contains("handshake length exceeds record")
        );
    }

    #[test]
    fn rejects_truncated_or_oversized_ticket_data() {
        let short_body = record(0x16, &message(0x04, &[0; 5]));
        assert!(extract(&short_body).is_err());

        let mut body = vec![0, 0, 0, 0];
        body.extend_from_slice(&2u16.to_be_bytes());
        body.push(0xaa);
        let truncated_ticket = record(0x16, &message(0x04, &body));
        assert!(extract(&truncated_ticket).is_err());
    }
}
