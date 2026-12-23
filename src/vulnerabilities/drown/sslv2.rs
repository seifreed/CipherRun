use super::Sslv2Status;
use crate::Result;

pub(super) fn record_shape(data: &[u8]) -> Option<(usize, usize, usize)> {
    let first = *data.first()?;
    let second = *data.get(1)?;
    if matches!(first, 0x14..=0x18) && second == 0x03 {
        return None;
    }
    if (first & 0x80) != 0 {
        let record_len = ((first & 0x7f) as usize) << 8 | second as usize;
        Some((2, record_len, 2 + record_len))
    } else {
        let record_len = ((first & 0x3f) as usize) << 8 | second as usize;
        Some((3, record_len, 3 + record_len))
    }
}

pub(super) fn analyze_response(data: &[u8]) -> Result<Sslv2Status> {
    if data.len() < 2 {
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.drown.sslv2.response_classified", response_bytes = data.len(), outcome = "inconclusive", reason = "truncated_header", "DROWN SSLv2 response is too short to classify");
        return Ok(Sslv2Status::Inconclusive);
    }

    let Some((header_len, record_len, record_total)) = record_shape(data) else {
        return Ok(Sslv2Status::NotSupported);
    };
    let is_reasonable_length = record_len > 0;
    let has_enough_data = data.len() > header_len && data.len() >= record_total;

    if !is_reasonable_length || !has_enough_data {
        #[rustfmt::skip]
        tracing::debug!(event_name = "vulnerability.drown.sslv2.response_classified", response_bytes = data.len(), expected_bytes = record_total, record_bytes = record_len, outcome = "suspicious", reason = if is_reasonable_length { "truncated_record" } else { "invalid_record_length" }, "DROWN SSLv2 response is malformed or truncated");
        return Ok(Sslv2Status::Suspicious);
    }

    let msg_type = data[header_len];
    match msg_type {
        0x04 => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.drown.sslv2.response_classified", message_type = msg_type, outcome = "confirmed", "DROWN SSLv2 ServerHello detected");
            Ok(Sslv2Status::Confirmed)
        }
        0x00 => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "vulnerability.drown.sslv2.response_classified", message_type = msg_type, outcome = "probable", reason = "sslv2_error_message", "Server speaks SSLv2 but rejected the handshake");
            Ok(Sslv2Status::Probable)
        }
        0x02 | 0x03 => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "vulnerability.drown.sslv2.response_classified", message_type = msg_type, outcome = "suspicious", reason = "client_message_from_server", "Server returned a client-only SSLv2 message");
            Ok(Sslv2Status::Suspicious)
        }
        0x05..=0x07 => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.drown.sslv2.response_classified", message_type = msg_type, outcome = "probable", "Probable SSLv2 response detected");
            Ok(Sslv2Status::Probable)
        }
        0x08 => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "vulnerability.drown.sslv2.response_classified", message_type = msg_type, outcome = "suspicious", reason = "client_message_from_server", "Server returned a client-only SSLv2 message");
            Ok(Sslv2Status::Suspicious)
        }
        _ => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.drown.sslv2.response_classified", message_type = msg_type, outcome = "suspicious", reason = "unknown_message_type", "DROWN SSLv2-like response has an unknown message type");
            Ok(Sslv2Status::Suspicious)
        }
    }
}

/// Cipher specs listed by an SSLv2 SERVER-HELLO (`None` for any other or a
/// truncated message). The server lists the offered ciphers it enables, so an
/// empty list means none of them is.
pub(super) fn server_hello_cipher_specs(data: &[u8]) -> Option<Vec<[u8; 3]>> {
    let (header_len, _, _) = record_shape(data)?;
    let message = data.get(header_len..)?;
    if message.first() != Some(&0x04) {
        return None;
    }
    // type(1) session_id_hit(1) certificate_type(1) version(2), then the
    // certificate, cipher-specs and connection-id lengths, then their data.
    let lengths = message.get(5..9)?;
    let start = 11 + usize::from(u16::from_be_bytes([lengths[0], lengths[1]]));
    let len = usize::from(u16::from_be_bytes([lengths[2], lengths[3]]));
    let specs = message.get(start..start + len)?;
    Some(specs.as_chunks::<3>().0.to_vec())
}

/// What the SERVER-HELLO answering the export-only CLIENT-HELLO says about
/// the export ciphers. Only a listed export cipher confirms them; an empty
/// list enables none. A list of other ciphers answers an offer the client did
/// not make, and an unreadable list says nothing, so both are inconclusive.
pub(super) fn export_cipher_status(server_hello: &[u8]) -> Sslv2Status {
    match server_hello_cipher_specs(server_hello) {
        Some(specs) if specs.iter().any(|spec| EXPORT_CIPHERS.contains(spec)) => {
            Sslv2Status::Confirmed
        }
        Some(specs) if specs.is_empty() => Sslv2Status::NotSupported,
        Some(specs) => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "vulnerability.drown.sslv2.unoffered_cipher_specs", listed_specs = specs.len(), outcome = "inconclusive", "SSLv2 SERVER-HELLO listed only cipher specs that were not offered");
            Sslv2Status::Inconclusive
        }
        None => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.drown.sslv2.cipher_specs_unreadable", response_bytes = server_hello.len(), outcome = "inconclusive", "SSLv2 SERVER-HELLO cipher specs could not be read");
            Sslv2Status::Inconclusive
        }
    }
}

/// The SSLv2 detection probe offers every SSLv2 cipher kind: a server only
/// answers SERVER-HELLO when it shares one, so an OpenSSL server limited to a
/// kind left out (EXP-RC4-MD5, IDEA, the SHA variants) answered an SSLv2 ERROR
/// and DROWN reported it as merely "probable". Same list as the protocol
/// phase's SSLv2 probe.
pub(super) fn client_hello() -> Vec<u8> {
    const CIPHERS: &[[u8; 3]] = &[
        [0x07, 0x00, 0xC0], // DES-CBC3-MD5
        [0x07, 0x01, 0xC0], // DES-CBC3-SHA
        [0x05, 0x00, 0x80], // IDEA-CBC-MD5
        [0x03, 0x00, 0x80], // RC2-CBC-MD5
        [0x01, 0x00, 0x80], // RC4-MD5
        [0x06, 0x00, 0x40], // DES-CBC-MD5
        [0x06, 0x01, 0x40], // DES-CBC-SHA
        [0x04, 0x00, 0x80], // EXP-RC2-CBC-MD5
        [0x02, 0x00, 0x80], // EXP-RC4-MD5
    ];
    build_client_hello(CIPHERS, 13)
}

/// SSLv2 export cipher kinds: EXP-RC4-MD5 and EXP-RC2-CBC-MD5.
const EXPORT_CIPHERS: &[[u8; 3]] = &[[0x02, 0x00, 0x80], [0x04, 0x00, 0x80]];

pub(super) fn export_client_hello() -> Vec<u8> {
    build_client_hello(EXPORT_CIPHERS, 17)
}

fn build_client_hello(cipher_specs: &[[u8; 3]], challenge_multiplier: u8) -> Vec<u8> {
    let cipher_specs_len = u16::try_from(cipher_specs.len() * 3)
        .expect("static SSLv2 cipher specs length should fit u16");
    let session_id_len: u16 = 0;
    let challenge_len: u16 = 16;
    let body_len: u16 = 1 + 2 + 2 + 2 + 2 + cipher_specs_len + challenge_len;
    let body_len_bytes = body_len.to_be_bytes();
    let mut hello = vec![
        0x80 | (body_len_bytes[0] & 0x7f),
        body_len_bytes[1],
        0x01,
        0x00,
        0x02,
    ];
    hello.extend_from_slice(&cipher_specs_len.to_be_bytes());
    hello.extend_from_slice(&session_id_len.to_be_bytes());
    hello.extend_from_slice(&challenge_len.to_be_bytes());
    for cipher in cipher_specs {
        hello.extend_from_slice(cipher);
    }
    for i in 0_u8..16 {
        hello.push(i * challenge_multiplier);
    }
    hello
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

    struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

    impl<'a> MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedWriter(Arc::clone(&self.0))
        }
    }

    impl Write for CapturedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|_| io::Error::other("test log buffer lock poisoned"))?
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn analyze_with_debug_logging(data: &[u8]) -> (Result<Sslv2Status>, Arc<Mutex<Vec<u8>>>) {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let result = crate::test_tracing::with_subscriber(subscriber, || analyze_response(data));
        (result, output.0)
    }

    #[test]
    fn reads_server_hello_cipher_specs() {
        // Two-byte certificate, one cipher spec, no connection id.
        let mut hello = vec![0x80, 0x10, 0x04, 0, 1, 0, 2, 0, 2, 0, 3, 0, 0, 0xaa, 0xbb];
        hello.extend([0x02, 0x00, 0x80]);
        assert_eq!(
            server_hello_cipher_specs(&hello),
            Some(vec![[0x02, 0x00, 0x80]])
        );
        hello[2] = 0x05;
        assert_eq!(server_hello_cipher_specs(&hello), None);
        assert_eq!(server_hello_cipher_specs(&[0x80, 0x03, 0x04, 0, 1]), None);
        assert_eq!(server_hello_cipher_specs(&[0x16, 0x03, 0x01]), None);
        assert_eq!(server_hello_cipher_specs(&[0x80, 0x03]), None);
        // The list runs past the message.
        let hello = [0x80, 0x0b, 0x04, 0, 1, 0, 2, 0, 0, 0, 3, 0, 0, 0x02];
        assert_eq!(server_hello_cipher_specs(&hello), None);
    }

    fn server_hello_listing(specs: &[u8]) -> Vec<u8> {
        let mut message = vec![0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00];
        message.extend((specs.len() as u16).to_be_bytes());
        message.extend([0x00, 0x00]);
        message.extend_from_slice(specs);
        let mut record = vec![0x80, message.len() as u8];
        record.extend(message);
        record
    }

    #[test]
    fn export_status_needs_a_listed_export_cipher() {
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        let statuses = crate::test_tracing::with_subscriber(subscriber, || {
            [
                export_cipher_status(&server_hello_listing(&[0x07, 0x00, 0xc0, 0x04, 0x00, 0x80])),
                export_cipher_status(&server_hello_listing(&[])),
                export_cipher_status(&server_hello_listing(&[0x07, 0x00, 0xc0])),
                export_cipher_status(&[0x80, 0x03, 0x04, 0, 1]),
            ]
        });

        assert_eq!(
            statuses,
            [
                Sslv2Status::Confirmed,
                Sslv2Status::NotSupported,
                Sslv2Status::Inconclusive,
                Sslv2Status::Inconclusive,
            ]
        );
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "vulnerability.drown.sslv2.unoffered_cipher_specs"
        );
        assert_eq!(events[0]["fields"]["listed_specs"], 1);
        assert_eq!(events[0]["fields"]["outcome"], "inconclusive");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "vulnerability.drown.sslv2.cipher_specs_unreadable"
        );
    }

    #[test]
    fn recognizes_three_byte_record_shape() {
        assert_eq!(record_shape(&[0x00, 0x04, 0x00]), Some((3, 4, 7)));
    }

    #[test]
    fn rejects_tls_record_shape() {
        assert_eq!(record_shape(&[0x16, 0x03, 0x01]), None);
    }

    #[test]
    fn record_shape_covers_short_tls_and_two_byte_headers() {
        assert_eq!(record_shape(&[]), None);
        assert_eq!(record_shape(&[0x80]), None);
        for content_type in 0x14..=0x18 {
            assert_eq!(record_shape(&[content_type, 0x03]), None);
        }
        assert_eq!(record_shape(&[0x80, 0x04]), Some((2, 4, 6)));
        assert_eq!(record_shape(&[0x00, 0x03, 0x04]), Some((3, 3, 6)));
    }

    #[test]
    fn response_classification_covers_ssl2_message_types_and_lengths() {
        for (message_type, expected) in [
            (0x00, Sslv2Status::Probable),
            (0x02, Sslv2Status::Suspicious),
            (0x03, Sslv2Status::Suspicious),
            (0x04, Sslv2Status::Confirmed),
            (0x05, Sslv2Status::Probable),
            (0x06, Sslv2Status::Probable),
            (0x07, Sslv2Status::Probable),
            (0x08, Sslv2Status::Suspicious),
            (0xff, Sslv2Status::Suspicious),
        ] {
            let (result, logs) = analyze_with_debug_logging(&[0x80, 0x01, message_type]);
            assert_eq!(
                result.unwrap(),
                expected,
                "message type {message_type:#04x}"
            );
            let event: serde_json::Value = serde_json::from_slice(&logs.lock().unwrap()).unwrap();
            assert_eq!(
                event["fields"]["event_name"],
                "vulnerability.drown.sslv2.response_classified"
            );
            assert_eq!(event["fields"]["message_type"], message_type);
            assert_eq!(
                event["fields"]["outcome"],
                match &expected {
                    Sslv2Status::Confirmed => "confirmed",
                    Sslv2Status::Probable => "probable",
                    _ => "suspicious",
                }
            );
        }

        let (result, logs) = analyze_with_debug_logging(&[]);
        assert_eq!(result.unwrap(), Sslv2Status::Inconclusive);
        let event: serde_json::Value = serde_json::from_slice(&logs.lock().unwrap()).unwrap();
        assert_eq!(event["fields"]["reason"], "truncated_header");

        let (result, logs) = analyze_with_debug_logging(&[0x80, 0x00, 0x04]);
        assert_eq!(result.unwrap(), Sslv2Status::Suspicious);
        let event: serde_json::Value = serde_json::from_slice(&logs.lock().unwrap()).unwrap();
        assert_eq!(event["fields"]["reason"], "invalid_record_length");

        let (result, _) = analyze_with_debug_logging(&[0x80]);
        assert_eq!(result.unwrap(), Sslv2Status::Inconclusive);
        let (result, _) = analyze_with_debug_logging(&[0x80, 0x04]);
        assert_eq!(result.unwrap(), Sslv2Status::Suspicious);
        let mut maximum_length_record = vec![0; 2 + 0x7fff];
        maximum_length_record[..2].copy_from_slice(&[0xff, 0xff]);
        maximum_length_record[2] = 0x04;
        let (result, _) = analyze_with_debug_logging(&maximum_length_record);
        assert_eq!(result.unwrap(), Sslv2Status::Confirmed);
        let (result, _) = analyze_with_debug_logging(&[0x16, 0x03, 0x01]);
        assert_eq!(result.unwrap(), Sslv2Status::NotSupported);
    }

    #[test]
    fn client_hello_encodes_the_ssl2_probe_fields() {
        let hello = client_hello();

        assert_eq!(hello.len(), 54);
        assert_eq!(hello[0] & 0x80, 0x80);
        assert_eq!(
            u16::from_be_bytes([hello[0] & 0x7f, hello[1]]) as usize,
            hello.len() - 2
        );
        assert_eq!(&hello[2..5], &[0x01, 0x00, 0x02]);
        assert_eq!(u16::from_be_bytes([hello[5], hello[6]]), 27);
        assert_eq!(u16::from_be_bytes([hello[7], hello[8]]), 0);
        assert_eq!(u16::from_be_bytes([hello[9], hello[10]]), 16);
        assert_eq!(
            &hello[11..38],
            &[
                0x07, 0x00, 0xc0, 0x07, 0x01, 0xc0, 0x05, 0x00, 0x80, 0x03, 0x00, 0x80, 0x01, 0x00,
                0x80, 0x06, 0x00, 0x40, 0x06, 0x01, 0x40, 0x04, 0x00, 0x80, 0x02, 0x00, 0x80,
            ]
        );
        assert_eq!(
            &hello[38..],
            &(0_u8..16).map(|value| value * 13).collect::<Vec<_>>()
        );
    }

    #[test]
    fn export_client_hello_uses_export_ciphers_and_distinct_challenge() {
        let hello = export_client_hello();

        assert_eq!(hello.len(), 33);
        assert_eq!(hello[0] & 0x80, 0x80);
        assert_eq!(
            u16::from_be_bytes([hello[0] & 0x7f, hello[1]]) as usize,
            hello.len() - 2
        );
        assert_eq!(&hello[2..5], &[0x01, 0x00, 0x02]);
        assert_eq!(u16::from_be_bytes([hello[5], hello[6]]), 6);
        assert_eq!(u16::from_be_bytes([hello[7], hello[8]]), 0);
        assert_eq!(u16::from_be_bytes([hello[9], hello[10]]), 16);
        assert_eq!(&hello[11..17], &[0x02, 0x00, 0x80, 0x04, 0x00, 0x80]);
        assert_eq!(
            &hello[17..],
            &(0_u8..16).map(|value| value * 17).collect::<Vec<_>>()
        );
    }
}
