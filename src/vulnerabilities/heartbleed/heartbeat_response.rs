use crate::constants::CONTENT_TYPE_HEARTBEAT;

/// Validate that the response is a proper Heartbeat Response, not a TLS alert
/// or unrelated record.
pub(super) fn is_valid(response: &[u8]) -> bool {
    if response.len() < 8 {
        return false;
    }

    let content_type = response[0];
    if content_type != CONTENT_TYPE_HEARTBEAT {
        let event_name = "vulnerability.heartbleed.response_rejected";
        let reason = "unexpected_content_type";
        let expected_content_type = CONTENT_TYPE_HEARTBEAT;
        let message = "Heartbleed response rejected";
        tracing::debug!(
            event_name,
            reason,
            content_type,
            expected_content_type,
            message
        );
        return false;
    }

    let major = response[1];
    let minor = response[2];
    // SSL 3.0 records too: OpenSSL 1.0.1 negotiates the heartbeat extension
    // and answers heartbeats over SSL 3.0 (testssl.sh probes it there).
    if major != 0x03 || minor > 0x03 {
        let event_name = "vulnerability.heartbleed.response_rejected";
        let reason = "unsupported_tls_version";
        let tls_version_major = major;
        let tls_version_minor = minor;
        let message = "Heartbleed response rejected";
        tracing::debug!(
            event_name,
            reason,
            tls_version_major,
            tls_version_minor,
            message
        );
        return false;
    }

    let record_len = u16::from_be_bytes([response[3], response[4]]) as usize;
    if record_len + 5 != response.len() {
        let event_name = "vulnerability.heartbleed.response_rejected";
        let reason = "record_length_mismatch";
        let record_length = record_len;
        let response_length = response.len();
        let message = "Heartbleed response rejected";
        tracing::debug!(event_name, reason, record_length, response_length, message);
        return false;
    }

    let heartbeat_type = response[5];
    if heartbeat_type != 0x02 {
        let event_name = "vulnerability.heartbleed.response_rejected";
        let reason = "unexpected_heartbeat_type";
        let expected_heartbeat_type = 0x02_u8;
        let message = "Heartbleed response rejected";
        tracing::debug!(
            event_name,
            reason,
            heartbeat_type,
            expected_heartbeat_type,
            message
        );
        return false;
    }

    // The request carried no payload bytes, so a response echoing a non-empty
    // payload is leaked memory. Its length is not compared with the record:
    // a vulnerable OpenSSL appends 16 padding bytes and splits the 16 KiB echo
    // into records of at most 16384 bytes, so payload_length + 3 never equals
    // the record length of a real leak.
    let heartbeat_len = u16::from_be_bytes([response[6], response[7]]) as usize;
    if heartbeat_len == 0 {
        let event_name = "vulnerability.heartbleed.response_rejected";
        let reason = "empty_heartbeat_payload";
        let record_length = record_len;
        let message = "Heartbleed response rejected";
        tracing::debug!(event_name, reason, record_length, message);
        return false;
    }

    true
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

    #[test]
    fn accepts_well_formed_heartbeat_response() {
        assert!(is_valid(&[
            0x18, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x03, 0xaa, 0xbb, 0xcc,
        ]));
    }

    #[test]
    fn accepts_padded_and_fragmented_leaks_from_vulnerable_openssl() {
        // payload_length + 3 + 16 bytes of padding, in one record.
        let mut padded = vec![0x18, 0x03, 0x03, 0x00, 0x17, 0x02, 0x00, 0x04];
        padded.extend([0x41; 4 + 16]);
        assert!(is_valid(&padded));

        // A 0x4000-byte echo: the first record is capped at 16384 bytes.
        let mut fragment = vec![0x18, 0x03, 0x03, 0x40, 0x00, 0x02, 0x40, 0x00];
        fragment.extend(vec![0x41; 0x4000 - 3]);
        assert!(is_valid(&fragment));
    }

    #[test]
    fn accepts_ssl3_heartbeat_response() {
        assert!(is_valid(&[
            0x18, 0x03, 0x00, 0x00, 0x06, 0x02, 0x00, 0x03, 0xaa, 0xbb, 0xcc,
        ]));
    }

    #[test]
    fn rejects_tls_alerts() {
        assert!(!is_valid(&[0x15, 0x03, 0x03, 0x00, 0x03, 0x02, 0x00, 0x00]));
    }

    #[test]
    fn rejects_malformed_heartbeat_record_fields() {
        let mut wrong_major = vec![
            0x18, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x03, 0xaa, 0xbb, 0xcc,
        ];
        wrong_major[1] = 0x02;
        let mut wrong_minor = wrong_major.clone();
        wrong_minor[1] = 0x03;
        wrong_minor[2] = 0x04;

        let wrong_record_length = vec![
            0x18, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x03, 0xaa, 0xbb, 0xcc,
        ];
        let wrong_content_type = vec![
            0x15, 0x03, 0x03, 0x00, 0x07, 0x02, 0x00, 0x03, 0xde, 0xad, 0xbe, 0xef,
        ];
        let wrong_heartbeat_type = vec![
            0x18, 0x03, 0x03, 0x00, 0x06, 0x01, 0x00, 0x03, 0xaa, 0xbb, 0xcc,
        ];
        let empty_heartbeat_payload = vec![
            0x18, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0xaa, 0xbb, 0xcc,
        ];

        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(output.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            for response in [
                &[][..],
                &[0x18, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00][..],
                &wrong_content_type,
                &wrong_major,
                &wrong_minor,
                &wrong_record_length,
                &wrong_heartbeat_type,
                &empty_heartbeat_payload,
            ] {
                assert!(!is_valid(response), "unexpectedly accepted {response:?}");
            }
        });

        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events = logs
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let reasons = events
            .iter()
            .map(|event| event["fields"]["reason"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            reasons,
            [
                "unexpected_content_type",
                "unsupported_tls_version",
                "unsupported_tls_version",
                "record_length_mismatch",
                "unexpected_heartbeat_type",
                "empty_heartbeat_payload",
            ]
        );
        assert!(events.iter().all(|event| {
            event["fields"]["event_name"] == "vulnerability.heartbleed.response_rejected"
        }));
        assert!(!logs.contains("deadbeef"));
    }
}
