#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use std::io::Write;
use std::sync::{Arc, Mutex};
use tracing_subscriber::fmt::MakeWriter;

struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

struct CapturedWriter(Arc<Mutex<Vec<u8>>>);

impl<'a> MakeWriter<'a> for CapturedOutput {
    type Writer = CapturedWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CapturedWriter(self.0.clone())
    }
}

impl Write for CapturedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[inline(never)]
fn malformed_target_results() -> (bool, String) {
    let malformed =
        cipherrun::security::input_validation::validate_target("2001:::private-target", true)
            .is_err();
    let ambiguous = cipherrun::security::input_validation::validate_target("2001:::443", true)
        .unwrap_err()
        .to_string();
    (malformed, ambiguous)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[test]
fn malformed_ipv6_through_public_api_emits_safe_warning() {
    let output = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(CapturedOutput(output.clone()))
        .finish();

    tracing::subscriber::with_default(subscriber, || {
        let (malformed, ambiguous) = malformed_target_results();
        assert!(malformed);
        assert!(ambiguous.contains("Ambiguous IPv6 address with port"));
    });
    CapturedOutput(output.clone())
        .make_writer()
        .flush()
        .expect("captured event writer should flush");

    let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
    assert_eq!(event["fields"]["event_name"], "input.target.malformed_ipv6");
    assert_eq!(event["fields"]["error_type"], "invalid_address_format");
    assert!(!output.contains("private-target"));
}
