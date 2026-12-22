// Bundled Certificate Transparency log list: names the log behind each SCT.
//
// data/ct_log_list.json is a snapshot of Google's v3 all-logs list
// (scripts/update-ct-log-list.sh refreshes it). Both RFC 6962 logs and
// static-CT-API ("tiled") logs are indexed by their base64 log ID. The live
// list fetched by `--ct-logs` streaming (src/ct_logs) is separate: it needs
// submission URLs and keeps usable RFC 6962 logs only.

use serde::Deserialize;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Operator and description of a log in the bundled list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KnownLog {
    pub operator: String,
    pub description: String,
}

#[derive(Deserialize)]
struct LogList {
    operators: Vec<Operator>,
}

#[derive(Deserialize)]
struct Operator {
    name: String,
    #[serde(default)]
    logs: Vec<Log>,
    #[serde(default)]
    tiled_logs: Vec<Log>,
}

#[derive(Deserialize)]
struct Log {
    log_id: String,
    description: String,
}

static BUNDLED_LOGS: LazyLock<HashMap<String, KnownLog>> =
    LazyLock::new(|| known_logs(include_str!("../../data/ct_log_list.json")));

/// The bundled log with base64 ID `log_id`, if the list names it.
pub(crate) fn lookup(log_id: &str) -> Option<&'static KnownLog> {
    BUNDLED_LOGS.get(log_id)
}

/// Index a v3 log list by log ID; an unreadable list is logged and names no
/// log, so every SCT keeps its bare log ID.
fn known_logs(json: &str) -> HashMap<String, KnownLog> {
    match serde_json::from_str::<LogList>(json) {
        Ok(list) => list
            .operators
            .into_iter()
            .flat_map(|operator| {
                let name = operator.name;
                operator
                    .logs
                    .into_iter()
                    .chain(operator.tiled_logs)
                    .map(move |log| {
                        let known = KnownLog {
                            operator: name.clone(),
                            description: log.description,
                        };
                        (log.log_id, known)
                    })
            })
            .collect(),
        Err(error) => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "certificate.ct_log_list.unreadable", error_type = "invalid_json", line = error.line(), "Bundled CT log list is unreadable; SCT logs are reported by ID only");
            HashMap::new()
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    struct SharedWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for SharedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn the_bundled_list_names_rfc6962_and_tiled_logs() {
        // Google Argon2026h1 (RFC 6962) and IPng Networks Gouda2027h1 (tiled).
        let argon = lookup("DleUvPOuqT4zGyyZB7P3kN+bwj1xMiXdIaklrGHFTiE=").expect("Argon");
        assert_eq!(argon.operator, "Google");
        assert_eq!(argon.description, "Google Argon2026h1");
        let gouda = lookup("Gouda43XkdHNBUnttgNV1ga2T60w23H+eI8Px8j7xLE=").expect("Gouda");
        assert_eq!(gouda.operator, "IPng Networks");
        assert_eq!(gouda.description, "IPng Networks Gouda2027h1");
        assert!(BUNDLED_LOGS.len() > 100);
        assert_eq!(lookup("AAAA"), None);
    }

    #[test]
    fn an_unreadable_list_is_logged_and_names_no_log() {
        let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || SharedWriter(writer.clone()))
            .finish();
        let logs =
            crate::test_tracing::with_subscriber(subscriber, || known_logs("{\"operators\": ["));
        assert!(logs.is_empty());
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON log line"))
            .find(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "certificate.ct_log_list.unreadable"
            })
            .expect("unreadable-list event");
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["error_type"], "invalid_json");

        let minimal = known_logs(
            r#"{"operators": [{"name": "Op", "logs": [{"log_id": "aWQ=", "description": "Op Log"}]}, {"name": "Empty"}]}"#,
        );
        assert_eq!(
            minimal.get("aWQ="),
            Some(&KnownLog {
                operator: "Op".to_string(),
                description: "Op Log".to_string(),
            })
        );
    }
}
