use crate::application::ScanExportView;
use crate::{Args, Result};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_APPEND_CSV_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExportKind {
    Json,
    MultiIpJson,
    Csv,
    Html,
    Xml,
    Sarif,
    Junit,
    RawHello,
}

impl ExportKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::MultiIpJson => "multi_ip_json",
            Self::Csv => "csv",
            Self::Html => "html",
            Self::Xml => "xml",
            Self::Sarif => "sarif",
            Self::Junit => "junit",
            Self::RawHello => "raw_hello",
        }
    }

    /// The command-line flag that names this report's file.
    fn flag(self) -> &'static str {
        match self {
            Self::Json => "--json",
            Self::MultiIpJson => "--json-multi-ip",
            Self::Csv => "--csv",
            Self::Html => "--html",
            Self::Xml => "--xml",
            Self::Sarif => "--sarif",
            Self::Junit => "--junit",
            Self::RawHello => "--export-hello",
        }
    }
}

pub(super) struct ScanExportPlan<'a> {
    pub(super) results: &'a crate::scanner::ScanResults,
    pub(super) json_file: Option<std::path::PathBuf>,
    pub(super) json_pretty: bool,
    pub(super) json_multi_ip: Option<std::path::PathBuf>,
    pub(super) csv_file: Option<std::path::PathBuf>,
    pub(super) html_file: Option<std::path::PathBuf>,
    pub(super) xml_file: Option<std::path::PathBuf>,
    pub(super) sarif_file: Option<std::path::PathBuf>,
    pub(super) junit_file: Option<std::path::PathBuf>,
}

impl ScanExportPlan<'_> {
    pub(super) fn has_export_targets(&self) -> bool {
        self.json_file.is_some()
            || self.json_multi_ip.is_some()
            || self.csv_file.is_some()
            || self.html_file.is_some()
            || self.xml_file.is_some()
            || self.sarif_file.is_some()
            || self.junit_file.is_some()
    }

    pub(super) fn has_multi_ip_json_target(&self) -> bool {
        self.json_multi_ip.is_some()
    }
}

pub(super) struct ScanExportOutcome {
    exported: bool,
}

impl ScanExportOutcome {
    pub(super) fn none() -> Self {
        Self { exported: false }
    }

    pub(super) fn exported(&self) -> bool {
        self.exported
    }
}

pub struct ScanExporter<'a> {
    args: &'a Args,
}

impl<'a> ScanExporter<'a> {
    pub(super) fn new(args: &'a Args) -> Self {
        Self { args }
    }

    pub(super) fn build_plan_from_view<'b>(
        &self,
        view: ScanExportView<'b>,
    ) -> Result<ScanExportPlan<'b>> {
        let bundle_base = self.args.output.output_all.as_ref();
        let mut json_file = self.args.output.json.clone();
        let mut json_multi_ip = if view.has_multi_ip_export_data() {
            self.args.output.json_multi_ip.clone()
        } else {
            if self.args.output.json_multi_ip.is_some() {
                // Only a host resolving to several addresses produces a
                // per-address report; say so instead of skipping silently.
                #[rustfmt::skip]
                tracing::warn!(event_name = "scan.export.skipped", operation = "build_export_plan", artifact_kind = ExportKind::MultiIpJson.as_str(), reason = "single_address_scan", outcome = "skipped", "--json-multi-ip not written: the target was scanned on a single address");
            }
            None
        };
        let mut csv_file = self.args.output.csv.clone();
        let mut html_file = self.args.output.html.clone();
        let mut xml_file = self.args.output.xml.clone();
        let mut sarif_file = self.args.output.sarif.clone();
        let mut junit_file = self.args.output.junit.clone();

        if let Some(base) = bundle_base {
            json_file.get_or_insert_with(|| self.bundle_output_path(base, "json"));
            csv_file.get_or_insert_with(|| self.bundle_output_path(base, "csv"));
            html_file.get_or_insert_with(|| self.bundle_output_path(base, "html"));
            xml_file.get_or_insert_with(|| self.bundle_output_path(base, "xml"));
            sarif_file.get_or_insert_with(|| self.bundle_output_path(base, "sarif"));
            junit_file.get_or_insert_with(|| self.bundle_output_path(base, "junit.xml"));

            if view.has_multi_ip_export_data() {
                json_multi_ip.get_or_insert_with(|| self.bundle_output_path(base, "multi-ip.json"));
            }
        }

        Ok(ScanExportPlan {
            results: view.results(),
            json_file: self.apply_outprefix_option(json_file)?,
            json_pretty: self.args.output.json_pretty,
            json_multi_ip: self.apply_outprefix_option(json_multi_ip)?,
            csv_file: self.apply_outprefix_option(csv_file)?,
            html_file: self.apply_outprefix_option(html_file)?,
            xml_file: self.apply_outprefix_option(xml_file)?,
            sarif_file: self.apply_outprefix_option(sarif_file)?,
            junit_file: self.apply_outprefix_option(junit_file)?,
        })
    }

    /// Refuse, before any probe is sent, to run a scan whose report would
    /// overwrite an existing file without `--overwrite` (or `--append` for
    /// CSV). The same check runs again when each file is written, but only
    /// after the whole scan; a long scan then ended in an error with only
    /// some reports written. The per-address `--json-multi-ip` report is not
    /// checked here: a single-address scan never writes it.
    pub(crate) fn ensure_outputs_writable(&self) -> Result<()> {
        let output = &self.args.output;
        let base = output.output_all.as_ref();
        let bundle = |suffix: &str| base.map(|base| self.bundle_output_path(base, suffix));
        let artifacts = [
            (
                output.json.clone().or_else(|| bundle("json")),
                ExportKind::Json,
            ),
            (
                output.csv.clone().or_else(|| bundle("csv")),
                ExportKind::Csv,
            ),
            (
                output.html.clone().or_else(|| bundle("html")),
                ExportKind::Html,
            ),
            (
                output.xml.clone().or_else(|| bundle("xml")),
                ExportKind::Xml,
            ),
            (
                output.sarif.clone().or_else(|| bundle("sarif")),
                ExportKind::Sarif,
            ),
            (
                output.junit.clone().or_else(|| bundle("junit.xml")),
                ExportKind::Junit,
            ),
        ];
        let mut planned: Vec<(PathBuf, ExportKind)> = Vec::new();
        for (path, kind) in artifacts {
            if let Some(path) = self.apply_outprefix_option(path)? {
                self.ensure_write_allowed(&path, kind)?;
                planned.push((path, kind));
            }
        }
        if let Some(path) = self.apply_outprefix_option(
            output
                .json_multi_ip
                .clone()
                .or_else(|| bundle("multi-ip.json")),
        )? {
            planned.push((path, ExportKind::MultiIpJson));
        }
        ensure_distinct_report_paths(&planned)
    }

    pub(crate) fn collection_json_output_path(&self) -> Result<Option<PathBuf>> {
        self.args
            .output
            .json
            .clone()
            .or_else(|| {
                self.args
                    .output
                    .output_all
                    .as_ref()
                    .map(|base| self.bundle_output_path(base, "json"))
            })
            .map(|path| self.apply_outprefix(path))
            .transpose()
    }

    pub(super) fn export(&self, plan: ScanExportPlan<'_>) -> Result<ScanExportOutcome> {
        if !plan.has_export_targets() {
            return Ok(ScanExportOutcome::none());
        }

        let has_multi_ip_json_target = plan.has_multi_ip_json_target();
        let mut exported = false;
        if let Some(json_file) = plan.json_file {
            // generate_json, not ScanResults::to_json: it attaches the
            // endpoint (address, port, SNI) to every finding's evidence.
            let json = crate::output::json::generate_json(plan.results, plan.json_pretty)?;
            self.write_artifact(&json_file, json.as_bytes(), ExportKind::Json)?;
            self.print_export_notice("Results exported to JSON", &json_file);
            exported = true;
        }

        if has_multi_ip_json_target
            && let Some(json_path) = plan.json_multi_ip
            && let Some(ref report) = plan.results.scan_metadata.multi_ip_report
        {
            use crate::output::json::generate_multi_ip_json;
            let json = generate_multi_ip_json(report, plan.json_pretty)?;
            self.write_artifact(&json_path, json.as_bytes(), ExportKind::MultiIpJson)?;
            self.print_export_notice("Multi-IP report exported to JSON", &json_path);
            exported = true;
        }

        if let Some(csv_file) = plan.csv_file {
            use crate::output::csv;
            let csv = csv::generate_csv(plan.results)?;
            self.write_artifact(&csv_file, csv.as_bytes(), ExportKind::Csv)?;
            self.print_export_notice("Results exported to CSV", &csv_file);
            exported = true;
        }

        if let Some(html_file) = plan.html_file {
            use crate::output::html;
            let html_content = html::generate_html_report(plan.results)?;
            self.write_artifact(&html_file, html_content.as_bytes(), ExportKind::Html)?;
            self.print_export_notice("Results exported to HTML", &html_file);
            exported = true;
        }

        if let Some(xml_file) = plan.xml_file {
            use crate::output::xml;
            let xml_content = xml::generate_xml_report(plan.results)?;
            self.write_artifact(&xml_file, xml_content.as_bytes(), ExportKind::Xml)?;
            self.print_export_notice("Results exported to XML", &xml_file);
            exported = true;
        }

        if let Some(sarif_file) = plan.sarif_file {
            let sarif = crate::output::sarif::generate_sarif_report(plan.results)?;
            self.write_artifact(&sarif_file, sarif.as_bytes(), ExportKind::Sarif)?;
            self.print_export_notice("Results exported to SARIF", &sarif_file);
            exported = true;
        }

        if let Some(junit_file) = plan.junit_file {
            let junit = crate::output::junit::generate_junit_report(plan.results);
            self.write_artifact(&junit_file, junit.as_bytes(), ExportKind::Junit)?;
            self.print_export_notice("Results exported to JUnit", &junit_file);
            exported = true;
        }

        Ok(ScanExportOutcome { exported })
    }

    /// Export captured raw Client/Server Hello bytes when `--export-hello` is set.
    ///
    /// Each captured Hello is written to `<sanitized-target>.<which>_hello.<ext>`
    /// in the requested format. No-op when the flag is absent or no Hello was
    /// captured (e.g. fingerprinting was disabled or the handshake failed).
    #[cfg_attr(coverage_nightly, inline(never))]
    pub(super) fn export_hellos(&self, results: &crate::scanner::ScanResults) -> Result<()> {
        let Some(format_str) = &self.args.fingerprint.export_hello else {
            return Ok(());
        };
        let format = crate::output::hello_export::HelloExportFormat::parse(format_str)?;

        let Some(fingerprints) = &results.fingerprints else {
            return Ok(());
        };

        let base = sanitize_target_filename(&results.target);
        let exports = [
            ("client_hello", fingerprints.client_hello_raw.as_ref()),
            ("server_hello", fingerprints.server_hello_raw.as_ref()),
        ];

        for (label, maybe_bytes) in exports {
            let Some(bytes) = maybe_bytes else {
                continue;
            };
            let path = PathBuf::from(format!("{}.{}.{}", base, label, format.file_extension()));
            let content = crate::output::hello_export::render_hello(bytes, format);
            self.write_artifact(&path, &content, ExportKind::RawHello)?;
            if self.args.output.quiet {
                continue;
            }
            println!(
                "✓ Exported {} ({} bytes) to {}",
                label,
                bytes.len(),
                path.display()
            );
        }

        Ok(())
    }

    pub(crate) fn write_text_file(
        &self,
        path: &Path,
        content: &str,
        kind: &str,
        export_kind: ExportKind,
    ) -> Result<()> {
        self.write_artifact(path, content.as_bytes(), export_kind)?;
        self.print_export_notice(&format!("Results exported to {kind}"), path);
        Ok(())
    }

    /// The "exported" confirmation line, or `None` under `-q`, which prints
    /// only the requested reports and no decorations.
    fn export_notice(&self, label: &str, path: &Path) -> Option<String> {
        (!self.args.output.quiet).then(|| format!("✓ {label}: {}", path.display()))
    }

    fn print_export_notice(&self, label: &str, path: &Path) {
        if let Some(line) = self.export_notice(label, path) {
            println!("{line}");
        }
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn write_artifact(&self, path: &Path, content: &[u8], kind: ExportKind) -> Result<()> {
        let started = std::time::Instant::now();
        let result: Result<()> = (|| {
            self.ensure_write_allowed(path, kind)?;

            if self.args.output.append && matches!(kind, ExportKind::Csv) {
                self.append_csv(path, std::str::from_utf8(content)?)?;
            } else {
                fs::write(path, content).map_err(|source| crate::TlsError::file(path, source))?;
            }
            Ok(())
        })();
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match &result {
            Ok(()) => {
                #[rustfmt::skip]
                tracing::info!(event_name = "scan.export.completed", operation = "write_artifact", artifact_kind = kind.as_str(), bytes = content.len(), duration_ms, outcome = "success", "Scan result artifact exported");
            }
            Err(error) if error.observability_code() == "invalid_input" => {
                #[rustfmt::skip]
                tracing::warn!(event_name = "scan.export.failed", operation = "write_artifact", artifact_kind = kind.as_str(), duration_ms, error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Scan result artifact export failed");
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::error!(event_name = "scan.export.failed", operation = "write_artifact", artifact_kind = kind.as_str(), duration_ms, error_type = "TlsError", error_code = error.observability_code(), outcome = "failed", "Scan result artifact export failed");
            }
        }
        result
    }

    fn ensure_write_allowed(&self, path: &Path, kind: ExportKind) -> Result<()> {
        if self.args.output.append && !matches!(kind, ExportKind::Csv) {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "--append is only supported for CSV exports; cannot append to {}",
                    path.display()
                ),
            });
        }

        if path.is_dir() {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "{} {} is a directory, not a report file",
                    kind.flag(),
                    path.display()
                ),
            });
        }
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            && !parent.is_dir()
        {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "{} {}: directory {} does not exist",
                    kind.flag(),
                    path.display(),
                    parent.display()
                ),
            });
        }

        if !path.exists() {
            return Ok(());
        }

        if self.args.output.append {
            return Ok(());
        }

        if self.args.output.overwrite {
            return Ok(());
        }

        Err(crate::TlsError::InvalidInput {
            message: format!(
                "Refusing to overwrite existing file {} without --overwrite or --append",
                path.display()
            ),
        })
    }

    /// Append `content` to the CSV at `path`, without repeating its header;
    /// a CSV that does not exist yet is created. A file whose metadata
    /// cannot be read (no search permission on its directory) is an error,
    /// not a new file.
    fn append_csv(&self, path: &Path, content: &str) -> Result<()> {
        let existing_len = match fs::metadata(path) {
            Ok(metadata) => metadata.len(),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => 0,
            Err(source) => return Err(crate::TlsError::file(path, source)),
        };
        if existing_len > MAX_APPEND_CSV_BYTES {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "Existing CSV file {} is too large to append safely: {} bytes (max {})",
                    path.display(),
                    existing_len,
                    MAX_APPEND_CSV_BYTES
                ),
            });
        }

        let mut existing = if existing_len == 0 {
            String::new()
        } else {
            fs::read_to_string(path).map_err(|source| crate::TlsError::file(path, source))?
        };
        if !existing.ends_with('\n') && !existing.is_empty() {
            existing.push('\n');
        }

        let payload = if existing.trim().is_empty() {
            content.to_string()
        } else {
            let mut lines = content.lines();
            match lines.next() {
                Some(first_line) if !first_line.starts_with("===") => {
                    lines.collect::<Vec<_>>().join("\n")
                }
                _ => content.to_string(),
            }
        };

        if !payload.is_empty() {
            existing.push_str(&payload);
            if !existing.ends_with('\n') {
                existing.push('\n');
            }
        }

        fs::write(path, existing).map_err(|source| crate::TlsError::file(path, source))?;
        Ok(())
    }

    fn bundle_output_path(&self, base: &Path, suffix: &str) -> PathBuf {
        let parent = base.parent();
        let mut derived_name = base
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_else(|| OsString::from("scan"));
        derived_name.push(".");
        derived_name.push(suffix);
        match parent {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(derived_name),
            _ => PathBuf::from(derived_name),
        }
    }

    fn apply_outprefix_option(&self, path: Option<PathBuf>) -> Result<Option<PathBuf>> {
        path.map(|path| self.apply_outprefix(path)).transpose()
    }

    fn apply_outprefix(&self, path: PathBuf) -> Result<PathBuf> {
        let Some(prefix) = self.args.output.outprefix.as_deref() else {
            return Ok(path);
        };
        validate_outprefix(prefix)?;

        let file_name = path
            .file_name()
            .ok_or_else(|| crate::TlsError::InvalidInput {
                message: format!(
                    "Cannot apply --outprefix to path without file name: {}",
                    path.display()
                ),
            })?;
        let mut prefixed_name = OsString::from(prefix);
        prefixed_name.push(file_name);
        Ok(match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(prefixed_name),
            _ => PathBuf::from(prefixed_name),
        })
    }
}

/// Two reports written to one file would leave only the last one (with
/// `--overwrite`) or fail after the scan, so the same path may be named once.
fn ensure_distinct_report_paths(planned: &[(PathBuf, ExportKind)]) -> Result<()> {
    let mut seen: Vec<(PathBuf, ExportKind)> = Vec::new();
    for (path, kind) in planned {
        let absolute =
            std::path::absolute(path).map_err(|source| crate::TlsError::file(path, source))?;
        if let Some((_, first)) = seen.iter().find(|(other, _)| *other == absolute) {
            return Err(crate::TlsError::InvalidInput {
                message: format!(
                    "{} and {} both write {}; give each report its own file",
                    first.flag(),
                    kind.flag(),
                    path.display()
                ),
            });
        }
        seen.push((absolute, *kind));
    }
    Ok(())
}

fn validate_outprefix(prefix: &str) -> Result<()> {
    if prefix.contains('/') || prefix.contains('\\') || Path::new(prefix).is_absolute() {
        return Err(crate::TlsError::InvalidInput {
            message: format!(
                "--outprefix must be a filename prefix, not a path: {}",
                prefix
            ),
        });
    }
    Ok(())
}

/// Build a filesystem-safe base filename from a scan target ("host:port").
/// Keeps alphanumerics, '.', '-' and '_'; every other character becomes '_'.
fn sanitize_target_filename(target: &str) -> String {
    let sanitized: String = target
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "hello".to_string()
    } else {
        sanitized
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;
    use tracing_subscriber::fmt::MakeWriter;

    #[test]
    fn existing_report_files_are_refused_before_the_scan() {
        let dir = tempdir().unwrap();
        let existing = dir.path().join("report.csv");
        std::fs::write(&existing, "old").unwrap();

        let mut args = Args::default();
        assert!(ScanExporter::new(&args).ensure_outputs_writable().is_ok());

        args.output.json = Some(dir.path().join("new.json"));
        args.output.csv = Some(existing.clone());
        let error = ScanExporter::new(&args)
            .ensure_outputs_writable()
            .expect_err("an existing CSV must be refused up front");
        assert!(
            error.to_string().contains("Refusing to overwrite"),
            "{error}"
        );

        // --append keeps adding to a CSV, --overwrite replaces it.
        args.output.append = true;
        args.output.json = None;
        assert!(ScanExporter::new(&args).ensure_outputs_writable().is_ok());
        args.output.append = false;
        args.output.overwrite = true;
        assert!(ScanExporter::new(&args).ensure_outputs_writable().is_ok());

        // -o BASENAME derives every file, junit included; --outprefix applies.
        let mut bundle = Args::default();
        bundle.output.output_all = Some(dir.path().join("scan"));
        bundle.output.outprefix = Some("x-".to_string());
        std::fs::write(dir.path().join("x-scan.junit.xml"), "old").unwrap();
        let error = ScanExporter::new(&bundle)
            .ensure_outputs_writable()
            .expect_err("an existing bundle file must be refused up front");
        assert!(error.to_string().contains("x-scan.junit.xml"), "{error}");
        bundle.output.outprefix = Some("bad/prefix".to_string());
        assert!(
            ScanExporter::new(&bundle)
                .ensure_outputs_writable()
                .is_err()
        );
    }

    #[derive(Clone)]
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

    #[cfg(unix)]
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    fn append_args() -> Args {
        Args {
            output: crate::cli::OutputArgs {
                append: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn test_sanitize_target_filename_replaces_unsafe_chars() {
        assert_eq!(
            sanitize_target_filename("example.com:443"),
            "example.com_443"
        );
        assert_eq!(
            sanitize_target_filename("[2001:db8::1]:443"),
            "_2001_db8__1__443"
        );
    }

    #[test]
    fn export_plan_writes_every_configured_report_format() {
        let temp = tempdir().expect("tempdir should be created");
        let results = crate::scanner::ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        let paths = [
            "scan.json",
            "scan.csv",
            "scan.html",
            "scan.xml",
            "scan.sarif",
            "scan.junit.xml",
        ]
        .map(|name| temp.path().join(name));
        let plan = ScanExportPlan {
            results: &results,
            json_file: Some(paths[0].clone()),
            json_pretty: true,
            json_multi_ip: None,
            csv_file: Some(paths[1].clone()),
            html_file: Some(paths[2].clone()),
            xml_file: Some(paths[3].clone()),
            sarif_file: Some(paths[4].clone()),
            junit_file: Some(paths[5].clone()),
        };

        let outcome = ScanExporter::new(&Args::default())
            .export(plan)
            .expect("configured reports should export");

        assert!(outcome.exported());
        assert!(paths.iter().all(|path| path.is_file()));
    }

    #[test]
    fn output_all_exports_multi_ip_json_when_report_data_exists() {
        let temp = tempdir().expect("tempdir should be created");
        let mut results = crate::scanner::ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        results.scan_metadata.multi_ip_report = Some(crate::scanner::multi_ip::MultiIpScanReport {
            target: crate::utils::network::Target::with_ips(
                "example.com".to_string(),
                443,
                vec!["192.0.2.1".parse().expect("test IP should parse")],
            )
            .expect("test target should be valid"),
            per_ip_results: std::collections::HashMap::new(),
            total_ips: 1,
            successful_scans: 0,
            failed_scans: 0,
            total_duration_ms: 0,
            inconsistencies: Vec::new(),
            aggregated: crate::scanner::aggregation::AggregatedScanResult {
                protocols: Vec::new(),
                ciphers: std::collections::HashMap::new(),
                grade: None,
                certificate_info: None,
                certificate_consistent: true,
                inconsistencies: Vec::new(),
                alpn_protocols: Vec::new(),
                session_resumption_caching: None,
                session_resumption_tickets: None,
            },
        });
        let args = Args {
            output: crate::cli::OutputArgs {
                output_all: Some(temp.path().join("report")),
                quiet: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let view = crate::application::ScanExportView {
            results: &results,
            has_any_exportable_results: true,
            should_export_multi_ip_json: true,
        };
        let exporter = ScanExporter::new(&args);
        let plan = exporter
            .build_plan_from_view(view)
            .expect("multi-IP export plan should build");
        let multi_ip_path = temp.path().join("report.multi-ip.json");

        let outcome = exporter.export(plan).expect("all artifacts should export");

        assert!(outcome.exported());
        let json: serde_json::Value = serde_json::from_slice(
            &fs::read(multi_ip_path).expect("multi-IP artifact should exist"),
        )
        .expect("multi-IP artifact should be valid JSON");
        assert_eq!(json["total_ips"], 1);
    }

    #[test]
    fn export_without_targets_reports_no_output() {
        let results = crate::scanner::ScanResults::default();
        let plan = ScanExportPlan {
            results: &results,
            json_file: None,
            json_pretty: false,
            json_multi_ip: None,
            csv_file: None,
            html_file: None,
            xml_file: None,
            sarif_file: None,
            junit_file: None,
        };

        let outcome = ScanExporter::new(&Args::default()).export(plan).unwrap();

        assert!(!outcome.exported());
    }

    #[test]
    fn export_kind_names_are_stable() {
        assert_eq!(ExportKind::Json.as_str(), "json");
        assert_eq!(ExportKind::MultiIpJson.as_str(), "multi_ip_json");
        assert_eq!(ExportKind::Csv.as_str(), "csv");
        assert_eq!(ExportKind::Html.as_str(), "html");
        assert_eq!(ExportKind::Xml.as_str(), "xml");
        assert_eq!(ExportKind::Sarif.as_str(), "sarif");
        assert_eq!(ExportKind::Junit.as_str(), "junit");
        assert_eq!(ExportKind::RawHello.as_str(), "raw_hello");
    }

    #[test]
    fn artifact_export_events_report_kind_and_outcome_without_path_or_content() {
        let temp = tempdir().expect("tempdir should be created");
        let path = temp.path().join("private-report-path.json");
        let args = Args::default();
        let exporter = ScanExporter::new(&args);
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            exporter
                .write_text_file(&path, "content-secret-sentinel", "JSON", ExportKind::Json)
                .expect("first export should succeed");
            exporter
                .write_text_file(&path, "second-secret-sentinel", "JSON", ExportKind::Json)
                .expect_err("existing artifact should be refused");
            exporter
                .write_text_file(
                    &temp
                        .path()
                        .join(format!("{}-secret-report.json", "x".repeat(300))),
                    "third-secret-sentinel",
                    "JSON",
                    ExportKind::Json,
                )
                .expect_err("filesystem errors should be reported");
        });

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["level"], "INFO");
        assert_eq!(events[0]["fields"]["event_name"], "scan.export.completed");
        assert_eq!(events[0]["fields"]["artifact_kind"], "json");
        assert_eq!(events[0]["fields"]["outcome"], "success");
        assert_eq!(
            events[0]["fields"]["bytes"],
            "content-secret-sentinel".len()
        );
        assert!(events[0]["fields"]["duration_ms"].is_number());
        assert_eq!(events[1]["level"], "WARN");
        assert_eq!(events[1]["fields"]["event_name"], "scan.export.failed");
        assert_eq!(events[1]["fields"]["error_code"], "invalid_input");
        assert_eq!(events[1]["fields"]["outcome"], "failed");
        assert_eq!(events[2]["level"], "ERROR");
        assert_eq!(events[2]["fields"]["event_name"], "scan.export.failed");
        assert_eq!(events[2]["fields"]["error_code"], "filesystem_error");
        assert_eq!(events[2]["fields"]["outcome"], "failed");
        assert!(!output.contains("private-report-path.json"));
        assert!(!output.contains("secret-report.json"));
        assert!(!output.contains("content-secret-sentinel"));
        assert!(!output.contains("second-secret-sentinel"));
        assert!(!output.contains("third-secret-sentinel"));
    }

    #[test]
    fn test_sanitize_target_filename_empty_falls_back() {
        assert_eq!(sanitize_target_filename(""), "hello");
    }

    #[test]
    fn test_collection_json_output_path_uses_output_all_and_prefix() {
        let temp = tempdir().expect("tempdir should be created");
        let args = Args {
            output: crate::cli::OutputArgs {
                output_all: Some(temp.path().join("report")),
                outprefix: Some("pref-".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let exporter = ScanExporter::new(&args);
        let path = exporter
            .collection_json_output_path()
            .expect("prefix should be accepted")
            .expect("json path should exist");

        assert_eq!(path, temp.path().join("pref-report.json"));
    }

    #[test]
    fn single_address_scan_warns_that_multi_ip_json_is_not_written() {
        let args = Args {
            output: crate::cli::OutputArgs {
                json_multi_ip: Some(PathBuf::from("multi.json")),
                ..Default::default()
            },
            ..Default::default()
        };
        let results = crate::scanner::ScanResults::default();
        let view = crate::application::ScanExportView {
            results: &results,
            has_any_exportable_results: true,
            should_export_multi_ip_json: false,
        };
        let output = CapturedOutput(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();

        let plan = crate::test_tracing::with_subscriber(subscriber, || {
            ScanExporter::new(&args).build_plan_from_view(view).unwrap()
        });

        assert_eq!(plan.json_multi_ip, None);
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("\"level\":\"WARN\""), "{logs}");
        assert!(
            logs.contains("\"event_name\":\"scan.export.skipped\""),
            "{logs}"
        );
        assert!(
            logs.contains("\"artifact_kind\":\"multi_ip_json\""),
            "{logs}"
        );
        assert!(
            logs.contains("\"reason\":\"single_address_scan\""),
            "{logs}"
        );
        assert!(!logs.contains("multi.json"), "{logs}");
    }

    #[test]
    fn test_output_all_includes_ci_artifacts() {
        let args = Args {
            output: crate::cli::OutputArgs {
                output_all: Some(PathBuf::from("report")),
                ..Default::default()
            },
            ..Default::default()
        };
        let results = crate::scanner::ScanResults {
            target: "example.com:443".to_string(),
            ..Default::default()
        };
        let view = crate::application::ScanExportView {
            results: &results,
            has_any_exportable_results: true,
            should_export_multi_ip_json: false,
        };
        let plan = ScanExporter::new(&args).build_plan_from_view(view).unwrap();

        assert_eq!(plan.sarif_file, Some(PathBuf::from("report.sarif")));
        assert_eq!(plan.junit_file, Some(PathBuf::from("report.junit.xml")));
    }

    #[cfg(unix)]
    #[test]
    fn test_collection_json_output_path_preserves_non_utf8_output_all_filename() {
        let temp = tempdir().expect("tempdir should be created");
        let base_name = OsString::from_vec(vec![b'r', b'e', 0x80, b'p']);
        let args = Args {
            output: crate::cli::OutputArgs {
                output_all: Some(temp.path().join(&base_name)),
                ..Default::default()
            },
            ..Default::default()
        };

        let exporter = ScanExporter::new(&args);
        let path = exporter
            .collection_json_output_path()
            .expect("path should be built")
            .expect("json path should exist");

        let mut expected = base_name;
        expected.push(".json");
        assert_eq!(path.parent(), Some(temp.path()));
        assert_eq!(path.file_name().unwrap().as_bytes(), expected.as_bytes());
    }

    #[cfg(unix)]
    #[test]
    fn test_collection_json_output_path_preserves_non_utf8_filename_with_outprefix() {
        let temp = tempdir().expect("tempdir should be created");
        let file_name = OsString::from_vec(vec![b'r', 0x80, b'.', b'j', b's', b'o', b'n']);
        let args = Args {
            output: crate::cli::OutputArgs {
                json: Some(temp.path().join(&file_name)),
                outprefix: Some("pref-".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let exporter = ScanExporter::new(&args);
        let path = exporter
            .collection_json_output_path()
            .expect("prefix should be applied")
            .expect("json path should exist");

        let mut expected = OsString::from("pref-");
        expected.push(file_name);
        assert_eq!(path.parent(), Some(temp.path()));
        assert_eq!(path.file_name().unwrap().as_bytes(), expected.as_bytes());
    }

    #[test]
    fn test_collection_json_output_path_rejects_path_outprefix() {
        let temp = tempdir().expect("tempdir should be created");
        let args = Args {
            output: crate::cli::OutputArgs {
                json: Some(temp.path().join("report.json")),
                outprefix: Some("/tmp/pref-".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };

        let exporter = ScanExporter::new(&args);
        let err = exporter
            .collection_json_output_path()
            .expect_err("absolute outprefix should be rejected");

        assert!(
            err.to_string()
                .contains("--outprefix must be a filename prefix")
        );
    }

    #[test]
    fn test_write_text_file_rejects_existing_file_without_overwrite_or_append() {
        let temp = tempdir().expect("tempdir should be created");
        let path = temp.path().join("report.json");
        fs::write(&path, "{}").expect("seed file should be written");

        let args = Args::default();
        let exporter = ScanExporter::new(&args);
        let err = exporter
            .write_text_file(&path, "{\"ok\":true}", "JSON", ExportKind::Json)
            .expect_err("existing file should be rejected");

        assert!(
            err.to_string()
                .contains("Refusing to overwrite existing file")
        );
    }

    #[test]
    fn test_write_text_file_appends_csv_without_duplicate_header() {
        let temp = tempdir().expect("tempdir should be created");
        let path = temp.path().join("report.csv");
        fs::write(&path, "col1,col2\n1,2\n").expect("seed csv should be written");

        let args = append_args();
        let exporter = ScanExporter::new(&args);
        exporter
            .write_text_file(&path, "col1,col2\n3,4\n", "CSV", ExportKind::Csv)
            .expect("csv append should succeed");

        let content = fs::read_to_string(&path).expect("csv should be readable");
        assert_eq!(content, "col1,col2\n1,2\n3,4\n");
    }

    #[test]
    fn test_write_text_file_appends_empty_and_unterminated_csv_safely() {
        let temp = tempdir().expect("tempdir should be created");
        let empty_path = temp.path().join("empty.csv");
        fs::write(&empty_path, "").expect("empty csv should be written");
        let args = append_args();
        let exporter = ScanExporter::new(&args);
        exporter
            .write_text_file(&empty_path, "col1,col2\n1,2\n", "CSV", ExportKind::Csv)
            .expect("an empty csv should accept the full header");
        assert_eq!(fs::read_to_string(&empty_path).unwrap(), "col1,col2\n1,2\n");

        let unterminated_path = temp.path().join("unterminated.csv");
        fs::write(&unterminated_path, "existing").expect("unterminated csv should be written");
        exporter
            .write_text_file(&unterminated_path, "", "CSV", ExportKind::Csv)
            .expect("an empty append should preserve the existing record");
        assert_eq!(fs::read_to_string(unterminated_path).unwrap(), "existing\n");
    }

    #[test]
    fn two_reports_naming_one_file_are_refused_before_the_scan() {
        let dir = tempdir().unwrap();
        let shared = dir.path().join("report.out");
        let mut args = Args::default();
        args.output.overwrite = true;
        args.output.json = Some(shared.clone());
        // The same file spelled differently is still the same file.
        args.output.csv = Some(dir.path().join(".").join("report.out"));
        let message = ScanExporter::new(&args)
            .ensure_outputs_writable()
            .expect_err("--json and --csv on one file must be refused")
            .to_string();
        assert!(message.contains("--json and --csv both write"), "{message}");

        args.output.csv = None;
        args.output.json_multi_ip = Some(shared.clone());
        let message = ScanExporter::new(&args)
            .ensure_outputs_writable()
            .expect_err("--json and --json-multi-ip on one file must be refused")
            .to_string();
        assert!(message.contains("--json-multi-ip"), "{message}");

        // -o derives distinct names; an explicit flag may not reuse one.
        let mut bundle = Args::default();
        bundle.output.output_all = Some(dir.path().join("scan"));
        assert!(ScanExporter::new(&bundle).ensure_outputs_writable().is_ok());
        bundle.output.csv = Some(dir.path().join("scan.json"));
        let message = ScanExporter::new(&bundle)
            .ensure_outputs_writable()
            .expect_err("--csv on the bundle's JSON file must be refused")
            .to_string();
        assert!(message.contains("--json and --csv"), "{message}");

        let flags: Vec<&str> = [
            ExportKind::Json,
            ExportKind::MultiIpJson,
            ExportKind::Csv,
            ExportKind::Html,
            ExportKind::Xml,
            ExportKind::Sarif,
            ExportKind::Junit,
            ExportKind::RawHello,
        ]
        .into_iter()
        .map(ExportKind::flag)
        .collect();
        assert_eq!(
            flags,
            [
                "--json",
                "--json-multi-ip",
                "--csv",
                "--html",
                "--xml",
                "--sarif",
                "--junit",
                "--export-hello"
            ]
        );
    }

    #[test]
    fn report_paths_that_cannot_be_written_name_the_file() {
        let dir = tempdir().unwrap();
        let mut args = Args::default();
        args.output.json = Some(dir.path().to_path_buf());
        args.output.overwrite = true;
        let message = ScanExporter::new(&args)
            .ensure_outputs_writable()
            .expect_err("a directory is not a report file")
            .to_string();
        assert!(message.contains("is a directory"), "{message}");

        args.output.json = Some(dir.path().join("missing").join("report.json"));
        let message = ScanExporter::new(&args)
            .ensure_outputs_writable()
            .expect_err("a missing directory must be refused before the scan")
            .to_string();
        assert!(message.contains("does not exist"), "{message}");

        // A write the OS refuses names the file instead of a bare I/O error.
        let too_long = dir.path().join("x".repeat(300));
        let message = ScanExporter::new(&args)
            .write_text_file(&too_long, "{}", "JSON", ExportKind::Json)
            .expect_err("an over-long file name cannot be written")
            .to_string();
        assert!(
            message.contains(&too_long.display().to_string()),
            "{message}"
        );
    }

    #[test]
    fn test_write_text_file_overwrites_existing_file_when_requested() {
        let temp = tempdir().expect("tempdir should be created");
        let path = temp.path().join("report.json");
        fs::write(&path, "old").expect("seed file should be written");
        let args = Args {
            output: crate::cli::OutputArgs {
                overwrite: true,
                ..Default::default()
            },
            ..Default::default()
        };

        ScanExporter::new(&args)
            .write_text_file(&path, "new", "JSON", ExportKind::Json)
            .expect("overwrite flag should replace the existing file");

        assert_eq!(fs::read_to_string(path).unwrap(), "new");
    }

    #[test]
    fn multi_ip_report_alone_is_checked_against_the_outprefix() {
        let dir = tempdir().unwrap();
        let mut args = Args::default();
        args.output.json_multi_ip = Some(dir.path().join("multi.json"));
        args.output.outprefix = Some("bad/prefix".to_string());
        let message = ScanExporter::new(&args)
            .ensure_outputs_writable()
            .expect_err("a path-like --outprefix must be refused")
            .to_string();
        assert!(
            message.contains("--outprefix must be a filename prefix"),
            "{message}"
        );
    }

    #[test]
    fn an_empty_report_path_is_refused_before_the_scan() {
        let mut args = Args::default();
        args.output.json = Some(PathBuf::from(""));
        let error = ScanExporter::new(&args)
            .ensure_outputs_writable()
            .expect_err("an empty path names no file");
        assert!(
            matches!(error, crate::TlsError::FileSystemError { .. }),
            "{error:?}"
        );
        // std::path::absolute refuses an empty path.
        assert!(error.to_string().contains("empty"), "{error}");
    }

    #[test]
    fn append_creates_a_csv_that_does_not_exist_yet() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("new.csv");
        ScanExporter::new(&append_args())
            .write_text_file(&path, "col1,col2\n1,2\n", "CSV", ExportKind::Csv)
            .expect("appending to a missing CSV creates it");
        assert_eq!(fs::read_to_string(&path).unwrap(), "col1,col2\n1,2\n");
    }

    #[test]
    fn append_to_a_csv_that_is_not_utf8_names_the_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("binary.csv");
        fs::write(&path, [0xff, 0xfe, b'\n']).unwrap();
        let message = ScanExporter::new(&append_args())
            .write_text_file(&path, "col1\n1\n", "CSV", ExportKind::Csv)
            .expect_err("a CSV that is not UTF-8 cannot be appended to")
            .to_string();
        assert!(message.contains(&path.display().to_string()), "{message}");
        assert!(message.contains("UTF-8"), "{message}");
        assert_eq!(fs::read(&path).unwrap(), [0xff, 0xfe, b'\n']);
    }

    #[cfg(unix)]
    #[test]
    fn append_to_a_read_only_csv_names_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("locked.csv");
        fs::write(&path, "col1\n1\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let message = ScanExporter::new(&append_args())
            .write_text_file(&path, "col1\n2\n", "CSV", ExportKind::Csv)
            .expect_err("a read-only CSV cannot be appended to")
            .to_string();
        assert!(message.contains(&path.display().to_string()), "{message}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "col1\n1\n");
    }

    /// A CSV in a directory without search permission cannot be inspected;
    /// appending must report that instead of treating the file as new.
    #[cfg(unix)]
    #[test]
    fn append_to_a_csv_that_cannot_be_inspected_names_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        let path = locked.join("report.csv");
        fs::write(&path, "col1\n1\n").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();
        let result = ScanExporter::new(&append_args()).write_text_file(
            &path,
            "col1\n2\n",
            "CSV",
            ExportKind::Csv,
        );
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        let message = result
            .expect_err("a CSV whose metadata cannot be read must not be replaced")
            .to_string();
        assert!(message.contains(&path.display().to_string()), "{message}");
        assert!(message.contains("ermission denied"), "{message}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "col1\n1\n");
    }

    #[test]
    fn output_path_helpers_handle_paths_without_file_names() {
        let args = Args {
            output: crate::cli::OutputArgs {
                outprefix: Some("pref-".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let exporter = ScanExporter::new(&args);

        assert_eq!(
            exporter.bundle_output_path(Path::new("/"), "json"),
            PathBuf::from("scan.json")
        );
        assert!(exporter.apply_outprefix(PathBuf::from("/")).is_err());
        assert_eq!(
            exporter
                .apply_outprefix(PathBuf::from("report.json"))
                .unwrap(),
            PathBuf::from("pref-report.json")
        );
    }

    #[test]
    fn export_hellos_returns_for_missing_inputs_and_exports_captured_bytes() {
        let default_args = Args::default();
        let without_export = ScanExporter::new(&default_args);
        without_export
            .export_hellos(&crate::scanner::ScanResults::default())
            .unwrap();

        let export_without_fingerprints_args = Args {
            fingerprint: crate::cli::FingerprintArgs {
                export_hello: Some("hex".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let export_without_fingerprints = ScanExporter::new(&export_without_fingerprints_args);
        export_without_fingerprints
            .export_hellos(&crate::scanner::ScanResults::default())
            .expect("missing fingerprint data should be a no-op");

        let args = Args {
            fingerprint: crate::cli::FingerprintArgs {
                export_hello: Some("hex".to_string()),
                ..Default::default()
            },
            output: crate::cli::OutputArgs::default(),
            ..Default::default()
        };
        let exporter = ScanExporter::new(&args);
        let mut results = crate::scanner::ScanResults {
            target: format!(
                "cipherrun-export-hello-server-only-{}:443",
                std::process::id()
            ),
            ..Default::default()
        };
        let path = PathBuf::from(format!(
            "{}.server_hello.hex",
            sanitize_target_filename(&results.target)
        ));
        let _ = fs::remove_file(&path);
        results.fingerprints_mut().server_hello_raw = Some(vec![0x16, 0x03, 0x01]);

        exporter.export_hellos(&results).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "160301");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn test_write_text_file_rejects_append_for_non_csv_even_when_new() {
        let temp = tempdir().expect("tempdir should be created");
        let path = temp.path().join("report.json");

        let args = append_args();
        let exporter = ScanExporter::new(&args);
        let err = exporter
            .write_text_file(&path, "{}", "JSON", ExportKind::Json)
            .expect_err("append must be CSV-only");

        assert!(
            err.to_string()
                .contains("--append is only supported for CSV")
        );
        assert!(!path.exists());
    }

    #[test]
    fn test_write_text_file_rejects_oversized_existing_csv_before_append() {
        let temp = tempdir().expect("tempdir should be created");
        let path = temp.path().join("report.csv");
        let file = fs::File::create(&path).expect("seed csv should be created");
        file.set_len(MAX_APPEND_CSV_BYTES + 1)
            .expect("seed csv should be oversized");

        let args = append_args();
        let exporter = ScanExporter::new(&args);
        let err = exporter
            .write_text_file(&path, "col1,col2\n3,4\n", "CSV", ExportKind::Csv)
            .expect_err("oversized CSV append should fail before reading");

        assert!(err.to_string().contains("too large to append safely"));
    }

    #[test]
    fn test_write_text_file_appends_sectioned_csv_without_dropping_marker() {
        let temp = tempdir().expect("tempdir should be created");
        let path = temp.path().join("report.csv");
        fs::write(&path, "=== SCAN SUMMARY ===\nTarget\nold\n")
            .expect("seed csv should be written");

        let args = append_args();
        let exporter = ScanExporter::new(&args);
        exporter
            .write_text_file(
                &path,
                "=== SCAN SUMMARY ===\nTarget\nnew\n",
                "CSV",
                ExportKind::Csv,
            )
            .expect("sectioned csv append should succeed");

        let content = fs::read_to_string(&path).expect("csv should be readable");
        assert_eq!(
            content,
            "=== SCAN SUMMARY ===\nTarget\nold\n=== SCAN SUMMARY ===\nTarget\nnew\n"
        );
    }

    #[test]
    fn test_export_hellos_rejects_existing_file_without_overwrite() {
        let target = format!("cipherrun-export-hello-test-{}:443", std::process::id());
        let path = PathBuf::from(format!(
            "{}.client_hello.hex",
            sanitize_target_filename(&target)
        ));
        let _ = fs::remove_file(&path);
        fs::write(&path, "existing").expect("seed hello export");

        let args = Args {
            fingerprint: crate::cli::FingerprintArgs {
                export_hello: Some("hex".to_string()),
                ..Default::default()
            },
            output: crate::cli::OutputArgs {
                quiet: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut results = crate::scanner::ScanResults {
            target,
            ..Default::default()
        };
        results.fingerprints_mut().client_hello_raw = Some(vec![0x16, 0x03, 0x01]);

        let exporter = ScanExporter::new(&args);
        let err = exporter
            .export_hellos(&results)
            .expect_err("existing hello export should be rejected");

        assert!(
            err.to_string()
                .contains("Refusing to overwrite existing file")
        );
        assert_eq!(
            fs::read_to_string(&path).expect("read seeded file"),
            "existing"
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn test_export_hellos_writes_both_captured_messages() {
        let target = format!("cipherrun-export-hello-success-{}:443", std::process::id());
        let base = sanitize_target_filename(&target);
        let client_path = PathBuf::from(format!("{base}.client_hello.hex"));
        let server_path = PathBuf::from(format!("{base}.server_hello.hex"));
        let _ = fs::remove_file(&client_path);
        let _ = fs::remove_file(&server_path);

        let args = Args {
            fingerprint: crate::cli::FingerprintArgs {
                export_hello: Some("hex".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut results = crate::scanner::ScanResults {
            target,
            ..Default::default()
        };
        results.fingerprints_mut().client_hello_raw = Some(vec![0x16, 0x03, 0x01]);
        results.fingerprints_mut().server_hello_raw = Some(vec![0x16, 0x03, 0x03]);

        ScanExporter::new(&args)
            .export_hellos(&results)
            .expect("both captured hellos should export");

        assert_eq!(
            fs::read(&client_path).expect("client hello should exist"),
            b"160301"
        );
        assert_eq!(
            fs::read(&server_path).expect("server hello should exist"),
            b"160303"
        );
        fs::remove_file(client_path).expect("client artifact should be removed");
        fs::remove_file(server_path).expect("server artifact should be removed");
    }

    #[test]
    fn quiet_suppresses_export_notices() {
        let path = Path::new("report.json");
        let loud = Args::default();
        assert_eq!(
            ScanExporter::new(&loud).export_notice("Results exported to JSON", path),
            Some("✓ Results exported to JSON: report.json".to_string())
        );

        let quiet = Args {
            output: crate::cli::OutputArgs {
                quiet: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            ScanExporter::new(&quiet).export_notice("Results exported to JSON", path),
            None
        );
    }

    #[test]
    fn export_hellos_prints_success_when_output_is_not_quiet() {
        let target = format!("cipherrun-export-hello-visible-{}:443", std::process::id());
        let base = sanitize_target_filename(&target);
        let client_path = PathBuf::from(format!("{base}.client_hello.hex"));
        let server_path = PathBuf::from(format!("{base}.server_hello.hex"));
        let _ = fs::remove_file(&client_path);
        let _ = fs::remove_file(&server_path);

        let args = Args {
            fingerprint: crate::cli::FingerprintArgs {
                export_hello: Some("hex".to_string()),
                ..Default::default()
            },
            output: crate::cli::OutputArgs {
                quiet: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut results = crate::scanner::ScanResults {
            target,
            ..Default::default()
        };
        results.fingerprints_mut().client_hello_raw = Some(vec![0x16, 0x03, 0x01]);

        ScanExporter::new(&args)
            .export_hellos(&results)
            .expect("visible hello export should succeed");

        assert_eq!(
            fs::read(&client_path).expect("client hello should exist"),
            b"160301"
        );
        assert!(!server_path.exists());
        fs::remove_file(client_path).expect("client artifact should be removed");

        let target = format!("cipherrun-export-hello-quiet-{}:443", std::process::id());
        let base = sanitize_target_filename(&target);
        let client_path = PathBuf::from(format!("{base}.client_hello.hex"));
        let _ = fs::remove_file(&client_path);
        let args = Args {
            fingerprint: crate::cli::FingerprintArgs {
                export_hello: Some("hex".to_string()),
                ..Default::default()
            },
            output: crate::cli::OutputArgs {
                quiet: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut results = crate::scanner::ScanResults {
            target,
            ..Default::default()
        };
        results.fingerprints_mut().client_hello_raw = Some(vec![0x16, 0x03, 0x01]);

        ScanExporter::new(&args)
            .export_hellos(&results)
            .expect("quiet hello export should succeed");

        assert_eq!(
            fs::read(&client_path).expect("quiet client hello should exist"),
            b"160301"
        );
        fs::remove_file(client_path).expect("quiet client artifact should be removed");
    }
}
