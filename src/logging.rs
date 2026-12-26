use crate::{Args, Result, TlsError};
use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Mutex, Once};
use std::thread::JoinHandle;
use std::time::Duration;
use tracing::field::{Field, Visit};
use tracing::{Event, Metadata, Subscriber};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::fmt::{
    FmtContext, MakeWriter,
    format::{FormatEvent, FormatFields, Writer},
};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{
    EnvFilter,
    filter::{FilterExt, filter_fn},
    layer::Layer,
};

static SAFE_PANIC_HOOK: Once = Once::new();
static LOGGING_INITIALIZATION: Mutex<()> = Mutex::new(());

fn report_subscriber_reused(requested_file_destination: bool) {
    #[rustfmt::skip]
    tracing::info!(event_name = "logging.subscriber.reused", requested_file_destination, outcome = "existing_subscriber", "Using the already initialized tracing subscriber");
}

fn report_subscriber_initialized(json: bool, file_destination_enabled: bool, drop_monitor: bool) {
    #[rustfmt::skip]
    tracing::info!(event_name = "logging.subscriber.initialized", operation = "initialize", outcome = "started", format = if json { "json" } else { "text" }, file_destination_enabled, drop_monitor_enabled = drop_monitor, "Tracing subscriber initialized");
}

type FormatLayer = Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync>;

/// Destination tags the format layers put in front of every line for
/// [`LogWriter`]: JSON lines go to stderr and the log file alike, while text
/// logs format the stderr copy and the log-file copy separately.
const ROUTE_ALL: u8 = 0;
const ROUTE_STDERR: u8 = 1;
const ROUTE_FILE: u8 = 2;

/// Failure events whose `error` field repeats what the CLI's `Error:` line
/// already prints on stderr. Text logs omit the field on stderr only; the log
/// file, the OTLP export and JSON logs (which print no `Error:` line) keep it.
const ERROR_LINE_EVENTS: [&str; 4] = [
    "cli.failed",
    "cli.command.failed",
    "cli.operation.failed",
    "cli.starttls_only.failed",
];

fn without_sqlx_queries(
    filter: EnvFilter,
) -> impl tracing_subscriber::layer::Filter<tracing_subscriber::Registry> {
    filter.and(filter_fn(|metadata| !is_sqlx_query(metadata)))
}

fn format_layer<W>(writer: W, filter: EnvFilter, json: bool, file_destination: bool) -> FormatLayer
where
    W: for<'writer> MakeWriter<'writer> + Clone + Send + Sync + 'static,
{
    if json {
        return tracing_subscriber::fmt::layer()
            .json()
            .with_writer(RoutedWriter::new(writer, ROUTE_ALL))
            .with_filter(without_sqlx_queries(filter))
            .boxed();
    }
    // SafeTextFormat escapes every control character, so ANSI styling that
    // the default field formatter applies to span fields would be emitted
    // as literal `\u{1b}[3m` noise; keep the text format plain.
    let stderr = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .fmt_fields(StderrTextFields)
        .event_format(SafeTextFormat::default())
        .with_writer(RoutedWriter::new(writer.clone(), ROUTE_STDERR))
        .with_filter(without_sqlx_queries(filter.clone()));
    if !file_destination {
        // Not `stderr.and_then(None::<Layer>)`: an absent `Option` layer
        // reports a level hint of OFF, which silenced every stderr event.
        return stderr.boxed();
    }
    let file = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .event_format(SafeTextFormat::default())
        .with_writer(RoutedWriter::new(writer, ROUTE_FILE))
        .with_filter(without_sqlx_queries(filter));
    stderr.and_then(file).boxed()
}

/// A format layer's writer that tags each line with its destination.
#[derive(Clone)]
struct RoutedWriter<W> {
    inner: W,
    route: u8,
}

impl<W> RoutedWriter<W> {
    fn new(inner: W, route: u8) -> Self {
        Self { inner, route }
    }
}

impl<'writer, W: MakeWriter<'writer>> MakeWriter<'writer> for RoutedWriter<W> {
    type Writer = RoutedLine<W::Writer>;

    fn make_writer(&'writer self) -> Self::Writer {
        RoutedLine {
            inner: self.inner.make_writer(),
            route: self.route,
        }
    }
}

struct RoutedLine<W> {
    inner: W,
    route: u8,
}

impl<W: Write> Write for RoutedLine<W> {
    /// One tagged write per formatted line, which the non-blocking writer
    /// hands to [`LogWriter`] as one message.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut line = Vec::with_capacity(buf.len() + 1);
        line.push(self.route);
        line.extend_from_slice(buf);
        self.inner.write_all(&line).map(|()| buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Text field formatter for stderr: [`ERROR_LINE_EVENTS`] leave out their
/// `error` field there, every other field is formatted as usual.
struct StderrTextFields;

impl<'writer> FormatFields<'writer> for StderrTextFields {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        writer: Writer<'writer>,
        fields: R,
    ) -> fmt::Result {
        let mut event = ErrorLineEvent(false);
        fields.record(&mut event);
        let mut visitor = StderrFieldVisitor {
            inner: tracing_subscriber::fmt::format::DefaultVisitor::new(writer, true),
            omit_error: event.0,
        };
        fields.record(&mut visitor);
        tracing_subscriber::field::VisitOutput::finish(visitor.inner)
    }
}

/// Whether the fields belong to one of the [`ERROR_LINE_EVENTS`].
struct ErrorLineEvent(bool);

impl Visit for ErrorLineEvent {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0 |= field.name() == "event_name" && ERROR_LINE_EVENTS.contains(&value);
    }

    fn record_debug(&mut self, _field: &Field, _value: &dyn fmt::Debug) {}
}

struct StderrFieldVisitor<'writer> {
    inner: tracing_subscriber::fmt::format::DefaultVisitor<'writer>,
    omit_error: bool,
}

impl StderrFieldVisitor<'_> {
    fn keeps(&self, field: &Field) -> bool {
        !(self.omit_error && field.name() == "error")
    }
}

impl Visit for StderrFieldVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        if self.keeps(field) {
            self.inner.record_str(field, value);
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        if self.keeps(field) {
            self.inner.record_error(field, value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if self.keeps(field) {
            self.inner.record_debug(field, value);
        }
    }
}

fn subscriber_initialization_result<T, E>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|_| TlsError::Other("Failed to set tracing subscriber".to_string()))
}

/// Replace Rust's default panic hook, which prints the caller-controlled payload.
pub fn install_safe_panic_hook() {
    SAFE_PANIC_HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            on_panic(info.payload_as_str(), info.location(), exit_quietly);
        }));
    });
}

fn exit_quietly() {
    std::process::exit(0);
}

fn on_panic(payload: Option<&str>, location: Option<&std::panic::Location<'_>>, quiet_exit: fn()) {
    // A reader that closed stdout early (`cipherrun ... | head`) is not a
    // crash: stop quietly, as other CLI tools do.
    if is_stdout_broken_pipe(payload) {
        quiet_exit();
        return;
    }
    let source_line = location.map_or(0, std::panic::Location::line);
    report_panic(source_line, tracing::dispatcher::has_been_set());
}

/// Whether a panic payload is `print!`/`println!` failing on a closed stdout:
/// EPIPE on Unix ("Broken pipe"), and on Windows `ERROR_NO_DATA` (232, "The
/// pipe is being closed") or `ERROR_BROKEN_PIPE` (109), whose text is
/// localised, so the error code is matched.
fn is_stdout_broken_pipe(payload: Option<&str>) -> bool {
    payload.is_some_and(|message| {
        message.starts_with("failed printing to stdout")
            && (message.contains("Broken pipe")
                || message.ends_with("(os error 232)")
                || message.ends_with("(os error 109)"))
    })
}

fn report_panic(source_line: u32, tracing_subscriber_installed: bool) {
    if tracing_subscriber_installed {
        #[rustfmt::skip]
        tracing::error!(event_name = "process.panic", error_type = "panic", error_code = "panic_unwind", source_line, outcome = "panicked", "Process panicked; panic payload omitted");
    } else {
        eprintln!(
            "ERROR process.panic error_type=panic error_code=panic_unwind source_line={source_line} outcome=panicked message=\"Panic payload omitted\""
        );
    }
}

pub fn initialize(args: &Args) -> Result<LoggingGuard> {
    let _initialization = LOGGING_INITIALIZATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let json = json_logs_requested();
    if tracing::dispatcher::has_been_set() {
        report_subscriber_reused(args.output.logfile.is_some());
        return Ok(LoggingGuard {
            writer_guard: None,
            dropped_log_lines: None,
            json,
            drop_monitor: None,
            #[cfg(feature = "otel")]
            tracer_provider: None,
        });
    }

    report_unknown_log_format(
        std::env::var_os("CIPHERRUN_LOG_FORMAT")
            .as_deref()
            .map(std::ffi::OsStr::to_string_lossy)
            .as_deref(),
    );
    let rust_log = std::env::var("RUST_LOG").ok();
    let (_, ignored_directives) = split_log_directives(rust_log.as_deref());
    for directive in ignored_directives {
        report_ignored_log_directive(directive, json);
    }
    let filter = resolve_log_filter(rust_log.as_deref(), args.output.verbose);
    let file = args.output.logfile.as_ref().and_then(|path| {
        rolling_log_file(path).map_or_else(
            |_| {
                report_log_file_fallback(json);
                None
            },
            Some,
        )
    });
    let file_destination_enabled = file.is_some();
    let (writer, writer_guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .lossy(true)
        .finish(LogWriter {
            file,
            file_failure_reported: false,
        });
    let dropped_log_lines = writer.error_counter();

    #[cfg(feature = "otel")]
    let tracer_provider = {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

        match crate::telemetry::layer() {
            Ok((otel_layer, provider)) => {
                let fmt_layer =
                    format_layer(writer, filter.clone(), json, file_destination_enabled);
                subscriber_initialization_result(
                    tracing_subscriber::registry()
                        .with(fmt_layer)
                        .with(otel_layer.with_filter(filter.clone()))
                        .try_init(),
                )?;
                opentelemetry::global::set_tracer_provider(provider.clone());
                report_telemetry_exporter(crate::telemetry::exporter_configured_from_env());
                Some(provider)
            }
            Err(error) => {
                let fmt_layer =
                    format_layer(writer, filter.clone(), json, file_destination_enabled);
                subscriber_initialization_result(
                    tracing_subscriber::registry().with(fmt_layer).try_init(),
                )?;
                #[rustfmt::skip]
                tracing::warn!(event_name = "telemetry.exporter.initialization_failed", error_type = "otlp_exporter", error_code = error.observability_code(), outcome = "local_logging_only", "OpenTelemetry setup failed; continuing with local logging");
                None
            }
        }
    };

    #[cfg(not(feature = "otel"))]
    {
        use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

        let fmt_layer = format_layer(writer, filter.clone(), json, file_destination_enabled);
        subscriber_initialization_result(
            tracing_subscriber::registry().with(fmt_layer).try_init(),
        )?;
    }

    let drop_monitor = start_drop_monitor(dropped_log_lines.clone(), json);
    report_subscriber_initialized(json, file_destination_enabled, drop_monitor.is_some());
    Ok(LoggingGuard {
        writer_guard: Some(writer_guard),
        dropped_log_lines: Some(dropped_log_lines),
        json,
        drop_monitor,
        #[cfg(feature = "otel")]
        tracer_provider,
    })
}

fn is_sqlx_query(metadata: &Metadata<'_>) -> bool {
    metadata.is_event() && metadata.target().starts_with("sqlx::query")
}

#[derive(Default)]
struct SafeTextFormat(tracing_subscriber::fmt::format::Format);

impl<S, N> FormatEvent<S, N> for SafeTextFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    #[cfg_attr(coverage_nightly, inline(never))]
    fn format_event(
        &self,
        context: &FmtContext<'_, S, N>,
        writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        let mut writer = SanitizingWriter {
            output: writer,
            pending_newline: false,
        };
        self.0
            .format_event(context, Writer::new(&mut writer), event)?;
        writer.finish()
    }
}

struct SanitizingWriter<'a> {
    output: Writer<'a>,
    pending_newline: bool,
}

impl SanitizingWriter<'_> {
    #[cfg_attr(coverage_nightly, inline(never))]
    fn finish(&mut self) -> fmt::Result {
        if self.pending_newline {
            self.output.write_str("\n")?;
            self.pending_newline = false;
        }
        Ok(())
    }
}

impl fmt::Write for SanitizingWriter<'_> {
    #[cfg_attr(coverage_nightly, inline(never))]
    fn write_str(&mut self, value: &str) -> fmt::Result {
        if self.pending_newline && !value.is_empty() {
            self.output.write_str("\\n")?;
            self.pending_newline = false;
        }

        let mut start = 0;
        for (index, character) in value.char_indices() {
            if character.is_control() {
                self.output.write_str(&value[start..index])?;
                if character == '\n' && index + 1 == value.len() {
                    self.pending_newline = true;
                } else {
                    write!(self.output, "{}", character.escape_default())?;
                }
                start = index + character.len_utf8();
            }
        }
        self.output.write_str(&value[start..])
    }
}

pub struct LoggingGuard {
    writer_guard: Option<tracing_appender::non_blocking::WorkerGuard>,
    dropped_log_lines: Option<tracing_appender::non_blocking::ErrorCounter>,
    json: bool,
    drop_monitor: Option<(SyncSender<()>, JoinHandle<usize>)>,
    #[cfg(feature = "otel")]
    tracer_provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl Drop for LoggingGuard {
    fn drop(&mut self) {
        if self.writer_guard.is_some() {
            #[rustfmt::skip]
            tracing::info!(event_name = "logging.subscriber.shutdown", operation = "flush", outcome = "flush_requested", "Flushing tracing subscriber during shutdown");
        }

        #[cfg(feature = "otel")]
        if let Some(provider) = &self.tracer_provider {
            report_telemetry_shutdown(provider.shutdown());
        }

        let already_reported = if let Some((stop, monitor)) = self.drop_monitor.take() {
            let _ = stop.send(());
            join_drop_monitor(monitor)
        } else {
            0
        };
        drop(self.writer_guard.take());
        let dropped_lines = self
            .dropped_log_lines
            .as_ref()
            .map_or(0, |counter| counter.dropped_lines());
        report_dropped_log_lines(dropped_lines.saturating_sub(already_reported), self.json);
    }
}

struct LogWriter {
    file: Option<RollingFileAppender>,
    file_failure_reported: bool,
}

impl Write for LogWriter {
    #[cfg_attr(coverage_nightly, inline(never))]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let (route, line) = buf
            .split_first()
            .map_or((ROUTE_ALL, buf), |(route, line)| (*route, line));
        let mut stderr = io::stderr().lock();
        let mut skipped = io::sink();
        let stderr: &mut dyn Write = if route == ROUTE_FILE {
            &mut skipped
        } else {
            &mut stderr
        };
        let Self {
            file,
            file_failure_reported,
        } = self;
        let file = file
            .as_mut()
            .filter(|_| route != ROUTE_STDERR)
            .map(|file| file as &mut dyn Write);
        write_to_destinations_with_fallback(
            line,
            stderr,
            file,
            file_failure_reported,
            report_log_file_write_fallback,
        )
        .map(|_| buf.len())
    }

    #[cfg_attr(coverage_nightly, inline(never))]
    fn flush(&mut self) -> io::Result<()> {
        let stderr = io::stderr();
        let mut stderr = stderr.lock();
        let Self {
            file,
            file_failure_reported,
        } = self;
        let stderr_result = stderr.flush();
        let file_result = file.as_mut().map(Write::flush);
        destination_result_with_fallback(
            stderr_result,
            file_result,
            file_failure_reported,
            report_log_file_write_fallback,
        )
    }
}

fn write_to_destinations(
    buf: &[u8],
    stderr: &mut dyn Write,
    file: Option<&mut dyn Write>,
    report_file_failure: impl FnOnce(),
) -> io::Result<usize> {
    let stderr_result = stderr.write_all(buf);
    let file_result = file.map(|file| file.write_all(buf));
    destination_result(stderr_result, file_result, report_file_failure).map(|()| buf.len())
}

fn write_to_destinations_with_fallback(
    buf: &[u8],
    stderr: &mut dyn Write,
    file: Option<&mut dyn Write>,
    failure_reported: &mut bool,
    report_file_failure: impl FnOnce(),
) -> io::Result<usize> {
    write_to_destinations(buf, stderr, file, || {
        report_file_failure_once(failure_reported, report_file_failure);
    })
}

fn destination_result_with_fallback(
    stderr_result: io::Result<()>,
    file_result: Option<io::Result<()>>,
    failure_reported: &mut bool,
    report_file_failure: impl FnOnce(),
) -> io::Result<()> {
    destination_result(stderr_result, file_result, || {
        report_file_failure_once(failure_reported, report_file_failure);
    })
}

fn report_file_failure_once(failure_reported: &mut bool, report_file_failure: impl FnOnce()) {
    if !*failure_reported {
        report_file_failure();
        *failure_reported = true;
    }
}

fn destination_result(
    stderr_result: io::Result<()>,
    file_result: Option<io::Result<()>>,
    report_file_failure: impl FnOnce(),
) -> io::Result<()> {
    if file_result.as_ref().is_some_and(|result| result.is_err()) {
        report_file_failure();
    }
    match (stderr_result, file_result) {
        (Ok(()), _) | (Err(_), Some(Ok(()))) => Ok(()),
        (Err(stderr_error), _) => Err(stderr_error),
    }
}

fn rolling_log_file(path: &Path) -> io::Result<RollingFileAppender> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Log file path must include a filename",
        )
    })?;
    let name = name.to_string_lossy().into_owned();
    let directory = path
        .parent()
        .unwrap_or(Path::new("."))
        .join(format!(".{name}.d"));

    RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(name)
        .max_log_files(7)
        .build(directory)
        .map_err(io::Error::other)
}

/// Default filter per `-v` count. Dependencies (opentelemetry, hyper, h2,
/// rustls, reqwest, ...) log one level less than CipherRun's own targets
/// (`cipherrun`, `cipherrun_worker`, ...: the directive matches by prefix),
/// so their INFO chatter stays off the CLI's stderr while their warnings and
/// errors still show. `-vv` and `RUST_LOG` open everything up.
///
/// `hickory_net` warnings stay off below `-vv`: its DNSSEC validator warns
/// with the whole DNS response (`{message:?}`, several KB of untrusted
/// records) for every unsigned zone, which CipherRun already reports as its
/// own DNSSEC verdict. Its errors still show; `RUST_LOG=hickory_net=warn`
/// brings the warnings back.
fn default_log_directives(verbose: u8) -> &'static str {
    match verbose {
        0 => "warn,cipherrun=info,hickory_net=error",
        1 => "info,cipherrun=debug,hickory_net=error",
        _ => "trace",
    }
}

/// `RUST_LOG` directives split into those that parse and those that do not.
/// One bad directive used to discard the whole variable without a word;
/// like `EnvFilter::from_default_env`, the valid ones are kept and each
/// invalid one is reported.
fn split_log_directives(rust_log: Option<&str>) -> (Vec<&str>, Vec<&str>) {
    rust_log
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .partition(|directive| {
            directive
                .parse::<tracing_subscriber::filter::Directive>()
                .is_ok()
        })
}

fn resolve_log_filter(rust_log: Option<&str>, verbose: u8) -> EnvFilter {
    let (valid, _) = split_log_directives(rust_log);
    let directives = if valid.is_empty() {
        default_log_directives(verbose).to_string()
    } else {
        valid.join(",")
    };
    EnvFilter::new(directives)
        .add_directive(
            "hyper_util::client::legacy=off"
                .parse()
                .expect("static privacy filter directive should parse"),
        )
        .add_directive(
            "hyper_util::client::legacy::pool=off"
                .parse()
                .expect("static privacy filter directive should parse"),
        )
        .add_directive(
            "hyper_util::client::legacy::connect::http=off"
                .parse()
                .expect("static privacy filter directive should parse"),
        )
}

/// Whether the user asked for JSON log lines (`CIPHERRUN_LOG_FORMAT=json`).
pub fn json_logs_requested() -> bool {
    json_logs_enabled(std::env::var("CIPHERRUN_LOG_FORMAT").ok().as_deref())
}

fn json_logs_enabled(format: Option<&str>) -> bool {
    format.is_some_and(|value| value.eq_ignore_ascii_case("json"))
}

/// A set `CIPHERRUN_LOG_FORMAT` that is neither `json` nor `text` (any case).
/// An empty value counts as unset.
fn unknown_log_format(format: Option<&str>) -> Option<&str> {
    format.filter(|value| {
        !value.is_empty()
            && !["json", "text"]
                .iter()
                .any(|known| value.eq_ignore_ascii_case(known))
    })
}

fn start_drop_monitor(
    dropped_log_lines: tracing_appender::non_blocking::ErrorCounter,
    json: bool,
) -> Option<(SyncSender<()>, JoinHandle<usize>)> {
    let (stop, shutdown) = mpsc::sync_channel(1);
    let monitor = std::thread::Builder::new()
        .name("cipherrun-log-drop-monitor".to_string())
        .spawn(move || {
            monitor_dropped_log_lines(
                || dropped_log_lines.dropped_lines(),
                shutdown,
                Duration::from_secs(30),
                |delta| report_dropped_log_lines(delta, json),
            )
        });
    drop_monitor_spawn_result(monitor).map(|monitor| (stop, monitor))
}

fn drop_monitor_spawn_result<T>(result: io::Result<T>) -> Option<T> {
    match result {
        Ok(monitor) => Some(monitor),
        Err(_) => {
            report_drop_monitor_start_failure();
            None
        }
    }
}

fn report_drop_monitor_start_failure() {
    #[rustfmt::skip]
    tracing::warn!(event_name = "logging.drop_monitor.start_failed", operation = "start_drop_monitor", error_type = "thread_spawn", error_code = "thread_spawn_failed", outcome = "shutdown_counter_only", "Could not start the log drop monitor");
}

fn join_drop_monitor(monitor: JoinHandle<usize>) -> usize {
    match monitor.join() {
        Ok(reported) => reported,
        Err(_) => {
            #[rustfmt::skip]
            tracing::warn!(event_name = "logging.drop_monitor.join_failed", operation = "shutdown", error_type = "panic", error_code = "drop_monitor_panicked", outcome = "final_count_may_repeat", "Log drop monitor failed before shutdown");
            0
        }
    }
}

#[cfg(feature = "otel")]
#[cfg_attr(coverage_nightly, inline(never))]
fn report_telemetry_exporter(exporting: bool) {
    if exporting {
        #[rustfmt::skip]
        tracing::info!(event_name = "telemetry.exporter.enabled", exporter = "otlp", outcome = "exporting", "OpenTelemetry span export enabled over OTLP/HTTP");
    } else {
        #[rustfmt::skip]
        tracing::debug!(event_name = "telemetry.exporter.disabled", exporter = "none", outcome = "local_spans_only", "OpenTelemetry export not configured; spans stay local");
    }
}

#[cfg(feature = "otel")]
#[cfg_attr(coverage_nightly, inline(never))]
fn report_telemetry_shutdown(result: std::result::Result<(), impl fmt::Debug>) {
    if result.is_err() {
        #[rustfmt::skip]
        tracing::warn!(event_name = "telemetry.flush.failed", "Failed to flush OpenTelemetry spans during shutdown");
    }
}

fn monitor_dropped_log_lines(
    mut dropped_lines: impl FnMut() -> usize,
    shutdown: mpsc::Receiver<()>,
    interval: Duration,
    mut report: impl FnMut(usize),
) -> usize {
    let mut reported = 0;
    loop {
        let stopping = matches!(
            shutdown.recv_timeout(interval),
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected)
        );
        let current = dropped_lines();
        let delta = current.saturating_sub(reported);
        report(delta);
        reported = current;
        if stopping {
            return reported;
        }
    }
}

fn report_dropped_log_lines(dropped_lines: usize, json: bool) {
    if dropped_lines > 0 {
        let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let line = format_dropped_log_event(dropped_lines, json, &timestamp);
        let _ = writeln!(io::stderr().lock(), "{line}");
    }
}

/// Written straight to stderr: the filter being built may itself hide WARN.
fn report_ignored_log_directive(directive: &str, json: bool) {
    let line = format_ignored_log_directive_event(directive, json);
    let _ = writeln!(io::stderr().lock(), "{line}");
}

/// An unknown format falls back to text logs, so the warning is text too.
/// Written straight to stderr like the RUST_LOG directive warning.
fn report_unknown_log_format(format: Option<&str>) {
    if let Some(format) = unknown_log_format(format) {
        let line = format_unknown_log_format_event(format);
        let _ = writeln!(io::stderr().lock(), "{line}");
    }
}

fn format_unknown_log_format_event(format: &str) -> String {
    format!(
        "WARN logging.format.unknown operation=parse_log_format value=\"{}\" error_type=invalid_log_format outcome=text_logs CIPHERRUN_LOG_FORMAT must be json or text; using text",
        format.escape_debug()
    )
}

fn format_ignored_log_directive_event(directive: &str, json: bool) -> String {
    if json {
        serde_json::json!({
            "timestamp": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            "level": "WARN",
            "fields": {
                "event_name": "logging.filter.directive_ignored",
                "operation": "parse_rust_log",
                "directive": directive,
                "error_type": "invalid_directive",
                "outcome": "ignored",
                "message": "Ignoring invalid RUST_LOG directive"
            },
            "target": "cipherrun::logging"
        })
        .to_string()
    } else {
        format!(
            "WARN logging.filter.directive_ignored operation=parse_rust_log directive=\"{}\" error_type=invalid_directive outcome=ignored Ignoring invalid RUST_LOG directive",
            directive.escape_debug()
        )
    }
}

fn report_log_file_fallback(json: bool) {
    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let line = format_log_file_fallback_event(json, &timestamp);
    let _ = writeln!(io::stderr().lock(), "{line}");
}

fn report_log_file_write_fallback() {
    let timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let line = format_log_file_write_fallback_event(&timestamp);
    let _ = writeln!(io::stderr().lock(), "{line}");
}

fn format_log_file_fallback_event(json: bool, timestamp: &str) -> String {
    if json {
        serde_json::json!({
            "timestamp": timestamp,
            "level": "WARN",
            "fields": {
                "event_name": "logging.file_destination.failed",
                "operation": "open_log_file",
                "error_type": "file_destination",
                "error_code": "filesystem_error",
                "outcome": "stderr_only",
                "message": "Log file unavailable; continuing with stderr"
            },
            "target": "cipherrun::logging"
        })
        .to_string()
    } else {
        "WARN logging.file_destination.failed operation=open_log_file error_type=file_destination error_code=filesystem_error outcome=stderr_only Log file unavailable; continuing with stderr".to_string()
    }
}

fn format_log_file_write_fallback_event(timestamp: &str) -> String {
    serde_json::json!({
        "timestamp": timestamp,
        "level": "WARN",
        "fields": {
            "event_name": "logging.file_destination.write_failed",
            "operation": "write_log_file",
            "error_type": "file_destination",
            "error_code": "filesystem_error",
            "outcome": "stderr_only",
            "message": "Log file write failed; continuing with stderr"
        },
        "target": "cipherrun::logging"
    })
    .to_string()
}

fn format_dropped_log_event(dropped_lines: usize, json: bool, timestamp: &str) -> String {
    if json {
        serde_json::json!({
            "timestamp": timestamp,
            "level": "WARN",
            "fields": {
                "event_name": "logging.events_dropped",
                "dropped_lines": dropped_lines,
                "message": "Log events were dropped by the bounded logging queue"
            },
            "target": "cipherrun::logging"
        })
        .to_string()
    } else {
        format!(
            "WARN logging.events_dropped dropped_lines={dropped_lines} Log events were dropped by the bounded logging queue"
        )
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{
        LogWriter, SafeTextFormat, SanitizingWriter, format_dropped_log_event,
        format_ignored_log_directive_event, format_log_file_fallback_event,
        format_log_file_write_fallback_event, format_unknown_log_format_event,
        install_safe_panic_hook, is_sqlx_query, is_stdout_broken_pipe, join_drop_monitor,
        json_logs_enabled, monitor_dropped_log_lines, on_panic, report_drop_monitor_start_failure,
        report_dropped_log_lines, report_ignored_log_directive, report_log_file_write_fallback,
        report_panic, report_subscriber_initialized, report_subscriber_reused,
        report_unknown_log_format, resolve_log_filter, rolling_log_file, split_log_directives,
        unknown_log_format, write_to_destinations,
    };
    use std::fmt::Write as FmtWrite;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex, mpsc};
    use std::time::{Duration, Instant};
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::prelude::*;

    #[test]
    fn safe_panic_hook_child() {
        let Ok(mode) = std::env::var("CIPHERRUN_SAFE_PANIC_HOOK_CHILD") else {
            return;
        };

        if mode == "json" {
            tracing_subscriber::fmt()
                .json()
                .with_max_level(tracing::Level::ERROR)
                .try_init()
                .unwrap();
        }
        install_safe_panic_hook();
        panic!("private-panic-payload");
    }

    static QUIET_EXITS: AtomicUsize = AtomicUsize::new(0);

    fn count_quiet_exit() {
        QUIET_EXITS.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn closed_stdout_exits_quietly_and_other_panics_are_reported() {
        assert!(is_stdout_broken_pipe(Some(
            "failed printing to stdout: Broken pipe (os error 32)"
        )));
        // Windows: a reader that closed the pipe (localised text).
        assert!(is_stdout_broken_pipe(Some(
            "failed printing to stdout: The pipe is being closed. (os error 232)"
        )));
        assert!(is_stdout_broken_pipe(Some(
            "failed printing to stdout: La canalización se ha terminado. (os error 109)"
        )));
        assert!(!is_stdout_broken_pipe(Some(
            "failed printing to stdout: other"
        )));
        assert!(!is_stdout_broken_pipe(Some(
            "failed printing to stdout: Access is denied. (os error 5)"
        )));
        assert!(!is_stdout_broken_pipe(None));

        let before = QUIET_EXITS.load(Ordering::SeqCst);
        on_panic(
            Some("failed printing to stdout: Broken pipe (os error 32)"),
            None,
            count_quiet_exit,
        );
        assert_eq!(QUIET_EXITS.load(Ordering::SeqCst), before + 1);

        on_panic(
            Some("private-panic-payload"),
            Some(std::panic::Location::caller()),
            count_quiet_exit,
        );
        assert_eq!(QUIET_EXITS.load(Ordering::SeqCst), before + 1);
    }

    #[test]
    fn panic_reporting_uses_safe_structured_fields() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(output.clone())
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || report_panic(42, true));

        let serialized = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(serialized.trim()).unwrap();
        assert_eq!(event["fields"]["event_name"], "process.panic");
        assert_eq!(event["fields"]["error_code"], "panic_unwind");
        assert_eq!(event["fields"]["source_line"], 42);
        assert_eq!(event["fields"]["outcome"], "panicked");
        assert!(!serialized.contains("private-panic-payload"));
    }

    #[test]
    fn subscriber_lifecycle_events_have_stable_structured_fields() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(output.clone())
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            report_subscriber_reused(true);
            report_subscriber_initialized(true, true, false);
        });

        let serialized = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = serialized
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0]["fields"]["event_name"],
            "logging.subscriber.reused"
        );
        assert_eq!(events[0]["fields"]["requested_file_destination"], true);
        assert_eq!(events[0]["fields"]["outcome"], "existing_subscriber");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "logging.subscriber.initialized"
        );
        assert_eq!(events[1]["fields"]["format"], "json");
        assert_eq!(events[1]["fields"]["file_destination_enabled"], true);
        assert_eq!(events[1]["fields"]["drop_monitor_enabled"], false);
    }

    #[test]
    fn drop_monitor_panic_is_reported_without_exposing_its_payload() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();
        let monitor = std::thread::spawn(|| {
            std::panic::resume_unwind(Box::new("private monitor panic payload"))
        });

        let reported =
            crate::test_tracing::with_subscriber(subscriber, || join_drop_monitor(monitor));

        assert_eq!(reported, 0);
        let serialized = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(serialized.trim()).unwrap();
        assert_eq!(
            event["fields"]["event_name"],
            "logging.drop_monitor.join_failed"
        );
        assert_eq!(event["fields"]["error_code"], "drop_monitor_panicked");
        assert!(!serialized.contains("private monitor panic payload"));
    }

    #[test]
    fn safe_panic_hook_redacts_payload_with_and_without_subscriber() {
        let run_child = |mode| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "logging::tests::safe_panic_hook_child",
                    "--nocapture",
                ])
                .env("CIPHERRUN_SAFE_PANIC_HOOK_CHILD", mode)
                .output()
                .unwrap()
        };
        let structured = run_child("json");
        assert!(!structured.status.success());
        let structured_output = format!(
            "{}{}",
            String::from_utf8(structured.stdout).unwrap(),
            String::from_utf8(structured.stderr).unwrap()
        );
        let event = structured_output
            .lines()
            .find_map(|line| {
                let start = line.find('{')?;
                let end = line.rfind('}')?;
                serde_json::from_str::<serde_json::Value>(&line[start..=end]).ok()
            })
            .unwrap_or_else(|| panic!("panic hook should emit a JSON event: {structured_output}"));
        assert_eq!(event["fields"]["event_name"], "process.panic");
        assert_eq!(event["fields"]["error_type"], "panic");
        assert_eq!(event["fields"]["error_code"], "panic_unwind");
        assert_eq!(event["fields"]["outcome"], "panicked");
        assert!(event["fields"]["source_line"].is_number());
        assert!(!structured_output.contains("private-panic-payload"));

        let fallback = run_child("stderr");
        assert!(!fallback.status.success());
        let fallback_output = format!(
            "{}{}",
            String::from_utf8(fallback.stdout).unwrap(),
            String::from_utf8(fallback.stderr).unwrap()
        );
        assert!(
            fallback_output.contains("ERROR process.panic"),
            "{fallback_output}"
        );
        assert!(
            fallback_output.contains("error_code=panic_unwind"),
            "{fallback_output}"
        );
        assert!(!fallback_output.contains("private-panic-payload"));
    }

    #[test]
    fn logging_initialize_child() {
        let Ok(mode) = std::env::var("CIPHERRUN_INITIALIZE_CHILD") else {
            return;
        };
        let args = crate::Args {
            output: crate::cli::OutputArgs {
                logfile: (mode == "fallback").then(|| std::path::PathBuf::from("/")),
                ..Default::default()
            },
            ..Default::default()
        };

        let guard = super::initialize(&args).expect("logging should initialize in a child process");
        tracing::info_span!("logging.initialize.child.span").in_scope(|| {
            tracing::info!(
                event_name = "logging.initialize.child",
                "Child logger is ready"
            )
        });
        if mode == "reuse" {
            let reused_args = crate::Args {
                output: crate::cli::OutputArgs {
                    logfile: Some(std::path::PathBuf::from("/")),
                    ..Default::default()
                },
                ..Default::default()
            };
            let reused_guard = super::initialize(&reused_args)
                .expect("an existing subscriber should be reused without opening a new file");
            drop(reused_guard);
        }
        drop(guard);
    }

    #[cfg(feature = "otel")]
    #[test]
    fn otlp_exporter_failure_keeps_local_logging() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "logging::tests::logging_initialize_child",
                "--nocapture",
            ])
            .env("CIPHERRUN_INITIALIZE_CHILD", "json")
            .env("CIPHERRUN_LOG_FORMAT", "json")
            .env("RUST_LOG", "info")
            // An unknown compression algorithm makes the OTLP exporter build fail.
            .env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1")
            .env("OTEL_EXPORTER_OTLP_COMPRESSION", "bogus")
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        let output = format!(
            "{}{}",
            String::from_utf8(child.stdout).unwrap(),
            String::from_utf8(child.stderr).unwrap()
        );
        let event = output
            .lines()
            .find_map(|line| {
                let event: serde_json::Value = serde_json::from_str(line).ok()?;
                (event["fields"]["event_name"] == "telemetry.exporter.initialization_failed")
                    .then_some(event)
            })
            .unwrap_or_else(|| panic!("exporter failure should be logged: {output}"));
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["outcome"], "local_logging_only");
        assert!(output.contains("logging.initialize.child"));
    }

    #[cfg(feature = "otel")]
    fn run_otel_child(environment: &[(&str, &str)]) -> (Vec<serde_json::Value>, String) {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "logging::tests::logging_initialize_child",
                "--nocapture",
            ])
            .env("CIPHERRUN_INITIALIZE_CHILD", "json")
            .env("CIPHERRUN_LOG_FORMAT", "json")
            .env("RUST_LOG", "debug");
        for name in [
            "OTEL_SDK_DISABLED",
            "OTEL_TRACES_EXPORTER",
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        ] {
            command.env_remove(name);
        }
        command.envs(environment.iter().copied());
        let child = command.output().unwrap();
        assert!(child.status.success(), "{child:?}");
        let output = format!(
            "{}{}",
            String::from_utf8(child.stdout).unwrap(),
            String::from_utf8(child.stderr).unwrap()
        );
        let events = output
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        (events, output)
    }

    #[cfg(feature = "otel")]
    #[test]
    fn default_run_without_otel_configuration_exports_nothing_and_logs_no_error() {
        let (events, output) = run_otel_child(&[]);
        assert!(output.contains("logging.initialize.child"), "{output}");
        assert!(
            events.iter().all(|event| event["level"] != "ERROR"),
            "{output}"
        );
        assert!(!output.contains("BatchSpanProcessor"), "{output}");
        assert!(!output.contains("telemetry.export.failed"), "{output}");
        assert!(
            events
                .iter()
                .any(|event| event["fields"]["event_name"] == "telemetry.exporter.disabled"),
            "{output}"
        );
    }

    #[cfg(feature = "otel")]
    #[test]
    fn unreachable_configured_collector_is_one_warning_not_an_error() {
        let (events, output) = run_otel_child(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1"),
            ("OTEL_EXPORTER_OTLP_TIMEOUT", "2000"),
        ]);
        assert!(
            events
                .iter()
                .any(|event| event["fields"]["event_name"] == "telemetry.exporter.enabled"),
            "{output}"
        );
        assert!(
            events.iter().all(|event| event["level"] != "ERROR"),
            "{output}"
        );
        let warnings: Vec<_> = events
            .iter()
            .filter(|event| event["fields"]["event_name"] == "telemetry.export.failed")
            .collect();
        assert_eq!(warnings.len(), 1, "{output}");
        assert_eq!(warnings[0]["level"], "WARN");
        assert_eq!(warnings[0]["fields"]["error_code"], "export_failed");
    }

    /// An invalid RUST_LOG directive at startup is reported once on stderr
    /// as a structured WARN, and the valid directives still apply.
    #[test]
    fn invalid_rust_log_directive_at_startup_is_reported() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "logging::tests::logging_initialize_child",
                "--nocapture",
            ])
            .env("CIPHERRUN_INITIALIZE_CHILD", "json")
            .env("CIPHERRUN_LOG_FORMAT", "json")
            .env("RUST_LOG", "debug,foo=bogus")
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        let stderr = String::from_utf8(child.stderr).unwrap();
        let output = format!("{}{stderr}", String::from_utf8(child.stdout).unwrap());
        let warnings: Vec<serde_json::Value> = stderr
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|event| event["fields"]["event_name"] == "logging.filter.directive_ignored")
            .collect();
        assert_eq!(warnings.len(), 1, "{output}");
        assert_eq!(warnings[0]["level"], "WARN");
        assert_eq!(warnings[0]["fields"]["directive"], "foo=bogus");
        assert_eq!(warnings[0]["fields"]["outcome"], "ignored");
        assert!(output.contains("logging.initialize.child"), "{output}");
    }

    #[test]
    fn logger_initializes_in_isolated_process_and_falls_back_on_invalid_file_path() {
        let run_child = |mode, format| {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "logging::tests::logging_initialize_child",
                    "--nocapture",
                ])
                .env("CIPHERRUN_INITIALIZE_CHILD", mode)
                .env("CIPHERRUN_LOG_FORMAT", format)
                .env("RUST_LOG", "info");
            command.output().unwrap()
        };

        let initialized = run_child("json", "json");
        assert!(initialized.status.success(), "{:?}", initialized);
        let initialized_output = format!(
            "{}{}",
            String::from_utf8(initialized.stdout).unwrap(),
            String::from_utf8(initialized.stderr).unwrap()
        );
        assert!(initialized_output.contains("logging.subscriber.initialized"));
        assert!(initialized_output.contains("logging.initialize.child"));

        let text = run_child("text", "text");
        assert!(text.status.success(), "{:?}", text);
        let text_output = format!(
            "{}{}",
            String::from_utf8(text.stdout).unwrap(),
            String::from_utf8(text.stderr).unwrap()
        );
        assert!(text_output.contains("INFO cipherrun::logging: Tracing subscriber initialized"));
        assert!(text_output.contains("format=\"text\""));
        assert!(text_output.contains("logging.subscriber.initialized"));
        assert!(text_output.contains("logging.initialize.child"));

        let misspelled = run_child("text", "jsn");
        assert!(misspelled.status.success(), "{:?}", misspelled);
        let misspelled_stderr = String::from_utf8(misspelled.stderr).unwrap();
        assert!(
            misspelled_stderr.contains("WARN logging.format.unknown"),
            "{misspelled_stderr}"
        );
        assert!(
            misspelled_stderr.contains("format=\"text\""),
            "{misspelled_stderr}"
        );

        let reused = run_child("reuse", "json");
        assert!(reused.status.success(), "{:?}", reused);
        let reused_output = format!(
            "{}{}",
            String::from_utf8(reused.stdout).unwrap(),
            String::from_utf8(reused.stderr).unwrap()
        );
        assert!(reused_output.contains("logging.subscriber.initialized"));
        assert!(reused_output.contains("logging.subscriber.reused"));
        let reused_event = reused_output
            .lines()
            .find_map(|line| {
                let event: serde_json::Value = serde_json::from_str(line).ok()?;
                (event["fields"]["event_name"] == "logging.subscriber.reused").then_some(event)
            })
            .expect("subscriber reuse should emit a structured event");
        assert_eq!(reused_event["fields"]["requested_file_destination"], true);
        assert!(!reused_output.contains("logging.file_destination.failed"));

        let fallback = run_child("fallback", "json");
        assert!(fallback.status.success(), "{:?}", fallback);
        let fallback_output = format!(
            "{}{}",
            String::from_utf8(fallback.stdout).unwrap(),
            String::from_utf8(fallback.stderr).unwrap()
        );
        assert!(fallback_output.contains("logging.file_destination.failed"));
        assert!(fallback_output.contains("logging.subscriber.initialized"));
        assert!(fallback_output.contains("logging.initialize.child"));
    }

    #[derive(Clone)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    struct GatedWriter {
        started: mpsc::SyncSender<()>,
        release: mpsc::Receiver<()>,
        blocked: bool,
    }

    impl<'a> MakeWriter<'a> for Buffer {
        type Writer = BufferWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufferWriter(self.0.clone())
        }
    }

    impl Write for BufferWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Write for GatedWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if !self.blocked {
                self.blocked = true;
                let _ = self.started.send(());
                let _ = self.release.recv();
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "simulated destination failure",
            ))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "simulated destination failure",
            ))
        }
    }

    #[test]
    fn stderr_failure_does_not_skip_the_file_destination() {
        let file_output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let mut file = BufferWriter(file_output.0.clone());

        let mut reported = false;
        write_to_destinations(b"event\n", &mut FailingWriter, Some(&mut file), || {
            reported = true;
        })
        .expect("the file destination successfully stored the event");

        assert!(!reported);
        assert_eq!(*file_output.0.lock().unwrap(), b"event\n");
    }

    #[test]
    fn file_failure_does_not_skip_stderr_destination() {
        let stderr_output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let mut stderr = BufferWriter(stderr_output.0.clone());

        let mut reported = false;
        write_to_destinations(b"event\n", &mut stderr, Some(&mut FailingWriter), || {
            reported = true;
        })
        .expect("stderr successfully stored the event");

        assert!(reported, "file destination failure should be surfaced");
        assert_eq!(*stderr_output.0.lock().unwrap(), b"event\n");
    }

    #[test]
    fn log_writer_flushes_events_to_stderr_and_rolling_file() {
        let directory = tempfile::tempdir().unwrap();
        let file = rolling_log_file(&directory.path().join("application.log")).unwrap();
        let mut writer = LogWriter {
            file: Some(file),
            file_failure_reported: false,
        };

        writer.write_all(b"\0writer event\n").unwrap();
        writer.flush().unwrap();
        drop(writer);

        let output = std::fs::read_dir(directory.path().join(".application.log.d"))
            .unwrap()
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .find(|bytes| bytes == b"writer event\n")
            .expect("LogWriter should persist the event to its rolling file");
        assert_eq!(output, b"writer event\n");
    }

    #[test]
    fn both_destination_failures_return_an_io_error() {
        let mut reported = false;
        let error = write_to_destinations(
            b"event\n",
            &mut FailingWriter,
            Some(&mut FailingWriter),
            || reported = true,
        )
        .expect_err("an event with no successful destination should fail");

        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(reported);
    }

    #[test]
    fn filter_defaults_to_info_and_uses_verbosity() {
        assert!(resolve_log_filter(None, 0).to_string().contains("info"));
        assert!(resolve_log_filter(None, 1).to_string().contains("debug"));
        assert!(resolve_log_filter(None, 2).to_string().contains("trace"));
    }

    /// Events of each level from CipherRun and dependency targets that pass
    /// the filter resolved for `rust_log`/`verbose`, as `target:LEVEL`.
    fn passed_events(rust_log: Option<&str>, verbose: u8) -> String {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_env_filter(resolve_log_filter(rust_log, verbose))
            .with_writer(output.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::info!(target: "opentelemetry", name = "TracerProvider.GlobalSet", "Global tracer provider is set.");
            tracing::info!(target: "h2::codec", "dependency info");
            tracing::warn!(target: "rustls::conn", "dependency warning");
            tracing::error!(target: "reqwest::connect", "dependency error");
            tracing::info!(target: "cipherrun::scanner", event_name = "scanner.target.initialized");
            tracing::debug!(target: "cipherrun::scanner", event_name = "scanner.debug");
            tracing::info!(target: "cipherrun_worker", event_name = "worker.started");
        });
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        output
            .lines()
            .map(|line| {
                let event: serde_json::Value = serde_json::from_str(line).unwrap();
                format!(
                    "{}:{}",
                    event["target"].as_str().unwrap(),
                    event["level"].as_str().unwrap()
                )
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Levels of the hickory_net events that pass the resolved filter.
    fn passed_hickory_events(rust_log: Option<&str>, verbose: u8) -> String {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_env_filter(resolve_log_filter(rust_log, verbose))
            .with_writer(output.clone())
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::warn!(target: "hickory_net::dnssec", "response does not contain NSEC or NSEC3 records. Query: q response: DnsResponse");
            tracing::error!(target: "hickory_net::udp", "dependency error");
            tracing::warn!(target: "hickory_resolver::hosts", "could not parse an IP from hosts file");
        });
        String::from_utf8(output.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn hickory_dnssec_warnings_stay_quiet_until_asked_for() {
        for verbose in [0, 1] {
            let logs = passed_hickory_events(None, verbose);
            assert!(!logs.contains("DnsResponse"), "{logs}");
            assert!(logs.contains("hickory_net::udp"), "{logs}");
            assert!(logs.contains("hickory_resolver::hosts"), "{logs}");
        }
        assert!(passed_hickory_events(None, 2).contains("DnsResponse"));
        assert!(passed_hickory_events(Some("hickory_net=warn"), 0).contains("DnsResponse"));
    }

    #[test]
    fn dependency_info_logs_stay_quiet_at_default_verbosity() {
        assert_eq!(
            passed_events(None, 0),
            "rustls::conn:WARN reqwest::connect:ERROR cipherrun::scanner:INFO cipherrun_worker:INFO"
        );
        assert_eq!(
            passed_events(None, 1),
            "opentelemetry:INFO h2::codec:INFO rustls::conn:WARN reqwest::connect:ERROR cipherrun::scanner:INFO cipherrun::scanner:DEBUG cipherrun_worker:INFO"
        );
        assert_eq!(
            passed_events(Some("info"), 0),
            "opentelemetry:INFO h2::codec:INFO rustls::conn:WARN reqwest::connect:ERROR cipherrun::scanner:INFO cipherrun_worker:INFO"
        );
    }

    #[test]
    fn filter_honors_module_directives_and_falls_back_when_invalid() {
        assert!(
            resolve_log_filter(Some("warn,cipherrun::api=debug"), 0)
                .to_string()
                .contains("cipherrun::api=debug")
        );
        assert!(
            resolve_log_filter(Some("cipherrun=not-a-level"), 1)
                .to_string()
                .contains("debug")
        );
    }

    #[test]
    fn one_invalid_directive_keeps_the_valid_ones_and_is_reported() {
        // "debug,foo=bogus" used to drop every directive, debug included.
        assert_eq!(
            split_log_directives(Some("debug, foo=bogus,,warn,x=[")),
            (vec!["debug", "warn"], vec!["foo=bogus", "x=["])
        );
        assert_eq!(split_log_directives(None), (vec![], vec![]));
        let filter = resolve_log_filter(Some("cipherrun::api=trace,foo=bogus"), 0).to_string();
        assert!(filter.contains("cipherrun::api=trace"), "{filter}");
        assert!(!filter.contains("foo"), "{filter}");
        // An empty RUST_LOG keeps the defaults instead of disabling logging.
        assert!(
            resolve_log_filter(Some(" "), 0)
                .to_string()
                .contains("info")
        );

        let text = format_ignored_log_directive_event("x=[\n", false);
        assert!(
            text.starts_with("WARN logging.filter.directive_ignored"),
            "{text}"
        );
        assert!(text.contains(r#"directive="x=[\n""#), "{text}");
        let json: serde_json::Value =
            serde_json::from_str(&format_ignored_log_directive_event("x=[", true)).unwrap();
        assert_eq!(json["level"], "WARN");
        assert_eq!(
            json["fields"]["event_name"],
            "logging.filter.directive_ignored"
        );
        assert_eq!(json["fields"]["directive"], "x=[");
        report_ignored_log_directive("x=[", false);
    }

    #[test]
    fn filter_suppresses_host_bearing_hyper_diagnostics_even_at_trace() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_env_filter(resolve_log_filter(
                Some(
                    "trace,hyper_util::client::legacy=trace,hyper_util::client::legacy::pool=trace,hyper_util::client::legacy::connect::http=trace",
                ),
                0,
            ))
            .with_writer(output.clone())
            .finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::trace!(
                target: "hyper_util::client::legacy::pool",
                message = "checkout waiting for idle connection: (https, private.example:443)"
            );
            tracing::debug!(
                target: "cipherrun::protocols::alpn",
                event_name = "http3.request.inconclusive",
                outcome = "inconclusive",
                "HTTP/3 probe failed"
            );
        });

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("private.example"));
        assert!(output.contains("http3.request.inconclusive"));
    }

    #[test]
    fn json_format_is_opt_in_and_case_insensitive() {
        assert!(json_logs_enabled(Some("json")));
        assert!(json_logs_enabled(Some("JSON")));
        assert!(!json_logs_enabled(None));
        assert!(!json_logs_enabled(Some("text")));
    }

    #[test]
    fn unknown_log_format_is_reported_and_falls_back_to_text() {
        // "jsn" used to switch to text logs without a word.
        assert_eq!(unknown_log_format(Some("jsn")), Some("jsn"));
        assert_eq!(unknown_log_format(Some(" json")), Some(" json"));
        assert_eq!(unknown_log_format(Some("JSON")), None);
        assert_eq!(unknown_log_format(Some("Text")), None);
        assert_eq!(unknown_log_format(Some("")), None);
        assert_eq!(unknown_log_format(None), None);
        assert!(!json_logs_enabled(Some("jsn")));

        let line = format_unknown_log_format_event("js\nn");
        assert!(line.starts_with("WARN logging.format.unknown "), "{line}");
        assert!(line.contains(r#"value="js\nn""#), "{line}");
        assert!(line.contains("outcome=text_logs"), "{line}");
        report_unknown_log_format(Some("jsn"));
        report_unknown_log_format(Some("json"));
    }

    #[test]
    fn rolling_file_appender_writes_to_its_configured_directory() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("application.jsonl");
        let mut file = rolling_log_file(&path).unwrap();
        file.write_all(b"structured event\n").unwrap();
        file.flush().unwrap();
        drop(file);

        let log_directory = directory.path().join(".application.jsonl.d");
        let output = std::fs::read_dir(log_directory)
            .unwrap()
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .find(|bytes| bytes == b"structured event\n")
            .expect("rolling file should contain the written event");
        assert_eq!(output, b"structured event\n");
    }

    #[test]
    fn rolling_file_appender_rejects_paths_without_a_filename() {
        let error = rolling_log_file(std::path::Path::new(""))
            .expect_err("a directory-only path cannot identify a log file");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn json_format_escapes_untrusted_control_characters() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .without_time()
            .with_writer(output.clone())
            .finish();
        let untrusted = "value\nlevel=ERROR\r\u{001b}[2J\n";

        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::info!(input = %untrusted, "test event {untrusted}");
        });

        let bytes = output.0.lock().unwrap().clone();
        let serialized = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(serialized.lines().count(), 1);
        let event: serde_json::Value = serde_json::from_str(serialized).unwrap();
        assert_eq!(event["fields"]["input"], untrusted);
    }

    /// Lines of a routed buffer, split by their destination tag.
    fn routed_lines(output: &Buffer, route: u8) -> Vec<String> {
        let bytes = output.0.lock().unwrap().clone();
        String::from_utf8(bytes)
            .unwrap()
            .split_inclusive('\n')
            .filter_map(|line| line.strip_prefix(char::from(route)))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn text_logs_omit_a_plain_string_error_line_reason_on_stderr_only() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let layer = super::format_layer(
            output.clone(),
            tracing_subscriber::EnvFilter::new("info"),
            false,
            true,
        );
        let subscriber = tracing_subscriber::registry().with(layer);

        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::warn!(
                event_name = super::ERROR_LINE_EVENTS[0],
                error = "plain reason",
                detail = "kept detail",
                "failed"
            );
        });

        let stderr = routed_lines(&output, super::ROUTE_STDERR);
        let file = routed_lines(&output, super::ROUTE_FILE);
        assert_eq!(stderr.len(), 1, "{stderr:?}");
        assert!(!stderr[0].contains("plain reason"), "{stderr:?}");
        assert!(stderr[0].contains("kept detail"), "{stderr:?}");
        assert!(file[0].contains("plain reason"), "{file:?}");
    }

    #[test]
    fn text_logs_omit_the_error_line_reason_on_stderr_only() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let layer = super::format_layer(
            output.clone(),
            tracing_subscriber::EnvFilter::new("info"),
            false,
            true,
        );
        let subscriber = tracing_subscriber::registry().with(layer);
        let cause = std::io::Error::other("disk full");

        crate::test_tracing::with_subscriber(subscriber, || {
            for event_name in super::ERROR_LINE_EVENTS {
                tracing::error!(event_name, error_code = "database_error", error = %"Database error: password = ***", "failed");
            }
            tracing::warn!(event_name = "test.other_failure", error = %"kept reason", "other");
            tracing::warn!(
                event_name = "cli.failed",
                error = &cause as &(dyn std::error::Error + 'static),
                "typed"
            );
            tracing::warn!(
                event_name = "test.typed_failure",
                error = &cause as &(dyn std::error::Error + 'static),
                detail = "kept detail",
                "typed"
            );
        });

        let stderr = routed_lines(&output, super::ROUTE_STDERR);
        let file = routed_lines(&output, super::ROUTE_FILE);
        assert_eq!(stderr.len(), 7, "{stderr:?}");
        assert_eq!(file.len(), 7, "{file:?}");
        for line in &stderr[..4] {
            assert!(line.contains("error_code=\"database_error\""), "{line}");
            assert!(!line.contains("Database error"), "{line}");
        }
        for (line, event_name) in file.iter().zip(super::ERROR_LINE_EVENTS) {
            assert!(line.contains(event_name), "{line}");
            assert!(
                line.contains("error=Database error: password = ***"),
                "{line}"
            );
        }
        assert!(stderr[4].contains("error=kept reason"), "{:?}", stderr[4]);
        assert!(!stderr[5].contains("disk full"), "{:?}", stderr[5]);
        assert!(file[5].contains("error=disk full"), "{:?}", file[5]);
        assert!(stderr[6].contains("error=disk full"), "{:?}", stderr[6]);
        assert!(
            stderr[6].contains("detail=\"kept detail\""),
            "{:?}",
            stderr[6]
        );
    }

    #[test]
    fn text_logs_without_a_file_write_stderr_lines_only() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let layer = super::format_layer(
            output.clone(),
            tracing_subscriber::EnvFilter::new("info"),
            false,
            false,
        );
        let subscriber = tracing_subscriber::registry().with(layer);

        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::error!(event_name = "cli.failed", error = %"reason", "failed");
        });

        assert_eq!(routed_lines(&output, super::ROUTE_STDERR).len(), 1);
        assert!(routed_lines(&output, super::ROUTE_FILE).is_empty());
    }

    #[test]
    fn json_logs_keep_the_error_line_reason_for_every_destination() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let layer = super::format_layer(
            output.clone(),
            tracing_subscriber::EnvFilter::new("info"),
            true,
            true,
        );
        let subscriber = tracing_subscriber::registry().with(layer);

        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::error!(event_name = "cli.failed", error = %"Database error: password = ***", "failed");
        });

        let lines = routed_lines(&output, super::ROUTE_ALL);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let event: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(event["fields"]["error"], "Database error: password = ***");
    }

    #[test]
    fn routed_writer_flushes_its_destination() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let writer = super::RoutedWriter::new(output.clone(), super::ROUTE_FILE);
        let mut line = writer.make_writer();
        assert_eq!(line.write(b"event\n").unwrap(), 6);
        line.flush().unwrap();
        assert_eq!(*output.0.lock().unwrap(), b"\x02event\n");
    }

    #[test]
    fn log_writer_sends_routed_lines_to_their_destination_only() {
        let directory = tempfile::tempdir().unwrap();
        let file = rolling_log_file(&directory.path().join("routed.log")).unwrap();
        let mut writer = LogWriter {
            file: Some(file),
            file_failure_reported: false,
        };

        assert_eq!(writer.write(b"\x01stderr only\n").unwrap(), 13);
        writer.write_all(b"\x02file only\n").unwrap();
        writer.flush().unwrap();
        drop(writer);

        let contents = std::fs::read_dir(directory.path().join(".routed.log.d"))
            .unwrap()
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(contents, vec![b"file only\n".to_vec()]);
    }

    #[test]
    fn text_format_layer_renders_span_fields_without_escaped_ansi() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let layer = super::format_layer(
            output.clone(),
            tracing_subscriber::EnvFilter::new("info"),
            false,
            false,
        );
        let subscriber = tracing_subscriber::registry().with(layer);

        crate::test_tracing::with_subscriber(subscriber, || {
            let span = tracing::info_span!("cli.command", operation = "ApiServerCommand");
            let _entered = span.enter();
            tracing::info!(event_name = "test.span_fields", "span event");
        });

        let bytes = output.0.lock().unwrap().clone();
        let serialized = std::str::from_utf8(&bytes).unwrap();
        assert!(
            serialized.contains("cli.command{operation=\"ApiServerCommand\"}"),
            "{serialized:?}"
        );
        assert!(!serialized.contains("\\u{1b}"), "{serialized:?}");
        assert!(!serialized.contains('\u{001b}'), "{serialized:?}");
    }

    #[test]
    fn text_format_does_not_allow_untrusted_fields_to_inject_lines() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .event_format(SafeTextFormat::default())
            .with_writer(output.clone())
            .finish();
        let untrusted = "value\nlevel=ERROR\r\u{001b}[2J";

        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::info!(input = %untrusted, "test event {untrusted}");
        });

        let bytes = output.0.lock().unwrap().clone();
        let serialized = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(serialized.lines().count(), 1, "{serialized:?}");
        let content = serialized.trim_end_matches('\n');
        assert!(!content.contains('\r'), "{serialized:?}");
        assert!(!content.contains('\u{001b}'), "{serialized:?}");
        assert!(content.contains("\\n"), "{serialized:?}");
        assert!(content.contains("\\r"), "{serialized:?}");
        assert!(content.contains("\\u{1b}"), "{serialized:?}");
    }

    #[test]
    fn text_sanitizer_preserves_record_terminators_and_escapes_interior_newlines() {
        let mut output = String::new();
        {
            let mut writer = SanitizingWriter {
                output: tracing_subscriber::fmt::format::Writer::new(&mut output),
                pending_newline: false,
            };
            writer.write_str("record\n").unwrap();
            writer.finish().unwrap();
        }
        assert_eq!(output, "record\n");

        let mut output = String::new();
        let mut writer = SanitizingWriter {
            output: tracing_subscriber::fmt::format::Writer::new(&mut output),
            pending_newline: false,
        };
        writer.write_str("record\n").unwrap();
        writer.write_str("injected").unwrap();
        writer.finish().unwrap();
        assert_eq!(output, "record\\ninjected");
    }

    #[test]
    fn text_sanitizer_propagates_writer_failures() {
        struct FailingOn(&'static str);

        impl std::fmt::Write for FailingOn {
            fn write_str(&mut self, value: &str) -> std::fmt::Result {
                if value.contains(self.0) {
                    Err(std::fmt::Error)
                } else {
                    Ok(())
                }
            }
        }

        let mut output = FailingOn("\\n");
        let mut writer = SanitizingWriter {
            output: tracing_subscriber::fmt::format::Writer::new(&mut output),
            pending_newline: true,
        };
        assert!(writer.write_str("injected").is_err());

        let mut output = FailingOn("prefix");
        let mut writer = SanitizingWriter {
            output: tracing_subscriber::fmt::format::Writer::new(&mut output),
            pending_newline: false,
        };
        assert!(writer.write_str("prefix\u{001b}").is_err());

        let mut output = FailingOn("\\u{1b}");
        let mut writer = SanitizingWriter {
            output: tracing_subscriber::fmt::format::Writer::new(&mut output),
            pending_newline: false,
        };
        assert!(writer.write_str("\u{001b}").is_err());

        let mut output = FailingOn("\n");
        let mut writer = SanitizingWriter {
            output: tracing_subscriber::fmt::format::Writer::new(&mut output),
            pending_newline: true,
        };
        assert!(writer.finish().is_err());
    }

    #[test]
    fn sqlx_query_events_are_suppressed_from_structured_json() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let fmt_layer = tracing_subscriber::fmt::layer()
            .json()
            .with_current_span(true)
            .with_writer(output.clone())
            .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
                !is_sqlx_query(metadata)
            }));
        let subscriber = tracing_subscriber::registry().with(fmt_layer);

        crate::test_tracing::with_subscriber(subscriber, || {
            let span = tracing::info_span!("db.operation", request_id = "sql-redaction-test");
            span.in_scope(|| {
                tracing::event!(
                    target: "sqlx::query",
                    tracing::Level::WARN,
                    db.statement = "SELECT 'literal-secret'",
                    elapsed_secs = 1.5,
                    rows_returned = 1,
                    "slow query"
                );
                tracing::info!(target: "cipherrun::database", event_name = "database.pool.connected", "Database pool connected");
            });
        });

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("literal-secret"), "{output}");
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["target"], "cipherrun::database");
        assert_eq!(event["fields"]["event_name"], "database.pool.connected");
    }

    #[test]
    fn sqlx_query_events_are_suppressed_from_safe_text() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let fmt_layer = tracing_subscriber::fmt::layer()
            .event_format(SafeTextFormat::default())
            .with_writer(output.clone())
            .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
                !is_sqlx_query(metadata)
            }));
        let subscriber = tracing_subscriber::registry().with(fmt_layer);

        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::event!(
                target: "sqlx::query",
                tracing::Level::DEBUG,
                db.statement = "SELECT 'literal-secret'",
                elapsed_secs = 0.01,
                rows_affected = 1,
                "query complete"
            );
            tracing::info!(target: "cipherrun::database", event_name = "database.pool.connected", "Database pool connected");
        });

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("literal-secret"), "{output}");
        assert!(output.contains("database.pool.connected"), "{output}");
    }

    #[test]
    fn dropped_log_lines_use_a_safe_json_fallback_event() {
        let serialized = format_dropped_log_event(3, true, "2026-11-15T12:00:00.000000Z");
        let event: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(event["fields"]["event_name"], "logging.events_dropped");
        assert_eq!(event["fields"]["dropped_lines"], 3);
        assert_eq!(event["timestamp"], "2026-11-15T12:00:00.000000Z");
    }

    #[test]
    fn fallback_events_have_stable_text_formatting() {
        assert_eq!(
            format_dropped_log_event(3, false, "unused"),
            "WARN logging.events_dropped dropped_lines=3 Log events were dropped by the bounded logging queue"
        );
        assert_eq!(
            format_log_file_fallback_event(false, "unused"),
            "WARN logging.file_destination.failed operation=open_log_file error_type=file_destination error_code=filesystem_error outcome=stderr_only Log file unavailable; continuing with stderr"
        );
    }

    #[test]
    fn failed_file_destination_uses_safe_json_fallback_event() {
        let serialized = format_log_file_fallback_event(true, "2026-11-15T12:00:00.000000Z");
        let event: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "logging.file_destination.failed"
        );
        assert_eq!(event["fields"]["error_code"], "filesystem_error");
        assert_eq!(event["fields"]["outcome"], "stderr_only");
        assert!(!serialized.contains("/private/path"));
    }

    #[test]
    fn failed_file_write_uses_a_safe_json_fallback_event() {
        let serialized = format_log_file_write_fallback_event("2026-11-15T12:00:00.000000Z");
        let event: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "logging.file_destination.write_failed"
        );
        assert_eq!(event["fields"]["error_code"], "filesystem_error");
        assert_eq!(event["fields"]["outcome"], "stderr_only");
    }

    #[test]
    fn fallback_reporters_emit_without_panicking() {
        report_dropped_log_lines(1, true);
        report_log_file_write_fallback();
    }

    #[test]
    fn drop_monitor_reports_new_lines_and_stops_without_waiting_for_interval() {
        let dropped_lines = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, shutdown_rx) = mpsc::sync_channel(1);
        let (reported_tx, reported_rx) = mpsc::channel();
        let monitor_count = dropped_lines.clone();
        let monitor = std::thread::spawn(move || {
            monitor_dropped_log_lines(
                || monitor_count.load(Ordering::SeqCst),
                shutdown_rx,
                Duration::from_millis(10),
                |delta| {
                    if delta > 0 {
                        reported_tx.send(delta).unwrap();
                    }
                },
            )
        });

        dropped_lines.store(4, Ordering::SeqCst);
        assert_eq!(reported_rx.recv_timeout(Duration::from_secs(1)).unwrap(), 4);
        dropped_lines.store(7, Ordering::SeqCst);
        shutdown_tx.send(()).unwrap();
        assert_eq!(reported_rx.recv_timeout(Duration::from_secs(1)).unwrap(), 3);
        assert_eq!(monitor.join().unwrap(), 7);
    }

    #[test]
    fn drop_monitor_panic_is_logged_during_shutdown() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();
        let monitor = std::thread::spawn(|| panic!("simulated monitor panic"));

        let reported =
            crate::test_tracing::with_subscriber(subscriber, || join_drop_monitor(monitor));

        assert_eq!(reported, 0);
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(
            output.contains("logging.drop_monitor.join_failed"),
            "{output}"
        );
        assert!(output.contains("drop_monitor_panicked"), "{output}");
        assert!(output.contains("final_count_may_repeat"), "{output}");
    }

    #[test]
    fn drop_monitor_start_failure_is_logged_without_platform_details() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();

        crate::test_tracing::with_subscriber(subscriber, report_drop_monitor_start_failure);

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(event["level"], "WARN");
        assert_eq!(
            event["fields"]["event_name"],
            "logging.drop_monitor.start_failed"
        );
        assert_eq!(event["fields"]["operation"], "start_drop_monitor");
        assert_eq!(event["fields"]["error_type"], "thread_spawn");
        assert_eq!(event["fields"]["error_code"], "thread_spawn_failed");
        assert_eq!(event["fields"]["outcome"], "shutdown_counter_only");
        assert!(!output.contains("os error"));
    }

    #[test]
    fn bounded_queue_counts_events_dropped_while_writer_is_blocked() {
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::channel();
        let (writer, worker_guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .buffered_lines_limit(1)
            .lossy(true)
            .finish(GatedWriter {
                started: started_tx,
                release: release_rx,
                blocked: false,
            });
        let dropped_lines = writer.error_counter();
        let subscriber = tracing_subscriber::fmt().with_writer(writer).finish();

        crate::test_tracing::with_subscriber(subscriber, || {
            tracing::info!(event_name = "logging.queue.first", "first event");
            started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            tracing::info!(event_name = "logging.queue.second", "second event");
            tracing::info!(
                event_name = "logging.queue.dropped",
                "event under saturation"
            );
            assert!(dropped_lines.dropped_lines() > 0);
        });

        release_tx.send(()).unwrap();
        drop(worker_guard);
        assert!(dropped_lines.dropped_lines() > 0);
    }

    #[test]
    fn bounded_queue_flushes_concurrent_sustained_burst_without_drops() {
        const PRODUCERS: usize = 8;
        const EVENTS_PER_PRODUCER: usize = 1_000;

        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let (writer, worker_guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .buffered_lines_limit(PRODUCERS * EVENTS_PER_PRODUCER)
            .lossy(true)
            .finish(BufferWriter(output.0.clone()));
        let dropped_lines = writer.error_counter();
        let subscriber = tracing_subscriber::fmt()
            .event_format(SafeTextFormat::default())
            .with_writer(writer)
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let untrusted = "value\nlevel=ERROR\r\u{001b}[2J";
        let producers = (0..PRODUCERS)
            .map(|producer| {
                let dispatch = dispatch.clone();
                std::thread::spawn(move || {
                    crate::test_tracing::with_dispatch(&dispatch, || {
                        for event in 0..EVENTS_PER_PRODUCER {
                            tracing::info!(
                                event_name = "logging.load_test",
                                producer,
                                event,
                                input = %untrusted,
                                "concurrent load event {untrusted}"
                            );
                        }
                    });
                })
            })
            .collect::<Vec<_>>();

        for producer in producers {
            producer.join().unwrap();
        }
        drop(dispatch);
        drop(worker_guard);

        assert_eq!(dropped_lines.dropped_lines(), 0);
        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert_eq!(output.lines().count(), PRODUCERS * EVENTS_PER_PRODUCER);
        assert!(!output.contains('\r'));
        assert!(!output.contains('\u{001b}'));
        assert!(output.contains("\\n"));
        assert!(output.contains("\\r"));
        assert!(output.contains("\\u{1b}"));
    }

    #[test]
    #[cfg_attr(
        not(coverage),
        ignore = "manual 30-second paced synthetic logging load validation"
    )]
    fn rolling_file_writer_handles_paced_synthetic_rate_without_loss() {
        const PRODUCERS: usize = 8;
        const EVENTS_PER_PRODUCER: usize = 3_750;
        const INTERVAL: Duration = Duration::from_millis(8);

        let directory = tempfile::tempdir().unwrap();
        let logfile = directory.path().join("paced.jsonl");
        let file = rolling_log_file(&logfile).unwrap();
        let (writer, worker_guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .lossy(true)
            .finish(file);
        let dropped_lines = writer.error_counter();
        let subscriber = tracing_subscriber::fmt()
            .event_format(SafeTextFormat::default())
            .with_writer(writer)
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let start_gate = Arc::new(Barrier::new(PRODUCERS));
        let started = Instant::now();
        let producers = (0..PRODUCERS)
            .map(|producer| {
                let dispatch = dispatch.clone();
                let start_gate = start_gate.clone();
                std::thread::spawn(move || {
                    crate::test_tracing::with_dispatch(&dispatch, || {
                        start_gate.wait();
                        let began = Instant::now();
                        let mut latencies = Vec::with_capacity(EVENTS_PER_PRODUCER);
                        for event in 0..EVENTS_PER_PRODUCER {
                            let scheduled = began + INTERVAL * event as u32;
                            if let Some(delay) = scheduled.checked_duration_since(Instant::now()) {
                                std::thread::sleep(delay);
                            }
                            let emitted = Instant::now();
                            tracing::info!(
                                event_name = "logging.load.paced",
                                producer,
                                event,
                                "paced load event"
                            );
                            latencies.push(emitted.elapsed().as_nanos());
                        }
                        latencies
                    })
                })
            })
            .collect::<Vec<_>>();

        let mut latencies = producers
            .into_iter()
            .flat_map(|producer| producer.join().unwrap())
            .collect::<Vec<_>>();
        drop(dispatch);
        drop(worker_guard);

        let attempted = PRODUCERS * EVENTS_PER_PRODUCER;
        let dropped = dropped_lines.dropped_lines();
        let log_directory = directory.path().join(".paced.jsonl.d");
        let written = std::fs::read_dir(log_directory)
            .unwrap()
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .map(|bytes| bytes.iter().filter(|byte| **byte == b'\n').count())
            .sum::<usize>();
        let elapsed_ms = started.elapsed().as_millis().max(1);
        latencies.sort_unstable();
        let p50_us = latencies[latencies.len() / 2] / 1_000;
        let p99_us = latencies[latencies.len() * 99 / 100] / 1_000;

        assert_eq!(dropped, 0);
        assert_eq!(written, attempted);
        eprintln!(
            "paced logging load: attempted={attempted}, written={written}, dropped={dropped}, events_per_second={}, emit_p50_us={p50_us}, emit_p99_us={p99_us}",
            attempted as u128 * 1_000 / elapsed_ms
        );
    }

    #[test]
    #[cfg_attr(not(coverage), ignore = "manual 30-second rolling-file logging soak")]
    fn rolling_file_writer_accounts_for_sustained_concurrent_logging() {
        const PRODUCERS: usize = 4;
        const SOAK: Duration = Duration::from_secs(30);
        const EVENT_INTERVAL: Duration = Duration::from_millis(1);

        let directory = tempfile::tempdir().unwrap();
        let logfile = directory.path().join("soak.jsonl");
        let file = rolling_log_file(&logfile).unwrap();
        let (writer, worker_guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .lossy(true)
            .finish(file);
        let dropped_lines = writer.error_counter();
        let (stop_monitor, shutdown) = mpsc::sync_channel(1);
        let (reported_tx, reported_rx) = mpsc::channel();
        let monitor_dropped_lines = dropped_lines.clone();
        let monitor = std::thread::spawn(move || {
            monitor_dropped_log_lines(
                || monitor_dropped_lines.dropped_lines(),
                shutdown,
                Duration::from_secs(30),
                |delta| {
                    if delta > 0 {
                        reported_tx.send(delta).unwrap();
                    }
                },
            )
        });
        let subscriber = tracing_subscriber::fmt().with_writer(writer).finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let attempted = Arc::new(AtomicUsize::new(0));
        let started = Instant::now();
        let deadline = started + SOAK;
        let producers = (0..PRODUCERS)
            .map(|producer| {
                let dispatch = dispatch.clone();
                let attempted = attempted.clone();
                std::thread::spawn(move || {
                    crate::test_tracing::with_dispatch(&dispatch, || {
                        let mut event = 0_u64;
                        while Instant::now() < deadline {
                            tracing::info!(
                                event_name = "logging.soak",
                                producer,
                                event,
                                "sustained log event"
                            );
                            attempted.fetch_add(1, Ordering::Relaxed);
                            event += 1;
                            std::thread::sleep(EVENT_INTERVAL);
                        }
                    });
                })
            })
            .collect::<Vec<_>>();

        for producer in producers {
            producer.join().unwrap();
        }
        drop(dispatch);
        drop(worker_guard);
        stop_monitor.send(()).unwrap();
        monitor.join().unwrap();

        let log_directory = directory.path().join(".soak.jsonl.d");
        let attempted = attempted.load(Ordering::Relaxed);
        let dropped = dropped_lines.dropped_lines();
        let reported = reported_rx.iter().sum::<usize>();
        let drain_deadline = Instant::now() + Duration::from_secs(120);
        let written = loop {
            let written = std::fs::read_dir(&log_directory)
                .unwrap()
                .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
                .map(|bytes| bytes.iter().filter(|byte| **byte == b'\n').count())
                .sum::<usize>();
            if written + dropped >= attempted || Instant::now() >= drain_deadline {
                break written;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            attempted,
            written + dropped,
            "logging queue did not drain before the 120-second deadline"
        );
        assert_eq!(dropped, reported);
        assert!(written > 0);

        eprintln!(
            "logging soak: duration_ms={}, attempted={}, written={}, dropped={}, reported_dropped={}, events_per_second={}",
            started.elapsed().as_millis(),
            attempted,
            written,
            dropped,
            reported,
            (attempted as u128 * 1_000) / started.elapsed().as_millis().max(1)
        );
    }

    #[test]
    fn log_writer_mirrors_events_to_configured_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cipherrun.jsonl");
        let file = rolling_log_file(&path).unwrap();
        let mut writer = LogWriter {
            file: Some(file),
            file_failure_reported: false,
        };
        writer.write_all(b"\0test event\n").unwrap();
        writer.flush().unwrap();

        let log_dir = directory.path().join(".cipherrun.jsonl.d");
        let log_path = std::fs::read_dir(log_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(std::fs::read(log_path).unwrap(), b"test event\n");
    }

    #[test]
    fn logging_guard_flush_is_observable_during_shutdown() {
        let output = Buffer(Arc::new(Mutex::new(Vec::new())));
        let (writer, writer_guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .finish(BufferWriter(output.0.clone()));
        let dropped_log_lines = writer.error_counter();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(writer)
            .finish();
        let guard = super::LoggingGuard {
            writer_guard: Some(writer_guard),
            dropped_log_lines: Some(dropped_log_lines),
            json: false,
            drop_monitor: None,
            #[cfg(feature = "otel")]
            tracer_provider: None,
        };

        crate::test_tracing::with_subscriber(subscriber, || drop(guard));

        let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("logging.subscriber.shutdown"), "{output}");
        assert!(output.contains("outcome=\"flush_requested\""), "{output}");
    }

    #[test]
    fn daily_rotation_writes_current_utc_bucket_separately_from_previous_day() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cipherrun.jsonl");
        let log_dir = directory.path().join(".cipherrun.jsonl.d");
        std::fs::create_dir(&log_dir).unwrap();
        let now = chrono::Utc::now();
        let current_day = now.format("%Y-%m-%d").to_string();
        let previous_day = (now - chrono::Duration::days(1))
            .format("%Y-%m-%d")
            .to_string();
        let previous_path = log_dir.join(format!("cipherrun.jsonl.{previous_day}"));
        std::fs::write(&previous_path, b"previous day\n").unwrap();

        let mut file = rolling_log_file(&path).unwrap();
        file.write_all(b"current day\n").unwrap();
        file.flush().unwrap();

        let current_path = log_dir.join(format!("cipherrun.jsonl.{current_day}"));
        assert_eq!(std::fs::read(&current_path).unwrap(), b"current day\n");
        assert_eq!(std::fs::read(&previous_path).unwrap(), b"previous day\n");
    }

    #[test]
    fn rolling_log_retention_is_scoped_to_its_dedicated_directory() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cipherrun.jsonl");
        let log_dir = directory.path().join(".cipherrun.jsonl.d");
        std::fs::create_dir(&log_dir).unwrap();
        for day in 1..=10 {
            std::fs::write(
                log_dir.join(format!("cipherrun.jsonl.2020-01-{day:02}")),
                b"old log\n",
            )
            .unwrap();
        }
        std::fs::write(directory.path().join("cipherrun.jsonl.keep"), b"preserve\n").unwrap();

        let file = rolling_log_file(&path).unwrap();
        drop(file);

        let retained_logs = std::fs::read_dir(&log_dir).unwrap().count();
        assert!(retained_logs <= 7);
        assert_eq!(
            std::fs::read(directory.path().join("cipherrun.jsonl.keep")).unwrap(),
            b"preserve\n"
        );
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod production_coverage_tests {
    use super::{
        destination_result_with_fallback, drop_monitor_spawn_result, format_layer,
        subscriber_initialization_result, write_to_destinations_with_fallback,
    };
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated failure",
            ))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated failure",
            ))
        }
    }

    #[test]
    fn write_failure_falls_back_and_reports_only_once() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut stderr = Sink(output.clone());
        let mut failure_reported = false;
        let mut reports = 0;

        for _ in 0..2 {
            write_to_destinations_with_fallback(
                b"event\n",
                &mut stderr,
                Some(&mut FailingWriter),
                &mut failure_reported,
                || reports += 1,
            )
            .expect("stderr should keep logging available when the file fails");
        }

        assert!(failure_reported);
        assert_eq!(reports, 1);
        assert_eq!(*output.lock().unwrap(), b"event\nevent\n");
    }

    #[test]
    fn flush_failure_is_reported_once_and_stderr_remains_available() {
        let mut failure_reported = false;
        let mut reports = 0;

        for _ in 0..2 {
            destination_result_with_fallback(
                Ok(()),
                Some(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "simulated flush failure",
                ))),
                &mut failure_reported,
                || reports += 1,
            )
            .expect("successful stderr flush should preserve logging availability");
        }

        assert!(failure_reported);
        assert_eq!(reports, 1);
    }

    #[test]
    fn subscriber_initialization_failure_is_mapped_to_a_stable_error() {
        let failed: std::result::Result<(), io::Error> = Err(io::Error::other("occupied"));
        let error = subscriber_initialization_result(failed)
            .expect_err("failed subscriber initialization must be returned");
        assert!(
            matches!(error, crate::TlsError::Other(message) if message == "Failed to set tracing subscriber")
        );
    }

    #[test]
    fn formatter_builds_json_and_sanitized_text_layers() {
        let filter = tracing_subscriber::EnvFilter::new("trace");
        drop(format_layer(std::io::stderr, filter.clone(), true, true));
        drop(format_layer(std::io::stderr, filter.clone(), false, true));
        drop(format_layer(std::io::stderr, filter, false, false));
    }

    #[test]
    fn drop_monitor_spawn_failure_degrades_to_shutdown_counter() {
        assert!(drop_monitor_spawn_result::<()>(Err(io::Error::other("thread limit"))).is_none());
        // The production handle type must take the same degraded path.
        assert!(
            drop_monitor_spawn_result::<std::thread::JoinHandle<usize>>(Err(io::Error::other(
                "thread limit"
            )))
            .is_none()
        );
    }

    #[test]
    fn production_flush_fallback_reports_file_failures_and_surfaces_stderr_failures() {
        // Uses the production reporter so the shipped instantiation is exercised.
        let mut failure_reported = false;
        destination_result_with_fallback(
            Ok(()),
            Some(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated flush failure",
            ))),
            &mut failure_reported,
            super::report_log_file_write_fallback,
        )
        .expect("stderr keeps logging available");
        assert!(failure_reported);

        let mut failure_reported = false;
        let error = destination_result_with_fallback(
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "stderr closed")),
            None,
            &mut failure_reported,
            super::report_log_file_write_fallback,
        )
        .expect_err("a failed stderr with no file destination is an error");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(!failure_reported);
    }

    #[cfg(feature = "otel")]
    #[test]
    fn telemetry_exporter_state_is_reported_with_stable_event_names() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || Sink(writer.clone()))
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            super::report_telemetry_exporter(true);
            super::report_telemetry_exporter(false);
        });
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("event is JSON"))
            .collect();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(events[0]["level"], "INFO");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "telemetry.exporter.enabled"
        );
        assert_eq!(events[1]["level"], "DEBUG");
        assert_eq!(
            events[1]["fields"]["event_name"],
            "telemetry.exporter.disabled"
        );
    }

    #[cfg(feature = "otel")]
    #[test]
    fn telemetry_shutdown_failure_is_reported_without_panicking() {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            super::report_telemetry_shutdown(Err("simulated provider shutdown failure"));
        });
    }

    #[cfg(feature = "otel")]
    #[test]
    fn telemetry_shutdown_reports_sdk_errors_as_a_structured_warning() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_ansi(false)
            .with_writer(move || Sink(writer.clone()))
            .finish();
        crate::test_tracing::with_subscriber(subscriber, || {
            super::report_telemetry_shutdown(Ok::<(), opentelemetry_sdk::error::OTelSdkError>(()));
            super::report_telemetry_shutdown(Err(
                opentelemetry_sdk::error::OTelSdkError::AlreadyShutdown,
            ));
        });
        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("event is JSON"))
            .collect();
        assert_eq!(events.len(), 1, "only the failed shutdown is reported");
        assert_eq!(events[0]["level"], "WARN");
        assert_eq!(events[0]["fields"]["event_name"], "telemetry.flush.failed");
    }
}
