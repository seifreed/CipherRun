//! The TLS half of the probe. A CVE-2011-0411 server keeps the command that
//! was pipelined in plaintext behind STARTTLS, executes it once TLS is up and
//! answers it inside TLS, so the verdict needs a completed handshake.

use super::result_analysis::StarttlsInjectionStatus;
use crate::Result;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use std::io::Read;
use std::time::Duration;
use tokio::net::TcpStream;

/// How long to wait inside TLS for the answer to the injected command.
const REPLY_WAIT: Duration = Duration::from_secs(2);

/// Name the TLS handshake presents: the `--sni-name` override when given,
/// otherwise the target hostname (no SNI for an IP literal).
#[derive(Debug, Clone)]
pub(super) struct TlsServerName {
    hostname: String,
    use_sni: bool,
}

impl TlsServerName {
    pub(super) fn new(target_hostname: &str, sni_override: Option<&str>) -> Self {
        let (hostname, use_sni) =
            crate::utils::network::openssl_hostname_and_sni(target_hostname, sni_override);
        Self { hostname, use_sni }
    }
}

/// Completes the TLS handshake the server agreed to and returns what it sends
/// unprompted. The probe sends nothing inside TLS and SMTP, IMAP and POP3
/// servers say nothing first after STARTTLS, so any data answers the injected
/// command.
pub(super) async fn unsolicited_reply(
    stream: TcpStream,
    server_name: &TlsServerName,
) -> Result<Option<String>> {
    let stream = crate::utils::network::into_blocking_std_stream(stream, REPLY_WAIT)?;
    let TlsServerName { hostname, use_sni } = server_name.clone();
    let task = crate::utils::task::spawn_blocking_with_current_span(move || {
        read_after_handshake(stream, &hostname, use_sni)
    });
    crate::utils::task::await_blocking_task(task, "STARTTLS injection TLS stage").await
}

fn read_after_handshake(
    stream: std::net::TcpStream,
    hostname: &str,
    use_sni: bool,
) -> Result<Option<String>> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    // Certificate validity does not affect command buffering.
    builder.set_verify(SslVerifyMode::NONE);
    // Mail servers often offer only legacy suites; a local policy refusal
    // would leave the injected command unread.
    crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
    let mut tls = builder
        .build()
        .configure()?
        .use_server_name_indication(use_sni)
        .connect(hostname, stream)?;
    let mut reply = [0u8; 512];
    match tls.read(&mut reply) {
        Ok(read) => Ok((read > 0).then(|| String::from_utf8_lossy(&reply[..read]).into_owned())),
        // A reset may have cut the reply short: no verdict.
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            Err(error.into())
        }
        Err(error) => {
            // A read timeout or close: the server did not answer anything.
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.starttls_injection.tls_reply.none", error_kind = ?error.kind(), "No reply inside TLS after STARTTLS");
            Ok(None)
        }
    }
}

/// Verdict for the TLS stage: a reply means the injected command ran. A
/// reset is returned as the error, for the probe to run again while the
/// backend throttles (see `crate::utils::backend_pacer`).
pub(super) fn verdict(reply: Result<Option<String>>) -> Result<StarttlsInjectionStatus> {
    match reply {
        Ok(Some(_)) => Ok(StarttlsInjectionStatus::Vulnerable),
        Ok(None) => Ok(StarttlsInjectionStatus::NotVulnerable),
        Err(error) if crate::utils::backend_pacer::is_connection_reset(&error) => Err(error),
        Err(error) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.starttls_injection.tls_handshake.failed", error_code = error.observability_code(), "TLS handshake after STARTTLS failed");
            Ok(StarttlsInjectionStatus::Inconclusive)
        }
    }
}
