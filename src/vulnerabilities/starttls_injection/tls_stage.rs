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

/// Completes the TLS handshake the server agreed to and returns what it sends
/// unprompted. The probe sends nothing inside TLS and SMTP, IMAP and POP3
/// servers say nothing first after STARTTLS, so any data answers the injected
/// command.
pub(super) async fn unsolicited_reply(stream: TcpStream, hostname: &str) -> Result<Option<String>> {
    let stream = crate::utils::network::into_blocking_std_stream(stream, REPLY_WAIT)?;
    let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(hostname, None);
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
    let mut tls = builder
        .build()
        .configure()?
        .use_server_name_indication(use_sni)
        .connect(hostname, stream)?;
    let mut reply = [0u8; 512];
    match tls.read(&mut reply) {
        Ok(read) => Ok((read > 0).then(|| String::from_utf8_lossy(&reply[..read]).into_owned())),
        Err(error) => {
            // A read timeout or close: the server did not answer anything.
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.starttls_injection.tls_reply.none", error_kind = ?error.kind(), "No reply inside TLS after STARTTLS");
            Ok(None)
        }
    }
}

/// Verdict for the TLS stage: a reply means the injected command ran.
pub(super) fn verdict(reply: Result<Option<String>>) -> StarttlsInjectionStatus {
    match reply {
        Ok(Some(_)) => StarttlsInjectionStatus::Vulnerable,
        Ok(None) => StarttlsInjectionStatus::NotVulnerable,
        Err(error) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "vulnerability.starttls_injection.tls_handshake.failed", error_code = error.observability_code(), "TLS handshake after STARTTLS failed");
            StarttlsInjectionStatus::Inconclusive
        }
    }
}
