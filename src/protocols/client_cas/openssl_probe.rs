// Client certificate request capture through an OpenSSL handshake. TLS 1.3
// encrypts the CertificateRequest, so the raw TLS 1.2 parser cannot see it;
// OpenSSL calls the client certificate callback when one arrives and exposes
// the requested CA names (certificate_authorities in TLS 1.3).

use super::CertificateRequestScan;
use crate::utils::socket_options;
use foreign_types_shared::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl::ex_data::Index;
use openssl::ssl::{Ssl, SslConnector, SslMethod, SslRef, SslStream, SslVerifyMode};
use openssl::stack::StackRef;
use openssl::x509::{X509Name, X509NameRef};
use std::os::raw::c_int;
use std::sync::OnceLock;
use std::time::Duration;

type ClientCertCallback = extern "C" fn(
    *mut openssl_sys::SSL,
    *mut *mut openssl_sys::X509,
    *mut *mut openssl_sys::EVP_PKEY,
) -> c_int;

unsafe extern "C" {
    fn SSL_CTX_set_client_cert_cb(ctx: *mut openssl_sys::SSL_CTX, cb: ClientCertCallback);
    fn SSL_get_client_CA_list(ssl: *const openssl_sys::SSL)
    -> *mut openssl_sys::stack_st_X509_NAME;
}

/// What the client certificate callback saw: `Some` once the server asked for
/// a certificate, with the DER of each CA name it listed.
type CapturedRequest = Option<Result<Vec<Vec<u8>>, ErrorStack>>;

static CAPTURE_INDEX: OnceLock<Index<Ssl, CapturedRequest>> = OnceLock::new();

fn capture_index() -> Result<Index<Ssl, CapturedRequest>, ErrorStack> {
    if let Some(index) = CAPTURE_INDEX.get() {
        return Ok(*index);
    }
    let index = Ssl::new_ex_index()?;
    Ok(*CAPTURE_INDEX.get_or_init(|| index))
}

fn requested_ca_names(ssl: &SslRef) -> Result<Vec<Vec<u8>>, ErrorStack> {
    // SAFETY: `ssl` is the live handshake object OpenSSL passed to the callback.
    let names = unsafe { SSL_get_client_CA_list(ssl.as_ptr()) };
    if names.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: a non-null list stays owned by `ssl` for the callback's duration.
    let names: &StackRef<X509Name> = unsafe { StackRef::from_ptr(names) };
    names.iter().map(X509NameRef::to_der).collect()
}

/// Records the server's certificate request and sends no client certificate.
extern "C" fn record_certificate_request(
    ssl: *mut openssl_sys::SSL,
    _x509: *mut *mut openssl_sys::X509,
    _pkey: *mut *mut openssl_sys::EVP_PKEY,
) -> c_int {
    // SAFETY: OpenSSL passes the handshake object it is driving.
    let ssl = unsafe { SslRef::from_ptr_mut(ssl) };
    let cas = requested_ca_names(ssl);
    if let Some(index) = CAPTURE_INDEX.get()
        && let Some(captured) = ssl.ex_data_mut(*index)
    {
        *captured = Some(cas);
    }
    0
}

/// How long to wait, after a TLS 1.3 handshake that answered a
/// CertificateRequest with no certificate, for the server's verdict: the
/// server checks the client's (empty) Certificate only after the client
/// finished, so a refusal arrives as an alert after `connect` returns.
const POST_HANDSHAKE_VERDICT_WAIT: Duration = Duration::from_secs(2);

/// OpenSSL reports a received alert as reason `SSL_AD_REASON_OFFSET` (1000)
/// plus the alert description.
const SSL_AD_REASON_OFFSET: i32 = 1000;

/// Run an OpenSSL handshake (any version the server speaks) on `stream` without a client
/// certificate. `RequestedDer` when the server sent a CertificateRequest
/// (with whether it then refused the handshake with a fatal alert),
/// `NotRequested` when the handshake completed without one, and `Incomplete`
/// when it failed before either was known.
pub(super) fn probe_certificate_request(
    stream: tokio::net::TcpStream,
    sni: Option<&str>,
    io_timeout: Duration,
) -> crate::Result<CertificateRequestScan> {
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    socket_options::set_read_timeout(&stream, Some(io_timeout))?;
    socket_options::set_write_timeout(&stream, Some(io_timeout))?;
    let index = capture_index()?;
    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    builder.set_verify(SslVerifyMode::NONE);
    // The raw probe is TLS 1.2, so this fallback also serves TLS 1.0/1.1-only
    // and legacy-suite servers, which OpenSSL's default policy would refuse.
    crate::utils::legacy_openssl::accept_legacy_servers(&mut builder)?;
    // SAFETY: the context is live and the callback matches OpenSSL's signature.
    unsafe { SSL_CTX_set_client_cert_cb(builder.as_ptr(), record_certificate_request) };
    let connector = builder.build();
    let mut config = connector.configure()?;
    config.set_verify_hostname(false);
    config.set_use_server_name_indication(sni.is_some());
    let mut ssl = config.into_ssl(sni.unwrap_or("localhost"))?;
    ssl.set_ex_data(index, None);
    // OpenSSL runs the callback while it processes the CertificateRequest,
    // before the handshake completes, so a completed handshake is definitive.
    let mut tls = SslStream::new(ssl, stream)?;
    let connected = tls.connect();
    let Some(Some(names)) = tls.ssl().ex_data(index).cloned() else {
        return Ok(match connected {
            Ok(()) => CertificateRequestScan::NotRequested,
            Err(error) => log_handshake_failure(&error),
        });
    };
    let refused = match connected {
        Err(error) => refused_by_alert(&error).then_some(true),
        Ok(()) if tls.ssl().version2() == Some(openssl::ssl::SslVersion::TLS1_3) => {
            socket_options::set_read_timeout(
                tls.get_ref(),
                Some(POST_HANDSHAKE_VERDICT_WAIT.min(io_timeout)),
            )?;
            let mut byte = [0u8; 1];
            post_handshake_refusal(&tls.ssl_read(&mut byte))
        }
        Ok(()) => Some(false),
    };
    Ok(CertificateRequestScan::RequestedDer {
        names,
        refused_without_certificate: refused,
    })
}

/// Whether a TLS 1.3 server refused the client after the handshake
/// completed: a fatal alert refuses it, and data or silence until the read
/// timeout accepts it. A close or reset says neither, so the mode stays
/// unknown (AGENTS.md, client authentication decision).
fn post_handshake_refusal(
    answer: &std::result::Result<usize, openssl::ssl::Error>,
) -> Option<bool> {
    match answer {
        Err(error) if refused_by_alert(error) => Some(true),
        Err(error) if !read_timed_out(error) => None,
        _ => Some(false),
    }
}

/// Whether a read ended on its timeout: `EAGAIN`, which OpenSSL reads as a
/// retry, on Unix kernels; `WSAETIMEDOUT`, an I/O error, on Windows.
fn read_timed_out(error: &openssl::ssl::Error) -> bool {
    error.code() == openssl::ssl::ErrorCode::WANT_READ
        || error
            .io_error()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
}

fn log_handshake_failure(error: &openssl::ssl::Error) -> CertificateRequestScan {
    #[rustfmt::skip]
    tracing::debug!(event_name = "client_cas.openssl.handshake_failed", ssl_error_code = error.code().as_raw(), outcome = "incomplete", "Client CA OpenSSL handshake did not complete");
    CertificateRequestScan::Incomplete
}

/// Whether the server ended the connection with an alert (it refuses a
/// client without a certificate); a reset, close or timeout is not one.
fn refused_by_alert(error: &openssl::ssl::Error) -> bool {
    let alert = error.ssl_error().and_then(|stack| {
        stack
            .errors()
            .iter()
            .map(openssl::error::Error::reason_code)
            .find(|reason| *reason > SSL_AD_REASON_OFFSET)
    });
    #[rustfmt::skip]
    tracing::debug!(event_name = "client_cas.openssl.refusal", ssl_error_code = error.code().as_raw(), alert = alert.map(|reason| reason - SSL_AD_REASON_OFFSET), "Client CA probe read the server's answer to a handshake without a client certificate");
    alert.is_some()
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "openssl_probe_tests.rs"]
mod tests;
