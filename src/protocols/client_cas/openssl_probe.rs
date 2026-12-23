// Client certificate request capture through an OpenSSL handshake. TLS 1.3
// encrypts the CertificateRequest, so the raw TLS 1.2 parser cannot see it;
// OpenSSL calls the client certificate callback when one arrives and exposes
// the requested CA names (certificate_authorities in TLS 1.3).

use super::CertificateRequestScan;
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

/// Run an OpenSSL handshake (any version the server speaks) on `stream` without a client
/// certificate. `Requested` when the server sent a CertificateRequest,
/// `NotRequested` when the handshake completed without one, and `Incomplete`
/// when it failed before either was known.
pub(super) fn probe_certificate_request(
    stream: tokio::net::TcpStream,
    sni: Option<&str>,
    io_timeout: Duration,
) -> crate::Result<CertificateRequestScan> {
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(io_timeout))?;
    stream.set_write_timeout(Some(io_timeout))?;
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
    let otherwise = match tls.connect() {
        Ok(()) => CertificateRequestScan::NotRequested,
        Err(error) => log_handshake_failure(&error),
    };
    Ok(scan_from_capture(tls.ssl(), index, otherwise))
}

fn log_handshake_failure(error: &openssl::ssl::Error) -> CertificateRequestScan {
    #[rustfmt::skip]
    tracing::debug!(event_name = "client_cas.openssl.handshake_failed", ssl_error_code = error.code().as_raw(), outcome = "incomplete", "Client CA OpenSSL handshake did not complete");
    CertificateRequestScan::Incomplete
}

fn scan_from_capture(
    ssl: &SslRef,
    index: Index<Ssl, CapturedRequest>,
    otherwise: CertificateRequestScan,
) -> CertificateRequestScan {
    match ssl.ex_data(index) {
        Some(Some(names)) => CertificateRequestScan::RequestedDer(names.clone()),
        _ => otherwise,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "openssl_probe_tests.rs"]
mod tests;
