// OpenSSL handshake that reads the SCTs a server delivers outside the
// certificate on any TLS version.
//
// The raw TLS 1.2 server-flight probe cannot reach TLS 1.3-only servers, and
// in TLS 1.3 the `signed_certificate_timestamp` and `status_request` answers
// travel inside the encrypted Certificate message (RFC 8446 §4.4.2). This
// probe offers both extensions on an OpenSSL connection and keeps the SCT
// list the server returns in its ServerHello (TLS 1.2) or leaf
// CertificateEntry (TLS 1.3), plus the stapled OCSP response. The extension
// is read through a custom-extension callback rather than OpenSSL's CT API:
// `SSL_get0_peer_scts` returns nothing at all when a stapled OCSP response
// lacks an SCT extension (OpenSSL 3.6), which would hide TLS-extension SCTs.

use crate::Result;
use crate::certificates::legacy_fetch::SctCarriers;
use crate::utils::network::Target;
use openssl::ssl::{
    ConnectConfiguration, ExtensionContext, SslAlert, SslConnector, SslMethod, SslRef,
    SslVerifyMode, StatusType,
};
use openssl::x509::X509Ref;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// RFC 6962 `signed_certificate_timestamp` TLS extension.
const SIGNED_CERTIFICATE_TIMESTAMP: u16 = 0x0012;

/// The SCT list the server returned, shared with the parse callback.
type ReceivedScts = Arc<Mutex<Option<Vec<u8>>>>;

/// Connection settings of the OpenSSL SCT probe (the scan's SNI, STARTTLS
/// and, through the shared connector, proxy settings).
#[derive(Debug, Clone)]
pub(crate) struct SctProbe {
    pub target: Target,
    /// SNI override (`--sni-name`); `None` sends the target hostname.
    pub sni: Option<String>,
    pub starttls: Option<crate::starttls::StarttlsProtocol>,
    pub starttls_hostname: Option<String>,
    pub starttls_server_mode: bool,
    pub timeout: Duration,
}

impl SctProbe {
    /// The SCT carriers of one OpenSSL handshake offering
    /// `signed_certificate_timestamp` and `status_request`: the SCT list of
    /// the ServerHello (TLS 1.2) or leaf CertificateEntry (TLS 1.3), and the
    /// stapled OCSP response.
    pub(crate) async fn run(&self) -> Result<SctCarriers> {
        let addr = self
            .target
            .socket_addrs()
            .first()
            .copied()
            .ok_or(crate::TlsError::NoSocketAddresses)?;
        let starttls_hostname = self
            .starttls_hostname
            .clone()
            .unwrap_or_else(|| self.target.hostname.clone());
        let stream = crate::utils::network::connect_with_starttls(
            addr,
            self.timeout,
            self.starttls,
            &starttls_hostname,
            self.starttls_server_mode,
        )
        .await?;
        let std_stream = crate::utils::network::into_blocking_std_stream(stream, self.timeout)?;
        let (hostname, use_sni) = crate::utils::network::openssl_hostname_and_sni(
            &self.target.hostname,
            self.sni.as_deref(),
        );
        let task =
            crate::utils::task::spawn_blocking_with_current_span(move || -> Result<SctCarriers> {
                let received = ReceivedScts::default();
                let mut ssl = sct_configuration(received.clone())?
                    .use_server_name_indication(use_sni)
                    .into_ssl(&hostname)?;
                ssl.set_status_type(StatusType::OCSP)?;
                let stream = ssl.connect(std_stream)?;
                let tls_extension = received
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                Ok(SctCarriers {
                    tls_extension,
                    ocsp_response: stream.ssl().ocsp_status().map(<[u8]>::to_vec),
                })
            });
        task.await.map_err(task_failed)?
    }
}

fn task_failed(error: tokio::task::JoinError) -> crate::TlsError {
    crate::TlsError::Other(format!("SCT probe task failed: {error}"))
}

/// A connection configuration offering `signed_certificate_timestamp` whose
/// parse callback stores the SCT list of the ServerHello or the leaf
/// CertificateEntry.
fn sct_configuration(received: ReceivedScts) -> Result<ConnectConfiguration> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    // SCT delivery is judged on its own; certificate trust is the validator's
    // job and a verifying connector would stop at bad certificates.
    builder.set_verify(SslVerifyMode::NONE);
    builder
        .add_custom_ext(
            SIGNED_CERTIFICATE_TIMESTAMP,
            ExtensionContext::CLIENT_HELLO
                | ExtensionContext::TLS1_2_SERVER_HELLO
                | ExtensionContext::TLS1_3_CERTIFICATE,
            offer_sct_extension,
            move |_, _, data, certificate| {
                store_leaf_scts(&received, data, certificate);
                Ok(())
            },
        )
        .and_then(|()| builder.build().configure())
        .map_err(Into::into)
}

/// Offer the extension (empty) in the ClientHello only.
fn offer_sct_extension(
    _: &mut SslRef,
    context: ExtensionContext,
    _: Option<(usize, &X509Ref)>,
) -> std::result::Result<Option<Vec<u8>>, SslAlert> {
    Ok(context
        .contains(ExtensionContext::CLIENT_HELLO)
        .then(Vec::new))
}

/// Keep the SCT list of the ServerHello (no certificate) or of the leaf
/// CertificateEntry (index 0); SCTs of intermediates are not the leaf's.
fn store_leaf_scts(received: &ReceivedScts, data: &[u8], certificate: Option<(usize, &X509Ref)>) {
    if matches!(certificate, None | Some((0, _))) {
        *received.lock().unwrap_or_else(PoisonError::into_inner) = Some(data.to_vec());
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "sct_probe_tests.rs"]
mod tests;
