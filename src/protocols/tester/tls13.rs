use super::ProtocolProbeOutcome;
use crate::Result;
use crate::utils::mtls::MtlsConfig;
use std::sync::Arc;
use tokio_rustls::TlsConnector;

pub(super) fn connector(mtls_config: Option<&MtlsConfig>) -> Result<TlsConnector> {
    if let Some(mtls_config) = mtls_config {
        return mtls_config.build_tls_connector();
    }

    // The scanner must detect TLS 1.3 support regardless of certificate
    // validity; certificate trust is assessed separately. The post-quantum
    // groups are offered too: a server accepting only X25519MLKEM768 refuses
    // a classical-only hello with handshake_failure, which would read as
    // "TLS 1.3 not supported".
    Ok(TlsConnector::from(Arc::new(
        crate::utils::insecure_tls::insecure_post_quantum_client_config()?,
    )))
}

pub(super) fn classify_negotiated_version(
    negotiated: Option<rustls::ProtocolVersion>,
) -> ProtocolProbeOutcome {
    // The connector advertises both TLS 1.3 and TLS 1.2, so success alone is
    // not enough to prove TLS 1.3 support.
    if negotiated == Some(rustls::ProtocolVersion::TLSv1_3) {
        ProtocolProbeOutcome::Supported
    } else {
        ProtocolProbeOutcome::NotSupported
    }
}

/// Classify a failed TLS 1.3 probe handshake.
///
/// The probe offers every TLS 1.3 suite, the classical and post-quantum
/// groups (key share for the first classical one only), plus TLS 1.2
/// as a fallback. A server that answers with a `handshake_failure`,
/// `protocol_version` or `insufficient_security` alert therefore refused
/// TLS 1.3 outright (e.g. a TLS 1.0-only or RC4-only server), which is a
/// definite "not supported" — the same verdict an alert yields in the legacy
/// probes. Transport failures and local errors stay inconclusive.
pub(super) fn classify_handshake_error(error: &std::io::Error) -> ProtocolProbeOutcome {
    use rustls::AlertDescription;

    if super::is_handshake_refusal(error) {
        return ProtocolProbeOutcome::Reset;
    }
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::AlertReceived(
            AlertDescription::HandshakeFailure
            | AlertDescription::ProtocolVersion
            | AlertDescription::InsufficientSecurity,
        )) => ProtocolProbeOutcome::NotSupported,
        _ => ProtocolProbeOutcome::Inconclusive,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_alerts_are_not_supported_and_other_errors_inconclusive() {
        use rustls::AlertDescription;

        for alert in [
            AlertDescription::HandshakeFailure,
            AlertDescription::ProtocolVersion,
            AlertDescription::InsufficientSecurity,
        ] {
            let error = std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(alert),
            );
            assert_eq!(
                classify_handshake_error(&error),
                ProtocolProbeOutcome::NotSupported
            );
        }

        let other_alert = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(AlertDescription::InternalError),
        );
        assert_eq!(
            classify_handshake_error(&other_alert),
            ProtocolProbeOutcome::Inconclusive
        );
        // A reset is handed to the probe's reset handling (see
        // `settle_resets`), which reads it as inconclusive.
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(
            classify_handshake_error(&reset),
            ProtocolProbeOutcome::Reset
        );
    }

    #[test]
    fn classifies_tls13_as_supported() {
        assert_eq!(
            classify_negotiated_version(Some(rustls::ProtocolVersion::TLSv1_3)),
            ProtocolProbeOutcome::Supported
        );
    }

    #[test]
    fn classifies_other_negotiated_versions_as_not_supported() {
        assert_eq!(
            classify_negotiated_version(Some(rustls::ProtocolVersion::TLSv1_2)),
            ProtocolProbeOutcome::NotSupported
        );
        assert_eq!(
            classify_negotiated_version(None),
            ProtocolProbeOutcome::NotSupported
        );
    }
}
