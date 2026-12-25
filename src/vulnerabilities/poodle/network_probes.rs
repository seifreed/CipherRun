// Network probing for POODLE vulnerability detection
//
// Handles the SSL 3.0 and CBC prerequisite checks, the CBC family discovery
// and the crafted encrypted records of the padding-oracle checks (see
// `encrypted_probe.rs`).

use crate::Result;
use crate::utils::network::Target;
use std::time::Duration;

use super::cbc_suites::{CbcFamily, CbcProtocol};
use super::encrypted_probe::RecordObservation;
use super::record_builder::CraftedRecord;

/// Per-scan connection parameters every POODLE probe honours.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ProbeOptions<'a> {
    pub(super) starttls: Option<crate::starttls::StarttlsProtocol>,
    pub(super) starttls_hostname: Option<&'a str>,
    pub(super) starttls_server_mode: bool,
    /// SNI override (`--sni-name`); `None` derives it from the target hostname.
    pub(super) sni_hostname: Option<&'a str>,
    /// Versions the protocol scan found refused; an unanswered CBC support
    /// probe in one of them is a refusal.
    pub(super) refused_protocols: &'a [crate::protocols::Protocol],
}

/// Network boundary for POODLE probing. Keeping these operations behind one
/// seam lets the detector's decision paths run against deterministic responses.
#[async_trait::async_trait]
pub(super) trait ProbeBackend: Send + Sync {
    async fn ssl3_supported(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>>;

    async fn supports_cbc_ciphers(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>>;

    /// The family of the CBC suite the server picks over `protocol` when
    /// offered every suite outside `excluded`; `Ok(None)` when it refuses.
    async fn accepted_cbc_family(
        &self,
        target: &Target,
        protocol: CbcProtocol,
        excluded: &[CbcFamily],
        options: ProbeOptions<'_>,
    ) -> Result<Option<CbcFamily>>;

    /// Send one crafted encrypted CBC record and observe the reaction for
    /// up to `window`; `Ok(None)` when no suite of `family` was negotiated.
    async fn crafted_record_reaction(
        &self,
        target: &Target,
        record: CraftedRecord,
        family: CbcFamily,
        options: ProbeOptions<'_>,
        window: Duration,
    ) -> Result<Option<RecordObservation>>;
}

pub(super) struct NetworkProbeBackend;

#[async_trait::async_trait]
impl ProbeBackend for NetworkProbeBackend {
    async fn ssl3_supported(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        let protocol = crate::protocols::ProtocolTester::new(target.clone())
            .with_connect_timeout(Duration::from_secs(5))
            .with_read_timeout(Duration::from_secs(5))
            .with_starttls(options.starttls)
            .with_starttls_server_mode(options.starttls_server_mode)
            .with_starttls_hostname(options.starttls_hostname.map(str::to_owned))
            .with_sni(options.sni_hostname.map(str::to_owned))
            .test_protocol(crate::protocols::Protocol::SSLv3)
            .await?;

        Ok(if protocol.supported {
            Some(true)
        } else if protocol.inconclusive {
            None
        } else {
            Some(false)
        })
    }

    async fn supports_cbc_ciphers(
        &self,
        target: &Target,
        options: ProbeOptions<'_>,
    ) -> Result<Option<bool>> {
        supports_cbc_ciphers(target, options).await
    }

    async fn accepted_cbc_family(
        &self,
        target: &Target,
        protocol: CbcProtocol,
        excluded: &[CbcFamily],
        options: ProbeOptions<'_>,
    ) -> Result<Option<CbcFamily>> {
        super::encrypted_probe::accepted_family(target, protocol, excluded, options).await
    }

    async fn crafted_record_reaction(
        &self,
        target: &Target,
        record: CraftedRecord,
        family: CbcFamily,
        options: ProbeOptions<'_>,
        window: Duration,
    ) -> Result<Option<RecordObservation>> {
        super::encrypted_probe::crafted_record_reaction(target, record, family, options, window)
            .await
    }
}

/// Check if server supports CBC cipher suites
pub(super) async fn supports_cbc_ciphers(
    target: &Target,
    options: ProbeOptions<'_>,
) -> Result<Option<bool>> {
    use crate::vulnerabilities::cipher_probe::{
        CBC_SUITES, CipherProbeOptions, CipherProbeStatus, probe_any_suite,
    };
    // Raw wire-ID probe: an OpenSSL handshake cannot offer 3DES and reported
    // 3DES-only servers as not supporting CBC.
    let status = probe_any_suite(
        target,
        CBC_SUITES,
        &[
            crate::protocols::Protocol::TLS12,
            crate::protocols::Protocol::TLS11,
            crate::protocols::Protocol::TLS10,
        ],
        CipherProbeOptions {
            starttls: options.starttls,
            sni_override: options.sni_hostname,
            starttls_hostname: options.starttls_hostname,
            starttls_server_mode: options.starttls_server_mode,
            refused_protocols: options.refused_protocols,
        },
    )
    .await;
    Ok(match status {
        CipherProbeStatus::Supported => Some(true),
        CipherProbeStatus::NotSupported => Some(false),
        CipherProbeStatus::Inconclusive => None,
    })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::CONTENT_TYPE_ALERT;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn cbc_support_probe_maps_alerts_to_unsupported_and_closed_port_to_unknown() {
        // A server that rejects every CBC ClientHello (two per protocol) with a
        // handshake_failure alert does not support CBC.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut header = [0; 5];
                socket.read_exact(&mut header).await.unwrap();
                let mut client_hello =
                    vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                socket.read_exact(&mut client_hello).await.unwrap();
                socket
                    .write_all(&[CONTENT_TYPE_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                    .await
                    .unwrap();
            }
        });
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();
        assert_eq!(
            supports_cbc_ciphers(&target, ProbeOptions::default())
                .await
                .unwrap(),
            Some(false)
        );
        server.await.unwrap();

        // A server that answers with a ServerHello accepted a CBC suite.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            let mut client_hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            socket.read_exact(&mut client_hello).await.unwrap();
            // ServerHello body: version, random, empty session id, 0x002f
            // (offered in the first CBC hello), null compression.
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[0; 32]);
            body.extend_from_slice(&[0x00, 0x00, 0x2f, 0x00]);
            let mut record = vec![0x16, 0x03, 0x03, 0x00, (body.len() + 4) as u8, 0x02, 0x00];
            record.extend_from_slice(&(body.len() as u16).to_be_bytes());
            record.extend_from_slice(&body);
            socket.write_all(&record).await.unwrap();
        });
        let target =
            Target::with_ips("localhost".to_string(), address.port(), vec![address.ip()]).unwrap();
        assert_eq!(
            supports_cbc_ciphers(&target, ProbeOptions::default())
                .await
                .unwrap(),
            Some(true)
        );
        server.await.unwrap();

        // No listener: the probe cannot tell, so CBC support stays unknown.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let closed = Target::with_ips(
            "localhost".to_string(),
            port,
            vec!["127.0.0.1".parse().unwrap()],
        )
        .unwrap();
        assert_eq!(
            supports_cbc_ciphers(&closed, ProbeOptions::default())
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn an_unanswered_cbc_support_probe_in_a_refused_protocol_is_a_refusal() {
        // Regression: a TLS 1.2-only server that closes TLS 1.0/1.1 hellos
        // left Zombie POODLE, GOLDENDOODLE, Sleeping POODLE and 0-Length
        // inconclusive under -U ("CBC cipher support probe inconclusive")
        // although the protocol scan had found both versions refused.
        use crate::protocols::Protocol;
        let addr = crate::vulnerabilities::test_support::spawn_legacy_version_closer().await;
        let target =
            Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).unwrap();
        assert_eq!(
            supports_cbc_ciphers(&target, ProbeOptions::default())
                .await
                .unwrap(),
            None
        );
        let options = ProbeOptions {
            refused_protocols: &[Protocol::TLS11, Protocol::TLS10],
            ..ProbeOptions::default()
        };
        assert_eq!(
            supports_cbc_ciphers(&target, options).await.unwrap(),
            Some(false)
        );
        let tester = crate::vulnerabilities::poodle::PoodleTester::new(&target)
            .with_refused_protocols(vec![Protocol::TLS11, Protocol::TLS10]);
        assert_eq!(
            tester.probe_options().refused_protocols,
            [Protocol::TLS11, Protocol::TLS10]
        );
    }

    #[tokio::test]
    async fn cbc_probes_send_sni_override() {
        use crate::vulnerabilities::test_support::{sni_capture_target, spawn_sni_capture};

        let options = ProbeOptions {
            sni_hostname: Some("vhost.example.test"),
            ..ProbeOptions::default()
        };
        let (addr, captured) = spawn_sni_capture().await;
        let outcome = NetworkProbeBackend
            .accepted_cbc_family(&sni_capture_target(addr), CbcProtocol::Tls12, &[], options)
            .await
            .expect("probe should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
        assert_eq!(outcome, None, "a closed connection refuses the suites");

        let (addr, captured) = spawn_sni_capture().await;
        supports_cbc_ciphers(&sni_capture_target(addr), options)
            .await
            .expect("probe should complete");
        assert_eq!(
            captured
                .await
                .expect("capture task should finish")
                .as_deref(),
            Some("vhost.example.test")
        );
    }
}
