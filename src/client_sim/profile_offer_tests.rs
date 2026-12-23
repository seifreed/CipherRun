//! Every bundled profile simulated through rustls offers exactly what its
//! captured ClientHello offers, restricted to what rustls implements: no
//! version, suite or group the client never sent, and none it sent dropped.

use super::ClientSimulator;
use crate::data::client_data::{ClientProfile, client_db};
use crate::fingerprint::client_hello_capture::ClientHelloCapture;
use std::sync::Arc;

const SUPPORTED_VERSIONS: u16 = 0x002b;
const RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a
}

/// Versions a hello offers: its `supported_versions` list, or else its
/// `client_version`, restricted to TLS 1.2 and 1.3 (TLS 1.3 drafts are not
/// TLS 1.3).
fn offered_versions(hello: &ClientHelloCapture) -> Vec<u16> {
    let versions = match hello
        .extensions
        .iter()
        .find(|extension| extension.extension_type == SUPPORTED_VERSIONS)
    {
        Some(extension) => extension.data[1..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .collect(),
        None => vec![hello.version],
    };
    let mut versions: Vec<u16> = versions
        .into_iter()
        .filter(|version| matches!(version, 0x0303 | 0x0304))
        .collect();
    versions.sort_unstable();
    versions
}

fn offered_groups(hello: &ClientHelloCapture) -> Vec<u16> {
    hello
        .get_supported_groups()
        .expect("supported_groups should parse")
        .into_iter()
        .filter(|group| !is_grease(*group))
        .collect()
}

/// TLS 1.3 suites, then TLS 1.2 suites, each in offer order.
fn by_version(suites: &[u16]) -> (Vec<u16>, Vec<u16>) {
    suites
        .iter()
        .partition(|suite| (0x1301..=0x1305).contains(*suite))
}

/// The ClientHello rustls sends for `client`.
fn rustls_hello(client: &ClientProfile) -> ClientHelloCapture {
    let simulator = ClientSimulator::new(Target {
        hostname: "example.com".to_string(),
        port: 443,
        ip_addresses: Vec::new(),
    });
    let config = simulator
        .build_client_config(client)
        .expect("profile config should build");
    let name = rustls_pki_types::ServerName::try_from("example.com").expect("server name");
    let mut connection =
        rustls::ClientConnection::new(Arc::new(config), name).expect("connection should start");
    let mut record = Vec::new();
    connection
        .write_tls(&mut record)
        .expect("ClientHello should be written");
    ClientHelloCapture::parse(&record).expect("rustls ClientHello should parse")
}

use crate::utils::network::Target;

#[test]
fn every_profile_offers_its_captured_versions_suites_and_groups() {
    let provider = super::super::profile_crypto::simulator_crypto_provider();
    let rustls_suites: Vec<u16> = provider
        .cipher_suites
        .iter()
        .map(|suite| u16::from(suite.suite()))
        .collect();
    let rustls_groups: Vec<u16> = provider
        .kx_groups
        .iter()
        .map(|group| u16::from(group.name()))
        .collect();
    let db = client_db().expect("client database");
    let mut checked = 0;
    let mut replayed = Vec::new();
    for id in db
        .compatibility_profiles()
        .into_iter()
        .map(|profile| profile.id)
    {
        let client = db.get_by_id(&id).expect("profile by id");
        let Some(capture) = client
            .handshake_bytes
            .as_deref()
            .filter(|capture| capture.starts_with("16"))
        else {
            continue;
        };
        let captured =
            ClientHelloCapture::parse(&hex::decode(capture).expect("capture hex")).expect(&id);
        let versions = offered_versions(&captured);
        let tls13 = versions.contains(&0x0304);
        let suites: Vec<u16> = captured
            .cipher_suites
            .iter()
            .copied()
            .filter(|suite| rustls_suites.contains(suite))
            .filter(|suite| tls13 || !(0x1301..=0x1303).contains(suite))
            .collect();
        let groups: Vec<u16> = offered_groups(&captured)
            .into_iter()
            .filter(|group| rustls_groups.contains(group))
            .collect();

        if let Some(reason) = ClientSimulator::rustls_unusable_reason(client) {
            // Only a client rustls cannot imitate goes straight to its capture.
            assert!(
                versions.is_empty() || suites.is_empty() || groups.is_empty(),
                "{id}: {reason}"
            );
            replayed.push(id);
            continue;
        }

        let offered = rustls_hello(client);
        assert_eq!(offered_versions(&offered), versions, "{id}: versions");
        let offered_suites: Vec<u16> = offered
            .cipher_suites
            .iter()
            .copied()
            .filter(|suite| *suite != RENEGOTIATION_INFO_SCSV)
            .collect();
        // A server picks among the suites of the version it negotiates, so
        // only the order within each version matters (Go lists TLS 1.3 last).
        assert_eq!(
            by_version(&offered_suites),
            by_version(&suites),
            "{id}: cipher suites"
        );
        assert_eq!(offered_groups(&offered), groups, "{id}: groups");
        checked += 1;
    }
    assert!(checked > 50, "only {checked} profiles checked");
    for cbc_only in ["safari_5_ios511", "chrome_30_win7", "opera_17_win7"] {
        assert!(replayed.iter().any(|id| id == cbc_only), "{cbc_only}");
    }
}
