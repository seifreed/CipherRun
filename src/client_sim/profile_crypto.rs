// Client simulation - per-profile cipher suite and group preferences

//! Build a rustls crypto provider that offers a client profile's cipher suites
//! and key-exchange groups in that client's preference order.
//!
//! Servers that honour the client's preference (most TLS 1.3 deployments, and
//! TLS 1.2 servers without server-side ordering) pick the first mutually
//! supported suite from the ClientHello. Offering rustls' default order for
//! every profile therefore reported e.g. TLS_AES_256_GCM_SHA384 for Chrome,
//! which lists TLS_AES_128_GCM_SHA256 first and negotiates it in practice.
//! Only suites/groups rustls implements can be offered, and never one the
//! client does not offer: a profile sharing no suite or group with rustls
//! (Safari 5-8 offer only CBC suites) is simulated by replaying its captured
//! ClientHello instead, as SSL Labs and testssl.sh do.

use super::profile_alpn::{Reader, client_hello_extension};
use crate::data::client_data::ClientProfile;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{CipherSuite, NamedGroup, SignatureScheme, SupportedCipherSuite};

const SIGNATURE_ALGORITHMS_EXTENSION: u16 = 0x000d;

/// Profile cipher names (IANA for TLS 1.3, OpenSSL for TLS 1.2) of the suites
/// rustls implements.
const SUITE_NAMES: &[(CipherSuite, &str)] = &[
    (
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        "TLS_AES_128_GCM_SHA256",
    ),
    (
        CipherSuite::TLS13_AES_256_GCM_SHA384,
        "TLS_AES_256_GCM_SHA384",
    ),
    (
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        "TLS_CHACHA20_POLY1305_SHA256",
    ),
    (
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        "ECDHE-ECDSA-AES128-GCM-SHA256",
    ),
    (
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        "ECDHE-ECDSA-AES256-GCM-SHA384",
    ),
    (
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        "ECDHE-ECDSA-CHACHA20-POLY1305",
    ),
    (
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        "ECDHE-RSA-AES128-GCM-SHA256",
    ),
    (
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        "ECDHE-RSA-AES256-GCM-SHA384",
    ),
    (
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        "ECDHE-RSA-CHACHA20-POLY1305",
    ),
];

fn group_for_curve(curve: &str) -> Option<NamedGroup> {
    match curve.to_ascii_lowercase().as_str() {
        "x25519" => Some(NamedGroup::X25519),
        "prime256v1" | "secp256r1" => Some(NamedGroup::secp256r1),
        "secp384r1" => Some(NamedGroup::secp384r1),
        "secp521r1" => Some(NamedGroup::secp521r1),
        "x25519mlkem768" => Some(NamedGroup::X25519MLKEM768),
        _ => None,
    }
}

fn profile_cipher_names(profile: &ClientProfile) -> impl Iterator<Item = &str> {
    [
        profile.tls13_ciphers.as_deref(),
        profile.cipher_string.as_deref(),
    ]
    .into_iter()
    .flatten()
    .flat_map(|list| list.split(':'))
    .map(str::trim)
}

fn ordered_suites(
    profile: &ClientProfile,
    available: &[SupportedCipherSuite],
    tls13: bool,
) -> Vec<SupportedCipherSuite> {
    let is_version =
        |suite: &SupportedCipherSuite| matches!(suite, SupportedCipherSuite::Tls13(_)) == tls13;
    let mut ordered: Vec<SupportedCipherSuite> = Vec::new();
    for name in profile_cipher_names(profile) {
        let Some((wanted, _)) = SUITE_NAMES.iter().find(|(_, known)| *known == name) else {
            continue;
        };
        if let Some(suite) = available
            .iter()
            .find(|suite| suite.suite() == *wanted && is_version(suite))
            && !ordered.iter().any(|seen| seen.suite() == suite.suite())
        {
            ordered.push(*suite);
        }
    }
    ordered
}

fn ordered_groups(
    profile: &ClientProfile,
    available: &[&'static dyn SupportedKxGroup],
) -> Vec<&'static dyn SupportedKxGroup> {
    let mut ordered: Vec<&'static dyn SupportedKxGroup> = Vec::new();
    for group in profile
        .curves
        .iter()
        .filter_map(|curve| group_for_curve(curve))
    {
        if let Some(kx) = available.iter().find(|kx| kx.name() == group)
            && !ordered.iter().any(|seen| seen.name() == group)
        {
            ordered.push(*kx);
        }
    }
    ordered
}

/// `base` restricted to and ordered by the profile's cipher and group
/// preferences.
pub(crate) fn provider_for_profile(
    profile: &ClientProfile,
    base: CryptoProvider,
) -> CryptoProvider {
    let mut cipher_suites = ordered_suites(profile, &base.cipher_suites, true);
    cipher_suites.extend(ordered_suites(profile, &base.cipher_suites, false));
    let kx_groups = ordered_groups(profile, &base.kx_groups);
    CryptoProvider {
        cipher_suites,
        kx_groups,
        ..base
    }
}

/// Why the rustls simulator cannot offer `profile`'s handshake: the client
/// shares no cipher suite, or no key-exchange group, with rustls. Offering
/// rustls' own instead would simulate a client that does not exist.
pub(crate) fn rustls_offer_gap(profile: &ClientProfile) -> Option<&'static str> {
    let provider = provider_for_profile(profile, simulator_crypto_provider());
    if provider.cipher_suites.is_empty() {
        Some("offers no cipher suite the rustls simulator implements")
    } else if provider.kx_groups.is_empty() {
        Some("offers no key-exchange group the rustls simulator implements")
    } else {
        None
    }
}

/// The provider simulated ClientHellos are built from. aws-lc-rs, unlike the
/// ring provider the rest of the scanner installs, implements X25519MLKEM768,
/// the hybrid group current Chrome, Edge, Firefox and Android offer first; with
/// ring those clients were simulated with X25519 and the report missed the
/// post-quantum key exchange they negotiate (SSL Labs: Chrome 131, Firefox 135).
pub(crate) fn simulator_crypto_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Profile cipher suites and groups the rustls simulator cannot offer, in
/// profile order and without duplicates (e.g. CBC, static-RSA and DHE suites,
/// or FFDHE groups). A server that accepts only those rejects the simulated
/// ClientHello even though the real client connects.
pub(crate) fn unemulated_offers(profile: &ClientProfile) -> Vec<String> {
    let base = simulator_crypto_provider();
    let emulated_suite = |name: &str| {
        SUITE_NAMES.iter().any(|(suite, known)| {
            *known == name && base.cipher_suites.iter().any(|s| s.suite() == *suite)
        })
    };
    let emulated_group = |curve: &str| {
        group_for_curve(curve)
            .is_some_and(|group| base.kx_groups.iter().any(|kx| kx.name() == group))
    };
    let suites =
        profile_cipher_names(profile).filter(|name| !name.is_empty() && !emulated_suite(name));
    let groups = profile
        .curves
        .iter()
        .map(String::as_str)
        .filter(|curve| !emulated_group(curve));
    let mut missing: Vec<String> = Vec::new();
    for name in suites.chain(groups) {
        if !missing.iter().any(|seen| seen == name) {
            missing.push(name.to_string());
        }
    }
    missing
}

fn config_error(short_id: &str, error: rustls::Error) -> crate::TlsError {
    crate::TlsError::InvalidInput {
        message: format!("Client profile '{short_id}' cannot be simulated: {error}"),
    }
}

/// Signature schemes in the signature_algorithms extension of `profile`'s
/// captured ClientHello, in the client's order; `None` without a capture
/// that carries a well-formed list.
fn captured_signature_schemes(profile: &ClientProfile) -> Option<Vec<SignatureScheme>> {
    let record = hex::decode(profile.handshake_bytes.as_deref()?).ok()?;
    let body = client_hello_extension(&record, SIGNATURE_ALGORITHMS_EXTENSION)??;
    let list = Reader { bytes: body }.vec_u16()?;
    let (pairs, rest) = list.as_chunks::<2>();
    if pairs.is_empty() || !rest.is_empty() {
        return None;
    }
    Some(
        pairs
            .iter()
            .map(|pair| SignatureScheme::from(u16::from_be_bytes(*pair)))
            .collect(),
    )
}

/// The signature schemes the simulated `profile` offers: those of its captured
/// ClientHello, so a server whose key the client cannot verify (an Ed25519
/// certificate for browsers, which offer no Ed25519) refuses the simulation
/// as it refuses the real client. Without a captured list the provider's
/// schemes are offered.
pub(crate) fn profile_signature_schemes(profile: &ClientProfile) -> Vec<SignatureScheme> {
    captured_signature_schemes(profile).unwrap_or_else(|| {
        #[rustfmt::skip]
        tracing::debug!(event_name = "client_sim.signature_schemes_default", client = %profile.short_id, "Client profile capture has no signature_algorithms list; offering the provider's schemes");
        crate::utils::insecure_tls::provider_verify_schemes()
    })
}

/// Certificate-agnostic rustls config offering `profile`'s preferences.
pub(crate) fn profile_client_config(
    profile: &ClientProfile,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> crate::Result<rustls::ClientConfig> {
    let mut provider = provider_for_profile(profile, simulator_crypto_provider());
    // rustls lists every provider suite in the ClientHello, TLS 1.3 suites
    // included when only TLS 1.2 is enabled; a TLS 1.2 client offers none.
    provider
        .cipher_suites
        .retain(|suite| versions.contains(&suite.version()));
    crate::utils::insecure_tls::insecure_client_config_with_provider(
        provider,
        versions,
        profile_signature_schemes(profile),
    )
    .map_err(|error| config_error(&profile.short_id, error))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn profile(tls13: Option<&str>, tls12: Option<&str>, curves: &[&str]) -> ClientProfile {
        ClientProfile {
            name: "Test".to_string(),
            short_id: "test".to_string(),
            cipher_string: tls12.map(str::to_string),
            tls13_ciphers: tls13.map(str::to_string),
            uses_sni: true,
            warning: None,
            handshake_bytes: None,
            protocol_flags: Vec::new(),
            tls_version: None,
            lowest_protocol: None,
            highest_protocol: None,
            services: Vec::new(),
            min_dh_bits: None,
            max_dh_bits: None,
            min_rsa_bits: None,
            max_rsa_bits: None,
            min_ecdsa_bits: None,
            curves: curves.iter().map(|c| c.to_string()).collect(),
            requires_sha2: false,
            current: true,
        }
    }

    fn suites(provider: &CryptoProvider) -> Vec<CipherSuite> {
        provider.cipher_suites.iter().map(|s| s.suite()).collect()
    }

    #[test]
    fn chrome_like_profile_offers_its_own_order() {
        let chrome = profile(
            Some("TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"),
            Some(
                "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES128-GCM-SHA256",
            ),
            &["X25519", "prime256v1", "secp384r1", "sect571r1"],
        );

        let provider = provider_for_profile(&chrome, simulator_crypto_provider());

        assert_eq!(
            suites(&provider),
            vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            ]
        );
        let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|kx| kx.name()).collect();
        assert_eq!(
            groups,
            vec![
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
    }

    #[test]
    fn post_quantum_profiles_offer_x25519mlkem768_first() {
        let firefox = profile(
            Some("TLS_AES_128_GCM_SHA256"),
            None,
            &["X25519MLKEM768", "x25519", "secp256r1", "ffdhe2048"],
        );

        let provider = provider_for_profile(&firefox, simulator_crypto_provider());

        let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|kx| kx.name()).collect();
        assert_eq!(
            groups,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1
            ]
        );
        assert_eq!(unemulated_offers(&firefox), ["ffdhe2048"]);
    }

    #[test]
    fn config_errors_name_the_profile() {
        let empty = CryptoProvider {
            cipher_suites: Vec::new(),
            ..simulator_crypto_provider()
        };
        let error = crate::utils::insecure_tls::insecure_client_config_with_provider(
            empty,
            &[&rustls::version::TLS13],
            Vec::new(),
        )
        .expect_err("a provider without suites cannot build a config");

        let error = config_error("chrome_101_win10", error);

        assert!(error.to_string().contains("chrome_101_win10"));
        let modern = profile(Some("TLS_AES_128_GCM_SHA256"), None, &["x25519"]);
        assert!(
            profile_client_config(&modern, &[&rustls::version::TLS13, &rustls::version::TLS12])
                .is_ok()
        );
        let unbuildable = profile_client_config(&modern, &[])
            .expect_err("no protocol version leaves no usable cipher suite");
        assert!(unbuildable.to_string().contains("'test'"));
    }

    #[test]
    fn profile_without_shared_suites_or_groups_gets_no_rustls_substitute() {
        // Regression: a CBC-only client (Safari 5-8) was simulated with
        // rustls' AES-GCM suites, a client that does not exist.
        let cbc_only = profile(None, Some("AES128-SHA:DES-CBC3-SHA"), &["secp256r1"]);
        let provider = provider_for_profile(&cbc_only, simulator_crypto_provider());
        assert!(provider.cipher_suites.is_empty());
        assert_eq!(
            rustls_offer_gap(&cbc_only),
            Some("offers no cipher suite the rustls simulator implements")
        );

        let binary_curves = profile(None, Some("ECDHE-RSA-AES128-GCM-SHA256"), &["sect571r1"]);
        let provider = provider_for_profile(&binary_curves, simulator_crypto_provider());
        assert!(provider.kx_groups.is_empty());
        assert_eq!(
            rustls_offer_gap(&binary_curves),
            Some("offers no key-exchange group the rustls simulator implements")
        );

        let modern = profile(Some("TLS_AES_128_GCM_SHA256"), None, &["x25519"]);
        assert_eq!(rustls_offer_gap(&modern), None);
        assert_eq!(group_for_curve("secp521r1"), Some(NamedGroup::secp521r1));
        assert_eq!(
            group_for_curve("X25519MLKEM768"),
            Some(NamedGroup::X25519MLKEM768)
        );
    }
    /// A ClientHello record whose extensions block is `extensions`.
    fn hello_with_extensions(extensions: &[u8]) -> String {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(extensions);
        let mut handshake = vec![0x01, 0x00];
        handshake.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&handshake);
        hex::encode(record)
    }

    #[test]
    fn simulated_clients_offer_their_captured_signature_schemes() {
        // Regression: every profile offered the provider's schemes, Ed25519
        // included, so browsers that offer no Ed25519 were reported as
        // connecting to an Ed25519-certificate server they cannot use.
        let db = crate::data::client_data::client_db().unwrap();
        let chrome = db.get_by_id("chromium_137_win11").unwrap();
        assert_eq!(
            profile_signature_schemes(chrome),
            [
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PKCS1_SHA512,
            ]
        );
        let firefox = db.get_by_id("firefox_137_win11").unwrap();
        let schemes = profile_signature_schemes(firefox);
        assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP521_SHA512));
        assert!(!schemes.contains(&SignatureScheme::ED25519));
    }

    #[test]
    fn profiles_without_a_captured_list_offer_the_provider_schemes() {
        let provider = crate::utils::insecure_tls::provider_verify_schemes();
        let mut uncaptured = profile(None, None, &[]);
        assert_eq!(profile_signature_schemes(&uncaptured), provider);
        for capture in [
            "zz".to_string(),
            "8065010301".to_string(),
            hello_with_extensions(&[]),
            hello_with_extensions(&[0x00, 0x0d, 0x00, 0x02, 0x00, 0x00]),
            hello_with_extensions(&[0x00, 0x0d, 0x00, 0x05, 0x00, 0x03, 0x04, 0x03, 0x05]),
            hello_with_extensions(&[0x00, 0x0d, 0x00, 0x01, 0x00]),
        ] {
            uncaptured.handshake_bytes = Some(capture.clone());
            assert_eq!(
                profile_signature_schemes(&uncaptured),
                provider,
                "{capture}"
            );
        }
        uncaptured.handshake_bytes = Some(hello_with_extensions(&[
            0x00, 0x10, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x08, 0x07,
        ]));
        assert_eq!(
            profile_signature_schemes(&uncaptured),
            [SignatureScheme::ED25519]
        );
    }

    #[test]
    fn unemulated_offers_lists_suites_and_groups_rustls_cannot_send() {
        let chrome = profile(
            Some("TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256"),
            Some(
                "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA::AES128-SHA:ECDHE-RSA-AES128-SHA",
            ),
            &["X25519", "secp256r1", "ffdhe2048"],
        );
        assert_eq!(
            unemulated_offers(&chrome),
            [
                "TLS_AES_128_CCM_SHA256",
                "ECDHE-RSA-AES128-SHA",
                "AES128-SHA",
                "ffdhe2048"
            ]
        );
        let modern = profile(Some("TLS_AES_128_GCM_SHA256"), None, &["x25519"]);
        assert!(unemulated_offers(&modern).is_empty());
    }
}
