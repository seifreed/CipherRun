//! Raw TLS 1.0-1.2 elliptic-curve group probe.
//!
//! The OpenSSL-based probe cannot offer suites the linked OpenSSL lacks
//! (RC4, some 3DES and NULL builds), so a server whose only ECDHE suites are
//! those answers every probe with a handshake failure. This probe sends a
//! hand-assembled ClientHello offering every ECDHE suite and the given named
//! curves, then reads the curve the server names in its ServerKeyExchange
//! (RFC 8422 §5.4). The handshake is never finished.

use super::{GroupProbeOutcome, GroupTester};
use crate::protocols::Protocol;
use crate::protocols::handshake::ClientHelloBuilder;
use crate::protocols::signatures::server_flight::{
    KeyExchangeFlight, Tls12KeyExchangeGroup, key_exchange_group, read_key_exchange,
};
use tokio::io::AsyncWriteExt;
use tokio::time::Duration;

const RAW_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Every ephemeral ECDH suite (RFC 4492, 5289, 6209, 6367, 7251, 7905 and
/// the pre-standard ChaCha20 draft): AEAD, CBC, ARIA, Camellia, CCM,
/// ChaCha20, 3DES, RC4, NULL and anonymous ECDH.
const ECDHE_SUITES: &[u16] = &[
    0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9, 0xc0ac, 0xc0ad, 0xc0ae, 0xc0af, 0xc086, 0xc087,
    0xc08a, 0xc08b, 0xc05c, 0xc05d, 0xc060, 0xc061, 0xcc14, 0xcc13, 0xc023, 0xc024, 0xc027, 0xc028,
    0xc009, 0xc00a, 0xc013, 0xc014, 0xc072, 0xc073, 0xc076, 0xc077, 0xc048, 0xc049, 0xc04c, 0xc04d,
    0xc008, 0xc012, 0xc007, 0xc011, 0xc006, 0xc010, 0xc018, 0xc019, 0xc017, 0xc016, 0xc015,
];

/// Signature schemes legacy servers sign a ServerKeyExchange with, SHA-1 included.
const RAW_SIGNATURE_ALGORITHMS: &[(u8, u8)] = &[
    (0x04, 0x03),
    (0x05, 0x03),
    (0x06, 0x03),
    (0x08, 0x04),
    (0x08, 0x05),
    (0x08, 0x06),
    (0x04, 0x01),
    (0x05, 0x01),
    (0x06, 0x01),
    (0x02, 0x03),
    (0x02, 0x01),
];

/// What the server answered to one raw offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RawGroupReply {
    /// The ServerKeyExchange named this curve.
    Picked(u16),
    /// The server refused the offer with an alert.
    Refused,
    /// No readable answer, or a ServerHello selecting a suite outside the
    /// ECDHE-only offer (a protocol violation that proves nothing about the
    /// offered curves).
    Inconclusive,
}

/// TLS 1.2 ClientHello offering every ECDHE suite and `groups`.
pub(super) fn raw_ecdhe_client_hello(groups: &[u16], sni: Option<&str>) -> crate::Result<Vec<u8>> {
    let mut builder = ClientHelloBuilder::new(Protocol::TLS12);
    builder.add_ciphers(ECDHE_SUITES);
    if let Some(host) = sni {
        builder.add_sni(host)?;
    }
    builder.add_supported_groups(groups)?;
    builder.add_ec_point_formats();
    builder.add_signature_algorithms(RAW_SIGNATURE_ALGORITHMS)?;
    builder.add_renegotiation_info();
    builder.build()
}

/// Classify the flight that answered a raw ECDHE offer. The offer holds
/// ECDHE suites only, so a ServerHello selecting any other suite (DHE, RSA
/// key transport, or an ECDHE suite that was not offered) is a protocol
/// violation: it neither refuses nor proves a curve, so it is inconclusive.
pub(super) fn classify_raw_flight(flight: KeyExchangeFlight) -> RawGroupReply {
    match flight {
        KeyExchangeFlight::KeyExchange {
            suite,
            params,
            body,
        } if ECDHE_SUITES.contains(&suite) => match key_exchange_group(&body, params) {
            Some(Tls12KeyExchangeGroup::NamedCurve(curve)) => RawGroupReply::Picked(curve),
            _ => RawGroupReply::Inconclusive,
        },
        KeyExchangeFlight::KeyExchange { suite, .. } => unoffered_suite(Some(suite)),
        KeyExchangeFlight::NoKeyExchange => unoffered_suite(None),
        KeyExchangeFlight::Alert(_) => RawGroupReply::Refused,
        KeyExchangeFlight::Undetermined => RawGroupReply::Inconclusive,
    }
}

/// A ServerHello outside the ECDHE-only offer (`suite` is `None` when the
/// flight had no ServerKeyExchange, i.e. a key-transport suite).
fn unoffered_suite(suite: Option<u16>) -> RawGroupReply {
    #[rustfmt::skip]
    tracing::warn!(event_name = "groups.raw_probe.unoffered_suite", suite = ?suite, outcome = "inconclusive", "Server selected a cipher suite outside the ECDHE-only offer; curve discovery is incomplete");
    RawGroupReply::Inconclusive
}

/// Next step of the discovery loop after the server answered an offer of
/// `candidates` (still unproven) followed by `accepted` (already proven).
/// `retried` says whether this offer held the candidates alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiscoveryStep {
    /// The server picked this candidate: it is supported.
    Found(u16),
    /// Offer the candidates alone, without the accepted groups.
    OfferCandidatesAlone,
    /// No further group can be discovered.
    Stop,
    /// The answer was unreadable.
    Inconclusive,
}

pub(super) fn discovery_step(
    reply: RawGroupReply,
    candidates: &[u16],
    accepted: &[u16],
    retried: bool,
) -> DiscoveryStep {
    match reply {
        RawGroupReply::Picked(curve) if candidates.contains(&curve) => DiscoveryStep::Found(curve),
        // A curve outside the offer is a server bug, not proof of support.
        RawGroupReply::Picked(curve) if !accepted.contains(&curve) => DiscoveryStep::Inconclusive,
        RawGroupReply::Inconclusive => DiscoveryStep::Inconclusive,
        _ if retried || accepted.is_empty() => DiscoveryStep::Stop,
        _ => DiscoveryStep::OfferCandidatesAlone,
    }
}

impl GroupTester {
    /// Discover which of `candidates` the server selects for TLS 1.0-1.2
    /// ECDHE, the way sslscan does: offer every candidate (then the groups
    /// already known to work, which servers that check the certificate's
    /// curve against supported_groups need), record the curve the server
    /// picks, drop it from the candidates and repeat. When the server picks
    /// a known group, that group is left out of the next offer (the others
    /// stay, one of them may be the certificate's curve), and once every
    /// known group is out the candidates are offered alone once more.
    /// `known`: curves already proven, offered from the start.
    /// Returns the discovered groups and whether a probe was inconclusive.
    pub(super) async fn discover_tls12_curves(
        &self,
        candidates: &[u16],
        known: &[u16],
    ) -> (Vec<u16>, bool) {
        let mut candidates = candidates.to_vec();
        let mut accepted: Vec<u16> = known.to_vec();
        // Known groups offered beside the candidates.
        let mut companions = accepted.clone();
        let mut retried = false;
        while !candidates.is_empty() {
            let offer: Vec<u16> = candidates.iter().chain(&companions).copied().collect();
            let reply = self.raw_ecdhe_offer(&offer).await;
            match discovery_step(reply, &candidates, &companions, retried) {
                DiscoveryStep::Found(curve) => {
                    candidates.retain(|group| *group != curve);
                    accepted.push(curve);
                    companions.clone_from(&accepted);
                    retried = false;
                }
                DiscoveryStep::OfferCandidatesAlone => {
                    match reply {
                        RawGroupReply::Picked(known) => companions.retain(|group| *group != known),
                        _ => companions.clear(),
                    }
                    retried = companions.is_empty();
                }
                DiscoveryStep::Stop => break,
                DiscoveryStep::Inconclusive => return (accepted, true),
            }
        }
        (accepted, false)
    }

    /// Send one raw ECDHE offer of `groups` and read the server's answer.
    async fn raw_ecdhe_offer(&self, groups: &[u16]) -> RawGroupReply {
        let sni = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        );
        let reply = match raw_ecdhe_client_hello(groups, sni.as_deref()) {
            Ok(hello) => self.send_raw_hello(&hello).await,
            Err(error) => Err(error),
        };
        match reply {
            Ok(reply) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "groups.raw_probe.completed", offered = groups.len(), reply = ?reply, "Raw TLS 1.2 ECDHE group probe answered");
                reply
            }
            Err(error) => {
                #[rustfmt::skip]
                tracing::debug!(event_name = "groups.raw_probe.failed", error_code = error.observability_code(), outcome = "inconclusive", "Raw TLS 1.2 ECDHE group probe failed");
                RawGroupReply::Inconclusive
            }
        }
    }

    async fn send_raw_hello(&self, hello: &[u8]) -> crate::Result<RawGroupReply> {
        let addr = crate::utils::target_addrs::first_socket_addr(&self.target)?;
        let mut stream = crate::utils::network::connect_with_starttls_target(
            addr,
            super::PROBE_CONNECT_TIMEOUT,
            self.starttls,
            &self.target,
            self.starttls_hostname.as_deref(),
            self.starttls_server_mode,
        )
        .await?;
        stream.write_all(hello).await?;
        let flight = tokio::time::timeout(RAW_READ_TIMEOUT, read_key_exchange(&mut stream))
            .await
            .unwrap_or(KeyExchangeFlight::Undetermined);
        Ok(classify_raw_flight(flight))
    }
}

/// Merge raw-probe discoveries into OpenSSL probe outcomes: a discovered
/// group is supported; an undiscovered one keeps its outcome.
pub(super) fn merge_raw_outcome(
    outcome: GroupProbeOutcome,
    iana_value: u16,
    discovered: &[u16],
) -> GroupProbeOutcome {
    if discovered.contains(&iana_value) {
        GroupProbeOutcome::Supported
    } else {
        outcome
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::GROUP_SPECS;
    use super::*;
    use crate::protocols::signatures::server_flight::KeyExchangeParams;
    use crate::utils::network::Target;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// The supported_groups list of a raw ClientHello record.
    fn offered_groups(hello: &[u8]) -> Vec<u16> {
        let body = &hello[9..];
        let session_len = usize::from(body[34]);
        let mut at = 35 + session_len;
        let suites_len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
        at += 2 + suites_len;
        at += 1 + usize::from(body[at]);
        at += 2;
        while at + 4 <= body.len() {
            let kind = u16::from_be_bytes([body[at], body[at + 1]]);
            let len = usize::from(u16::from_be_bytes([body[at + 2], body[at + 3]]));
            if kind == 0x000a {
                return body[at + 6..at + 4 + len]
                    .chunks(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect();
            }
            at += 4 + len;
        }
        Vec::new()
    }

    fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut message = vec![kind, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        message.extend_from_slice(body);
        message
    }

    fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![content_type, 0x03, 0x03];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// ServerHello (cipher 0xc011, ECDHE-RSA-RC4-SHA) + ServerKeyExchange naming `curve`.
    fn ecdhe_flight(curve: u16) -> Vec<u8> {
        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[0u8; 32]);
        hello.extend_from_slice(&[0x00, 0xc0, 0x11, 0x00]);
        let [hi, lo] = curve.to_be_bytes();
        let ske = [0x03, hi, lo, 0x01, 0x04, 0x04, 0x01, 0x00, 0x00];
        let mut payload = handshake(0x02, &hello);
        payload.extend_from_slice(&handshake(0x0c, &ske));
        record(0x16, &payload)
    }

    /// ServerHello selecting the unoffered RSA key-transport suite 0x009c,
    /// then ServerHelloDone.
    fn rsa_flight() -> Vec<u8> {
        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[0u8; 32]);
        hello.extend_from_slice(&[0x00, 0x00, 0x9c, 0x00]);
        let mut payload = handshake(0x02, &hello);
        payload.extend_from_slice(&handshake(0x0e, &[]));
        record(0x16, &payload)
    }

    /// A fake TLS 1.2 server that picks, in its own `preference` order, the
    /// first offered curve, but only when every group in `required` is offered.
    fn spawn_server(preference: &'static [u16], required: &'static [u16]) -> Target {
        spawn_server_with(preference, required, || record(0x15, &[0x02, 0x28]))
    }

    /// [`spawn_server`] answering offers it does not take with `decline`.
    fn spawn_server_with(
        preference: &'static [u16],
        required: &'static [u16],
        decline: fn() -> Vec<u8>,
    ) -> Target {
        spawn_responder(move |offered| {
            let pick = preference.iter().find(|curve| offered.contains(curve));
            match pick {
                Some(curve) if required.iter().all(|group| offered.contains(group)) => {
                    ecdhe_flight(*curve)
                }
                _ => decline(),
            }
        })
    }

    /// A fake TLS 1.2 server answering each ClientHello with
    /// `respond(offered groups)`.
    fn spawn_responder(respond: impl Fn(&[u16]) -> Vec<u8> + Send + 'static) -> Target {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let listener = TcpListener::from_std(listener).expect("listener");
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut header = [0u8; 5];
                if socket.read_exact(&mut header).await.is_err() {
                    continue;
                }
                let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                if socket.read_exact(&mut body).await.is_err() {
                    continue;
                }
                let hello = [header.to_vec(), body].concat();
                let reply = respond(&offered_groups(&hello));
                if socket.write_all(&reply).await.is_err() {
                    continue;
                }
            }
        });
        Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()]).expect("target")
    }

    #[tokio::test]
    async fn discovers_every_curve_the_server_picks() {
        let tester = GroupTester::new(spawn_server(&[0x0017, 0x0019], &[]));
        let (found, inconclusive) = tester
            .discover_tls12_curves(&[0x0017, 0x0018, 0x0019, 0x001d], &[])
            .await;
        assert_eq!(found, vec![0x0017, 0x0019]);
        assert!(!inconclusive);
    }

    #[tokio::test]
    async fn offers_known_groups_alongside_candidates() {
        // Like ecc384.badssl.com: ECDHE on P-256 only, P-384 certificate curve
        // must be offered too; single-curve offers fail.
        let tester = GroupTester::new(spawn_server(&[0x0017], &[0x0017, 0x0018]));
        let (found, inconclusive) = tester
            .discover_tls12_curves(&[0x0017, 0x0018, 0x0019], &[])
            .await;
        assert_eq!(found, vec![0x0017]);
        assert!(!inconclusive);
    }

    #[tokio::test]
    async fn retries_candidates_alone_when_a_known_group_is_preferred() {
        // Server prefers x25519 whenever offered; P-521 only shows up once the
        // candidates are offered without it.
        let tester = GroupTester::new(spawn_server(&[0x001d, 0x0019], &[]));
        let (found, _) = tester.discover_tls12_curves(&[0x001d, 0x0019], &[]).await;
        assert_eq!(found, vec![0x001d, 0x0019]);
    }

    #[tokio::test]
    async fn a_refused_offer_with_known_groups_is_retried_without_them() {
        // A server that refuses any hello listing more than one group (a
        // fixed-size supported_groups buffer): P-256 is already proven, so
        // the first offer (P-384 beside P-256) is refused, and P-384 shows up
        // only once the candidates are offered alone.
        let tester = GroupTester::new(spawn_responder(|offered| match offered {
            [0x0018] => ecdhe_flight(0x0018),
            _ => record(0x15, &[0x02, 0x28]),
        }));
        let (found, inconclusive) = tester.discover_tls12_curves(&[0x0018], &[0x0017]).await;
        assert_eq!(found, vec![0x0017, 0x0018]);
        assert!(!inconclusive);
    }

    #[tokio::test]
    async fn known_curves_are_offered_beside_the_candidates() {
        // Like OpenSSL with an ECDSA P-256 certificate in TLS 1.2: every
        // single-curve offer without P-256 is refused, so the OpenSSL probes
        // prove only P-256; x25519 and P-384 are negotiated beside it. The
        // server prefers x25519, so it is dropped from the offer to reveal
        // P-384; P-521 is not supported.
        let tester = GroupTester::new(spawn_server(&[0x001d, 0x0018, 0x0017], &[0x0017]));
        let (found, inconclusive) = tester
            .discover_tls12_curves(&[0x0018, 0x0019, 0x001d], &[0x0017])
            .await;
        assert_eq!(found, vec![0x0017, 0x001d, 0x0018]);
        assert!(!inconclusive);
    }

    #[tokio::test]
    async fn refused_curves_proven_by_openssl_are_rediscovered() {
        // The enumeration entry point: P-256 proven, P-384 refused alone.
        let tester = GroupTester::new(spawn_server(&[0x0018, 0x0017], &[0x0017]));
        let specs = &GROUP_SPECS[..2];
        let outcomes = [
            GroupProbeOutcome::Supported,
            GroupProbeOutcome::NotSupported,
        ];
        assert_eq!(
            tester.discover_curves_raw(specs, &outcomes).await,
            (vec![0x0017, 0x0018], false)
        );
        // A raw probe that fails leaves the OpenSSL refusals standing and the
        // enumeration conclusive.
        let tester = GroupTester::new(spawn_server_with(&[0x0017], &[0x0017], rsa_flight));
        let specs = &GROUP_SPECS[..2];
        let outcomes = [
            GroupProbeOutcome::Supported,
            GroupProbeOutcome::NotSupported,
        ];
        assert_eq!(
            tester.discover_curves_raw(specs, &outcomes).await,
            (vec![0x0017], false)
        );
    }

    #[tokio::test]
    async fn unoffered_suite_leaves_discovery_incomplete() {
        // The server answers offers without P-256 with an RSA suite it was
        // never offered: that is no refusal of P-384, so the list found so
        // far must be reported as incomplete.
        let tester = GroupTester::new(spawn_server_with(&[0x0017], &[0x0017], rsa_flight));
        let (found, inconclusive) = tester.discover_tls12_curves(&[0x0017, 0x0018], &[]).await;
        assert_eq!(found, vec![0x0017]);
        assert!(inconclusive);
    }

    #[tokio::test]
    async fn unreachable_server_is_inconclusive() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let target = Target::with_ips("localhost".to_string(), addr.port(), vec![addr.ip()])
            .expect("target");
        let (found, inconclusive) = GroupTester::new(target)
            .discover_tls12_curves(&[0x0017], &[])
            .await;
        assert!(found.is_empty());
        assert!(inconclusive);
    }

    #[tokio::test]
    async fn enumeration_falls_back_to_raw_discovery() {
        // OpenSSL handshakes never complete against this fake server, so the
        // curves are found only through the raw ServerKeyExchange read.
        let result = GroupTester::new(spawn_server(&[0x0018, 0x0017], &[]))
            .enumerate_groups()
            .await
            .expect("enumeration should finish");
        let supported: Vec<u16> = result
            .groups
            .iter()
            .filter(|group| group.supported)
            .map(|group| group.iana_value)
            .collect();
        assert_eq!(supported, vec![0x0017, 0x0018]);
        assert!(result.measured);
    }

    #[tokio::test]
    async fn raw_discovery_needs_an_elliptic_curve_candidate() {
        let tester = GroupTester::new(spawn_server(&[0x0017], &[]));
        let ffdhe = &GROUP_SPECS[5..6];
        let outcomes = [GroupProbeOutcome::NotSupported];
        assert_eq!(
            tester.discover_curves_raw(ffdhe, &outcomes).await,
            (Vec::new(), false)
        );
        let p256 = &GROUP_SPECS[..1];
        let supported = [GroupProbeOutcome::Supported];
        assert_eq!(
            tester.discover_curves_raw(p256, &supported).await,
            (Vec::new(), false)
        );
    }

    #[test]
    fn invalid_sni_cannot_build_a_hello() {
        assert!(raw_ecdhe_client_hello(&[0x0017], Some(&"a".repeat(70_000))).is_err());
    }

    #[tokio::test]
    async fn oversized_sni_makes_the_offer_inconclusive() {
        let target = spawn_server(&[0x0017], &[]);
        let tester = GroupTester::new(target).with_sni(Some("a".repeat(70_000)));
        assert_eq!(
            tester.raw_ecdhe_offer(&[0x0017]).await,
            RawGroupReply::Inconclusive
        );
    }

    #[test]
    fn the_offer_holds_every_ephemeral_ecdh_suite() {
        // A server whose only ECDHE suites are ARIA (or the ChaCha20 draft)
        // must still answer the curve probes with a ServerKeyExchange.
        let db = crate::data::cipher_mapping::cipher_db().expect("cipher database");
        let mut missing: Vec<&str> = db
            .all_ciphers()
            .filter(|cipher| cipher.key_exchange == "ECDH" && cipher.protocol != "TLSv1.3")
            .filter(|cipher| {
                let id = u16::from_str_radix(&cipher.hexcode, 16).expect("hex suite");
                !ECDHE_SUITES.contains(&id)
            })
            .map(|cipher| cipher.iana_name.as_str())
            .collect();
        missing.sort_unstable();
        assert!(missing.is_empty(), "{missing:?}");
        for suite in ECDHE_SUITES {
            assert_eq!(
                KeyExchangeParams::of_suite(*suite).expect("cipher database"),
                KeyExchangeParams::Ecdh,
                "0x{suite:04x}"
            );
        }
    }

    #[test]
    fn classifies_server_flights() {
        let named = KeyExchangeFlight::KeyExchange {
            suite: 0xc02f,
            params: KeyExchangeParams::Ecdh,
            body: vec![0x03, 0x00, 0x17],
        };
        assert_eq!(classify_raw_flight(named), RawGroupReply::Picked(0x0017));
        let explicit = KeyExchangeFlight::KeyExchange {
            suite: 0xc02f,
            params: KeyExchangeParams::Ecdh,
            body: vec![0x01],
        };
        assert_eq!(classify_raw_flight(explicit), RawGroupReply::Inconclusive);
        // Suites outside the ECDHE-only offer are protocol violations, not refusals.
        let dhe = KeyExchangeFlight::KeyExchange {
            suite: 0x009e,
            params: KeyExchangeParams::FiniteField,
            body: Vec::new(),
        };
        assert_eq!(classify_raw_flight(dhe), RawGroupReply::Inconclusive);
        let unoffered_ecdhe = KeyExchangeFlight::KeyExchange {
            suite: 0xc035,
            params: KeyExchangeParams::PskEcdh,
            body: vec![0x03, 0x00, 0x17],
        };
        assert_eq!(
            classify_raw_flight(unoffered_ecdhe),
            RawGroupReply::Inconclusive
        );
        assert_eq!(
            classify_raw_flight(KeyExchangeFlight::NoKeyExchange),
            RawGroupReply::Inconclusive
        );
        assert_eq!(
            classify_raw_flight(KeyExchangeFlight::Alert(Some(40))),
            RawGroupReply::Refused
        );
        assert_eq!(
            classify_raw_flight(KeyExchangeFlight::Undetermined),
            RawGroupReply::Inconclusive
        );
    }

    #[test]
    fn discovery_steps() {
        use DiscoveryStep as S;
        use RawGroupReply as R;
        assert_eq!(
            discovery_step(R::Picked(23), &[23], &[], false),
            S::Found(23)
        );
        assert_eq!(
            discovery_step(R::Picked(99), &[23], &[24], false),
            S::Inconclusive
        );
        assert_eq!(
            discovery_step(R::Inconclusive, &[23], &[], false),
            S::Inconclusive
        );
        assert_eq!(discovery_step(R::Refused, &[23], &[], false), S::Stop);
        assert_eq!(discovery_step(R::Refused, &[23], &[24], true), S::Stop);
        assert_eq!(
            discovery_step(R::Picked(24), &[23], &[24], false),
            S::OfferCandidatesAlone
        );
    }

    #[test]
    fn merge_marks_discovered_groups_supported() {
        let not = GroupProbeOutcome::NotSupported;
        assert_eq!(
            merge_raw_outcome(not, 23, &[23]),
            GroupProbeOutcome::Supported
        );
        assert_eq!(merge_raw_outcome(not, 24, &[23]), not);
    }
}
