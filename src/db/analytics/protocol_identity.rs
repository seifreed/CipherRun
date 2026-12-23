use crate::db::ProtocolRecord;
use std::collections::BTreeSet;

pub(crate) fn normalized_protocol_name(protocol: &str) -> String {
    protocol
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '_' && *c != '-')
        .flat_map(|c| c.to_uppercase())
        .collect()
}

pub(crate) fn protocol_identity(protocol: &str) -> String {
    let normalized = normalized_protocol_name(protocol);
    if let Some(version) = normalized.strip_prefix("TLSV") {
        format!("TLS{}", version)
    } else if let Some(version) = normalized.strip_prefix("SSLV") {
        format!("SSL{}", version)
    } else {
        normalized
    }
}

pub(crate) fn is_tls_version(protocol: &str, version: &str) -> bool {
    protocol_identity(protocol) == format!("TLS{}", version)
}

pub(crate) fn is_ssl_protocol(protocol: &str) -> bool {
    matches!(
        protocol_identity(protocol).as_str(),
        "SSL2" | "SSL2.0" | "SSL20" | "SSL3" | "SSL3.0" | "SSL30"
    )
}

/// What two scans could not both establish, by protocol identity.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UncertainProtocols {
    /// Protocols whose test was inconclusive in either scan.
    pub(crate) protocols: BTreeSet<String>,
    /// Protocols whose cipher list either scan may have stored incomplete:
    /// failed probes, or an inconclusive protocol test.
    pub(crate) cipher_lists: BTreeSet<String>,
}

/// Protocols and cipher lists that comparing `older` with `newer` must leave
/// out: their absence on one side is not evidence of a change.
pub(crate) fn uncertain_protocols(
    older: &[ProtocolRecord],
    newer: &[ProtocolRecord],
) -> UncertainProtocols {
    let mut uncertain = UncertainProtocols::default();
    for protocol in older.iter().chain(newer) {
        let identity = protocol_identity(&protocol.protocol_name);
        if protocol.inconclusive {
            uncertain.protocols.insert(identity.clone());
            uncertain.cipher_lists.insert(identity);
        } else if protocol.cipher_list_incomplete {
            uncertain.cipher_lists.insert(identity);
        }
    }
    if !uncertain.cipher_lists.is_empty() {
        #[rustfmt::skip]
        tracing::debug!(event_name = "database.history.protocols_not_compared", inconclusive_protocols = uncertain.protocols.len(), incomplete_cipher_lists = uncertain.cipher_lists.len(), outcome = "inconclusive_or_incomplete", "Protocols a scan could not establish; not compared");
    }
    uncertain
}
