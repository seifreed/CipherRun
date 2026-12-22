use serde::{Deserialize, Serialize};

use crate::ciphers::CipherSuite;
use crate::protocols::Protocol;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherTestResult {
    pub cipher: CipherSuite,
    pub supported: bool,
    pub protocol: Protocol,
    pub server_preference: Option<usize>,
    pub handshake_time_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolCipherSummary {
    pub protocol: Protocol,
    pub supported_ciphers: Vec<CipherSuite>,
    pub server_ordered: bool,
    /// Who picks the suite: `server` (own order), `client` (follows the
    /// ClientHello order) or `undetermined` (the probes disagreed or failed).
    /// `server_ordered` is false for both of the last two.
    #[serde(default)]
    pub cipher_order: CipherOrder,
    pub server_preference: Vec<String>,
    pub preferred_cipher: Option<CipherSuite>,
    pub counts: CipherCounts,
    pub avg_handshake_time_ms: Option<u64>,
    /// Cipher probes that ended in an error (connect or STARTTLS failure,
    /// timeout, server rate limiting) instead of an accept or a rejection.
    /// Non-zero means `supported_ciphers` may be missing suites.
    #[serde(default)]
    pub failed_probes: usize,
}

/// Cipher order measured by the preference probes. Like SSL Labs'
/// `suites.preference` (`null` when it cannot tell), inconsistent server
/// choices are `Undetermined`, not "client chooses".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CipherOrder {
    /// The server picks the suite by its own preference.
    Server,
    /// The server picks the client's first offered suite.
    Client,
    /// The probes disagreed (neither pattern held) or did not complete.
    #[default]
    Undetermined,
}

impl CipherOrder {
    /// The value used in reports: `server`, `client` or `undetermined`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
            Self::Undetermined => "undetermined",
        }
    }
}

impl ProtocolCipherSummary {
    /// Every probe that got an answer was refused and some probes failed:
    /// the protocol's suites are unknown, not absent.
    pub fn not_enumerated(&self) -> bool {
        self.supported_ciphers.is_empty() && self.failed_probes > 0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CipherCounts {
    pub total: usize,
    pub null_ciphers: usize,
    pub export_ciphers: usize,
    pub low_strength: usize,
    pub medium_strength: usize,
    pub high_strength: usize,
    pub forward_secrecy: usize,
    pub aead: usize,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::CipherOrder;

    #[test]
    fn cipher_order_names_match_their_serialized_form() {
        for order in [
            CipherOrder::Server,
            CipherOrder::Client,
            CipherOrder::Undetermined,
        ] {
            assert_eq!(
                serde_json::to_value(order).unwrap(),
                serde_json::Value::from(order.as_str())
            );
        }
        assert_eq!(CipherOrder::default(), CipherOrder::Undetermined);
    }
}
