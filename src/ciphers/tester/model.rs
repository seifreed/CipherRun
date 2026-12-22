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
