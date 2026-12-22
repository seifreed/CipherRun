#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::vulnerabilities::early_data) enum EarlyDataSupportStatus {
    Supported,
    NotSupported,
    Inconclusive,
}

impl EarlyDataSupportStatus {
    /// Status of a 0-RTT probe: `Some(accepted)` when the resumed handshake
    /// finished and the server decided on the early data, `None` when the
    /// probe could not reach that decision.
    pub(in crate::vulnerabilities::early_data) fn from_probe(accepted: Option<bool>) -> Self {
        match accepted {
            Some(true) => Self::Supported,
            Some(false) => Self::NotSupported,
            None => Self::Inconclusive,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::vulnerabilities::early_data) enum Tls13SupportStatus {
    Supported,
    NotSupported,
    Inconclusive,
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::EarlyDataSupportStatus;

    #[test]
    fn probe_decision_maps_to_the_three_states() {
        assert_eq!(
            EarlyDataSupportStatus::from_probe(Some(true)),
            EarlyDataSupportStatus::Supported
        );
        assert_eq!(
            EarlyDataSupportStatus::from_probe(Some(false)),
            EarlyDataSupportStatus::NotSupported
        );
        assert_eq!(
            EarlyDataSupportStatus::from_probe(None),
            EarlyDataSupportStatus::Inconclusive
        );
    }
}
