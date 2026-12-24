#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::protocols::tester) enum ProtocolProbeOutcome {
    Supported,
    NotSupported,
    Inconclusive,
    /// The server reset the connection after the hello. Only a probe's own
    /// run returns it: [`super::settle_resets`] runs the probe again while
    /// the backend throttles and otherwise reads it as the probe's answer
    /// to a reset.
    Reset,
}

impl ProtocolProbeOutcome {
    pub(in crate::protocols::tester) fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }

    pub(in crate::protocols::tester) fn is_inconclusive(self) -> bool {
        matches!(self, Self::Inconclusive)
    }
}
