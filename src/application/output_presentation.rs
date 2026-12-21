#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputPresentationMode {
    #[default]
    Normal,
    DnsOnly,
    ResponseOnly,
    /// `-q`: normal results, but no scan progress on stdout.
    Quiet,
}

impl OutputPresentationMode {
    pub fn is_dns_only(self) -> bool {
        matches!(self, Self::DnsOnly)
    }

    pub fn is_response_only(self) -> bool {
        matches!(self, Self::ResponseOnly)
    }

    /// Whether scan progress must stay off stdout: machine-readable modes,
    /// where stdout carries only the requested data (e.g. `--dns` for piping a
    /// clean list of domains), and `-q`.
    pub fn suppresses_progress(self) -> bool {
        matches!(self, Self::DnsOnly | Self::ResponseOnly | Self::Quiet)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::OutputPresentationMode;

    #[test]
    fn test_machine_output_modes_suppress_progress() {
        assert!(OutputPresentationMode::DnsOnly.suppresses_progress());
        assert!(OutputPresentationMode::ResponseOnly.suppresses_progress());
    }

    #[test]
    fn test_normal_mode_keeps_progress() {
        assert!(!OutputPresentationMode::Normal.suppresses_progress());
        assert!(OutputPresentationMode::Quiet.suppresses_progress());
    }
}
