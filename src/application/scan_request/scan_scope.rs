#[derive(Debug, Clone, Default)]
pub struct ScanRequestScope {
    pub all: bool,
    pub full: bool,
    /// Discover sibling hosts of the target's domain and PQC-check each one.
    pub discover_hosts: bool,
    /// Maximum sibling hosts checked (0 = default).
    pub discover_limit: usize,
}
