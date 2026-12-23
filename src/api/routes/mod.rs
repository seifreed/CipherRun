// API Routes Module

pub mod certificates;
pub mod compliance;
pub mod credentials;
pub mod health;
pub mod history;
pub mod policies;
mod policy_extends;
mod policy_storage;
pub(crate) use policy_storage::migrate_legacy_tenant_policies;
pub mod prometheus;
pub mod scans;
pub mod stats;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_routes_module_symbols() {
        let _health = health::health_check;
        let _stats = stats::get_stats;
        let _scans = scans::create_scan;
    }
}
