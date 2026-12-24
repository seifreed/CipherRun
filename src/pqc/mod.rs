// Post-Quantum Cryptography (PQC) analysis module
//
// Provides PQC readiness assessment, migration roadmap generation,
// HNDL (Harvest-Now-Decrypt-Later) flow analysis, SSH/VPN/code scanning,
// and PQC algorithm benchmarking.

pub mod chain_size;
pub mod dnssec;
pub mod dnssec_memo;
pub mod dnssec_resolver;
pub mod group_negotiation;
pub mod host_discovery;
pub mod readiness;
pub mod roadmap;
#[cfg(feature = "pqc")]
pub mod scanners;
pub mod server_group_preference;

pub use chain_size::{MlDsaChainProjection, MlDsaLevel};
pub use readiness::{PqcLevel, PqcReadinessAssessment, PqcReadinessScorer};
pub use roadmap::{MigrationRoadmap, MigrationStep, RoadmapGenerator, RoadmapSeverity};
