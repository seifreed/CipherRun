use crate::application::{
    CertificateInventoryPage, CertificateInventoryQuery, CertificateInventoryRecord, PersistedScan,
    ScanAssessment, ScanHistoryPage, ScanHistoryQuery, ScanRequest,
};
use async_trait::async_trait;
use std::path::Path;

#[async_trait]
pub trait ScanResultsStore: Send + Sync {
    async fn store_scan(&self, scan: &PersistedScan) -> crate::Result<i64>;
}

#[async_trait]
pub trait ScanResultsStoreFactory: Send + Sync {
    async fn open(&self, config_path: &Path) -> crate::Result<Box<dyn ScanResultsStore>>;
}

pub trait PolicySource: Send + Sync {
    fn load_policy(&self, policy_path: &Path) -> crate::Result<crate::policy::Policy>;
}

pub trait ComplianceFrameworkSource: Send + Sync {
    fn load_framework(
        &self,
        framework_id: &str,
    ) -> crate::Result<crate::compliance::ComplianceFramework>;
}

#[async_trait]
pub trait CertificateInventoryPort: Send + Sync {
    async fn list_certificates(
        &self,
        query: &CertificateInventoryQuery,
    ) -> crate::Result<CertificateInventoryPage>;

    async fn get_certificate(
        &self,
        fingerprint: &str,
    ) -> crate::Result<Option<CertificateInventoryRecord>>;

    async fn get_certificate_for_owner(
        &self,
        fingerprint: &str,
        _principal_id: Option<&str>,
        _tenant_id: Option<&str>,
    ) -> crate::Result<Option<CertificateInventoryRecord>> {
        self.get_certificate(fingerprint).await
    }
}

#[async_trait]
pub trait ScanHistoryPort: Send + Sync {
    async fn get_history(&self, query: &ScanHistoryQuery) -> crate::Result<ScanHistoryPage>;
}

#[async_trait]
pub trait ScannerPort: Send + Sync {
    async fn scan(&self, request: ScanRequest) -> crate::Result<super::ScanResults>;
}

pub trait ComplianceEvaluatorPort: Send + Sync {
    fn evaluate(
        &self,
        framework: &crate::compliance::ComplianceFramework,
        assessment: &ScanAssessment,
    ) -> crate::Result<crate::compliance::ComplianceReport>;
}

pub trait PolicyEvaluatorPort: Send + Sync {
    fn evaluate(
        &self,
        policy: &crate::policy::Policy,
        assessment: &ScanAssessment,
    ) -> crate::Result<crate::policy::PolicyResult>;
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{CertificateInventoryPage, CertificateInventoryPort, CertificateInventoryQuery};
    use crate::application::CertificateInventorySort;
    use async_trait::async_trait;

    struct EmptyCertificateInventory;

    #[async_trait]
    impl CertificateInventoryPort for EmptyCertificateInventory {
        async fn list_certificates(
            &self,
            _query: &CertificateInventoryQuery,
        ) -> crate::Result<CertificateInventoryPage> {
            Ok(CertificateInventoryPage {
                total: 0,
                certificates: Vec::new(),
            })
        }

        async fn get_certificate(
            &self,
            _fingerprint: &str,
        ) -> crate::Result<Option<super::CertificateInventoryRecord>> {
            Ok(None)
        }
    }

    #[tokio::test]
    async fn owner_lookup_defaults_to_unscoped_certificate_lookup() {
        let result = EmptyCertificateInventory
            .get_certificate_for_owner("fingerprint", Some("principal"), Some("tenant"))
            .await
            .unwrap();

        assert!(result.is_none());
    }

    #[tokio::test]
    async fn inventory_list_returns_an_empty_page() {
        let query = CertificateInventoryQuery {
            limit: 10,
            offset: 0,
            sort: CertificateInventorySort::ExpiryAsc,
            hostname: None,
            expiring_within_days: None,
            principal_id: None,
            tenant_id: None,
        };

        let page = EmptyCertificateInventory
            .list_certificates(&query)
            .await
            .unwrap();

        assert_eq!(page.total, 0);
        assert!(page.certificates.is_empty());
    }
}
