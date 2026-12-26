// Per-address protocol, cipher and grade changes between two stored scans
//
// A stored multi-IP scan keeps, besides its worst-case aggregate rows
// (endpoint NULL), the protocols, cipher suites and overall rating of every
// address it reached. `--compare` and `--changes` compare those addresses with
// the rule the JSON `diff` applies (`crate::scanner::diff::endpoints`), so a
// backend change the aggregate masks is reported, a change every address made
// the way the aggregate did is reported once, and scans stored before the
// per-address rows (no endpoint rows) compare no address.

use crate::application::persistence::ENDPOINT_RATING_CATEGORY;
use crate::db::analytics::protocol_identity::{protocol_identity, uncertain_protocols};
use crate::db::connection::DatabasePool;
use crate::db::{CipherRecord, CipherRunDatabase, ProtocolRecord, RatingRecord, ScanRecord};
use crate::scanner::diff::endpoints::{AggregateChanges, EndpointSnapshot, compare_endpoints};
use crate::scanner::diff::{EndpointChange, RatingSnapshot, SetDiff};
use std::collections::{BTreeMap, BTreeSet};

/// The rows one stored scan keeps: its aggregate rows and those of each
/// address.
#[derive(Debug, Default)]
pub(crate) struct StoredScanRows {
    pub(crate) protocols: Vec<ProtocolRecord>,
    pub(crate) ciphers: Vec<CipherRecord>,
    pub(crate) ratings: Vec<RatingRecord>,
}

/// The per-address changes between two stored scans, and the per-address
/// rows they were computed from (the change tracker grades suites by the
/// strength their rows record).
#[derive(Debug)]
pub(crate) struct StoredEndpointChanges {
    pub(crate) changes: Vec<EndpointChange>,
    pub(crate) previous: StoredScanRows,
    pub(crate) current: StoredScanRows,
}

/// How a stored suite reads in an [`EndpointChange`]: `<protocol>:<suite>`.
pub(crate) fn cipher_label(cipher: &CipherRecord) -> String {
    format!("{}:{}", cipher.protocol_name, cipher.cipher_name)
}

/// A grade and score as a [`RatingSnapshot`]; `None` without both.
fn rating_snapshot(
    scan_id: i64,
    grade: Option<&str>,
    score: Option<i32>,
) -> crate::Result<Option<RatingSnapshot>> {
    let (Some(grade), Some(score)) = (grade, score) else {
        return Ok(None);
    };
    let score = u8::try_from(score).map_err(|_| {
        crate::TlsError::DatabaseError(format!("Invalid rating score for scan {scan_id}: {score}"))
    })?;
    Ok(Some(RatingSnapshot {
        grade: grade.to_string(),
        score,
    }))
}

/// Each address's snapshot, from its rows; an address without rows was not
/// reached.
fn endpoint_snapshots(rows: &StoredScanRows) -> crate::Result<BTreeMap<String, EndpointSnapshot>> {
    let mut snapshots: BTreeMap<String, EndpointSnapshot> = BTreeMap::new();
    for protocol in &rows.protocols {
        let Some(endpoint) = &protocol.endpoint else {
            continue;
        };
        let snapshot = snapshots.entry(endpoint.clone()).or_default();
        let supported = snapshot.protocols.get_or_insert_with(BTreeSet::new);
        if protocol.enabled {
            supported.insert(protocol.protocol_name.clone());
        }
        if protocol.inconclusive {
            snapshot
                .inconclusive_protocols
                .insert(protocol.protocol_name.clone());
        }
        if protocol.cipher_list_incomplete {
            snapshot
                .incomplete_cipher_lists
                .insert(protocol.protocol_name.clone());
        }
        // Enumerated with no suite accepted stores no cipher row: the
        // address's suites were still measured, as the JSON diff reads a
        // cipher summary without suites.
        if protocol.ciphers_enumerated {
            snapshot.ciphers.get_or_insert_with(BTreeSet::new);
        }
    }
    for cipher in &rows.ciphers {
        let Some(endpoint) = &cipher.endpoint else {
            continue;
        };
        snapshots
            .entry(endpoint.clone())
            .or_default()
            .ciphers
            .get_or_insert_with(BTreeSet::new)
            .insert((cipher.protocol_name.clone(), cipher.cipher_name.clone()));
    }
    for rating in &rows.ratings {
        let Some(endpoint) = rating
            .endpoint
            .as_ref()
            .filter(|_| rating.category == ENDPOINT_RATING_CATEGORY)
        else {
            continue;
        };
        snapshots.entry(endpoint.clone()).or_default().rating =
            rating_snapshot(rating.scan_id, rating.grade.as_deref(), Some(rating.score))?;
    }
    Ok(snapshots)
}

/// The aggregate protocols both scans established, by identity, as their
/// stored names: the comparison `--compare` and `--changes` report.
fn aggregate_protocol_diff(previous: &[ProtocolRecord], current: &[ProtocolRecord]) -> SetDiff {
    let uncertain = uncertain_protocols(previous, current).protocols;
    let established = |protocols: &[ProtocolRecord]| -> BTreeMap<String, String> {
        protocols
            .iter()
            .filter(|p| p.enabled)
            .map(|p| (protocol_identity(&p.protocol_name), p.protocol_name.clone()))
            .filter(|(identity, _)| !uncertain.contains(identity))
            .collect()
    };
    let (before, after) = (established(previous), established(current));
    SetDiff {
        added: identity_difference(&after, &before),
        removed: identity_difference(&before, &after),
    }
}

/// The aggregate suites added and removed, as `<protocol>:<suite>`, leaving
/// out uncertain cipher lists.
fn aggregate_cipher_diff(
    previous_protocols: &[ProtocolRecord],
    current_protocols: &[ProtocolRecord],
    previous: &[CipherRecord],
    current: &[CipherRecord],
) -> SetDiff {
    let uncertain = uncertain_protocols(previous_protocols, current_protocols).cipher_lists;
    let comparable = |ciphers: &[CipherRecord]| -> BTreeMap<String, String> {
        ciphers
            .iter()
            .map(|c| {
                (
                    format!("{}:{}", protocol_identity(&c.protocol_name), c.cipher_name),
                    (protocol_identity(&c.protocol_name), cipher_label(c)),
                )
            })
            .filter(|(_, (protocol, _))| !uncertain.contains(protocol))
            .map(|(identity, (_, label))| (identity, label))
            .collect()
    };
    let (before, after) = (comparable(previous), comparable(current));
    SetDiff {
        added: identity_difference(&after, &before),
        removed: identity_difference(&before, &after),
    }
}

/// Whether a scan's aggregate enumerated cipher suites: it stored a suite,
/// or a protocol whose enumeration accepted none.
fn ciphers_enumerated(protocols: &[ProtocolRecord], ciphers: &[CipherRecord]) -> bool {
    protocols.iter().any(|p| p.ciphers_enumerated) || !ciphers.is_empty()
}

/// The names of the identities `left` has and `right` lacks, sorted.
fn identity_difference(
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
) -> Vec<String> {
    let names: BTreeSet<String> = left
        .iter()
        .filter(|(identity, _)| !right.contains_key(*identity))
        .map(|(_, name)| name.clone())
        .collect();
    names.into_iter().collect()
}

/// Per-address changes between two loaded scans (see the module comment).
pub(crate) fn endpoint_changes_between(
    (previous_id, previous_scan): (i64, &ScanRecord),
    (current_id, current_scan): (i64, &ScanRecord),
    previous: StoredScanRows,
    current: StoredScanRows,
) -> crate::Result<StoredEndpointChanges> {
    let previous_endpoints = endpoint_snapshots(&previous)?;
    let current_endpoints = endpoint_snapshots(&current)?;
    if previous_endpoints.is_empty() || current_endpoints.is_empty() {
        return Ok(StoredEndpointChanges {
            changes: Vec::new(),
            previous,
            current,
        });
    }
    let aggregate_protocols = |rows: &StoredScanRows| -> Vec<ProtocolRecord> {
        rows.protocols
            .iter()
            .filter(|p| p.endpoint.is_none())
            .cloned()
            .collect()
    };
    let aggregate_ciphers = |rows: &StoredScanRows| -> Vec<CipherRecord> {
        rows.ciphers
            .iter()
            .filter(|c| c.endpoint.is_none())
            .cloned()
            .collect()
    };
    let (protocols_before, protocols_after) = (
        aggregate_protocols(&previous),
        aggregate_protocols(&current),
    );
    let (ciphers_before, ciphers_after) =
        (aggregate_ciphers(&previous), aggregate_ciphers(&current));
    let protocol_diff = aggregate_protocol_diff(&protocols_before, &protocols_after);
    let cipher_diff = aggregate_cipher_diff(
        &protocols_before,
        &protocols_after,
        &ciphers_before,
        &ciphers_after,
    );
    let rating_before = rating_snapshot(
        previous_id,
        previous_scan.overall_grade.as_deref(),
        previous_scan.overall_score,
    )?;
    let rating_after = rating_snapshot(
        current_id,
        current_scan.overall_grade.as_deref(),
        current_scan.overall_score,
    )?;
    let aggregate = AggregateChanges {
        protocols: &protocol_diff,
        ciphers: &cipher_diff,
        protocols_compared: !protocols_before.is_empty() && !protocols_after.is_empty(),
        ciphers_compared: ciphers_enumerated(&protocols_before, &ciphers_before)
            && ciphers_enumerated(&protocols_after, &ciphers_after),
        rating: match (&rating_before, &rating_after) {
            (Some(before), Some(after)) if before != after => Some((before, after)),
            _ => None,
        },
    };
    let mut not_compared = Vec::new();
    let changes = compare_endpoints(
        &previous_endpoints,
        &current_endpoints,
        &aggregate,
        &mut not_compared,
    );
    #[rustfmt::skip]
    tracing::debug!(event_name = "database.history.endpoints_compared", endpoints_changed = changes.len(), sections_not_compared = not_compared.len(), outcome = "compared", "Per-address protocols, suites and grades compared");
    Ok(StoredEndpointChanges {
        changes,
        previous,
        current,
    })
}

fn fetch_error(table: &'static str) -> impl Fn(sqlx::Error) -> crate::TlsError {
    move |e| crate::TlsError::DatabaseError(format!("Failed to fetch {table}: {e}"))
}

impl CipherRunDatabase {
    /// Every protocol, cipher suite and rating row of a scan, aggregate and
    /// per-address alike.
    pub(crate) async fn stored_scan_rows(&self, scan_id: i64) -> crate::Result<StoredScanRows> {
        const PROTOCOLS: &str = "SELECT protocol_id, scan_id, protocol_name, enabled, preferred, inconclusive, cipher_list_incomplete, ciphers_enumerated, endpoint FROM protocols WHERE scan_id = ";
        const CIPHERS: &str = "SELECT cipher_id, scan_id, protocol_name, cipher_name, key_exchange, authentication, encryption, mac, bits, forward_secrecy, strength, endpoint FROM cipher_suites WHERE scan_id = ";
        const RATINGS: &str = "SELECT rating_id, scan_id, category, score, grade, rationale, endpoint FROM ratings WHERE scan_id = ";
        let placeholder = match self.pool() {
            DatabasePool::Postgres(_) => "$1",
            DatabasePool::Sqlite(_) => "?",
        };
        let (protocols, ciphers, ratings) = match self.pool() {
            DatabasePool::Postgres(pool) => (
                sqlx::query_as(sqlx::AssertSqlSafe(format!("{PROTOCOLS}{placeholder}")))
                    .bind(scan_id)
                    .fetch_all(pool)
                    .await
                    .map_err(fetch_error("protocols"))?,
                sqlx::query_as(sqlx::AssertSqlSafe(format!("{CIPHERS}{placeholder}")))
                    .bind(scan_id)
                    .fetch_all(pool)
                    .await
                    .map_err(fetch_error("ciphers"))?,
                sqlx::query_as(sqlx::AssertSqlSafe(format!("{RATINGS}{placeholder}")))
                    .bind(scan_id)
                    .fetch_all(pool)
                    .await
                    .map_err(fetch_error("ratings"))?,
            ),
            DatabasePool::Sqlite(pool) => (
                sqlx::query_as(sqlx::AssertSqlSafe(format!("{PROTOCOLS}{placeholder}")))
                    .bind(scan_id)
                    .fetch_all(pool)
                    .await
                    .map_err(fetch_error("protocols"))?,
                sqlx::query_as(sqlx::AssertSqlSafe(format!("{CIPHERS}{placeholder}")))
                    .bind(scan_id)
                    .fetch_all(pool)
                    .await
                    .map_err(fetch_error("ciphers"))?,
                sqlx::query_as(sqlx::AssertSqlSafe(format!("{RATINGS}{placeholder}")))
                    .bind(scan_id)
                    .fetch_all(pool)
                    .await
                    .map_err(fetch_error("ratings"))?,
            ),
        };
        Ok(StoredScanRows {
            protocols,
            ciphers,
            ratings,
        })
    }

    /// The per-address changes between two stored scans.
    pub(crate) async fn stored_endpoint_changes(
        &self,
        previous: &ScanRecord,
        current: &ScanRecord,
        previous_id: i64,
        current_id: i64,
    ) -> crate::Result<StoredEndpointChanges> {
        let previous_rows = self.stored_scan_rows(previous_id).await?;
        let current_rows = self.stored_scan_rows(current_id).await?;
        endpoint_changes_between(
            (previous_id, previous),
            (current_id, current),
            previous_rows,
            current_rows,
        )
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::PersistedScan;
    use crate::application::persistence::test_support::MxHostFixture;
    use crate::application::persistence::{PersistedCipher, PersistedProtocol, PersistedRating};
    use crate::db::analytics::test_support::setup_db;
    use crate::db::analytics::{ChangeSeverity, ChangeTracker, ScanComparator};
    use std::sync::Arc;

    /// One address's (or, with `endpoint` `None`, the aggregate's) rows:
    /// the protocols it supports out of TLS 1.0/1.2/1.3, its TLS 1.2 suites
    /// and its grade.
    #[derive(Clone)]
    struct Rows {
        endpoint: Option<&'static str>,
        supported: &'static [&'static str],
        suites: &'static [&'static str],
        grade: Option<(&'static str, i32)>,
        inconclusive: &'static [&'static str],
        incomplete: &'static [&'static str],
        /// TLS 1.2's suites were enumerated (even with none accepted).
        enumerated: bool,
    }

    fn rows(
        endpoint: Option<&'static str>,
        supported: &'static [&'static str],
        suites: &'static [&'static str],
        grade: Option<(&'static str, i32)>,
    ) -> Rows {
        Rows {
            endpoint,
            supported,
            suites,
            grade,
            inconclusive: &[],
            incomplete: &[],
            enumerated: true,
        }
    }

    fn persisted_scan(aggregate: &Rows, endpoints: &[Rows]) -> PersistedScan {
        let mut scan = PersistedScan {
            target_hostname: "multi.example".to_string(),
            target_port: 443,
            principal_id: None,
            tenant_id: None,
            created_by_key_id: None,
            overall_grade: aggregate.grade.map(|(grade, _)| grade.to_string()),
            overall_score: aggregate.grade.map(|(_, score)| score as u8),
            scan_duration_ms: 0,
            revocation: None,
            protocols: Vec::new(),
            ciphers: Vec::new(),
            vulnerabilities: Vec::new(),
            conclusive_vulnerability_checks: Default::default(),
            unprobed_certificate_chains: Vec::new(),
            ratings: Vec::new(),
            certificates: Vec::new(),
        };
        for rows in std::iter::once(aggregate).chain(endpoints) {
            let endpoint = rows.endpoint.map(str::to_string);
            for protocol in ["TLS 1.0", "TLS 1.2", "TLS 1.3"] {
                scan.protocols.push(PersistedProtocol {
                    protocol_name: protocol.to_string(),
                    enabled: rows.supported.contains(&protocol),
                    preferred: false,
                    inconclusive: rows.inconclusive.contains(&protocol),
                    cipher_list_incomplete: rows.incomplete.contains(&protocol),
                    ciphers_enumerated: rows.enumerated && protocol == "TLS 1.2",
                    endpoint: endpoint.clone(),
                });
            }
            for suite in rows.suites {
                scan.ciphers.push(PersistedCipher {
                    protocol_name: "TLS 1.2".to_string(),
                    cipher_name: suite.to_string(),
                    key_exchange: None,
                    authentication: None,
                    encryption: None,
                    mac: None,
                    bits: None,
                    forward_secrecy: true,
                    strength: if *suite == "WEAK" { "low" } else { "high" }.to_string(),
                    endpoint: endpoint.clone(),
                });
            }
            if let (Some(endpoint), Some((grade, score))) = (&endpoint, rows.grade) {
                scan.ratings.push(PersistedRating {
                    category: ENDPOINT_RATING_CATEGORY.to_string(),
                    score,
                    grade: Some(grade.to_string()),
                    rationale: None,
                    endpoint: Some(endpoint.clone()),
                });
            }
        }
        // The aggregate's category scores, and a category row of an address
        // that is not its overall grade, are not per-address grades.
        scan.ratings.push(PersistedRating {
            category: "protocol".to_string(),
            score: 90,
            grade: None,
            rationale: None,
            endpoint: None,
        });
        scan.ratings
            .extend(endpoints.first().map(|rows| PersistedRating {
                category: "protocol".to_string(),
                score: 10,
                grade: Some("F".to_string()),
                rationale: None,
                endpoint: rows.endpoint.map(str::to_string),
            }));
        scan
    }

    async fn store(db: &CipherRunDatabase, aggregate: &Rows, endpoints: &[Rows]) -> i64 {
        db.store_scan(&persisted_scan(aggregate, endpoints))
            .await
            .expect("scan should be stored")
    }

    async fn compare(
        db: &Arc<CipherRunDatabase>,
        older: i64,
        newer: i64,
    ) -> crate::db::analytics::ScanComparison {
        ScanComparator::new(db.clone())
            .compare_scans(older, newer)
            .await
            .expect("scans should compare")
    }

    async fn tracked(
        db: &Arc<CipherRunDatabase>,
        older: i64,
        newer: i64,
    ) -> Vec<crate::db::analytics::ChangeEvent> {
        ChangeTracker::new(db.clone())
            .detect_changes_between(older, newer)
            .await
            .expect("changes should be detected")
    }

    /// A backend dropping TLS 1.3 and a suite and losing grade, while the
    /// worst-case aggregate stays the same, is reported for that address
    /// only; a new address is left to the aggregate, and per-address rows
    /// never reach the aggregate sections.
    async fn assert_masked_backend_change_is_reported(db: Arc<CipherRunDatabase>) {
        let aggregate = rows(None, &["TLS 1.2"], &["A", "B"], Some(("B", 70)));
        let weak = rows(
            Some("192.0.2.2"),
            &["TLS 1.2"],
            &["A", "B"],
            Some(("B", 70)),
        );
        let older = store(
            &db,
            &aggregate,
            &[
                rows(
                    Some("192.0.2.1"),
                    &["TLS 1.2", "TLS 1.3"],
                    &["A", "B"],
                    Some(("A", 90)),
                ),
                weak.clone(),
            ],
        )
        .await;
        let newer = store(
            &db,
            &aggregate,
            &[
                rows(Some("192.0.2.1"), &["TLS 1.2"], &["A"], Some(("A-", 85))),
                weak,
                rows(Some("192.0.2.3"), &["TLS 1.0"], &["WEAK"], Some(("F", 0))),
            ],
        )
        .await;

        let comparison = compare(&db, older, newer).await;
        assert!(comparison.protocol_diff.added.is_empty(), "{comparison:?}");
        assert!(comparison.protocol_diff.removed.is_empty());
        assert!(comparison.cipher_diff.added.is_empty());
        assert!(comparison.cipher_diff.removed.is_empty());
        assert!(!comparison.rating_diff.overall_changed);
        assert!(
            comparison
                .rating_diff
                .component_diffs
                .iter()
                .all(|diff| !diff.changed)
        );
        let [change] = comparison.endpoint_changes.as_slice() else {
            panic!("{:?}", comparison.endpoint_changes);
        };
        assert_eq!(change.endpoint, "192.0.2.1");
        assert_eq!(change.protocols.removed, ["TLS 1.3"]);
        assert!(change.protocols.added.is_empty());
        assert_eq!(change.ciphers.removed, ["TLS 1.2:B"]);
        assert_eq!(
            change.previous_rating,
            Some(RatingSnapshot {
                grade: "A".to_string(),
                score: 90
            })
        );
        assert_eq!(
            change.current_rating,
            Some(RatingSnapshot {
                grade: "A-".to_string(),
                score: 85
            })
        );
        assert_eq!(comparison.summary.protocol_changes, 1);
        assert_eq!(comparison.summary.cipher_changes, 1);
        assert_eq!(comparison.summary.rating_changes, 1);
        assert_eq!(comparison.summary.total_changes, 3);
        let json = serde_json::to_value(&comparison).unwrap();
        assert_eq!(json["endpoint_changes"][0]["endpoint"], "192.0.2.1");

        let events = tracked(&db, older, newer).await;
        let described: Vec<(&str, &ChangeSeverity)> = events
            .iter()
            .map(|event| (event.description.as_str(), &event.severity))
            .collect();
        assert_eq!(
            described,
            [
                (
                    "Protocol removed on 192.0.2.1: TLS 1.3",
                    &ChangeSeverity::Medium
                ),
                (
                    "Cipher removed on 192.0.2.1: B [TLS 1.2]",
                    &ChangeSeverity::Info
                ),
                ("Overall rating changed on 192.0.2.1", &ChangeSeverity::High),
            ]
        );
        assert_eq!(events[2].previous_value.as_deref(), Some("A (90)"));
        assert_eq!(events[2].current_value.as_deref(), Some("A- (85)"));
    }

    /// An address whose enumeration accepted no suite lost every suite it
    /// had; one whose suites were not enumerated is not compared.
    async fn assert_enumerated_empty_cipher_list_is_compared(db: Arc<CipherRunDatabase>) {
        let aggregate = rows(None, &["TLS 1.2"], &["A", "B"], None);
        let address = rows(Some("192.0.2.1"), &["TLS 1.2"], &["A", "B"], None);
        let older = store(&db, &aggregate, std::slice::from_ref(&address)).await;
        let mut emptied = rows(Some("192.0.2.1"), &["TLS 1.2"], &[], None);
        let newer = store(&db, &aggregate, std::slice::from_ref(&emptied)).await;
        emptied.enumerated = false;
        let unmeasured = store(&db, &aggregate, &[emptied]).await;

        let comparison = compare(&db, older, newer).await;
        let [change] = comparison.endpoint_changes.as_slice() else {
            panic!("{:?}", comparison.endpoint_changes);
        };
        assert_eq!(change.endpoint, "192.0.2.1");
        assert_eq!(change.ciphers.removed, ["TLS 1.2:A", "TLS 1.2:B"]);
        assert!(change.ciphers.added.is_empty());
        let events = tracked(&db, older, newer).await;
        let described: Vec<&str> = events.iter().map(|e| e.description.as_str()).collect();
        assert_eq!(
            described,
            [
                "Cipher removed on 192.0.2.1: A [TLS 1.2]",
                "Cipher removed on 192.0.2.1: B [TLS 1.2]"
            ]
        );

        let comparison = compare(&db, older, unmeasured).await;
        assert!(comparison.endpoint_changes.is_empty(), "{comparison:?}");
        assert!(tracked(&db, older, unmeasured).await.is_empty());
    }

    #[tokio::test]
    async fn an_enumerated_empty_cipher_list_is_compared() {
        assert_enumerated_empty_cipher_list_is_compared(
            setup_db("endpoint-changes-empty-ciphers").await,
        )
        .await;
    }

    #[tokio::test]
    async fn a_backend_change_the_aggregate_masks_is_reported() {
        assert_masked_backend_change_is_reported(setup_db("endpoint-changes-masked").await).await;
    }

    /// Stores the `--mx` aggregate of `hosts` (name, supports TLS 1.3, TLS
    /// 1.2 suites, grade, score) as `--store` does.
    async fn store_mx(db: &CipherRunDatabase, hosts: &[MxHostFixture]) -> i64 {
        let scan = crate::application::persistence::test_support::persisted_mx_scan(hosts);
        db.store_scan(&scan).await.expect("scan should be stored")
    }

    /// The MX host that is not the domain's weakest dropping TLS 1.3 and a
    /// suite and losing grade leaves the worst-case domain aggregate as it
    /// was; `--compare` and `--changes` still report it for that host.
    async fn assert_masked_mx_host_change_is_reported(db: Arc<CipherRunDatabase>) {
        use crate::rating::grader::Grade;

        let weak = ("mx2.mail.example", false, &["A"][..], Grade::B, 70);
        let older = store_mx(
            &db,
            &[("mx1.mail.example", true, &["A", "B"], Grade::A, 90), weak],
        )
        .await;
        let newer = store_mx(
            &db,
            &[("mx1.mail.example", false, &["A"], Grade::A, 85), weak],
        )
        .await;

        let comparison = compare(&db, older, newer).await;
        assert!(!comparison.rating_diff.overall_changed, "{comparison:?}");
        let [change] = comparison.endpoint_changes.as_slice() else {
            panic!("{:?}", comparison.endpoint_changes);
        };
        assert_eq!(change.endpoint, "mx1.mail.example");
        assert_eq!(change.protocols.removed, ["TLS 1.3"]);
        assert_eq!(change.ciphers.removed, ["TLS 1.2:B"]);
        assert_eq!(
            change.current_rating,
            Some(RatingSnapshot {
                grade: "A".to_string(),
                score: 85
            })
        );

        let events = tracked(&db, older, newer).await;
        let on_host: Vec<&str> = events
            .iter()
            .map(|event| event.description.as_str())
            .filter(|description| description.contains(" on "))
            .collect();
        assert_eq!(
            on_host,
            [
                "Protocol removed on mx1.mail.example: TLS 1.3",
                "Cipher removed on mx1.mail.example: B [TLS 1.2]",
                "Overall rating changed on mx1.mail.example",
            ]
        );
    }

    #[tokio::test]
    async fn an_mx_host_change_the_domain_aggregate_masks_is_reported() {
        assert_masked_mx_host_change_is_reported(setup_db("endpoint-changes-mx").await).await;
    }

    #[cfg(feature = "db-postgres")]
    #[tokio::test]
    async fn postgres_reports_a_backend_change_the_aggregate_masks() {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        use std::str::FromStr;

        let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
            return;
        };
        let admin = PgPoolOptions::new()
            .connect_with(PgConnectOptions::from_str(&url).expect("test URL should be valid"))
            .await
            .expect("test PostgreSQL should accept connections");
        let schema = format!(
            "cipherrun_endpoint_changes_{}",
            uuid::Uuid::new_v4().simple()
        );
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&admin)
            .await
            .expect("test schema should be created");
        let pool = PgPoolOptions::new()
            .connect_with(
                PgConnectOptions::from_str(&url)
                    .expect("test URL should be valid")
                    .options([("search_path", schema.as_str())]),
            )
            .await
            .expect("test PostgreSQL schema should accept connections");
        let pool = DatabasePool::Postgres(pool);
        crate::db::run_migrations(&pool)
            .await
            .expect("PostgreSQL migrations should apply");
        let db = Arc::new(CipherRunDatabase::from_pool(pool));
        assert_masked_backend_change_is_reported(db.clone()).await;
        assert_masked_mx_host_change_is_reported(db.clone()).await;
        assert_enumerated_empty_cipher_list_is_compared(db.clone()).await;
        sqlx::query("DROP TABLE ratings")
            .execute(match db.pool() {
                DatabasePool::Postgres(pool) => pool,
                DatabasePool::Sqlite(_) => unreachable!("PostgreSQL pool"),
            })
            .await
            .expect("ratings table should drop");
        let error = db
            .stored_scan_rows(1)
            .await
            .expect_err("missing table should fail");
        assert!(
            error.to_string().contains("Failed to fetch ratings"),
            "{error}"
        );
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&admin)
            .await
            .expect("test schema should be removed");
    }

    #[tokio::test]
    async fn a_change_every_address_made_like_the_aggregate_is_reported_once() {
        let db = setup_db("endpoint-changes-lockstep").await;
        let older = store(
            &db,
            &rows(None, &["TLS 1.0", "TLS 1.2"], &["A"], Some(("B", 70))),
            &[
                rows(
                    Some("192.0.2.1"),
                    &["TLS 1.0", "TLS 1.2"],
                    &["A"],
                    Some(("B", 70)),
                ),
                rows(
                    Some("192.0.2.2"),
                    &["TLS 1.0", "TLS 1.2"],
                    &["A"],
                    Some(("B", 70)),
                ),
            ],
        )
        .await;
        let newer = store(
            &db,
            &rows(None, &["TLS 1.2"], &["A", "C"], Some(("A", 90))),
            &[
                rows(
                    Some("192.0.2.1"),
                    &["TLS 1.2"],
                    &["A", "C"],
                    Some(("A", 90)),
                ),
                rows(
                    Some("192.0.2.2"),
                    &["TLS 1.2"],
                    &["A", "C"],
                    Some(("A", 90)),
                ),
            ],
        )
        .await;

        let comparison = compare(&db, older, newer).await;
        assert_eq!(comparison.protocol_diff.removed, ["TLS 1.0"]);
        assert!(comparison.endpoint_changes.is_empty(), "{comparison:?}");
        // TLS 1.0 removed, suite C added, the overall rating.
        assert_eq!(comparison.summary.protocol_changes, 1);
        assert_eq!(comparison.summary.cipher_changes, 1);
        assert_eq!(comparison.summary.rating_changes, 1);
        assert!(
            tracked(&db, older, newer)
                .await
                .iter()
                .all(|event| !event.description.contains(" on 192.0.2."))
        );
    }

    #[tokio::test]
    async fn scans_without_per_address_rows_compare_no_address() {
        let db = setup_db("endpoint-changes-pre-migration").await;
        // Stored before per-address rows: only the aggregate.
        let older = store(&db, &rows(None, &["TLS 1.2"], &["A"], Some(("B", 70))), &[]).await;
        let newer = store(
            &db,
            &rows(None, &["TLS 1.2"], &["A"], Some(("B", 70))),
            &[rows(
                Some("192.0.2.1"),
                &["TLS 1.0", "TLS 1.2"],
                &["WEAK"],
                Some(("C", 50)),
            )],
        )
        .await;

        let comparison = compare(&db, older, newer).await;
        assert!(comparison.endpoint_changes.is_empty());
        assert_eq!(comparison.summary.total_changes, 0, "{comparison:?}");
        let events = tracked(&db, older, newer).await;
        assert!(events.is_empty(), "{events:?}");
    }

    #[tokio::test]
    async fn inconclusive_protocols_and_incomplete_lists_of_an_address_are_not_changes() {
        let db = setup_db("endpoint-changes-uncertain").await;
        let aggregate = rows(None, &["TLS 1.2", "TLS 1.3"], &["A", "B"], None);
        let older = store(
            &db,
            &aggregate,
            &[rows(
                Some("192.0.2.1"),
                &["TLS 1.2", "TLS 1.3"],
                &["A", "B"],
                None,
            )],
        )
        .await;
        let mut uncertain = rows(Some("192.0.2.1"), &["TLS 1.2"], &["A"], None);
        uncertain.inconclusive = &["TLS 1.3"];
        uncertain.incomplete = &["TLS 1.2"];
        let newer = store(&db, &aggregate, &[uncertain]).await;

        let comparison = compare(&db, older, newer).await;
        assert!(comparison.endpoint_changes.is_empty(), "{comparison:?}");
    }

    #[tokio::test]
    async fn invalid_stored_scores_and_query_failures_are_errors() {
        let db = setup_db("endpoint-changes-errors").await;
        let older = store(
            &db,
            &rows(None, &["TLS 1.2"], &["A"], None),
            &[rows(
                Some("192.0.2.1"),
                &["TLS 1.2"],
                &["A"],
                Some(("A", 300)),
            )],
        )
        .await;
        let error = ScanComparator::new(db.clone())
            .compare_scans(older, older)
            .await
            .expect_err("an out-of-range score should fail");
        assert!(
            error
                .to_string()
                .contains(&format!("Invalid rating score for scan {older}: 300")),
            "{error}"
        );

        db.pool()
            .execute("DROP TABLE cipher_suites", Vec::new())
            .await
            .expect("cipher table should drop");
        let error = db
            .stored_scan_rows(older)
            .await
            .expect_err("missing table should fail");
        assert!(
            error.to_string().contains("Failed to fetch ciphers"),
            "{error}"
        );
    }
}
