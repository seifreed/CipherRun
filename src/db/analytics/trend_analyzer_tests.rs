use super::*;
use crate::db::analytics::test_support::{
    insert_cipher, insert_protocol, insert_scan, insert_vulnerability, setup_db,
};
use chrono::{Duration, Utc};
use std::collections::BTreeMap;

#[test]
fn test_cutoff_days_ago_rejects_invalid_days() {
    assert!(cutoff_days_ago(0).is_err());
    assert!(cutoff_days_ago(-1).is_err());
    assert!(cutoff_days_ago(i64::MAX).is_err());
    assert!(cutoff_days_ago(100_000_000).is_err());
}

#[test]
fn trend_statistics_return_neutral_values_for_empty_and_single_point_inputs() {
    assert_eq!(TrendAnalyzer::calculate_mean(&[]), 0.0);
    assert_eq!(TrendAnalyzer::calculate_median(&mut []), 0);
    assert_eq!(TrendAnalyzer::calculate_usize_median(&mut []), 0);
    assert_eq!(TrendAnalyzer::calculate_std_dev(&[], 0.0), 0.0);
    assert_eq!(TrendAnalyzer::calculate_std_dev(&[42], 42.0), 0.0);

    let one_rating = [(Utc::now(), 42)];
    let one_count = [(Utc::now(), 42usize)];
    assert_eq!(
        TrendAnalyzer::determine_trend_direction(&one_rating),
        TrendDirection::Stable
    );
    assert_eq!(
        TrendAnalyzer::determine_usize_trend_direction(&one_count),
        TrendDirection::Stable
    );
    assert_eq!(
        TrendAnalyzer::determine_usize_trend_direction_higher_is_better(&one_count),
        TrendDirection::Stable
    );
    assert_eq!(TrendAnalyzer::forecast_linear(&[]), None);
    assert_eq!(TrendAnalyzer::forecast_linear(&one_rating), None);
}

#[test]
fn required_scan_id_validates_persisted_history_rows() {
    let unpersisted = crate::db::ScanRecord::new("example.com".to_string(), 443);
    assert!(
        TrendAnalyzer::required_scan_id(&unpersisted)
            .unwrap_err()
            .to_string()
            .contains("missing its scan ID")
    );

    let mut persisted = unpersisted;
    persisted.scan_id = Some(42);
    assert_eq!(TrendAnalyzer::required_scan_id(&persisted).unwrap(), 42);
}

#[test]
fn test_calculate_mean() {
    let values = vec![80, 85, 90, 95, 100];
    let mean = TrendAnalyzer::calculate_mean(&values);
    assert_eq!(mean, 90.0);
}

#[test]
fn test_calculate_median_odd() {
    let mut values = vec![80, 85, 90, 95, 100];
    let median = TrendAnalyzer::calculate_median(&mut values);
    assert_eq!(median, 90);
}

#[test]
fn test_calculate_median_even() {
    let mut values = vec![80, 85, 90, 95];
    let median = TrendAnalyzer::calculate_median(&mut values);
    assert_eq!(median, 87);
}

#[test]
fn test_calculate_usize_median_even() {
    let mut values = vec![1usize, 4usize];
    let median = TrendAnalyzer::calculate_usize_median(&mut values);
    assert_eq!(median, 2);

    let mut odd_values = vec![9usize, 3, 5];
    assert_eq!(TrendAnalyzer::calculate_usize_median(&mut odd_values), 5);
}

#[test]
fn test_vulnerability_trend_serializes_severity_distribution_deterministically() {
    let mut first_distribution = BTreeMap::new();
    first_distribution.insert("medium".to_string(), 2);
    first_distribution.insert("high".to_string(), 1);

    let mut second_distribution = BTreeMap::new();
    second_distribution.insert("high".to_string(), 1);
    second_distribution.insert("medium".to_string(), 2);

    let first = VulnerabilityTrend {
        data_points: vec![],
        mean: 0.0,
        median: 0,
        severity_distribution: first_distribution,
        direction: TrendDirection::Stable,
    };
    let second = VulnerabilityTrend {
        data_points: vec![],
        mean: 0.0,
        median: 0,
        severity_distribution: second_distribution,
        direction: TrendDirection::Stable,
    };

    let first_json = serde_json::to_string(&first).expect("serialization should succeed");
    let second_json = serde_json::to_string(&second).expect("serialization should succeed");

    assert_eq!(first_json, second_json);
    assert!(
        first_json.find("\"high\":1").expect("high severity")
            < first_json.find("\"medium\":2").expect("medium severity")
    );
}

#[test]
fn test_calculate_std_dev() {
    let values = vec![80, 85, 90, 95, 100];
    let mean = TrendAnalyzer::calculate_mean(&values);
    let std_dev = TrendAnalyzer::calculate_std_dev(&values, mean);
    assert!(std_dev > 7.0 && std_dev < 8.0);
}

#[test]
fn test_trend_direction() {
    let improving = vec![
        (Utc::now(), 70),
        (Utc::now(), 75),
        (Utc::now(), 80),
        (Utc::now(), 85),
    ];
    assert_eq!(
        TrendAnalyzer::determine_trend_direction(&improving),
        TrendDirection::Improving
    );

    let degrading = vec![
        (Utc::now(), 90),
        (Utc::now(), 85),
        (Utc::now(), 80),
        (Utc::now(), 75),
    ];
    assert_eq!(
        TrendAnalyzer::determine_trend_direction(&degrading),
        TrendDirection::Degrading
    );
}

#[test]
fn test_trend_direction_stable_and_usize() {
    let stable = vec![(Utc::now(), 80), (Utc::now(), 81), (Utc::now(), 79)];
    assert_eq!(
        TrendAnalyzer::determine_trend_direction(&stable),
        TrendDirection::Stable
    );

    let improving = vec![(Utc::now(), 10usize), (Utc::now(), 5usize)];
    assert_eq!(
        TrendAnalyzer::determine_usize_trend_direction(&improving),
        TrendDirection::Improving
    );

    let degrading = vec![(Utc::now(), 1usize), (Utc::now(), 10usize)];
    assert_eq!(
        TrendAnalyzer::determine_usize_trend_direction(&degrading),
        TrendDirection::Degrading
    );
}

#[test]
fn test_strong_cipher_trend_direction_higher_is_better() {
    let base = Utc::now();

    // A growing strong-cipher count is an improvement.
    let increasing = vec![
        (base, 2usize),
        (base + Duration::minutes(1), 5usize),
        (base + Duration::minutes(2), 9usize),
    ];
    assert_eq!(
        TrendAnalyzer::determine_usize_trend_direction_higher_is_better(&increasing),
        TrendDirection::Improving
    );

    // A shrinking strong-cipher count is a regression.
    let decreasing = vec![
        (base, 9usize),
        (base + Duration::minutes(1), 5usize),
        (base + Duration::minutes(2), 2usize),
    ];
    assert_eq!(
        TrendAnalyzer::determine_usize_trend_direction_higher_is_better(&decreasing),
        TrendDirection::Degrading
    );

    let stable = vec![(base, 5usize), (base + Duration::minutes(1), 5usize)];
    assert_eq!(
        TrendAnalyzer::determine_usize_trend_direction_higher_is_better(&stable),
        TrendDirection::Stable
    );
}

#[test]
fn test_forecast_linear() {
    let points = vec![(Utc::now(), 60), (Utc::now(), 70), (Utc::now(), 80)];
    let forecast = TrendAnalyzer::forecast_linear(&points).unwrap();
    assert!(forecast >= 80);
}

#[test]
fn test_trend_functions_are_order_independent() {
    let base = Utc::now();
    let rating_points_desc = vec![
        (base + Duration::minutes(2), 80),
        (base + Duration::minutes(1), 70),
        (base, 60),
    ];
    assert_eq!(
        TrendAnalyzer::determine_trend_direction(&rating_points_desc),
        TrendDirection::Improving
    );
    assert_eq!(
        TrendAnalyzer::forecast_linear(&rating_points_desc),
        Some(90)
    );

    let vuln_points_desc = vec![
        (base + Duration::minutes(2), 15usize),
        (base + Duration::minutes(1), 10usize),
        (base, 5usize),
    ];
    assert_eq!(
        TrendAnalyzer::determine_usize_trend_direction(&vuln_points_desc),
        TrendDirection::Degrading
    );
}

#[tokio::test]
async fn test_trend_analyzer_with_database_data() {
    let db = setup_db("trend").await;
    let hostname = "2001:db8::1";
    let port = 443;

    let scan1 = insert_scan(
        &db,
        hostname,
        port,
        Utc::now() - Duration::days(2),
        Some("A"),
        Some(95),
    )
    .await;
    let scan2 = insert_scan(
        &db,
        hostname,
        port,
        Utc::now() - Duration::days(1),
        Some("B"),
        Some(80),
    )
    .await;

    insert_protocol(&db, scan1, "TLS 1.3", true, true).await;
    insert_protocol(&db, scan1, "TLS 1.2", true, false).await;
    insert_protocol(&db, scan2, "TLS 1.2", true, true).await;
    insert_protocol(&db, scan2, "SSLv3", true, false).await;

    insert_cipher(&db, scan1, "TLS 1.3", "TLS_AES_128_GCM_SHA256", "strong").await;
    insert_cipher(&db, scan2, "TLS 1.2", "AES128-SHA", "weak").await;

    insert_vulnerability(&db, scan1, "ROBOT", "high").await;
    insert_vulnerability(&db, scan2, "SWEET32", "medium").await;
    insert_vulnerability(&db, scan2, "LOGJAM", "low").await;

    let analyzer = TrendAnalyzer::new(db.clone());

    let rating = analyzer
        .analyze_rating_trend(hostname, port, 30)
        .await
        .expect("rating trend should succeed");
    assert_eq!(rating.data_points.len(), 2);
    assert!(rating.mean > 0.0);

    let vuln = analyzer
        .analyze_vulnerability_trend(hostname, port, 30)
        .await
        .expect("vulnerability trend should succeed");
    assert_eq!(vuln.data_points.len(), 2);
    // One vuln of each severity was inserted across the two scans; the
    // distribution must preserve those counts, not truncate them to zero.
    assert_eq!(vuln.severity_distribution.get("high"), Some(&1));
    assert_eq!(vuln.severity_distribution.get("medium"), Some(&1));
    assert_eq!(vuln.severity_distribution.get("low"), Some(&1));

    let protocol = analyzer
        .analyze_protocol_trend(hostname, port, 30)
        .await
        .expect("protocol trend should succeed");
    assert!(protocol.summary.contains("TLS 1.3 adoption"));

    let cipher = analyzer
        .analyze_cipher_strength_trend(hostname, port, 30)
        .await
        .expect("cipher trend should succeed");
    assert_eq!(cipher.data_points.len(), 2);

    let report = analyzer
        .generate_trend_report(hostname, port, 30)
        .await
        .expect("trend report should succeed");
    assert!(report.contains("TREND ANALYSIS REPORT"));
    assert!(report.contains("RATING TREND"));
    assert!(report.contains("Target: [2001:db8::1]:443"));

    let high_pos = report
        .find("  high: ")
        .expect("high severity line should exist");
    let medium_pos = report
        .find("  medium: ")
        .expect("medium severity line should exist");
    let low_pos = report
        .find("  low: ")
        .expect("low severity line should exist");
    assert!(high_pos < medium_pos);
    assert!(medium_pos < low_pos);
}

#[tokio::test]
async fn trend_detail_queries_read_all_scan_data_tables() {
    let db = setup_db("trend-details").await;
    let scan_id = insert_scan(&db, "details.example", 443, Utc::now(), Some("A"), Some(90)).await;
    insert_protocol(&db, scan_id, "TLS 1.3", true, true).await;
    insert_cipher(&db, scan_id, "TLS 1.3", "TLS_AES_128_GCM_SHA256", "strong").await;
    insert_vulnerability(&db, scan_id, "ROBOT", "high").await;
    // One address's own rows (multi-IP scan) are not the scan's aggregate.
    for statement in [
        "INSERT INTO protocols (scan_id, protocol_name, enabled, preferred, endpoint) VALUES (?, 'SSLv3', TRUE, FALSE, '192.0.2.1')",
        "INSERT INTO cipher_suites (scan_id, protocol_name, cipher_name, forward_secrecy, strength, endpoint) VALUES (?, 'SSLv3', 'RC4-MD5', FALSE, 'weak', '192.0.2.1')",
    ] {
        let DatabasePool::Sqlite(pool) = db.pool() else {
            panic!("expected sqlite pool");
        };
        sqlx::query(statement)
            .bind(scan_id)
            .execute(pool)
            .await
            .expect("per-address row should insert");
    }

    let analyzer = TrendAnalyzer::new(db);
    assert_eq!(
        analyzer.get_vulnerabilities(scan_id).await.unwrap().len(),
        1
    );
    assert_eq!(analyzer.get_protocols(scan_id).await.unwrap().len(), 1);
    assert_eq!(analyzer.get_ciphers(scan_id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn trend_detail_queries_preserve_database_errors() {
    let db = setup_db("trend-query-errors").await;
    let analyzer = TrendAnalyzer::new(db.clone());

    for (table, drop_sql) in [
        ("vulnerabilities", "DROP TABLE vulnerabilities"),
        ("protocols", "DROP TABLE protocols"),
        ("cipher_suites", "DROP TABLE cipher_suites"),
    ] {
        let crate::db::DatabasePool::Sqlite(pool) = db.pool() else {
            panic!("trend test fixture must use SQLite");
        };
        sqlx::query(drop_sql)
            .execute(pool)
            .await
            .expect("test table should be removed");

        let error = match table {
            "vulnerabilities" => analyzer.get_vulnerabilities(1).await.map(|_| ()),
            "protocols" => analyzer.get_protocols(1).await.map(|_| ()),
            "cipher_suites" => analyzer.get_ciphers(1).await.map(|_| ()),
            _ => unreachable!("table list is fixed"),
        }
        .expect_err("missing table should fail the query");
        assert!(
            matches!(&error, crate::TlsError::DatabaseError(message) if message.contains("Failed to fetch")),
            "query error should retain its operation context: {error}"
        );
    }
}

#[tokio::test]
async fn trend_detail_queries_report_missing_table_errors() {
    let db = setup_db("trend-missing-detail-tables").await;
    let analyzer = TrendAnalyzer::new(db.clone());
    let crate::db::DatabasePool::Sqlite(pool) = db.pool() else {
        panic!("test database should use SQLite");
    };

    sqlx::query("DROP TABLE vulnerabilities")
        .execute(pool)
        .await
        .unwrap();
    assert!(analyzer.get_vulnerabilities(1).await.is_err());

    sqlx::query("DROP TABLE protocols")
        .execute(pool)
        .await
        .unwrap();
    assert!(analyzer.get_protocols(1).await.is_err());

    sqlx::query("DROP TABLE cipher_suites")
        .execute(pool)
        .await
        .unwrap();
    assert!(analyzer.get_ciphers(1).await.is_err());
}

#[cfg(feature = "db-postgres")]
#[tokio::test]
async fn trend_detail_queries_read_postgres_tables() {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;

    let Ok(url) = std::env::var("CIPHERRUN_TEST_POSTGRES_URL") else {
        return;
    };
    let options = PgConnectOptions::from_str(&url).expect("test URL should be valid");
    let admin = PgPoolOptions::new()
        .connect_with(options.clone())
        .await
        .expect("test PostgreSQL should accept connections");
    let schema = format!("cipherrun_trend_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&admin)
        .await
        .expect("test schema should be created");
    let pool = PgPoolOptions::new()
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await
        .expect("test schema should accept connections");
    for statement in [
        "CREATE TABLE vulnerabilities (vuln_id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL, vulnerability_type TEXT NOT NULL, severity TEXT NOT NULL, description TEXT, cve_id TEXT, affected_component TEXT)",
        "CREATE TABLE protocols (protocol_id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL, protocol_name TEXT NOT NULL, enabled BOOLEAN NOT NULL, preferred BOOLEAN NOT NULL, inconclusive BOOLEAN NOT NULL DEFAULT FALSE, cipher_list_incomplete BOOLEAN NOT NULL DEFAULT FALSE, endpoint TEXT)",
        "CREATE TABLE cipher_suites (cipher_id BIGSERIAL PRIMARY KEY, scan_id BIGINT NOT NULL, protocol_name TEXT NOT NULL, cipher_name TEXT NOT NULL, key_exchange TEXT, authentication TEXT, encryption TEXT, mac TEXT, bits INTEGER, forward_secrecy BOOLEAN NOT NULL, strength TEXT NOT NULL, endpoint TEXT)",
    ] {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect("trend detail table should be created");
    }
    sqlx::query("INSERT INTO vulnerabilities (scan_id, vulnerability_type, severity) VALUES (7, 'ROBOT', 'high')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO protocols (scan_id, protocol_name, enabled, preferred) VALUES (7, 'TLS 1.3', TRUE, TRUE)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cipher_suites (scan_id, protocol_name, cipher_name, forward_secrecy, strength) VALUES (7, 'TLS 1.3', 'TLS_AES_128_GCM_SHA256', TRUE, 'strong')")
        .execute(&pool)
        .await
        .unwrap();

    let db = Arc::new(crate::db::CipherRunDatabase::from_pool(
        crate::db::DatabasePool::Postgres(pool.clone()),
    ));
    let analyzer = TrendAnalyzer::new(db);
    assert_eq!(analyzer.get_vulnerabilities(7).await.unwrap().len(), 1);
    assert_eq!(analyzer.get_protocols(7).await.unwrap().len(), 1);
    assert_eq!(analyzer.get_ciphers(7).await.unwrap().len(), 1);

    for (table, drop_sql) in [
        ("vulnerabilities", "DROP TABLE vulnerabilities"),
        ("protocols", "DROP TABLE protocols"),
        ("cipher_suites", "DROP TABLE cipher_suites"),
    ] {
        sqlx::query(drop_sql)
            .execute(&pool)
            .await
            .expect("test table should be removed");
        let error = match table {
            "vulnerabilities" => analyzer.get_vulnerabilities(7).await.map(|_| ()),
            "protocols" => analyzer.get_protocols(7).await.map(|_| ()),
            "cipher_suites" => analyzer.get_ciphers(7).await.map(|_| ()),
            _ => unreachable!("table list is fixed"),
        }
        .expect_err("missing PostgreSQL table should fail the query");
        assert!(
            matches!(&error, crate::TlsError::DatabaseError(message) if message.contains("Failed to fetch")),
            "PostgreSQL query error should retain its operation context: {error}"
        );
    }

    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&admin)
        .await
        .expect("test schema should be removed");
}

#[tokio::test]
async fn protocol_trend_leaves_out_scans_whose_version_test_was_inconclusive() {
    let db = setup_db("protocol-trend-inconclusive").await;
    let now = Utc::now();
    let hostname = "inconclusive.example";
    let mut scans = Vec::new();
    for hours in [3, 2, 1] {
        scans.push(insert_scan(&db, hostname, 443, now - Duration::hours(hours), None, None).await);
    }
    insert_protocol(&db, scans[0], "TLS 1.3", true, true).await;
    insert_protocol(&db, scans[0], "TLS 1.2", true, false).await;
    // Rate limited: both version tests inconclusive.
    insert_protocol(&db, scans[1], "TLS 1.3", false, false).await;
    insert_protocol(&db, scans[1], "TLS 1.2", false, false).await;
    insert_protocol(&db, scans[2], "TLS 1.3", true, true).await;
    insert_protocol(&db, scans[2], "TLS 1.2", false, false).await;
    let DatabasePool::Sqlite(pool) = db.pool() else {
        panic!("expected sqlite pool");
    };
    sqlx::query("UPDATE protocols SET inconclusive = TRUE WHERE scan_id = ?")
        .bind(scans[1])
        .execute(pool)
        .await
        .expect("fixture should mark the protocol tests inconclusive");

    let trend = TrendAnalyzer::new(db.clone())
        .analyze_protocol_trend(hostname, 443, 30)
        .await
        .expect("protocol trend should succeed");

    assert_eq!(
        trend
            .tls13_adoption
            .iter()
            .map(|(_, on)| *on)
            .collect::<Vec<_>>(),
        [true, true]
    );
    assert_eq!(
        trend
            .tls12_usage
            .iter()
            .map(|(_, on)| *on)
            .collect::<Vec<_>>(),
        [true, false]
    );
    assert!(
        trend
            .summary
            .contains("TLS 1.3 adoption: 100.0% (2/2 scans)"),
        "{}",
        trend.summary
    );
}

#[tokio::test]
async fn trend_summary_reports_each_section_without_a_rated_scan() {
    let db = setup_db("trend-summary-unrated").await;
    let hostname = "unrated.example";
    let scan_id = insert_scan(&db, hostname, 443, Utc::now(), None, None).await;
    insert_protocol(&db, scan_id, "TLS 1.3", true, true).await;
    let analyzer = TrendAnalyzer::new(db.clone());

    let summary = analyzer
        .trend_summary(hostname, 443, 30)
        .await
        .expect("a window without a rated scan still has protocol data");
    assert!(summary.rating_trend.is_none());
    assert_eq!(summary.protocol_trend.tls13_adoption.len(), 1);
    assert_eq!(
        summary.no_data.get("rating_trend"),
        Some(&"No scan in this period was rated (-p or --disable-rating).")
    );
    assert!(summary.no_data.contains_key("cipher_strength_trend"));
    assert!(!summary.no_data.contains_key("protocol_trend"));
    let json = serde_json::to_value(&summary).expect("summary serializes");
    assert!(json["rating_trend"].is_null());
    assert_eq!(json["protocol_trend"]["tls13_adoption"][0][1], true);

    let report = analyzer
        .generate_trend_report(hostname, 443, 30)
        .await
        .expect("text report should succeed");
    assert!(report.contains("No scan in this period was rated"));
    assert!(!report.contains("Rating trend analysis failed"));

    let rated_id = insert_scan(&db, hostname, 443, Utc::now(), Some("A"), Some(90)).await;
    insert_cipher(&db, rated_id, "TLS 1.3", "TLS_AES_128_GCM_SHA256", "strong").await;
    let summary = analyzer
        .trend_summary(hostname, 443, 30)
        .await
        .expect("rated window should summarize");
    assert_eq!(summary.rating_trend.map(|t| t.data_points.len()), Some(1));
    assert!(!summary.no_data.contains_key("rating_trend"));
    assert!(!summary.no_data.contains_key("cipher_strength_trend"));

    let err = analyzer
        .trend_summary("nothing.example", 443, 30)
        .await
        .expect_err("a window without scans is an error");
    assert!(err.to_string().contains("No scans found"));
}
