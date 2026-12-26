use super::*;
use crate::mail_security::dns::TlsaAnswer;
use crate::pqc::dnssec::DnssecValidation;
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn allow_private() -> ScanRequestNetwork {
    ScanRequestNetwork {
        allow_private: true,
        ..Default::default()
    }
}

fn allow_cidr(cidr: &str) -> ScanRequestNetwork {
    ScanRequestNetwork {
        allow_cidrs: vec![cidr.parse().unwrap()],
        ..Default::default()
    }
}

#[derive(Default)]
pub(crate) struct FakeDns {
    pub txt: HashMap<String, Result<Vec<String>, String>>,
    pub addresses: HashMap<String, Result<Vec<IpAddr>, String>>,
}

#[async_trait]
impl MailDnsSource for FakeDns {
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        self.txt.get(name).cloned().unwrap_or(Ok(Vec::new()))
    }
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, String> {
        self.addresses.get(name).cloned().unwrap_or(Ok(Vec::new()))
    }
    async fn address_dnssec(&self, _name: &str) -> DnssecValidation {
        DnssecValidation::Indeterminate
    }
    async fn tlsa(&self, _name: &str) -> Result<TlsaAnswer, String> {
        Ok(TlsaAnswer {
            records: Vec::new(),
            dnssec: DnssecValidation::Indeterminate,
        })
    }
    async fn mx_dnssec(&self, _domain: &str) -> DnssecValidation {
        DnssecValidation::Indeterminate
    }
}

pub(crate) struct FakeFetcher {
    pub result: Result<FetchedPolicy, String>,
    pub calls: Mutex<Vec<(String, Vec<IpAddr>)>>,
}

impl FakeFetcher {
    pub(crate) fn new(result: Result<FetchedPolicy, String>) -> Self {
        Self {
            result,
            calls: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl PolicyFetcher for FakeFetcher {
    async fn fetch(&self, host: &str, addresses: &[IpAddr]) -> Result<FetchedPolicy, String> {
        self.calls
            .lock()
            .unwrap()
            .push((host.to_string(), addresses.to_vec()));
        self.result.clone()
    }
}

const ENFORCE: &str = "version: STSv1\r\nmode: enforce\r\nmx: mx1.example.com\r\nmx: *.mail.example.com\r\nmax_age: 604800\r\n";

fn policy(body: &str) -> Result<FetchedPolicy, String> {
    Ok(FetchedPolicy {
        body: body.to_string(),
        content_type: Some("text/plain; charset=utf-8".to_string()),
    })
}

fn dns_with(txt: &[&str]) -> FakeDns {
    let mut dns = FakeDns::default();
    dns.txt.insert(
        "_mta-sts.example.com".to_string(),
        Ok(txt.iter().map(|r| r.to_string()).collect()),
    );
    dns.addresses.insert(
        "mta-sts.example.com".to_string(),
        Ok(vec!["93.184.215.14".parse().unwrap()]),
    );
    dns
}

fn mx(hosts: &[(&str, Option<bool>)]) -> Vec<(String, Option<bool>)> {
    hosts.iter().map(|(h, v)| (h.to_string(), *v)).collect()
}

#[test]
fn policy_values_escape_control_characters() {
    let (p, errors) = parse_policy(
        "version: STSv1\nmode: enforce\u{1b}[2J\nmx: mx\u{1b}]0;x.example.com\nmax_age: 1\u{7}\n",
    );
    assert_eq!(p.mode.as_deref(), Some("enforce\\1B[2J"));
    assert_eq!(p.mx, ["mx\\1B]0;x.example.com"]);
    assert!(
        errors.contains(&"invalid_max_age: 1\\07".to_string()),
        "{errors:?}"
    );
}

#[test]
fn policy_parsing_vectors() {
    let (p, errors) = parse_policy(ENFORCE);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(p.version.as_deref(), Some("STSv1"));
    assert_eq!(p.mode.as_deref(), Some("enforce"));
    assert_eq!(p.mx, ["mx1.example.com", "*.mail.example.com"]);
    assert_eq!(p.max_age, Some(604800));

    let (_, errors) =
        parse_policy("version: STSv1\nmode: none\nmax_age: 86400\nnoise line\nfoo: bar\n");
    assert!(errors.is_empty(), "mode none needs no mx: {errors:?}");

    let (_, errors) = parse_policy("mode: testing\nmax_age: 99999999999\n");
    assert_eq!(
        errors,
        [
            "invalid_max_age: 99999999999",
            "missing_or_invalid_version",
            "missing_mx"
        ]
    );
    // RFC 8461 §3.2: max_age is 1*10DIGIT, so a sign is not a valid value.
    let (p, errors) = parse_policy("version: STSv1\nmode: none\nmax_age: +86400\n");
    assert_eq!(p.max_age, None);
    assert_eq!(errors, ["invalid_max_age: +86400"]);

    let (_, errors) = parse_policy("version: STSv2\nmode: strict\n");
    assert_eq!(
        errors,
        [
            "missing_or_invalid_version",
            "missing_or_invalid_mode",
            "missing_max_age"
        ]
    );
}

#[test]
fn mx_pattern_matching_vectors() {
    assert!(mx_matches("mx1.example.com", "MX1.example.com."));
    assert!(mx_matches("*.mail.example.com", "a.mail.example.com"));
    assert!(!mx_matches("*.mail.example.com", "a.b.mail.example.com"));
    assert!(!mx_matches("*.mail.example.com", "mail.example.com"));
    assert!(!mx_matches("*.example.com", ".example.com"));
    assert!(!mx_matches("*.example.com", "localhost"));
    assert!(!mx_matches("mx1.example.com", "mx2.example.com"));
}

#[test]
fn txt_record_parsing_vectors() {
    let records = vec![
        "v=STSv1; id=20190429T010101".to_string(),
        "v=spf1 -all".to_string(),
        "  v = STSv1 ;id=x".to_string(),
    ];
    assert_eq!(versioned(&records, "STSv1").len(), 2);
    assert!(valid_id("20190429T010101"));
    assert!(!valid_id(""));
    assert!(!valid_id("has-dash"));
    assert!(!valid_id(&"a".repeat(33)));
}

#[tokio::test]
async fn enforce_policy_covering_every_mx_is_valid() {
    let dns = dns_with(&["v=STSv1; id=abc123", "unrelated"]);
    let fetcher = FakeFetcher::new(policy(ENFORCE));
    let hosts = mx(&[
        ("mx1.example.com", Some(true)),
        ("x.mail.example.com", None),
    ]);
    let report = assess_mta_sts(
        &dns,
        &fetcher,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::Valid, "{report:?}");
    assert_eq!(report.id.as_deref(), Some("abc123"));
    assert_eq!(
        report.policy_url,
        "https://mta-sts.example.com/.well-known/mta-sts.txt"
    );
    assert_eq!(
        report.mx_coverage[1].matched_pattern.as_deref(),
        Some("*.mail.example.com")
    );
    assert!(report.warnings.is_empty());
    let calls = fetcher.calls.lock().unwrap();
    assert_eq!(calls[0].0, "mta-sts.example.com");
}

#[tokio::test]
async fn enforce_policy_flags_uncovered_mx_and_invalid_certificates() {
    let dns = dns_with(&["v=STSv1; id=abc"]);
    let fetcher = FakeFetcher::new(Ok(FetchedPolicy {
        body: ENFORCE.to_string(),
        content_type: Some("text/html".to_string()),
    }));
    let hosts = mx(&[
        ("mx1.example.com", Some(false)),
        ("rogue.example.net", None),
    ]);
    let report = assess_mta_sts(
        &dns,
        &fetcher,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::Invalid);
    assert_eq!(
        report.errors,
        [
            "mx_certificate_invalid: mx1.example.com",
            "mx_not_in_policy: rogue.example.net"
        ]
    );
    assert_eq!(report.warnings, ["policy_content_type_not_text_plain"]);
}

#[tokio::test]
async fn an_invalid_policy_or_record_does_not_enforce_its_mx_list() {
    // RFC 8461 sections 3.1 and 3.2: a syntactically invalid TXT record or
    // policy means the domain has no usable MTA-STS policy, so senders
    // deliver as without one and an unlisted MX or a bad certificate does
    // not stop delivery.
    let hosts = mx(&[
        ("mx1.example.com", Some(false)),
        ("rogue.example.net", None),
    ]);
    let bad_policy = FakeFetcher::new(policy(
        "version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: soon\n",
    ));
    let report = assess_mta_sts(
        &dns_with(&["v=STSv1; id=abc"]),
        &bad_policy,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::Invalid);
    assert_eq!(report.errors, ["invalid_max_age: soon"]);
    assert_eq!(
        report.warnings,
        [
            "mx_certificate_invalid: mx1.example.com",
            "mx_not_in_policy: rogue.example.net"
        ]
    );

    let report = assess_mta_sts(
        &dns_with(&["v=STSv1; id=not-valid!"]),
        &FakeFetcher::new(policy(ENFORCE)),
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.errors, ["invalid_or_missing_id"]);
    assert_eq!(report.warnings.len(), 2, "{report:?}");
}

#[tokio::test]
async fn testing_mode_reports_problems_as_warnings_and_none_mode_skips_them() {
    let dns = dns_with(&["v=STSv1; id=abc"]);
    let testing = FakeFetcher::new(Ok(FetchedPolicy {
        body: "version: STSv1\nmode: testing\nmx: other.example.com\nmax_age: 86400\n".into(),
        content_type: None,
    }));
    let hosts = mx(&[("mx1.example.com", Some(false))]);
    let report = assess_mta_sts(
        &dns,
        &testing,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::Valid);
    assert_eq!(report.warnings.len(), 3);

    let none = FakeFetcher::new(policy("version: STSv1\nmode: none\nmax_age: 86400\n"));
    let report = assess_mta_sts(&dns, &none, "example.com", 25, &hosts, &Default::default()).await;
    assert_eq!(report.status, MtaStsStatus::Valid);
    assert!(report.warnings.is_empty());
    assert_eq!(report.mx_coverage[0].matched_pattern, None);
}

#[tokio::test]
async fn another_port_leaves_certificates_unchecked_and_says_so() {
    // MTA-STS certificate validation covers MX delivery on port 25; a
    // submission certificate (587) says nothing about it.
    let dns = dns_with(&["v=STSv1; id=abc"]);
    let hosts = mx(&[("mx1.example.com", None)]);
    let enforce = FakeFetcher::new(policy(ENFORCE));
    let report = assess_mta_sts(
        &dns,
        &enforce,
        "example.com",
        587,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::Valid, "{report:?}");
    assert_eq!(report.warnings, ["mx_certificates_not_checked: port 587"]);

    let none = FakeFetcher::new(policy("version: STSv1\nmode: none\nmax_age: 86400\n"));
    let report = assess_mta_sts(&dns, &none, "example.com", 465, &hosts, &Default::default()).await;
    assert!(report.warnings.is_empty());
    let missing = assess_mta_sts(
        &dns_with(&[]),
        &none,
        "example.com",
        465,
        &hosts,
        &Default::default(),
    )
    .await;
    assert!(missing.warnings.is_empty());
}

#[tokio::test]
async fn txt_record_problems_are_reported() {
    let fetcher = FakeFetcher::new(policy(ENFORCE));
    let hosts = mx(&[("mx1.example.com", None)]);

    let none = assess_mta_sts(
        &dns_with(&[]),
        &fetcher,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(none.status, MtaStsStatus::NotPublished);

    let multiple = dns_with(&["v=STSv1; id=a", "v=STSv1; id=b"]);
    let report = assess_mta_sts(
        &multiple,
        &fetcher,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::Invalid);
    assert_eq!(report.errors, ["multiple_sts_txt_records"]);

    let bad_id = dns_with(&["v=STSv1; id=not-valid!"]);
    let report = assess_mta_sts(
        &bad_id,
        &fetcher,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::Invalid);
    assert_eq!(report.errors, ["invalid_or_missing_id"]);

    let mut failing = FakeDns::default();
    failing
        .txt
        .insert("_mta-sts.example.com".into(), Err("servfail".into()));
    let report = assess_mta_sts(
        &failing,
        &fetcher,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::DnsError);
    assert_eq!(report.errors, ["txt_lookup_failed: servfail"]);
    // Only the record with a bad id (still a policy) was fetched.
    assert_eq!(fetcher.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn policy_fetch_respects_ssrf_rules_and_reports_failures() {
    let hosts = mx(&[("mx1.example.com", None)]);
    let ok = FakeFetcher::new(policy(ENFORCE));

    let mut private = dns_with(&["v=STSv1; id=a"]);
    private.addresses.insert(
        "mta-sts.example.com".into(),
        Ok(vec!["127.0.0.1".parse().unwrap()]),
    );
    let report = assess_mta_sts(
        &private,
        &ok,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::PolicyUnavailable);
    assert_eq!(
        report.errors,
        ["policy_fetch_failed: policy_host_private_address"]
    );
    assert_eq!(ok.calls.lock().unwrap().len(), 0);
    let allowed = assess_mta_sts(&private, &ok, "example.com", 25, &hosts, &allow_private()).await;
    assert_eq!(allowed.status, MtaStsStatus::Valid);
    // `--allow-cidr` admits a policy host inside its range, like the MX hosts.
    let in_scope = assess_mta_sts(
        &private,
        &ok,
        "example.com",
        25,
        &hosts,
        &allow_cidr("127.0.0.0/8"),
    )
    .await;
    assert_eq!(in_scope.status, MtaStsStatus::Valid);
    let out_of_scope = assess_mta_sts(
        &private,
        &ok,
        "example.com",
        25,
        &hosts,
        &allow_cidr("10.0.0.0/8"),
    )
    .await;
    assert_eq!(
        out_of_scope.errors,
        ["policy_fetch_failed: policy_host_private_address"]
    );

    let mut unresolved = dns_with(&["v=STSv1; id=a"]);
    unresolved
        .addresses
        .insert("mta-sts.example.com".into(), Ok(Vec::new()));
    let report = assess_mta_sts(
        &unresolved,
        &ok,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(
        report.errors,
        ["policy_fetch_failed: policy_host_not_resolved"]
    );

    let mut lookup_failed = dns_with(&["v=STSv1; id=a"]);
    lookup_failed
        .addresses
        .insert("mta-sts.example.com".into(), Err("timeout".into()));
    let report = assess_mta_sts(
        &lookup_failed,
        &ok,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.errors, ["policy_fetch_failed: timeout"]);

    let logs = std::sync::Arc::new(Mutex::new(Vec::new()));
    let writer_logs = std::sync::Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || LogWriter(std::sync::Arc::clone(&writer_logs)))
        .finish();
    let _guard = crate::test_tracing::set_subscriber(subscriber);
    let failing = FakeFetcher::new(Err("http_status_404".into()));
    let report = assess_mta_sts(
        &dns_with(&["v=STSv1; id=a"]),
        &failing,
        "example.com",
        25,
        &hosts,
        &Default::default(),
    )
    .await;
    assert_eq!(report.status, MtaStsStatus::PolicyUnavailable);
    assert_eq!(report.errors, ["policy_fetch_failed: http_status_404"]);
    let logs = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
    assert!(logs.contains(POLICY_FETCH_FAILED), "{logs}");
    assert!(
        logs.contains("\"error_code\":\"http_status_404\""),
        "{logs}"
    );
    assert!(logs.contains(MTA_STS_ASSESSED), "{logs}");
    assert!(logs.contains("\"status\":\"policy_unavailable\""), "{logs}");
}

pub(crate) struct LogWriter(pub(crate) std::sync::Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn tls_rpt_record_vectors() {
    let mut dns = FakeDns::default();
    let mut set = |records: Vec<&str>| {
        dns.txt.insert(
            "_smtp._tls.example.com".into(),
            Ok(records.into_iter().map(String::from).collect()),
        );
    };
    set(vec![
        "v=TLSRPTv1; rua=mailto:tls@example.com, https://r.example.com/v1",
    ]);
    let report = assess_tls_rpt(&dns, "example.com").await;
    assert!(report.published);
    assert_eq!(
        report.rua,
        ["mailto:tls@example.com", "https://r.example.com/v1"]
    );
    assert!(report.errors.is_empty());

    let mut dns = FakeDns::default();
    dns.txt.insert(
        "_smtp._tls.example.com".into(),
        Ok(vec!["v=TLSRPTv1;".into()]),
    );
    let report = assess_tls_rpt(&dns, "example.com").await;
    assert_eq!(report.errors, ["missing_rua"]);

    // RFC 8460 §3: only mailto: and https: destinations receive reports.
    dns.txt.insert(
        "_smtp._tls.example.com".into(),
        Ok(vec![
            "v=TLSRPTv1; rua=MAILTO:ok@x,http://r.example.com/v1,tls@example.com,,https:".into(),
        ]),
    );
    let report = assess_tls_rpt(&dns, "example.com").await;
    assert!(report.published);
    assert_eq!(
        report.errors,
        [
            "unsupported_rua_uri: http://r.example.com/v1",
            "unsupported_rua_uri: tls@example.com",
            "unsupported_rua_uri: ",
            "unsupported_rua_uri: https:"
        ]
    );

    dns.txt.insert(
        "_smtp._tls.example.com".into(),
        Ok(vec![
            "v=TLSRPTv1; rua=mailto:a@x".into(),
            "v=TLSRPTv1; rua=mailto:b@x".into(),
        ]),
    );
    let report = assess_tls_rpt(&dns, "example.com").await;
    assert_eq!(report.errors, ["multiple_tlsrpt_records"]);
    assert!(!report.published);

    dns.txt
        .insert("_smtp._tls.example.com".into(), Err("servfail".into()));
    let report = assess_tls_rpt(&dns, "example.com").await;
    assert_eq!(report.errors, ["txt_lookup_failed: servfail"]);

    let report = assess_tls_rpt(&FakeDns::default(), "example.com").await;
    assert_eq!(
        FakeDns::default().mx_dnssec("example.com").await,
        DnssecValidation::Indeterminate
    );
    assert!(!report.published);
    assert!(report.errors.is_empty());
}

#[test]
fn status_labels_and_codes() {
    for status in [
        MtaStsStatus::NotPublished,
        MtaStsStatus::Valid,
        MtaStsStatus::Invalid,
        MtaStsStatus::PolicyUnavailable,
        MtaStsStatus::DnsError,
    ] {
        assert!(!status.label().is_empty());
        assert_eq!(serde_json::to_value(status).unwrap(), status.code());
    }
    let fetcher = HttpsPolicyFetcher::default();
    assert_eq!(fetcher.port, 443);
    assert!(fetcher.roots.is_none());
    // Without test roots the client trusts the system store.
    let _ = crate::utils::rustls_provider::install_default();
    assert!(
        fetcher
            .client(POLICY_HOST, &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)])
            .is_ok()
    );
}

// ---- Local HTTPS policy server -------------------------------------------

const POLICY_HOST: &str = "mta-sts.example.test";

struct TlsFixture {
    port: u16,
    root: reqwest::Certificate,
}

/// Serve `response` once per connection over TLS with a certificate for
/// `POLICY_HOST`; returns the port and the (self-signed) root to trust.
async fn spawn_policy_server(response: Vec<u8>) -> TlsFixture {
    let _ = crate::utils::rustls_provider::install_default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cert = rcgen::generate_simple_self_signed(vec![POLICY_HOST.to_string()]).unwrap();
    let root = reqwest::Certificate::from_der(cert.cert.der()).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().as_ref().to_vec());
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
        cert.signing_key.serialize_der(),
    ));
    let config = crate::utils::rustls_provider::test_config::server_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let response = response.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buffer = [0; 2048];
                let _ = tls.read(&mut buffer).await;
                let _ = tls.write_all(&response).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    TlsFixture { port, root }
}

fn http_response(status: &str, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn loopback() -> Vec<IpAddr> {
    vec!["127.0.0.1".parse().unwrap()]
}

#[tokio::test]
async fn https_fetcher_reads_policy_from_local_server() {
    let fixture = spawn_policy_server(http_response(
        "200 OK",
        "Content-Type: text/plain\r\n",
        ENFORCE,
    ))
    .await;
    let fetcher =
        HttpsPolicyFetcher::for_test(fixture.port, Duration::from_secs(5), vec![fixture.root]);
    let fetched = fetcher.fetch(POLICY_HOST, &loopback()).await.unwrap();
    assert_eq!(fetched.body, ENFORCE);
    assert_eq!(fetched.content_type.as_deref(), Some("text/plain"));
}

#[tokio::test]
async fn https_fetcher_does_not_follow_redirects_and_reports_status() {
    let fixture = spawn_policy_server(http_response(
        "301 Moved Permanently",
        "Location: https://evil.example/\r\n",
        "",
    ))
    .await;
    let fetcher =
        HttpsPolicyFetcher::for_test(fixture.port, Duration::from_secs(5), vec![fixture.root]);
    assert_eq!(
        fetcher.fetch(POLICY_HOST, &loopback()).await,
        Err("http_status_301".to_string())
    );
}

#[tokio::test]
async fn https_fetcher_accepts_only_http_200() {
    // RFC 8461 §3.3: any status other than 200 is a policy fetch failure,
    // even another 2xx carrying a well-formed policy body.
    for (status, code) in [("204 No Content", 204), ("206 Partial Content", 206)] {
        let fixture = spawn_policy_server(http_response(
            status,
            "Content-Type: text/plain\r\n",
            ENFORCE,
        ))
        .await;
        let fetcher =
            HttpsPolicyFetcher::for_test(fixture.port, Duration::from_secs(5), vec![fixture.root]);
        assert_eq!(
            fetcher.fetch(POLICY_HOST, &loopback()).await,
            Err(format!("http_status_{code}"))
        );
    }
}

#[tokio::test]
async fn https_fetcher_caps_the_policy_size() {
    let body = "x".repeat(MAX_POLICY_BYTES as usize + 1);
    let fixture = spawn_policy_server(http_response("200 OK", "", &body)).await;
    let fetcher =
        HttpsPolicyFetcher::for_test(fixture.port, Duration::from_secs(5), vec![fixture.root]);
    assert_eq!(
        fetcher.fetch(POLICY_HOST, &loopback()).await,
        Err("policy_too_large_or_unreadable".to_string())
    );
}

#[tokio::test]
async fn https_fetcher_rejects_untrusted_or_misnamed_certificates() {
    let fixture = spawn_policy_server(http_response("200 OK", "", ENFORCE)).await;
    // Trust a different root: the server certificate is untrusted.
    let other = rcgen::generate_simple_self_signed(vec![POLICY_HOST.to_string()]).unwrap();
    let other_root = reqwest::Certificate::from_der(other.cert.der()).unwrap();
    let fetcher =
        HttpsPolicyFetcher::for_test(fixture.port, Duration::from_secs(5), vec![other_root]);
    assert_eq!(
        fetcher.fetch(POLICY_HOST, &loopback()).await,
        Err("tls_certificate_invalid".to_string())
    );
    // Trusted root but the wrong host name.
    let fetcher =
        HttpsPolicyFetcher::for_test(fixture.port, Duration::from_secs(5), vec![fixture.root]);
    assert_eq!(
        fetcher.fetch("mta-sts.other.test", &loopback()).await,
        Err("tls_certificate_invalid".to_string())
    );
}

#[tokio::test]
async fn https_fetcher_maps_connection_failures_and_timeouts() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let root = spawn_policy_server(Vec::new()).await.root;
    let fetcher = HttpsPolicyFetcher::for_test(port, Duration::from_secs(5), vec![root.clone()]);
    assert_eq!(
        fetcher.fetch(POLICY_HOST, &loopback()).await,
        Err("request_failed".to_string())
    );

    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let fetcher = HttpsPolicyFetcher::for_test(port, Duration::from_millis(200), vec![root]);
    assert_eq!(
        fetcher.fetch(POLICY_HOST, &loopback()).await,
        Err("timeout".to_string())
    );
    drop(silent);
}
