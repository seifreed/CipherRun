use crate::api::models::{error::ApiError, request::ScanOptions};
use crate::application::ScanRequest;
use crate::constants::PORT_HTTPS;
use crate::security::{ValidationError, is_private_ip, validate_target};
use crate::utils::network::{canonical_target, split_target_host_port};
use ipnetwork::IpNetwork;
use std::borrow::Cow;
use std::net::IpAddr;

const EMPTY_SCAN_OPTIONS_ERROR: &str = "Scan options must enable at least one scan phase";
const HTTP_HEADERS_ON_NON_HTTP_ERROR: &str = "test_http_headers sends an HTTPS request to the scanned port, which a STARTTLS or RDP (port 3389) service does not answer; unset test_http_headers (full_scan checks the headers only on HTTPS targets)";

fn invalid_target(error: ValidationError) -> ApiError {
    ApiError::BadRequest(format!("Invalid target: {}", error))
}

fn in_allowed_cidrs(ip: IpAddr, allowed_cidrs: &[IpNetwork]) -> bool {
    allowed_cidrs.iter().any(|cidr| cidr.contains(ip))
}

/// Validate a target the way the scan will reach it: a private IP literal
/// inside `worker_allowed_cidrs` is admitted like a hostname resolving there,
/// and a private name (`localhost`, `*.local`, `*.internal`) is left to the
/// resolved-address check when the administrator configured a scope, as the
/// CLI does with `--allow-cidr`.
/// An `http(s)://host[:port]` target names the endpoint the CLI scans for
/// it (scheme default port, no path, query or credentials), so it is reduced
/// to `host:port` before the `host[:port]` validation.
fn url_target_authority(target: &str) -> Result<Cow<'_, str>, ApiError> {
    if !target.contains("://") {
        return Ok(Cow::Borrowed(target));
    }
    let (host, port) = split_target_host_port(target)
        .map_err(|error| ApiError::BadRequest(format!("Invalid target: {error}")))?;
    Ok(Cow::Owned(canonical_target(
        &host,
        port.unwrap_or(PORT_HTTPS),
    )))
}

fn validate_api_target(
    target: &str,
    allowed_cidrs: &[IpNetwork],
) -> Result<(String, Option<u16>), ApiError> {
    let target = url_target_authority(target)?;
    let target = target.as_ref();
    match validate_target(target, false) {
        Err(ValidationError::SsrfAttempt(refusal)) if !allowed_cidrs.is_empty() => {
            let (hostname, port) = validate_target(target, true).map_err(invalid_target)?;
            match hostname.parse::<IpAddr>() {
                Ok(ip) if !in_allowed_cidrs(ip, allowed_cidrs) => {
                    Err(invalid_target(ValidationError::SsrfAttempt(refusal)))
                }
                _ => Ok((hostname, port)),
            }
        }
        validated => validated.map_err(invalid_target),
    }
}

fn validate_ip_override(ip_override: &str, allowed_cidrs: &[IpNetwork]) -> Result<(), ApiError> {
    let ip: IpAddr = ip_override
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("Invalid IP override: {}", ip_override)))?;

    if is_private_ip(&ip) && !in_allowed_cidrs(ip, allowed_cidrs) {
        return Err(ApiError::BadRequest(format!(
            "Invalid IP override: access to private IP addresses is not allowed: {}",
            ip
        )));
    }

    Ok(())
}

fn map_validation_error(error: crate::TlsError) -> ApiError {
    match error {
        crate::TlsError::InvalidInput { message } => ApiError::BadRequest(message),
        other => ApiError::BadRequest(other.to_string()),
    }
}

/// Refuse at submit time an IP literal (the target, or the `ip` override the
/// scan connects to instead) of the family `ipv4_only`/`ipv6_only` excludes:
/// the job could never connect, and would otherwise be queued (201) only to
/// fail later with an error naming the CLI's `-4`/`-6` flags. Messages name
/// the API fields. Hostnames are left to resolution.
fn validate_address_family(hostname: &str, options: &ScanOptions) -> Result<(), ApiError> {
    let literals = [
        ("target", Some(hostname)),
        ("ip override", options.ip.as_deref()),
    ];
    for (role, value) in literals {
        let Some(Ok(ip)) = value.map(|value| {
            value
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
        }) else {
            continue;
        };
        let conflict = match ip {
            std::net::IpAddr::V4(_) if options.ipv6_only => Some(("IPv4", "ipv6_only")),
            std::net::IpAddr::V6(_) if options.ipv4_only => Some(("IPv6", "ipv4_only")),
            _ => None,
        };
        if let Some((family, field)) = conflict {
            return Err(ApiError::BadRequest(format!(
                "{role} {ip} is an {family} address, but {field} is set; unset {field} or give an address of the other family"
            )));
        }
    }
    Ok(())
}

fn normalized_starttls_protocol(options: &ScanOptions) -> Option<String> {
    options
        .starttls_protocol
        .as_deref()
        .map(str::trim)
        .filter(|protocol| !protocol.is_empty())
        .map(str::to_string)
}

pub fn scan_request_from_target(
    target: &str,
    allowed_cidrs: &[IpNetwork],
) -> Result<ScanRequest, ApiError> {
    let (hostname, parsed_port) = validate_api_target(target, allowed_cidrs)?;
    let port = parsed_port.unwrap_or(PORT_HTTPS);

    Ok(ScanRequest {
        target: Some(canonical_target(&hostname, port)),
        port: Some(port),
        network: crate::application::scan_request::ScanRequestNetwork {
            allow_cidrs: allowed_cidrs.to_vec(),
            private_scope_source:
                crate::application::scan_request::PrivateScopeSource::WorkerAllowedCidrs,
            ..Default::default()
        },
        ..Default::default()
    })
}

/// Build the scan request of an API call. `allowed_cidrs` is the
/// administrator's `worker_allowed_cidrs` scope: it admits private targets and
/// IP overrides inside it and is carried into the request, so the scan applies
/// the same scope to the addresses it resolves.
pub fn scan_request_from_target_and_options(
    target: &str,
    options: &ScanOptions,
    allowed_cidrs: &[IpNetwork],
) -> Result<ScanRequest, ApiError> {
    if !options.has_requested_scan_work() {
        return Err(ApiError::BadRequest(EMPTY_SCAN_OPTIONS_ERROR.to_string()));
    }

    let (hostname, parsed_port) = validate_api_target(target, allowed_cidrs)?;

    if let Some(ip_override) = options.ip.as_deref() {
        validate_ip_override(ip_override, allowed_cidrs)?;
    }
    validate_address_family(&hostname, options)?;

    let starttls_protocol = normalized_starttls_protocol(options);
    let starttls_port = starttls_protocol.as_ref().and_then(|protocol| {
        ScanRequest {
            starttls: crate::application::scan_request::ScanRequestStarttls {
                protocol: Some(protocol.clone()),
                ..Default::default()
            },
            ..Default::default()
        }
        .starttls_port()
    });
    let port = parsed_port.or(starttls_port).unwrap_or(PORT_HTTPS);
    let request = ScanRequest {
        target: Some(canonical_target(&hostname, port)),
        port: Some(port),
        scan: crate::application::scan_request::ScanRequestScan {
            scope: crate::application::scan_request::ScanRequestScope {
                all: options.full_scan,
                full: options.full_scan,
                ..Default::default()
            },
            proto: crate::application::scan_request::ScanRequestProto {
                enabled: options.test_protocols || options.full_scan || starttls_protocol.is_some(),
                ..Default::default()
            },
            ciphers: crate::application::scan_request::ScanRequestCiphers {
                each_cipher: options.test_ciphers || options.full_scan,
                ..Default::default()
            },
            vulns: crate::application::scan_request::ScanRequestVulns {
                vulnerabilities: options.test_vulnerabilities || options.full_scan,
                ..Default::default()
            },
            certs: crate::application::scan_request::ScanRequestCerts {
                analyze_certificates: options.analyze_certificates || options.full_scan,
                ..Default::default()
            },
            prefs: crate::application::scan_request::ScanRequestPrefs {
                // full_scan runs the header check through the baseline, which
                // skips STARTTLS and RDP targets.
                headers: options.test_http_headers,
                ..Default::default()
            },
        },
        network: crate::application::scan_request::ScanRequestNetwork {
            ipv4_only: options.ipv4_only,
            ipv6_only: options.ipv6_only,
            allow_cidrs: allowed_cidrs.to_vec(),
            private_scope_source:
                crate::application::scan_request::PrivateScopeSource::WorkerAllowedCidrs,
            ..Default::default()
        },
        connection: crate::application::scan_request::ScanRequestConnection {
            connect_timeout: Some(options.timeout_seconds),
            socket_timeout: Some(options.timeout_seconds),
            ..Default::default()
        },
        fingerprint: crate::application::scan_request::ScanRequestFingerprint {
            client_simulation: options.client_simulation || options.full_scan,
            ..Default::default()
        },
        starttls: crate::application::scan_request::ScanRequestStarttls {
            protocol: starttls_protocol,
            xmpphost: None,
            ..Default::default()
        },
        ip: options.ip.clone(),
        // API and worker scans have no terminal: phase banners on stdout would
        // interleave with the server's logs.
        presentation_mode: crate::application::OutputPresentationMode::Quiet,
        ..Default::default()
    };

    if options.test_http_headers && request.starttls_protocol().is_some() {
        return Err(ApiError::BadRequest(
            HTTP_HEADERS_ON_NON_HTTP_ERROR.to_string(),
        ));
    }
    request.validate_common().map_err(map_validation_error)?;

    Ok(request)
}

pub fn full_scan_request_from_target(
    target: &str,
    allowed_cidrs: &[IpNetwork],
) -> Result<ScanRequest, ApiError> {
    scan_request_from_target_and_options(target, &ScanOptions::full(), allowed_cidrs)
}

/// Submit-time admission of a queued scan against the API server's own
/// `worker_allowed_cidrs`: a hostname is resolved like the scan will resolve
/// it (`-4`/`-6` filter included) and refused with 400 when an address it
/// would connect to is private and outside the scope, exactly as an IP literal
/// is. The worker that runs the job re-checks every target against its own
/// scope when it connects, so a name that does not resolve here (split-horizon
/// DNS, an outage) or has no address of the requested family is queued and
/// left to the worker instead of refused.
pub async fn admit_resolved_target(request: &ScanRequest) -> Result<(), ApiError> {
    let Some(target) = request.target.as_deref() else {
        return Ok(());
    };
    if request.ip.is_some() {
        // The scan connects to the validated override, not to the name.
        return Ok(());
    }
    let resolved = match crate::utils::network::Target::parse_with_port_override_and_private(
        target, None, true,
    )
    .await
    .and_then(|resolved| request.network.retain_requested_family(resolved))
    {
        Ok(resolved) => resolved,
        Err(error) => {
            #[rustfmt::skip]
            tracing::debug!(event_name = "scan.request.admission_deferred", error_code = error.observability_code(), outcome = "deferred_to_worker", "Target not resolved at submit; the worker checks its scope");
            return Ok(());
        }
    };
    request
        .network
        .validate_resolved_ips(&resolved.ip_addresses)
        .map_err(map_validation_error)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::models::request::ScanOptions;

    #[test]
    fn rejects_empty_target() {
        assert!(scan_request_from_target("", &[]).is_err());
    }

    #[test]
    fn parses_default_port() {
        let request = scan_request_from_target("example.com", &[]).expect("should parse");
        assert_eq!(request.target.as_deref(), Some("example.com:443"));
        assert_eq!(request.port, Some(443));
    }

    #[test]
    fn parses_explicit_port() {
        let request = scan_request_from_target("example.com:8443", &[]).expect("should parse");
        assert_eq!(request.target.as_deref(), Some("example.com:8443"));
        assert_eq!(request.port, Some(8443));
    }

    /// A queued, compliance or policy scan runs inside `--serve`/`--worker`,
    /// whose stdout carries the server logs: phase banners must stay off it.
    #[test]
    fn api_scan_requests_print_no_progress() {
        for options in [ScanOptions::quick(), ScanOptions::full()] {
            let request = scan_request_from_target_and_options("example.com", &options, &[])
                .expect("should parse");
            assert!(request.presentation_mode.suppresses_progress());
        }
        let request = full_scan_request_from_target("example.com", &[]).expect("should parse");
        assert!(request.presentation_mode.suppresses_progress());
    }

    /// The CLI scans `https://host[:port]` targets (README, SKILL.md); the API
    /// accepts the same spelling instead of refusing it as a bad port.
    #[test]
    fn parses_http_url_targets_like_the_cli() {
        let request = scan_request_from_target("https://example.com", &[]).expect("should parse");
        assert_eq!(request.target.as_deref(), Some("example.com:443"));
        assert_eq!(request.port, Some(443));

        let request = scan_request_from_target_and_options(
            "https://example.com:8443/",
            &ScanOptions::quick(),
            &[],
        )
        .expect("should parse");
        assert_eq!(request.target.as_deref(), Some("example.com:8443"));
        assert_eq!(request.port, Some(8443));

        let request =
            scan_request_from_target("http://[2001:4860:4860::8888]", &[]).expect("should parse");
        assert_eq!(request.target.as_deref(), Some("[2001:4860:4860::8888]:80"));

        let path = scan_request_from_target("https://example.com/login", &[])
            .expect_err("a URL path is refused as the CLI refuses it");
        assert!(path.to_string().contains("path, query, or fragment"));

        let private = scan_request_from_target("https://127.0.0.1:8443", &[])
            .expect_err("a URL keeps the private-address check");
        assert!(private.to_string().contains("private IP addresses"));
    }

    #[test]
    fn parses_rooted_fqdn_target() {
        let request = scan_request_from_target("example.com.:8443", &[]).expect("should parse");
        assert_eq!(request.target.as_deref(), Some("example.com:8443"));
        assert_eq!(request.port, Some(8443));
    }

    #[test]
    fn parses_ipv6_target() {
        let request = scan_request_from_target("2001:4860:4860::8888", &[]).expect("should parse");
        assert_eq!(
            request.target.as_deref(),
            Some("[2001:4860:4860::8888]:443")
        );
        assert_eq!(request.port, Some(443));
    }

    #[test]
    fn rejects_private_ip_target() {
        let err =
            scan_request_from_target("127.0.0.1", &[]).expect_err("private target should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn admits_private_ip_target_inside_worker_allowed_cidrs() {
        let allowed: Vec<IpNetwork> = vec!["10.20.0.0/16".parse().unwrap()];

        let request =
            scan_request_from_target_and_options("10.20.1.5:8443", &ScanOptions::full(), &allowed)
                .expect("an IP literal inside the allowed scope should be accepted");
        assert_eq!(request.target.as_deref(), Some("10.20.1.5:8443"));
        assert_eq!(request.network.allow_cidrs, allowed);

        let bracketed = scan_request_from_target("[fd00::5]:443", &["fd00::/8".parse().unwrap()])
            .expect("an IPv6 literal inside the allowed scope should be accepted");
        assert_eq!(bracketed.target.as_deref(), Some("[fd00::5]:443"));

        let outside = scan_request_from_target("10.30.0.1", &allowed)
            .expect_err("an IP literal outside the allowed scope should be refused");
        assert!(outside.to_string().contains("private IP addresses"));
    }

    fn request_for(target: &str, scope: &[&str], options: ScanOptions) -> ScanRequest {
        let scope: Vec<IpNetwork> = scope.iter().map(|cidr| cidr.parse().unwrap()).collect();
        scan_request_from_target_and_options(target, &options, &scope).expect("valid request")
    }

    #[tokio::test]
    async fn admission_judges_resolved_names_like_ip_literals() {
        // `localhost` resolves to loopback, outside a 10.20.0.0/16 scope: the
        // same answer the IP literal 127.0.0.1 gets.
        let outside = request_for("localhost:8443", &["10.20.0.0/16"], ScanOptions::full());
        let error = admit_resolved_target(&outside)
            .await
            .expect_err("a name resolving outside the scope is refused at submit");
        assert!(matches!(error, ApiError::BadRequest(_)), "{error:?}");
        assert!(error.to_string().contains("private/reserved address"));
        // API clients cannot pass CLI flags: the refusal names the server
        // setting that scopes the scan.
        assert!(
            error
                .to_string()
                .contains("outside the server's worker_allowed_cidrs"),
            "{error}"
        );
        assert!(!error.to_string().contains("--allow"), "{error}");

        let inside = request_for(
            "localhost:8443",
            &["127.0.0.0/8", "::1/128"],
            ScanOptions::full(),
        );
        admit_resolved_target(&inside)
            .await
            .expect("a name resolving inside the scope is queued");
    }

    #[tokio::test]
    async fn admission_defers_what_only_the_worker_can_decide() {
        use std::io::Write;

        #[derive(Clone)]
        struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // No address of the requested family (a name whose answer lacks it;
        // an IP literal of the wrong family is refused when the request is
        // built): the worker reports it.
        let mut wrong_family = request_for("10.20.1.5:443", &["10.20.0.0/16"], ScanOptions::full());
        wrong_family.network.ipv6_only = true;
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = Captured(logs.clone());
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        tracing::instrument::WithSubscriber::with_subscriber(
            admit_resolved_target(&wrong_family),
            dispatch,
        )
        .await
        .expect("a family mismatch is left to the worker");
        let output = String::from_utf8(logs.lock().unwrap().clone()).unwrap();
        let event: serde_json::Value = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .find(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "scan.request.admission_deferred"
            })
            .expect("the deferral is logged");
        assert_eq!(event["level"], "DEBUG");
        assert_eq!(event["fields"]["error_code"], "invalid_input");
        assert_eq!(event["fields"]["outcome"], "deferred_to_worker");

        // The scan connects to the validated override, not to the name.
        let overridden = request_for(
            "localhost:443",
            &["10.20.0.0/16"],
            ScanOptions {
                ip: Some("10.20.1.5".to_string()),
                ..ScanOptions::full()
            },
        );
        admit_resolved_target(&overridden)
            .await
            .expect("an IP override inside the scope is queued");

        admit_resolved_target(&ScanRequest::default())
            .await
            .expect("a request without a target has nothing to resolve");
    }

    #[test]
    fn defers_private_names_to_resolution_when_a_scope_is_configured() {
        let allowed: Vec<IpNetwork> = vec!["127.0.0.0/8".parse().unwrap()];

        let request = scan_request_from_target("localhost:8443", &allowed)
            .expect("a private name is checked on its resolved addresses");
        assert_eq!(request.target.as_deref(), Some("localhost:8443"));
        assert_eq!(request.network.allow_cidrs, allowed);
        assert!(scan_request_from_target("localhost", &[]).is_err());
        assert!(scan_request_from_target("example.com:99999", &allowed).is_err());
    }

    #[test]
    fn admits_private_ip_override_inside_worker_allowed_cidrs() {
        let allowed: Vec<IpNetwork> = vec!["192.168.10.0/24".parse().unwrap()];
        let options = ScanOptions {
            test_protocols: true,
            ip: Some("192.168.10.7".to_string()),
            ..Default::default()
        };
        let request =
            scan_request_from_target_and_options("intranet.example.com", &options, &allowed)
                .expect("an override inside the allowed scope should be accepted");
        assert_eq!(request.ip.as_deref(), Some("192.168.10.7"));

        let outside = ScanOptions {
            ip: Some("192.168.11.7".to_string()),
            ..options
        };
        assert!(
            scan_request_from_target_and_options("intranet.example.com", &outside, &allowed)
                .is_err()
        );
    }

    #[test]
    fn full_scan_request_carries_the_allowed_scope() {
        let allowed: Vec<IpNetwork> = vec!["127.0.0.0/8".parse().unwrap()];
        let request = full_scan_request_from_target("127.0.0.1:8443", &allowed)
            .expect("loopback inside the allowed scope should be accepted");
        assert_eq!(request.network.allow_cidrs, allowed);
    }

    #[test]
    fn rejects_empty_scan_options_for_execution_requests() {
        let err = scan_request_from_target_and_options("example.com", &ScanOptions::default(), &[])
            .expect_err("empty options should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn maps_scan_options_into_application_request() {
        let options = ScanOptions {
            analyze_certificates: true,
            test_http_headers: true,
            timeout_seconds: 12,
            ip: Some("8.8.4.4".to_string()),
            ..Default::default()
        };

        let request = scan_request_from_target_and_options("example.com:8443", &options, &[])
            .expect("request should build");

        assert_eq!(request.target.as_deref(), Some("example.com:8443"));
        assert_eq!(request.port, Some(8443));
        assert!(request.scan.certs.analyze_certificates);
        assert!(request.scan.prefs.headers);
        assert_eq!(request.connection.connect_timeout, Some(12));
        assert_eq!(request.connection.socket_timeout, Some(12));
        assert_eq!(request.ip.as_deref(), Some("8.8.4.4"));
    }

    #[test]
    fn starttls_only_request_enables_protocol_phase() {
        let options = ScanOptions {
            starttls_protocol: Some("smtp".to_string()),
            ..Default::default()
        };

        let request = scan_request_from_target_and_options("mail.example.com:25", &options, &[])
            .expect("starttls-only request should build");

        assert!(request.scan.proto.enabled);
        assert_eq!(request.starttls.protocol.as_deref(), Some("smtp"));
    }

    #[test]
    fn starttls_only_request_uses_protocol_default_port() {
        let options = ScanOptions {
            starttls_protocol: Some("smtp".to_string()),
            ..Default::default()
        };

        let request = scan_request_from_target_and_options("mail.example.com", &options, &[])
            .expect("starttls-only request should build");

        assert_eq!(request.target.as_deref(), Some("mail.example.com:25"));
        assert_eq!(request.port, Some(25));
    }

    #[test]
    fn starttls_only_request_uses_xmpp_server_port() {
        let options = ScanOptions {
            starttls_protocol: Some(" xmpp-server ".to_string()),
            ..Default::default()
        };

        let request = scan_request_from_target_and_options("chat.example.com", &options, &[])
            .expect("starttls-only request should build");

        assert_eq!(request.target.as_deref(), Some("chat.example.com:5269"));
        assert_eq!(request.port, Some(5269));
    }

    #[test]
    fn rejects_blank_starttls_protocol_as_empty_scan_options() {
        let options = ScanOptions {
            starttls_protocol: Some(" \t ".to_string()),
            ..Default::default()
        };

        let err = scan_request_from_target_and_options("mail.example.com:25", &options, &[])
            .expect_err("blank STARTTLS protocol should not enable a scan");
        assert!(matches!(err, ApiError::BadRequest(_)));
        assert!(err.to_string().contains(EMPTY_SCAN_OPTIONS_ERROR));
    }

    #[test]
    fn trims_starttls_protocol_before_building_request() {
        let options = ScanOptions {
            starttls_protocol: Some(" SMTP ".to_string()),
            ..Default::default()
        };

        let request = scan_request_from_target_and_options("mail.example.com:25", &options, &[])
            .expect("trimmed STARTTLS protocol should build");

        assert_eq!(request.starttls.protocol.as_deref(), Some("SMTP"));
    }

    #[test]
    fn rejects_conflicting_ip_family_options() {
        let options = ScanOptions {
            test_protocols: true,
            ipv4_only: true,
            ipv6_only: true,
            ..Default::default()
        };

        let err = scan_request_from_target_and_options("example.com", &options, &[])
            .expect_err("conflicting IP family options should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn rejects_an_ip_literal_of_the_excluded_family_at_submit() {
        let options = |ipv4_only, ipv6_only, ip: Option<&str>| ScanOptions {
            test_protocols: true,
            ipv4_only,
            ipv6_only,
            ip: ip.map(str::to_string),
            ..Default::default()
        };
        let cases = [
            (
                "8.8.8.8:443",
                options(false, true, None),
                "target 8.8.8.8 is an IPv4 address, but ipv6_only is set",
            ),
            (
                "[2001:4860:4860::8888]:443",
                options(true, false, None),
                "target 2001:4860:4860::8888 is an IPv6 address, but ipv4_only is set",
            ),
            (
                "example.com",
                options(false, true, Some("8.8.8.8")),
                "ip override 8.8.8.8 is an IPv4 address, but ipv6_only is set",
            ),
        ];
        for (target, options, expected) in cases {
            match scan_request_from_target_and_options(target, &options, &[]) {
                Err(ApiError::BadRequest(message)) => {
                    assert!(message.starts_with(expected), "{message}");
                    assert!(
                        !message.contains("-6") && !message.contains("-4"),
                        "{message}"
                    );
                }
                other => panic!("{target}: expected 400, got {other:?}"),
            }
        }

        // Matching families and hostnames are accepted.
        for (target, options) in [
            ("8.8.8.8:443", options(true, false, None)),
            ("[2001:4860:4860::8888]:443", options(false, true, None)),
            ("example.com", options(false, true, None)),
            (
                "example.com",
                options(false, true, Some("2001:4860:4860::8888")),
            ),
        ] {
            scan_request_from_target_and_options(target, &options, &[])
                .unwrap_or_else(|error| panic!("{target}: {error:?}"));
        }
    }

    #[test]
    fn rejects_zero_timeout() {
        let options = ScanOptions {
            test_protocols: true,
            timeout_seconds: 0,
            ..Default::default()
        };

        let err = scan_request_from_target_and_options("example.com", &options, &[])
            .expect_err("zero timeout should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn rejects_private_ip_override() {
        let options = ScanOptions {
            test_protocols: true,
            ip: Some("127.0.0.1".to_string()),
            ..Default::default()
        };

        let err = scan_request_from_target_and_options("example.com", &options, &[])
            .expect_err("private IP override should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn rejects_malformed_ip_override() {
        let options = ScanOptions {
            test_protocols: true,
            ip: Some("not-an-ip".to_string()),
            ..Default::default()
        };

        let err = scan_request_from_target_and_options("example.com", &options, &[])
            .expect_err("malformed IP override should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn builds_full_scan_request_from_target() {
        let request =
            full_scan_request_from_target("example.com", &[]).expect("request should build");

        assert_eq!(request.target.as_deref(), Some("example.com:443"));
        assert!(request.scan.scope.full);
        assert!(request.scan.proto.enabled);
        assert!(request.scan.ciphers.each_cipher);
        assert!(request.scan.vulns.vulnerabilities);
        assert!(request.scan.certs.analyze_certificates);
        assert!(request.should_run_http_headers_phase());
        assert!(request.fingerprint.client_simulation);
    }

    #[test]
    fn full_scan_request_skips_the_header_check_on_rdp_targets() {
        // The compliance preset must still scan an RDP target, without the
        // HTTPS request that service cannot answer.
        let request = full_scan_request_from_target("rdp.example.com:3389", &[])
            .expect("an RDP target should build a full scan");

        assert!(request.scan.scope.full);
        assert!(!request.should_run_http_headers_phase());
    }

    #[test]
    fn full_scan_with_starttls_skips_the_header_check() {
        let options = ScanOptions {
            starttls_protocol: Some("smtp".to_string()),
            ..ScanOptions::full()
        };
        let request = scan_request_from_target_and_options("mail.example.com", &options, &[])
            .expect("a STARTTLS full scan should build");

        assert!(!request.should_run_http_headers_phase());
    }

    #[test]
    fn rejects_an_explicit_header_check_on_starttls_and_rdp_targets() {
        let starttls = ScanOptions {
            test_http_headers: true,
            starttls_protocol: Some("imap".to_string()),
            ..Default::default()
        };
        let rdp = ScanOptions {
            test_http_headers: true,
            ..Default::default()
        };
        for (target, options) in [
            ("mail.example.com", starttls),
            ("rdp.example.com:3389", rdp),
        ] {
            let error = scan_request_from_target_and_options(target, &options, &[])
                .expect_err("the header check cannot reach a STARTTLS or RDP service");
            assert!(
                matches!(&error, ApiError::BadRequest(message) if message == HTTP_HEADERS_ON_NON_HTTP_ERROR),
                "{error:?}"
            );
        }
    }

    #[test]
    fn maps_non_input_validation_errors_to_bad_request() {
        let error = map_validation_error(crate::TlsError::ParseError {
            message: "invalid request settings".to_string(),
        });

        assert!(matches!(error, ApiError::BadRequest(_)));
        assert!(error.to_string().contains("invalid request settings"));
    }
}
