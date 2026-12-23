use crate::api::models::{error::ApiError, request::ScanOptions};
use crate::application::ScanRequest;
use crate::constants::PORT_HTTPS;
use crate::security::{ValidationError, is_private_ip, validate_target};
use crate::utils::network::canonical_target;
use ipnetwork::IpNetwork;
use std::net::IpAddr;

const EMPTY_SCAN_OPTIONS_ERROR: &str = "Scan options must enable at least one scan phase";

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
fn validate_api_target(
    target: &str,
    allowed_cidrs: &[IpNetwork],
) -> Result<(String, Option<u16>), ApiError> {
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
                headers: options.test_http_headers || options.full_scan,
                ..Default::default()
            },
        },
        network: crate::application::scan_request::ScanRequestNetwork {
            ipv4_only: options.ipv4_only,
            ipv6_only: options.ipv6_only,
            allow_cidrs: allowed_cidrs.to_vec(),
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
        ..Default::default()
    };

    request.validate_common().map_err(map_validation_error)?;

    Ok(request)
}

pub fn full_scan_request_from_target(
    target: &str,
    allowed_cidrs: &[IpNetwork],
) -> Result<ScanRequest, ApiError> {
    scan_request_from_target_and_options(target, &ScanOptions::full(), allowed_cidrs)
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
    fn rejects_url_target() {
        let err = scan_request_from_target("https://example.com", &[])
            .expect_err("URL target should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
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
        assert!(request.scan.prefs.headers);
        assert!(request.fingerprint.client_simulation);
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
