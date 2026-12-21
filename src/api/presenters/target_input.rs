use crate::api::models::{error::ApiError, request::ScanOptions};
use crate::application::ScanRequest;
use crate::constants::PORT_HTTPS;
use crate::security::{is_private_ip, validate_target};
use crate::utils::network::canonical_target;
use std::net::IpAddr;

const EMPTY_SCAN_OPTIONS_ERROR: &str = "Scan options must enable at least one scan phase";

fn validate_api_target(target: &str) -> Result<(String, Option<u16>), ApiError> {
    let (hostname, port) = validate_target(target, false)
        .map_err(|e| ApiError::BadRequest(format!("Invalid target: {}", e)))?;
    Ok((hostname, port))
}

fn validate_ip_override(ip_override: &str) -> Result<(), ApiError> {
    let ip: IpAddr = ip_override
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("Invalid IP override: {}", ip_override)))?;

    if is_private_ip(&ip) {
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

pub fn scan_request_from_target(target: &str) -> Result<ScanRequest, ApiError> {
    let (hostname, parsed_port) = validate_api_target(target)?;
    let port = parsed_port.unwrap_or(PORT_HTTPS);

    Ok(ScanRequest {
        target: Some(canonical_target(&hostname, port)),
        port: Some(port),
        ..Default::default()
    })
}

pub fn scan_request_from_target_and_options(
    target: &str,
    options: &ScanOptions,
) -> Result<ScanRequest, ApiError> {
    if !options.has_requested_scan_work() {
        return Err(ApiError::BadRequest(EMPTY_SCAN_OPTIONS_ERROR.to_string()));
    }

    let (hostname, parsed_port) = validate_api_target(target)?;

    if let Some(ip_override) = options.ip.as_deref() {
        validate_ip_override(ip_override)?;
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

pub fn full_scan_request_from_target(target: &str) -> Result<ScanRequest, ApiError> {
    scan_request_from_target_and_options(target, &ScanOptions::full())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::models::request::ScanOptions;

    #[test]
    fn rejects_empty_target() {
        assert!(scan_request_from_target("").is_err());
    }

    #[test]
    fn parses_default_port() {
        let request = scan_request_from_target("example.com").expect("should parse");
        assert_eq!(request.target.as_deref(), Some("example.com:443"));
        assert_eq!(request.port, Some(443));
    }

    #[test]
    fn parses_explicit_port() {
        let request = scan_request_from_target("example.com:8443").expect("should parse");
        assert_eq!(request.target.as_deref(), Some("example.com:8443"));
        assert_eq!(request.port, Some(8443));
    }

    #[test]
    fn parses_rooted_fqdn_target() {
        let request = scan_request_from_target("example.com.:8443").expect("should parse");
        assert_eq!(request.target.as_deref(), Some("example.com:8443"));
        assert_eq!(request.port, Some(8443));
    }

    #[test]
    fn parses_ipv6_target() {
        let request = scan_request_from_target("2001:4860:4860::8888").expect("should parse");
        assert_eq!(
            request.target.as_deref(),
            Some("[2001:4860:4860::8888]:443")
        );
        assert_eq!(request.port, Some(443));
    }

    #[test]
    fn rejects_private_ip_target() {
        let err = scan_request_from_target("127.0.0.1").expect_err("private target should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn rejects_url_target() {
        let err =
            scan_request_from_target("https://example.com").expect_err("URL target should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn rejects_empty_scan_options_for_execution_requests() {
        let err = scan_request_from_target_and_options("example.com", &ScanOptions::default())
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

        let request = scan_request_from_target_and_options("example.com:8443", &options)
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

        let request = scan_request_from_target_and_options("mail.example.com:25", &options)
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

        let request = scan_request_from_target_and_options("mail.example.com", &options)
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

        let request = scan_request_from_target_and_options("chat.example.com", &options)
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

        let err = scan_request_from_target_and_options("mail.example.com:25", &options)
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

        let request = scan_request_from_target_and_options("mail.example.com:25", &options)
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

        let err = scan_request_from_target_and_options("example.com", &options)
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

        let err = scan_request_from_target_and_options("example.com", &options)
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

        let err = scan_request_from_target_and_options("example.com", &options)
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

        let err = scan_request_from_target_and_options("example.com", &options)
            .expect_err("malformed IP override should fail");
        assert!(matches!(err, ApiError::BadRequest(_)));
    }

    #[test]
    fn builds_full_scan_request_from_target() {
        let request = full_scan_request_from_target("example.com").expect("request should build");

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
