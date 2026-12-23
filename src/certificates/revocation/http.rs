use crate::security::input_validation::{looks_like_dotted_ip_literal, looks_like_obfuscated_ip};
use crate::security::{is_private_ip, validate_hostname};
use crate::{Result, TlsError};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::lookup_host;
use url::Url;

#[derive(Debug)]
pub(crate) struct ValidatedRevocationHttp {
    pub(crate) url: Url,
    pub(crate) client: reqwest::Client,
}

pub(crate) async fn validate_revocation_http_url(
    uri: &str,
    timeout: Duration,
) -> Result<ValidatedRevocationHttp> {
    validate_revocation_http_url_with_resolver(uri, timeout, resolve_revocation_host).await
}

async fn resolve_revocation_host(host: String, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if host.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "revocation host must not be empty",
        ));
    }
    Ok(lookup_host((host.as_str(), port)).await?.collect())
}

async fn validate_revocation_http_url_with_resolver<F, Fut>(
    uri: &str,
    timeout: Duration,
    resolve: F,
) -> Result<ValidatedRevocationHttp>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    if raw_revocation_host(uri)
        .is_some_and(|host| !host.is_empty() && looks_like_obfuscated_ip(host))
    {
        return Err(TlsError::InvalidInput {
            message: "Revocation URL must not use obfuscated IP notation".to_string(),
        });
    }
    if raw_revocation_host(uri)
        .is_some_and(|host| !host.is_empty() && looks_like_dotted_ip_literal(host))
    {
        return Err(TlsError::InvalidInput {
            message: "Revocation URL must not use dotted IP literals".to_string(),
        });
    }

    let url = Url::parse(uri).map_err(|error| TlsError::InvalidInput {
        message: format!("Invalid revocation URL: {error}"),
    })?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err(TlsError::InvalidInput {
            message: "Revocation URL must use http or https".to_string(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TlsError::InvalidInput {
            message: "Revocation URL must not contain credentials".to_string(),
        });
    }

    let host = url
        .host_str()
        .expect("HTTP(S) URLs parsed by url::Url always include a host")
        .to_string();
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if is_private_ip(&ip) {
            return Err(TlsError::InvalidInput {
                message: format!("Revocation URL resolves to private/internal IP {ip}"),
            });
        }
    } else {
        validate_hostname(&host).map_err(|error| TlsError::InvalidInput {
            message: format!("Invalid revocation URL host: {error}"),
        })?;
        let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
        if normalized_host == "localhost"
            || normalized_host.ends_with(".local")
            || normalized_host.ends_with(".internal")
        {
            return Err(TlsError::InvalidInput {
                message: "Revocation URL must not use private/local hosts".to_string(),
            });
        }
    }

    let port = url
        .port_or_known_default()
        .expect("HTTP(S) URLs always have a known default port");
    let addrs = resolve(host.clone(), port).await?;
    validate_resolved_revocation_http_url(url, &host, timeout, addrs)
}

fn validate_resolved_revocation_http_url(
    url: Url,
    host: &str,
    timeout: Duration,
    addrs: Vec<SocketAddr>,
) -> Result<ValidatedRevocationHttp> {
    validate_resolved_revocation_http_url_with_client_builder(
        url,
        host,
        timeout,
        addrs,
        reqwest::Client::builder(),
    )
}

fn validate_resolved_revocation_http_url_with_client_builder(
    url: Url,
    host: &str,
    timeout: Duration,
    addrs: Vec<SocketAddr>,
    client_builder: reqwest::ClientBuilder,
) -> Result<ValidatedRevocationHttp> {
    if addrs.is_empty() {
        return Err(TlsError::InvalidInput {
            message: "Revocation URL host did not resolve".to_string(),
        });
    }
    for addr in &addrs {
        if is_private_ip(&addr.ip()) {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Revocation URL resolves to private/internal IP {}",
                    addr.ip()
                ),
            });
        }
    }

    // No proxy: an HTTP(S)_PROXY proxy would resolve the name again itself
    // and could reach an address the checks above never saw.
    let client_builder = client_builder
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();

    Ok(ValidatedRevocationHttp {
        url,
        client: build_revocation_http_client(pin_resolution(client_builder, host, &addrs))?,
    })
}

/// Pin `host` to every validated address at once, IPv4 first.
///
/// `ClientBuilder::resolve` replaces the override for a host on each call, so
/// pinning addresses one by one kept only the last (an IPv6 address after
/// ordering) and CRL/OCSP downloads failed on hosts without IPv6 routing.
fn pin_resolution(
    builder: reqwest::ClientBuilder,
    host: &str,
    addrs: &[SocketAddr],
) -> reqwest::ClientBuilder {
    builder.resolve_to_addrs(host, &ordered_addrs(addrs))
}

fn build_revocation_http_client(builder: reqwest::ClientBuilder) -> Result<reqwest::Client> {
    Ok(builder.build()?)
}

fn raw_revocation_host(uri: &str) -> Option<&str> {
    let authority = uri.split_once("://")?.1;
    let authority = authority.split(['/', '?', '#']).next().unwrap_or(authority);
    let host = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);

    if let Some(host) = host.strip_prefix('[') {
        host.split_once(']').map(|(host, _)| host)
    } else {
        Some(host.split_once(':').map_or(host, |(hostname, _)| hostname))
    }
}

fn ordered_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut addrs = addrs.to_vec();
    addrs.sort_by_key(|addr| addr.ip().is_ipv6());
    addrs
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn system_resolver_rejects_an_empty_host_without_dns() {
        let error = resolve_revocation_host(String::new(), 80)
            .await
            .expect_err("empty host should fail before a DNS lookup");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn system_resolver_returns_addresses_for_an_ip_literal() {
        let addrs = resolve_revocation_host("127.0.0.1".to_string(), 8443)
            .await
            .expect("an IP literal should resolve without external DNS");

        assert_eq!(addrs, vec!["127.0.0.1:8443".parse().unwrap()]);
    }

    #[tokio::test]
    async fn system_resolver_surfaces_invalid_host_errors() {
        let error = resolve_revocation_host("\0".to_string(), 80)
            .await
            .expect_err("NUL in a host should fail before attempting DNS");

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn validation_propagates_dns_resolution_failures() {
        let error = validate_revocation_http_url_with_resolver(
            "http://crl.example.com/crl",
            Duration::from_secs(1),
            |_, _| async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "test DNS failure",
                ))
            },
        )
        .await
        .expect_err("DNS failures should stop revocation URL validation");

        assert!(error.to_string().contains("test DNS failure"));
    }

    #[tokio::test]
    async fn pinned_resolution_keeps_every_address_and_prefers_ipv4() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener should bind");
        let port = listener.local_addr().expect("local address").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("client should connect");
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .expect("response should be written");
        });
        // The IPv6 loopback has no listener on this port; pinning only the last
        // address (the previous behaviour) made the request fail.
        let addrs: Vec<SocketAddr> = vec![
            format!("[::1]:{port}").parse().expect("IPv6 address"),
            format!("127.0.0.1:{port}").parse().expect("IPv4 address"),
        ];
        let client = pin_resolution(reqwest::Client::builder(), "crl.example.test", &addrs)
            .build()
            .expect("client should build");

        let body = client
            .get(format!("http://crl.example.test:{port}/crl"))
            .send()
            .await
            .expect("request should reach the IPv4 address")
            .text()
            .await
            .expect("body should be readable");
        server.await.expect("server task");

        assert_eq!(body, "ok");
    }

    /// The vetted addresses are pinned, so the download must not go through
    /// an HTTP(S)_PROXY proxy, which would resolve the name again (DNS
    /// rebinding to a private address). reqwest's Debug output lists
    /// `proxies` only when there are any.
    #[test]
    fn revocation_client_ignores_environment_proxies() {
        let validated = validate_resolved_revocation_http_url(
            Url::parse("http://ocsp.example.test/").expect("URL"),
            "ocsp.example.test",
            Duration::from_secs(1),
            vec!["93.184.215.14:80".parse().expect("address")],
        )
        .expect("public address accepted");

        assert!(
            !format!("{:?}", validated.client).contains("proxies"),
            "{:?}",
            validated.client
        );
    }

    #[test]
    fn revocation_client_surfaces_builder_failures() {
        let builder = reqwest::Client::builder().use_preconfigured_tls(());

        assert!(build_revocation_http_client(builder).is_err());
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_rejects_private_ip() {
        let err = validate_revocation_http_url("http://127.0.0.1/crl", Duration::from_secs(1))
            .await
            .expect_err("private revocation URL should be rejected");

        assert!(err.to_string().contains("private/internal IP"));
    }

    #[tokio::test]
    async fn public_hostname_passes_name_checks_and_reaches_system_resolution() {
        // `.invalid` never resolves (RFC 6761), so the production resolver
        // fails without network access after every host check has passed.
        let error =
            validate_revocation_http_url("http://crl.example.invalid/crl", Duration::from_secs(1))
                .await
                .expect_err("an unresolvable revocation host must be rejected");

        assert!(!error.to_string().contains("private/local hosts"));
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_rejects_private_hosts() {
        let err = validate_revocation_http_url("http://localhost/crl", Duration::from_secs(1))
            .await
            .expect_err("localhost should be rejected");
        assert!(err.to_string().contains("private/local hosts"));

        let err = validate_revocation_http_url("http://crl.internal/crl", Duration::from_secs(1))
            .await
            .expect_err("internal host should be rejected");
        assert!(err.to_string().contains("private/local hosts"));

        let err = validate_revocation_http_url("http://crl.local/crl", Duration::from_secs(1))
            .await
            .expect_err("local host should be rejected");
        assert!(err.to_string().contains("private/local hosts"));
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_rejects_obfuscated_ip() {
        let err = validate_revocation_http_url("http://127.1/crl", Duration::from_secs(1))
            .await
            .expect_err("obfuscated revocation URL should be rejected");

        assert!(err.to_string().contains("obfuscated IP"));
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_rejects_dotted_ip() {
        let err = validate_revocation_http_url("http://127.0.0.1./crl", Duration::from_secs(1))
            .await
            .expect_err("dotted revocation URL should be rejected");

        assert!(err.to_string().contains("dotted IP"));
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_rejects_credentials() {
        for uri in [
            "https://user:pass@example.com/ocsp",
            "https://:pass@example.com/ocsp",
        ] {
            let err = validate_revocation_http_url(uri, Duration::from_secs(1))
                .await
                .expect_err("credentialed revocation URL should be rejected");

            assert!(err.to_string().contains("credentials"));
        }
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_rejects_invalid_input() {
        for (uri, expected) in [
            ("not-a-url", "Invalid revocation URL"),
            ("http://", "Invalid revocation URL"),
            ("ftp://crl.example.com/file", "must use http or https"),
            ("http://bad..host/file", "Invalid revocation URL host"),
            ("http://example.com:bad/file", "Invalid revocation URL"),
        ] {
            let error = validate_revocation_http_url(uri, Duration::from_secs(1))
                .await
                .expect_err("invalid revocation URL should be rejected");
            assert!(error.to_string().contains(expected), "{uri}: {error}");
        }
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_resolves_and_pins_public_addresses() {
        let validated = validate_revocation_http_url_with_resolver(
            "https://crl.example.com/revocation",
            Duration::from_secs(1),
            |host, port| async move {
                assert_eq!(host, "crl.example.com");
                assert_eq!(port, 443);
                Ok(vec!["93.184.216.34:443".parse().unwrap()])
            },
        )
        .await
        .expect("public resolved address should validate");

        assert_eq!(validated.url.as_str(), "https://crl.example.com/revocation");
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_resolves_public_ip_without_external_dns() {
        let validated = validate_revocation_http_url("http://8.8.8.8/crl", Duration::from_secs(1))
            .await
            .expect("a public numeric IP should resolve locally and validate");

        assert_eq!(validated.url.as_str(), "http://8.8.8.8/crl");
    }

    #[tokio::test]
    async fn system_revocation_resolver_resolves_ip_literals_without_dns() {
        assert_eq!(
            resolve_revocation_host("8.8.8.8".to_string(), 80)
                .await
                .expect("numeric IP should resolve locally"),
            vec!["8.8.8.8:80".parse().expect("socket address should parse")]
        );
    }

    #[tokio::test]
    async fn system_revocation_resolver_propagates_invalid_host_errors() {
        assert!(
            resolve_revocation_host("example.com\0invalid".to_string(), 80)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_validate_revocation_http_url_propagates_dns_failures() {
        let error = validate_revocation_http_url_with_resolver(
            "https://crl.example.com/revocation",
            Duration::from_secs(1),
            |_, _| async {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "scripted DNS failure",
                ))
            },
        )
        .await
        .expect_err("resolver errors should propagate");

        assert!(error.to_string().contains("scripted DNS failure"));
    }

    #[test]
    fn test_validate_resolved_revocation_http_url_rejects_empty_and_private_addresses() {
        let url = Url::parse("http://crl.example.com/revocation").expect("URL should parse");
        let error = validate_resolved_revocation_http_url(
            url.clone(),
            "crl.example.com",
            Duration::from_secs(1),
            Vec::new(),
        )
        .expect_err("empty DNS result should be rejected");
        assert!(error.to_string().contains("did not resolve"));

        for address in ["127.0.0.1:80", "10.0.0.1:80", "[::1]:80"] {
            let error = validate_resolved_revocation_http_url(
                url.clone(),
                "crl.example.com",
                Duration::from_secs(1),
                vec![address.parse().expect("socket address should parse")],
            )
            .expect_err("private DNS result should be rejected");
            assert!(error.to_string().contains("private/internal IP"));
        }
    }

    #[test]
    fn test_validate_resolved_revocation_http_url_builds_client_for_public_addresses() {
        let url = Url::parse("https://crl.example.com/revocation").expect("URL should parse");
        let validated = validate_resolved_revocation_http_url(
            url.clone(),
            "crl.example.com",
            Duration::from_secs(1),
            vec![
                "[2001:4860:4860::8888]:443"
                    .parse()
                    .expect("public IPv6 address should parse"),
                "93.184.216.34:443"
                    .parse()
                    .expect("public IPv4 address should parse"),
            ],
        )
        .expect("public resolved addresses should produce a client");

        assert_eq!(validated.url, url);
        assert!(
            validated
                .client
                .get("https://crl.example.com/revocation")
                .build()
                .is_ok()
        );
    }

    #[test]
    fn test_revocation_http_client_surfaces_builder_failures() {
        let builder = reqwest::Client::builder().use_preconfigured_tls(());

        assert!(build_revocation_http_client(builder).is_err());
    }

    #[test]
    fn resolved_revocation_url_propagates_client_builder_failures() {
        let url = Url::parse("https://crl.example.com/revocation").unwrap();
        let address = "93.184.216.34:443".parse().unwrap();

        let error = validate_resolved_revocation_http_url_with_client_builder(
            url,
            "crl.example.com",
            Duration::from_secs(1),
            vec![address],
            reqwest::Client::builder().use_preconfigured_tls(()),
        )
        .expect_err("client configuration failures should propagate");

        assert!(error.to_string().contains("builder error"));
    }

    #[test]
    fn test_raw_revocation_host_extracts_authorities_safely() {
        for (uri, expected) in [
            (
                "https://user:pass@example.com:443/path?query",
                Some("example.com"),
            ),
            ("http://[2001:db8::1]:80/path", Some("2001:db8::1")),
            ("http://example.com/path#fragment", Some("example.com")),
            ("http://[2001:db8::1/path", None),
            ("not-a-url", None),
        ] {
            assert_eq!(raw_revocation_host(uri), expected, "{uri}");
        }
    }

    #[test]
    fn test_ordered_addrs_prefers_ipv4() {
        let addrs = vec![
            "[::1]:443"
                .parse::<SocketAddr>()
                .expect("ipv6 should parse"),
            "127.0.0.1:443"
                .parse::<SocketAddr>()
                .expect("ipv4 should parse"),
        ];

        let ordered = ordered_addrs(&addrs);

        assert!(!ordered[0].ip().is_ipv6());
        assert!(ordered[1].ip().is_ipv6());
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(all(test, coverage_nightly))]
mod production_coverage_tests {
    use super::{Duration, validate_revocation_http_url};

    #[tokio::test]
    async fn default_resolver_handles_public_ip_literals_without_external_dns() {
        let validated = validate_revocation_http_url("http://8.8.8.8/crl", Duration::from_secs(1))
            .await
            .expect("a public IP literal should resolve without external DNS");

        assert_eq!(validated.url.as_str(), "http://8.8.8.8/crl");
    }
}
