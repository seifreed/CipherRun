use crate::Result;
use crate::error::TlsError;
use crate::security::input_validation::{is_private_ip, looks_like_obfuscated_ip};
use crate::security::url::raw_url_host;
use crate::security::validate_hostname;
use crate::utils::network::canonical_target;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Debug)]
pub(crate) struct ValidatedWebhook {
    pub(crate) host: String,
    pub(crate) resolved_addrs: Vec<SocketAddr>,
}

pub(crate) fn webhook_http_client(validated: &ValidatedWebhook) -> Result<reqwest::Client> {
    // One call: `resolve` replaces a host's override each time, which kept
    // only the last (IPv6) address and broke webhooks without IPv6 routing.
    // No proxy: an HTTP(S)_PROXY proxy would resolve the name itself and
    // connect wherever DNS points then, bypassing the vetted addresses.
    let client_builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve_to_addrs(
            &validated.host,
            &ordered_resolved_addrs(&validated.resolved_addrs),
        );
    build_webhook_http_client(client_builder)
}

fn build_webhook_http_client(builder: reqwest::ClientBuilder) -> Result<reqwest::Client> {
    Ok(builder.build()?)
}

/// Validates a scan webhook URL against SSRF and resolves its addresses.
///
/// Loopback IP literals are rejected unless `allow_loopback` is set (the API's
/// `allow_loopback_webhooks` opt-in for local development). Even then the URL
/// must resolve only to loopback addresses. Hostnames are never allowed to
/// resolve to loopback or any other private address.
pub(crate) async fn validate_webhook_url(
    webhook_url: &str,
    allow_loopback: bool,
) -> Result<ValidatedWebhook> {
    validate_webhook_url_with_resolver(webhook_url, allow_loopback, |target| async move {
        tokio::net::lookup_host(target)
            .await
            .map(|addresses| addresses.collect())
    })
    .await
}

async fn validate_webhook_url_with_resolver<F, Fut>(
    webhook_url: &str,
    allow_loopback: bool,
    resolve: F,
) -> Result<ValidatedWebhook>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    let url: url::Url = webhook_url.parse().map_err(|e| TlsError::InvalidInput {
        message: format!("Invalid webhook URL: {e}"),
    })?;

    let raw_host = raw_url_host(webhook_url).ok_or_else(|| TlsError::InvalidInput {
        message: "Webhook URL must include an authority host".to_string(),
    })?;
    if looks_like_obfuscated_ip(raw_host) {
        return Err(TlsError::InvalidInput {
            message: "Webhook URL uses obfuscated IP notation".to_string(),
        });
    }

    match url.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(TlsError::InvalidInput {
                message: format!("Webhook URL scheme '{scheme}' not allowed (only http/https)"),
            });
        }
    }
    if matches!(url.port(), Some(0)) {
        return Err(TlsError::InvalidInput {
            message: "Webhook URL port must be between 1 and 65535".to_string(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TlsError::InvalidInput {
            message: "Webhook URL must not contain credentials".to_string(),
        });
    }

    let host = url
        .host_str()
        .expect("HTTP(S) URLs parsed by url::Url always include a host")
        .to_string();
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(&host)
        .to_string();
    let host_ip = host.parse::<std::net::IpAddr>().ok();
    if host_ip.is_none() {
        validate_hostname(&host).map_err(|error| TlsError::InvalidInput {
            message: format!("Invalid webhook URL: {error}"),
        })?;
    }
    let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
    let allow_loopback_only = allow_loopback && host_ip.is_some_and(|ip| ip.is_loopback());

    if normalized_host == "localhost"
        || normalized_host.ends_with(".local")
        || normalized_host.ends_with(".internal")
    {
        return Err(TlsError::InvalidInput {
            message: format!("Webhook URL points to private/local host: {host}"),
        });
    }
    if raw_host.parse::<std::net::IpAddr>().is_err() && host_ip.is_some() {
        return Err(TlsError::InvalidInput {
            message: format!("Webhook URL uses obfuscated IP notation: {host}"),
        });
    }

    if let Some(ip) = host_ip
        && is_private_ip(&ip)
        && !allow_loopback_only
    {
        return Err(TlsError::InvalidInput {
            message: format!("Webhook URL uses private/internal IP literal {ip} (SSRF blocked)"),
        });
    }

    let lookup_target = webhook_lookup_target(&host, url.port_or_known_default().unwrap_or(80));
    let resolved_addrs = resolve(lookup_target)
        .await
        .map_err(|e| TlsError::InvalidInput {
            message: format!(
                "Webhook DNS resolution failed for {host}: {e} (SSRF protection requires successful DNS resolution)"
            ),
        })?;

    let resolved_addrs = validate_resolved_addrs(&host, &resolved_addrs, allow_loopback_only)?;

    Ok(ValidatedWebhook {
        host,
        resolved_addrs,
    })
}

fn validate_resolved_addrs(
    host: &str,
    resolved_addrs: &[SocketAddr],
    allow_loopback_only: bool,
) -> Result<Vec<SocketAddr>> {
    if resolved_addrs.is_empty() {
        return Err(TlsError::InvalidInput {
            message: format!(
                "Webhook DNS resolution returned no addresses for {host} (SSRF blocked)"
            ),
        });
    }

    for addr in resolved_addrs {
        if allow_loopback_only {
            if !addr.ip().is_loopback() {
                return Err(TlsError::InvalidInput {
                    message: "Webhook URL must resolve only to loopback addresses".to_string(),
                });
            }
            continue;
        }

        if is_private_ip(&addr.ip()) {
            return Err(TlsError::InvalidInput {
                message: format!(
                    "Webhook URL resolves to private/internal IP {} (SSRF blocked)",
                    addr.ip()
                ),
            });
        }
    }

    Ok(ordered_resolved_addrs(resolved_addrs))
}

fn webhook_lookup_target(host: &str, port: u16) -> String {
    canonical_target(host, port)
}

fn ordered_resolved_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut addrs = addrs.to_vec();
    addrs.sort_by_key(|addr| addr.ip().is_ipv6());
    addrs
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn webhook_client_pins_every_address_and_prefers_ipv4() {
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
        // Nothing listens on the IPv6 loopback; keeping only the last address
        // (the previous behaviour) made the delivery fail.
        let validated = ValidatedWebhook {
            host: "hooks.example.test".to_string(),
            resolved_addrs: vec![
                format!("[::1]:{port}").parse().expect("IPv6 address"),
                format!("127.0.0.1:{port}").parse().expect("IPv4 address"),
            ],
        };
        let client = webhook_http_client(&validated).expect("client should build");

        let body = client
            .post(format!("http://hooks.example.test:{port}/hook"))
            .send()
            .await
            .expect("delivery should reach the IPv4 address")
            .text()
            .await
            .expect("body should be readable");
        server.await.expect("server task");

        assert_eq!(body, "ok");
    }

    #[test]
    fn webhook_client_ignores_environment_proxies() {
        // reqwest adds the HTTP(S)_PROXY matcher unless `no_proxy()` is set,
        // and its Debug output lists `proxies` only when there are any.
        let validated = ValidatedWebhook {
            host: "hooks.example.test".to_string(),
            resolved_addrs: vec!["192.0.2.1:443".parse().expect("address")],
        };
        let client = webhook_http_client(&validated).expect("client should build");

        assert!(!format!("{client:?}").contains("proxies"), "{client:?}");
    }

    #[test]
    fn webhook_client_surfaces_builder_failures() {
        let builder = reqwest::Client::builder().use_preconfigured_tls(());

        assert!(build_webhook_http_client(builder).is_err());
    }

    #[test]
    fn test_webhook_lookup_target_brackets_ipv6() {
        assert_eq!(
            webhook_lookup_target("2001:db8::1", 443),
            "[2001:db8::1]:443"
        );
    }

    #[test]
    fn test_webhook_lookup_target_strips_existing_brackets() {
        assert_eq!(
            webhook_lookup_target("[2001:db8::1]", 443),
            "[2001:db8::1]:443"
        );
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_private_hostnames() {
        let err = validate_webhook_url("https://localhost/callback", false)
            .await
            .expect_err("localhost should fail");
        assert!(err.to_string().contains("private/local host"));
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_obfuscated_ip_notation() {
        let err = validate_webhook_url("https://127.1/callback", false)
            .await
            .expect_err("obfuscated IP should fail");
        assert!(
            err.to_string().contains("obfuscated IP notation"),
            "unexpected validation error: {err}"
        );
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_non_authority_obfuscated_ip() {
        let err = validate_webhook_url("https:0x7f000001/callback", false)
            .await
            .expect_err("non-authority obfuscated IP should fail");

        assert!(err.to_string().contains("authority"), "{err}");
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_unicode_obfuscated_ip_after_normalization() {
        let err = validate_webhook_url("https://１２７.１/callback", false)
            .await
            .expect_err("Unicode obfuscated IP should fail");

        assert!(err.to_string().contains("obfuscated IP notation"), "{err}");
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_private_ip_literal() {
        let err = validate_webhook_url("https://10.0.0.1/callback", false)
            .await
            .expect_err("private IP literals should fail before DNS resolution");

        assert!(
            err.to_string().contains("private/internal IP literal"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_dotted_ip_literal() {
        let err = validate_webhook_url("https://10.0.0.1./callback", false)
            .await
            .expect_err("dotted IP should fail");
        assert!(!err.to_string().is_empty());
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_trailing_dot_localhost() {
        let err = validate_webhook_url("https://localhost./callback", false)
            .await
            .expect_err("localhost with trailing dot should fail");
        assert!(err.to_string().contains("private/local host"));
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_invalid_scheme() {
        let err = validate_webhook_url("ftp://example.com/callback", false)
            .await
            .expect_err("invalid scheme should fail");
        assert!(err.to_string().contains("only http/https"));
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_malformed_url_and_hostname() {
        let malformed = validate_webhook_url("not a URL", false)
            .await
            .expect_err("malformed URLs should fail");
        assert!(malformed.to_string().contains("Invalid webhook URL"));

        let invalid_hostname = validate_webhook_url("https://exa_mple.com/callback", false)
            .await
            .expect_err("hostnames with invalid characters should fail");
        assert!(invalid_hostname.to_string().contains("Invalid webhook URL"));
    }

    #[tokio::test]
    async fn test_validate_webhook_url_fails_closed_when_dns_resolution_fails() {
        let error =
            validate_webhook_url_with_resolver("https://example.com/callback", false, |_| async {
                Err(std::io::Error::other("test DNS failure"))
            })
            .await
            .expect_err("webhook validation must fail closed when DNS is unavailable");

        assert!(
            error
                .to_string()
                .contains("DNS resolution failed for example.com")
        );
        assert!(error.to_string().contains("test DNS failure"));
    }

    #[tokio::test]
    async fn production_resolver_fails_closed_for_unresolvable_hosts() {
        // `.invalid` never resolves (RFC 6761), so the system resolver fails
        // without network access and validation must fail closed.
        let error = validate_webhook_url("https://hooks.example.invalid/callback", false)
            .await
            .expect_err("unresolvable webhook hosts must be rejected");

        assert!(
            error
                .to_string()
                .contains("DNS resolution failed for hooks.example.invalid"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn test_validate_webhook_url_accepts_public_dns_answers() {
        let validated = validate_webhook_url_with_resolver(
            "https://example.com/callback",
            false,
            |target| async move {
                assert_eq!(target, "example.com:443");
                Ok(vec![
                    "8.8.8.8:443".parse().expect("socket address should parse"),
                ])
            },
        )
        .await
        .expect("public DNS answers should pass webhook validation");

        assert_eq!(validated.host, "example.com");
        assert_eq!(
            validated.resolved_addrs,
            vec!["8.8.8.8:443".parse().unwrap()]
        );
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_private_dns_answers() {
        let error =
            validate_webhook_url_with_resolver("https://example.com/callback", false, |_| async {
                Ok(vec![
                    "10.0.0.1:443".parse().expect("socket address should parse"),
                ])
            })
            .await
            .expect_err("public webhook hosts must not resolve to private addresses");

        assert!(
            error
                .to_string()
                .contains("resolves to private/internal IP")
        );
    }

    #[tokio::test]
    async fn test_validate_loopback_webhook_rejects_non_loopback_dns_answers() {
        let error =
            validate_webhook_url_with_resolver("https://127.0.0.1/callback", true, |_| async {
                Ok(vec![
                    "203.0.113.1:443"
                        .parse()
                        .expect("socket address should parse"),
                ])
            })
            .await
            .expect_err("loopback webhook addresses must not resolve to public addresses");

        assert!(
            error
                .to_string()
                .contains("resolve only to loopback addresses")
        );
    }

    #[tokio::test]
    async fn test_validate_webhook_url_uses_system_resolver_for_ip_literals() {
        let validated = validate_webhook_url("https://8.8.8.8/callback", false)
            .await
            .expect("public IP literals should resolve without external DNS");

        assert_eq!(validated.host, "8.8.8.8");
        assert_eq!(
            validated.resolved_addrs,
            vec!["8.8.8.8:443".parse().unwrap()]
        );
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_zero_port() {
        let err = validate_webhook_url("https://example.com:0/callback", false)
            .await
            .expect_err("port zero should fail");
        assert!(err.to_string().contains("port must be between"));
    }

    #[tokio::test]
    async fn test_validate_webhook_url_rejects_credentials() {
        for url in [
            "https://user:pass@example.com/callback",
            "https://:pass@example.com/callback",
        ] {
            let err = validate_webhook_url(url, false)
                .await
                .expect_err("credentials should fail");
            assert!(err.to_string().contains("credentials"));
        }
    }

    #[tokio::test]
    async fn loopback_webhook_literals_are_rejected_without_the_opt_in() {
        // Without `allow_loopback_webhooks`, an API key holder must not be able
        // to point signed webhook POSTs at services listening on loopback.
        for url in [
            "http://127.0.0.1:8080/callback",
            "https://[::1]/callback",
            "http://127.0.0.2:9000/admin",
        ] {
            let err = validate_webhook_url(url, false)
                .await
                .expect_err("loopback webhooks must be rejected by default");
            assert!(
                err.to_string().contains("private/internal IP literal"),
                "{url}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_validate_webhook_url_allows_loopback_ipv6_literal_with_opt_in() {
        let validated = validate_webhook_url("https://[::1]/callback", true)
            .await
            .expect("the opt-in allows IPv6 loopback literals");
        assert_eq!(validated.resolved_addrs, vec!["[::1]:443".parse().unwrap()]);
    }

    #[tokio::test]
    async fn loopback_opt_in_still_rejects_private_literals_and_hostnames() {
        let private = validate_webhook_url("https://10.0.0.1/callback", true)
            .await
            .expect_err("the loopback opt-in must not open private ranges");
        assert!(private.to_string().contains("private/internal IP literal"));

        let localhost = validate_webhook_url("http://localhost:8080/callback", true)
            .await
            .expect_err("the loopback opt-in only covers IP literals");
        assert!(localhost.to_string().contains("private/local host"));

        let rebinding =
            validate_webhook_url_with_resolver("https://example.com/callback", true, |_| async {
                Ok(vec!["127.0.0.1:443".parse().expect("socket address")])
            })
            .await
            .expect_err("hostnames resolving to loopback stay blocked with the opt-in");
        assert!(
            rebinding
                .to_string()
                .contains("resolves to private/internal IP")
        );
    }

    #[tokio::test]
    async fn test_webhook_client_does_not_follow_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener should expose addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("client should connect");
            let mut request = [0_u8; 1024];
            let _ = socket
                .read(&mut request)
                .await
                .expect("request should read");
            socket
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/private\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .expect("redirect response should write");
        });

        let validated = ValidatedWebhook {
            host: "example.test".to_string(),
            resolved_addrs: vec![addr],
        };
        let client = webhook_http_client(&validated).expect("webhook client should build");
        let response = client
            .post(format!("http://example.test:{}/callback", addr.port()))
            .send()
            .await
            .expect("redirect response should be returned");

        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        server.await.expect("server task should finish");
    }

    #[test]
    fn test_webhook_client_surfaces_builder_failures() {
        let builder = reqwest::Client::builder().use_preconfigured_tls(());

        assert!(build_webhook_http_client(builder).is_err());
    }

    #[test]
    fn test_ordered_resolved_addrs_prefers_ipv4() {
        let addrs = vec![
            "[::1]:443"
                .parse::<SocketAddr>()
                .expect("ipv6 should parse"),
            "127.0.0.1:443"
                .parse::<SocketAddr>()
                .expect("ipv4 should parse"),
        ];

        let ordered = ordered_resolved_addrs(&addrs);

        assert!(!ordered[0].ip().is_ipv6());
        assert!(ordered[1].ip().is_ipv6());
    }

    #[test]
    fn resolved_webhook_addresses_must_be_nonempty_and_public() {
        let empty = validate_resolved_addrs("example.com", &[], false)
            .expect_err("empty DNS results must be rejected");
        assert!(empty.to_string().contains("returned no addresses"));

        let private =
            validate_resolved_addrs("example.com", &["10.0.0.1:443".parse().unwrap()], false)
                .expect_err("private DNS answers must be rejected");
        assert!(private.to_string().contains("SSRF blocked"));

        let public = validate_resolved_addrs(
            "example.com",
            &[
                "[2606:4700:4700::1111]:443".parse().unwrap(),
                "8.8.8.8:443".parse().unwrap(),
            ],
            false,
        )
        .expect("public DNS answers should be accepted");
        assert!(!public[0].is_ipv6());

        assert!(
            validate_resolved_addrs("localhost", &["127.0.0.1:443".parse().unwrap()], true).is_ok()
        );
        let mixed = validate_resolved_addrs(
            "localhost",
            &[
                "127.0.0.1:443".parse().unwrap(),
                "8.8.8.8:443".parse().unwrap(),
            ],
            true,
        )
        .expect_err("loopback-only hosts must reject any external answer");
        assert!(mixed.to_string().contains("only to loopback"));
    }
}
