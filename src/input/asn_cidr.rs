// ASN and CIDR Input Support Module
// Supports ASN (Autonomous System Number) and CIDR notation as input

use crate::Result;
use crate::error::TlsError;
use ipnetwork::IpNetwork;
use std::net::IpAddr;

/// ASN and CIDR parser
pub struct AsnCidrParser;

impl AsnCidrParser {
    /// Parse ASN and expand to IP ranges
    /// Format: AS1449 or 1449
    pub async fn expand_asn(asn: &str) -> Result<Vec<IpNetwork>> {
        Self::expand_asn_with_api(asn, "https://stat.ripe.net").await
    }

    pub(crate) async fn expand_asn_with_api(
        asn: &str,
        api_base_url: &str,
    ) -> Result<Vec<IpNetwork>> {
        let asn_number = Self::parse_asn_number(asn)?;

        // Query BGP tables via RIPEstat API
        let prefixes = Self::query_ripestat_api(asn_number, api_base_url).await?;

        Ok(prefixes)
    }

    /// Parse ASN number from string (supports "AS1449" or "1449")
    fn parse_asn_number(asn: &str) -> Result<u32> {
        let asn_str = asn.trim();

        // Remove an optional ASCII "AS" prefix (case-insensitive). Match on the
        // raw bytes rather than `to_uppercase().starts_with("AS")`: uppercasing
        // can change byte layout (e.g. 'ſ' -> "S"), so the old check could pass
        // while `asn_str[2..]` sliced inside a multi-byte character and panicked.
        let num_str = asn_str
            .strip_prefix("AS")
            .or_else(|| asn_str.strip_prefix("as"))
            .or_else(|| asn_str.strip_prefix("As"))
            .or_else(|| asn_str.strip_prefix("aS"))
            .unwrap_or(asn_str);

        num_str.parse::<u32>().map_err(|e| TlsError::InvalidInput {
            message: format!("Invalid ASN format '{}': {}", asn, e),
        })
    }

    /// Query RIPEstat API for ASN prefixes
    async fn query_ripestat_api(asn: u32, api_base_url: &str) -> Result<Vec<IpNetwork>> {
        let started = std::time::Instant::now();
        let result = async {
            let url = format!("{api_base_url}/data/announced-prefixes/data.json?resource=AS{asn}");

            let client = Self::build_ripestat_client(
                reqwest::Client::builder()
                    .user_agent("CipherRun/1.0")
                    .timeout(crate::constants::HTTP_CLIENT_TIMEOUT),
            )?;

            let response = client
                .get(&url)
                .send()
                .await
                .map_err(|e| TlsError::HttpError {
                    status: 0,
                    details: format!("RIPEstat API request failed: {}", e),
                })?;

            if !response.status().is_success() {
                return Err(TlsError::HttpError {
                    status: response.status().as_u16(),
                    details: format!("RIPEstat API returned error: {}", response.status()),
                });
            }

            const MAX_RIPESTAT_BYTES: u64 = 16 * 1024 * 1024;
            let body = crate::utils::http::read_response_body_capped(
                response,
                MAX_RIPESTAT_BYTES,
                "RIPEstat response",
            )
            .await?;
            let json: serde_json::Value =
                serde_json::from_slice(&body).map_err(|e| TlsError::ParseError {
                    message: format!("Failed to parse RIPEstat response: {}", e),
                })?;

            Self::parse_ripestat_prefixes(asn, &json)
        }
        .await;

        let duration_ms = started.elapsed().as_millis() as u64;
        match &result {
            #[rustfmt::skip]
            Ok(prefixes) => tracing::info!(event_name = "external_lookup.completed", operation = "ripestat.announced_prefixes", outcome = "success", prefix_count = prefixes.len(), duration_ms, "RIPEstat lookup completed"),
            #[rustfmt::skip]
            Err(_) => tracing::warn!(event_name = "external_lookup.failed", operation = "ripestat.announced_prefixes", outcome = "error", error_type = "external_lookup", duration_ms, "RIPEstat lookup failed"),
        }
        result
    }

    fn build_ripestat_client(builder: reqwest::ClientBuilder) -> Result<reqwest::Client> {
        builder.build().map_err(|error| TlsError::ConfigError {
            message: format!("Failed to create HTTP client: {error}"),
        })
    }

    fn parse_ripestat_prefixes(asn: u32, json: &serde_json::Value) -> Result<Vec<IpNetwork>> {
        let mut prefixes = Vec::new();
        if let Some(data) = json.get("data")
            && let Some(prefixes_array) = data.get("prefixes").and_then(|p| p.as_array())
        {
            for prefix_obj in prefixes_array {
                let prefix_str = prefix_obj
                    .get("prefix")
                    .and_then(|p| p.as_str())
                    .ok_or_else(|| TlsError::ParseError {
                        message: format!("Malformed prefix entry in RIPEstat response for AS{asn}"),
                    })?;
                prefixes.push(prefix_str.parse::<IpNetwork>().map_err(|e| {
                    TlsError::ParseError {
                        message: format!(
                            "Invalid prefix '{}' announced by AS{}: {}",
                            prefix_str, asn, e
                        ),
                    }
                })?);
            }
        }

        if prefixes.is_empty() {
            return Err(TlsError::InvalidInput {
                message: format!("No prefixes found for AS{asn}"),
            });
        }

        Ok(prefixes)
    }

    /// Expand CIDR notation to individual IPs
    /// For large ranges, returns the network object instead of all IPs
    pub fn expand_cidr(cidr: &str) -> Result<CidrExpansion> {
        let cidr = cidr.trim();
        let network = cidr
            .parse::<IpNetwork>()
            .map_err(|e| TlsError::InvalidInput {
                message: format!("Invalid CIDR format '{}': {}", cidr, e),
            })?;

        let total_ips = Self::calculate_ip_count(&network);

        // For large networks, don't expand all IPs (memory-efficient)
        const MAX_EXPAND: u64 = 1024; // Expand up to /22 for IPv4, /118 for IPv6

        if total_ips <= MAX_EXPAND {
            // Small network - expand all IPs
            let ips: Vec<IpAddr> = network.iter().collect();
            Ok(CidrExpansion::FullList {
                network,
                ips,
                total: total_ips,
            })
        } else {
            // Large network - return iterator-based expansion
            Ok(CidrExpansion::Network {
                network,
                total: total_ips,
            })
        }
    }

    /// Calculate total IP count for a network
    fn calculate_ip_count(network: &IpNetwork) -> u64 {
        match network {
            IpNetwork::V4(v4) => {
                let prefix_len = v4.prefix();
                if prefix_len >= 32 {
                    1
                } else {
                    2u64.pow(32 - prefix_len as u32)
                }
            }
            IpNetwork::V6(v6) => {
                let prefix_len = v6.prefix();
                if prefix_len >= 128 {
                    1
                } else if prefix_len <= 64 {
                    // For large IPv6 networks, return a large number
                    u64::MAX
                } else {
                    2u64.pow(128 - prefix_len as u32)
                }
            }
        }
    }

    /// Detect input type from string
    pub fn parse_input(input: &str) -> InputType {
        let input = input.trim();

        // Check for ASN format (must have AS prefix to avoid misclassifying hostnames like "8080").
        // Match raw bytes rather than to_uppercase().starts_with("AS"): uppercasing can change byte
        // layout, so the case-folded check could misclassify input. Mirrors parse_asn_number.
        let has_as_prefix = matches!(input.as_bytes(), [b'A' | b'a', b'S' | b's', ..]);
        if has_as_prefix {
            // Verify it's a valid ASN number
            if let Ok(asn_num) = Self::parse_asn_number(input)
                && asn_num > 0
                && asn_num < 4_294_967_295
            {
                return InputType::Asn(input.to_string());
            }
        }

        // Check for CIDR notation
        if input.contains('/') && input.parse::<IpNetwork>().is_ok() {
            return InputType::Cidr(input.to_string());
        }

        // Check for IP address
        if let Ok(ip) = input.parse::<IpAddr>() {
            return InputType::Ip(ip);
        }

        // Default to hostname
        InputType::Hostname(input.to_string())
    }

    /// Expand multiple inputs (supports mixed types)
    pub async fn expand_inputs(inputs: Vec<String>) -> Result<Vec<ExpandedInput>> {
        let mut results = Vec::new();

        for input in inputs {
            let input_type = Self::parse_input(&input);
            let expanded = Self::expand_input_type(input_type).await?;
            results.push(expanded);
        }

        Ok(results)
    }

    /// Expand a single input type
    async fn expand_input_type(input_type: InputType) -> Result<ExpandedInput> {
        Self::expand_input_type_with_api(input_type, "https://stat.ripe.net").await
    }

    async fn expand_input_type_with_api(
        input_type: InputType,
        api_base_url: &str,
    ) -> Result<ExpandedInput> {
        match input_type {
            InputType::Asn(asn) => {
                let networks = Self::expand_asn_with_api(&asn, api_base_url).await?;
                Ok(ExpandedInput::Asn {
                    asn: asn.clone(),
                    networks,
                })
            }
            InputType::Cidr(cidr) => {
                let expansion = Self::expand_cidr(&cidr)?;
                Ok(ExpandedInput::Cidr {
                    cidr: cidr.clone(),
                    expansion,
                })
            }
            InputType::Ip(ip) => Ok(ExpandedInput::Ip { ip }),
            InputType::Hostname(hostname) => {
                if hostname.trim().is_empty() {
                    return Err(TlsError::InvalidInput {
                        message: "Hostname input cannot be empty".to_string(),
                    });
                }
                Ok(ExpandedInput::Hostname { hostname })
            }
        }
    }
}

/// Input type classification
#[derive(Debug, Clone)]
pub enum InputType {
    Asn(String),
    Cidr(String),
    Ip(IpAddr),
    Hostname(String),
}

/// CIDR expansion result
#[derive(Debug, Clone)]
pub enum CidrExpansion {
    /// Small network with all IPs expanded
    FullList {
        network: IpNetwork,
        ips: Vec<IpAddr>,
        total: u64,
    },
    /// Large network (use iterator for memory efficiency)
    Network { network: IpNetwork, total: u64 },
}

impl CidrExpansion {
    /// Get iterator over all IPs in the network
    pub fn iter(&self) -> Box<dyn Iterator<Item = IpAddr> + '_> {
        match self {
            CidrExpansion::FullList { ips, .. } => Box::new(ips.iter().copied()),
            CidrExpansion::Network { network, .. } => Box::new(network.iter()),
        }
    }

    /// Get total IP count
    pub fn total_ips(&self) -> u64 {
        match self {
            CidrExpansion::FullList { total, .. } => *total,
            CidrExpansion::Network { total, .. } => *total,
        }
    }

    /// Get network
    pub fn network(&self) -> &IpNetwork {
        match self {
            CidrExpansion::FullList { network, .. } => network,
            CidrExpansion::Network { network, .. } => network,
        }
    }
}

/// Expanded input (after processing)
#[derive(Debug, Clone)]
pub enum ExpandedInput {
    Asn {
        asn: String,
        networks: Vec<IpNetwork>,
    },
    Cidr {
        cidr: String,
        expansion: CidrExpansion,
    },
    Ip {
        ip: IpAddr,
    },
    Hostname {
        hostname: String,
    },
}

impl ExpandedInput {
    /// Get total target count.
    ///
    /// For ASN input the per-network sizes are summed with `saturating_add`:
    /// IPv6 prefixes /64 and larger are represented by the `u64::MAX` sentinel
    /// (the real count exceeds `u64`), and summing two or more of those with a
    /// plain `Iterator::sum` overflowed and panicked in debug builds. The
    /// saturated sum keeps the "uncountably many" sentinel meaning and never
    /// overflows.
    pub fn target_count(&self) -> u64 {
        match self {
            ExpandedInput::Asn { networks, .. } => networks
                .iter()
                .map(Self::network_size)
                .fold(0u64, |acc, n| acc.saturating_add(n)),
            ExpandedInput::Cidr { expansion, .. } => expansion.total_ips(),
            ExpandedInput::Ip { .. } => 1,
            ExpandedInput::Hostname { .. } => 1,
        }
    }

    /// Calculate network size
    fn network_size(network: &IpNetwork) -> u64 {
        AsnCidrParser::calculate_ip_count(network)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::StatusCode, routing::get};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct CapturedOutput(Arc<std::sync::Mutex<Vec<u8>>>);

    struct CapturedOutputWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedOutput {
        type Writer = CapturedOutputWriter;

        fn make_writer(&'a self) -> Self::Writer {
            CapturedOutputWriter(Arc::clone(&self.0))
        }
    }

    impl std::io::Write for CapturedOutputWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    async fn serve_ripestat_response(
        status: StatusCode,
        body: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new().route(
            "/data/announced-prefixes/data.json",
            get(move || async move { (status, body) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("local RIPEstat fixture should bind");
        let address = listener
            .local_addr()
            .expect("local RIPEstat fixture should have an address");
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("local RIPEstat server should run");
        });
        (format!("http://{address}"), server)
    }

    fn expand_cidr(cidr: &str) -> CidrExpansion {
        AsnCidrParser::expand_cidr(cidr).expect("test assertion should succeed")
    }

    fn expanded_asn(networks: Vec<IpNetwork>) -> ExpandedInput {
        ExpandedInput::Asn {
            asn: "AS64496".to_string(),
            networks,
        }
    }

    #[tokio::test]
    async fn test_expand_asn_uses_local_ripestat_and_reports_http_errors() {
        let (api, server) = serve_ripestat_response(
            StatusCode::OK,
            r#"{"data":{"prefixes":[{"prefix":"192.0.2.0/24"},{"prefix":"2001:db8::/32"}]}}"#,
        )
        .await;
        let prefixes = AsnCidrParser::expand_asn_with_api("AS64496", &api)
            .await
            .expect("valid RIPEstat response should expand the ASN");
        assert_eq!(prefixes.len(), 2);
        assert!(prefixes.contains(&"192.0.2.0/24".parse().unwrap()));
        server.abort();

        let (api, server) =
            serve_ripestat_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable")
                .await;
        let error = AsnCidrParser::expand_asn_with_api("AS64496", &api)
            .await
            .expect_err("RIPEstat HTTP failures should be surfaced");
        assert!(error.to_string().contains("503"));
        server.abort();
    }

    #[tokio::test]
    async fn test_expand_input_type_returns_asn_networks() {
        let (api, server) = serve_ripestat_response(
            StatusCode::OK,
            r#"{"data":{"prefixes":[{"prefix":"192.0.2.0/24"}]}}"#,
        )
        .await;

        let expanded =
            AsnCidrParser::expand_input_type_with_api(InputType::Asn("AS64496".to_string()), &api)
                .await
                .expect("ASN input should expand through the configured RIPEstat endpoint");
        assert!(matches!(expanded, ExpandedInput::Asn { asn, networks }
            if asn == "AS64496" && networks == vec!["192.0.2.0/24".parse().unwrap()]));

        server.abort();
    }

    #[tokio::test]
    async fn ripestat_lookup_emits_structured_success_and_failure_events() {
        use tracing::instrument::WithSubscriber;

        let output = Arc::new(std::sync::Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(CapturedOutput(output.clone()))
            .finish();
        let dispatch = crate::test_tracing::dispatch(subscriber);
        let (api, server) = serve_ripestat_response(
            StatusCode::OK,
            r#"{"data":{"prefixes":[{"prefix":"192.0.2.0/24"}]}}"#,
        )
        .await;
        AsnCidrParser::expand_asn_with_api("AS64496", &api)
            .with_subscriber(dispatch.clone())
            .await
            .expect("valid RIPEstat response should succeed");
        server.abort();

        let (api, server) =
            serve_ripestat_response(StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable")
                .await;
        AsnCidrParser::expand_asn_with_api("AS64496", &api)
            .with_subscriber(dispatch)
            .await
            .expect_err("RIPEstat HTTP failures should be surfaced");
        server.abort();

        let output = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let events = output
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2, "{output}");
        assert_eq!(
            events[0]["fields"]["event_name"],
            "external_lookup.completed"
        );
        assert_eq!(events[0]["fields"]["outcome"], "success");
        assert_eq!(events[0]["fields"]["prefix_count"], 1);
        assert_eq!(events[1]["fields"]["event_name"], "external_lookup.failed");
        assert_eq!(events[1]["fields"]["outcome"], "error");
        assert_eq!(
            events[1]["fields"]["operation"],
            "ripestat.announced_prefixes"
        );
        assert!(!output.contains("temporarily unavailable"));
    }

    #[tokio::test]
    async fn test_expand_asn_reports_transport_and_response_parse_errors() {
        let error = AsnCidrParser::expand_asn("AS")
            .await
            .expect_err("invalid ASNs should fail before any RIPEstat request");
        assert!(error.to_string().contains("Invalid ASN format"));

        let error = AsnCidrParser::expand_asn_with_api("AS64496", "not a URL")
            .await
            .expect_err("invalid API URLs should become request errors");
        assert!(error.to_string().contains("RIPEstat API request failed"));

        for body in [
            "not json",
            r#"{"data":{"prefixes":[{"missing":"prefix"}]}}"#,
            r#"{"data":{"prefixes":[{"prefix":"not-a-prefix"}]}}"#,
        ] {
            let (api, server) = serve_ripestat_response(StatusCode::OK, body).await;
            let error = AsnCidrParser::expand_asn_with_api("AS64496", &api)
                .await
                .expect_err("malformed RIPEstat responses should fail");
            assert!(
                error.to_string().contains("parse RIPEstat response")
                    || error.to_string().contains("prefix")
            );
            server.abort();
        }
    }

    #[test]
    fn ripestat_client_configuration_errors_are_mapped() {
        let error = AsnCidrParser::build_ripestat_client(
            reqwest::Client::builder().use_preconfigured_tls(()),
        )
        .expect_err("invalid TLS client configuration should fail");

        assert!(matches!(error, TlsError::ConfigError { .. }));
        assert!(error.to_string().contains("Failed to create HTTP client"));
    }

    #[test]
    fn test_parse_asn_number() {
        assert_eq!(AsnCidrParser::parse_asn_number("1449").unwrap(), 1449);
        assert_eq!(AsnCidrParser::parse_asn_number("AS1449").unwrap(), 1449);
        assert_eq!(AsnCidrParser::parse_asn_number("as1449").unwrap(), 1449);

        assert!(AsnCidrParser::parse_asn_number("invalid").is_err());
        assert!(AsnCidrParser::parse_asn_number("AS").is_err());
    }

    #[test]
    fn test_parse_asn_number_multibyte_does_not_panic() {
        // "ſ" (U+017F) uppercases to "S", so the old to_uppercase()-based check
        // matched "AS" while byte index 2 fell inside the multi-byte character.
        // Must return an error rather than panic on a non-char-boundary slice.
        assert!(AsnCidrParser::parse_asn_number("aſ123").is_err());
    }

    #[test]
    fn test_ripestat_prefix_parse_rejects_invalid_prefix() {
        let json = serde_json::json!({
            "data": {
                "prefixes": [
                    { "prefix": "192.0.2.0/24" },
                    { "prefix": "not-a-prefix" }
                ]
            }
        });

        let err = AsnCidrParser::parse_ripestat_prefixes(64496, &json)
            .expect_err("invalid announced prefix should fail");

        assert!(err.to_string().contains("Invalid prefix"));
    }

    #[test]
    fn test_ripestat_prefix_parse_rejects_malformed_entry() {
        let json = serde_json::json!({
            "data": {
                "prefixes": [
                    { "not_prefix": "192.0.2.0/24" }
                ]
            }
        });

        let err = AsnCidrParser::parse_ripestat_prefixes(64496, &json)
            .expect_err("malformed announced prefix should fail");

        assert!(err.to_string().contains("Malformed prefix entry"));
    }

    #[test]
    fn test_ripestat_prefix_parse_success_and_empty_results() {
        let json = serde_json::json!({
            "data": {
                "prefixes": [
                    { "prefix": "192.0.2.0/24" },
                    { "prefix": "2001:db8::/32" }
                ]
            }
        });

        let prefixes = AsnCidrParser::parse_ripestat_prefixes(64496, &json)
            .expect("valid RIPEstat prefixes should parse");
        assert_eq!(prefixes.len(), 2);
        assert!(prefixes.contains(&"192.0.2.0/24".parse().unwrap()));
        assert!(prefixes.contains(&"2001:db8::/32".parse().unwrap()));

        for empty in [
            serde_json::json!({}),
            serde_json::json!({"data": {"prefixes": []}}),
        ] {
            let err = AsnCidrParser::parse_ripestat_prefixes(64496, &empty)
                .expect_err("missing prefixes should be rejected");
            assert!(err.to_string().contains("No prefixes found"));
        }
    }

    #[test]
    fn test_parse_input_asn() {
        match AsnCidrParser::parse_input("AS1449") {
            InputType::Asn(asn) => assert_eq!(asn, "AS1449"),
            _ => panic!("Expected ASN input type"),
        }

        // Without AS prefix, numeric strings are treated as hostnames
        match AsnCidrParser::parse_input("1449") {
            InputType::Hostname(hostname) => assert_eq!(hostname, "1449"),
            _ => panic!("Expected Hostname input type for bare numeric string"),
        }

        // Lowercase prefix is classified via raw-byte matching, not case folding.
        match AsnCidrParser::parse_input("as1449") {
            InputType::Asn(asn) => assert_eq!(asn, "as1449"),
            _ => panic!("Expected ASN input type for lowercase 'as' prefix"),
        }

        for asn in ["As1449", "aS1449"] {
            assert!(
                matches!(AsnCidrParser::parse_input(asn), InputType::Asn(value) if value == asn)
            );
        }
    }

    #[test]
    fn test_parse_input_cidr() {
        match AsnCidrParser::parse_input("192.0.2.0/24") {
            InputType::Cidr(cidr) => assert_eq!(cidr, "192.0.2.0/24"),
            _ => panic!("Expected CIDR input type"),
        }

        match AsnCidrParser::parse_input("2001:db8::/32") {
            InputType::Cidr(cidr) => assert_eq!(cidr, "2001:db8::/32"),
            _ => panic!("Expected CIDR input type"),
        }
    }

    #[test]
    fn test_parse_input_ip() {
        match AsnCidrParser::parse_input("192.0.2.1") {
            InputType::Ip(ip) => assert_eq!(ip.to_string(), "192.0.2.1"),
            _ => panic!("Expected IP input type"),
        }

        match AsnCidrParser::parse_input("2001:db8::1") {
            InputType::Ip(ip) => assert!(ip.to_string().contains("2001:db8")),
            _ => panic!("Expected IP input type"),
        }
    }

    #[test]
    fn test_parse_input_hostname() {
        match AsnCidrParser::parse_input("example.com") {
            InputType::Hostname(hostname) => assert_eq!(hostname, "example.com"),
            _ => panic!("Expected Hostname input type"),
        }

        assert!(matches!(
            AsnCidrParser::parse_input("not-a-network/invalid"),
            InputType::Hostname(_)
        ));
    }

    #[test]
    fn test_parse_input_empty_string_defaults_to_hostname() {
        match AsnCidrParser::parse_input("   ") {
            InputType::Hostname(hostname) => assert!(hostname.is_empty()),
            _ => panic!("Expected Hostname input type"),
        }
    }

    #[tokio::test]
    async fn test_expand_inputs_rejects_empty_hostname() {
        let result = AsnCidrParser::expand_inputs(vec!["   ".to_string()]).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_expand_inputs_handles_cidr_ip_and_hostname() {
        let expanded = AsnCidrParser::expand_inputs(vec![
            "192.0.2.0/30".to_string(),
            "192.0.2.7".to_string(),
            "example.com".to_string(),
        ])
        .await
        .expect("non-ASN inputs should expand without network access");

        assert!(matches!(&expanded[0], ExpandedInput::Cidr { .. }));
        assert!(matches!(expanded[1], ExpandedInput::Ip { .. }));
        assert!(
            matches!(&expanded[2], ExpandedInput::Hostname { hostname } if hostname == "example.com")
        );
        assert!(expanded.iter().all(|input| input.target_count() > 0));
    }

    #[test]
    fn test_parse_input_asn_zero_is_hostname() {
        match AsnCidrParser::parse_input("AS0") {
            InputType::Hostname(hostname) => assert_eq!(hostname, "AS0"),
            _ => panic!("Expected Hostname for invalid ASN"),
        }
    }

    #[test]
    fn test_parse_input_trims_whitespace_cidr() {
        match AsnCidrParser::parse_input("  192.0.2.0/24  ") {
            InputType::Cidr(cidr) => assert_eq!(cidr, "192.0.2.0/24"),
            _ => panic!("Expected CIDR input type"),
        }
    }

    #[test]
    fn test_expand_cidr_small() {
        let expansion = expand_cidr("192.0.2.0/30");

        match expansion {
            CidrExpansion::FullList { ips, total, .. } => {
                assert_eq!(total, 4);
                assert_eq!(ips.len(), 4);
            }
            _ => panic!("Expected FullList for small network"),
        }
    }

    #[test]
    fn test_expand_cidr_trims_whitespace() {
        let expansion =
            AsnCidrParser::expand_cidr(" 192.0.2.0/30\t").expect("CIDR should be trimmed");

        assert_eq!(expansion.network().to_string(), "192.0.2.0/30");
        assert_eq!(expansion.total_ips(), 4);
    }

    #[test]
    fn test_expand_cidr_large() {
        let expansion = expand_cidr("10.0.0.0/8");

        match expansion {
            CidrExpansion::Network { total, .. } => {
                assert_eq!(total, 16777216); // 2^24
            }
            _ => panic!("Expected Network for large network"),
        }
    }

    #[test]
    fn test_expand_cidr_ipv6_large() {
        let expansion = expand_cidr("2001:db8::/64");
        assert_eq!(expansion.total_ips(), u64::MAX);
    }

    #[test]
    fn test_cidr_expansion_iter() {
        let expansion = expand_cidr("192.0.2.0/30");
        let ips: Vec<IpAddr> = expansion.iter().collect();

        assert_eq!(ips.len(), 4);
        assert_eq!(ips[0].to_string(), "192.0.2.0");
        assert_eq!(ips[3].to_string(), "192.0.2.3");
    }

    #[test]
    fn test_large_cidr_expansion_iterates_network_lazily() {
        let expansion = expand_cidr("192.0.0.0/21");
        assert_eq!(expansion.total_ips(), 2048);
        assert_eq!(expansion.iter().take(2).count(), 2);
        assert!(matches!(expansion, CidrExpansion::Network { .. }));
    }

    #[test]
    fn test_expanded_input_target_count_ipv6_large() {
        let network: IpNetwork = "2001:db8::/64".parse().expect("valid network");
        let expanded = expanded_asn(vec![network]);
        assert_eq!(expanded.target_count(), u64::MAX);
    }

    #[test]
    fn test_expanded_input_target_count_multiple_large_ipv6_does_not_overflow() {
        // Two IPv6 /64 prefixes each report the u64::MAX "uncountably many"
        // sentinel. A plain `Iterator::sum` over them overflowed and panicked in
        // debug builds; the saturated sum must stay at u64::MAX instead.
        let net1: IpNetwork = "2001:db8::/64".parse().expect("valid network");
        let net2: IpNetwork = "2001:db9::/64".parse().expect("valid network");
        let expanded = expanded_asn(vec![net1, net2]);
        assert_eq!(expanded.target_count(), u64::MAX);
    }

    #[test]
    fn test_expanded_input_target_count_asn_saturates_across_networks() {
        // A /64 sentinel plus a real /120 (256 addresses) must saturate to
        // u64::MAX, not overflow.
        let big: IpNetwork = "2001:db8::/64".parse().expect("valid network");
        let small: IpNetwork = "2001:db8:1::/120".parse().expect("valid network");
        let expanded = expanded_asn(vec![big, small]);
        assert_eq!(expanded.target_count(), u64::MAX);
    }

    #[test]
    fn test_expand_cidr_single_host() {
        let expansion = expand_cidr("198.51.100.42/32");
        match expansion {
            CidrExpansion::FullList { ips, total, .. } => {
                assert_eq!(total, 1);
                assert_eq!(ips.len(), 1);
                assert_eq!(ips[0].to_string(), "198.51.100.42");
            }
            _ => panic!("Expected FullList for /32"),
        }
    }

    #[test]
    fn test_expand_cidr_ipv6_single_host() {
        let expansion = expand_cidr("2001:db8::1/128");
        assert_eq!(expansion.total_ips(), 1);
        assert_eq!(
            expansion.iter().next(),
            Some("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn test_parse_input_trims_whitespace() {
        match AsnCidrParser::parse_input("  203.0.113.0/24  ") {
            InputType::Cidr(cidr) => assert_eq!(cidr, "203.0.113.0/24"),
            _ => panic!("Expected CIDR input type"),
        }
    }

    #[test]
    fn test_expand_cidr_invalid() {
        let result = AsnCidrParser::expand_cidr("invalid/cidr");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_input_large_asn_is_hostname() {
        match AsnCidrParser::parse_input("AS4294967296") {
            InputType::Hostname(hostname) => assert_eq!(hostname, "AS4294967296"),
            _ => panic!("Expected Hostname for out-of-range ASN"),
        }
    }

    // Note: ASN API tests require network access and are integration tests
}
