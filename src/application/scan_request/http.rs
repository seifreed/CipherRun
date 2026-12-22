#[derive(Debug, Clone, Default)]
pub struct ScanRequestHttp {
    pub custom_headers: Vec<String>,
    pub sneaky: bool,
    /// Custom User-Agent string (`--user-agent`). Overrides the default and the
    /// sneaky-mode user agent when set.
    pub user_agent: Option<String>,
    /// HTTP Basic Authentication credentials in `user:password` form
    /// (`--basicauth`), sent as an `Authorization: Basic` header.
    pub basicauth: Option<String>,
    /// Treat the target as HTTP and force HTTP header analysis even when it would
    /// not otherwise run (`--assume-http`).
    pub assume_http: bool,
    /// Look the host up on the HSTS preload list at hstspreload.org
    /// (`--hsts-preload`). Off by default and never set by the API: it sends
    /// the scanned hostname to a third party.
    pub hsts_preload: bool,
    /// The target is a service known not to speak HTTP (an MX host, also on
    /// SMTPS port 465), so the baseline scan skips HTTP header analysis.
    /// Explicit `--headers` or `--assume-http` still run it.
    pub non_http_service: bool,
}

impl ScanRequestHttp {
    /// Extra headers every HTTP probe should send: well-formed `--reqheader`
    /// values (`Name: Value`) and the `Authorization: Basic` header derived
    /// from `--basicauth`.
    pub fn extra_request_headers(&self) -> Vec<(String, String)> {
        use base64::Engine;

        let mut headers: Vec<(String, String)> = self
            .custom_headers
            .iter()
            .filter_map(|header| header.split_once(':'))
            .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
            .collect();
        if let Some(credentials) = &self.basicauth {
            headers.push((
                "Authorization".to_string(),
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes())
                ),
            ));
        }
        headers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_request_headers_include_reqheader_and_basicauth() {
        let http = ScanRequestHttp {
            custom_headers: vec!["X-Test: value".to_string(), "Broken".to_string()],
            basicauth: Some("user:pass".to_string()),
            ..Default::default()
        };
        assert_eq!(
            http.extra_request_headers(),
            vec![
                ("X-Test".to_string(), "value".to_string()),
                (
                    "Authorization".to_string(),
                    "Basic dXNlcjpwYXNz".to_string()
                ),
            ]
        );
        assert!(
            ScanRequestHttp::default()
                .extra_request_headers()
                .is_empty()
        );
    }
}
