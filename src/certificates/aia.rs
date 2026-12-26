// AIA chain completion - download missing intermediates from caIssuers URLs.
//
// A server that sends only its leaf (or omits an intermediate) breaks the path
// for clients that build it from the presented certificates alone, but
// browsers on Windows, macOS and Chrome download the missing issuer from the
// leaf's Authority Information Access caIssuers URL (RFC 5280 §4.2.2.1), and
// SSL Labs reports such a chain as trusted with an "incomplete chain" note.
// The URL comes from an untrusted certificate, so it must be plain HTTP and
// pass the same SSRF validation and address pinning as CRL/OCSP downloads.

use super::parser::{CertificateChain, CertificateInfo, CertificateParser};
use super::revocation::http::{ValidatedRevocationHttp, validate_revocation_http_url};
use super::validator::{
    CertificateValidator, IssueSeverity, IssueType, ValidationIssue, ValidationResult,
};
use crate::{Result, TlsError};
use std::time::Duration;

/// Most issuers downloaded for one chain (an intermediate plus a cross-sign).
pub(crate) const MAX_AIA_FETCHES: usize = 3;
/// Cap on one caIssuers response: a certificate or a small PKCS#7 bundle.
const MAX_AIA_BYTES: u64 = 256 * 1024;
/// Time limit for one caIssuers download.
pub(crate) const AIA_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// One issuer certificate downloaded through AIA.
#[derive(Debug, Clone)]
pub(crate) struct FetchedIssuer {
    pub url: String,
    pub certificate: CertificateInfo,
}

/// Downloads the certificates published at a caIssuers URL.
#[async_trait::async_trait]
pub(crate) trait IssuerFetcher: Sync {
    async fn fetch(&self, url: &str) -> Result<Vec<CertificateInfo>>;
}

/// Fetches over HTTP with SSRF validation, a time limit and a size cap.
pub(crate) struct HttpIssuerFetcher {
    pub timeout: Duration,
}

#[async_trait::async_trait]
impl IssuerFetcher for HttpIssuerFetcher {
    async fn fetch(&self, url: &str) -> Result<Vec<CertificateInfo>> {
        // caIssuers must be fetchable before trust exists, so RFC 5280 asks
        // for http (or ldap); https would need the very path being built.
        if !url
            .get(..7)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
        {
            return Err(TlsError::InvalidInput {
                message: "AIA caIssuers URL must use http".to_string(),
            });
        }
        let validated = validate_revocation_http_url(url, self.timeout).await?;
        fetch_validated(validated, self.timeout).await
    }
}

async fn fetch_validated(
    validated: ValidatedRevocationHttp,
    timeout: Duration,
) -> Result<Vec<CertificateInfo>> {
    let response =
        tokio::time::timeout(timeout, validated.client.get(validated.url).send()).await??;
    if !response.status().is_success() {
        return Err(TlsError::Other(format!(
            "AIA caIssuers download failed: {}",
            response.status()
        )));
    }
    let body =
        crate::utils::http::read_response_body_capped(response, MAX_AIA_BYTES, "AIA caIssuers")
            .await?;
    parse_issuer_certificates(&body)
}

/// Parse a caIssuers body: one DER certificate (RFC 5280), a certs-only
/// PKCS#7 bundle (`.p7c`), or PEM certificates as some CAs serve.
pub(crate) fn parse_issuer_certificates(body: &[u8]) -> Result<Vec<CertificateInfo>> {
    use openssl::x509::X509;

    // Each format is tried in turn; only the last one's error is reported.
    let certificates = if let Ok(certificate) = X509::from_der(body) {
        vec![certificate]
    } else if let Some(certificates) = pkcs7_certificates(body) {
        certificates
    } else {
        X509::stack_from_pem(body).map_err(|error| TlsError::ParseError {
            message: format!("AIA caIssuers response is not a certificate: {error}"),
        })?
    };
    if certificates.is_empty() {
        return Err(TlsError::ParseError {
            message: "AIA caIssuers response holds no certificate".to_string(),
        });
    }
    certificates
        .iter()
        .map(|certificate| CertificateParser::parse_certificate(&certificate.to_der()?))
        .collect()
}

/// Certificates of a PKCS#7 SignedData bundle, `None` if `body` is not one.
fn pkcs7_certificates(body: &[u8]) -> Option<Vec<openssl::x509::X509>> {
    let pkcs7 = openssl::pkcs7::Pkcs7::from_der(body).ok()?;
    let certificates = pkcs7.signed()?.certificates()?;
    Some(certificates.iter().map(ToOwned::to_owned).collect())
}

/// Complete the issuance path of `chain` by following caIssuers URLs, one
/// issuer at a time, until `is_trusted` accepts the path, a certificate is
/// self-issued or has no URL, a download fails or yields no certificate that
/// names and verifies the current one, or [`MAX_AIA_FETCHES`] is reached.
/// Returns the completed path and the downloaded issuers, or `None` when the
/// path could not be made trusted.
pub(crate) async fn complete_chain(
    chain: &CertificateChain,
    fetcher: &dyn IssuerFetcher,
    is_trusted: &(dyn Fn(&CertificateChain) -> bool + Sync),
) -> Option<(CertificateChain, Vec<FetchedIssuer>)> {
    use super::signature_verify::verify_cert_signature;

    let (mut path, _) = chain.issuance_path();
    let mut fetched = Vec::new();
    while fetched.len() < MAX_AIA_FETCHES {
        let current = path.certificates.last()?;
        if current.subject == current.issuer {
            return None;
        }
        let url = current.aia_url.clone()?;
        let started = std::time::Instant::now();
        let candidates = match fetcher.fetch(&url).await {
            Ok(candidates) => candidates,
            Err(error) => {
                log_aia_fetch_failed(&error, started.elapsed());
                return None;
            }
        };
        let issuer = candidates.into_iter().find(|candidate| {
            candidate.subject == current.issuer
                && matches!(
                    verify_cert_signature(&current.der_bytes, &candidate.der_bytes),
                    Ok(true)
                )
        })?;
        #[rustfmt::skip]
        tracing::debug!(event_name = "certificate.aia.fetched", outcome = "issuer_found", duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX), "Downloaded a missing issuer through AIA");
        path.chain_size_bytes += issuer.der_bytes.len();
        path.chain_length += 1;
        path.certificates.push(issuer.clone());
        fetched.push(FetchedIssuer {
            url,
            certificate: issuer,
        });
        if is_trusted(&path) {
            return Some((path, fetched));
        }
    }
    None
}

/// Complete an untrusted chain through AIA and validate the completed path,
/// as browsers and SSL Labs do. On success `validation` becomes the completed
/// path's result plus a `ChainIncomplete` issue naming what the server left
/// out (SSL Labs: "Chain issues: Incomplete", grade capped at B), and the
/// completed path is returned (the revocation check needs the issuer).
/// Callers skip chains that are already trusted. A chain that reaches its
/// trust anchor but breaks a CA constraint (name constraints, EKU, critical
/// extension, path length) misses no issuer, so nothing is downloaded.
pub(crate) async fn complete_and_revalidate(
    validator: &CertificateValidator,
    chain: &CertificateChain,
    validation: &mut ValidationResult,
    fetcher: &dyn IssuerFetcher,
) -> Result<Option<CertificateChain>> {
    if validator.reaches_trust_anchor(chain) {
        #[rustfmt::skip]
        tracing::debug!(event_name = "certificate.aia.skipped", reason = "anchored_path", "Chain reaches a trust anchor; no AIA download");
        return Ok(None);
    }
    let is_trusted = |path: &CertificateChain| {
        validator
            .validate_chain(path)
            .is_ok_and(|result| result.trust_chain_valid)
    };
    let Some((path, fetched)) = complete_chain(chain, fetcher, &is_trusted).await else {
        return Ok(None);
    };
    let mut completed = validator.validate_chain(&path)?;
    let missing: Vec<String> = fetched
        .iter()
        .map(|issuer| format!("'{}' (from {})", issuer.certificate.subject, issuer.url))
        .collect();
    completed.issues.push(ValidationIssue {
        severity: IssueSeverity::Medium,
        issue_type: IssueType::ChainIncomplete,
        description: format!(
            "Incomplete certificate chain: the server did not send {}; {} downloaded through AIA. Browsers that fetch AIA accept the chain, clients that do not (OpenSSL, curl, Java, many apps) reject it",
            missing.join(", "),
            if missing.len() == 1 { "it was" } else { "they were" }
        ),
    });
    // Presentation-order findings still describe what the server sent.
    completed.issues.extend(
        validation
            .issues
            .iter()
            .filter(|issue| issue.issue_type == IssueType::ChainOrder)
            .cloned(),
    );
    #[rustfmt::skip]
    tracing::info!(event_name = "certificate.aia.chain_completed", fetched = fetched.len(), outcome = "trusted", "Completed an incomplete certificate chain through AIA");
    *validation = completed;
    Ok(Some(path))
}

fn log_aia_fetch_failed(error: &TlsError, elapsed: Duration) {
    #[rustfmt::skip]
    tracing::debug!(event_name = "certificate.aia.failed", error_code = error.observability_code(), duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX), "AIA caIssuers download failed");
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

    /// A CA hierarchy: `certs[0]` is a self-signed root, each next one is
    /// issued by the previous, the last is the `example.com` leaf. Every
    /// non-root certificate points to its issuer through `aia_url`.
    pub(crate) fn hierarchy(intermediates: usize) -> Vec<CertificateInfo> {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "AIA Test CA 0");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut key = KeyPair::generate().expect("key");
        let mut ders = vec![params.self_signed(&key).expect("root").der().to_vec()];
        for level in 1..=intermediates + 1 {
            let leaf = level == intermediates + 1;
            let mut child = if leaf {
                CertificateParams::new(vec!["example.com".to_string()]).expect("params")
            } else {
                CertificateParams::new(Vec::<String>::new()).expect("params")
            };
            let name = if leaf {
                "example.com".to_string()
            } else {
                format!("AIA Test CA {level}")
            };
            child
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            if !leaf {
                child.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            }
            let child_key = KeyPair::generate().expect("key");
            ders.push(
                child
                    .signed_by(&child_key, &Issuer::from_params(&params, &key))
                    .expect("certificate")
                    .der()
                    .to_vec(),
            );
            params = child;
            key = child_key;
        }
        ders.iter()
            .enumerate()
            .map(|(index, der)| CertificateInfo {
                aia_url: (index > 0).then(|| format!("http://ca.example/{}", index - 1)),
                ..CertificateParser::parse_certificate(der).expect("parse")
            })
            .collect()
    }

    /// Serves `certs[n]` for `http://ca.example/n`; any other URL fails.
    pub(crate) struct FixtureFetcher {
        pub certs: Vec<CertificateInfo>,
        pub extra: Option<CertificateInfo>,
    }

    #[async_trait::async_trait]
    impl IssuerFetcher for FixtureFetcher {
        async fn fetch(&self, url: &str) -> Result<Vec<CertificateInfo>> {
            let cert = url
                .strip_prefix("http://ca.example/")
                .and_then(|index| index.parse::<usize>().ok())
                .and_then(|index| self.certs.get(index))
                .ok_or_else(|| TlsError::Other("fixture: no such issuer".to_string()))?;
            Ok(self.extra.iter().cloned().chain([cert.clone()]).collect())
        }
    }

    fn chain_of(certificates: Vec<CertificateInfo>) -> CertificateChain {
        CertificateChain {
            chain_length: certificates.len(),
            certificates,
            chain_size_bytes: 0,
        }
    }

    #[tokio::test]
    async fn complete_chain_follows_ca_issuers_until_the_path_is_trusted() {
        let certs = hierarchy(2); // root, CA 1, CA 2, leaf
        let fetcher = FixtureFetcher {
            certs: certs.clone(),
            // An unrelated certificate in the bundle is skipped.
            extra: Some(hierarchy(0)[0].clone()),
        };
        let root_subject = certs[0].subject.clone();
        let trusted_below_root = |path: &CertificateChain| {
            path.certificates
                .last()
                .is_some_and(|cert| cert.issuer == root_subject)
        };

        let (path, fetched) = complete_chain(
            &chain_of(vec![certs[3].clone()]),
            &fetcher,
            &trusted_below_root,
        )
        .await
        .expect("the path completes");
        let subjects: Vec<&str> = path
            .certificates
            .iter()
            .map(|c| c.subject.as_str())
            .collect();
        assert_eq!(
            subjects,
            [&certs[3].subject, &certs[2].subject, &certs[1].subject].map(String::as_str)
        );
        assert_eq!(path.chain_length, 3);
        assert!(path.chain_size_bytes > 0);
        assert_eq!(fetched.len(), 2);
        assert_eq!(fetched[0].url, "http://ca.example/2");

        // Never trusted: stops at the self-issued root.
        let never = |_: &CertificateChain| false;
        assert!(
            complete_chain(&chain_of(vec![certs[3].clone()]), &fetcher, &never)
                .await
                .is_none()
        );

        // Stops after MAX_AIA_FETCHES downloads.
        let deep = hierarchy(MAX_AIA_FETCHES + 1);
        let deep_fetcher = FixtureFetcher {
            certs: deep.clone(),
            extra: None,
        };
        let leaf = deep.last().expect("leaf").clone();
        assert!(
            complete_chain(&chain_of(vec![leaf]), &deep_fetcher, &never)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn complete_chain_gives_up_without_a_url_a_download_or_a_matching_issuer() {
        let certs = hierarchy(1); // root, CA 1, leaf
        let always = |_: &CertificateChain| true;
        let fetcher = FixtureFetcher {
            certs: certs.clone(),
            extra: None,
        };

        let mut no_url = certs[2].clone();
        no_url.aia_url = None;
        assert!(
            complete_chain(&chain_of(vec![no_url]), &fetcher, &always)
                .await
                .is_none()
        );

        let mut unreachable = certs[2].clone();
        unreachable.aia_url = Some("http://elsewhere.example/".to_string());
        assert!(
            complete_chain(&chain_of(vec![unreachable]), &fetcher, &always)
                .await
                .is_none()
        );

        // The URL serves a certificate that did not issue the leaf.
        let mut wrong = certs[2].clone();
        wrong.aia_url = Some("http://ca.example/0".to_string());
        assert!(
            complete_chain(&chain_of(vec![wrong]), &fetcher, &always)
                .await
                .is_none()
        );

        // A same-named impostor whose key did not sign the leaf is rejected.
        let impostor_fetcher = FixtureFetcher {
            certs: hierarchy(1),
            extra: None,
        };
        let mut impostor_leaf = certs[2].clone();
        impostor_leaf.issuer = impostor_fetcher.certs[1].subject.clone();
        assert!(
            complete_chain(&chain_of(vec![impostor_leaf]), &impostor_fetcher, &always)
                .await
                .is_none()
        );

        assert!(
            complete_chain(&chain_of(Vec::new()), &fetcher, &always)
                .await
                .is_none()
        );
    }

    #[test]
    fn parse_issuer_certificates_accepts_der_pkcs7_and_pem() {
        use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
        use openssl::stack::Stack;
        use openssl::x509::X509;

        let certs = hierarchy(0);
        let der = &certs[0].der_bytes;
        assert_eq!(
            parse_issuer_certificates(der).expect("DER")[0].subject,
            certs[0].subject
        );

        let x509 = X509::from_der(der).expect("x509");
        let pem = x509.to_pem().expect("pem");
        assert_eq!(parse_issuer_certificates(&pem).expect("PEM").len(), 1);

        let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).expect("rsa"))
            .expect("pkey");
        let mut signer = openssl::x509::X509Builder::new().expect("builder");
        signer.set_pubkey(&key).expect("pubkey");
        let now = openssl::asn1::Asn1Time::days_from_now(0).expect("time");
        signer.set_not_before(&now).expect("not before");
        signer.set_not_after(&now).expect("not after");
        signer
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .expect("sign");
        let signer = signer.build();
        let mut bundle = Stack::new().expect("stack");
        bundle.push(x509.clone()).expect("push");
        let pkcs7 = Pkcs7::sign(&signer, &key, &bundle, b"", Pkcs7Flags::empty())
            .expect("pkcs7")
            .to_der()
            .expect("der");
        let parsed = parse_issuer_certificates(&pkcs7).expect("PKCS#7");
        assert!(parsed.iter().any(|cert| cert.subject == certs[0].subject));

        let empty = parse_issuer_certificates(b"not a certificate").expect_err("garbage");
        assert!(empty.to_string().contains("no certificate"));
        let broken = parse_issuer_certificates(
            b"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n",
        )
        .expect_err("broken PEM");
        assert!(broken.to_string().contains("not a certificate"));
    }

    #[tokio::test]
    async fn http_fetcher_requires_plain_http_and_a_public_address() {
        let fetcher = HttpIssuerFetcher {
            timeout: Duration::from_secs(1),
        };
        let https = fetcher
            .fetch("https://ca.example/ca.der")
            .await
            .expect_err("https");
        assert!(https.to_string().contains("must use http"));
        assert!(fetcher.fetch("ldap://ca.example/").await.is_err());
        let private = fetcher
            .fetch("HTTP://127.0.0.1/ca.der")
            .await
            .expect_err("loopback");
        assert!(private.to_string().contains("private"));
    }

    #[tokio::test]
    async fn fetch_validated_downloads_and_rejects_http_errors() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        async fn serve(
            response: Vec<u8>,
        ) -> (ValidatedRevocationHttp, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let address = listener.local_addr().expect("address");
            let task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("connect");
                let mut stream = BufReader::new(stream);
                let mut line = Vec::new();
                loop {
                    line.clear();
                    let read = stream.read_until(b'\n', &mut line).await.expect("read");
                    if read == 0 || line == b"\r\n" {
                        break;
                    }
                }
                stream.get_mut().write_all(&response).await.expect("write");
            });
            let url = url::Url::parse(&format!("http://{address}/ca.der")).expect("url");
            let client = reqwest::Client::builder().build().expect("client");
            (ValidatedRevocationHttp { url, client }, task)
        }

        let der = hierarchy(0)[0].der_bytes.clone();
        let mut ok = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            der.len()
        )
        .into_bytes();
        ok.extend_from_slice(&der);
        let (validated, task) = serve(ok).await;
        let certs = fetch_validated(validated, Duration::from_secs(2))
            .await
            .expect("download");
        task.await.expect("server");
        assert_eq!(certs.len(), 1);

        let (validated, task) = serve(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        )
        .await;
        let error = fetch_validated(validated, Duration::from_secs(2))
            .await
            .expect_err("404");
        task.await.expect("server");
        assert!(error.to_string().contains("404"));
    }
}
