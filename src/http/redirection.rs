//! Mozilla HTTP Observatory v2 `redirection` test
//! (mdn/mdn-http-observatory `src/analyzer/tests/redirection.js`).
//!
//! Observatory requests `http://<host>/` on port 80, follows up to 10
//! 301/302/303/307/308 redirects (http and https), and judges the route of
//! URLs it went through. A request that fails anywhere on the route counts as
//! no HTTP site; an https hop whose certificate does not verify makes the
//! route `redirection-invalid-cert`. Observatory restarts the whole route
//! without verification after a certificate error; CipherRun retries only the
//! failing hop without verification, which yields the same route and result.

/// Outcome of the plain-HTTP request to port 80.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpProbe {
    /// Not attempted: a hop was refused by the SSRF guard or the proxy
    /// cannot carry plain HTTP. The test is left out of the score.
    NotMeasured,
    /// Port 80 (or a later hop) did not answer.
    NoHttp,
    /// Every URL requested, starting with `http://<host>/`, and whether every
    /// https hop presented a certificate that verifies.
    Route {
        urls: Vec<reqwest::Url>,
        verified: bool,
    },
}

/// Distinct lowercase hosts of a route, in route order (empty when `probe`
/// is not a route). The caller checks each against the HSTS preload list.
pub fn route_hosts(probe: &HttpProbe) -> Vec<String> {
    let HttpProbe::Route { urls, .. } = probe else {
        return Vec::new();
    };
    let mut hosts: Vec<String> = Vec::new();
    for host in urls.iter().filter_map(reqwest::Url::host_str) {
        let host = host.to_ascii_lowercase();
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts
}

/// Observatory's result and modifier for `probe`. `all_preloaded` says that
/// every host of the route is on the HSTS preload list (Observatory's
/// `isHstsPreloaded`: the exact host, or a parent entry with
/// includeSubDomains), which makes it `redirection-all-redirects-preloaded`.
pub fn redirection_result(probe: &HttpProbe, all_preloaded: bool) -> Option<(&'static str, i16)> {
    let (urls, verified) = match probe {
        HttpProbe::NotMeasured => return None,
        HttpProbe::NoHttp => return Some(("redirection-not-needed-no-http", 0)),
        HttpProbe::Route { urls, verified } => (urls, *verified),
    };
    if !verified {
        return Some(("redirection-invalid-cert", -20));
    }
    let scheme = |index: usize| urls.get(index).map(reqwest::Url::scheme);
    Some(if all_preloaded {
        ("redirection-all-redirects-preloaded", 0)
    } else if urls.len() == 1 {
        ("redirection-missing", -20)
    } else if urls.last().map(reqwest::Url::scheme) != Some("https") {
        ("redirection-not-to-https", -20)
    } else if scheme(1) == Some("http") {
        ("redirection-not-to-https-on-initial-redirection", -10)
    } else if scheme(0) == Some("http") && urls[0].host_str() != urls[1].host_str() {
        ("redirection-off-host-from-http", -5)
    } else {
        ("redirection-to-https", 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(urls: &[&str]) -> HttpProbe {
        HttpProbe::Route {
            urls: urls
                .iter()
                .map(|u| reqwest::Url::parse(u).unwrap())
                .collect(),
            verified: true,
        }
    }

    fn result(probe: &HttpProbe, preloaded: bool) -> (&'static str, i16) {
        redirection_result(probe, preloaded).unwrap()
    }

    #[test]
    fn results_and_modifiers_match_observatory() {
        let to_https = route(&["http://a.test/", "https://a.test/"]);
        assert_eq!(result(&to_https, false), ("redirection-to-https", 0));
        let chained = route(&["http://a.test/", "https://a.test/", "https://www.b.test/"]);
        assert_eq!(result(&chained, false), ("redirection-to-https", 0));
        assert_eq!(
            result(&route(&["http://a.test/"]), false),
            ("redirection-missing", -20)
        );
        assert_eq!(
            result(&route(&["http://a.test/", "http://www.a.test/"]), false),
            ("redirection-not-to-https", -20)
        );
        let initial_http = route(&[
            "http://a.test/",
            "http://www.a.test/",
            "https://www.a.test/",
        ]);
        assert_eq!(
            result(&initial_http, false),
            ("redirection-not-to-https-on-initial-redirection", -10)
        );
        assert_eq!(
            result(&route(&["http://a.test/", "https://www.a.test/"]), false),
            ("redirection-off-host-from-http", -5)
        );
        assert_eq!(
            result(&HttpProbe::NoHttp, false),
            ("redirection-not-needed-no-http", 0)
        );
        assert_eq!(redirection_result(&HttpProbe::NotMeasured, false), None);
    }

    #[test]
    fn an_unverified_certificate_wins_over_the_route() {
        let probe = HttpProbe::Route {
            urls: vec![reqwest::Url::parse("http://a.test/").unwrap()],
            verified: false,
        };
        assert_eq!(result(&probe, true), ("redirection-invalid-cert", -20));
    }

    #[test]
    fn a_route_on_preloaded_hosts_needs_no_redirect() {
        assert_eq!(
            result(&route(&["http://a.test/"]), true),
            ("redirection-all-redirects-preloaded", 0)
        );
        assert_eq!(
            result(&route(&["http://a.test/"]), false),
            ("redirection-missing", -20)
        );
    }

    #[test]
    fn route_hosts_are_distinct_lowercase_and_in_order() {
        let probe = route(&[
            "http://A.test/",
            "https://a.test/",
            "https://www.a.test/x",
            "https://a.test/y",
        ]);
        assert_eq!(route_hosts(&probe), vec!["a.test", "www.a.test"]);
        assert!(route_hosts(&HttpProbe::NoHttp).is_empty());
    }
}
