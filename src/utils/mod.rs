// Utils module - Utility functions

pub mod adaptive;
pub mod anycast;
pub(crate) mod backend_pacer;
pub(crate) mod byte_parse;
pub(crate) mod csv;
pub mod dns_cache;
pub mod hints;
pub mod http;
pub mod ids_friendly;
pub mod insecure_tls;
pub(crate) mod invalid_input_length;
pub(crate) mod legacy_openssl;
pub mod mtls;
pub mod mx;
pub mod mx_pqc;
pub mod network;
pub mod network_runtime;
pub mod nmap;
pub(crate) mod parse_length;
pub mod path_ext;
pub mod proxy;
pub(crate) mod result_byte_parse;
pub mod retry;
pub mod reverse_ptr;
pub mod rustls_provider;
pub mod shutdown;
pub mod sneaky;
pub mod sni_generator;
pub mod socket_options;
pub mod socks5;
pub(crate) mod target_addrs;
pub(crate) mod target_liveness;
pub(crate) mod task;
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod test_support;
pub mod timing;

// MEDIUM PRIORITY Features (11-15)
pub mod custom_resolvers;
pub mod rate_limiter;

// Re-export commonly used traits
pub use path_ext::PathExt;

// Re-export SSL connection helpers for vulnerability testing
pub use network::{VulnSslConfig, VulnSslResult, try_vuln_ssl_connection};

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::PathExt;
    use std::path::Path;

    #[test]
    fn test_path_ext_reexport() {
        for value in [
            "/tmp/example",
            "relative/example",
            "relative/with space.txt",
        ] {
            assert_eq!(Path::new(value).to_str_checked().unwrap(), value);
        }
    }
}
