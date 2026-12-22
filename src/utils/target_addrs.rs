use std::net::SocketAddr;

use crate::utils::network::Target;
use crate::{Result, TlsError};

/// The address a probe connects to. A multi-address target is scanned once
/// per address by the scanner, which merges the per-address verdicts, so a
/// probe only ever needs the first address of the target it is given.
pub(crate) fn first_socket_addr(target: &Target) -> Result<SocketAddr> {
    target
        .socket_addrs()
        .first()
        .copied()
        .ok_or(TlsError::NoSocketAddresses)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_the_first_socket_addr() {
        let target = Target::with_ips(
            "example.com".to_string(),
            443,
            vec!["127.0.0.1".parse().unwrap(), "127.0.0.2".parse().unwrap()],
        )
        .unwrap();

        assert_eq!(
            first_socket_addr(&target).unwrap(),
            "127.0.0.1:443".parse().unwrap()
        );

        let empty = Target {
            hostname: "example.com".to_string(),
            port: 443,
            ip_addresses: Vec::new(),
        };
        assert!(matches!(
            first_socket_addr(&empty),
            Err(crate::TlsError::NoSocketAddresses)
        ));
    }
}
