use x509_parser::prelude::*;

/// Check if certificate uses a Debian weak key (CVE-2008-0166)
///
/// Debian's openssl-blacklist lists RSA moduli only, so only an RSA key
/// (rsaEncryption or RSASSA-PSS) the parser could decode is checked.
///
/// # Returns
/// * `Some(true)` - The RSA modulus is a known Debian weak key
/// * `Some(false)` - The RSA modulus is not listed
/// * `None` - Not checked (not an RSA key, or a malformed one)
pub(crate) fn check_debian_weak_key(
    rsa: Option<&x509_parser::public_key::RSAPublicKey>,
) -> Option<bool> {
    check_debian_weak_key_with_detector(
        rsa,
        crate::vulnerabilities::debian_keys::DebianKeyDetector::embedded(),
    )
}

fn check_debian_weak_key_with_detector(
    rsa: Option<&x509_parser::public_key::RSAPublicKey>,
    detector: &crate::vulnerabilities::debian_keys::DebianKeyDetector,
) -> Option<bool> {
    rsa.map(|rsa| detector.is_weak_modulus(rsa.modulus))
}

/// Check for Certificate Transparency (CT) SCT extension in certificate
///
/// This function checks if the certificate contains Signed Certificate Timestamps (SCTs)
/// embedded in the X.509 extension with OID 1.3.6.1.4.1.11129.2.4.2.
///
/// # Arguments
/// * `cert` - X.509 certificate to check
///
/// # Returns
/// * `Ok(Some("Yes (certificate)"))` - Certificate has at least one embedded SCT
/// * `Ok(Some("No"))` - Certificate does not have embedded SCTs
/// * `Err(_)` - SCT extension is present but malformed
pub(crate) fn check_certificate_transparency(
    cert: &X509Certificate,
) -> crate::Result<Option<String>> {
    // SCT extension OID: 1.3.6.1.4.1.11129.2.4.2
    const SCT_EXTENSION_OID: &str = "1.3.6.1.4.1.11129.2.4.2";

    // Look for SCT extension
    for ext in cert.extensions() {
        let oid_str = ext.oid.to_id_string();
        if oid_str == SCT_EXTENSION_OID {
            let count = crate::certificates::ct::count_scts_in_extension_value(ext.value)?;
            return Ok(Some(if count > 0 {
                "Yes (certificate)".to_string()
            } else {
                "No".to_string()
            }));
        }
    }

    // No SCT extension found
    Ok(Some("No".to_string()))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        certificates::revocation::cert_with_raw_extension_der,
        vulnerabilities::debian_keys::DebianKeyDetector,
    };

    fn parsed_certificate(der: &[u8]) -> X509Certificate<'_> {
        X509Certificate::from_der(der)
            .expect("generated certificate should parse")
            .1
    }

    #[test]
    fn debian_weak_key_check_looks_up_the_rsa_modulus() {
        use crate::vulnerabilities::debian_keys::modulus_fingerprint;
        let der = cert_with_raw_extension_der("2.5.29.19", b"\x05\x00").der_bytes;
        let parsed = parsed_certificate(&der);
        let rsa = super::super::public_key::rsa_public_key(
            parsed.public_key(),
            super::super::PublicKeyFamily::Rsa,
        )
        .expect("generated certificate has an RSA key");
        let listed = DebianKeyDetector::with_fingerprints(vec![modulus_fingerprint(rsa.modulus)]);

        assert_eq!(
            check_debian_weak_key_with_detector(Some(&rsa), &listed),
            Some(true)
        );
        assert_eq!(check_debian_weak_key(Some(&rsa)), Some(false));
        assert_eq!(check_debian_weak_key(None), None);
    }

    #[test]
    fn certificate_transparency_check_covers_absent_empty_and_present_scts() {
        let without_sct = cert_with_raw_extension_der("2.5.29.19", b"\x05\x00");
        assert_eq!(
            check_certificate_transparency(&parsed_certificate(&without_sct.der_bytes)).unwrap(),
            Some("No".to_string())
        );

        let empty_sct_list =
            cert_with_raw_extension_der("1.3.6.1.4.1.11129.2.4.2", &[0x04, 0x02, 0x00, 0x00]);
        assert_eq!(
            check_certificate_transparency(&parsed_certificate(&empty_sct_list.der_bytes)).unwrap(),
            Some("No".to_string())
        );

        let one_sct = cert_with_raw_extension_der(
            "1.3.6.1.4.1.11129.2.4.2",
            &[0x04, 0x06, 0x00, 0x04, 0x00, 0x02, 0xaa, 0xbb],
        );
        assert_eq!(
            check_certificate_transparency(&parsed_certificate(&one_sct.der_bytes)).unwrap(),
            Some("Yes (certificate)".to_string())
        );

        let malformed_sct =
            cert_with_raw_extension_der("1.3.6.1.4.1.11129.2.4.2", &[0x04, 0x82, 0x00]);
        assert!(
            check_certificate_transparency(&parsed_certificate(&malformed_sct.der_bytes)).is_err()
        );
    }
}
