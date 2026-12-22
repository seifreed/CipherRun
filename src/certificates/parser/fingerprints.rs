use crate::Result;
use crate::certificates::validator::parse_cert_date;
use base64::Engine;
use chrono::Utc;
use openssl::error::ErrorStack;
use openssl::hash::{DigestBytes, MessageDigest};

type OpenSslResult<T> = std::result::Result<T, ErrorStack>;

/// Calculate Pin SHA256 for HPKP (HTTP Public Key Pinning) per RFC 7469
///
/// This function calculates the Base64-encoded SHA256 hash of the certificate's
/// SubjectPublicKeyInfo (SPKI) in DER format. This is the standard format used
/// for Public Key Pinning as defined in RFC 7469.
///
/// Algorithm:
/// 1. Extract the SubjectPublicKeyInfo from the certificate
/// 2. Compute SHA256 hash of the SPKI in DER format
/// 3. Base64-encode the hash
///
/// The pin can be used for HPKP headers and certificate validation.
///
/// # Arguments
/// The SubjectPublicKeyInfo is hashed exactly as the certificate encodes it,
/// so every key type gets a pin, including ones OpenSSL cannot decode
/// (composite ML-DSA, GOST, unknown algorithms).
///
/// # Returns
/// * `Ok(String)` - Base64-encoded SHA256 pin
/// * `Err` - When the digest cannot be computed
pub(crate) fn calculate_pin_sha256(
    spki: &x509_parser::x509::SubjectPublicKeyInfo,
) -> Result<String> {
    encode_pin_digest(openssl::hash::hash(MessageDigest::sha256(), spki.raw))
}

fn encode_pin_digest(digest: OpenSslResult<DigestBytes>) -> Result<String> {
    let digest = digest.map_err(|e| {
        crate::error::TlsError::Other(format!("Failed to compute SHA256 hash: {}", e))
    })?;

    Ok(base64::engine::general_purpose::STANDARD.encode(digest))
}

/// Calculate certificate fingerprint SHA256
///
/// This function calculates the SHA256 hash of the entire DER-encoded certificate,
/// formatted as a colon-separated hex string (e.g., "44:69:4E:E4:...").
/// This is the same format shown by SSL Labs and other certificate analysis tools.
///
/// Algorithm:
/// 1. Compute SHA256 hash of the entire DER-encoded certificate
/// 2. Format as uppercase hex string with colon separators
///
/// # Arguments
/// * `der_bytes` - The certificate in DER format
///
/// # Returns
/// * `Ok(Some(String))` - Colon-separated hex SHA256 fingerprint on success
/// * `Err` - On hash calculation errors
pub(crate) fn calculate_fingerprint_sha256(der_bytes: &[u8]) -> Result<Option<String>> {
    // Calculate SHA256 hash of entire certificate
    let fingerprint =
        format_fingerprint_digest(openssl::hash::hash(MessageDigest::sha256(), der_bytes))?;

    Ok(Some(fingerprint))
}

fn format_fingerprint_digest(digest: OpenSslResult<DigestBytes>) -> Result<String> {
    let digest = digest.map_err(|e| {
        crate::error::TlsError::Other(format!("Failed to compute SHA256 hash: {}", e))
    })?;

    // Format as colon-separated hex string (uppercase)
    Ok(digest
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":"))
}

/// Calculate years, months, and remaining days from a total number of days.
pub(crate) fn calculate_duration_parts(days: i64) -> (i64, i64, i64) {
    let years = days / 365;
    let remaining_days = days % 365;
    let months = remaining_days / 30;
    let final_days = remaining_days % 30;
    (years, months, final_days)
}

/// Format a time phrase for certificate expiry display.
pub(crate) fn format_time_phrase(years: i64, months: i64, days: i64, is_expired: bool) -> String {
    let (prefix, suffix) = if is_expired {
        ("expired ", " ago")
    } else {
        ("expires in ", "")
    };

    fn pluralize(n: i64, singular: &str) -> String {
        if n == 1 {
            format!("1 {}", singular)
        } else {
            format!("{} {}s", n, singular)
        }
    }

    let phrase = if years > 0 {
        if months > 0 {
            format!(
                "{} and {}",
                pluralize(years, "year"),
                pluralize(months, "month")
            )
        } else {
            pluralize(years, "year")
        }
    } else if months > 0 {
        if days > 0 {
            format!(
                "{} and {}",
                pluralize(months, "month"),
                pluralize(days, "day")
            )
        } else {
            pluralize(months, "month")
        }
    } else {
        pluralize(days, "day")
    };

    format!("{}{}{}", prefix, phrase, suffix)
}

pub(crate) fn format_expiry_countdown(not_after_str: &str) -> Option<String> {
    let not_after = parse_cert_date(not_after_str)?;

    let duration = not_after.signed_duration_since(Utc::now());
    let is_expired = duration.num_seconds() < 0;
    let total_days = duration.num_days().abs();

    if total_days == 0 {
        return Some(
            if is_expired {
                "expired today"
            } else {
                "expires today"
            }
            .to_string(),
        );
    }

    let (years, months, days) = calculate_duration_parts(total_days);
    Some(format_time_phrase(years, months, days, is_expired))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use openssl::x509::X509 as OpensslX509;

    /// SHA-256 pin of `testdata/mldsa65-leaf.der`'s key, computed by OpenSSL 3.5.
    const MLDSA65_LEAF_PIN: &str = "4moxQ4npBj3p7QV5q/ZtU7oEh/uRnLdj0/JT5LVbNUI=";

    #[test]
    fn test_calculate_pin_sha256_function() {
        // Test the calculate_pin_sha256 function with a self-generated certificate
        use openssl::asn1::Asn1Time;
        use openssl::bn::{BigNum, MsbOption};
        use openssl::hash::MessageDigest as OpensslMessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::{X509Builder, X509NameBuilder};

        // Generate RSA key pair
        let rsa = Rsa::generate(2048).expect("Failed to generate RSA key");
        let pkey = PKey::from_rsa(rsa).expect("Failed to create PKey from RSA");

        // Create certificate builder
        let mut builder = X509Builder::new().expect("Failed to create X509Builder");
        builder.set_version(2).expect("Failed to set version");

        let mut serial = BigNum::new().expect("Failed to create BigNum");
        serial
            .rand(128, MsbOption::MAYBE_ZERO, false)
            .expect("Failed to generate random serial");
        let serial = serial
            .to_asn1_integer()
            .expect("Failed to convert to ASN1 integer");
        builder
            .set_serial_number(&serial)
            .expect("Failed to set serial number");

        // Set subject name
        let mut name_builder = X509NameBuilder::new().expect("Failed to create X509NameBuilder");
        name_builder
            .append_entry_by_text("C", "US")
            .expect("Failed to set country");
        name_builder
            .append_entry_by_text("O", "Test")
            .expect("Failed to set organization");
        name_builder
            .append_entry_by_text("CN", "test.example.com")
            .expect("Failed to set common name");
        let name = name_builder.build();
        builder
            .set_subject_name(&name)
            .expect("Failed to set subject name");
        builder
            .set_issuer_name(&name)
            .expect("Failed to set issuer name");

        // Set validity period
        let not_before = Asn1Time::days_from_now(0).expect("Failed to create not_before time");
        let not_after = Asn1Time::days_from_now(365).expect("Failed to create not_after time");
        builder
            .set_not_before(&not_before)
            .expect("Failed to set not_before");
        builder
            .set_not_after(&not_after)
            .expect("Failed to set not_after");

        // Set public key
        builder.set_pubkey(&pkey).expect("Failed to set public key");

        // Sign the certificate
        builder
            .sign(&pkey, OpensslMessageDigest::sha256())
            .expect("Failed to sign certificate");
        let cert = builder.build();

        // Get DER bytes
        let der_bytes = cert.to_der().expect("Failed to convert certificate to DER");

        // Calculate pin
        let pin = calculate_pin_sha256(pin_test_cert(&der_bytes).public_key())
            .expect("Failed to calculate pin SHA256");

        assert_eq!(pin.len(), 44, "Pin should be 44 characters");
        // The certificate's SPKI bytes are what OpenSSL re-encodes (RFC 7469).
        let openssl_spki = pkey.public_key_to_der().unwrap();
        assert_eq!(
            pin,
            base64::engine::general_purpose::STANDARD.encode(
                openssl::hash::hash(OpensslMessageDigest::sha256(), &openssl_spki).unwrap()
            )
        );
    }

    fn pin_test_cert(der: &[u8]) -> x509_parser::certificate::X509Certificate<'_> {
        use x509_parser::prelude::FromDer;
        x509_parser::certificate::X509Certificate::from_der(der)
            .unwrap()
            .1
    }

    #[test]
    fn test_calculate_pin_sha256_covers_mldsa_keys() {
        let der = include_bytes!("testdata/mldsa65-leaf.der");
        let cert = pin_test_cert(der);
        let pin = calculate_pin_sha256(cert.public_key()).unwrap();
        // `openssl x509 -pubkey | openssl pkey -pubin -outform DER | sha256`.
        assert_eq!(pin, MLDSA65_LEAF_PIN);
    }

    #[test]
    fn test_calculate_pin_sha256_covers_unsupported_public_key_algorithm() {
        let mut der = include_bytes!("../revocation/testdata/ocsp/leaf.der").to_vec();
        let rsa_public_key_oid = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
        ];
        let oid_start = der
            .windows(rsa_public_key_oid.len())
            .position(|window| window == rsa_public_key_oid)
            .expect("fixture should contain the RSA public-key identifier");
        der[oid_start + rsa_public_key_oid.len() - 1] = 0x7f;

        // OpenSSL cannot decode the key, but the pin is the hash of the
        // SubjectPublicKeyInfo bytes, which every key type has.
        assert!(OpensslX509::from_der(&der).unwrap().public_key().is_err());
        let cert = pin_test_cert(&der);
        let pin = calculate_pin_sha256(cert.public_key()).unwrap();
        assert_eq!(
            pin,
            base64::engine::general_purpose::STANDARD.encode(
                openssl::hash::hash(MessageDigest::sha256(), cert.public_key().raw).unwrap()
            )
        );
    }

    #[test]
    fn pin_encoding_preserves_digest_failures() {
        let digest_error = encode_pin_digest(Err(ErrorStack::get()))
            .expect_err("digest errors should be reported");
        assert!(
            digest_error
                .to_string()
                .contains("Failed to compute SHA256 hash")
        );
    }

    #[test]
    fn test_calculate_fingerprint_sha256_formats_uppercase_colons() {
        let fingerprint = calculate_fingerprint_sha256(b"test")
            .expect("hashing certificate bytes should succeed")
            .expect("hash should be present");

        assert_eq!(
            fingerprint,
            "9F:86:D0:81:88:4C:7D:65:9A:2F:EA:A0:C5:5A:D0:15:A3:BF:4F:1B:2B:0B:82:2C:D1:5D:6C:15:B0:F0:0A:08"
        );
    }

    #[test]
    fn fingerprint_formatting_preserves_digest_failures() {
        let error = format_fingerprint_digest(Err(ErrorStack::get()))
            .expect_err("digest errors should be reported");

        assert!(error.to_string().contains("Failed to compute SHA256 hash"));
    }

    #[test]
    fn test_duration_format_helpers() {
        let (y, m, d) = calculate_duration_parts(800);
        assert_eq!((y, m, d), (2, 2, 10));

        let phrase = format_time_phrase(1, 0, 0, false);
        assert!(phrase.contains("expires in 1 year"));

        let phrase = format_time_phrase(0, 2, 5, true);
        assert!(phrase.contains("expired 2 months and 5 days ago"));

        let today = format_expiry_countdown(&Utc::now().to_rfc3339()).unwrap();
        assert!(today.contains("expires today") || today.contains("expired today"));
    }

    #[test]
    fn test_format_time_phrase_covers_unit_and_plural_variants() {
        for (years, months, days, expired, expected) in [
            (2, 0, 0, false, "expires in 2 years"),
            (1, 1, 0, false, "expires in 1 year and 1 month"),
            (2, 1, 0, true, "expired 2 years and 1 month ago"),
            (0, 1, 0, false, "expires in 1 month"),
            (0, 1, 1, false, "expires in 1 month and 1 day"),
            (0, 0, 2, true, "expired 2 days ago"),
        ] {
            assert_eq!(format_time_phrase(years, months, days, expired), expected);
        }
    }

    #[test]
    fn test_format_expiry_countdown_parses_openssl_asn1_time_output() {
        let not_after = openssl::asn1::Asn1Time::days_from_now(30)
            .expect("test ASN.1 time should be constructible")
            .to_string();

        let countdown = format_expiry_countdown(&not_after);

        assert!(
            countdown.is_some(),
            "expected countdown for OpenSSL ASN.1 date '{not_after}'"
        );
    }

    #[test]
    fn test_format_expiry_countdown_rejects_invalid_date() {
        assert_eq!(format_expiry_countdown("not a certificate date"), None);
    }

    #[test]
    fn test_format_expiry_countdown_distinguishes_future_and_expired_today() {
        let future = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        let past = (Utc::now() - chrono::Duration::hours(1)).to_rfc3339();

        assert_eq!(
            format_expiry_countdown(&future).as_deref(),
            Some("expires today")
        );
        assert_eq!(
            format_expiry_countdown(&past).as_deref(),
            Some("expired today")
        );
    }
}
