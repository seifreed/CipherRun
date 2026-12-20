use super::FallbackScsvTester;
use crate::Result;
use crate::constants::{COMPRESSION_NULL, CONTENT_TYPE_HANDSHAKE, HANDSHAKE_TYPE_CLIENT_HELLO};
use crate::protocols::handshake::{BROAD_PROBE_CIPHERS, RAW_PROBE_COMPATIBILITY_EXTENSIONS};
use crate::utils::parse_length;

impl FallbackScsvTester<'_> {
    pub(super) fn build_client_hello_with_scsv(
        &self,
        version: u16,
        include_scsv: bool,
    ) -> Result<Vec<u8>> {
        let mut hello = Vec::new();

        hello.push(CONTENT_TYPE_HANDSHAKE);
        hello.extend_from_slice(&version.to_be_bytes());

        let len_pos = hello.len();
        hello.extend_from_slice(&[0x00, 0x00]);

        hello.push(HANDSHAKE_TYPE_CLIENT_HELLO);

        let hs_len_pos = hello.len();
        hello.extend_from_slice(&[0x00, 0x00, 0x00]);

        hello.extend_from_slice(&version.to_be_bytes());

        for i in 0_u8..32 {
            hello.push(i.wrapping_mul(11));
        }

        hello.push(0x00);

        // The SCSV verdict does not depend on the negotiated suite. Offering
        // only ECDHE-RSA/RSA AES128-GCM without supported_groups or
        // signature_algorithms made ECDSA-only and ECDHE-only servers reject
        // the baseline hello, leaving the check inconclusive; offer AEAD and
        // CBC suites with both authentication types plus those extensions.
        let cipher_count = BROAD_PROBE_CIPHERS.len() + usize::from(include_scsv);
        hello.extend_from_slice(&((cipher_count * 2) as u16).to_be_bytes());
        for suite in BROAD_PROBE_CIPHERS {
            hello.extend_from_slice(&suite.to_be_bytes());
        }

        if include_scsv {
            hello.extend_from_slice(&[0x56, 0x00]);
        }

        hello.push(0x01);
        hello.push(COMPRESSION_NULL);

        let ext_start_pos = hello.len();
        hello.extend_from_slice(&[0x00, 0x00]);

        if let Some(hostname) = crate::utils::network::sni_hostname_for_target(
            &self.target.hostname,
            self.sni_hostname.as_deref(),
        ) {
            hello.extend_from_slice(&[0x00, 0x00]);
            let hostname_len = parse_length::u16_len(hostname.len(), "SNI hostname")?;
            let sni_list_len = hostname_len + 3;
            let sni_len = sni_list_len + 2;
            hello.extend_from_slice(&sni_len.to_be_bytes());

            hello.extend_from_slice(&sni_list_len.to_be_bytes());

            hello.push(0x00);
            hello.extend_from_slice(&hostname_len.to_be_bytes());
            hello.extend_from_slice(hostname.as_bytes());
        }

        hello.extend_from_slice(RAW_PROBE_COMPATIBILITY_EXTENSIONS);

        let ext_len = hello.len() - ext_start_pos - 2;
        hello[ext_start_pos..ext_start_pos + 2]
            .copy_from_slice(&parse_length::u16_len(ext_len, "Extensions")?.to_be_bytes());

        let hs_len = hello.len() - hs_len_pos - 3;
        hello[hs_len_pos..hs_len_pos + 3]
            .copy_from_slice(&parse_length::u24_len(hs_len, "Handshake")?);

        let rec_len = hello.len() - len_pos - 2;
        hello[len_pos..len_pos + 2]
            .copy_from_slice(&parse_length::u16_len(rec_len, "TLS record")?.to_be_bytes());

        Ok(hello)
    }
}
