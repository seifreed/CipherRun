// Certificate Transparency (CT): SCT parsing for every RFC 6962 §3.3
// delivery channel (certificate extension, TLS extension, stapled OCSP)

use crate::Result;
use crate::certificates::legacy_fetch::SctCarriers;
use base64::Engine;
use serde::{Deserialize, Serialize};

/// X.509v3 extension carrying SCTs embedded in a certificate.
const EMBEDDED_SCT_OID: &str = "1.3.6.1.4.1.11129.2.4.2";

/// DER of the OCSP single-response extension carrying SCTs
/// (OID 1.3.6.1.4.1.11129.2.4.5, RFC 6962 §3.3).
const OCSP_SCT_OID_DER: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x05];

/// Version byte plus log ID: the shortest SCT that names its log.
const SCT_V1_LOG_ID_END: usize = 33;

/// The CT log that issued an SCT, named from the bundled log list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SctLog {
    /// Base64 log ID (SHA-256 of the log's public key)
    pub log_id: String,
    /// Log operator, e.g. "Google"; `None` for a log the bundled list lacks
    pub operator: Option<String>,
    /// Log description, e.g. "Google Argon2026h1"; `None` for an unknown log
    pub description: Option<String>,
}

impl SctLog {
    fn from_log_id(log_id: String) -> Self {
        let known = crate::certificates::ct_log_list::lookup(&log_id);
        Self {
            operator: known.map(|log| log.operator.clone()),
            description: known.map(|log| log.description.clone()),
            log_id,
        }
    }

    /// The log's description, or its base64 ID when the list lacks it.
    pub fn name(&self) -> &str {
        self.description.as_deref().unwrap_or(&self.log_id)
    }
}

/// SCTs one delivery channel carried.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SctSource {
    /// Number of SCTs in the channel's SignedCertificateTimestampList
    pub count: usize,
    /// Base64 log IDs (SHA-256 of each log's public key) of the v1 SCTs, in
    /// delivery order
    pub log_ids: Vec<String>,
    /// The logs of `log_ids`, in the same order, with operator and
    /// description from the bundled CT log list
    #[serde(default)]
    pub logs: Vec<SctLog>,
}

impl SctSource {
    /// SCTs of a certificate or OCSP extension value (`extnValue` contents).
    pub(crate) fn from_extension_value(ext_value: &[u8]) -> Result<Self> {
        Self::from_list(unwrap_extension_value(ext_value)?)
    }

    /// SCTs of a TLS-encoded SignedCertificateTimestampList.
    pub(crate) fn from_list(sct_list: &[u8]) -> Result<Self> {
        let mut source = Self::default();
        for sct in sct_list_entries(sct_list)? {
            source.count += 1;
            if let (Some(0), Some(log_id)) = (sct.first(), sct.get(1..SCT_V1_LOG_ID_END)) {
                let log_id = base64::engine::general_purpose::STANDARD.encode(log_id);
                source.logs.push(SctLog::from_log_id(log_id.clone()));
                source.log_ids.push(log_id);
            }
        }
        Ok(source)
    }
}

/// Where a server delivers SCTs: RFC 6962 §3.3 allows the certificate
/// extension, the TLS `signed_certificate_timestamp` extension and the
/// stapled OCSP response. A source is `None` when it could not be checked
/// (neither the raw TLS 1.2 probe nor the OpenSSL handshake got an answer).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SctDeliveryReport {
    /// SCTs embedded in the leaf certificate
    pub embedded: SctSource,
    /// SCTs in the ServerHello `signed_certificate_timestamp` extension
    pub tls_extension: Option<SctSource>,
    /// SCTs in the stapled OCSP response (zero when nothing was stapled)
    pub ocsp_response: Option<SctSource>,
}

impl SctDeliveryReport {
    fn channels(&self) -> [(&'static str, Option<&SctSource>); 3] {
        [
            ("certificate", Some(&self.embedded)),
            ("TLS extension", self.tls_extension.as_ref()),
            ("OCSP", self.ocsp_response.as_ref()),
        ]
    }

    /// Whether any channel delivered an SCT (how SSL Labs reports CT).
    pub fn has_scts(&self) -> bool {
        self.channels()
            .iter()
            .any(|(_, source)| source.is_some_and(|source| source.count > 0))
    }

    /// Combined verdict for `CertificateInfo::certificate_transparency`:
    /// "Yes (certificate)", "Yes (TLS extension, OCSP)", "No", ...
    pub fn summary(&self) -> String {
        let delivering: Vec<&str> = self
            .channels()
            .into_iter()
            .filter(|(_, source)| source.is_some_and(|source| source.count > 0))
            .map(|(label, _)| label)
            .collect();
        match (delivering.is_empty(), self.tls_extension.is_some()) {
            (false, _) => format!("Yes ({})", delivering.join(", ")),
            (true, true) => "No".to_string(),
            (true, false) => "No (TLS extension and OCSP not checked)".to_string(),
        }
    }

    /// The distinct logs of every channel's SCTs, named from the bundled
    /// log list (base64 ID for unknown logs); `None` when there are none.
    pub fn logs_line(&self) -> Option<String> {
        let mut names: Vec<&str> = Vec::new();
        for (_, source) in self.channels() {
            for log in source
                .map(|source| source.logs.as_slice())
                .unwrap_or_default()
            {
                if !names.contains(&log.name()) {
                    names.push(log.name());
                }
            }
        }
        (!names.is_empty()).then(|| names.join(", "))
    }

    /// Per-channel SCT counts, e.g. "certificate 2, TLS extension 0, OCSP not checked".
    pub fn sources_line(&self) -> String {
        self.channels()
            .into_iter()
            .map(|(label, source)| match source {
                Some(source) => format!("{label} {}", source.count),
                None => format!("{label} not checked"),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// SCT carriers of a TLS 1.2 server flight answering a ClientHello that
/// offers `signed_certificate_timestamp` and `status_request`; an unreadable
/// flight is logged and leaves both channels not checked.
pub(crate) fn flight_sct_carriers(flight: &[u8]) -> Option<SctCarriers> {
    crate::certificates::legacy_fetch::sct_carriers(flight)
        .map_err(|error| log_unreadable_sct_source("server_flight", &error))
        .ok()
}

/// SCT delivery of a leaf certificate and, when a probe captured them, the
/// SCT carriers outside the certificate (TLS extension, stapled OCSP).
pub(crate) fn sct_delivery_report(
    leaf_der: &[u8],
    carriers: Option<SctCarriers>,
) -> Result<SctDeliveryReport> {
    let mut report = SctDeliveryReport {
        embedded: embedded_scts(leaf_der)?,
        ..Default::default()
    };
    let Some(carriers) = carriers else {
        return Ok(report);
    };
    report.tls_extension = channel_scts(
        "tls_extension",
        carriers.tls_extension,
        SctSource::from_list,
    );
    report.ocsp_response =
        channel_scts("ocsp_response", carriers.ocsp_response, ocsp_response_scts);
    Ok(report)
}

/// SCTs of one probed channel: none delivered is a zero count, unreadable
/// data is logged and reported as not checked.
fn channel_scts(
    channel: &'static str,
    data: Option<Vec<u8>>,
    parse: fn(&[u8]) -> Result<SctSource>,
) -> Option<SctSource> {
    match data.as_deref().map(parse) {
        None => Some(SctSource::default()),
        Some(Ok(source)) => Some(source),
        Some(Err(error)) => {
            log_unreadable_sct_source(channel, &error);
            None
        }
    }
}

fn log_unreadable_sct_source(channel: &'static str, error: &crate::TlsError) {
    #[rustfmt::skip]
    tracing::warn!(event_name = "certificate.sct.unreadable", channel, error_code = error.observability_code(), "Server delivered unreadable SCT data; reporting the channel as not checked");
}

/// SCTs embedded in a certificate (empty when it has no SCT extension).
fn embedded_scts(der: &[u8]) -> Result<SctSource> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der).map_err(|error| {
        crate::TlsError::ParseError {
            message: format!("Failed to parse certificate for SCTs: {error}"),
        }
    })?;
    match cert
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == EMBEDDED_SCT_OID)
    {
        Some(ext) => SctSource::from_extension_value(ext.value),
        None => Ok(SctSource::default()),
    }
}

/// Count SCTs given the raw certificate-extension value bytes.
pub(crate) fn count_scts_in_extension_value(ext_value: &[u8]) -> Result<usize> {
    SctSource::from_extension_value(ext_value).map(|source| source.count)
}

/// RFC 6962 §3.3: after x509-parser strips the mandatory extnValue OCTET
/// STRING, the SCT extension still wraps the SignedCertificateTimestampList
/// in an inner DER OCTET STRING. It must be unwrapped first; counting against
/// the raw value would read the inner OCTET STRING tag/length as the SCT-list
/// length and yield a wrong (usually zero) count.
fn unwrap_extension_value(ext_value: &[u8]) -> Result<&[u8]> {
    let parsed_inner = x509_parser::der_parser::der::parse_der_octetstring(ext_value);
    match &parsed_inner {
        Ok((rest, _)) if !rest.is_empty() => Err(crate::TlsError::ParseError {
            message: "Malformed SCT extension: trailing bytes after inner OCTET STRING".to_string(),
        }),
        Ok((_, obj)) => Ok(obj.as_slice().unwrap_or(ext_value)),
        Err(error) if ext_value.first() == Some(&0x04) => Err(crate::TlsError::ParseError {
            message: format!("Malformed SCT extension: invalid inner OCTET STRING: {error}"),
        }),
        Err(_) => Ok(ext_value),
    }
}

/// The SCTs (without their length prefixes) of a SignedCertificateTimestampList.
fn sct_list_entries(sct_list: &[u8]) -> Result<Vec<&[u8]>> {
    if sct_list.len() < 2 {
        return Err(crate::error::TlsError::ParseError {
            message: "Malformed SCT list: too short".to_string(),
        });
    }

    // Read total length (big-endian u16)
    let total_len = u16::from_be_bytes([sct_list[0], sct_list[1]]) as usize;

    // Validate that we have enough data for the declared length
    // The total_len represents the number of bytes that follow the 2-byte length field
    if total_len + 2 > sct_list.len() {
        return Err(crate::error::TlsError::ParseError {
            message: format!(
                "Malformed SCT list: declared length {} exceeds data length {}",
                total_len + 2,
                sct_list.len()
            ),
        });
    }
    if total_len + 2 != sct_list.len() {
        return Err(crate::error::TlsError::ParseError {
            message: "Malformed SCT list: trailing bytes after declared length".to_string(),
        });
    }

    let mut entries = Vec::new();
    let mut pos = 2usize;
    let end_pos = 2 + total_len;

    // Parse each SCT entry within the declared length
    while pos + 2 <= end_pos {
        // Each SCT starts with 2-byte length
        let sct_len = u16::from_be_bytes([sct_list[pos], sct_list[pos + 1]]) as usize;
        pos += 2;

        let next_pos = pos + sct_len;

        if next_pos > end_pos {
            return Err(crate::error::TlsError::ParseError {
                message: format!(
                    "Malformed SCT entry: SCT at offset {} with length {} extends past list end {}",
                    pos, sct_len, end_pos
                ),
            });
        }

        entries.push(&sct_list[pos..next_pos]);
        pos = next_pos;
    }
    if pos != end_pos {
        return Err(crate::error::TlsError::ParseError {
            message: "Malformed SCT entry: trailing bytes in SCT list".to_string(),
        });
    }

    Ok(entries)
}

/// SCTs carried in the single-response (or response) extensions of a DER
/// OCSPResponse (RFC 6960 §4.2.1). A response without a BasicOCSPResponse
/// (non-successful status) carries none.
pub(crate) fn ocsp_response_scts(response: &[u8]) -> Result<SctSource> {
    let (ocsp_response, _) = der_element(response, 0x30, "OCSPResponse")?;
    let (status, rest) = der_element(ocsp_response, 0x0a, "OCSPResponse status")?;
    if status != [0x00] {
        return Ok(SctSource::default());
    }
    let (response_bytes, _) = der_element(rest, 0xa0, "OCSPResponse responseBytes")?;
    let (response_bytes, _) = der_element(response_bytes, 0x30, "ResponseBytes")?;
    let (_, rest) = der_element(response_bytes, 0x06, "ResponseBytes responseType")?;
    let (basic, _) = der_element(rest, 0x04, "ResponseBytes response")?;
    let (basic, _) = der_element(basic, 0x30, "BasicOCSPResponse")?;
    let (tbs, _) = der_element(basic, 0x30, "ResponseData")?;

    let mut source = SctSource::default();
    let mut extension_lists = Vec::new();
    // Before the `responses` SEQUENCE come version [0], responderID [1]/[2]
    // and producedAt; after it, responseExtensions [1].
    let mut seen_responses = false;
    for (tag, content) in der_elements(tbs, "ResponseData")? {
        match (tag, seen_responses) {
            (0x30, false) => {
                seen_responses = true;
                for (_, single) in der_elements(content, "responses")? {
                    extension_lists.extend(
                        der_elements(single, "SingleResponse")?
                            .into_iter()
                            .filter(|(tag, _)| *tag == 0xa1)
                            .map(|(_, extensions)| extensions),
                    );
                }
            }
            (0xa1, true) => extension_lists.push(content),
            _ => {}
        }
    }
    for extensions in extension_lists {
        let (extensions, _) = der_element(extensions, 0x30, "Extensions")?;
        for (_, extension) in der_elements(extensions, "Extensions")? {
            let (oid, rest) = der_element(extension, 0x06, "Extension extnID")?;
            if oid != OCSP_SCT_OID_DER {
                continue;
            }
            let value = der_elements(rest, "Extension")?
                .into_iter()
                .find(|(tag, _)| *tag == 0x04)
                .map(|(_, value)| value)
                .ok_or_else(|| der_error("Extension extnValue"))?;
            let scts = SctSource::from_extension_value(value)?;
            source.count += scts.count;
            source.log_ids.extend(scts.log_ids);
            source.logs.extend(scts.logs);
        }
    }
    Ok(source)
}

fn der_error(context: &str) -> crate::TlsError {
    crate::TlsError::ParseError {
        message: format!("Malformed OCSP response: {context}"),
    }
}

/// The next DER element of `data`, which must have tag `tag`: its contents
/// and the bytes after it.
fn der_element<'a>(data: &'a [u8], tag: u8, context: &str) -> Result<(&'a [u8], &'a [u8])> {
    match der_tlv(data) {
        Some((found, content, rest)) if found == tag => Ok((content, rest)),
        _ => Err(der_error(context)),
    }
}

/// Every DER element (tag, contents) of a constructed value's contents.
fn der_elements<'a>(mut data: &'a [u8], context: &str) -> Result<Vec<(u8, &'a [u8])>> {
    let mut elements = Vec::new();
    while !data.is_empty() {
        let (tag, content, rest) = der_tlv(data).ok_or_else(|| der_error(context))?;
        elements.push((tag, content));
        data = rest;
    }
    Ok(elements)
}

/// Split one DER TLV with a single-byte tag and a definite length.
fn der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0x00..=0x7f => (usize::from(first), rest),
        0x81..=0x84 => {
            let width = usize::from(first & 0x7f);
            let bytes = rest.get(..width)?;
            let len = bytes
                .iter()
                .fold(0usize, |len, byte| (len << 8) | usize::from(*byte));
            (len, &rest[width..])
        }
        _ => return None,
    };
    let content = rest.get(..len)?;
    Some((tag, content, &rest[len..]))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn test_count_scts_in_list() {
        let sct_list = vec![
            0x00, 0x0c, // total length
            0x00, 0x03, 0x01, 0x02, 0x03, // entry 1
            0x00, 0x05, 0x04, 0x05, 0x06, 0x07, 0x08, // entry 2
        ];
        let count = SctSource::from_list(&sct_list)
            .expect("test assertion should succeed")
            .count;
        assert_eq!(count, 2);
    }

    #[test]
    fn test_count_scts_in_extension_value_unwraps_der_octet_string() {
        // Inner SignedCertificateTimestampList: 2-byte total length + 2 entries.
        let sct_list = [
            0x00, 0x0c, // total length
            0x00, 0x03, 0x01, 0x02, 0x03, // entry 1
            0x00, 0x05, 0x04, 0x05, 0x06, 0x07, 0x08, // entry 2
        ];
        // RFC 6962 double-wrap: the extension value is a DER OCTET STRING
        // (tag 0x04, length 14) wrapping the SCT list.
        let mut ext_value = vec![0x04, sct_list.len() as u8];
        ext_value.extend_from_slice(&sct_list);

        let count =
            count_scts_in_extension_value(&ext_value).expect("test assertion should succeed");
        assert_eq!(
            count, 2,
            "must unwrap the inner OCTET STRING before counting"
        );
    }

    #[test]
    fn test_count_scts_in_extension_value_accepts_unwrapped_sct_list() {
        let unwrapped_sct_list = [0x00, 0x04, 0x00, 0x02, 0xaa, 0xbb];

        assert_eq!(
            count_scts_in_extension_value(&unwrapped_sct_list)
                .expect("an unwrapped SCT list should be accepted"),
            1
        );
    }

    #[test]
    fn test_count_scts_in_extension_value_rejects_malformed_inputs() {
        for (ext_value, expected) in [
            (vec![0x04, 0x02, 0x00, 0x00, 0xff], "trailing bytes"),
            (vec![0x04, 0x01, 0x00], "too short"),
            (vec![0x04, 0x82, 0x00], "invalid inner OCTET STRING"),
        ] {
            let err = count_scts_in_extension_value(&ext_value)
                .expect_err("malformed SCT extension value should fail");

            assert!(err.to_string().contains(expected));
        }
    }

    #[test]
    fn test_count_scts_in_list_rejects_malformed_inputs() {
        for sct_list in [vec![], vec![0x00]] {
            let err =
                SctSource::from_list(&sct_list).expect_err("truncated SCT list header should fail");
            assert!(err.to_string().contains("too short"));
        }

        for (sct_list, expected) in [
            (vec![0x00, 0x04, 0x00, 0x05, 0x01], "declared length"),
            (vec![0x00, 0x03, 0x00, 0x04, 0xaa], "extends past list end"),
            (
                vec![0x00, 0x04, 0x00, 0x01, 0xaa, 0xff],
                "trailing bytes in SCT list",
            ),
            (
                vec![0x00, 0x05, 0x00, 0x03, 0x01, 0x02, 0x03, 0xff],
                "trailing bytes",
            ),
            (
                vec![0x00, 0x06, 0x00, 0x03, 0x01, 0x02, 0x03, 0xff],
                "trailing bytes",
            ),
        ] {
            let err = SctSource::from_list(&sct_list).expect_err("malformed SCT list should fail");
            assert!(err.to_string().contains(expected));
        }
    }

    /// DER TLV with a definite (short or long form) length.
    pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            len @ 0..=0x7f => out.push(len as u8),
            len @ 0x80..=0xff => out.extend_from_slice(&[0x81, len as u8]),
            len => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    /// A v1 SCT from log `log_byte` repeated, with an empty signature.
    pub(crate) fn sct(log_byte: u8) -> Vec<u8> {
        let mut sct = vec![0x00];
        sct.extend_from_slice(&[log_byte; 32]);
        sct.extend_from_slice(&[0u8; 8]); // timestamp
        sct.extend_from_slice(&[0x00, 0x00]); // extensions
        sct.extend_from_slice(&[0x04, 0x03, 0x00, 0x00]); // signature
        sct
    }

    pub(crate) fn sct_list(scts: &[Vec<u8>]) -> Vec<u8> {
        let entries: Vec<u8> = scts
            .iter()
            .flat_map(|sct| {
                let mut entry = (sct.len() as u16).to_be_bytes().to_vec();
                entry.extend_from_slice(sct);
                entry
            })
            .collect();
        let mut list = (entries.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entries);
        list
    }

    fn extension(oid: &[u8], value: &[u8]) -> Vec<u8> {
        let mut body = tlv(0x06, oid);
        body.extend(tlv(0x01, &[0x00])); // critical FALSE
        body.extend(tlv(0x04, value));
        tlv(0x30, &body)
    }

    /// OCSPResponse whose single response carries `single_exts` and whose
    /// ResponseData carries `response_exts` (both raw Extension DERs).
    pub(crate) fn ocsp_response(single_exts: &[Vec<u8>], response_exts: &[Vec<u8>]) -> Vec<u8> {
        // certID (opaque here)
        ocsp_response_for(&tlv(0x30, &[0u8; 4]), single_exts, response_exts)
    }

    /// `ocsp_response` whose single response names `cert_id` (a CertID DER).
    pub(crate) fn ocsp_response_for(
        cert_id: &[u8],
        single_exts: &[Vec<u8>],
        response_exts: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut single = cert_id.to_vec();
        single.extend(tlv(0x80, &[])); // good
        single.extend(tlv(0x18, b"20261222000000Z"));
        if !single_exts.is_empty() {
            single.extend(tlv(0xa1, &tlv(0x30, &single_exts.concat())));
        }
        let mut tbs = tlv(0xa0, &tlv(0x02, &[0x00])); // version
        tbs.extend(tlv(0xa2, &tlv(0x04, &[0x11; 20]))); // responderID byKey
        tbs.extend(tlv(0x18, b"20261222000000Z"));
        tbs.extend(tlv(0x30, &tlv(0x30, &single)));
        if !response_exts.is_empty() {
            tbs.extend(tlv(0xa1, &tlv(0x30, &response_exts.concat())));
        }
        let mut basic = tlv(0x30, &tbs);
        basic.extend(tlv(
            0x30,
            &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        ));
        basic.extend(tlv(0x03, &[0x00, 0xaa]));
        let basic = tlv(0x30, &basic);
        let mut response_bytes = tlv(
            0x06,
            &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01],
        );
        response_bytes.extend(tlv(0x04, &basic));
        let mut response = tlv(0x0a, &[0x00]);
        response.extend(tlv(0xa0, &tlv(0x30, &response_bytes)));
        tlv(0x30, &response)
    }

    pub(crate) fn ocsp_sct_extension(scts: &[Vec<u8>]) -> Vec<u8> {
        extension(OCSP_SCT_OID_DER, &tlv(0x04, &sct_list(scts)))
    }

    fn log_id(byte: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    }

    #[test]
    fn sct_source_reports_v1_log_ids_and_counts_short_entries() {
        let mut v2 = sct(0x33);
        v2[0] = 0x01;
        let source = SctSource::from_list(&sct_list(&[sct(0x11), v2, vec![0x00, 0x01]]))
            .expect("list should parse");
        assert_eq!(source.count, 3);
        assert_eq!(source.log_ids, vec![log_id(0x11)]);
    }

    #[test]
    fn sct_logs_are_named_from_the_bundled_list_and_listed_once() {
        let argon = "DleUvPOuqT4zGyyZB7P3kN+bwj1xMiXdIaklrGHFTiE=";
        let mut known = vec![0x00];
        known.extend(
            base64::engine::general_purpose::STANDARD
                .decode(argon)
                .unwrap(),
        );
        let source = SctSource::from_list(&sct_list(&[known.clone(), sct(0x11), known]))
            .expect("list should parse");
        assert_eq!(
            source.logs[0],
            SctLog {
                log_id: argon.to_string(),
                operator: Some("Google".to_string()),
                description: Some("Google Argon2026h1".to_string()),
            }
        );
        assert_eq!(source.logs[1].operator, None);
        assert_eq!(source.logs[1].name(), log_id(0x11));
        assert_eq!(source.logs.len(), source.log_ids.len());

        let mut report = SctDeliveryReport::default();
        assert_eq!(report.logs_line(), None);
        report.ocsp_response = Some(SctSource::from_list(&sct_list(&[sct(0x22)])).unwrap());
        report.embedded = source;
        assert_eq!(
            report.logs_line().as_deref(),
            Some(format!("Google Argon2026h1, {}, {}", log_id(0x11), log_id(0x22)).as_str())
        );
    }

    #[test]
    fn ocsp_response_scts_read_single_and_response_extensions() {
        let nonce = extension(
            &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02],
            &[0x04, 0x00],
        );
        let response = ocsp_response(
            &[nonce.clone(), ocsp_sct_extension(&[sct(0x01), sct(0x02)])],
            &[nonce, ocsp_sct_extension(&[sct(0x03)])],
        );
        assert!(response.len() > 0xff, "exercises two-byte DER lengths");
        let source = ocsp_response_scts(&response).expect("response should parse");
        assert_eq!(source.count, 3);
        assert_eq!(source.log_ids, vec![log_id(1), log_id(2), log_id(3)]);
        assert_eq!(source.logs.len(), 3);

        let plain = ocsp_response_scts(&ocsp_response(&[], &[])).expect("no extensions");
        assert_eq!(plain, SctSource::default());
    }

    #[test]
    fn ocsp_response_scts_ignore_unsuccessful_and_reject_malformed_responses() {
        let try_later = tlv(0x30, &tlv(0x0a, &[0x03]));
        assert_eq!(
            ocsp_response_scts(&try_later).unwrap(),
            SctSource::default()
        );

        let without_value = tlv(0x30, &tlv(0x06, OCSP_SCT_OID_DER));
        let bad_sct_list = extension(OCSP_SCT_OID_DER, &tlv(0x04, &[0x00]));
        for response in [
            vec![0x04, 0x00],
            tlv(0x30, &[0x0a, 0x01]),
            ocsp_response(&[without_value], &[]),
            ocsp_response(&[bad_sct_list], &[]),
            ocsp_response(&[vec![0x30, 0x05, 0x00]], &[]),
        ] {
            assert!(ocsp_response_scts(&response).is_err(), "{response:02x?}");
        }
    }

    #[test]
    fn der_tlv_rejects_indefinite_and_truncated_lengths() {
        assert_eq!(
            der_tlv(&[0x30, 0x81, 0x01, 0xaa]),
            Some((0x30, &[0xaa][..], &[][..]))
        );
        assert_eq!(der_tlv(&[0x30, 0x80]), None);
        assert_eq!(der_tlv(&[0x30, 0x82, 0x01]), None);
        assert_eq!(der_tlv(&[0x30, 0x05, 0x00]), None);
        assert_eq!(der_tlv(&[0x30]), None);
        assert!(der_elements(&[0x30, 0x05], "test").is_err());
    }

    #[test]
    fn delivery_report_summarises_every_channel() {
        let mut report = SctDeliveryReport::default();
        assert!(!report.has_scts());
        assert_eq!(report.summary(), "No (TLS extension and OCSP not checked)");
        assert_eq!(
            report.sources_line(),
            "certificate 0, TLS extension not checked, OCSP not checked"
        );

        report.tls_extension = Some(SctSource::default());
        report.ocsp_response = Some(SctSource::default());
        assert_eq!(report.summary(), "No");

        report.embedded.count = 2;
        assert_eq!(report.summary(), "Yes (certificate)");
        report.tls_extension = Some(SctSource {
            count: 1,
            ..Default::default()
        });
        report.ocsp_response = Some(SctSource {
            count: 3,
            ..Default::default()
        });
        assert!(report.has_scts());
        assert_eq!(report.summary(), "Yes (certificate, TLS extension, OCSP)");
        assert_eq!(
            report.sources_line(),
            "certificate 2, TLS extension 1, OCSP 3"
        );

        report.embedded.count = 0;
        report.ocsp_response = None;
        assert_eq!(report.summary(), "Yes (TLS extension)");
    }

    /// TLS 1.2 server flight: ServerHello with `server_hello_extensions`,
    /// optional CertificateStatus, ServerHelloDone.
    pub(crate) fn server_flight(server_hello_extensions: &[u8], ocsp: Option<&[u8]>) -> Vec<u8> {
        let message = |kind: u8, body: &[u8]| {
            let mut message = vec![kind, 0, (body.len() >> 8) as u8, body.len() as u8];
            message.extend_from_slice(body);
            message
        };
        let mut hello = vec![0x03, 0x03];
        hello.extend_from_slice(&[0u8; 32]);
        hello.extend_from_slice(&[0x00, 0xc0, 0x2f, 0x00]);
        hello.extend_from_slice(&(server_hello_extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(server_hello_extensions);
        let mut flight = message(0x02, &hello);
        if let Some(ocsp) = ocsp {
            let mut status = vec![0x01, 0x00, (ocsp.len() >> 8) as u8, ocsp.len() as u8];
            status.extend_from_slice(ocsp);
            flight.extend(message(0x16, &status));
        }
        flight.extend(message(0x0e, &[]));
        flight
            .chunks(200)
            .flat_map(|chunk| {
                let mut record = vec![0x16, 0x03, 0x03];
                record.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                record.extend_from_slice(chunk);
                record
            })
            .collect()
    }

    pub(crate) fn sct_extension(list: &[u8]) -> Vec<u8> {
        let mut ext = vec![0x00, 0x12];
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(list);
        ext
    }

    #[test]
    fn delivery_report_reads_embedded_tls_extension_and_ocsp_scts() {
        use crate::certificates::revocation::cert_with_raw_extension_der;
        let embedded = cert_with_raw_extension_der(
            EMBEDDED_SCT_OID,
            &tlv(0x04, &sct_list(&[sct(0x0a), sct(0x0b)])),
        )
        .der_bytes;
        let flight = server_flight(
            &sct_extension(&sct_list(&[sct(0x0c)])),
            Some(&ocsp_response(&[ocsp_sct_extension(&[sct(0x0d)])], &[])),
        );
        let report = sct_delivery_report(&embedded, flight_sct_carriers(&flight)).expect("report");
        assert_eq!(report.embedded.log_ids, vec![log_id(0x0a), log_id(0x0b)]);
        assert_eq!(report.tls_extension.unwrap().log_ids, vec![log_id(0x0c)]);
        assert_eq!(report.ocsp_response.unwrap().log_ids, vec![log_id(0x0d)]);

        // Without a probe only the certificate is checked.
        let plain = cert_with_raw_extension_der("2.5.29.19", b"\x30\x00").der_bytes;
        let report = sct_delivery_report(&plain, None).expect("report");
        assert_eq!(report, SctDeliveryReport::default());

        // A flight without SCT extension or staple checks both channels.
        let report = sct_delivery_report(&plain, flight_sct_carriers(&server_flight(&[], None)))
            .expect("report");
        assert_eq!(report.tls_extension, Some(SctSource::default()));
        assert_eq!(report.ocsp_response, Some(SctSource::default()));

        assert!(sct_delivery_report(b"not a certificate", None).is_err());
    }

    #[test]
    fn delivery_report_logs_unreadable_channels_as_not_checked() {
        use crate::certificates::revocation::cert_with_raw_extension_der;
        let plain = cert_with_raw_extension_der("2.5.29.19", b"\x30\x00").der_bytes;
        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
            type Writer = Self;
            fn make_writer(&'a self) -> Self {
                self.clone()
            }
        }
        let output = Buffer::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::WARN)
            .with_writer(output.clone())
            .finish();
        let report = crate::test_tracing::with_subscriber(subscriber, || {
            let flight = server_flight(&sct_extension(&[0x00]), Some(&[0x30, 0x00]));
            let report = sct_delivery_report(&plain, flight_sct_carriers(&flight)).expect("report");
            let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
            let rejected =
                sct_delivery_report(&plain, flight_sct_carriers(&alert)).expect("report");
            assert!(rejected.tls_extension.is_none());
            report
        });
        assert_eq!(report.tls_extension, None);
        assert_eq!(report.ocsp_response, None);
        let logs = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        let events: Vec<serde_json::Value> = logs
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON log line"))
            .filter(|event: &serde_json::Value| {
                event["fields"]["event_name"] == "certificate.sct.unreadable"
            })
            .collect();
        let channels: Vec<&str> = events
            .iter()
            .map(|event| event["fields"]["channel"].as_str().unwrap())
            .collect();
        assert_eq!(
            channels,
            ["tls_extension", "ocsp_response", "server_flight"]
        );
        for event in &events {
            assert_eq!(event["level"], "WARN");
            assert_eq!(event["fields"]["error_code"], "parse_error");
        }
    }
}
