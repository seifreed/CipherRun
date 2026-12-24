# CipherRun Scan Result Schemas

The current JSON output contract is schema `1.1`:

- `cipherrun-scan-1.1.schema.json` is the canonical JSON Schema.
- `../fixtures/scan-results/1.1-potential-exposure.json` is a readable fixture.
- `cargo run --example export_schema` regenerates the canonical schema from code;
  copy it to `../docs/scan-results.schema.json` (`tests/schema_contract.rs`
  fails when either file is stale).

## Compatibility

- Minor schema releases are additive. Consumers must ignore unknown fields.
- Existing fields keep their meaning within a major schema version.
- Removing or redefining a field requires a new major schema version.
- CipherRun currently validates both `1.0` and `1.1` inputs.
- New output uses `1.1`; legacy booleans remain for `1.0` consumers, while `status` is authoritative.
- Evidence endpoint and attempt fields may be `null` when the probe does not retain that detail. The parent scan still identifies the target, and multi-IP output provides per-IP result context.

## History

### 1.1

- Documented fields CipherRun already emitted but the schema left out, and
  added a test that fails when the published schema drifts from the
  generator or misses an emitted field: top-level `pre_handshake_used`,
  `scanned_ips` (per-address results, each a full scan result), `sni_used`,
  `sni_generation_method`, `probe_status` and `inconsistencies`;
  `ciphers.*.protocol`, `server_preference`, `preferred_cipher` and
  `avg_handshake_time_ms`; certificate `der_bytes`; `validation.issues`;
  `advanced.pqc_readiness` `score`, `level`, `pq_safe_groups`,
  `quantum_vulnerable_only`, `hndl_risk` and `recommendations`; and
  `mail_security.port`. `http.http_headers` now describes the emitted
  analysis (`headers`, `issues`, `score`, `grade`, `hsts_analysis`,
  `hpkp_analysis`, `cookie_analysis`, `datetime_check`, `banner_detection`,
  `reverse_proxy_detection`, `http_status_code`, `redirect_location`,
  `server_hostname`, typed `hsts_preload`); its former `hsts`, `hpkp`, `csp`,
  `x_frame_options` and `x_content_type_options` properties were never
  emitted and are removed.
- Added optional top-level `scan_warnings`: the scan-level warnings the
  terminal summary lists (a phase that could not complete, with its error; a
  cipher list left incomplete by failed probes; skipped addresses), omitted
  when there are none.
- Added optional top-level `failed_phases`: the scan phases that could not
  complete (`phase`, `error`) and make the CLI exit 1, omitted when every
  phase completed; each multi-IP address and MX host lists its own.
- Added optional `delegated_credential` (certificate phase): RFC 9345
  `status` (`not_offered`, `inconclusive`, `unverified`, `verified`,
  `invalid`), `certificate_allows_delegation`,
  `certificate_digital_signature`, `valid_time_seconds`, `expires_at`,
  `credential_scheme`, `signature_scheme`, `signature_verified`, `issues`,
  `error_code` and `details`.
- Added optional `certificate_chain.sct_delivery` (certificate phase): SCT
  `count`, base64 `log_ids` and `logs` (`log_id`, `operator`, `description`
  from the bundled CT log list, `null` for unknown logs) per RFC 6962 channel
  (`embedded`, `tls_extension`, `ocsp_response`; the last two are `null` when
  neither the TLS 1.2 probe nor the OpenSSL handshake used for TLS 1.3-only
  servers got an answer). The leaf's `certificate_transparency` now combines every
  channel (`Yes (certificate, TLS extension, OCSP)`).
- Added optional `ech` (`--ech`): `status` (`accepted`,
  `accepted_after_retry`, `rejected`, `not_published`, `inconclusive`),
  `published_configs` and `retry_configs` (config ID, HPKE KEM, KDF/AEAD
  pairs, public name) and `error_code`.
- Added stable `finding_id` values.
- Added optional `dh_group` (`status` `measured` with `bits`, or
  `undetermined` with `reason`): the server's finite-field DH group size,
  present when the cipher scan accepted a DHE suite.
- Added `ciphers.*.cipher_order` (`server`, `client`, `undetermined`) and
  documented `ciphers.*.server_ordered`: inconsistent or failed cipher-order
  probes are `undetermined` instead of being reported as client order;
  `server_ordered` is true only for `server`.
- Documented `ciphers.*.failed_probes` (always emitted): cipher probes that
  ended in an error; with an empty `supported_ciphers` the protocol was not
  enumerated.
- Corrected `ciphers.*.supported_ciphers` items to the cipher-suite objects
  CipherRun has always emitted (`hexcode`, `openssl_name`, `iana_name`,
  `bits`, ...); the schema previously declared them as strings, so real scan
  output with any cipher failed validation.
- Added optional `http.http_headers.hsts_preload` (`domain`, `state`
  `preloaded`/`pending`/`not_preloaded`/`inconclusive`, `list_status`,
  `preloaded_domain`, `source`), present only with `--hsts-preload`.
- Added explicit status, detection method, and confidence enums.
- Added structured evidence, limitations, references, remediation, and probe safety metadata.

### 1.0

- Initial versioned scan result contract.
