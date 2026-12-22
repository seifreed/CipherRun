# CipherRun Scan Result Schemas

The current JSON output contract is schema `1.1`:

- `cipherrun-scan-1.1.schema.json` is the canonical JSON Schema.
- `../fixtures/scan-results/1.1-potential-exposure.json` is a readable fixture.
- `cargo run --example export_schema` regenerates the canonical schema from code.

## Compatibility

- Minor schema releases are additive. Consumers must ignore unknown fields.
- Existing fields keep their meaning within a major schema version.
- Removing or redefining a field requires a new major schema version.
- CipherRun currently validates both `1.0` and `1.1` inputs.
- New output uses `1.1`; legacy booleans remain for `1.0` consumers, while `status` is authoritative.
- Evidence endpoint and attempt fields may be `null` when the probe does not retain that detail. The parent scan still identifies the target, and multi-IP output provides per-IP result context.

## History

### 1.1

- Added optional `delegated_credential` (certificate phase): RFC 9345
  `status` (`not_offered`, `inconclusive`, `unverified`, `verified`,
  `invalid`), `certificate_allows_delegation`,
  `certificate_digital_signature`, `valid_time_seconds`, `expires_at`,
  `credential_scheme`, `signature_scheme`, `signature_verified`, `issues`,
  `error_code` and `details`.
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
